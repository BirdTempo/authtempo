import { mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expectedD1Shape } from "@authtempo/adapter-d1";
import { expectedPostgresShape } from "@authtempo/adapter-postgres";
import { JWS_ALGS } from "@authtempo/core/credentials";
import {
  OUTBOUND_HOSTS_MAX,
  OUTBOUND_HOSTS_TOTAL_MAX,
  OUTBOUND_PAGES_MAX,
} from "@authtempo/core/operator-secret";
import type { LiveShape, LiveTable } from "@authtempo/core/sql";
import postgres from "postgres";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  ALL_CHECK_CODES,
  BODY_CAP_BYTES,
  CHECK_IDS,
  type CheckId,
  type CheckReport,
  type CheckResult,
  type DatabaseKeyAgreement,
  type KeyAgreement,
  OUTBOUND_CHECK_ID,
  OUTBOUND_PROBE_LIMIT,
  type OutboundTarget,
  runChecks,
} from "../src/checks.js";
import { UsageError } from "../src/errors.js";
import type {
  DatabaseKeyAgreement as PublicDatabaseKeyAgreement,
  OutboundTarget as PublicOutboundTarget,
} from "../src/index.js";
import * as entryPoint from "../src/index.js";
import { CHECK_JSON_KEYS } from "../src/json.js";
import { ProbeError, type ProbeTarget } from "../src/key-agreement.js";
import { main } from "../src/main.js";
import { HostError } from "../src/net.js";
import {
  databaseTargetOf,
  mergeTargets,
  outboundProbe,
  parseOutboundHost,
  routeTargetsOf,
} from "../src/outbound.js";
import { describeUrl } from "../src/output.js";
import { adapterD1Dir } from "../src/seams/d1.js";
import { SCHEMA_VERSION } from "../src/version.js";
import {
  BASE,
  COOKIE,
  deployment,
  doc,
  HYBRID,
  healthy,
  KEY,
  keySet,
  type Route,
  readinessOn,
  signedOut,
  signOut,
} from "./support/deployment.js";
import { type FakeIo, fakeIo } from "./support/fake-io.js";
import { ADMIN_URL, freshDatabase, testId } from "./support/pg.js";

/** Every code that a test of this file saw: the last test holds the set to ALL_CHECK_CODES. */
const seen = new Set<string>();
function observe(r: CheckReport): CheckReport {
  for (const c of r.checks) if (c.code) seen.add(c.code);
  for (const w of r.warnings) seen.add(w.split(":")[0] ?? "");
  return r;
}

async function check(args: string[], routes = healthy(), base = BASE) {
  const io = fakeIo({ fetch: deployment(routes) });
  const code = await main(["check", base, "--json", ...args], io);
  const report =
    io.stdout.length === 1 ? observe(JSON.parse(io.stdout[0] ?? "") as CheckReport) : null;
  return { code, io, report };
}
/** check without --outbound reads public documents only (spec 19): no request of a run carries a credential. */
function expectNoCredential(io: FakeIo): void {
  expect(io.requests.length).toBeGreaterThan(0);
  for (const r of io.requests) {
    expect(r.headers.has("cookie"), r.url).toBe(false);
    expect(r.headers.has("authorization"), r.url).toBe(false);
  }
}
const result = (r: CheckReport | null, id: CheckId) => r?.checks.find((c) => c.id === id);

/**
 * A real ML-DSA-44 key as core writes it to the key set (plan 17a), and the
 * seed that must never be there. A runtime without ML-DSA-44 fails the test
 * with the cause. The test never skips: a skipped test looks like a pass.
 */
async function akpKey(kid: string) {
  let pair: CryptoKeyPair;
  try {
    pair = (await crypto.subtle.generateKey({ name: "ML-DSA-44" }, true, [
      "sign",
      "verify",
    ])) as CryptoKeyPair;
  } catch (cause) {
    throw new Error("this test needs ML-DSA-44 in Web Crypto: run it on Node 24.7 or newer", {
      cause,
    });
  }
  // The TypeScript types do not name the members of an AKP key.
  const { pub, priv } = (await crypto.subtle.exportKey("jwk", pair.privateKey)) as {
    pub?: string;
    priv?: string;
  };
  if (pub === undefined || priv === undefined) throw new Error("the AKP key has no pub or priv");
  return { key: { kty: "AKP", alg: "ML-DSA-44", pub, kid, use: "sig" }, priv };
}

/**
 * The rows that `wrangler d1 execute --json` gives for the two reads of
 * D1_SHAPE_SQL on a fresh database, for the fake wrangler below.
 * check-schema.test.ts reads a real local D1 database. Four secret_version
 * columns have DEFAULT 1 there, but the compare reads the default of an
 * extra column only, so dflt null serves.
 */
const D1_COLUMN_ROWS = expectedD1Shape().flatMap((t) =>
  t.columns.map((c) => ({
    tableName: t.name,
    name: c.name,
    type: c.type,
    notNull: c.notNull ? 1 : 0,
    dflt: null,
    pk: t.primaryKey.indexOf(c.name) + 1,
  })),
);
const D1_INDEX_ROWS = expectedD1Shape().flatMap((t) =>
  [
    ...t.unique.map((ix) => ({ ix, isUnique: 1 })),
    ...t.indexes.map((ix) => ({ ix, isUnique: 0 })),
  ].flatMap(({ ix, isUnique }) =>
    ix.columns.map((col, seqno) => ({
      tableName: t.name,
      name: ix.name,
      isUnique,
      origin: "c",
      seqno,
      col,
    })),
  ),
);

describe("authtempo check (spec 19)", () => {
  it("passes each check of a healthy deployment, skips the schema checks with no database, and prints the summary", async () => {
    const io = fakeIo({ fetch: deployment(healthy()) });
    expect(await main(["check", BASE], io)).toBe(0);
    expect(io.stdout.map((l) => l.split(":")[0])).toEqual([
      "pass  https",
      "pass  key_agreement",
      "pass  mount",
      "pass  origin_rule",
      "pass  cookie",
      "pass  jwks",
      "pass  well_known",
      "skip  schema_version no_database",
      "skip  schema_shape no_database",
      "skip  ready readiness_off",
      "checks",
    ]);
    expect(io.stdout.at(-1)).toBe("checks: 10 run, 7 pass, 0 fail, 3 skip");
    expect(io.stderr[0]).toBe(`reading ${BASE}/auth and ${BASE}/.well-known/`);
  });

  it("sends no cookie and no authorization header", async () => {
    const { io } = await check([]);
    expectNoCredential(io);
  });

  it("prints one JSON document with --json", async () => {
    const { code, io, report } = await check([]);
    expect(code).toBe(0);
    expect(io.stdout).toHaveLength(1);
    expect(Object.keys(report ?? {}).sort()).toEqual(Object.keys(CHECK_JSON_KEYS).sort());
    expect(report?.checks.map((c) => c.id)).toEqual([...CHECK_IDS]);
    expect(report?.summary).toEqual({ run: 10, pass: 7, fail: 0, skip: 3 });
  });

  it("fails with the named code of each fault, and exits 1", async () => {
    const faults: [string, (r: Map<string, Route>) => void, CheckId, string][] = [
      [
        "an HTML page at the mount",
        (r) =>
          r.set(
            "GET /auth/session",
            () => new Response("<html>", { headers: { "content-type": "text/html" } }),
          ),
        "mount",
        "mount_missing",
      ],
      [
        "200 JSON at the mount",
        (r) => r.set("GET /auth/session", () => Response.json({ user: null })),
        "mount",
        "mount_wrong_answer",
      ],
      [
        "no origin rule",
        (r) => r.set("POST /auth/sign-out", () => signedOut(COOKIE)),
        "origin_rule",
        "origin_not_enforced",
      ],
      ["no cookie", (r) => r.set("POST /auth/sign-out", signOut(null)), "cookie", "cookie_missing"],
      [
        "no HttpOnly",
        (r) => r.set("POST /auth/sign-out", signOut(COOKIE.replace("; HttpOnly", ""))),
        "cookie",
        "cookie_not_httponly",
      ],
      [
        "no Secure",
        (r) => r.set("POST /auth/sign-out", signOut(COOKIE.replace("; Secure", ""))),
        "cookie",
        "cookie_not_secure",
      ],
      [
        "a cookie path of /auth",
        (r) => r.set("POST /auth/sign-out", signOut(COOKIE.replace("Path=/", "Path=/auth"))),
        "cookie",
        "cookie_path_not_root",
      ],
      [
        "no SameSite",
        (r) => r.set("POST /auth/sign-out", signOut(COOKIE.replace("; SameSite=Lax", ""))),
        "cookie",
        "cookie_no_samesite",
      ],
      [
        "a key set of 500",
        (r) => r.set("GET /auth/jwks", () => Response.json({ error: "internal" }, { status: 500 })),
        "jwks",
        "jwks_bad_answer",
      ],
      ["an empty key set", (r) => r.set("GET /auth/jwks", () => keySet([])), "jwks", "jwks_empty"],
      [
        "a private part",
        (r) => r.set("GET /auth/jwks", () => keySet([{ ...KEY, d: "secret" }])),
        "jwks",
        "jwks_private_part",
      ],
      [
        "an RS256 key",
        (r) => r.set("GET /auth/jwks", () => keySet([{ ...KEY, alg: "RS256" }])),
        "jwks",
        "jwks_bad_key",
      ],
      [
        "no cache-control",
        (r) => r.set("GET /auth/jwks", () => keySet([KEY], null)),
        "jwks",
        "jwks_no_cache_control",
      ],
      [
        "cache-control no-store",
        (r) => r.set("GET /auth/jwks", () => keySet([KEY], "no-store")),
        "jwks",
        "jwks_cache_not_public",
      ],
      [
        "cache-control public, max-age=0",
        (r) => r.set("GET /auth/jwks", () => keySet([KEY], "public, max-age=0")),
        "jwks",
        "jwks_cache_not_public",
      ],
      [
        "cache-control max-age=300 with no public",
        (r) => r.set("GET /auth/jwks", () => keySet([KEY], "max-age=300")),
        "jwks",
        "jwks_cache_not_public",
      ],
      [
        "one document only",
        (r) => r.delete("GET /.well-known/oauth-authorization-server"),
        "well_known",
        "well_known_bad_answer",
      ],
      [
        "two documents that differ",
        (r) => r.set("GET /.well-known/oauth-authorization-server", doc(`${BASE}/other`)),
        "well_known",
        "well_known_mismatch",
      ],
      [
        "another issuer",
        (r) => {
          r.set("GET /.well-known/openid-configuration", doc("https://other.example/auth"));
          r.set("GET /.well-known/oauth-authorization-server", doc("https://other.example/auth"));
        },
        "well_known",
        "well_known_issuer",
      ],
      [
        "another jwks_uri",
        (r) => {
          r.set("GET /.well-known/openid-configuration", doc(undefined, `${BASE}/keys`));
          r.set("GET /.well-known/oauth-authorization-server", doc(undefined, `${BASE}/keys`));
        },
        "well_known",
        "well_known_jwks_uri",
      ],
      [
        "documents under basePath only",
        (r) => {
          r.delete("GET /.well-known/openid-configuration");
          r.delete("GET /.well-known/oauth-authorization-server");
          r.set("GET /auth/.well-known/openid-configuration", doc());
        },
        "well_known",
        "well_known_not_at_root",
      ],
      ["no health route", (r) => r.delete("GET /auth/health"), "ready", "health_missing"],
      [
        "a health route of 200 with another status",
        (r) => r.set("GET /auth/health", () => Response.json({ status: "down" })),
        "ready",
        "health_missing",
      ],
      [
        "a health route of 200 with a text body",
        (r) => r.set("GET /auth/health", () => new Response("ok")),
        "ready",
        "health_missing",
      ],
      [
        "a readiness route of 200 with another status",
        (r) => r.set("GET /auth/ready", () => Response.json({ status: "up" })),
        "ready",
        "not_ready",
      ],
      [
        "a readiness route of 500",
        (r) => r.set("GET /auth/ready", () => new Response("error", { status: 500 })),
        "ready",
        "not_ready",
      ],
      [
        "a readiness route of 200 with a body that is not JSON",
        (r) => r.set("GET /auth/ready", () => new Response("{ready")),
        "ready",
        "not_ready",
      ],
      [
        "a readiness route of 503",
        (r) =>
          r.set("GET /auth/ready", () =>
            Response.json({ error: "not_ready", reason: "storage" }, { status: 503 }),
          ),
        "ready",
        "not_ready",
      ],
    ];
    for (const [name, change, id, code] of faults) {
      const routes = healthy();
      change(routes);
      const r = await check([], routes);
      expect(r.code, name).toBe(1);
      expect(result(r.report, id), name).toMatchObject({ status: "fail", code });
    }
  });

  it("accepts an RS256 key in the JWKS check", async () => {
    // A real RSA key of 2048 bits, as core writes it under jwtMint.alg RS256 (plan 12e).
    const pair = (await crypto.subtle.generateKey(
      {
        name: "RSASSA-PKCS1-v1_5",
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    const jwk = (await crypto.subtle.exportKey("jwk", pair.publicKey)) as JsonWebKey;
    const rsa = { kty: "RSA", n: jwk.n, e: jwk.e, kid: "R1", alg: "RS256", use: "sig" };
    const routes = healthy();
    routes.set("GET /auth/jwks", () => keySet([rsa]));
    const r = await check([], routes);
    expect(result(r.report, "jwks")).toMatchObject({ status: "pass" });
    expect(r.code).toBe(0);
    // The same key with a private member fails.
    routes.set("GET /auth/jwks", () => keySet([{ ...rsa, p: "AQAB" }]));
    expect(result((await check([], routes)).report, "jwks")).toMatchObject({ status: "fail" });
  });

  it("gives jwks_private_part for each private member of each key type", async () => {
    // RFC 7518 sections 6.2.2, 6.3.2, and 6.4: d of EC and OKP; d, p, q, dp, dq, qi, and oth of RSA; k of oct.
    // RFC 9964 section 3: priv of AKP. JWK_PRIVATE_MEMBERS of core holds the date of the read.
    for (const member of ["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"]) {
      const routes = healthy();
      routes.set("GET /auth/jwks", () => keySet([{ ...KEY, [member]: "AQAB" }]));
      const r = await check([], routes);
      expect({ member, jwks: result(r.report, "jwks")?.code }).toEqual({
        member,
        jwks: "jwks_private_part",
      });
    }
  });

  it("gives jwks_bad_key, not a stop, for an RSA key whose n is not base64url", async () => {
    // A length of 1 mod 4: no base64 text has that length.
    const bad = { kty: "RSA", n: "A".repeat(345), e: "AQAB", kid: "R2", alg: "RS256", use: "sig" };
    const routes = healthy();
    routes.set("GET /auth/jwks", () => keySet([KEY, bad]));
    const r = await check([], routes);
    expect(r.code).toBe(1);
    expect(result(r.report, "jwks")).toMatchObject({ status: "fail", code: "jwks_bad_key" });
  });

  it("passes an AKP key in the JWKS check", async () => {
    const { key } = await akpKey("A1");
    const routes = healthy();
    routes.set("GET /auth/jwks", () => keySet([key]));
    const r = await check([], routes);
    expect(result(r.report, "jwks")).toEqual({
      id: "jwks",
      status: "pass",
      code: null,
      detail: "the key set holds 1 public key(s); cache-control: public, max-age=300",
    });
    expect(r.code).toBe(0);
  });

  it("finds the seed of an AKP key, names priv, and never prints the seed", async () => {
    const { key, priv } = await akpKey("A1");
    expect(priv).toHaveLength(43);
    const detail =
      "a key of the key set holds a private member (d, p, q, dp, dq, qi, oth, k, priv)";
    // The second set has a good key first: the scan reads each key, not the first one only.
    for (const keys of [[{ ...key, priv }], [KEY, { ...key, priv }]]) {
      const routes = healthy();
      routes.set("GET /auth/jwks", () => keySet(keys));
      const r = await check([], routes);
      expect(r.code).toBe(1);
      expect(result(r.report, "jwks")).toEqual({
        id: "jwks",
        status: "fail",
        code: "jwks_private_part",
        detail,
      });
      // The text output has its own print code, so it runs too.
      const text = fakeIo({ fetch: deployment(routes) });
      expect(await main(["check", BASE], text)).toBe(1);
      expect(text.stdout).toContain(`fail  jwks jwks_private_part: ${detail}`);
      for (const l of [...r.io.stdout, ...r.io.stderr, ...text.stdout, ...text.stderr])
        expect(l).not.toContain(priv);
    }
  });

  it("finds an AKP key whose pub has 1311 bytes, and names each algorithm of core", async () => {
    const { key } = await akpKey("A1");
    const bytes = Buffer.from(key.pub, "base64url");
    expect(bytes).toHaveLength(1312);
    const pub = bytes.subarray(0, 1311).toString("base64url");
    const routes = healthy();
    routes.set("GET /auth/jwks", () => keySet([{ ...key, pub }]));
    const r = await check([], routes);
    expect(r.code).toBe(1);
    // The text is a second list of the algorithms. This line ties it to the list of core.
    for (const alg of JWS_ALGS) expect(result(r.report, "jwks")?.detail).toContain(alg);
    expect(result(r.report, "jwks")).toEqual({
      id: "jwks",
      status: "fail",
      code: "jwks_bad_key",
      detail: "a key is not a public signing key of EdDSA, ES256, RS256, or ML-DSA-44",
    });
  });

  it("reads a key set of 185,000 bytes and of 256 KiB, and stops on one byte more with the cap of the key set", async () => {
    const keys = await Promise.all(
      Array.from({ length: 100 }, async (_, i) => (await akpKey(`A${i}`)).key),
    );
    const json = JSON.stringify({ keys });
    /** The key set as a body of `bytes` bytes. Spaces after the JSON fill it. */
    const serve = (bytes: number) => {
      const body = json + " ".repeat(bytes - json.length);
      const routes = healthy();
      routes.set(
        "GET /auth/jwks",
        () =>
          new Response(body, {
            headers: {
              "content-type": "application/json",
              "cache-control": "public, max-age=300",
            },
          }),
      );
      return routes;
    };
    for (const bytes of [185_000, 262_144]) {
      const r = await check([], serve(bytes));
      expect({ bytes, code: r.code, jwks: result(r.report, "jwks") }).toEqual({
        bytes,
        code: 0,
        jwks: {
          id: "jwks",
          status: "pass",
          code: null,
          detail: "the key set holds 100 public key(s); cache-control: public, max-age=300",
        },
      });
    }
    const io = fakeIo({ fetch: deployment(serve(262_145)) });
    expect(await main(["check", BASE], io)).toBe(2);
    expect(io.stdout).toEqual([]);
    expect(io.stderr.at(-1)).toBe(
      `stopped: GET ${BASE}/auth/jwks: the answer body is over 256 KiB, the cap of one read`,
    );
  });

  it("keeps the cap of 64 KiB of each other read", async () => {
    const big = (status: number, headers: Record<string, string> = {}) =>
      new Response(" ".repeat(65_537), {
        status,
        headers: { "content-type": "application/json", ...headers },
      });
    const docs = [
      "GET /.well-known/openid-configuration",
      "GET /.well-known/oauth-authorization-server",
    ];
    const reads: [string, string, Route, string[]][] = [
      ["the session", "GET /auth/session", () => big(401), []],
      [
        "the sign-out of a foreign origin",
        "POST /auth/sign-out",
        (init) => (new Headers(init.headers).has("origin") ? big(403) : signedOut(COOKIE)),
        [],
      ],
      [
        "the sign-out with no origin",
        "POST /auth/sign-out",
        (init) =>
          new Headers(init.headers).has("origin")
            ? Response.json({ error: "origin_not_trusted" }, { status: 403 })
            : big(200, { "set-cookie": COOKIE }),
        [],
      ],
      // A 404 is no key set, so it has the small cap.
      ["the 404 of the key set", "GET /auth/jwks", () => big(404), []],
      ["the OpenID document", "GET /.well-known/openid-configuration", () => big(200), []],
      ["the OAuth document", "GET /.well-known/oauth-authorization-server", () => big(200), []],
      [
        "the OpenID document under basePath",
        "GET /auth/.well-known/openid-configuration",
        () => big(200),
        docs,
      ],
      ["the health", "GET /auth/health", () => big(200), []],
      ["the readiness", "GET /auth/ready", () => big(200), []],
    ];
    // One compare of all the reads, so a failure names each read that lost its cap.
    const got: unknown[] = [];
    const want: unknown[] = [];
    for (const [name, route, answer, off] of reads) {
      const routes = healthy();
      for (const k of off) routes.delete(k);
      routes.set(route, answer);
      const io = fakeIo({ fetch: deployment(routes) });
      const code = await main(["check", BASE], io);
      got.push({ name, code, stdout: io.stdout.length, stop: io.stderr.at(-1) });
      const request = route.replace(" ", ` ${BASE}`);
      want.push({
        name,
        code: 2,
        stdout: 0,
        stop: `stopped: ${request}: the answer body is over 64 KiB, the cap of one read`,
      });
    }
    expect(got).toEqual(want);
  });

  it("skips the checks that need the mount when the mount is missing", async () => {
    const routes = healthy();
    routes.delete("GET /auth/session");
    const r = await check([], routes);
    expect(r.code).toBe(1);
    expect(result(r.report, "mount")).toMatchObject({ status: "fail", code: "mount_missing" });
    for (const id of ["origin_rule", "cookie", "jwks", "ready"] as const)
      expect(result(r.report, id)).toMatchObject({ status: "skip", code: "no_mount" });
  });

  it("skips the key set and the documents of features that are off, and exits 0", async () => {
    const routes = healthy();
    for (const k of [
      "GET /auth/jwks",
      "GET /.well-known/openid-configuration",
      "GET /.well-known/oauth-authorization-server",
    ])
      routes.delete(k);
    const r = await check([], routes);
    expect(r.code).toBe(0);
    expect(result(r.report, "jwks")).toMatchObject({ status: "skip", code: "jwt_mint_off" });
    expect(result(r.report, "well_known")).toMatchObject({ status: "skip", code: "oauth_off" });
  });

  it("warns on a SameSite=None cookie, and passes the cookie check", async () => {
    const routes = healthy();
    routes.set("POST /auth/sign-out", signOut(COOKIE.replace("SameSite=Lax", "SameSite=None")));
    const r = await check([], routes);
    expect(r.code).toBe(0);
    expect(result(r.report, "cookie")?.status).toBe("pass");
    expect(r.report?.warnings[0]).toMatch(/^cookie_samesite_none: /);
    expect(r.io.stderr).toContain(`warning: ${r.report?.warnings[0]}`);
  });

  it("fails an http base off this machine with exit 1, and passes http on this machine", async () => {
    // check sends no secret, so a remote http base is a failed check, not a usage error
    // (review of plan 11c Task 8). keys rotate keeps the refusal: test/keys.test.ts.
    const cli = await check([], healthy(), "http://api.example.com");
    expect(cli.code).toBe(1);
    expect(result(cli.report, "https")).toMatchObject({ status: "fail", code: "base_not_https" });
    expect(
      result((await check([], healthy(), "http://127.0.0.1:8787")).report, "https")?.status,
    ).toBe("pass");
  });

  it("turns each skip into a failure with --strict, except compat_database and no_tls", async () => {
    const r = await check(["--strict"]);
    expect(r.code).toBe(1);
    for (const id of ["schema_version", "schema_shape"] as const)
      expect(result(r.report, id)).toMatchObject({ status: "fail", code: "no_database" });
    const strict = (version: number, compat: boolean) =>
      runChecks({
        base: BASE,
        basePath: "/auth",
        // The readiness route is on, so the one skip is the one of the database (plan 12h).
        fetch: deployment(readinessOn(healthy())),
        timeoutMs: 1000,
        schemaVersion: 7,
        strict: true,
        // Without the probe, key_agreement skips with no_tls_probe, and --strict fails it.
        keyAgreement: async () => HYBRID,
        readSchema: async () => version,
        shape: {
          expected: [],
          read: async () => [],
          compat: async () => compat,
        },
      });
    expect(result(await strict(6, false), "schema_shape")).toMatchObject({
      status: "fail",
      code: "schema_not_current",
    });
    // Ruling 12: a compat database is a supported state, so the skip stays a skip.
    const compat = await strict(7, true);
    expect(result(compat, "schema_shape")).toMatchObject({
      status: "skip",
      code: "compat_database",
    });
    expect(compat.summary).toEqual({ run: 10, pass: 9, fail: 0, skip: 1 });
  });

  it("stops with exit 2 when the host gives no answer, and reports no check", async () => {
    const io = fakeIo();
    expect(await main(["check", BASE], io)).toBe(2);
    expect(io.stdout).toEqual([]);
    expect(io.stderr.at(-1)).toBe(`stopped: GET ${BASE}/auth/session: no answer`);
  });

  it("shows no password of the base URL in the usage line or in stopped", async () => {
    // Spec 19 item 5 (Task 10 review I-1): the user part prints as ***.
    const cases: [string, string][] = [
      ["http://u:secretpw@127.0.0.1:9", "http://***@127.0.0.1:9"],
      ["http://:secretpw@127.0.0.1:9", "http://***@127.0.0.1:9"],
      ["https://u:secretpw@[bad", "https://***@[bad"],
    ];
    for (const [bad, shown] of cases) {
      const fault = `${shown} must be an http or https origin with no path`;
      const shell = fakeIo();
      expect(await main(["check", bad], shell)).toBe(2);
      expect(shell.requests).toEqual([]);
      expect(shell.stderr[0]).toBe(fault);
      const json = fakeIo();
      expect(await main(["check", bad, "--json"], json)).toBe(2);
      const stop = JSON.parse(json.stdout[0] ?? "") as { stopped: string };
      expect(stop.stopped).toBe(fault);
      for (const line of [...shell.stdout, ...shell.stderr, ...json.stdout, ...json.stderr])
        expect(line).not.toContain("secretpw");
    }
  });

  it("reads a body of 64 KiB, and stops on a body of one byte more with a fixed text", async () => {
    // Task 10 review I-4: a hostile host could stream data until the time limit.
    const session = (bytes: number) => {
      const json = '{"error":"unauthorized"}';
      const body = `${" ".repeat(bytes - json.length)}${json}`;
      return () =>
        new Response(body, { status: 401, headers: { "content-type": "application/json" } });
    };
    const at = healthy();
    at.set("GET /auth/session", session(65_536));
    const full = await check([], at);
    expect(full.code).toBe(0);
    expect(result(full.report, "mount")?.status).toBe("pass");
    const over = healthy();
    over.set("GET /auth/session", session(65_537));
    const io = fakeIo({ fetch: deployment(over) });
    expect(await main(["check", BASE], io)).toBe(2);
    expect(io.stdout).toEqual([]);
    expect(io.stderr.at(-1)).toBe(
      `stopped: GET ${BASE}/auth/session: the answer body is over 64 KiB, the cap of one read`,
    );
  });

  it("compares the schema version of the database with the version of the CLI", async () => {
    const cases: [number | null, string, string | null][] = [
      [7, "pass", null],
      [null, "fail", "schema_missing"],
      [6, "fail", "schema_behind"],
      [8, "fail", "schema_ahead"],
    ];
    for (const [version, status, code] of cases) {
      const r = observe(
        await runChecks({
          base: BASE,
          basePath: "/auth",
          fetch: deployment(healthy()),
          timeoutMs: 1000,
          schemaVersion: 7,
          readSchema: async () => version,
        }),
      );
      expect(result(r, "schema_version")).toMatchObject({ status, code });
    }
  });

  it("writes no escape sequence from the server: a control character in the issuer prints as ?", async () => {
    const routes = healthy();
    const evil = "https://other.example/\u001b[2J\u0007";
    routes.set("GET /.well-known/openid-configuration", doc(evil));
    routes.set("GET /.well-known/oauth-authorization-server", doc(evil));
    const io = fakeIo({ fetch: deployment(routes) });
    expect(await main(["check", BASE], io)).toBe(1);
    const line = io.stdout.find((l) => l.includes("well_known_issuer"));
    expect(line).toBe(
      `fail  well_known well_known_issuer: the issuer is https://other.example/?[2J?; the base is ${BASE}/auth`,
    );
    // biome-ignore lint/suspicious/noControlCharactersInRegex: the test looks for control characters.
    const control = /[\u0000-\u0008\u000a-\u001f\u007f]/;
    for (const l of [...io.stdout, ...io.stderr]) expect(l).not.toMatch(control);
  });

  it("names a refused database by its SQLSTATE and its host only, never by its user", async () => {
    const url = ADMIN_URL.replace(/\/\/[^@]+@/, "//no_such_user_canary:wrong-pass-canary@");
    const io = fakeIo({ env: { DATABASE_URL: url }, fetch: deployment(healthy()) });
    expect(await main(["check", BASE, "--target", "postgres"], io)).toBe(2);
    expect(io.stderr.at(-1)).toBe(`stopped: storage: 28P01 at ${describeUrl(url)}`);
    for (const l of [...io.stdout, ...io.stderr]) expect(l).not.toContain("canary");
  });

  it("names a connection string that is no URL by its storage code, and exits 2", async () => {
    // Port 99999 is out of range, so the URL does not parse.
    const url = "postgres://tempo:no-url-canary@127.0.0.1:99999/tempo_auth";
    const io = fakeIo({ env: { DATABASE_URL: url }, fetch: deployment(healthy()) });
    expect(await main(["check", BASE, "--target", "postgres"], io)).toBe(2);
    expect(io.stderr.at(-1)).toBe("stopped: storage: ERR_INVALID_URL at the database");
    for (const l of [...io.stdout, ...io.stderr]) expect(l).not.toContain("canary");
  });

  it("needs --target for the inputs of a database", async () => {
    const io = fakeIo({ fetch: deployment(healthy()) });
    expect(await main(["check", BASE, "--url-env", "DATABASE_URL"], io)).toBe(2);
    expect(io.stderr[0]).toBe("--url-env needs --target postgres, mysql, or sqlite");
  });

  it("reads the schema version of Postgres with --target postgres", async () => {
    const db = await freshDatabase();
    try {
      const run = async (cmd: string[]) => {
        const io = fakeIo({ env: { DATABASE_URL: db.url }, fetch: deployment(healthy()) });
        const code = await main(cmd, io);
        return { code, io };
      };
      const empty = await run(["check", BASE, "--target", "postgres", "--json"]);
      expect(empty.code).toBe(1);
      const emptyReport = observe(JSON.parse(empty.io.stdout[0] ?? "") as CheckReport);
      expect(result(emptyReport, "schema_version")).toMatchObject({
        status: "fail",
        code: "schema_missing",
      });
      expectNoCredential(empty.io);
      expect(empty.io.stdout.join("\n")).not.toContain(db.url);

      expect((await run(["migrate", "--target", "postgres"])).code).toBe(0);
      const current = await run(["check", BASE, "--target", "postgres"]);
      expect(current.code).toBe(0);
      expect(current.io.stdout.at(-1)).toBe("checks: 10 run, 9 pass, 0 fail, 1 skip");

      // Applied migrations with no version row: migrate stops on it, so check stops the same way.
      await db.sql`DELETE FROM ta_meta WHERE key = 'schema_version'`;
      const lost = await run(["check", BASE, "--target", "postgres"]);
      expect(lost.code).toBe(2);
      expect(lost.io.stdout).toEqual([]);
      expect(lost.io.stderr.at(-1)).toMatch(
        /^stopped: ta_meta has no schema_version, but ta_migrations holds \d+ applied migration\(s\)/,
      );
    } finally {
      await db.drop();
    }
  });

  it("compares the table shape after a current schema version, and reports each code of schema_shape", async () => {
    const expected = expectedPostgresShape();
    const fresh = (): LiveTable[] =>
      expected.map((t) => ({ ...t, columns: t.columns.map((c) => ({ ...c, hasDefault: false })) }));
    /** The fresh shape with `change` applied to the table `name`; null drops the table. */
    const drift = (name: string, change: (t: LiveTable) => LiveTable | null): LiveShape =>
      fresh().flatMap((t) => {
        if (t.name !== name) return [t];
        const c = change(t);
        return c === null ? [] : [c];
      });
    const calls: string[] = [];
    const run = (o: { version?: number; compat?: boolean; live?: LiveShape }) =>
      runChecks({
        base: BASE,
        basePath: "/auth",
        fetch: deployment(healthy()),
        timeoutMs: 1000,
        schemaVersion: 7,
        readSchema: async () => o.version ?? 7,
        shape: {
          expected,
          read: async () => {
            calls.push("read");
            return o.live ?? fresh();
          },
          compat: async () => {
            calls.push("compat");
            return o.compat ?? false;
          },
        },
      }).then(observe);
    const shapeOf = (r: CheckReport) => result(r, "schema_shape");

    // A schema version that does not pass reads no shape.
    expect(shapeOf(await run({ version: 6 }))).toEqual({
      id: "schema_shape",
      status: "skip",
      code: "schema_not_current",
      detail: "the schema version did not pass: run authtempo migrate, then check again",
    });
    expect(calls).toEqual([]);
    // A compat database reads no shape.
    expect(shapeOf(await run({ compat: true }))).toEqual({
      id: "schema_shape",
      status: "skip",
      code: "compat_database",
      detail:
        "the database holds the Better Auth compatibility tables; the shape of core's tables does not apply",
    });
    expect(calls).toEqual(["compat"]);
    const pass = await run({});
    expect(shapeOf(pass)?.status).toBe("pass");
    expect(pass.warnings).toEqual([]);

    // Each failure code, as the code of the check.
    const withColumn = (t: LiveTable, name: string, change: object): LiveTable => ({
      ...t,
      columns: t.columns.map((c) => (c.name === name ? { ...c, ...change } : c)),
    });
    const fails: [string, LiveShape][] = [
      ["schema_table_missing", drift("ta_api_token", () => null)],
      [
        "schema_column_missing",
        drift("ta_user", (t) => ({ ...t, columns: t.columns.filter((c) => c.name !== "image") })),
      ],
      [
        "schema_column_type",
        drift("ta_session", (t) => withColumn(t, "expires_at", { type: "text" })),
      ],
      ["schema_column_null", drift("ta_user", (t) => withColumn(t, "name", { notNull: true }))],
      ["schema_unique_missing", drift("ta_user", (t) => ({ ...t, unique: [] }))],
    ];
    for (const [code, live] of fails) {
      const r = await run({ live });
      expect(shapeOf(r), code).toMatchObject({ status: "fail", code });
      expect(r.summary.fail).toBe(1);
    }

    // Six failures and four warnings at once: the detail names the first five.
    let many = fresh();
    for (const [name, change] of [
      ["ta_api_token", () => null],
      [
        "ta_session",
        (t: LiveTable) => ({
          ...withColumn(withColumn(t, "expires_at", { type: "text" }), "ip", { notNull: true }),
          indexes: t.indexes.filter((i) => i.name !== "ix_ta_session__user_id"),
        }),
      ],
      [
        "ta_user",
        (t: LiveTable) => ({
          ...t,
          columns: [
            ...t.columns.filter((c) => c.name !== "image"),
            { name: "nickname", type: "text", notNull: false, hasDefault: false },
            { name: "plan", type: "text", notNull: true, hasDefault: false },
          ],
          // Version 15 (plan 12i) adds two unique indexes; the failure drops the one of email only.
          unique: t.unique.filter((u) => u.name !== "ux_ta_user__email"),
        }),
      ],
      ["ta_verification", (t: LiveTable) => ({ ...t, unique: [] })],
    ] as [string, (t: LiveTable) => LiveTable | null][]) {
      many = many.flatMap((t) => {
        if (t.name !== name) return [t];
        const c = change(t);
        return c === null ? [] : [c];
      });
    }
    many = [
      ...many,
      {
        name: "ta_app_note",
        columns: [{ name: "id", type: "text", notNull: true, hasDefault: false }],
        primaryKey: ["id"],
        unique: [],
        indexes: [],
      },
    ];
    const r = await run({ live: many });
    expect(shapeOf(r)).toEqual({
      id: "schema_shape",
      status: "fail",
      code: "schema_table_missing",
      detail:
        "the table ta_api_token is missing; the column expires_at of ta_session has another type than the migrations make; the column ip of ta_session has another NOT NULL rule than the migrations make; the table ta_user has no column image; the table ta_user has no unique index ux_ta_user__email on the columns of the migrations; and 1 more",
    });
    expect(r.warnings).toEqual([
      "schema_index_missing: the table ta_session has no index ix_ta_session__user_id on the columns of the migrations",
      "schema_column_extra: the table ta_user has the column nickname, which the migrations do not make",
      "schema_column_extra_required: the table ta_user has the NOT NULL column plan with no default: each insert of core into ta_user fails",
      "schema_table_extra: the database has the table ta_app_note, which the migrations do not make",
    ]);

    // Warnings alone pass, and the detail counts them.
    const warned = await run({
      live: [...fresh(), ...many.filter((t) => t.name === "ta_app_note")],
    });
    expect(shapeOf(warned)).toEqual({
      id: "schema_shape",
      status: "pass",
      code: null,
      detail:
        "each table of the adapter's migrations has its columns and its keys, with 1 warning(s)",
    });
  });

  it("reads the schema version of D1 with --target d1, through the project's wrangler", async () => {
    // A fake wrangler: `d1 execute --json` answers the rows of each SELECT, as wrangler 4.148.0 prints them.
    const own = readdirSync(adapterD1Dir()).filter((f) => f.endsWith(".sql"));
    const d1 = (version: string | null) => {
      const files: Record<string, string> = {
        "/work/wrangler.jsonc": JSON.stringify({
          d1_databases: [{ binding: "DB", database_name: "cli-d1" }],
        }),
        "/work/node_modules/.bin/wrangler": "",
      };
      for (const f of own) files[`${adapterD1Dir()}/${f}`] = "";
      const io = fakeIo({
        files,
        fetch: deployment(healthy()),
        run: async (_command, args) => {
          const sql = args[args.indexOf("--command") + 1] ?? "";
          const rows = sql.includes("d1_migrations")
            ? own.map((name) => ({ name }))
            : sql.includes("pragma_table_info")
              ? D1_COLUMN_ROWS
              : sql.includes("pragma_index_list")
                ? D1_INDEX_ROWS
                : sql.includes("compat_better_auth") || version === null
                  ? []
                  : [{ value: version }];
          return {
            status: 0,
            stdout: JSON.stringify([{ results: rows, success: true }]),
            stderr: "",
          };
        },
      });
      return io;
    };
    const current = d1(String(SCHEMA_VERSION));
    expect(await main(["check", BASE, "--target", "d1"], current)).toBe(0);
    expect(current.stdout.at(-1)).toBe("checks: 10 run, 9 pass, 0 fail, 1 skip");
    expect(current.stderr).toContain("reading the local D1 database cli-d1");
    expectNoCredential(current);

    const lost = d1(null);
    expect(await main(["check", BASE, "--target", "d1"], lost)).toBe(2);
    expect(lost.stderr.at(-1)).toBe(
      `stopped: ta_meta has no schema_version, but d1_migrations holds ${own.length} applied migration(s); nothing was written`,
    );
  });

  describe("key_agreement", () => {
    /** `authtempo check --json` on a healthy deployment whose TLS probe gives `answer`. */
    async function probed(answer: KeyAgreement | Error, args: string[] = [], base = BASE) {
      const io = fakeIo({
        fetch: deployment(healthy()),
        keyAgreement: async () => {
          if (answer instanceof Error) throw answer;
          return answer;
        },
      });
      const code = await main(["check", base, "--json", ...args], io);
      const report =
        io.stdout.length === 1 ? observe(JSON.parse(io.stdout[0] ?? "") as CheckReport) : null;
      return { code, io, report };
    }
    const negotiated = (protocol: string | null, group: string | null): KeyAgreement => ({
      kind: "negotiated",
      protocol,
      group,
    });
    /** Each answer of the probe that is no pass, with the skip that it gives. */
    const NOT_HYBRID: [string, KeyAgreement, string][] = [
      ["a classical group", negotiated("TLSv1.3", "X25519"), "post_quantum_off"],
      ["TLS 1.2", negotiated("TLSv1.2", "prime256v1"), "post_quantum_off"],
      // The hybrid name with TLS 1.2 cannot occur, and the check does not trust the name alone.
      ["the hybrid name with TLS 1.2", negotiated("TLSv1.2", "X25519MLKEM768"), "post_quantum_off"],
      ["no protocol name", negotiated(null, "X25519MLKEM768"), "post_quantum_off"],
      // The draft group of 2023 (0x6399), which Cloudflare lists as obsolete.
      [
        "the obsolete draft group",
        negotiated("TLSv1.3", "X25519Kyber768Draft00"),
        "post_quantum_off",
      ],
      ["a group with no name", negotiated("TLSv1.3", null), "group_not_named"],
      ["a Node with no ML-KEM", { kind: "no_ml_kem" }, "runtime_no_ml_kem"],
    ];

    it("passes on the hybrid group with TLS 1.3, after one probe of the host and the port of the base URL", async () => {
      const r = await probed(HYBRID, ["--timeout", "3"]);
      expect(r.code).toBe(0);
      expect(result(r.report, "key_agreement")).toEqual({
        id: "key_agreement",
        status: "pass",
        code: null,
        detail: "api.example.com negotiates X25519MLKEM768 with TLSv1.3",
      });
      expect(r.io.probes).toEqual([{ host: "api.example.com", port: 443, timeoutMs: 3000 }]);
    });

    it("skips on each answer that is not the hybrid group with TLS 1.3, and exits 0", async () => {
      for (const [what, answer, code] of NOT_HYBRID) {
        const r = await probed(answer);
        expect(r.code, what).toBe(0);
        expect(result(r.report, "key_agreement"), what).toMatchObject({ status: "skip", code });
        expect(r.report?.summary, what).toEqual({ run: 10, pass: 6, fail: 0, skip: 4 });
      }
    });

    it("names the group of the host in the skip post_quantum_off", async () => {
      const r = await probed(negotiated("TLSv1.3", "X25519"));
      expect(result(r.report, "key_agreement")?.detail).toBe(
        "api.example.com negotiates X25519, not X25519MLKEM768: a later quantum computer opens a recorded session",
      );
    });

    it("fails each of these answers with --strict, with the same code", async () => {
      for (const [what, answer, code] of NOT_HYBRID) {
        const r = await probed(answer, ["--strict"]);
        expect(r.code, what).toBe(1);
        expect(result(r.report, "key_agreement"), what).toMatchObject({ status: "fail", code });
      }
    });

    it("skips with no_tls on an http base of this machine, runs no probe, and keeps the skip with --strict", async () => {
      for (const args of [[], ["--strict"]]) {
        const r = await probed(new Error("no probe runs for http"), args, "http://127.0.0.1:8787");
        expect(result(r.report, "key_agreement")).toMatchObject({ status: "skip", code: "no_tls" });
        expect(r.io.probes).toEqual([]);
      }
    });

    it("skips with no_tls_probe when the caller of runChecks gives no probe, and --strict fails it", async () => {
      const run = (strict: boolean) =>
        runChecks({
          base: BASE,
          basePath: "/auth",
          fetch: deployment(healthy()),
          timeoutMs: 1000,
          schemaVersion: SCHEMA_VERSION,
          strict,
        });
      expect(result(observe(await run(false)), "key_agreement")).toMatchObject({
        status: "skip",
        code: "no_tls_probe",
      });
      expect(result(await run(true), "key_agreement")).toMatchObject({
        status: "fail",
        code: "no_tls_probe",
      });
    });

    it("stops with exit 2 before any request when the TLS handshake gets no answer", async () => {
      const io = fakeIo({
        fetch: deployment(healthy()),
        keyAgreement: async () => {
          throw new HostError("TLS handshake with api.example.com:443: no answer");
        },
      });
      expect(await main(["check", BASE], io)).toBe(2);
      expect(io.stdout).toEqual([]);
      expect(io.stderr.at(-1)).toBe("stopped: TLS handshake with api.example.com:443: no answer");
      expect(io.requests).toEqual([]);
    });
  });

  describe("outbound_key_agreement (plan q1)", () => {
    /** An operator secret of core's form (32 to 512 visible ASCII characters), built at run time. */
    const OPERATOR = `op-${"k".repeat(40)}`;
    const ROUTE = "/auth/operator/outbound";
    const MS = 10_000;
    interface Entry {
      kind: string;
      host: string;
      port: number;
      source: string;
    }
    const entry = (host: string, source: string, kind = "social", port = 443): Entry => ({
      kind,
      host,
      port,
      source,
    });
    const page = (hosts: unknown[], nextCursor: string | null = null) => ({ hosts, nextCursor });
    const GITHUB = entry("github.com", "social.github.tokenUrl");
    const GITHUB_AT = "github.com:443 (social.github.tokenUrl)";
    const BASE_PROBE = { host: "api.example.com", port: 443, timeoutMs: MS };
    const negotiated = (protocol: string | null, group: string | null): KeyAgreement => ({
      kind: "negotiated",
      protocol,
      group,
    });
    const passDetail = (at: string) =>
      `${at} negotiates X25519MLKEM768 with TLSv1.3; the limit: ${OUTBOUND_PROBE_LIMIT}`;
    const line = (status: string, code: string | null, detail: string) => ({
      id: OUTBOUND_CHECK_ID,
      status,
      code,
      detail,
    });
    const NO_HOST =
      "the run has no outbound host to probe: the route lists none, and no --target or --outbound-host names one";
    const TRUNCATED = `the deployment lists more hosts than one run reads, ${OUTBOUND_HOSTS_TOTAL_MAX} hosts in at most ${OUTBOUND_PAGES_MAX} pages: the hosts after them have no line; give each with --outbound-host`;
    const CERTIFICATE =
      "Node does not trust the certificate, or the certificate does not name the host: for a private CA, set NODE_EXTRA_CA_CERTS to its PEM file";
    /** The loopback detail of a database hop on this machine with a remote base (H22 (1)). */
    const tunnelDetail = (at: string) =>
      `${at} is on this machine, but the base URL is not: the database URL points to this machine, as a tunnel or a proxy does, so the database hop of the deployment was not probed; run the check where the database host is reachable by its real name`;

    /** A SQLite file at the schema version of this CLI: with it, the ten checks pass under --strict. */
    let dir: string;
    let file: string;
    beforeAll(async () => {
      dir = mkdtempSync(join(tmpdir(), "authtempo-cli-outbound-"));
      file = join(dir, "app.db");
      const io = fakeIo();
      expect(
        await main(["migrate", "--target", "sqlite", "--file", file], io),
        io.stderr.join("\n"),
      ).toBe(0);
    });
    afterAll(() => {
      rmSync(dir, { recursive: true, force: true });
    });

    /** The files and the fake wrangler of a D1 project at the schema version of this CLI. */
    function d1Project(): {
      files: Record<string, string>;
      run: NonNullable<NonNullable<Parameters<typeof fakeIo>[0]>["run"]>;
    } {
      const own = readdirSync(adapterD1Dir()).filter((f) => f.endsWith(".sql"));
      const files: Record<string, string> = {
        "/work/wrangler.jsonc": JSON.stringify({
          d1_databases: [{ binding: "DB", database_name: "cli-d1" }],
        }),
        "/work/node_modules/.bin/wrangler": "",
      };
      for (const f of own) files[`${adapterD1Dir()}/${f}`] = "";
      return {
        files,
        run: async (_command, args) => {
          const sql = args[args.indexOf("--command") + 1] ?? "";
          const rows = sql.includes("d1_migrations")
            ? own.map((name) => ({ name }))
            : sql.includes("pragma_table_info")
              ? D1_COLUMN_ROWS
              : sql.includes("pragma_index_list")
                ? D1_INDEX_ROWS
                : sql.includes("compat_better_auth")
                  ? []
                  : [{ value: String(SCHEMA_VERSION) }];
          return {
            status: 0,
            stdout: JSON.stringify([{ results: rows, success: true }]),
            stderr: "",
          };
        },
      };
    }

    interface Run {
      code: number;
      io: FakeIo;
      report: (CheckReport & { stopped?: string | null }) | null;
      /** The lines after the ten. */
      lines: CheckResult[];
      /** The cursor of each call of the route, in order; null for the first page. */
      cursors: (string | null)[];
    }

    /**
     * `authtempo check --outbound` against a deployment whose ten checks pass
     * under --strict: the readiness route is on, and `database` names a
     * current database (a SQLite file by default). So the exit code comes
     * from the outbound lines alone. `pages` answers the route for each cursor.
     */
    async function outbound(
      args: string[],
      o: {
        pages?: (cursor: string | null) => unknown;
        keyAgreement?: (target: ProbeTarget) => Promise<KeyAgreement>;
        databaseKeyAgreement?: (target: ProbeTarget) => Promise<DatabaseKeyAgreement>;
        env?: Record<string, string>;
        database?: string[];
        project?: ReturnType<typeof d1Project>;
        json?: boolean;
        base?: string;
        /** The origin that the well-known documents of the fake deployment name. The default is BASE. */
        docsBase?: string;
        stdin?: string;
      } = {},
    ): Promise<Run> {
      const cursors: (string | null)[] = [];
      const routes = readinessOn(healthy());
      if (o.docsBase !== undefined) {
        const named = doc(`${o.docsBase}/auth`, `${o.docsBase}/auth/jwks`);
        routes.set("GET /.well-known/openid-configuration", named);
        routes.set("GET /.well-known/oauth-authorization-server", named);
      }
      const site = deployment(routes);
      const pages = o.pages ?? (() => page([]));
      const io = fakeIo({
        env: { AUTHTEMPO_OPERATOR_SECRET: OPERATOR, ...o.env },
        ...(o.stdin === undefined ? {} : { stdin: o.stdin }),
        fetch: async (url, init) => {
          const u = new URL(url);
          if (u.pathname !== ROUTE) return site(url, init);
          const cursor = u.searchParams.get("cursor");
          cursors.push(cursor);
          const answer = pages(cursor);
          return answer instanceof Response ? answer : Response.json(answer);
        },
        ...(o.keyAgreement ? { keyAgreement: o.keyAgreement } : {}),
        ...(o.databaseKeyAgreement ? { databaseKeyAgreement: o.databaseKeyAgreement } : {}),
        ...(o.project ?? {}),
      });
      const database = o.database ?? ["--target", "sqlite", "--file", file];
      const json = o.json ?? true;
      const code = await main(
        ["check", o.base ?? BASE, ...(json ? ["--json"] : []), "--outbound", ...database, ...args],
        io,
      );
      const report =
        json && io.stdout.length === 1
          ? observe(JSON.parse(io.stdout[0] ?? "") as CheckReport & { stopped?: string | null })
          : null;
      return { code, io, report, lines: report?.checks.slice(CHECK_IDS.length) ?? [], cursors };
    }

    /** The answer of the TLS probe: HYBRID for the base, `answer` for each other host. */
    const outboundAnswer =
      (answer: KeyAgreement | Error | ((host: string) => KeyAgreement | Error)) =>
      async (t: ProbeTarget): Promise<KeyAgreement> => {
        if (t.host === "api.example.com") return HYBRID;
        const a = typeof answer === "function" ? answer(t.host) : answer;
        if (a instanceof Error) throw a;
        return a;
      };

    it("reads no route and adds no line without --outbound", async () => {
      // Review Focus 6: the run of 0.8.0. The other tests of this file hold each line and exit of it.
      const io = fakeIo({
        env: { AUTHTEMPO_OPERATOR_SECRET: OPERATOR },
        fetch: deployment(healthy()),
      });
      expect(await main(["check", BASE, "--json"], io)).toBe(0);
      const report = JSON.parse(io.stdout[0] ?? "") as CheckReport;
      expect(report.checks.map((c) => c.id)).toEqual([...CHECK_IDS]);
      expect(report.summary.run).toBe(10);
      expect(io.requests.map((r) => new URL(r.url).pathname)).not.toContain(ROUTE);
      expectNoCredential(io);
      expect(io.probes).toEqual([BASE_PROBE]);
    });

    it("passes a host with the hybrid group, and states the limit of one probe beside the pass", async () => {
      const r = await outbound([], { pages: () => page([GITHUB]) });
      expect(r.code).toBe(0);
      expect(r.lines).toEqual([line("pass", null, passDetail(GITHUB_AT))]);
      expect(r.lines[0]?.detail.endsWith(OUTBOUND_PROBE_LIMIT)).toBe(true);
      expect(r.report?.summary).toEqual({ run: 11, pass: 11, fail: 0, skip: 0 });
      expect(r.io.probes).toEqual([BASE_PROBE, { host: "github.com", port: 443, timeoutMs: MS }]);
      // The call of the route alone carries the operator secret.
      expect(
        r.io.requests
          .filter((q) => q.headers.has("authorization"))
          .map((q) => [new URL(q.url).pathname, q.headers.get("authorization")]),
      ).toEqual([[ROUTE, `Operator ${OPERATOR}`]]);
      // The human output prints the same detail.
      const human = await outbound([], { pages: () => page([GITHUB]), json: false });
      expect(human.code).toBe(0);
      expect(human.io.stdout).toContain(`pass  outbound_key_agreement: ${passDetail(GITHUB_AT)}`);
      expect(human.io.stdout.at(-1)).toBe("checks: 11 run, 11 pass, 0 fail, 0 skip");
    });

    it("reads each page by its cursor, and probes a host of three pages once", async () => {
      const pages = new Map<string | null, unknown>([
        [null, page([entry("acme.okta.example", "sso.01A.issuer", "sso")], "sso:01A")],
        ["sso:01A", page([entry("acme.okta.example", "sso.01B.issuer", "sso")], "sso:01B")],
        ["sso:01B", page([entry("acme.okta.example", "sso.01C.issuer", "sso")])],
      ]);
      const r = await outbound([], { pages: (c) => pages.get(c) });
      expect(r.cursors).toEqual([null, "sso:01A", "sso:01B"]);
      expect(r.lines).toEqual([
        line("pass", null, passDetail("acme.okta.example:443 (sso.01A.issuer, and 2 more)")),
      ]);
      expect(r.io.probes).toEqual([
        BASE_PROBE,
        { host: "acme.okta.example", port: 443, timeoutMs: MS },
      ]);
    });

    it("skips each answer that is not the hybrid group with TLS 1.3, and --strict fails it", async () => {
      const cases: [KeyAgreement, string, string][] = [
        [
          negotiated("TLSv1.3", "X25519"),
          "post_quantum_off",
          `${GITHUB_AT} negotiates X25519, not X25519MLKEM768: a later quantum computer opens a recorded session of this hop`,
        ],
        [
          negotiated("TLSv1.2", "X25519MLKEM768"),
          "post_quantum_off",
          `${GITHUB_AT} negotiates TLSv1.2; X25519MLKEM768 needs TLSv1.3`,
        ],
        [
          negotiated(null, "X25519MLKEM768"),
          "post_quantum_off",
          `${GITHUB_AT} negotiates an unknown protocol; X25519MLKEM768 needs TLSv1.3`,
        ],
        [
          negotiated("TLSv1.3", null),
          "group_not_named",
          `${GITHUB_AT}: this Node does not name the group of the handshake: use Node 24 or newer`,
        ],
        [
          { kind: "no_ml_kem" },
          "runtime_no_ml_kem",
          `${GITHUB_AT}: this Node cannot offer X25519MLKEM768: use Node 24 or newer`,
        ],
      ];
      for (const [answer, code, detail] of cases) {
        const o = { pages: () => page([GITHUB]), keyAgreement: outboundAnswer(answer) };
        const r = await outbound([], o);
        expect({ code: r.code, lines: r.lines }, code).toEqual({
          code: 0,
          lines: [line("skip", code, detail)],
        });
        const strict = await outbound(["--strict"], o);
        expect({ code: strict.code, lines: strict.lines }, code).toEqual({
          code: 1,
          lines: [line("fail", code, detail)],
        });
      }
    });

    it("judges the database of --target postgres on this machine loopback with no probe, and names the host and the port only", async () => {
      // Review I1 of Task 3: the test server is on this machine, so each form
      // of its host is loopback. The judge test below holds the probe answers
      // of a remote database, and the probe test holds the probe of the command.
      const db = await freshDatabase();
      const role = `cli_out_${testId()}`;
      // A password of the URL, built at run time: no line may print it.
      const password = ["p4ss", "word", "7xq"].join("-");
      try {
        const m = fakeIo({ env: { DATABASE_URL: db.url } });
        expect(await main(["migrate", "--target", "postgres"], m), m.stderr.join("\n")).toBe(0);
        await db.sql.unsafe(`CREATE ROLE ${role} LOGIN PASSWORD '${password}'`);
        await db.sql.unsafe(`GRANT SELECT ON ALL TABLES IN SCHEMA public TO ${role}`);
        const port = Number(new URL(db.url).port);
        const noProbe = async (): Promise<DatabaseKeyAgreement> => {
          throw new Error("no probe of a host of this machine");
        };
        // localhost, and 0.0.0.0: a bind address that an operator can copy into a URL.
        for (const host of ["localhost", "0.0.0.0"]) {
          const url = `postgres://${role}:${password}@${host}:${port}/${db.name}`;
          // H22 (1): with a remote base, the URL points to this machine, as a
          // tunnel or a proxy does. The deployment's own hop was not probed, so
          // --strict fails the skip.
          const tunnel = `${host}:${port} (database) is on this machine, but the base URL is not: the database URL points to this machine, as a tunnel or a proxy does, so the database hop of the deployment was not probed; run the check where the database host is reachable by its real name`;
          for (const json of [true, false]) {
            for (const [args, exit, status] of [
              [["--strict"], 1, "fail"],
              [[], 0, "skip"],
            ] as const) {
              const r = await outbound([...args], {
                env: { DATABASE_URL: url },
                database: ["--target", "postgres"],
                databaseKeyAgreement: noProbe,
                json,
              });
              const want = line(status, "loopback", tunnel);
              expect(r.code, r.io.stderr.join("\n")).toBe(exit);
              if (json) expect(r.lines).toEqual([want]);
              else
                expect(r.io.stdout).toContain(
                  `${status.padEnd(4)}  ${want.id} loopback: ${tunnel}`,
                );
              expect(r.io.probes).toEqual([BASE_PROBE]);
              for (const l of [...r.io.stdout, ...r.io.stderr]) {
                expect(l).not.toContain(password);
                expect(l).not.toContain(role);
              }
            }
          }
          // With a base on this machine too, no network carries the hop: --strict keeps the skip.
          const local = "http://127.0.0.1:8787";
          const r = await outbound(["--strict"], {
            env: { DATABASE_URL: url },
            database: ["--target", "postgres"],
            databaseKeyAgreement: noProbe,
            base: local,
            docsBase: local,
          });
          expect(r.code, JSON.stringify(r.report?.checks)).toBe(0);
          expect(r.lines).toEqual([
            line(
              "skip",
              "loopback",
              `${host}:${port} (database) is on this machine: no network carries the hop`,
            ),
          ]);
          expect(r.io.probes).toEqual([]);
        }
      } finally {
        await db.drop();
        const admin = postgres(ADMIN_URL, { max: 1, onnotice: () => {} });
        try {
          await admin.unsafe(`DROP ROLE IF EXISTS ${role}`);
        } finally {
          await admin.end({ timeout: 5 });
        }
      }
    });

    it("fails a strict run that has no host to probe with no_outbound_host", async () => {
      // A SQLite file is no hop (H13), and the route lists no host.
      const strict = await outbound(["--strict"]);
      expect(strict.code).toBe(1);
      expect(strict.lines).toEqual([line("fail", "no_outbound_host", NO_HOST)]);
      expect(strict.cursors).toEqual([null]);
      const plain = await outbound([]);
      expect(plain.code).toBe(0);
      expect(plain.lines).toEqual([line("skip", "no_outbound_host", NO_HOST)]);
      expect(plain.io.probes).toEqual([BASE_PROBE]);
    });

    it("keeps loopback under --strict, gives no no_outbound_host line for it, and probes no host of this machine", async () => {
      const hosts = ["localhost:4318", "127.0.0.1", "[::1]:8443", "http://localhost:4318"];
      const r = await outbound(["--strict", ...hosts.flatMap((h) => ["--outbound-host", h])]);
      expect(r.code).toBe(0);
      expect(r.lines).toEqual([
        line(
          "skip",
          "loopback",
          "localhost:4318 (--outbound-host) is on this machine: no network carries the hop",
        ),
        line(
          "skip",
          "loopback",
          "127.0.0.1:443 (--outbound-host) is on this machine: no network carries the hop",
        ),
        line(
          "skip",
          "loopback",
          "[::1]:8443 (--outbound-host) is on this machine: no network carries the hop",
        ),
        line(
          "skip",
          "loopback",
          "localhost:4318 (--outbound-host) is on this machine: no network carries the hop",
        ),
      ]);
      expect(r.io.probes).toEqual([BASE_PROBE]);
    });

    it("gives loopback with no probe for each form of this machine, through --outbound-host and a Postgres URL (H20 (1))", async () => {
      const forms: [string, string][] = [
        ["0.0.0.0", "0.0.0.0"],
        ["0", "0.0.0.0"],
        ["[::]", "[::]"],
        ["[::ffff:127.0.0.1]", "[::ffff:7f00:1]"],
        ["127.0.0.2", "127.0.0.2"],
        ["127.1", "127.0.0.1"],
        ["2130706433", "127.0.0.1"],
        ["localhost.", "localhost"],
        ["LOCALHOST", "localhost"],
      ];
      const local = (at: string) => `${at} is on this machine: no network carries the hop`;
      for (const [form, shown] of forms) {
        const r = await outbound(["--strict", "--outbound-host", form]);
        expect({ form, code: r.code, lines: r.lines, probes: r.io.probes }).toEqual({
          form,
          code: 0,
          lines: [line("skip", "loopback", local(`${shown}:443 (--outbound-host)`))],
          probes: [BASE_PROBE],
        });
        // The same host in the connection string of the deployment.
        const target = databaseTargetOf("postgres", `postgres://u:pw@${form}:5432/app`);
        const probed: unknown[] = [];
        const report = observe(
          await runChecks({
            base: BASE,
            basePath: "/auth",
            fetch: deployment(healthy()),
            timeoutMs: 1000,
            schemaVersion: SCHEMA_VERSION,
            keyAgreement: async () => HYBRID,
            strict: true,
            outbound: {
              targets: target === null ? [] : [target],
              truncated: false,
              probe: async (t) => {
                probed.push(t);
                return HYBRID;
              },
            },
          }),
        );
        expect({
          form,
          line: report.checks.at(-1)?.code,
          status: report.checks.at(-1)?.status,
          probed,
        }).toEqual({
          form,
          line: "loopback",
          // H22 (1): the base BASE is remote, so --strict fails a database hop on this machine.
          status: "fail",
          probed: [],
        });
      }
    });

    it("sends a TLS hop to the TLS probe and a database hop to the database probe, with the time limit", async () => {
      const refused: DatabaseKeyAgreement = { kind: "starttls_refused", reason: "refused" };
      const io = fakeIo({ databaseKeyAgreement: async () => refused });
      const probe = outboundProbe(io, 3000);
      const at = (host: string, port: number, hop: OutboundTarget["hop"]): OutboundTarget => ({
        host,
        port,
        hop,
        sources: ["database"],
      });
      expect(await probe(at("db.example.com", 5432, "postgres"))).toEqual(refused);
      expect(await probe(at("db.example.com", 3306, "mysql"))).toEqual(refused);
      expect(await probe(at("github.com", 443, "tls"))).toEqual(HYBRID);
      expect(io.probes).toEqual([
        { host: "db.example.com", port: 5432, timeoutMs: 3000, protocol: "postgres" },
        { host: "db.example.com", port: 3306, timeoutMs: 3000, protocol: "mysql" },
        { host: "github.com", port: 443, timeoutMs: 3000 },
      ]);
      for (const hop of ["plain", "binding"] as const)
        expect(() => probe(at("h.example", 80, hop)), hop).toThrow(`no probe of a ${hop} hop`);
    });

    it("counts each form of this machine as local for an http base too (H20 (1))", async () => {
      // The https check passes an http base on this machine, and --outbound sends the secret to it.
      for (const base of ["http://0.0.0.0:8787", "http://127.0.0.2:8787", "http://[::]:8787"]) {
        const plain = await check([], healthy(), base);
        expect(result(plain.report, "https"), base).toMatchObject({ status: "pass" });
        // The documents of the fake deployment name BASE, so well_known fails: the run exits 1, not 2.
        const r = await outbound([], { base, pages: () => page([GITHUB]) });
        expect({ base, code: r.code, cursors: r.cursors, lines: r.lines }).toEqual({
          base,
          code: 1,
          cursors: [null],
          lines: [line("pass", null, passDetail(GITHUB_AT))],
        });
      }
    });

    it("gives no_tls for an http hop with no probe, and --strict fails it", async () => {
      const args = [
        "--outbound-host",
        "http://collector.example:4318",
        "--outbound-host",
        "http://mail.example",
      ];
      const want = (status: string) => [
        line(
          status,
          "no_tls",
          "collector.example:4318 (--outbound-host) uses http: the hop has no TLS",
        ),
        line(status, "no_tls", "mail.example:80 (--outbound-host) uses http: the hop has no TLS"),
      ];
      const r = await outbound(args);
      expect({ code: r.code, lines: r.lines }).toEqual({ code: 0, lines: want("skip") });
      const strict = await outbound(["--strict", ...args]);
      expect({ code: strict.code, lines: strict.lines }).toEqual({ code: 1, lines: want("fail") });
      expect(strict.io.probes).toEqual([BASE_PROBE]);
    });

    it("gives binding for --target d1 with no probe, and --strict fails it", async () => {
      const detail =
        "cli-d1 (database): a D1 binding runs inside Cloudflare, and no probe from this machine reaches it";
      for (const [args, exit, status] of [
        [[], 0, "skip"],
        [["--strict"], 1, "fail"],
      ] as const) {
        const r = await outbound([...args], { database: ["--target", "d1"], project: d1Project() });
        expect({ code: r.code, lines: r.lines }, r.io.stderr.join("\n")).toEqual({
          code: exit,
          lines: [line(status, "binding", detail)],
        });
        expect(r.io.probes).toEqual([BASE_PROBE]);
      }
    });

    it("gives unreachable_here for a host with no answer or a time limit, and goes on to the next host", async () => {
      const route = page([
        entry("down.example", "social.down.tokenUrl"),
        entry("slow.example", "social.slow.tokenUrl"),
        GITHUB,
      ]);
      const keyAgreement = outboundAnswer((host) =>
        host === "down.example"
          ? new ProbeError("TLS handshake with down.example:443: no answer", "no_answer")
          : host === "slow.example"
            ? new ProbeError("TLS handshake with slow.example:443: no answer in 10 s", "timeout")
            : HYBRID,
      );
      const want = (status: string) => [
        line(
          status,
          "unreachable_here",
          "down.example:443 (social.down.tokenUrl): no answer from this machine: run the check from a machine that reaches the host",
        ),
        line(
          status,
          "unreachable_here",
          "slow.example:443 (social.slow.tokenUrl): no answer in 10 s from this machine: run the check from a machine that reaches the host",
        ),
        line("pass", null, passDetail(GITHUB_AT)),
      ];
      const r = await outbound([], { pages: () => route, keyAgreement });
      expect({ code: r.code, lines: r.lines }).toEqual({ code: 0, lines: want("skip") });
      const strict = await outbound(["--strict"], { pages: () => route, keyAgreement });
      expect({ code: strict.code, lines: strict.lines }).toEqual({ code: 1, lines: want("fail") });
    });

    it("gives certificate_untrusted for a certificate that Node does not trust, names NODE_EXTRA_CA_CERTS, and --strict fails it", async () => {
      const o = {
        pages: () => page([GITHUB]),
        keyAgreement: outboundAnswer(
          new ProbeError("TLS handshake with github.com:443: no answer", "certificate"),
        ),
      };
      const r = await outbound([], o);
      expect({ code: r.code, lines: r.lines }).toEqual({
        code: 0,
        lines: [line("skip", "certificate_untrusted", `${GITHUB_AT}: ${CERTIFICATE}`)],
      });
      expect(r.lines[0]?.detail).toContain("NODE_EXTRA_CA_CERTS");
      const strict = await outbound(["--strict"], o);
      expect(strict.code).toBe(1);
      expect(strict.lines[0]).toMatchObject({ status: "fail", code: "certificate_untrusted" });
    });

    it("reads at most OUTBOUND_PAGES_MAX pages, then gives outbound_truncated, which fails --strict", async () => {
      // Each page holds one host and names a next page: a list of one IdP for many organizations.
      const pages = (c: string | null) => {
        const n = c === null ? 0 : Number(c.slice("sso:".length));
        return page([entry(`h${n}.example`, `sso.${n}.issuer`, "sso")], `sso:${n + 1}`);
      };
      const r = await outbound([], { pages });
      expect(r.code).toBe(0);
      expect(r.cursors).toHaveLength(OUTBOUND_PAGES_MAX);
      expect(r.lines).toHaveLength(OUTBOUND_PAGES_MAX + 1);
      expect(r.lines.at(-1)).toEqual(line("skip", "outbound_truncated", TRUNCATED));
      expect(r.lines.at(-1)?.detail).toContain("--outbound-host");
      const strict = await outbound(["--strict"], { pages });
      expect(strict.code).toBe(1);
      expect(strict.lines.at(-1)).toEqual(line("fail", "outbound_truncated", TRUNCATED));
      expect(strict.report?.summary).toEqual({
        run: 10 + OUTBOUND_PAGES_MAX + 1,
        pass: 10 + OUTBOUND_PAGES_MAX,
        fail: 1,
        skip: 0,
      });
    });

    it("reads at most OUTBOUND_HOSTS_TOTAL_MAX hosts, then gives outbound_truncated", async () => {
      /** Pages of `size` distinct hosts; the last page is `last`, and pages go on after it when `more`. */
      const paged = (size: number, last: number, more: boolean) => (c: string | null) => {
        const n = c === null ? 0 : Number(c.slice("social:".length));
        const hosts = Array.from({ length: size }, (_, i) =>
          entry(`h${n * size + i}.example`, `social.p${n * size + i}.tokenUrl`),
        );
        return page(hosts, n + 1 < last || more ? `social:${n + 1}` : null);
      };
      const full = OUTBOUND_HOSTS_TOTAL_MAX / OUTBOUND_HOSTS_MAX;
      // Exactly the total in full pages, and no page after them: no truncation.
      const exact = await outbound([], { pages: paged(OUTBOUND_HOSTS_MAX, full, false) });
      expect(exact.cursors).toHaveLength(full);
      expect(exact.lines).toHaveLength(OUTBOUND_HOSTS_TOTAL_MAX);
      expect(exact.lines.every((l) => l.status === "pass")).toBe(true);
      // The total, and a page after it: the CLI does not read that page.
      const more = await outbound([], { pages: paged(OUTBOUND_HOSTS_MAX, full, true) });
      expect(more.cursors).toHaveLength(full);
      expect(more.lines).toHaveLength(OUTBOUND_HOSTS_TOTAL_MAX + 1);
      expect(more.lines.at(-1)).toEqual(line("skip", "outbound_truncated", TRUNCATED));
      // Pages of 100 hosts: the eleventh page passes the total, and the CLI keeps the first 1024.
      const over = await outbound([], { pages: paged(100, 11, false) });
      expect(over.cursors).toHaveLength(11);
      expect(over.lines).toHaveLength(OUTBOUND_HOSTS_TOTAL_MAX + 1);
      expect(over.lines.at(-2)?.detail).toMatch(/^h1023\.example:443 /);
      expect(over.lines.at(-1)).toEqual(line("skip", "outbound_truncated", TRUNCATED));
    });

    it("stops with exit 2 and no probe on an answer that is not a host list of this CLI", async () => {
      const big = Array.from({ length: OUTBOUND_HOSTS_MAX + 1 }, (_, i) =>
        entry(`h${i}.example`, `social.p${i}.tokenUrl`),
      );
      const bad: [string, unknown][] = [
        [
          "a kind that is no text",
          page([entry("otlp.example", "otlp.endpoint", 7 as unknown as string)]),
        ],
        ["129 hosts on one page", page(big)],
        // H22 (2): a source holds only the names that core makes.
        ["a source with shell text", page([entry("a.com", 'social.a"$(rm)`.tokenUrl')])],
        ["a source with a slash", page([entry("a.com", "social/a/tokenUrl")])],
        ["an entry with a url", page([{ ...GITHUB, url: "https://github.com/login" }])],
        ["an entry with no source", page([{ kind: "social", host: "github.com", port: 443 }])],
        ["a host with a quote", page([entry("git'hub.com", "social.github.tokenUrl")])],
        ["a host in upper case", page([entry("GitHub.com", "social.github.tokenUrl")])],
        [
          "a host of 254 characters",
          page([
            entry(
              `${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(62)}`,
              "social.x.tokenUrl",
            ),
          ]),
        ],
        ["port 0", page([entry("github.com", "social.github.tokenUrl", "social", 0)])],
        ["port 65536", page([entry("github.com", "social.github.tokenUrl", "social", 65_536)])],
        [
          "a port that is no whole number",
          page([entry("github.com", "social.github.tokenUrl", "social", 443.5)]),
        ],
        ["a source with a space", page([entry("github.com", "social.git hub.tokenUrl")])],
        [
          "a source of 129 characters",
          page([entry("github.com", `client.${"x".repeat(101)}.backchannelLogoutUri`)]),
        ],
        ["a cursor of 129 characters", page([GITHUB], "c".repeat(129))],
        ["an empty cursor", page([GITHUB], "")],
        ["the form before paging", { hosts: [GITHUB], truncated: false }],
        ["no nextCursor", { hosts: [GITHUB] }],
        ["a list", [GITHUB]],
      ];
      for (const [what, answer] of bad) {
        const r = await outbound([], { pages: () => answer });
        expect({ what, code: r.code, stopped: r.report?.stopped, probes: r.io.probes }).toEqual({
          what,
          code: 2,
          stopped: "GET /operator/outbound: the answer is not a host list of this CLI",
          probes: [],
        });
        // The stop text names no value of the page.
        for (const l of [...r.io.stdout, ...r.io.stderr]) expect(l, what).not.toContain("$(rm)");
      }
    });

    it("stops with exit 2 and asks for a newer CLI on a host kind that this CLI does not know (H22 (5))", async () => {
      // A later core can add a kind, such as otlp, that an older CLI does not read.
      const r = await outbound([], {
        pages: () => page([GITHUB, entry("otlp.example", "otlp.endpoint", "otlp")]),
      });
      expect({ code: r.code, stopped: r.report?.stopped, probes: r.io.probes }).toEqual({
        code: 2,
        stopped:
          "GET /operator/outbound: the answer lists a host kind that this CLI does not know: upgrade the CLI to the version of core",
        probes: [],
      });
    });

    it("exports the outbound names of runChecks from the public entry (H22 (4))", () => {
      expect(entryPoint.OUTBOUND_CHECK_ID).toBe("outbound_key_agreement");
      expect([...entryPoint.OUTBOUND_STRICT_KEEPS]).toEqual(["loopback"]);
      expect(entryPoint.OUTBOUND_PROBE_LIMIT).toBe(OUTBOUND_PROBE_LIMIT);
      // The types: a target and a database answer, as a caller of runChecks names them.
      const target: PublicOutboundTarget = {
        host: "h.example",
        port: 443,
        hop: "tls",
        sources: ["x"],
      };
      const answer: PublicDatabaseKeyAgreement = { kind: "starttls_refused", reason: "refused" };
      const input: NonNullable<entryPoint.CheckInput["outbound"]> = {
        targets: [target],
        truncated: false,
        probe: async () => answer,
      };
      expect(input.targets).toHaveLength(1);
    });

    it("stops with exit 2 and no probe when the route is off, refuses the secret, or gives no answer", async () => {
      const answers: [Response | (() => never), string][] = [
        [
          Response.json({ error: "not_found" }, { status: 404 }),
          "GET /operator/outbound answered 404: the operator routes are off, or the core of the deployment has no outbound host list: set operator.secretHash, or update core",
        ],
        [
          Response.json({ error: "unauthorized" }, { status: 401 }),
          "GET /operator/outbound answered 401: the deployment refused the operator secret",
        ],
        [
          Response.json({ error: "rate_limited" }, { status: 429 }),
          "GET /operator/outbound answered 429: the operator routes allow 120 calls per IP per hour; wait, then run it again",
        ],
        [
          () => {
            throw new TypeError("fetch failed");
          },
          "GET /operator/outbound: no answer",
        ],
        // H20 (5): a stop names no URL, also for an answer that operatorCall does not know.
        [
          new Response("<html>", { headers: { "content-type": "text/html" } }),
          "GET /operator/outbound answered 200: no operator answer",
        ],
        [
          new Response("error", { status: 500 }),
          "GET /operator/outbound answered 500: no operator answer",
        ],
        [
          Response.json({ error: "forbidden" }, { status: 403 }),
          "GET /operator/outbound answered 403: no operator answer",
        ],
      ];
      for (const [answer, stopped] of answers) {
        for (const json of [true, false]) {
          const r = await outbound([], {
            pages: () => (answer instanceof Response ? answer.clone() : answer()),
            json,
          });
          expect({
            code: r.code,
            stopped: json ? r.report?.stopped : r.io.stderr.at(-1),
            probes: r.io.probes,
          }).toEqual({ code: 2, stopped: json ? stopped : `stopped: ${stopped}`, probes: [] });
          for (const l of [...r.io.stdout, ...r.io.stderr])
            if (!l.startsWith("reading ")) expect(l).not.toContain("://");
        }
      }
    });

    it("refuses two flags that each read standard input (H20 (6))", async () => {
      const usage = "only one flag can read standard input (-): give a file path to the others";
      const pairs = [
        ["--url-file", "-", "--token-file", "-"],
        ["--auth-token-file", "-", "--token-file", "-"],
      ];
      for (const pair of pairs) {
        const r = await outbound(pair, { database: ["--target", "sqlite"] });
        expect({ pair, code: r.code, stderr: r.io.stderr[0], requests: r.io.requests }).toEqual({
          pair,
          code: 2,
          stderr: usage,
          requests: [],
        });
      }
      // Without --outbound, --url-file and --auth-token-file of a libSQL URL are a pair too.
      const io = fakeIo({ stdin: "libsql://db.example.com\n" });
      expect(
        await main(
          ["check", BASE, "--target", "sqlite", "--url-file", "-", "--auth-token-file", "-"],
          io,
        ),
      ).toBe(2);
      expect(io.stderr[0]).toBe(usage);
      // One flag that reads standard input still works.
      const one = await outbound(["--token-file", "-"], {
        stdin: `${OPERATOR}\n`,
        env: { AUTHTEMPO_OPERATOR_SECRET: "" },
        pages: () => page([GITHUB]),
      });
      expect(one.code).toBe(0);
      expect(one.lines).toEqual([line("pass", null, passDetail(GITHUB_AT))]);
    });

    it("reads the operator secret by --token-env or --token-file, and stops before any request without one", async () => {
      const none = await outbound([], { env: { AUTHTEMPO_OPERATOR_SECRET: "" } });
      expect(none.code).toBe(2);
      expect(none.io.requests).toEqual([]);
      expect(none.io.stderr[0]).toBe(
        "set AUTHTEMPO_OPERATOR_SECRET to the operator secret, or give --token-env or --token-file",
      );
      const named = await outbound(["--token-env", "MY_OPERATOR"], {
        env: { AUTHTEMPO_OPERATOR_SECRET: "", MY_OPERATOR: OPERATOR },
        pages: () => page([GITHUB]),
      });
      expect(named.code).toBe(0);
      expect(named.lines).toEqual([line("pass", null, passDetail(GITHUB_AT))]);
    });

    it("refuses an http base off this machine with --outbound before any request", async () => {
      const r = await outbound([], { base: "http://api.example.com" });
      expect(r.code).toBe(2);
      expect(r.io.stderr[0]).toBe(
        "http://api.example.com must use https: http is for this machine only: localhost, 127.0.0.0/8, 0.0.0.0, ::1, ::, and their IPv4-mapped forms",
      );
      expect(r.io.requests).toEqual([]);
    });

    it("stops a remote MySQL URL with no TLS by the transport rule, before any outbound line (H21 (4))", async () => {
      // The schema reads run before the outbound lines, and the MySQL seam
      // refuses a remote URL with no verified TLS. So no line can pass such a hop.
      const r = await outbound([], {
        env: { DATABASE_URL: `mysql://u:${["pw", "9z"].join("-")}@db.example.com/app` },
        database: ["--target", "mysql"],
        pages: () => page([GITHUB]),
      });
      expect({
        code: r.code,
        stopped: r.report?.stopped,
        lines: r.lines,
        probes: r.io.probes,
      }).toEqual({
        code: 2,
        stopped:
          'db.example.com/app is not a loopback host, and the URL asks for no TLS with certificate and host name checks; add ?ssl={"rejectUnauthorized":true,"verifyIdentity":true}',
        lines: [],
        probes: [BASE_PROBE],
      });
    });

    it("gives tls_optional for a MySQL URL with no TLS value, with the TLS value of mysql2 as the advice (H21 (4))", async () => {
      const target = databaseTargetOf("mysql", "mysql://u:pw@db.example.com/app");
      const report = observe(
        await runChecks({
          base: BASE,
          basePath: "/auth",
          fetch: deployment(healthy()),
          timeoutMs: 1000,
          schemaVersion: SCHEMA_VERSION,
          keyAgreement: async () => HYBRID,
          strict: true,
          outbound: {
            targets: target === null ? [] : [target],
            truncated: false,
            probe: async () => HYBRID,
          },
        }),
      );
      expect(report.checks.at(-1)).toEqual(
        line(
          "fail",
          "tls_optional",
          'db.example.com:3306 (database): the server chooses X25519MLKEM768 with TLSv1.3, but the connection string does not require TLS (no ssl): the app can still connect with no TLS; set ssl={"rejectUnauthorized":true,"verifyIdentity":true} in the URL, or the TLS option of the app\'s own client',
        ),
      );
    });

    it("keeps a numeric host with a trailing dot off the local list, and probes it (H21 (2))", async () => {
      for (const host of ["127.0.0.1.", "127.1.", "0.", "2130706433."]) {
        const target = databaseTargetOf(
          "postgres",
          `postgres://u:pw@${host}:5432/app?sslmode=require`,
        );
        const probed: unknown[] = [];
        const report = observe(
          await runChecks({
            base: BASE,
            basePath: "/auth",
            fetch: deployment(healthy()),
            timeoutMs: 1000,
            schemaVersion: SCHEMA_VERSION,
            keyAgreement: async () => HYBRID,
            outbound: {
              targets: target === null ? [] : [target],
              truncated: false,
              probe: async (t) => {
                probed.push(t.host);
                return HYBRID;
              },
            },
          }),
        );
        expect({ host, status: report.checks.at(-1)?.status, probed }).toEqual({
          host,
          status: "pass",
          probed: [host],
        });
      }
    });

    it("refuses the outbound flags without --outbound, and each --outbound-host that is not a host and a port", async () => {
      for (const flag of [
        ["--outbound-host", "h.example"],
        ["--token-env", "X"],
        ["--token-file", "x"],
      ]) {
        const io = fakeIo({ fetch: deployment(healthy()) });
        expect(await main(["check", BASE, ...flag], io)).toBe(2);
        expect(io.stderr[0]).toBe(`${flag[0]} needs --outbound`);
        expect(io.requests).toEqual([]);
      }
      const usage =
        "--outbound-host takes host[:port], https://host[:port], or http://host[:port], with a port from 1 to 65535";
      for (const value of [
        "a b",
        "h:0",
        "h:65536",
        "https://h/p",
        "h/p",
        "h?x=1",
        "https://u:pw@h",
        "ftp://h",
        "a_b.example",
        "-h.example",
        "h\u0007.example",
        "",
      ]) {
        // The = form: parseArgs takes a value that starts with a dash only so.
        const r = await outbound([`--outbound-host=${value}`]);
        expect({ value, code: r.code, stderr: r.io.stderr[0], requests: r.io.requests }).toEqual({
          value,
          code: 2,
          stderr: usage,
          requests: [],
        });
      }
    });

    it("reads each form of --outbound-host", () => {
      const forms: [string, OutboundTarget][] = [
        ["h.example", { host: "h.example", port: 443, hop: "tls", sources: ["--outbound-host"] }],
        [
          "H.Example:8443",
          { host: "h.example", port: 8443, hop: "tls", sources: ["--outbound-host"] },
        ],
        ["h.example.", { host: "h.example", port: 443, hop: "tls", sources: ["--outbound-host"] }],
        [
          "https://h.example",
          { host: "h.example", port: 443, hop: "tls", sources: ["--outbound-host"] },
        ],
        [
          "https://h.example:444/",
          { host: "h.example", port: 444, hop: "tls", sources: ["--outbound-host"] },
        ],
        [
          "http://h.example",
          { host: "h.example", port: 80, hop: "plain", sources: ["--outbound-host"] },
        ],
        [
          "http://h.example:443",
          { host: "h.example", port: 443, hop: "plain", sources: ["--outbound-host"] },
        ],
        [
          "[2001:db8::1]:444",
          { host: "2001:db8::1", port: 444, hop: "tls", sources: ["--outbound-host"] },
        ],
        [
          "203.0.113.9",
          { host: "203.0.113.9", port: 443, hop: "tls", sources: ["--outbound-host"] },
        ],
      ];
      for (const [value, want] of forms) expect(parseOutboundHost(value), value).toEqual(want);
    });

    it("reads the database hop from --target and the connection string, with no part of the URL but the host and the port", () => {
      const pw = ["p4ss", "word", "7xq"].join("-");
      const db = (
        host: string,
        port: number,
        hop: OutboundTarget["hop"],
        more: Partial<OutboundTarget> = {},
      ): OutboundTarget => ({ host, port, hop, sources: ["database"], ...more });
      const required = "?sslmode=require";
      const optional = (setting: string) => ({ urlTls: { rule: "optional" as const, setting } });
      const off = (setting: string) => ({ urlTls: { rule: "off" as const, setting } });
      const cases: [Parameters<typeof databaseTargetOf>, OutboundTarget | null][] = [
        [
          ["postgres", `postgres://u:${pw}@DB.example.com/app${required}`],
          db("db.example.com", 5432, "postgres"),
        ],
        [
          ["postgres", `postgresql://u:${pw}@db.example.com:6543/app${required}`],
          db("db.example.com", 6543, "postgres"),
        ],
        [
          ["postgres", `postgres://u:${pw}@[2001:db8::5]:6432/app${required}`],
          db("2001:db8::5", 6432, "postgres"),
        ],
        // H20 (2): the TLS rule of the URL, as postgres.js 3.4.9 reads it.
        [
          ["postgres", `postgres://u:${pw}@db.example.com/app`],
          db("db.example.com", 5432, "postgres", optional("no sslmode")),
        ],
        [
          ["postgres", `postgres://u:${pw}@db.example.com/app?sslmode=prefer`],
          db("db.example.com", 5432, "postgres", optional("sslmode=prefer")),
        ],
        [
          ["postgres", `postgres://u:${pw}@db.example.com/app?sslmode=allow`],
          db("db.example.com", 5432, "postgres", optional("sslmode=allow")),
        ],
        [
          ["postgres", `postgres://u:${pw}@db.example.com/app?sslmode=disable`],
          db("db.example.com", 5432, "postgres", off("sslmode=disable")),
        ],
        [
          ["postgres", `postgres://u:${pw}@db.example.com/app?ssl=false`],
          db("db.example.com", 5432, "postgres", off("ssl=false")),
        ],
        // postgres.js reads the last value of a key, and sslmode before ssl.
        [
          ["postgres", `postgres://u:${pw}@db.example.com/app?sslmode=require&sslmode=disable`],
          db("db.example.com", 5432, "postgres", off("sslmode=disable")),
        ],
        [
          ["postgres", `postgres://u:${pw}@db.example.com/app?ssl=false&sslmode=verify-full`],
          db("db.example.com", 5432, "postgres"),
        ],
        [
          ["postgres", `postgres://u:${pw}@db.example.com/app?sslmode=verify-ca`],
          db("db.example.com", 5432, "postgres"),
        ],
        [
          ["postgres", `postgres://u:${pw}@db.example.com/app?sslrootcert=system`],
          db("db.example.com", 5432, "postgres"),
        ],
        // H21 (3): sslrootcert=system turns TLS on in postgres.js, whatever sslmode says.
        [
          ["postgres", `postgres://u:${pw}@db.example.com/app?sslmode=disable&sslrootcert=system`],
          db("db.example.com", 5432, "postgres"),
        ],
        [
          ["postgres", `postgres://u:${pw}@db.example.com/app?sslmode=prefer&sslrootcert=system`],
          db("db.example.com", 5432, "postgres"),
        ],
        // H21 (1): an empty value is no value, and the last value wins, also when it is empty.
        [
          ["postgres", `postgres://u:${pw}@db.example.com/app?sslmode=`],
          db("db.example.com", 5432, "postgres", optional("no sslmode")),
        ],
        [
          ["postgres", `postgres://u:${pw}@db.example.com/app?ssl=`],
          db("db.example.com", 5432, "postgres", optional("no sslmode")),
        ],
        [
          ["postgres", `postgres://u:${pw}@db.example.com/app?sslmode=require&sslmode=`],
          db("db.example.com", 5432, "postgres", optional("no sslmode")),
        ],
        [
          ["postgres", `postgres://u:${pw}@db.example.com/app?sslmode=&ssl=require`],
          db("db.example.com", 5432, "postgres"),
        ],
        // H20 (3): PGHOST and PGPORT only for a URL with no host or no port, and the line names them.
        [
          ["postgres", `postgres:///app${required}`, { PGHOST: "db.example.com", PGPORT: "6000" }],
          db("db.example.com", 6000, "postgres", { sources: ["database from PGHOST and PGPORT"] }),
        ],
        [
          ["postgres", `postgres://u@db.example.com/app${required}`, { PGPORT: "6543" }],
          db("db.example.com", 6543, "postgres", { sources: ["database from PGPORT"] }),
        ],
        [
          [
            "postgres",
            `postgres://u@db.example.com:5433/app${required}`,
            { PGHOST: "o.example", PGPORT: "6543" },
          ],
          db("db.example.com", 5433, "postgres"),
        ],
        [["postgres", `postgres:///app${required}`], db("localhost", 5432, "postgres")],
        [
          ["postgres", `postgres:///app${required}`, { PGHOST: "/var/run/postgresql" }],
          db("/var/run/postgresql", 5432, "postgres", { sources: ["database from PGHOST"] }),
        ],
        // H21 (4): mysql2 has TLS off by default, so a URL with no TLS parameter is optional.
        [
          ["mysql", `mysql://u:${pw}@db.example.com/app`],
          db("db.example.com", 3306, "mysql", optional("no ssl")),
        ],
        [
          ["mysql", `mysql://u:${pw}@db.example.com:3307/app?ssl=`],
          db("db.example.com", 3307, "mysql", optional("no ssl")),
        ],
        [
          ["mysql", `mysql://u:${pw}@db.example.com/app?ssl={"rejectUnauthorized":true}`],
          db("db.example.com", 3306, "mysql"),
        ],
        [
          ["mysql", `mysql://u:${pw}@db.example.com/app?ssl-mode=REQUIRED`],
          db("db.example.com", 3306, "mysql"),
        ],
        [
          ["mysql", `mysql://u:${pw}@db.example.com/app?ssl-mode=DISABLED`],
          db("db.example.com", 3306, "mysql", off("ssl-mode=DISABLED")),
        ],
        [
          ["mysql", `mysql://u:${pw}@db.example.com/app?ssl=false`],
          db("db.example.com", 3306, "mysql", off("ssl=false")),
        ],
        [["sqlite", null], null],
        [["sqlite", "libsql://db.example.turso.io"], db("db.example.turso.io", 443, "tls")],
        [["sqlite", "https://db.example.com:8443"], db("db.example.com", 8443, "tls")],
        [["sqlite", "wss://db.example.com"], db("db.example.com", 443, "tls")],
        [["sqlite", "http://db.example.com:8080"], db("db.example.com", 8080, "plain")],
        [["sqlite", "ws://db.example.com"], db("db.example.com", 80, "plain")],
        [["d1", "cli-d1"], { host: "cli-d1", port: 0, hop: "binding", sources: ["database"] }],
      ];
      for (const [args, want] of cases)
        expect(databaseTargetOf(...args), String(args[1])).toEqual(want);
      // H20 (4): a port of 0 is a usage error too.
      for (const [target, url] of [
        ["postgres", `postgres://u:${pw}@h1.example,h2.example/app`],
        ["postgres", `postgres://u:${pw}@h:99999/app`],
        ["postgres", `postgres://u:${pw}@h:0/app`],
        ["mysql", `mysql://u:${pw}@h:0/app`],
        ["sqlite", "libsql://h.example:0"],
      ] as const) {
        let error: unknown;
        try {
          databaseTargetOf(target, url);
        } catch (e) {
          error = e;
        }
        expect(error, url).toBeInstanceOf(UsageError);
        expect((error as Error).message).not.toContain(pw);
      }
    });

    it("merges one host, port, and hop of each source into one target, in first-seen order", () => {
      const t = (host: string, port: number, hop: OutboundTarget["hop"], ...sources: string[]) => ({
        host,
        port,
        hop,
        sources,
      });
      expect(
        mergeTargets([
          t("a.example", 443, "tls", "social.a.tokenUrl"),
          t("b.example", 443, "tls", "sso.1.issuer"),
          t("a.example", 443, "tls", "--outbound-host"),
          t("a.example", 8443, "tls", "client.2.jwksUri"),
          t("a.example", 443, "plain", "--outbound-host"),
          t("b.example", 443, "tls", "sso.1.issuer"),
        ]),
      ).toEqual([
        t("a.example", 443, "tls", "social.a.tokenUrl", "--outbound-host"),
        t("b.example", 443, "tls", "sso.1.issuer"),
        t("a.example", 8443, "tls", "client.2.jwksUri"),
        t("a.example", 443, "plain", "--outbound-host"),
      ]);
    });

    it("reads a page of 128 entries at each bound under the body cap", async () => {
      // H16: an entry at the bounds has 440 bytes, and a full page with a cursor of 128 characters has 56,603.
      const host = (i: number) =>
        `${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(58)}${String(i).padStart(3, "0")}`;
      const source = `client.${"x".repeat(100)}.backchannelLogoutUri`;
      const full = page(
        Array.from({ length: OUTBOUND_HOSTS_MAX }, (_, i) =>
          entry(host(i), source, "client_logout", 65_535),
        ),
        "c".repeat(128),
      );
      expect(host(0)).toHaveLength(253);
      expect(source).toHaveLength(128);
      expect(JSON.stringify(full.hosts[0])).toHaveLength(440);
      expect(JSON.stringify(full)).toHaveLength(56_603);
      expect(JSON.stringify(full).length).toBeLessThan(BODY_CAP_BYTES);
      const parsed = routeTargetsOf(full);
      expect(typeof parsed === "object" && parsed !== null ? parsed.targets : parsed).toHaveLength(
        OUTBOUND_HOSTS_MAX,
      );
      const r = await outbound([], { pages: (c) => (c === null ? full : page([])) });
      expect(r.cursors).toEqual([null, "c".repeat(128)]);
      expect(r.lines).toHaveLength(OUTBOUND_HOSTS_MAX);
      expect(r.lines.every((l) => l.status === "pass")).toBe(true);
    });

    it("prints the database, then the route, then the flags, each line with the four members", async () => {
      const r = await outbound(
        ["--outbound-host", "api.resend.com", "--outbound-host", "github.com"],
        {
          database: ["--target", "d1"],
          project: d1Project(),
          pages: () => page([GITHUB]),
        },
      );
      expect(r.lines.map((l) => [l.status, l.code, l.detail.split(" ")[0]])).toEqual([
        ["skip", "binding", "cli-d1"],
        ["pass", null, "github.com:443"],
        ["pass", null, "api.resend.com:443"],
      ]);
      expect(r.lines[1]?.detail).toBe(
        passDetail("github.com:443 (social.github.tokenUrl, and 1 more)"),
      );
      for (const l of r.report?.checks ?? [])
        expect(Object.keys(l)).toEqual(["id", "status", "code", "detail"]);
      expect(Object.keys(r.report ?? {}).sort()).toEqual(Object.keys(CHECK_JSON_KEYS).sort());
    });

    it("judges the TLS rule of the database URL: no_tls with no probe when it turns TLS off, tls_optional when it does not require TLS (H20 (2))", async () => {
      const pg = (urlTls: OutboundTarget["urlTls"], host = "db.example.com"): OutboundTarget => ({
        host,
        port: 5432,
        hop: "postgres",
        sources: ["database"],
        ...(urlTls ? { urlTls } : {}),
      });
      const at = "db.example.com:5432 (database)";
      const optional = (group: string, setting: string) =>
        `${at}: the server chooses ${group} with TLSv1.3, but the connection string does not require TLS (${setting}): the app can still connect with no TLS; set sslmode=require or verify-full in the URL, or the TLS option of the app's own client`;
      const cases: [OutboundTarget, DatabaseKeyAgreement, string, string, string, number][] = [
        [
          pg({ rule: "off", setting: "sslmode=disable" }),
          HYBRID,
          "skip",
          "no_tls",
          `${at}: the connection string turns TLS off (sslmode=disable): the app connects with no TLS`,
          0,
        ],
        [
          pg({ rule: "off", setting: "ssl-mode=DISABLED" }),
          HYBRID,
          "skip",
          "no_tls",
          `${at}: the connection string turns TLS off (ssl-mode=DISABLED): the app connects with no TLS`,
          0,
        ],
        [
          pg({ rule: "optional", setting: "no sslmode" }),
          HYBRID,
          "skip",
          "tls_optional",
          optional("X25519MLKEM768", "no sslmode"),
          1,
        ],
        [
          pg({ rule: "optional", setting: "sslmode=prefer" }),
          negotiated("TLSv1.3", "X25519"),
          "skip",
          "tls_optional",
          optional("X25519", "sslmode=prefer"),
          1,
        ],
        [
          pg({ rule: "optional", setting: "no sslmode" }),
          { kind: "starttls_refused", reason: "refused" },
          "fail",
          "starttls_refused",
          `${at}: the database refuses TLS: the hop has no TLS`,
          1,
        ],
        [
          pg({ rule: "off", setting: "sslmode=disable" }, "127.0.0.2"),
          HYBRID,
          "skip",
          "loopback",
          tunnelDetail("127.0.0.2:5432 (database)"),
          0,
        ],
      ];
      for (const [target, answer, status, code, detail, probes] of cases) {
        for (const strict of [false, true]) {
          const probed: OutboundTarget[] = [];
          const r = observe(
            await runChecks({
              base: BASE,
              basePath: "/auth",
              fetch: deployment(healthy()),
              timeoutMs: 1000,
              schemaVersion: SCHEMA_VERSION,
              keyAgreement: async () => HYBRID,
              strict,
              outbound: {
                targets: [target],
                truncated: false,
                probe: async (t) => {
                  probed.push(t);
                  return answer;
                },
              },
            }),
          );
          // H22 (1): BASE is remote, so no skip of a database hop stays a skip under --strict.
          const kept = status !== "skip" || !strict;
          expect({ detail, strict, line: r.checks.at(-1), probed: probed.length }).toEqual({
            detail,
            strict,
            line: line(kept ? status : "fail", code, detail),
            probed: probes,
          });
        }
      }
    });

    it("judges each answer of a database probe, and fails each of its skips under --strict with a remote base", async () => {
      const where = (t: OutboundTarget) => `${t.host}:${t.port} (database)`;
      const pg: OutboundTarget = {
        host: "db.example.com",
        port: 5432,
        hop: "postgres",
        sources: ["database"],
      };
      const my: OutboundTarget = { ...pg, port: 3306, hop: "mysql" };
      const socket: OutboundTarget = { ...pg, host: "/var/run/postgresql" };
      const cases: [OutboundTarget, DatabaseKeyAgreement | Error, string, string | null, string][] =
        [
          [
            pg,
            { kind: "starttls_refused", reason: "refused" },
            "fail",
            "starttls_refused",
            `${where(pg)}: the database refuses TLS: the hop has no TLS`,
          ],
          [
            my,
            { kind: "starttls_refused", reason: "cleartext_after_answer" },
            "fail",
            "starttls_refused",
            `${where(my)}: the database sent bytes with its TLS answer, before the handshake: a client must refuse them (CVE-2021-23222)`,
          ],
          [
            my,
            new ProbeError("TLS handshake with db.example.com:3306: no answer", "certificate"),
            "skip",
            "certificate_untrusted",
            `${where(my)}: ${CERTIFICATE}`,
          ],
          [pg, HYBRID, "pass", null, passDetail(where(pg))],
          [
            socket,
            new Error("no probe of a socket"),
            "skip",
            "loopback",
            tunnelDetail(where(socket)),
          ],
        ];
      for (const [target, answer, status, code, detail] of cases) {
        const probed: OutboundTarget[] = [];
        const run = (strict: boolean) =>
          runChecks({
            base: BASE,
            basePath: "/auth",
            fetch: deployment(healthy()),
            timeoutMs: 1000,
            schemaVersion: SCHEMA_VERSION,
            keyAgreement: async () => HYBRID,
            strict,
            outbound: {
              targets: [target],
              truncated: false,
              probe: async (t) => {
                probed.push(t);
                if (answer instanceof Error) throw answer;
                return answer;
              },
            },
          }).then(observe);
        const r = await run(false);
        expect(r.checks.slice(CHECK_IDS.length), detail).toEqual([line(status, code, detail)]);
        const s = await run(true);
        // H22 (1): BASE is remote, so the socket of a database on this machine fails --strict too.
        expect(s.checks.at(-1)?.status, detail).toBe(status === "skip" ? "fail" : status);
        expect(probed, detail).toEqual(code === "loopback" ? [] : [target, target]);
      }
      // A probe fault that is no HostError is a fault of the CLI: the run stops.
      await expect(
        runChecks({
          base: BASE,
          basePath: "/auth",
          fetch: deployment(healthy()),
          timeoutMs: 1000,
          schemaVersion: SCHEMA_VERSION,
          keyAgreement: async () => HYBRID,
          outbound: {
            targets: [pg],
            truncated: false,
            probe: async () => {
              throw new Error("OpenSSL takes no key agreement group");
            },
          },
        }),
      ).rejects.toThrow("OpenSSL takes no key agreement group");
    });
  });

  afterAll(() => {
    // A code that no test reached is a check that can report what no test proves.
    expect([...seen].sort()).toEqual([...ALL_CHECK_CODES].sort());
  });
});

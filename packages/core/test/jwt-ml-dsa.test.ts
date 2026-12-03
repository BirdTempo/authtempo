import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import type { AuthConfig, JwtMintConfig } from "../src/config.js";
import { createAuth } from "../src/create-auth.js";
import { verifyLocal } from "../src/engine/jwt.js";
import { createSession } from "../src/engine/sessions.js";
import type { AuthEvent } from "../src/observe/port.js";
import {
  decodeJws,
  type JwsAlg,
  ML_DSA_44_PKCS8_BYTES,
  openPrivateKeyBytes,
  RETIRED_KEY_MS,
  sealPrivateKey,
  TOKEN_MAX,
} from "../src/primitives/jwk.js";
import { APP_ORIGIN, BASE_URL, get, makeAuth, recordCredential } from "./helpers.js";
import { requireMlDsa } from "./support/ml-dsa.js";

/**
 * The mint engine with ML-DSA-44 (plan 17a Task 2). No test compares two
 * signatures: Web Crypto signs ML-DSA with fresh random bytes.
 */

const SECRET = "0123456789abcdef0123456789abcdef";

/** One database, clock, and limiter, with one signed-in user. */
async function world() {
  const base = makeAuth();
  const user = await base.seedUser("ada@example.com");
  const { token, session } = await createSession(base.config, {
    userId: user.id,
    ip: null,
    userAgent: null,
    proved: true,
  });
  recordCredential(token);

  /** An app on this database. A second call is the same app after a change of its config. */
  function app(jwtMint: JwtMintConfig, over: Partial<AuthConfig> = {}) {
    const auth = createAuth({
      baseURL: BASE_URL,
      secret: SECRET,
      trustedOrigins: [APP_ORIGIN],
      storage: base.storage,
      mail: { send: async () => {} },
      clock: base.clock,
      limiter: base.config.limiter,
      jwtMint,
      ...over,
    });
    const { jwt } = auth.api;
    if (!jwt) throw new Error("jwtMint is off");
    return {
      auth,
      jwt,
      route: () => auth.handle(get("/auth/token", { cookie: `__Host-tempo_session=${token}` })),
      /** The token of `GET /token`. */
      async mint() {
        const res = await this.route();
        expect(res.status).toBe(200);
        return ((await res.json()) as { token: string }).token;
      },
    };
  }

  /** The same app with a recorder of its `jwt.*` events. */
  function observed(jwtMint: JwtMintConfig) {
    const events: AuthEvent[] = [];
    const a = app(jwtMint, { observe: { sink: { write: (b) => void events.push(...b) } } });
    return {
      ...a,
      async events(name: string) {
        await a.auth.observe.flush();
        return events.filter((e) => e.name === name);
      },
    };
  }

  const rows = () => base.storage.findMany("jwk", []);
  return { ...base, user, session, app, observed, rows };
}

const headerOf = (token: string) => decodeJws(token)?.header;
const kidOf = (token: string) => headerOf(token)?.kid ?? "";

async function only<T>(rows: Promise<T[]>): Promise<T> {
  const [row, ...more] = await rows;
  if (!row || more.length > 0) throw new Error("not exactly one row");
  return row;
}

beforeAll(requireMlDsa);
afterEach(() => {
  vi.restoreAllMocks();
});

describe("the mint engine with ML-DSA-44 (plan 17a)", () => {
  it("mints: GET /token answers an ML-DSA-44 token, and one AKP row holds its key", async () => {
    const w = await world();
    expect(await w.rows()).toEqual([]);
    const token = await w.app({ alg: "ML-DSA-44" }).mint();
    const row = await only(w.rows());
    expect(headerOf(token)).toEqual({ alg: "ML-DSA-44", kid: row.id, typ: "JWT" });
    expect(row).toMatchObject({ slot: "signing", retiredAt: null });
    expect(row.publicJwk.kty).toBe("AKP");
  });

  it("serves the key set: one key with the five public members", async () => {
    const w = await world();
    const a = w.app({ alg: "ML-DSA-44" });
    const token = await a.mint();
    const res = await a.auth.handle(get("/auth/jwks"));
    expect(res.status).toBe(200);
    const { keys } = (await res.json()) as { keys: Record<string, unknown>[] };
    expect(keys).toEqual([
      {
        kty: "AKP",
        alg: "ML-DSA-44",
        pub: expect.stringMatching(/^[A-Za-z0-9_-]{1750}$/),
        kid: kidOf(token),
        use: "sig",
      },
    ]);
  });

  it("verifies its own token and answers the claims", async () => {
    const w = await world();
    const a = w.app({ alg: "ML-DSA-44" });
    const iat = Math.floor(w.clock.now().getTime() / 1000);
    expect(await a.jwt.verify(await a.mint())).toEqual({
      iss: `${BASE_URL}/auth`,
      sub: w.user.id,
      aud: BASE_URL,
      iat,
      exp: iat + 900,
      sid: w.session.id,
      email: "ada@example.com",
      email_verified: true,
      name: null,
      org: null,
    });
  });

  it("seals 54 bytes", async () => {
    const w = await world();
    await w.app({ alg: "ML-DSA-44" }).mint();
    const row = await only(w.rows());
    const opened = await openPrivateKeyBytes(SECRET, row.id, row.privateKey);
    expect(opened?.length).toBe(54);
    expect(ML_DSA_44_PKCS8_BYTES).toBe(54);
  });

  const changes: [from: JwsAlg, to: JwsAlg, kty: string][] = [
    ["EdDSA", "ML-DSA-44", "AKP"],
    ["ML-DSA-44", "EdDSA", "OKP"],
  ];
  it.each(changes)("changes from %s to %s at the next mint", async (from, to, kty) => {
    const w = await world();
    const old = await w.app({ alg: from }).mint();
    expect(headerOf(old)?.alg).toBe(from);

    w.clock.advance(1000);
    const changedAt = w.clock.now();
    const a = w.observed({ alg: to });
    const next = await a.mint();
    expect(headerOf(next)?.alg).toBe(to);
    expect(await a.events("jwt.key_retire")).toMatchObject([{ kid: kidOf(old), why: "alg" }]);

    const rows = await w.rows();
    expect(rows).toHaveLength(2);
    expect(rows.find((r) => r.id === kidOf(next))).toMatchObject({
      slot: "signing",
      retiredAt: null,
      publicJwk: { kty, alg: to },
    });
    expect(rows.find((r) => r.id === kidOf(old))).toMatchObject({
      slot: null,
      retiredAt: changedAt,
    });

    // A token of the old key, at the new app. Its `exp` is 15 minutes, so the
    // checks after the clock moves read the signature alone.
    expect((await a.jwt.verify(old))?.sub).toBe(w.user.id);
    w.clock.advance(RETIRED_KEY_MS - 1);
    expect(await verifyLocal(w.config, old)).not.toBeNull();
    w.clock.advance(1);
    expect(await verifyLocal(w.config, old)).toBeNull();
    expect(await verifyLocal(w.config, next)).not.toBeNull();
  });

  it("refuses large claims: 8192 characters mint, and 8193 answer 500 with no token", async () => {
    const log = vi.spyOn(console, "error").mockImplementation(() => {});
    const w = await world();
    let pad = "";
    const a = w.app({ alg: "ML-DSA-44", claims: () => ({ pad }) });
    // The first token tells how many bytes the payload has with an empty claim.
    const [head = "", body = "", sig = ""] = (await a.mint()).split(".");
    const empty = Math.floor((body.length * 3) / 4);
    /** A claim that makes a token of `chars` characters. One byte more or less is another length here. */
    const padFor = (chars: number) => {
      const bodyChars = chars - head.length - sig.length - 2;
      return "PRIVATE-CLAIM".padEnd(Math.floor((bodyChars * 3) / 4) - empty, "x");
    };

    pad = padFor(TOKEN_MAX);
    const longest = await a.mint();
    expect(longest.length).toBe(8192);
    expect((await a.jwt.verify(longest))?.pad).toBe(pad);
    expect(log).not.toHaveBeenCalled();

    pad = padFor(TOKEN_MAX + 1);
    const res = await a.route();
    expect(res.status).toBe(500);
    expect(await res.json()).toEqual({ error: "internal" });
    const line = JSON.stringify(log.mock.calls);
    expect(line).toContain("authtempo: unhandled error");
    expect(line).not.toContain("PRIVATE-CLAIM");
    expect(line).not.toContain("ada@example.com");
    expect(log).toHaveBeenCalledTimes(1);
    // The error that the engine throws names the two numbers and no claim.
    await expect(a.jwt.mint({ userId: w.user.id, sessionId: w.session.id })).rejects.toThrow(
      /^authtempo: the token has 8193 characters, and the cap is 8192$/,
    );
  });

  it("refuses a damaged key of 55 bytes: it signs nothing, it retires, and a new key signs", async () => {
    const w = await world();
    const a = w.observed({ alg: "ML-DSA-44" });
    const old = await a.mint();
    const row = await only(w.rows());
    const bytes = await openPrivateKeyBytes(SECRET, row.id, row.privateKey);
    if (!bytes) throw new Error("the stored key did not open");
    // The damaged row of the case table: the seal is good, and one byte is too many.
    await w.storage.update("jwk", [{ field: "id", op: "eq", value: row.id }], {
      privateKey: await sealPrivateKey(SECRET, row.id, new Uint8Array([...bytes, 0])),
    });

    const importKey = vi.spyOn(crypto.subtle, "importKey");
    const sign = vi.spyOn(crypto.subtle, "sign");
    const next = await a.mint();
    // One private key was imported, the new one, and one signature was made.
    const lengths = importKey.mock.calls
      .filter(([format]) => (format as string) === "pkcs8")
      .map(([, data]) => (data as unknown as Uint8Array).length);
    expect(lengths).toEqual([54]);
    expect(sign.mock.calls.filter(([alg]) => (alg as Algorithm).name === "ML-DSA-44")).toHaveLength(
      1,
    );

    expect(kidOf(next)).not.toBe(row.id);
    expect((await a.jwt.verify(next))?.sub).toBe(w.user.id);
    expect(await a.events("jwt.key_unopened")).toMatchObject([{ kid: row.id }]);
    expect(await a.events("jwt.key_retire")).toMatchObject([{ kid: row.id, why: "unopened" }]);
    const rows = await w.rows();
    expect(rows).toHaveLength(2);
    expect(rows.find((r) => r.id === row.id)).toMatchObject({
      slot: null,
      retiredAt: w.clock.now(),
    });
    // Its public half is whole, so its old token still verifies.
    expect((await a.jwt.verify(old))?.sub).toBe(w.user.id);
  });
});

import {
  type AkpPublicJwk,
  decodeJws,
  ML_DSA_44_PUBLIC_BYTES,
  SIGNING_KEY_SET_MAX_BYTES,
} from "@authtempo/core/credentials";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
// Core's own key generator, from its source: the public API exports no generator.
import { toBase64Url } from "../../core/src/primitives/crypto.js";
import { newId } from "../../core/src/primitives/ids.js";
import { generateSigningKey } from "../../core/src/primitives/jwk.js";
import { requireMlDsa } from "../../core/test/support/ml-dsa.js";
import { createVerifier } from "../src/index.js";
import { INTROSPECT_MAX_BYTES, introspectActive } from "../src/introspect.js";
import { createKeyCache } from "../src/jwks.js";
import {
  claimsOf,
  FILES,
  ISSUER,
  makeServer,
  ownKey,
  sessionJwt,
  signedIn,
  withBearer,
} from "./harness.js";

/** ML-DSA-44 in the verifier (plan 17a Task 3, RFC 9964). */

beforeAll(requireMlDsa);
afterEach(() => {
  vi.restoreAllMocks();
});

/** A core instance that signs with ML-DSA-44, and one of its session JWTs. The provider is off (decision D2). */
async function mlDsaApp() {
  const server = makeServer({ jwtMint: { alg: "ML-DSA-44", audience: [FILES] }, oauth: false });
  const s = await signedIn(server);
  const jwt = await sessionJwt(server, s.sessionToken);
  const verifier = () =>
    createVerifier({ issuer: ISSUER, audience: FILES, fetch: server.fetch, clock: server.clock });
  const set = (await (await server.auth.handle(new Request(`${ISSUER}/jwks`))).json()) as {
    keys: AkpPublicJwk[];
  };
  const key = set.keys[0];
  if (!key) throw new Error("the key set is empty");
  return { server, userId: s.user.id, jwt, key, verifier };
}

/** A verifier of `app` that reads the key set `keys`. */
const verifierOf = (app: Awaited<ReturnType<typeof mlDsaApp>>, keys: unknown[]) =>
  createVerifier({
    issuer: ISSUER,
    audience: FILES,
    clock: app.server.clock,
    fetch: async () => Response.json({ keys }),
  });

const akpKey = async (kid: string): Promise<AkpPublicJwk> => {
  const { publicJwk } = await generateSigningKey("ML-DSA-44", kid);
  if (publicJwk.kty !== "AKP") throw new Error(`the generator made a key of ${publicJwk.kty}`);
  return publicJwk;
};

/** The key cache of the verifier over one fixed body. */
const cacheOf = (body: string) =>
  createKeyCache({
    url: `${ISSUER}/jwks`,
    fetch: async () => new Response(body, { status: 200 }),
    now: () => 0,
  });

const bytesOf = (text: string) => new TextEncoder().encode(text).length;

describe("ML-DSA-44 in the verifier (plan 17a)", () => {
  it("verifies a token of a core app that signs with ML-DSA-44", async () => {
    const app = await mlDsaApp();
    const header = decodeJws(app.jwt)?.header;
    if (!header) throw new Error("the token did not decode");
    expect(header.alg).toBe("ML-DSA-44");
    const before = app.server.count("/auth/jwks");
    const v = app.verifier();
    const r = await v.verifyRequest(withBearer(`${FILES}/doc`, app.jwt));
    expect(r).toMatchObject({
      ok: true,
      value: { kind: "session-jwt", userId: app.userId, email: "ada@example.com" },
    });
    expect(app.server.count("/auth/jwks") - before).toBe(1);
    // A signature under another key of the same kid answers null.
    const other = JSON.stringify({ keys: [await akpKey(header.kid)] });
    const wrong = createVerifier({
      issuer: ISSUER,
      audience: FILES,
      clock: app.server.clock,
      fetch: async () => new Response(other),
    });
    expect(await wrong.verifyRequest(withBearer(`${FILES}/doc`, app.jwt))).toEqual({
      ok: true,
      value: null,
    });
  });

  it("rebuilds a fetched AKP key with its five members only", async () => {
    const key = await akpKey("k1");
    const cache = cacheOf(JSON.stringify({ keys: [{ ...key, x5c: ["AAAA"] }] }));
    const r = await cache.key("k1");
    if (!r.ok || r.value === null) throw new Error("the key set read kept no key");
    expect(Object.keys(r.value).sort()).toEqual(["alg", "kid", "kty", "pub", "use"]);
    expect(r.value).toEqual(key);
  });

  it("holds the largest set: 101 AKP keys", async () => {
    const keys = await Promise.all(
      Array.from({ length: 101 }, () => akpKey(newId(new Date("2026-12-04T00:00:00.000Z")))),
    );
    const body = JSON.stringify({ keys });
    console.info(`101 ML-DSA-44 keys of generateSigningKey: ${bytesOf(body)} bytes`);
    expect(bytesOf(body)).toBe(185_648);
    expect(bytesOf(body)).toBeLessThan(SIGNING_KEY_SET_MAX_BYTES);
    const cache = cacheOf(body);
    for (const key of keys) expect(await cache.key(key.kid)).toEqual({ ok: true, value: key });
  });

  it("refuses a key set body of one byte more than the limit", async () => {
    const key = await akpKey("k1");
    // JSON ignores the spaces at the end, so the limit is the only cause of the refusal.
    const sized = (bytes: number) => JSON.stringify({ keys: [key] }).padEnd(bytes, " ");
    const atLimit = sized(SIGNING_KEY_SET_MAX_BYTES);
    expect(bytesOf(atLimit)).toBe(262_144);
    expect(await cacheOf(atLimit).key("k1")).toEqual({ ok: true, value: key });
    expect(await cacheOf(sized(SIGNING_KEY_SET_MAX_BYTES + 1)).key("k1")).toEqual({
      ok: false,
      code: "unexpected",
      status: 200,
    });
  });

  it("answers null, with no throw, on a runtime without ML-DSA", async () => {
    const app = await mlDsaApp();
    const request = () => withBearer(`${FILES}/doc`, app.jwt);
    // The set holds an EdDSA key too, as after a change of `jwtMint.alg`.
    const ed = await ownKey("ed");
    const edToken = await ed.sign({ typ: "JWT" }, claimsOf(app.jwt));
    const verifier = () => verifierOf(app, [app.key, ...ed.keySet.keys]);
    // The same token verifies with ML-DSA: the missing algorithm is the cause of the refusal.
    const good = await verifier().verifyRequest(request());
    expect(good.ok && good.value?.kind).toBe("session-jwt");
    const real = crypto.subtle.importKey.bind(crypto.subtle) as (...a: unknown[]) => unknown;
    let refused = 0;
    vi.spyOn(crypto.subtle, "importKey").mockImplementation((async (...args: unknown[]) => {
      if ((args[2] as Algorithm).name !== "ML-DSA-44") return real(...args);
      refused++;
      throw new DOMException("Unrecognized algorithm name", "NotSupportedError");
    }) as never);
    const v = verifier();
    expect(await v.verifyRequest(request())).toEqual({ ok: true, value: null });
    expect(refused).toBe(1);
    // The EdDSA key of the same set still works.
    const other = await v.verifyRequest(withBearer(`${FILES}/doc`, edToken));
    expect(other.ok && other.value?.kind).toBe("session-jwt");
  });

  it.each(["AKP", "OKP"])("takes the first of two keys with one kid: %s first", async (first) => {
    const app = await mlDsaApp();
    const ed = await ownKey(app.key.kid);
    const edToken = await ed.sign({ typ: "JWT" }, claimsOf(app.jwt));
    const keys = [app.key, ...ed.keySet.keys];
    const v = verifierOf(app, first === "AKP" ? keys : keys.reverse());
    const [winner, loser] = first === "AKP" ? [app.jwt, edToken] : [edToken, app.jwt];
    const r = await v.verifyRequest(withBearer(`${FILES}/doc`, winner));
    expect(r.ok && r.value?.kind).toBe("session-jwt");
    expect(await v.verifyRequest(withBearer(`${FILES}/doc`, loser))).toEqual({
      ok: true,
      value: null,
    });
  });

  it("drops an AKP key of ML-DSA-65, and keeps the other keys", async () => {
    const good = await akpKey("good");
    const { publicJwk: ed } = await generateSigningKey("EdDSA", "ed");
    const bad = (kid: string, bytes: number) => ({
      ...good,
      kid,
      alg: "ML-DSA-65",
      pub: toBase64Url(crypto.getRandomValues(new Uint8Array(bytes))),
    });
    // 1952 bytes is the true length of ML-DSA-65. The other length is the one that ML-DSA-44 takes.
    const keys = [bad("b1", 1952), bad("b2", ML_DSA_44_PUBLIC_BYTES), good, ed];
    const cache = cacheOf(JSON.stringify({ keys }));
    expect(await cache.key("b1")).toEqual({ ok: true, value: null });
    expect(await cache.key("b2")).toEqual({ ok: true, value: null });
    expect(await cache.key("good")).toEqual({ ok: true, value: good });
    expect(await cache.key("ed")).toEqual({ ok: true, value: ed });
  });
});

describe("the introspection limit stays (plan 17a, decision D5)", () => {
  it("refuses an introspection answer of 65,537 bytes", async () => {
    const answer = (bytes: number) =>
      introspectActive(
        async () => new Response('{"active":true}'.padEnd(bytes, " "), { status: 200 }),
        `${ISSUER}/oauth/introspect`,
        { clientId: "c", clientSecret: "s" },
        "token",
      );
    expect(INTROSPECT_MAX_BYTES).toBe(65_536);
    expect(await answer(65_536)).toEqual({ ok: true, value: true });
    expect(await answer(65_537)).toEqual({ ok: false, code: "unexpected", status: 200 });
  });
});

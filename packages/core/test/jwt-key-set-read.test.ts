import { beforeAll, describe, expect, it } from "vitest";
import type { JwtMintConfig } from "../src/config.js";
import { createAuth } from "../src/create-auth.js";
import { verifyLocal } from "../src/engine/jwt.js";
import { createSession } from "../src/engine/sessions.js";
import type { AuthEvent } from "../src/observe/port.js";
import { decodeJws, type JwsAlg, RETIRED_KEY_MS } from "../src/primitives/jwk.js";
import { APP_ORIGIN, BASE_URL, get, makeAuth, recordCredential } from "./helpers.js";
import { requireMlDsa } from "./support/ml-dsa.js";

/** A read of the key set never retires a key. Only a signature, a rotation, or a key that does not open does. */

const SECRET = "0123456789abcdef0123456789abcdef";

/** One database and clock, with one signed-in user. Each `app` is one version of the app on it. */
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
  const events: AuthEvent[] = [];

  function app(alg: JwsAlg, more: JwtMintConfig = {}) {
    const auth = createAuth({
      baseURL: BASE_URL,
      secret: SECRET,
      trustedOrigins: [APP_ORIGIN],
      storage: base.storage,
      mail: { send: async () => {} },
      clock: base.clock,
      limiter: base.config.limiter,
      jwtMint: { alg, ...more },
      observe: { sink: { write: (b) => void events.push(...b) } },
    });
    const { jwt } = auth.api;
    if (!jwt) throw new Error("jwtMint is off");
    return {
      auth,
      jwt,
      /** The token of `GET /token`. */
      async mint() {
        const res = await auth.handle(
          get("/auth/token", { cookie: `__Host-tempo_session=${token}` }),
        );
        expect(res.status).toBe(200);
        return ((await res.json()) as { token: string }).token;
      },
      /** The `kid` and `alg` of each key of `GET /jwks`, in order. */
      async read() {
        const res = await auth.handle(get("/auth/jwks"));
        expect(res.status).toBe(200);
        const { keys } = (await res.json()) as { keys: { kid: string; alg: string }[] };
        return keys.map((k) => [k.kid, k.alg]);
      },
      /** The `kid` and `why` of each `jwt.key_retire` event of the world. */
      async retires() {
        await auth.observe.flush();
        return events.filter((e) => e.name === "jwt.key_retire").map((e) => [e.kid, e.why]);
      },
    };
  }
  return { ...base, user, session, app, rows: () => base.storage.findMany("jwk", []) };
}

const kidOf = (token: string) => decodeJws(token)?.header.kid ?? "";

/**
 * The two writes of a newer core that signs with an alg this core does not
 * know: the old key retires, and the new key takes the slot.
 */
async function newerCoreSigns(w: Awaited<ReturnType<typeof world>>) {
  const now = w.clock.now();
  await w.storage.update("jwk", [{ field: "slot", op: "eq", value: "signing" }], {
    slot: null,
    retiredAt: now,
    updatedAt: now,
  });
  await w.storage.create("jwk", {
    id: "newer",
    publicJwk: { kty: "AKP", alg: "ML-DSA-65", pub: "AAAA", kid: "newer", use: "sig" },
    privateKey: "sealed",
    slot: "signing",
    retiredAt: null,
    createdAt: now,
    updatedAt: now,
    secretVersion: 1,
  });
}

beforeAll(requireMlDsa);

describe("a read of the key set", () => {
  const changes: [from: JwsAlg, to: JwsAlg][] = [
    ["EdDSA", "ES256"],
    ["EdDSA", "ML-DSA-44"],
    ["ML-DSA-44", "EdDSA"],
  ];
  it.each(changes)(
    "keeps the %s key after a change to %s, until the first signature",
    async (from, to) => {
      const w = await world();
      const old = await w.app(from).mint();
      const before = await w.rows();

      const next = w.app(to);
      for (let hour = 0; hour < 48; hour++) {
        w.clock.advance(3_600_000);
        expect(await next.read()).toEqual([[kidOf(old), from]]);
      }
      expect(await w.rows()).toEqual(before);
      expect(await next.retires()).toEqual([]);

      const signedAt = w.clock.now();
      // The session lives 30 days, so the cookie of the world still mints.
      const fresh = await next.mint();
      expect(decodeJws(fresh)?.header.alg).toBe(to);
      expect(await next.retires()).toEqual([[kidOf(old), "alg"]]);
      expect((await w.rows()).find((r) => r.id === kidOf(old))).toMatchObject({
        slot: null,
        retiredAt: signedAt,
      });
      const both = [
        [kidOf(fresh), to],
        [kidOf(old), from],
      ];
      expect(await next.read()).toEqual(both);

      // The 24 hours start at the signature. The `exp` of the old token is past, so this reads its signature alone.
      w.clock.advance(RETIRED_KEY_MS - 1);
      expect(await verifyLocal(w.config, old)).not.toBeNull();
      expect(await next.read()).toEqual(both);
      w.clock.advance(1);
      expect(await verifyLocal(w.config, old)).toBeNull();
      expect(await next.read()).toEqual([[kidOf(fresh), to]]);
    },
  );

  it("keeps the key of a live token listed while two versions with two algs serve 110 reads each", async () => {
    const w = await world();
    const a = w.app("EdDSA");
    const b = w.app("ES256");
    const live = await a.mint();
    const before = await w.rows();
    for (let i = 0; i < 110; i++) {
      for (const version of [a, b]) {
        // The route and `api.jwt.jwks` in turn.
        const kids =
          i % 2 === 0
            ? (await version.read()).map(([kid]) => kid)
            : (await version.jwt.jwks()).keys.map((k) => k.kid);
        expect(kids).toEqual([kidOf(live)]);
      }
    }
    expect(await w.rows()).toEqual(before);
    expect(await a.retires()).toEqual([]);
    expect(await b.retires()).toEqual([]);
    for (const version of [a, b]) expect((await version.jwt.verify(live))?.sub).toBe(w.user.id);
  });

  it("makes the first key on an empty table, with its own alg, and the first signature uses it", async () => {
    const w = await world();
    expect(await w.rows()).toEqual([]);
    const a = w.app("ES256");
    const [[kid, alg] = []] = await a.read();
    expect(alg).toBe("ES256");
    expect((await w.rows()).map((r) => [r.id, r.slot])).toEqual([[kid, "signing"]]);
    expect(kidOf(await a.mint())).toBe(kid);
    expect(await w.rows()).toHaveLength(1);
    expect(await a.retires()).toEqual([]);
  });

  it("leaves one key, in both sets, when two versions with two algs read an empty table at once", async () => {
    const w = await world();
    const a = w.app("EdDSA");
    const b = w.app("ES256");
    const [first, second] = await Promise.all([a.read(), b.read()]);
    const rows = await w.rows();
    expect(rows).toHaveLength(1);
    expect(first).toEqual([[rows[0]?.id, rows[0]?.publicJwk.alg]]);
    expect(second).toEqual(first);
    expect(await a.retires()).toEqual([]);
    expect(await b.retires()).toEqual([]);
  });

  it("changes nothing of a signature: two versions with two algs still retire the key of each other", async () => {
    const w = await world();
    const a = w.app("EdDSA");
    const b = w.app("ES256");
    const tokens: string[] = [];
    for (const version of [a, b, a]) {
      w.clock.advance(1000);
      tokens.push(await version.mint());
      await a.read();
      await b.read();
    }
    const [one = "", two = "", three = ""] = tokens.map(kidOf);
    expect(new Set([one, two, three]).size).toBe(3);
    expect(await b.read()).toEqual([
      [three, "EdDSA"],
      [two, "ES256"],
      [one, "EdDSA"],
    ]);
    await b.auth.observe.flush();
    expect(await a.retires()).toEqual([
      [one, "alg"],
      [two, "alg"],
    ]);
  });

  it("lists the retired keys alone, and changes nothing, for a signing key of an unknown alg", async () => {
    const w = await world();
    const a = w.app("EdDSA");
    const old = await a.mint();
    await newerCoreSigns(w);
    const before = await w.rows();
    expect(await a.read()).toEqual([[kidOf(old), "EdDSA"]]);
    expect((await a.jwt.jwks()).keys.map((k) => k.kid)).toEqual([kidOf(old)]);
    expect((await a.jwt.verify(old))?.sub).toBe(w.user.id);

    // Past 24 hours no retired key is left, and the set is an empty list.
    w.clock.advance(RETIRED_KEY_MS);
    expect(await a.read()).toEqual([]);
    expect(await w.rows()).toEqual(before);
    expect(await a.retires()).toEqual([]);

    // A signature of this version still retires the unknown key, as before.
    const next = await a.mint();
    expect(await a.retires()).toEqual([["newer", "alg"]]);
    expect(await a.read()).toEqual([
      [kidOf(next), "EdDSA"],
      ["newer", "ML-DSA-65"],
    ]);
  });
});

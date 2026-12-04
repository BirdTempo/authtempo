import { describe, expect, it } from "vitest";
import { createVerifier, FAILED_READ_PAUSE_MS, UNKNOWN_KID_EVERY_MS } from "../src/index.js";
import { FILES, ISSUER, makeServer, sessionJwt, signedIn, withBearer } from "./harness.js";

async function setup() {
  const server = makeServer();
  const s = await signedIn(server);
  const v = createVerifier({
    issuer: ISSUER,
    audience: FILES,
    fetch: server.fetch,
    clock: server.clock,
  });
  const jwt = () => sessionJwt(server, s.sessionToken);
  const rotate = async () => {
    const r = await server.auth.api.jwt?.rotate();
    if (!r) throw new Error("jwtMint is off");
  };
  return { server, v, jwt, rotate };
}

describe("the key cache (plan 11d)", () => {
  it("keeps the key set for the max-age of its answer, then reads it again", async () => {
    const { server, v, jwt } = await setup();
    const token = await jwt();
    await v.verifyRequest(withBearer(FILES, token));
    server.clock.advance(299_000);
    await v.verifyRequest(withBearer(FILES, token));
    expect(server.count("/auth/jwks")).toBe(1);
    server.clock.advance(1_000);
    await v.verifyRequest(withBearer(FILES, token));
    expect(server.count("/auth/jwks")).toBe(2);
  });

  it("reads the key set again once at an unknown kid, then not for 30 seconds (Review Focus 1)", async () => {
    const { server, v, jwt, rotate } = await setup();
    await v.verifyRequest(withBearer(FILES, await jwt()));
    server.clock.advance(60_000);
    await rotate();
    const second = await jwt();
    expect((await v.verifyRequest(withBearer(FILES, second))).ok).toBe(true);
    const r = await v.verifyRequest(withBearer(FILES, second));
    expect(r.ok && r.value?.kind).toBe("session-jwt");
    expect(server.count("/auth/jwks")).toBe(2);
    await rotate();
    const third = await jwt();
    expect(await v.verifyRequest(withBearer(FILES, third))).toEqual({ ok: true, value: null });
    expect(server.count("/auth/jwks")).toBe(2);
    server.clock.advance(UNKNOWN_KID_EVERY_MS);
    const late = await v.verifyRequest(withBearer(FILES, third));
    expect(late.ok && late.value?.kind).toBe("session-jwt");
    expect(server.count("/auth/jwks")).toBe(3);
  });

  it("verifies a token of a retired key while core lists the key, inside its 24 hours", async () => {
    const { server, v, jwt, rotate } = await setup();
    const old = await jwt();
    await rotate();
    server.clock.advance(301_000);
    const r = await v.verifyRequest(withBearer(FILES, old));
    expect(r.ok && r.value?.kind).toBe("session-jwt");
    // After 24 hours core's set lacks the key; the token expired long before.
    server.clock.advance(86_400_000);
    expect(await v.verifyRequest(withBearer(FILES, old))).toEqual({ ok: true, value: null });
    const keys = (await (await server.auth.handle(new Request(`${ISSUER}/jwks`))).json()) as {
      keys: { kid: string }[];
    };
    expect(keys.keys).toHaveLength(1);
  });

  it.each([
    ["at once", 60_000],
    ["after 30 seconds, when it just read the set", 0],
  ])(
    "meets the new kid after a change of jwtMint.alg, and keeps the old token: %s",
    async (_, quiet) => {
      const { server, v, jwt } = await setup();
      const old = await jwt();
      const kindOf = async (token: string) => {
        const r = await v.verifyRequest(withBearer(FILES, token));
        return r.ok ? (r.value?.kind ?? null) : r.code;
      };
      const kids = async () => {
        const res = await server.fetch(`${ISSUER}/jwks`);
        return ((await res.json()) as { keys: { kid: string }[] }).keys.map((k) => k.kid);
      };
      const [oldKid] = await kids();

      // The app starts again with ES256, on the same database. Only reads come for a while.
      const next = makeServer({
        storage: server.storage,
        clock: server.clock,
        jwtMint: { alg: "ES256", audience: [FILES] },
      });
      server.serve(next.auth);
      expect(await kindOf(old)).toBe("session-jwt");
      server.clock.advance(quiet);
      expect(await kids()).toEqual([oldKid]);

      // The first signature. The verifier still holds the set of one key, and reads it again for the new kid.
      const s = await signedIn(next);
      const fresh = await sessionJwt(next, s.sessionToken);
      const reads = server.count("/auth/jwks");
      if (quiet === 0) {
        // The verifier read the set less than 30 seconds ago, so it does not read again yet.
        server.clock.advance(UNKNOWN_KID_EVERY_MS - 1);
        expect(await kindOf(fresh)).toBeNull();
        expect(server.count("/auth/jwks")).toBe(reads);
        server.clock.advance(1);
      }
      expect(await kindOf(fresh)).toBe("session-jwt");
      expect(server.count("/auth/jwks")).toBe(reads + 1);
      expect(await kindOf(old)).toBe("session-jwt");
      const after = await kids();
      expect(after).toHaveLength(2);
      expect(after[1]).toBe(oldKid);
    },
  );

  it.each([
    ["drops only a listed key of an alg that it does not know", {}, ["newer", "old"]],
    ["reads no key with a private member from core", { priv: "AAAA" }, ["old"]],
  ])("%s", async (_, more, listed) => {
    const { server, v, jwt } = await setup();
    const old = await jwt();
    // The two writes of a newer core that signs with another alg.
    const now = server.clock.now();
    await server.storage.update("jwk", [{ field: "slot", op: "eq", value: "signing" }], {
      slot: null,
      retiredAt: now,
      updatedAt: now,
    });
    await server.storage.create("jwk", {
      id: "newer",
      publicJwk: { kty: "AKP", alg: "ML-DSA-65", pub: "AAAA", kid: "newer", use: "sig", ...more },
      privateKey: "sealed",
      slot: "signing",
      retiredAt: null,
      createdAt: now,
      updatedAt: now,
      secretVersion: 1,
    });
    const r = await v.verifyRequest(withBearer(FILES, old));
    expect(r.ok && r.value?.kind).toBe("session-jwt");
    const res = await server.fetch(`${ISSUER}/jwks`);
    const { keys } = (await res.json()) as { keys: { kid: string }[] };
    expect(keys.map((k) => (k.kid === "newer" ? "newer" : "old"))).toEqual(listed);
    expect(
      await server.storage.findOne("jwk", [{ field: "id", op: "eq", value: "newer" }]),
    ).toMatchObject({ slot: "signing", retiredAt: null });
    // With no key that it can use, the verifier answers "no". That is not an outage.
    server.clock.advance(86_400_000);
    expect(await v.verifyRequest(withBearer(FILES, old))).toEqual({ ok: true, value: null });
  });

  it("answers network, not null, when the key set does not answer (Review Focus 2)", async () => {
    const { server, v, jwt } = await setup();
    const token = await jwt();
    server.outage("/jwks");
    expect(await v.verifyRequest(withBearer(FILES, token))).toEqual({
      ok: false,
      code: "network",
      status: 0,
    });
    server.outage(null);
    // The cache answers the failure for 5 s after it with no read (Task 9 review L1).
    server.clock.advance(FAILED_READ_PAUSE_MS);
    expect((await v.verifyRequest(withBearer(FILES, token))).ok).toBe(true);
  });

  it("answers unexpected for a key set that is not JSON, with the status", async () => {
    const server = makeServer();
    const s = await signedIn(server);
    const token = await sessionJwt(server, s.sessionToken);
    const v = createVerifier({
      issuer: ISSUER,
      audience: FILES,
      clock: server.clock,
      fetch: (async () => new Response("<html>", { status: 502 })) as typeof fetch,
    });
    expect(await v.verifyRequest(withBearer(FILES, token))).toEqual({
      ok: false,
      code: "unexpected",
      status: 502,
    });
  });

  it("reads the key set once for a burst of verifies at the start", async () => {
    const { server, v, jwt } = await setup();
    const token = await jwt();
    await Promise.all(Array.from({ length: 10 }, () => v.verifyRequest(withBearer(FILES, token))));
    expect(server.count("/auth/jwks")).toBe(1);
  });
});

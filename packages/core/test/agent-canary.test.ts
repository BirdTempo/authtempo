import { describe, expect, it } from "vitest";
import type { AuthConfig } from "../src/config.js";
import { mintCanary } from "../src/engine/agent-canary.js";
import { issuerOf, publicKeySet, signToken, verifyLocal } from "../src/engine/jwt.js";
import { API_TOKEN_RE } from "../src/engine/tokens.js";
import { sha256Hex } from "../src/primitives/crypto.js";
import { decodeJws } from "../src/primitives/jwk.js";
import { AGENT_CANARIES_MAX, type CanaryShape } from "../src/schema.js";
import { ended, grantOf, grantWorld, type World } from "./agent-use-world.js";
import { recordCredential } from "./helpers.js";
import { oauthHandle, RESOURCE } from "./oauth-helpers.js";

/** The scopes of the world of `agent-use-world.ts`, for a second instance on its store. */
const SCOPES = { read: "Read your mail", write: "Change your mail" };

/**
 * Plan 14b Task 6: the mint of a canary (`api.agents.canaries.create`),
 * rulings C14 and P-R8. G is a live root grant of a real delegation, with
 * no budget. Each grant comes from the token route, so no test holds a row
 * that the product cannot make.
 */

/** The api of the canaries of a world, or an error when it is absent. */
function canaries(h: World) {
  const api = h.auth.api.agents?.canaries;
  if (!api) throw new Error("no canaries api");
  return api;
}

/** A canary of `gid` through the api. The value goes on the deny list of the event check. */
async function minted(h: World, gid: string, shape: CanaryShape) {
  const r = await canaries(h).create({ grantId: gid, shape });
  if (!r.ok) throw new Error(r.code);
  recordCredential(r.value.value);
  return r.value;
}

/** Each canary row of the store. */
const canaryRows = (h: World) => h.storage.findMany("agentCanary", []);

const claimsOf = (jwt: string) => decodeJws(jwt)?.payload as Record<string, unknown>;

describe("the mint of a canary (plan 14b Task 6)", () => {
  it("mint token: ok; the id starts ac_; the value has the API token form; the row holds its SHA-256 and G's user, never the value", async () => {
    const { h, gid } = await grantWorld(null);
    const g = await grantOf(h, gid);
    const { id, value } = await minted(h, gid, "api-token");
    expect(id.startsWith("ac_")).toBe(true);
    expect(value).toMatch(API_TOKEN_RE);
    const row = await h.storage.findOne("agentCanary", [{ field: "id", op: "eq", value: id }]);
    expect(row).toMatchObject({
      grantId: gid,
      userId: g.userId,
      valueHash: await sha256Hex(value),
      shape: "api-token",
      trippedAt: null,
    });
    expect(JSON.stringify(row)).not.toContain(value);
  });

  // Each alg of `jwtMint` that a config with oauth takes (ML-DSA-44 is refused with oauth).
  it.each(["EdDSA", "ES256", "RS256"] as const)(
    "mint JWT (%s): the header and claims of a real token of G, a kid of the JWKS, and a signature that verifies under no key",
    async (alg) => {
      const { h, t, gid } = await grantWorld(null, { jwtMint: { alg } });
      const g = await grantOf(h, gid);
      const { value } = await minted(h, gid, "access-token");
      const decoded = decodeJws(value);
      if (!decoded) throw new Error("no JWS");
      const real = decodeJws(t.access_token);
      if (!real) throw new Error("no real JWS");
      expect(decoded.header.typ).toBe("at+jwt");
      expect(decoded.header.alg).toBe(alg);
      expect(decoded.header.alg).toBe(real.header.alg);
      const { keys } = await publicKeySet(h.config);
      expect(keys.map((k) => k.kid)).toContain(decoded.header.kid);
      expect(decoded.header.kid).toBe(real.header.kid);
      const p = claimsOf(value);
      const r = claimsOf(t.access_token);
      expect(p).toMatchObject({ iss: issuerOf(h.config), aud: g.resource, gid });
      expect(Object.keys(p)).toEqual(Object.keys(r));
      for (const claim of ["iss", "sub", "aud", "client_id", "scope", "gid", "purpose", "act"])
        expect({ claim, value: p[claim] }).toEqual({ claim, value: r[claim] });
      expect(p.exp).toBe(Math.floor(g.expiresAt.getTime() / 1000));
      expect(p.jti).not.toBe(r.jti);
      expect(decoded.signature.length).toBe(real.signature.length);
      expect(await verifyLocal(h.config, value)).toBeNull();
      const row = await h.storage.findOne("agentCanary", [
        { field: "valueHash", op: "eq", value: await sha256Hex(value) },
      ]);
      expect(row?.shape).toBe("access-token");
    },
  );

  it("mint JWT after an alg change: the canary names the key that a real mint of this config signs with now", async () => {
    const { h, gid } = await grantWorld(null);
    // A new deploy on the same store with another alg: its first mint retires the EdDSA key.
    const next = oauthHandle({
      storage: h.storage,
      clock: h.clock,
      oauth: {
        resources: [RESOURCE],
        scopes: SCOPES,
        registration: { cimd: false, dynamic: true },
      },
      jwtMint: { alg: "ES256" },
    });
    const r = await next.auth.api.agents?.canaries?.create({ grantId: gid, shape: "access-token" });
    if (!r?.ok) throw new Error("no canary");
    recordCredential(r.value.value);
    const header = decodeJws(r.value.value)?.header;
    expect(header?.alg).toBe("ES256");
    const { keys } = await publicKeySet(next.config);
    expect(keys.find((k) => k.kid === header?.kid)?.alg).toBe("ES256");
    const signed = decodeJws(await signToken(next.config, "at+jwt", {}));
    expect(signed?.header.kid).toBe(header?.kid);
    expect(await verifyLocal(next.config, r.value.value)).toBeNull();
  });

  it("mint refused: an unknown id, an ended G, and an expired G answer not_found and write no row", async () => {
    const unknown = await grantWorld(null);
    expect(
      await canaries(unknown.h).create({
        grantId: "ag_01JZZZZZZZZZZZZZZZZZZZZZZZ",
        shape: "api-token",
      }),
    ).toMatchObject({ ok: false, code: "not_found" });
    const over = await grantWorld(null);
    await ended(over.h, over.gid);
    expect(await canaries(over.h).create({ grantId: over.gid, shape: "api-token" })).toMatchObject({
      ok: false,
      code: "not_found",
    });
    const old = await grantWorld(null);
    const g = await grantOf(old.h, old.gid);
    old.h.clock.advance(g.expiresAt.getTime() - old.h.clock.now().getTime());
    expect(await canaries(old.h).create({ grantId: old.gid, shape: "access-token" })).toMatchObject(
      { ok: false, code: "not_found" },
    );
    for (const h of [unknown.h, over.h, old.h]) expect(await canaryRows(h)).toEqual([]);
  });

  it("mint shape: the shape refresh-token answers invalid_body and writes no row", async () => {
    const { h, gid } = await grantWorld(null);
    const r = await canaries(h).create({
      grantId: gid,
      shape: "refresh-token" as unknown as CanaryShape,
    });
    expect(r).toMatchObject({ ok: false, code: "invalid_body" });
    expect(await canaryRows(h)).toEqual([]);
  });

  it("mint cap: G with 10 canaries answers conflict; AGENT_CANARIES_MAX is 10", async () => {
    expect(AGENT_CANARIES_MAX).toBe(10);
    const { h, gid } = await grantWorld(null);
    for (let i = 0; i < 10; i++) await minted(h, gid, i % 2 === 0 ? "api-token" : "access-token");
    expect(await canaries(h).create({ grantId: gid, shape: "api-token" })).toMatchObject({
      ok: false,
      code: "conflict",
    });
    expect(await canaryRows(h)).toHaveLength(10);
  });

  it("mint off: with canary false, auth.api.agents.canaries is undefined", async () => {
    const off: Partial<AuthConfig> = { agents: { canary: false } };
    const { h } = await grantWorld(null, off);
    expect(h.auth.api.agents).toBeDefined();
    expect(h.auth.api.agents?.canaries).toBeUndefined();
  });

  it("the engine mint takes the same input as the api", async () => {
    const { h, gid } = await grantWorld(null);
    const r = await mintCanary(h.config, { grantId: gid, shape: "api-token" });
    if (!r.ok) throw new Error(r.code);
    recordCredential(r.value.value);
    expect(r.value.value).toMatch(API_TOKEN_RE);
  });
});

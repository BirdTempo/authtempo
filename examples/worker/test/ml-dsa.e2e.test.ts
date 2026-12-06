import { env, SELF } from "cloudflare:test";
import { createD1Adapter } from "@authtempo/adapter-d1";
import {
  decodeJws,
  isPublicJwk,
  ML_DSA_44_SIGNATURE_BYTES,
  verifyJws,
} from "@authtempo/core/credentials";
import { beforeEach, expect, it } from "vitest";
import fixtureText from "./fixtures/ml-dsa/node-key.json?raw";
import { BASE, signIn } from "./helpers.js";

// Plan 17a Task 5: ML-DSA-44 in workerd with the flag webcrypto_modern_algorithms.
// This file runs in the project "ml-dsa" of vitest.config.ts, on wrangler.ml-dsa.jsonc.
// The stop without the flag is not here: proof/ml-dsa-no-flag.mjs proves it in a
// workerd that wrangler dev starts, not in the pool.

/** The row that core made on Node (fixtures/ml-dsa/make.mjs). A test key. */
const nodeRow = (
  JSON.parse(fixtureText) as {
    row: {
      id: string;
      publicJwk: Record<string, unknown>;
      privateKey: string;
      slot: string;
      retiredAt: null;
      createdAt: string;
      updatedAt: string;
      secretVersion: number;
    };
  }
).row;

const jwkRows = async () =>
  (await env.DB.prepare("SELECT * FROM ta_jwk ORDER BY id").all<Record<string, unknown>>()).results;

/** GET /auth/token with a session, from the Worker. */
async function mint(email: string): Promise<string> {
  const client = await signIn(email);
  const minted = await client.jwt.token();
  if (!minted.ok) throw new Error(minted.code);
  return minted.value.token;
}

/** The decoded token. A token that does not decode fails the test. */
function decoded(token: string) {
  const d = decodeJws(token);
  if (!d) throw new Error("the token does not decode");
  return d;
}

beforeEach(async () => {
  await env.DB.prepare("DELETE FROM ta_jwk").run();
});

it("has SubtleCrypto.supports in the Worker with the flag", async () => {
  const res = await SELF.fetch(`${BASE}/__proof/runtime`);
  expect(await res.json()).toEqual({ supports: "function" });
});

it("mints an ML-DSA-44 token in workerd, with a signature of 2420 bytes", async () => {
  const client = await signIn("ml-dsa-mint@example.com");
  const minted = await client.jwt.token();
  expect(minted.ok).toBe(true);
  const { header, signature } = decoded(minted.ok ? minted.value.token : "");
  expect(header.alg).toBe("ML-DSA-44");
  expect(signature.length).toBe(2420);
  expect(ML_DSA_44_SIGNATURE_BYTES).toBe(2420);
  const rows = await jwkRows();
  expect(rows.map((r) => [r.id, r.slot])).toEqual([[header.kid, "signing"]]);
});

it("verifies the token with @authtempo/verify in the same Worker, and answers null to a changed payload", async () => {
  const token = await mint("ml-dsa-verify@example.com");
  const { keys } = (await (await SELF.fetch(`${BASE}/auth/jwks`)).json()) as { keys: unknown[] };
  const verify = async (t: string) =>
    (
      await SELF.fetch(`${BASE}/__proof/verify`, {
        method: "POST",
        body: JSON.stringify({ token: t, keys }),
      })
    ).json();
  const { payload } = decoded(token);
  expect(payload).toMatchObject({
    iss: `${BASE}/auth`,
    aud: BASE,
    email: "ml-dsa-verify@example.com",
    email_verified: true,
  });
  expect(await verify(token)).toEqual({
    ok: true,
    value: {
      kind: "session-jwt",
      userId: payload.sub,
      sessionId: payload.sid,
      email: "ml-dsa-verify@example.com",
      emailVerified: true,
      name: payload.name,
      organizationId: null,
      claims: payload,
      expiresAt: new Date(Number(payload.exp) * 1000).toISOString(),
    },
  });
  const [head = "", , signature = ""] = token.split(".");
  const other = btoa(JSON.stringify({ ...payload, email: "other@example.com" }))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replaceAll("=", "");
  expect(await verify(`${head}.${other}.${signature}`)).toEqual({ ok: true, value: null });
});

it("signs in workerd with a key that Node made and sealed, and writes no new row", async () => {
  await createD1Adapter(env.DB).create("jwk", {
    ...nodeRow,
    createdAt: new Date(nodeRow.createdAt),
    updatedAt: new Date(nodeRow.updatedAt),
  });
  const before = await jwkRows();
  expect(before.map((r) => r.id)).toEqual([nodeRow.id]);
  const token = decoded(await mint("ml-dsa-node-key@example.com"));
  expect(token.header).toMatchObject({ alg: "ML-DSA-44", kid: nodeRow.id });
  const publicJwk: unknown = nodeRow.publicJwk;
  if (!isPublicJwk(publicJwk)) throw new Error("the fixture has no public signing key");
  expect(await verifyJws(token, publicJwk)).toBe(true);
  expect(await jwkRows()).toEqual(before);
});

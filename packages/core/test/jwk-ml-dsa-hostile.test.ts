import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import type { JwtMintConfig } from "../src/config.js";
import { createAuth } from "../src/create-auth.js";
import { createSession } from "../src/engine/sessions.js";
import { fromBase64Url, toBase64Url } from "../src/primitives/crypto.js";
import {
  decodeJws,
  generateSigningKey,
  importPrivateKey,
  type JwsAlg,
  openPrivateKeyBytes,
  signJws,
  TOKEN_MAX,
  verifyJws,
} from "../src/primitives/jwk.js";
import { APP_ORIGIN, BASE_URL, makeAuth, recordCredential } from "./helpers.js";
import { requireMlDsa } from "./support/ml-dsa.js";

/**
 * The hostile inputs of ML-DSA-44 at the engine (plan 17a Task 7). Each token
 * goes to `auth.api.jwt.verify`, on keys that the engine made and stored. The
 * shape rules of `verifyJws` and `isPublicJwk` alone are in
 * jwk-ml-dsa.test.ts. The verifier package has its own file of this name.
 */

const SECRET = "0123456789abcdef0123456789abcdef";
const enc = new TextEncoder();
const part = (v: unknown) => toBase64Url(enc.encode(JSON.stringify(v)));
/** The Web Crypto parameters of each alg here, typed from the RFC names and not from core. */
const SUBTLE_SIGN = { EdDSA: { name: "Ed25519" }, "ML-DSA-44": { name: "ML-DSA-44" } } as const;
type SignAlg = keyof typeof SUBTLE_SIGN;

/**
 * An app that minted with EdDSA and then changed to ML-DSA-44. Its OKP key is
 * retired and still verifies. Its AKP key signs. `sign` makes a token with any
 * header under the private key of one of them: the test owns the app secret.
 */
async function changedApp() {
  const base = makeAuth();
  const user = await base.seedUser("ada@example.com");
  const { token: sessionToken, session } = await createSession(base.config, {
    userId: user.id,
    ip: null,
    userAgent: null,
    proved: true,
  });
  recordCredential(sessionToken);
  const app = (jwtMint: JwtMintConfig) => {
    const { jwt } = createAuth({
      baseURL: BASE_URL,
      secret: SECRET,
      trustedOrigins: [APP_ORIGIN],
      storage: base.storage,
      mail: { send: async () => {} },
      clock: base.clock,
      limiter: base.config.limiter,
      jwtMint,
    }).api;
    if (!jwt) throw new Error("jwtMint is off");
    return jwt;
  };
  const mint = async (alg: JwsAlg) => {
    const r = await app({ alg }).mint({ userId: user.id, sessionId: session.id });
    if (!r.ok) throw new Error(r.code);
    return r.value.token;
  };
  const edToken = await mint("EdDSA");
  base.clock.advance(1000);
  const akpToken = await mint("ML-DSA-44");
  const { verify } = app({ alg: "ML-DSA-44" });

  const kids = {} as Record<SignAlg, string>;
  const keys = {} as Record<SignAlg, CryptoKey>;
  for (const row of await base.storage.findMany("jwk", [])) {
    const alg = row.publicJwk.alg as SignAlg;
    const bytes = await openPrivateKeyBytes(SECRET, row.id, row.privateKey);
    const key = bytes && (await importPrivateKey(bytes, alg));
    if (!key) throw new Error("the stored key did not open");
    kids[alg] = row.id;
    keys[alg] = key;
  }
  const claims = decodeJws(akpToken)?.payload;
  if (!claims) throw new Error("the minted token did not decode");

  /** A token of `claims` with this header, signed under the key of `by`. No rule of core is on its way. */
  const sign = async (
    by: SignAlg,
    header: Record<string, unknown>,
    payload: Record<string, unknown> = claims,
  ) => {
    const input = `${part({ typ: "JWT", ...header })}.${part(payload)}`;
    const sig = await crypto.subtle.sign(SUBTLE_SIGN[by], keys[by], enc.encode(input));
    return `${input}.${toBase64Url(new Uint8Array(sig))}`;
  };
  /** A good token of `alg` that has exactly `chars` characters. */
  const sized = async (alg: SignAlg, chars: number) => {
    const empty = (await sign(alg, { alg, kid: kids[alg] }, { ...claims, pad: "" })).length;
    // Three bytes of the claim are four characters of the token. No base64url part has
    // a length of 1 mod 4, so one header cannot make each length: the header grows too.
    const near = Math.floor(((chars - empty) * 3) / 4);
    for (const x of [undefined, "", "x", "xx"])
      for (let n = near - 12; n <= near + 2; n++) {
        const header = { alg, kid: kids[alg], x };
        const token = await sign(alg, header, { ...claims, pad: "x".repeat(n) });
        if (token.length === chars) return token;
      }
    throw new Error(`no ${alg} token has ${chars} characters`);
  };
  return { ...base, userId: user.id, edToken, akpToken, verify, kids, sign, sized };
}

beforeAll(requireMlDsa);
afterEach(() => {
  vi.restoreAllMocks();
});

describe("hostile ML-DSA-44 tokens at the engine (plan 17a Task 7)", () => {
  it("takes the two good tokens of the app: the control of the rows below", async () => {
    const a = await changedApp();
    for (const token of [a.edToken, a.akpToken])
      expect((await a.verify(token))?.sub).toBe(a.userId);
    // The signer of this file makes good tokens too.
    for (const alg of ["EdDSA", "ML-DSA-44"] as const)
      expect((await a.verify(await a.sign(alg, { alg, kid: a.kids[alg] })))?.sub).toBe(a.userId);
  });

  it("refuses a classical header on an AKP key", async () => {
    const a = await changedApp();
    const header = { alg: "EdDSA", kid: a.kids["ML-DSA-44"] };
    // A good EdDSA signature, and a signature of the AKP key itself. Only the
    // compare of the alg refuses the second one.
    for (const by of ["EdDSA", "ML-DSA-44"] as const)
      expect({ by, claims: await a.verify(await a.sign(by, header)) }).toEqual({
        by,
        claims: null,
      });
  });

  it("refuses an ML-DSA header on an OKP key", async () => {
    const a = await changedApp();
    const header = { alg: "ML-DSA-44", kid: a.kids.EdDSA };
    // A good ML-DSA signature, and a signature of the OKP key itself.
    for (const by of ["ML-DSA-44", "EdDSA"] as const)
      expect({ by, claims: await a.verify(await a.sign(by, header)) }).toEqual({
        by,
        claims: null,
      });
  });

  it.each([
    ["short", 2419],
    ["long", 2421],
  ])("refuses a %s signature of %i bytes with no verify of Web Crypto", async (_name, length) => {
    const a = await changedApp();
    const [h, p, s = ""] = a.akpToken.split(".");
    const bytes = new Uint8Array(length);
    bytes.set(fromBase64Url(s).slice(0, length));
    const token = `${h}.${p}.${toBase64Url(bytes)}`;
    expect(decodeJws(token)?.signature.length).toBe(length);
    const verify = vi.spyOn(crypto.subtle, "verify");
    expect(await a.verify(token)).toBeNull();
    expect(verify).not.toHaveBeenCalled();
    // The whole signature gets one call, so the spy sees the calls of the engine.
    expect((await a.verify(a.akpToken))?.sub).toBe(a.userId);
    expect(verify).toHaveBeenCalledTimes(1);
  });

  // Ruling R3: `signJws` caps ML-DSA-44 only, and the read caps each alg.
  it.each(["ML-DSA-44", "EdDSA"] as const)(
    "reads an %s token of 8192 characters, and refuses 8193 before any key read",
    async (alg) => {
      const a = await changedApp();
      expect(TOKEN_MAX).toBe(8192);
      const [atCap, over] = [await a.sized(alg, 8192), await a.sized(alg, 8193)];
      expect([atCap.length, over.length]).toEqual([8192, 8193]);
      const findOne = vi.spyOn(a.storage, "findOne");
      const keyReads = () => findOne.mock.calls.filter(([model]) => model === "jwk").length;
      expect(await a.verify(over)).toBeNull();
      expect(keyReads()).toBe(0);
      expect((await a.verify(atCap))?.sub).toBe(a.userId);
      expect(keyReads()).toBe(1);
    },
  );

  it("refuses each other spelling of the alg under the true key", async () => {
    const a = await changedApp();
    const kid = a.kids["ML-DSA-44"];
    const spellings = [
      "ml-dsa-44",
      "ML-DSA-44 ",
      " ML-DSA-44",
      "ML-DSA-44\u0000",
      "ML‑DSA‑44",
      "MLDSA44",
      "ML-DSA-65",
      "none",
      "",
      ["ML-DSA-44"],
      null,
    ];
    for (const alg of spellings)
      expect({ alg, claims: await a.verify(await a.sign("ML-DSA-44", { alg, kid })) }).toEqual({
        alg,
        claims: null,
      });
    const good = await a.sign("ML-DSA-44", { alg: "ML-DSA-44", kid });
    expect((await a.verify(good))?.sub).toBe(a.userId);
  });
});

describe("the signature of ML-DSA-44 (plan 17a Task 7)", () => {
  // The global rule of the plan forbids an equality of two signatures. This
  // row asks for the opposite: fresh random bytes make two signatures differ.
  it("signs one input with fresh random bytes: two tokens differ, and both verify", async () => {
    const { publicJwk, pkcs8 } = await generateSigningKey("ML-DSA-44", "K1");
    const key = await importPrivateKey(pkcs8, "ML-DSA-44");
    if (!key) throw new Error("the private key did not import");
    const sign = () =>
      signJws({ alg: "ML-DSA-44", kid: "K1", typ: "JWT", key, payload: { sub: "u1" } });
    const [first, second] = [decodeJws(await sign()), decodeJws(await sign())];
    if (!first || !second) throw new Error("a token did not decode");
    expect(first.signingInput).toBe(second.signingInput);
    expect(toBase64Url(first.signature)).not.toBe(toBase64Url(second.signature));
    expect(await verifyJws(first, publicJwk)).toBe(true);
    expect(await verifyJws(second, publicJwk)).toBe(true);
  });
});

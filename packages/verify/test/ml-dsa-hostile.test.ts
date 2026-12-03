import { type AkpPublicJwk, decodeJws, type JwsAlg } from "@authtempo/core/credentials";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
// Core's own key generator, from its source: the public API exports no generator.
import { fromBase64Url, toBase64Url } from "../../core/src/primitives/crypto.js";
import { generateSigningKey, importPrivateKey } from "../../core/src/primitives/jwk.js";
import { requireMlDsa } from "../../core/test/support/ml-dsa.js";
import { createVerifier, KEY_SET_MAX_BYTES, KEY_SET_MAX_KEYS } from "../src/index.js";
import { FILES, ISSUER, makeClock, withBearer } from "./harness.js";

/**
 * The hostile inputs of ML-DSA-44 at the verifier (plan 17a Task 7). Each
 * token goes to `verifyRequest`, against a key set that a stub fetch serves.
 */

const enc = new TextEncoder();
const part = (v: unknown) => toBase64Url(enc.encode(JSON.stringify(v)));
const clock = makeClock();
const CLAIMS = {
  iss: ISSUER,
  aud: FILES,
  sub: "u1",
  sid: "s1",
  exp: Math.floor(clock.now().getTime() / 1000) + 900,
  email: "ada@example.com",
  email_verified: true,
};

/** The Web Crypto parameters of each alg here, typed from the RFC names and not from core. */
const SUBTLE_SIGN = {
  EdDSA: { name: "Ed25519" },
  ES256: { name: "ECDSA", hash: "SHA-256" },
  RS256: { name: "RSASSA-PKCS1-v1_5" },
  "ML-DSA-44": { name: "ML-DSA-44" },
} as const;
const CLASSICAL = ["EdDSA", "ES256", "RS256"] as const;

/** A key of `alg` that the test owns, and a signer that takes any header. */
async function keyOwn(alg: JwsAlg, kid: string) {
  const { publicJwk, pkcs8 } = await generateSigningKey(alg, kid);
  const key = await importPrivateKey(pkcs8, alg);
  if (!key) throw new Error("the private key did not import");
  /** `input` with the signature of this key. */
  const signInput = async (input: string, params: Algorithm = SUBTLE_SIGN[alg]) => {
    const sig = await crypto.subtle.sign(params, key, enc.encode(input));
    return `${input}.${toBase64Url(new Uint8Array(sig))}`;
  };
  const sign = (header: Record<string, unknown> = {}, payload: object = CLAIMS) =>
    signInput(`${part({ typ: "JWT", alg, kid, ...header })}.${part(payload)}`);
  return { publicJwk, pkcs8, signInput, sign };
}

/** An AKP key that the test owns. */
async function akpOwn(kid: string) {
  const { publicJwk, pkcs8, signInput, sign } = await keyOwn("ML-DSA-44", kid);
  if (publicJwk.kty !== "AKP") throw new Error("no AKP key");
  /** A good token that has exactly `chars` characters. */
  const sized = async (chars: number) => {
    const empty = (await sign({}, { ...CLAIMS, pad: "" })).length;
    // Three bytes of the claim are four characters of the token. No base64url part has
    // a length of 1 mod 4, so one header cannot make each length: the header grows too.
    const near = Math.floor(((chars - empty) * 3) / 4);
    for (const x of [undefined, "", "x", "xx"])
      for (let n = near - 12; n <= near + 2; n++) {
        const token = await sign({ x }, { ...CLAIMS, pad: "x".repeat(n) });
        if (token.length === chars) return token;
      }
    throw new Error(`no token has ${chars} characters`);
  };
  return { jwk: publicJwk as AkpPublicJwk, pkcs8, signInput, sign, sized };
}

/** The HMAC-SHA-256 of `input`, in a signature of `length` bytes. */
async function hmacOf(secret: Uint8Array<ArrayBuffer>, input: string, length: number) {
  const params = { name: "HMAC", hash: "SHA-256" };
  const key = await crypto.subtle.importKey("raw", secret, params, false, ["sign"]);
  const bytes = new Uint8Array(length);
  bytes.set(new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(input))));
  return toBase64Url(bytes);
}

/** A verifier of a set with these keys, and the count of its reads. */
function verifierOf(keys: unknown[]) {
  let reads = 0;
  const v = createVerifier({
    issuer: ISSUER,
    audience: FILES,
    clock,
    fetch: async () => {
      reads++;
      return Response.json({ keys });
    },
  });
  return {
    ask: (token: string) => v.verifyRequest(withBearer(`${FILES}/doc`, token)),
    reads: () => reads,
  };
}

const REFUSED = { ok: true, value: null };
const PASSED = { ok: true, value: { kind: "session-jwt", userId: "u1" } };

beforeAll(requireMlDsa);
afterEach(() => {
  vi.restoreAllMocks();
});

describe("hostile ML-DSA-44 tokens at the verifier (plan 17a Task 7)", () => {
  it.each(CLASSICAL)("refuses an %s header on an AKP key", async (alg) => {
    const akp = await akpOwn("akp");
    const old = await keyOwn(alg, "old");
    const v = verifierOf([akp.jwk, old.publicJwk]);
    // A good signature of the old key, then a signature of the AKP key itself.
    expect(await v.ask(await old.sign({ kid: "akp" }))).toEqual(REFUSED);
    expect(await v.ask(await akp.sign({ alg }))).toEqual(REFUSED);
    expect(await v.ask(await old.sign())).toMatchObject(PASSED);
    expect(await v.ask(await akp.sign())).toMatchObject(PASSED);
  });

  it.each(CLASSICAL)("refuses an ML-DSA header on the key of %s", async (alg) => {
    const akp = await akpOwn("akp");
    const old = await keyOwn(alg, "old");
    const v = verifierOf([akp.jwk, old.publicJwk]);
    // A good ML-DSA signature of a key of the set, then a signature of the key of the kid itself.
    expect(await v.ask(await akp.sign({ kid: "old" }))).toEqual(REFUSED);
    expect(await v.ask(await old.sign({ alg: "ML-DSA-44" }))).toEqual(REFUSED);
    expect(await v.ask(await old.sign())).toMatchObject(PASSED);
  });

  it("refuses an HMAC with the public key as the secret", async () => {
    const akp = await akpOwn("akp");
    const tokens: { alg: string; length: number; token: string }[] = [];
    for (const secret of [fromBase64Url(akp.jwk.pub), enc.encode(akp.jwk.pub)])
      for (const alg of ["HS256", "ML-DSA-44"])
        for (const length of [32, 2420]) {
          const input = `${part({ typ: "JWT", alg, kid: "akp" })}.${part(CLAIMS)}`;
          const mac = await hmacOf(secret as Uint8Array<ArrayBuffer>, input, length);
          tokens.push({ alg, length, token: `${input}.${mac}` });
        }
    expect(tokens).toHaveLength(8);
    const v = verifierOf([akp.jwk]);
    const verify = vi.spyOn(crypto.subtle, "verify");
    for (const { alg, length, token } of tokens) {
      verify.mockClear();
      const answer = await v.ask(token);
      // Only an HMAC with the header and the length of ML-DSA-44 comes to Web Crypto.
      const calls = alg === "ML-DSA-44" && length === 2420 ? 1 : 0;
      expect({ alg, length, answer, calls: verify.mock.calls.length }).toEqual({
        alg,
        length,
        answer: REFUSED,
        calls,
      });
    }
    expect(await v.ask(await akp.sign())).toMatchObject(PASSED);
  });

  it("refuses duplicate alg members whose last value is none", async () => {
    const akp = await akpOwn("akp");
    const v = verifierOf([akp.jwk]);
    const start = '{"typ":"JWT","alg":"ML-DSA-44","kid":"akp"';
    const tokenOf = (header: string) =>
      akp.signInput(`${toBase64Url(enc.encode(header))}.${part(CLAIMS)}`);
    // The true key signs it, so the header alone is the cause of the refusal.
    expect(await v.ask(await tokenOf(`${start},"alg":"none"}`))).toEqual(REFUSED);
    expect(await v.ask(await tokenOf(`${start}}`))).toMatchObject(PASSED);
  });

  it("refuses a token under the jwk of its sender in the header", async () => {
    const akp = await akpOwn("akp");
    const own = await akpOwn("akp");
    const v = verifierOf([akp.jwk]);
    const forged = await own.sign({ jwk: own.jwk });
    expect(await v.ask(forged)).toEqual(REFUSED);
    // The token is good under the key of its sender, and it is under the cap.
    expect(await verifierOf([own.jwk]).ask(forged)).toMatchObject(PASSED);
    // The same header under the true key: the member is not read.
    expect(await v.ask(await akp.sign({ jwk: own.jwk }))).toMatchObject(PASSED);
  });

  it("refuses a signature with a context", async () => {
    const akp = await akpOwn("akp");
    const v = verifierOf([akp.jwk]);
    const input = `${part({ typ: "JWT", alg: "ML-DSA-44", kid: "akp" })}.${part(CLAIMS)}`;
    const params = (context: string) => ({ name: "ML-DSA-44", context: enc.encode(context) });
    const token = await akp.signInput(input, params("abc"));
    expect(await v.ask(token)).toEqual(REFUSED);
    // The empty context is the one of RFC 9964, and the good signature has it.
    expect(await v.ask(await akp.signInput(input, params("")))).toMatchObject(PASSED);
    // The runtime used the context: the signature is good under it alone.
    const { kty, alg, pub } = akp.jwk;
    const jwk = { kty, alg, pub };
    const pubKey = await crypto.subtle.importKey("jwk", jwk, { name: "ML-DSA-44" }, false, [
      "verify",
    ]);
    const sig = fromBase64Url(token.split(".")[2] ?? "") as Uint8Array<ArrayBuffer>;
    expect(await crypto.subtle.verify(params("abc"), pubKey, sig, enc.encode(input))).toBe(true);
  });

  it.each([
    ["short", 2419],
    ["long", 2421],
  ])("refuses a %s signature of %i bytes with no verify of Web Crypto", async (_name, length) => {
    const akp = await akpOwn("akp");
    const good = await akp.sign();
    const [h, p, s = ""] = good.split(".");
    const bytes = new Uint8Array(length);
    bytes.set(fromBase64Url(s).slice(0, length));
    const token = `${h}.${p}.${toBase64Url(bytes)}`;
    expect(decodeJws(token)?.signature.length).toBe(length);
    const v = verifierOf([akp.jwk]);
    const verify = vi.spyOn(crypto.subtle, "verify");
    expect(await v.ask(token)).toEqual(REFUSED);
    expect(verify).not.toHaveBeenCalled();
    // The whole signature gets one call, so the spy sees the calls of the verifier.
    expect(await v.ask(good)).toMatchObject(PASSED);
    expect(verify).toHaveBeenCalledTimes(1);
  });

  it("reads a token of 8192 characters, and refuses 8193 before any key set read", async () => {
    const akp = await akpOwn("akp");
    const [atCap, over] = [await akp.sized(8192), await akp.sized(8193)];
    expect([atCap.length, over.length]).toEqual([8192, 8193]);
    const v = verifierOf([akp.jwk]);
    expect(await v.ask(over)).toEqual(REFUSED);
    expect(v.reads()).toBe(0);
    expect(await v.ask(atCap)).toMatchObject(PASSED);
    expect(v.reads()).toBe(1);
  });

  it("refuses each other spelling of the alg under the true key", async () => {
    const akp = await akpOwn("akp");
    const v = verifierOf([akp.jwk]);
    for (const alg of ["ml-dsa-44", "ML-DSA-44 ", "ML-DSA-65", "none", ["ML-DSA-44"]])
      expect({ alg, answer: await v.ask(await akp.sign({ alg })) }).toEqual({
        alg,
        answer: REFUSED,
      });
    expect(await v.ask(await akp.sign())).toMatchObject(PASSED);
  });
});

describe("hostile AKP keys in the key set (plan 17a Task 7)", () => {
  it("drops an AKP key with its seed, and keeps the other key", async () => {
    const leaked = await akpOwn("leaked");
    const good = await akpOwn("good");
    // The seed-only PKCS#8 ends with the 32 bytes of the seed (RFC 9964 section 4, read 2026-12-04).
    const priv = toBase64Url(leaked.pkcs8.slice(-32));
    expect(priv).toHaveLength(43);
    const v = verifierOf([{ ...leaked.jwk, priv }, good.jwk]);
    expect(await v.ask(await leaked.sign())).toEqual(REFUSED);
    expect(await v.ask(await good.sign())).toMatchObject(PASSED);
    // The same key with no seed passes: the member is the cause.
    expect(await verifierOf([leaked.jwk]).ask(await leaked.sign())).toMatchObject(PASSED);
  });

  it.each([null, ""])("drops an AKP key whose priv is %j, and keeps the other", async (priv) => {
    const bad = await akpOwn("bad");
    const good = await akpOwn("good");
    const v = verifierOf([{ ...bad.jwk, priv }, good.jwk]);
    expect(await v.ask(await bad.sign())).toEqual(REFUSED);
    expect(await v.ask(await good.sign())).toMatchObject(PASSED);
    // The same key with no such member passes: the member is the cause.
    expect(await verifierOf([bad.jwk]).ask(await bad.sign())).toMatchObject(PASSED);
  });

  it("drops a key of ML-DSA-65 that says ML-DSA-44, and keeps the other key", async () => {
    const good = await akpOwn("good");
    const pair = (await crypto.subtle.generateKey({ name: "ML-DSA-65" }, true, [
      "sign",
      "verify",
    ])) as CryptoKeyPair;
    const { pub } = (await crypto.subtle.exportKey("jwk", pair.publicKey)) as { pub?: string };
    if (pub === undefined) throw new Error("the runtime exported no pub");
    expect(fromBase64Url(pub).length).toBe(1952);
    // The second key has the good bytes first, so a cut to 1312 bytes makes it whole.
    const long = new Uint8Array(1952);
    long.set(fromBase64Url(good.jwk.pub));
    const importKey = vi.spyOn(crypto.subtle, "importKey");
    for (const bad of [pub, toBase64Url(long)]) {
      const v = verifierOf([{ ...good.jwk, kid: "bad", pub: bad }, good.jwk]);
      importKey.mockClear();
      expect(await v.ask(await good.sign({ kid: "bad" }))).toEqual(REFUSED);
      // Dropped at the read: no key of that kid comes to Web Crypto.
      expect(importKey).not.toHaveBeenCalled();
      expect(await v.ask(await good.sign())).toMatchObject(PASSED);
    }
  });

  it("refuses a set of 102 valid AKP keys, under the byte limit", async () => {
    const signer = await akpOwn("signer");
    const others = await Promise.all(Array.from({ length: 101 }, (_, i) => akpOwn(`k${i}`)));
    const keys = [signer.jwk, ...others.map((o) => o.jwk)];
    expect(keys).toHaveLength(102);
    expect(KEY_SET_MAX_KEYS).toBe(101);
    // The body is under its own limit, so the count is the cause of the refusal.
    expect(JSON.stringify({ keys }).length).toBeLessThan(KEY_SET_MAX_BYTES);
    const token = await signer.sign();
    expect(await verifierOf(keys).ask(token)).toEqual({
      ok: false,
      code: "unexpected",
      status: 200,
    });
    expect(await verifierOf(keys.slice(0, 101)).ask(token)).toMatchObject(PASSED);
  });

  it("drops an AKP key whose key_ops does not hold verify", async () => {
    const akp = await akpOwn("akp");
    const token = await akp.sign();
    const ask = (key_ops: unknown) => verifierOf([{ ...akp.jwk, key_ops }]).ask(token);
    for (const key_ops of [["sign"], [], "verify", null, { 0: "verify" }, ["Verify"]])
      expect({ key_ops, answer: await ask(key_ops) }).toEqual({ key_ops, answer: REFUSED });
    expect(await ask(["verify"])).toMatchObject(PASSED);
    expect(await ask(undefined)).toMatchObject(PASSED);
  });
});

import { exportJWK, generateKeyPair, importJWK, jwtVerify, SignJWT } from "jose";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import * as credentials from "../src/credentials.js";
import { fromBase64Url, toBase64Url } from "../src/primitives/crypto.js";
import {
  type DecodedJws,
  decodeJws,
  generateSigningKey,
  importPrivateKey,
  isPublicJwk,
  JWK_PRIVATE_MEMBERS,
  JWS_ALGS,
  ML_DSA_44_PKCS8_BYTES,
  ML_DSA_44_PUBLIC_BYTES,
  ML_DSA_44_SIGNATURE_BYTES,
  type PublicJwk,
  runtimeHasJwsAlg,
  SIGNING_KEY_SET_MAX_BYTES,
  signJws,
  TOKEN_MAX,
  type tokenHashClaim,
  verifyJws,
} from "../src/primitives/jwk.js";
import { RFC9964_ML_DSA_44_JWS, RFC9964_ML_DSA_44_KEY } from "./fixtures/rfc9964-ml-dsa-44.js";
import { requireMlDsa } from "./support/ml-dsa.js";

/**
 * ML-DSA-44 as a signing algorithm (plan 17a Task 0, RFC 9964). No test
 * compares two signatures: Web Crypto signs ML-DSA with fresh random bytes.
 */

const enc = new TextEncoder();
const part = (v: unknown) => toBase64Url(enc.encode(JSON.stringify(v)));
/** Public text of `n` random bytes as base64url. */
const textOf = (n: number) => toBase64Url(crypto.getRandomValues(new Uint8Array(n)));

// Compile-time check. tsc fails on an unused @ts-expect-error, so this line
// fails the typecheck when tokenHashClaim takes ML-DSA-44 (decision D2).
// @ts-expect-error ML-DSA-44 signs no ID token.
const noTokenHash: Parameters<typeof tokenHashClaim>[0] = "ML-DSA-44";

/** A new AKP key, and its private half as `importPrivateKey` gives it. */
async function keyOf(kid = "K1") {
  const g = await generateSigningKey("ML-DSA-44", kid);
  const key = await importPrivateKey(g.pkcs8, "ML-DSA-44");
  if (!key) throw new Error("the private key did not import");
  return { ...g, key, kid };
}

const sign = (k: { key: CryptoKey; kid: string }, payload: Record<string, unknown>) =>
  signJws({ alg: "ML-DSA-44", kid: k.kid, typ: "JWT", key: k.key, payload });

function decoded(token: string): DecodedJws {
  const d = decodeJws(token);
  if (!d) throw new Error("the token did not decode");
  return d;
}

/** The example of RFC 9964. Its payload is plain text and `decodeJws` takes JSON only, so the test splits it. */
function rfcExample(): { jws: DecodedJws; jwk: PublicJwk; payload: Uint8Array; head: string } {
  const [h = "", p = "", s = ""] = RFC9964_ML_DSA_44_JWS.split(".");
  return {
    head: h,
    payload: fromBase64Url(p),
    jwk: { ...RFC9964_ML_DSA_44_KEY, use: "sig" },
    jws: {
      header: { alg: "ML-DSA-44", kid: RFC9964_ML_DSA_44_KEY.kid, typ: null },
      payload: {},
      signingInput: `${h}.${p}`,
      signature: fromBase64Url(s) as Uint8Array<ArrayBuffer>,
    },
  };
}

/** A payload that makes a token of `chars` characters under the key id `K1`. */
function payloadFor(chars: number): Record<string, unknown> {
  const head = part({ alg: "ML-DSA-44", kid: "K1", typ: "JWT" }).length;
  // A signature of 2420 bytes is 3227 characters of base64url. Two dots part the token.
  const body = chars - head - 3227 - 2;
  const bytes = Math.floor((body * 3) / 4);
  return { p: "x".repeat(bytes - JSON.stringify({ p: "" }).length) };
}

/** The static method of the Web Crypto draft, which the TypeScript types do not name. */
const subtle = SubtleCrypto as unknown as {
  supports: (operation: string, algorithm: unknown) => boolean;
};

beforeAll(requireMlDsa);
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("ML-DSA-44 keys (plan 17a)", () => {
  it("names the algorithm, the sizes, and the limits, and serves each name through ./credentials", () => {
    expect(JWS_ALGS).toEqual(["EdDSA", "ES256", "RS256", "ML-DSA-44"]);
    expect(JWK_PRIVATE_MEMBERS).toEqual(["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"]);
    const values = {
      ML_DSA_44_PUBLIC_BYTES: 1312,
      ML_DSA_44_SIGNATURE_BYTES: 2420,
      ML_DSA_44_PKCS8_BYTES: 54,
      SIGNING_KEY_SET_MAX_BYTES: 262_144,
      TOKEN_MAX: 8192,
    };
    expect({
      ML_DSA_44_PUBLIC_BYTES,
      ML_DSA_44_SIGNATURE_BYTES,
      ML_DSA_44_PKCS8_BYTES,
      SIGNING_KEY_SET_MAX_BYTES,
      TOKEN_MAX,
    }).toEqual(values);
    expect(credentials).toMatchObject({ ...values, JWS_ALGS, JWK_PRIVATE_MEMBERS });
    expect(credentials.runtimeHasJwsAlg).toBe(runtimeHasJwsAlg);
    // The type of the entry too: this line fails the typecheck when the entry drops it.
    const entry: credentials.AkpPublicJwk["kty"] = "AKP";
    expect(entry).toBe("AKP");
    expect(noTokenHash).toBe("ML-DSA-44");
  });

  it("makes an AKP key", async () => {
    const { publicJwk, pkcs8 } = await generateSigningKey("ML-DSA-44", "K1");
    expect(publicJwk).toEqual({
      kty: "AKP",
      alg: "ML-DSA-44",
      pub: expect.stringMatching(/^[A-Za-z0-9_-]{1750}$/),
      kid: "K1",
      use: "sig",
    });
    expect(Object.keys(publicJwk).sort()).toEqual(["alg", "kid", "kty", "pub", "use"]);
    expect(pkcs8.length).toBe(54);
    expect(isPublicJwk(publicJwk)).toBe(true);
  });

  it("refuses a private key of another length at the generate", async () => {
    // Decision D3: a runtime that starts to export the expanded form stores no key.
    const real = crypto.subtle.exportKey.bind(crypto.subtle) as (
      format: string,
      key: CryptoKey,
    ) => Promise<unknown>;
    for (const length of [53, 55, 2584]) {
      const spy = vi
        .spyOn(crypto.subtle, "exportKey")
        .mockImplementation((async (format: string, key: CryptoKey) =>
          format === "pkcs8" ? new ArrayBuffer(length) : real(format, key)) as never);
      await expect(generateSigningKey("ML-DSA-44", "K1")).rejects.toThrow(
        `authtempo: the ML-DSA-44 private key has ${length} bytes of PKCS#8, not 54`,
      );
      spy.mockRestore();
    }
  });

  it("signs and verifies", async () => {
    const k = await keyOf();
    const token = await sign(k, { sub: "u1" });
    const d = decoded(token);
    expect(await verifyJws(d, k.publicJwk)).toBe(true);
    expect(fromBase64Url(token.split(".")[2] ?? "").length).toBe(2420);
    expect(d.header).toEqual({ alg: "ML-DSA-44", kid: "K1", typ: "JWT" });
  });

  it("makes a token that jose verifies", async () => {
    const k = await keyOf();
    const { payload, protectedHeader } = await jwtVerify(
      await sign(k, { sub: "u1" }),
      k.publicJwk as unknown as Parameters<typeof jwtVerify>[1],
    );
    expect(payload).toEqual({ sub: "u1" });
    expect(protectedHeader).toEqual({ alg: "ML-DSA-44", kid: "K1", typ: "JWT" });
  });

  it("verifies a jose token", async () => {
    const pair = await generateKeyPair("ML-DSA-44", { extractable: true });
    const jwk: unknown = { ...(await exportJWK(pair.publicKey)), kid: "K1", use: "sig" };
    if (!isPublicJwk(jwk)) throw new Error("the jose key is no public JWK");
    const token = await new SignJWT({ sub: "u1" })
      .setProtectedHeader({ alg: "ML-DSA-44", kid: "K1", typ: "JWT" })
      .sign(pair.privateKey);
    expect(await verifyJws(decoded(token), jwk)).toBe(true);
  });

  it("holds the known answer of RFC 9964 Appendix A", async () => {
    const { jws, jwk, payload, head } = rfcExample();
    expect(isPublicJwk(jwk)).toBe(true);
    expect(await verifyJws(jws, jwk)).toBe(true);
    const changed = new Uint8Array(payload);
    changed[0] = (changed[0] ?? 0) ^ 1;
    expect(await verifyJws({ ...jws, signingInput: `${head}.${toBase64Url(changed)}` }, jwk)).toBe(
      false,
    );
  });

  it("refuses another alg with no import of the key", async () => {
    const k = await keyOf();
    // The AKP key signs the input, so the signature itself is good. Only the compare refuses it.
    const input = `${part({ alg: "EdDSA", kid: "K1", typ: "JWT" })}.${part({ sub: "u1" })}`;
    const sig = await crypto.subtle.sign({ name: "ML-DSA-44" }, k.key, enc.encode(input));
    const d = decoded(`${input}.${toBase64Url(new Uint8Array(sig))}`);
    const importKey = vi.spyOn(crypto.subtle, "importKey");
    expect(await verifyJws(d, k.publicJwk)).toBe(false);
    expect(importKey).not.toHaveBeenCalled();
  });

  it("refuses a pub of a wrong length", () => {
    const jwk = (bytes: number) => ({
      kty: "AKP",
      alg: "ML-DSA-44",
      pub: textOf(bytes),
      kid: "K1",
      use: "sig",
    });
    expect([1311, 1312, 1313].map((n) => isPublicJwk(jwk(n)))).toEqual([false, true, false]);
  });

  it("refuses a pub that is not base64url, with no throw", () => {
    const jwk = { kty: "AKP", alg: "ML-DSA-44", kid: "K1", use: "sig" };
    expect(isPublicJwk({ ...jwk, pub: "A".repeat(1750) })).toBe(true);
    // 1749 is 1 mod 4, a length that no base64 text has. The others are the right length.
    for (const pub of ["A".repeat(1749), "+".repeat(1750), `${"A".repeat(1749)}=`, 7, undefined])
      expect({ pub, ok: isPublicJwk({ ...jwk, pub }) }).toEqual({ pub, ok: false });
  });

  it("refuses a second spelling of the same pub", async () => {
    const { publicJwk } = await generateSigningKey("ML-DSA-44", "K1");
    if (publicJwk.kty !== "AKP") throw new Error("not an AKP key");
    expect(isPublicJwk(publicJwk)).toBe(true);
    // 1312 bytes leave 4 unused bits in the last character: A, Q, g, or w. The next letter sets the lowest bit.
    const { pub } = publicJwk;
    const last = String.fromCharCode(pub.charCodeAt(pub.length - 1) + 1);
    const changed = `${pub.slice(0, -1)}${last}`;
    expect(fromBase64Url(changed)).toEqual(fromBase64Url(pub));
    expect(isPublicJwk({ ...publicJwk, pub: changed })).toBe(false);
  });

  it("refuses a private member", async () => {
    const { publicJwk } = await keyOf();
    // RFC 9964 section 4 (read 2026-12-04): `priv` is the seed of 32 bytes.
    expect(isPublicJwk({ ...publicJwk, priv: textOf(32) })).toBe(false);
  });

  it("refuses ML-DSA-65", () => {
    const jwk = { kty: "AKP", alg: "ML-DSA-65", pub: textOf(1952), kid: "K1", use: "sig" };
    expect(isPublicJwk({ ...jwk, alg: "ML-DSA-44", pub: textOf(1312) })).toBe(true);
    expect(isPublicJwk(jwk)).toBe(false);
    // The alg alone: a pub of the length of ML-DSA-44 does not make the key pass.
    expect(isPublicJwk({ ...jwk, pub: textOf(1312) })).toBe(false);
  });

  it("refuses a signature of another length with no Web Crypto call", async () => {
    const k = await keyOf();
    const token = await sign(k, { sub: "u1" });
    const [h, p, s = ""] = token.split(".");
    const sig = fromBase64Url(s);
    const importKey = vi.spyOn(crypto.subtle, "importKey");
    const verify = vi.spyOn(crypto.subtle, "verify");
    for (const bytes of [sig.slice(0, 2419), new Uint8Array([...sig, 0])]) {
      const d = decoded(`${h}.${p}.${toBase64Url(bytes)}`);
      expect({ bytes: bytes.length, ok: await verifyJws(d, k.publicJwk) }).toEqual({
        bytes: bytes.length,
        ok: false,
      });
    }
    expect(importKey).not.toHaveBeenCalled();
    expect(verify).not.toHaveBeenCalled();
  });

  it("refuses a PKCS#8 of another length with no import of the key", async () => {
    const { pkcs8 } = await keyOf();
    const importKey = vi.spyOn(crypto.subtle, "importKey");
    expect(await importPrivateKey(new Uint8Array([...pkcs8, 0]), "ML-DSA-44")).toBeNull();
    expect(await importPrivateKey(pkcs8.slice(0, 53), "ML-DSA-44")).toBeNull();
    expect(importKey).not.toHaveBeenCalled();
    expect(await importPrivateKey(pkcs8, "ML-DSA-44")).not.toBeNull();
  });

  it("reports the runtime", () => {
    const all = () => JWS_ALGS.map((alg) => ({ alg, has: runtimeHasJwsAlg(alg) }));
    const others = [
      { alg: "EdDSA", has: true },
      { alg: "ES256", has: true },
      { alg: "RS256", has: true },
    ];
    expect(all()).toEqual([...others, { alg: "ML-DSA-44", has: true }]);
    const own = Object.getOwnPropertyDescriptor(SubtleCrypto, "supports");
    if (!own) throw new Error("SubtleCrypto has no supports");
    Reflect.deleteProperty(SubtleCrypto, "supports");
    try {
      expect(all()).toEqual([...others, { alg: "ML-DSA-44", has: false }]);
    } finally {
      Object.defineProperty(SubtleCrypto, "supports", own);
    }
    // A runtime with no such global at all.
    vi.stubGlobal("SubtleCrypto", undefined);
    expect(all()).toEqual([...others, { alg: "ML-DSA-44", has: false }]);
    // With no property, a bare `SubtleCrypto` throws a ReferenceError. The unstub puts the global back.
    Reflect.deleteProperty(globalThis, "SubtleCrypto");
    expect(all()).toEqual([...others, { alg: "ML-DSA-44", has: false }]);
  });

  it("reports no ML-DSA when the runtime lacks one of the four operations", () => {
    for (const lacks of ["generateKey", "importKey", "sign", "verify"]) {
      const spy = vi
        .spyOn(subtle, "supports")
        .mockImplementation((operation) => operation !== lacks);
      expect({ lacks, has: runtimeHasJwsAlg("ML-DSA-44") }).toEqual({ lacks, has: false });
      spy.mockRestore();
    }
  });

  it("asks the runtime for ML-DSA-44 by its name", () => {
    const spy = vi.spyOn(subtle, "supports").mockReturnValue(true);
    expect(runtimeHasJwsAlg("ML-DSA-44")).toBe(true);
    const algorithm = { name: "ML-DSA-44" };
    expect(spy.mock.calls).toEqual([
      ["generateKey", algorithm],
      ["importKey", algorithm],
      ["sign", algorithm],
      ["verify", algorithm],
    ]);
  });

  it("caps the token", async () => {
    const k = await keyOf();
    const longest = await sign(k, payloadFor(8192));
    expect(longest.length).toBe(8192);
    expect(await verifyJws(decoded(longest), k.publicJwk)).toBe(true);
    await expect(sign(k, payloadFor(8193))).rejects.toThrow(
      /^authtempo: the token has 8193 characters, and the cap is 8192$/,
    );
  });

  it("signs an EdDSA token above the cap, as before ML-DSA-44", async () => {
    const g = await generateSigningKey("EdDSA", "K1");
    const key = await importPrivateKey(g.pkcs8, "EdDSA");
    if (!key) throw new Error("the private key did not import");
    const payload = { p: "x".repeat(6500) };
    const token = await signJws({ alg: "EdDSA", kid: "K1", typ: "JWT", key, payload });
    expect(token.length).toBeGreaterThan(8192);
    // A verifier with no cap takes it: an app can have such a relying party.
    const answer = await jwtVerify(token, await importJWK(g.publicJwk, "EdDSA"));
    expect(answer.payload).toEqual(payload);
  });
});

/** The specifier in a constant keeps the compiler API out of core's typecheck, as in session-pass-sites.test.ts. */
const TS_MODULE = "typescript-api";
const pathOf = (relative: string) =>
  decodeURIComponent(new URL(relative, import.meta.url).pathname);
// biome-ignore lint/suspicious/noExplicitAny: the compiler API stays out of core's typecheck, as in session-pass-sites.test.ts.
type Api = any;

/** The name of the function that holds each type error of `jwk.ts` with `edit` on its text. */
function errorSites(ts: Api, edit: (source: string) => string): string[] {
  const file = pathOf("../src/primitives/jwk.ts");
  const read = ts.readConfigFile(pathOf("../tsconfig.json"), ts.sys.readFile);
  const { options } = ts.parseJsonConfigFileContent(read.config, ts.sys, pathOf("../"));
  const host = ts.createCompilerHost({ ...options, noEmit: true });
  const readFile = host.readFile.bind(host);
  const getSourceFile = host.getSourceFile.bind(host);
  host.getSourceFile = (name: string, target: unknown, ...rest: unknown[]) =>
    name === file
      ? ts.createSourceFile(name, edit(readFile(name)), target, true)
      : getSourceFile(name, target, ...rest);
  const program = ts.createProgram([file], { ...options, noEmit: true }, host);
  const source = program.getSourceFile(file);
  return program.getSemanticDiagnostics(source).map((diagnostic: Api) => {
    const holder = source.statements.find(
      (s: Api) =>
        ts.isFunctionDeclaration(s) && s.pos <= diagnostic.start && diagnostic.start < s.end,
    );
    return holder?.name?.text ?? `outside a function: ${diagnostic.messageText}`;
  });
}

describe("the algorithm switches (plan 17a)", () => {
  it("has no default branch: a fifth algorithm does not compile", async () => {
    const ts = (await import(TS_MODULE)) as Api;
    expect(errorSites(ts, (source) => source)).toEqual([]);
    const fifth = (source: string) => {
      const edited = source.replace(
        /export type JwsAlg =([^;]+);/,
        'type X = "X";export type JwsAlg =$1 | X;',
      );
      if (edited === source) throw new Error("jwk.ts has no JwsAlg to edit");
      return edited;
    };
    const sites = new Set(errorSites(ts, fifth));
    for (const site of ["keyAlgorithm", "signAlgorithm", "jwkForImport"])
      expect({ site, error: sites.has(site) }).toEqual({ site, error: true });
    // The two other functions that read the algorithm.
    expect([...sites].sort()).toEqual([
      "jwkForImport",
      "keyAlgorithm",
      "publicJwkOf",
      "runtimeHasJwsAlg",
      "signAlgorithm",
    ]);
  }, 60_000);
});

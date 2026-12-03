import { getDefaultSupportedAlgorithmIDs } from "@simplewebauthn/server";
import {
  isoBase64URL,
  isoCBOR,
  isoUint8Array,
  parseAuthenticatorData,
} from "@simplewebauthn/server/helpers";
import { describe, expect, it, vi } from "vitest";
import { createAuth } from "../src/create-auth.js";
import { fromBase64Url, toBase64Url } from "../src/primitives/crypto.js";
import { createSimpleWebAuthnSeam, PasskeyAlgorithmError } from "../src/seams/webauthn.js";
import { createMemoryAdapter } from "../src/storage/memory.js";
import { SoftAuthenticator } from "../src/testing/soft-authenticator.js";

// T4-4 blinds the pre-check of the seam: with `blind.alg` set, the key decode
// that the seam imports answers that id at key 3. With an id in the list, the
// pre-check passes. The library verify imports its own decode by a relative
// path (verifyRegistrationResponse.js:6 of 14.0.3, read 2026-12-03), so it
// still reads the real key. Only the list of the library can then refuse.
const blind = vi.hoisted(() => ({ alg: null as number | null }));
vi.mock("@simplewebauthn/server/helpers", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@simplewebauthn/server/helpers")>();
  return {
    ...actual,
    decodeCredentialPublicKey: (...args: Parameters<typeof actual.decodeCredentialPublicKey>) => {
      const key = actual.decodeCredentialPublicKey(...args);
      if (blind.alg !== null) key.set(actual.cose.COSEKEYS.alg, blind.alg);
      return key;
    },
  };
});

/** A value that the CBOR helper of the library encodes. */
type CBORType = Parameters<typeof isoCBOR.encode>[0];

const RP = { rpID: "example.com", rpName: "Example", origin: "https://app.example.com" };
const seam = createSimpleWebAuthnSeam();

/** The seam member, or a failure when the seam does not have it. */
function credentialAlgorithm(publicKey: Uint8Array): number | null {
  const read = seam.credentialAlgorithm;
  if (!read) throw new Error("the default seam has no credentialAlgorithm");
  return read(publicKey);
}

function challenge(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(32));
}

describe("simplewebauthn seam", () => {
  it("builds registration options with the challenge, a discoverable credential, and user verification", async () => {
    const c = challenge();
    const options = await seam.registrationOptions({
      rpID: RP.rpID,
      rpName: RP.rpName,
      userID: new TextEncoder().encode("01USER"),
      userName: "ada@example.com",
      userDisplayName: "ada@example.com",
      challenge: c,
      excludeCredentials: [{ id: "AQID", transports: ["internal"] }],
    });
    expect(options.challenge).toBe(toBase64Url(c));
    expect(options.rp).toEqual({ name: RP.rpName, id: RP.rpID });
    expect(options.user.name).toBe("ada@example.com");
    expect(options.authenticatorSelection).toMatchObject({
      residentKey: "required",
      userVerification: "required",
    });
    expect(options.excludeCredentials).toEqual([
      { id: "AQID", transports: ["internal"], type: "public-key" },
    ]);
    expect(options.pubKeyCredParams.map((p) => p.alg)).toContain(-7);
  });

  it("verifies a registration from the software authenticator and returns the stored shape", async () => {
    const auth = await SoftAuthenticator.create({ rpID: RP.rpID, origin: RP.origin });
    const c = toBase64Url(challenge());
    const reg = await auth.register(c);
    const result = await seam.verifyRegistration({
      response: reg,
      expectedChallenge: c,
      expectedOrigin: [RP.origin],
      expectedRPID: RP.rpID,
    });
    expect(result.id).toBe(auth.credentialId);
    expect(result.counter).toBe(0);
    expect(result.transports).toEqual(["internal"]);
    expect(result.deviceType).toBe("singleDevice");
    expect(result.backedUp).toBe(false);
    expect(result.publicKey.length).toBeGreaterThan(70);
    const backed = await SoftAuthenticator.create({
      rpID: RP.rpID,
      origin: RP.origin,
      backedUp: true,
    });
    const r2 = await seam.verifyRegistration({
      response: await backed.register(c),
      expectedChallenge: c,
      expectedOrigin: [RP.origin],
      expectedRPID: RP.rpID,
    });
    expect(r2.deviceType).toBe("multiDevice");
    expect(r2.backedUp).toBe(true);
  });

  it("rejects a registration with the wrong challenge, origin, or rpID", async () => {
    const auth = await SoftAuthenticator.create({ rpID: RP.rpID, origin: RP.origin });
    const c = toBase64Url(challenge());
    const reg = await auth.register(c);
    const base = {
      response: reg,
      expectedChallenge: c,
      expectedOrigin: [RP.origin],
      expectedRPID: RP.rpID,
    };
    await expect(
      seam.verifyRegistration({ ...base, expectedChallenge: toBase64Url(challenge()) }),
    ).rejects.toThrow();
    await expect(
      seam.verifyRegistration({ ...base, expectedOrigin: ["https://evil.example"] }),
    ).rejects.toThrow();
    await expect(
      seam.verifyRegistration({ ...base, expectedRPID: "evil.example" }),
    ).rejects.toThrow();
  });

  it("builds authentication options for a discoverable credential", async () => {
    const c = challenge();
    const options = await seam.authenticationOptions({ rpID: RP.rpID, challenge: c });
    expect(options.challenge).toBe(toBase64Url(c));
    expect(options.rpId).toBe(RP.rpID);
    expect(options.userVerification).toBe("required");
    expect(options.allowCredentials ?? []).toEqual([]);
  });

  it("verifies an authentication, returns the new counter, and rejects a counter that does not advance", async () => {
    const auth = await SoftAuthenticator.create({ rpID: RP.rpID, origin: RP.origin });
    const regChallenge = toBase64Url(challenge());
    const stored = await seam.verifyRegistration({
      response: await auth.register(regChallenge),
      expectedChallenge: regChallenge,
      expectedOrigin: [RP.origin],
      expectedRPID: RP.rpID,
    });
    const c = toBase64Url(challenge());
    const credential = {
      id: stored.id,
      publicKey: stored.publicKey,
      counter: stored.counter,
      transports: stored.transports,
    };
    const ok = await seam.verifyAuthentication({
      response: await auth.authenticate(c),
      expectedChallenge: c,
      expectedOrigin: [RP.origin],
      expectedRPID: RP.rpID,
      credential,
    });
    expect(ok.newCounter).toBe(1);
    expect(ok.deviceType).toBe("singleDevice");
    // A cloned authenticator replays counter 1 against a stored counter of 1.
    await expect(
      seam.verifyAuthentication({
        response: await auth.authenticate(c, { counter: 1 }),
        expectedChallenge: c,
        expectedOrigin: [RP.origin],
        expectedRPID: RP.rpID,
        credential: { ...credential, counter: 1 },
      }),
    ).rejects.toThrow(/counter/i);
    // A wrong origin and a signature from another key both fail.
    await expect(
      seam.verifyAuthentication({
        response: await auth.authenticate(c, { origin: "https://evil.example" }),
        expectedChallenge: c,
        expectedOrigin: [RP.origin],
        expectedRPID: RP.rpID,
        credential,
      }),
    ).rejects.toThrow();
    const other = await SoftAuthenticator.create({ rpID: RP.rpID, origin: RP.origin });
    const forged = await other.authenticate(c);
    forged.id = auth.credentialId;
    forged.rawId = auth.credentialId;
    await expect(
      seam.verifyAuthentication({
        response: forged,
        expectedChallenge: c,
        expectedOrigin: [RP.origin],
        expectedRPID: RP.rpID,
        credential,
      }),
    ).rejects.toThrow(/authentication not verified/);
    expect(fromBase64Url(stored.id)).toHaveLength(16);
  });

  it("rejects a registration and an authentication without user verification", async () => {
    const auth = await SoftAuthenticator.create({ rpID: RP.rpID, origin: RP.origin });
    auth.userVerified = false;
    const regChallenge = toBase64Url(challenge());
    await expect(
      seam.verifyRegistration({
        response: await auth.register(regChallenge),
        expectedChallenge: regChallenge,
        expectedOrigin: [RP.origin],
        expectedRPID: RP.rpID,
      }),
    ).rejects.toThrow(/user verification/i);
    auth.userVerified = true;
    const stored = await seam.verifyRegistration({
      response: await auth.register(regChallenge),
      expectedChallenge: regChallenge,
      expectedOrigin: [RP.origin],
      expectedRPID: RP.rpID,
    });
    auth.userVerified = false;
    const c = toBase64Url(challenge());
    await expect(
      seam.verifyAuthentication({
        response: await auth.authenticate(c),
        expectedChallenge: c,
        expectedOrigin: [RP.origin],
        expectedRPID: RP.rpID,
        credential: {
          id: stored.id,
          publicKey: stored.publicKey,
          counter: stored.counter,
          transports: stored.transports,
        },
      }),
    ).rejects.toThrow(/user verification/i);
  });

  it("puts the given credentials in allowCredentials, with their transports (plan 12c)", async () => {
    const options = await seam.authenticationOptions({
      rpID: "example.com",
      challenge: new Uint8Array(32),
      allowCredentials: [
        { id: "AQID", transports: ["internal"] },
        { id: "BAUG", transports: null },
      ],
    });
    expect(options.allowCredentials).toEqual([
      { id: "AQID", type: "public-key", transports: ["internal"] },
      { id: "BAUG", type: "public-key" },
    ]);
    expect(options.userVerification).toBe("required");
    const none = await seam.authenticationOptions({
      rpID: "example.com",
      challenge: new Uint8Array(32),
    });
    expect(none.allowCredentials ?? []).toEqual([]);
  });
});

describe("simplewebauthn seam with passkey.algorithms (plan 16a Task 4)", () => {
  const optionsInput = {
    rpID: RP.rpID,
    rpName: RP.rpName,
    userID: new TextEncoder().encode("01USER"),
    userName: "ada@example.com",
    userDisplayName: "ada@example.com",
    excludeCredentials: [],
  };

  /** A registration response of a soft key, with its challenge. */
  async function registration(algorithm: "ES256" | "RS256" | "EdDSA") {
    const auth = await SoftAuthenticator.create({ rpID: RP.rpID, origin: RP.origin, algorithm });
    const c = toBase64Url(challenge());
    return {
      response: await auth.register(c),
      expectedChallenge: c,
      expectedOrigin: [RP.origin],
      expectedRPID: RP.rpID,
    };
  }

  /**
   * A real ES256 registration response with its COSE key changed by `change`.
   * The rest of the authenticator data stays as the soft authenticator made it.
   */
  async function changedKey(change: (key: Map<number, CBORType>) => void) {
    const input = await registration("ES256");
    const attestation = isoCBOR.decodeFirst<Map<string, CBORType>>(
      isoBase64URL.toBuffer(input.response.response.attestationObject),
    );
    const authData = attestation.get("authData") as Uint8Array<ArrayBuffer>;
    const keyBytes = parseAuthenticatorData(authData).credentialPublicKey;
    if (!keyBytes) throw new Error("the soft authenticator gave no key");
    // rpIdHash 32, flags 1, counter 4, AAGUID 16, then a 2-byte id length and the id.
    const keyStart = 55 + new DataView(authData.buffer, authData.byteOffset).getUint16(53);
    const key = isoCBOR.decodeFirst<Map<number, CBORType>>(keyBytes);
    change(key);
    attestation.set(
      "authData",
      isoUint8Array.concat([
        authData.slice(0, keyStart),
        isoCBOR.encode(key),
        authData.slice(keyStart + keyBytes.length),
      ]),
    );
    input.response.response.attestationObject = isoBase64URL.fromBuffer(
      isoCBOR.encode(attestation),
    );
    return input;
  }

  /** The error of a rejected promise, or null when it resolves. */
  async function refusal(p: Promise<unknown>): Promise<unknown> {
    try {
      await p;
      return null;
    } catch (e) {
      return e;
    }
  }

  it("T4-1 offers the list in its order", async () => {
    const options = await seam.registrationOptions({
      ...optionsInput,
      challenge: challenge(),
      algorithms: [-8, -7],
    });
    expect(options.pubKeyCredParams).toEqual([
      { alg: -8, type: "public-key" },
      { alg: -7, type: "public-key" },
    ]);
  });

  it("T4-2 offers the library default with no list", async () => {
    const options = await seam.registrationOptions({ ...optionsInput, challenge: challenge() });
    expect(options.pubKeyCredParams.map((p) => p.alg)).toEqual(getDefaultSupportedAlgorithmIDs());
  });

  it("T4-3 refuses a key outside the list before the library verify", async () => {
    const input = await registration("RS256");
    const error = await refusal(seam.verifyRegistration({ ...input, algorithms: [-8, -7] }));
    expect(error).toBeInstanceOf(PasskeyAlgorithmError);
    expect((error as PasskeyAlgorithmError).algorithm).toBe(-257);
  });

  it("T4-4 gives the list to the library, which refuses alone when the pre-check passes", async () => {
    const input = await registration("RS256");
    blind.alg = -7;
    try {
      const error = await refusal(seam.verifyRegistration({ ...input, algorithms: [-8, -7] }));
      expect(error).toBeInstanceOf(Error);
      expect(error).not.toBeInstanceOf(PasskeyAlgorithmError);
      expect((error as Error).message).toMatch(/Unexpected public key alg "-257"/);
    } finally {
      blind.alg = null;
    }
  });

  it("T4-8 fails closed when the list is set and the key names no integer algorithm", async () => {
    const absent = await changedKey((key) => key.delete(3));
    const fraction = await changedKey((key) => key.set(3, -7.5));
    for (const input of [absent, fraction]) {
      const error = await refusal(seam.verifyRegistration({ ...input, algorithms: [-8, -7] }));
      expect(error).not.toBeInstanceOf(PasskeyAlgorithmError);
      expect((error as Error).message).toBe("the seam cannot read the passkey key algorithm");
    }
  });

  it("T4-5 verifies an RS256 key with no list, as before", async () => {
    const input = await registration("RS256");
    await expect(seam.verifyRegistration(input)).resolves.toMatchObject({ counter: 0 });
  });

  it("T4-6 reads the algorithm of the stored ES256, RS256, and EdDSA keys", async () => {
    const read = async (algorithm: "ES256" | "RS256" | "EdDSA") =>
      credentialAlgorithm((await seam.verifyRegistration(await registration(algorithm))).publicKey);
    expect(await read("ES256")).toBe(-7);
    expect(await read("RS256")).toBe(-257);
    expect(await read("EdDSA")).toBe(-8);
  });

  it("T4-7 answers null for bytes that do not decode or hold no integer at key 3", () => {
    // CBOR: a map of one entry, key 3, the text "x".
    const textAlg = new Uint8Array([0xa1, 0x03, 0x61, 0x78]);
    for (const bytes of [new Uint8Array([0]), new Uint8Array(), textAlg]) {
      expect(() => credentialAlgorithm(bytes)).not.toThrow();
      expect(credentialAlgorithm(bytes)).toBeNull();
    }
  });

  it("starts createAuth with a list and the default seam", () => {
    const start = () =>
      createAuth({
        baseURL: "https://api.example.com",
        secret: toBase64Url(crypto.getRandomValues(new Uint8Array(32))),
        trustedOrigins: ["https://app.example.com"],
        storage: createMemoryAdapter(),
        mail: { send: async () => {} },
        passkey: {
          rpID: "api.example.com",
          rpName: "Example",
          origins: ["https://api.example.com"],
          algorithms: [-8, -7],
        },
      });
    expect(start).not.toThrow();
  });
});

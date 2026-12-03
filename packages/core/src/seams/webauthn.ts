import {
  type AuthenticationResponseJSON,
  generateAuthenticationOptions,
  generateRegistrationOptions,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  type RegistrationResponseJSON,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from "@simplewebauthn/server";
// Read on 2026-12-03 in @simplewebauthn/server 14.0.3: the package export
// "./helpers" maps to esm/helpers/index.js. It exports these four names and
// the namespace `cose`, where `COSEKEYS.alg` is 3. The library verify reads
// the key algorithm with the same helpers (verifyRegistrationResponse.js:131-139).
import {
  cose,
  decodeAttestationObject,
  decodeCredentialPublicKey,
  isoBase64URL,
  parseAuthenticatorData,
} from "@simplewebauthn/server/helpers";

export type {
  AuthenticationResponseJSON,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
};

export type PasskeyDeviceType = "singleDevice" | "multiDevice";

export interface StoredCredential {
  /** base64url credential id */
  id: string;
  /** COSE public key bytes */
  publicKey: Uint8Array;
  counter: number;
  transports: string[] | null;
}

export interface RegistrationOptionsInput {
  rpID: string;
  rpName: string;
  userID: Uint8Array;
  userName: string;
  userDisplayName: string;
  /** 32 random bytes from the engine. The options carry its base64url form. */
  challenge: Uint8Array;
  excludeCredentials: { id: string; transports: string[] | null }[];
  /**
   * The COSE algorithm ids of `passkey.algorithms` (plan 16a). The options
   * offer exactly this list, in its order. Absent: the library default.
   */
  algorithms?: readonly number[];
}

export interface VerifyRegistrationInput {
  response: RegistrationResponseJSON;
  /** base64url, the same string the options carried */
  expectedChallenge: string;
  expectedOrigin: string[];
  expectedRPID: string;
  /**
   * The COSE algorithm ids of `passkey.algorithms` (plan 16a). A key of
   * another algorithm throws `PasskeyAlgorithmError`. Absent: the library
   * default.
   */
  algorithms?: readonly number[];
}

/**
 * A registration or an assertion with a key algorithm outside
 * `passkey.algorithms` (plan 16a). `algorithm` is null when the key bytes
 * name no algorithm that the seam can read. At registration, `algorithm` is
 * a value of the response that no library check has verified yet: the
 * default seam throws before the challenge, origin, and signature checks.
 */
export class PasskeyAlgorithmError extends Error {
  readonly algorithm: number | null;
  constructor(algorithm: number | null) {
    super(
      algorithm === null
        ? "the passkey key names no algorithm that the seam can read"
        : `the passkey key algorithm ${algorithm} is not in passkey.algorithms`,
    );
    this.name = "PasskeyAlgorithmError";
    this.algorithm = algorithm;
  }
}

export interface RegisteredPasskey {
  id: string;
  publicKey: Uint8Array;
  counter: number;
  transports: string[] | null;
  deviceType: PasskeyDeviceType;
  backedUp: boolean;
}

export interface AuthenticationOptionsInput {
  rpID: string;
  challenge: Uint8Array;
  /**
   * The credentials that may answer (plan 12c): the user's passkeys for a
   * second-factor ceremony. Absent or empty for a sign-in, which takes any
   * discoverable credential.
   */
  allowCredentials?: { id: string; transports: string[] | null }[];
}

export interface VerifyAuthenticationInput {
  response: AuthenticationResponseJSON;
  expectedChallenge: string;
  expectedOrigin: string[];
  expectedRPID: string;
  credential: StoredCredential;
}

export interface AuthenticatedPasskey {
  newCounter: number;
  deviceType: PasskeyDeviceType;
  backedUp: boolean;
}

/**
 * The one place that imports @simplewebauthn/server. The engine runs both
 * ceremonies through this interface, so a test injects a fake and a
 * replacement library plugs into the same four calls. Both ceremonies
 * require user verification; a passkey is a discoverable credential.
 */
export interface WebAuthnSeam {
  registrationOptions(
    input: RegistrationOptionsInput,
  ): Promise<PublicKeyCredentialCreationOptionsJSON>;
  /** Throws on any failure: challenge, origin, rpID, attestation, or key. */
  verifyRegistration(input: VerifyRegistrationInput): Promise<RegisteredPasskey>;
  authenticationOptions(
    input: AuthenticationOptionsInput,
  ): Promise<PublicKeyCredentialRequestOptionsJSON>;
  /** Throws on any failure, including a signature counter that does not advance. */
  verifyAuthentication(input: VerifyAuthenticationInput): Promise<AuthenticatedPasskey>;
  /**
   * The COSE algorithm id of stored COSE key bytes, or null when the bytes
   * name none (plan 16a). Core reads it after a registration and before each
   * assertion check, so core keeps `passkey.algorithms` and not only the
   * library. Required while `passkey.algorithms` is set. Core reads a throw
   * as null, so a key that the member cannot decode is refused.
   */
  credentialAlgorithm?(publicKey: Uint8Array): number | null;
}

/**
 * The COSE algorithm id at key 3 of COSE key bytes, or null when the bytes
 * do not decode or hold no integer there. It never throws.
 */
function keyAlgorithm(publicKey: Uint8Array): number | null {
  try {
    const key = decodeCredentialPublicKey(publicKey as Uint8Array<ArrayBuffer>);
    const alg: unknown = key.get(cose.COSEKEYS.alg);
    return typeof alg === "number" && Number.isInteger(alg) ? alg : null;
  } catch {
    return null;
  }
}

/** The key algorithm of a registration response, or null when the seam cannot read one. */
function responseAlgorithm(response: RegistrationResponseJSON): number | null {
  try {
    const attestation = decodeAttestationObject(
      isoBase64URL.toBuffer(response.response.attestationObject),
    );
    const key = parseAuthenticatorData(attestation.get("authData")).credentialPublicKey;
    return key ? keyAlgorithm(key) : null;
  } catch {
    return null;
  }
}

export function createSimpleWebAuthnSeam(): WebAuthnSeam {
  return {
    registrationOptions(input) {
      return generateRegistrationOptions({
        rpID: input.rpID,
        rpName: input.rpName,
        userID: input.userID as Uint8Array<ArrayBuffer>,
        userName: input.userName,
        userDisplayName: input.userDisplayName,
        challenge: input.challenge as Uint8Array<ArrayBuffer>,
        attestationType: "none",
        excludeCredentials: input.excludeCredentials.map((c) => ({
          id: c.id,
          ...(c.transports ? { transports: c.transports } : {}),
        })),
        authenticatorSelection: { residentKey: "required", userVerification: "required" },
        ...(input.algorithms ? { supportedAlgorithmIDs: [...input.algorithms] } : {}),
      });
    },
    async verifyRegistration(input) {
      const allowed = input.algorithms;
      if (allowed) {
        // The pre-check (plan 16a D1). A key outside the list throws a typed
        // error before the library verify, which throws only a plain Error.
        // It fails closed: a key that the seam cannot read throws a plain
        // Error (passkey_failed), so the library is never the only guard.
        const alg = responseAlgorithm(input.response);
        if (alg === null) throw new Error("the seam cannot read the passkey key algorithm");
        if (!allowed.includes(alg)) throw new PasskeyAlgorithmError(alg);
      }
      const result = await verifyRegistrationResponse({
        response: input.response,
        expectedChallenge: input.expectedChallenge,
        expectedOrigin: input.expectedOrigin,
        expectedRPID: input.expectedRPID,
        requireUserVerification: true,
        // The library refuses a key outside the list too.
        ...(allowed ? { supportedAlgorithmIDs: [...allowed] } : {}),
      });
      if (!result.verified) throw new Error("registration not verified");
      const info = result.registrationInfo;
      return {
        id: info.credential.id,
        publicKey: info.credential.publicKey,
        counter: info.credential.counter,
        transports: info.credential.transports ?? null,
        deviceType: info.credentialDeviceType,
        backedUp: info.credentialBackedUp,
      };
    },
    authenticationOptions(input) {
      return generateAuthenticationOptions({
        rpID: input.rpID,
        challenge: input.challenge as Uint8Array<ArrayBuffer>,
        userVerification: "required",
        // The same mapping as `excludeCredentials` of the registration.
        allowCredentials: (input.allowCredentials ?? []).map((c) => ({
          id: c.id,
          ...(c.transports ? { transports: c.transports } : {}),
        })),
      });
    },
    async verifyAuthentication(input) {
      const result = await verifyAuthenticationResponse({
        response: input.response,
        expectedChallenge: input.expectedChallenge,
        expectedOrigin: input.expectedOrigin,
        expectedRPID: input.expectedRPID,
        credential: {
          id: input.credential.id,
          publicKey: input.credential.publicKey as Uint8Array<ArrayBuffer>,
          counter: input.credential.counter,
          ...(input.credential.transports ? { transports: input.credential.transports } : {}),
        },
        requireUserVerification: true,
      });
      if (!result.verified) throw new Error("authentication not verified");
      const info = result.authenticationInfo;
      return {
        newCounter: info.newCounter,
        deviceType: info.credentialDeviceType,
        backedUp: info.credentialBackedUp,
      };
    },
    credentialAlgorithm: keyAlgorithm,
  };
}

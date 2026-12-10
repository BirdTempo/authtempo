import { describe, expect, it } from "vitest";
import { type ResolvedConfig, resolveConfig } from "../src/config.js";
import {
  approvalPasskeyChallenge,
  approvalPasskeyState,
  passkeyRegistrationOptions,
  verifyPasskeyRegistration,
} from "../src/engine/passkeys.js";
import { newId } from "../src/primitives/ids.js";
import {
  AGENT_APPROVAL_PASSKEY_AGE_MINUTES,
  AGENT_APPROVAL_PREFIX,
  type UserRow,
} from "../src/schema.js";
import {
  SoftAuthenticator,
  type SoftAuthenticatorOptions,
  TEST_SECRET,
} from "../src/testing/soft-authenticator.js";
import { APP_ORIGIN, BASE_URL, makeAuth, sessionFor } from "./helpers.js";

/**
 * The options of the passkey proof of one approval (plan 14d Task 1, contract section 4):
 * `approvalPasskeyChallenge`. Each passkey comes from a registration of a `SoftAuthenticator`
 * through the engine, as `reauth-proofs.test.ts` does.
 */

const RP = { rpID: "example.com", rpName: "Example", origins: [APP_ORIGIN] };
const IP = "203.0.113.7";
const CHALLENGE_TTL_MS = 5 * 60_000;
/** The answers of `approvalPasskeyState` with no young passkey (rule A, ruling P29). */
const HAS = { hasPasskey: true, passkeyReadyAt: null };
const NONE = { hasPasskey: false, passkeyReadyAt: null };

type Auth = ReturnType<typeof makeAuth>;
type Algorithm = NonNullable<SoftAuthenticatorOptions["algorithm"]>;

/**
 * A config on the store and the clock of `auth` with `passkey.algorithms` [-8, -7] (plan 16a):
 * an app that sets the list after its users registered, as `passkey-algorithms.test.ts` does.
 * An RS256 passkey of `auth` is then a passkey of a removed algorithm.
 */
function listed(auth: Auth): ResolvedConfig {
  return resolveConfig({
    baseURL: BASE_URL,
    secret: TEST_SECRET,
    trustedOrigins: [APP_ORIGIN],
    storage: auth.storage,
    clock: auth.clock,
    mail: { send: async () => {} },
    passkey: { ...RP, algorithms: [-8, -7] },
  });
}

/**
 * A passkey of `user`, by a registration through the engine. Then the clock moves past the age
 * of rule A: these configs have no `agents.approval`, so the default of `passkeyAgeMinutes`
 * (1440) applies, and the rows of this file test the options of the branch before rule A.
 * Rule A has its own file, `passkey-age.test.ts`.
 */
async function registered(
  auth: Pick<Auth, "config" | "clock">,
  user: UserRow,
  algorithm: Algorithm = "ES256",
): Promise<SoftAuthenticator> {
  const soft = await SoftAuthenticator.create({ rpID: RP.rpID, origin: APP_ORIGIN, algorithm });
  const options = await passkeyRegistrationOptions(auth.config, {
    session: await sessionFor(auth.config, user),
  });
  if (!options.ok) throw new Error(options.code);
  const r = await verifyPasskeyRegistration(auth.config, {
    session: await sessionFor(auth.config, user),
    response: await soft.register(options.value.challenge, new TextEncoder().encode(user.id)),
  });
  if (!r.ok) throw new Error(r.code);
  auth.clock.advance(AGENT_APPROVAL_PASSKEY_AGE_MINUTES.default * 60_000);
  return soft;
}

/** The challenge rows that no registration wrote. */
async function approvalRows(auth: Auth) {
  const rows = await auth.storage.findMany("verification", [
    { field: "purpose", op: "eq", value: "passkey-challenge" },
  ]);
  return rows.filter((v) => (v.data as { kind?: unknown }).kind !== "registration");
}

describe("approvalPasskeyChallenge (plan 14d Task 1)", () => {
  it("challenge: U with 2 passkeys: allowCredentials 2; one row of kind approval, bound to U and R, for 5 minutes", async () => {
    const auth = makeAuth({ passkey: RP });
    const u = await auth.seedUser("ada@example.com");
    const one = await registered(auth, u);
    const two = await registered(auth, u);
    const r = AGENT_APPROVAL_PREFIX + newId(auth.clock.now());
    auth.clock.advance(1000);
    const now = auth.clock.now();
    const out = await approvalPasskeyChallenge(auth.config, { user: u, approvalId: r, ip: IP });
    if (!out.ok) throw new Error(out.code);
    expect(out.value.allowCredentials?.map((c) => c.id).sort()).toEqual(
      [one.credentialId, two.credentialId].sort(),
    );
    expect(await approvalRows(auth)).toEqual([
      expect.objectContaining({
        purpose: "passkey-challenge",
        identifier: u.id,
        data: { kind: "approval", approvalId: r },
        expiresAt: new Date(now.getTime() + CHALLENGE_TTL_MS),
        consumedAt: null,
      }),
    ]);
  });

  it("unavailable: U with no passkey: approval_presence_unavailable 409; no row", async () => {
    const auth = makeAuth({ passkey: RP });
    const u = await auth.seedUser("ada@example.com");
    const r = AGENT_APPROVAL_PREFIX + newId(auth.clock.now());
    expect(await approvalPasskeyChallenge(auth.config, { user: u, approvalId: r, ip: IP })).toEqual(
      { ok: false, code: "approval_presence_unavailable", status: 409 },
    );
    expect(await approvalRows(auth)).toEqual([]);
  });

  it("options limit: 30 calls from one IP pass; the 31st answers rate_limited; 30 rows", async () => {
    const auth = makeAuth({ passkey: RP });
    const u = await auth.seedUser("ada@example.com");
    await registered(auth, u);
    const r = AGENT_APPROVAL_PREFIX + newId(auth.clock.now());
    for (let i = 0; i < 30; i++)
      expect(
        (await approvalPasskeyChallenge(auth.config, { user: u, approvalId: r, ip: IP })).ok,
      ).toBe(true);
    expect(await approvalPasskeyChallenge(auth.config, { user: u, approvalId: r, ip: IP })).toEqual(
      { ok: false, code: "rate_limited", status: 429 },
    );
    expect(await approvalRows(auth)).toHaveLength(30);
  });

  it("off: with no passkey config: not_found; no row", async () => {
    const auth = makeAuth();
    const u = await auth.seedUser("ada@example.com");
    const r = AGENT_APPROVAL_PREFIX + newId(auth.clock.now());
    expect(await approvalPasskeyChallenge(auth.config, { user: u, approvalId: r, ip: IP })).toEqual(
      { ok: false, code: "not_found", status: 404 },
    );
    expect(await approvalRows(auth)).toEqual([]);
  });

  it("removed algorithm (M4): U's only passkey is RS256 and the list is [-8, -7]: approval_presence_unavailable; no row; approvalPasskeyState { false, null }", async () => {
    const auth = makeAuth({ passkey: RP });
    const u = await auth.seedUser("ada@example.com");
    await registered(auth, u, "RS256");
    const config = listed(auth);
    const r = AGENT_APPROVAL_PREFIX + newId(auth.clock.now());
    // With no list the same passkey counts.
    expect(await approvalPasskeyState(auth.config, u.id)).toEqual(HAS);
    expect(await approvalPasskeyState(config, u.id)).toEqual(NONE);
    expect(await approvalPasskeyChallenge(config, { user: u, approvalId: r, ip: IP })).toEqual({
      ok: false,
      code: "approval_presence_unavailable",
      status: 409,
    });
    expect(await approvalRows(auth)).toEqual([]);
  });

  it("one admitted (M4): U has an RS256 passkey and an ES256 passkey, the list is [-8, -7]: allowCredentials holds the ES256 one only; approvalPasskeyState { true, null }", async () => {
    const auth = makeAuth({ passkey: RP });
    const u = await auth.seedUser("ada@example.com");
    await registered(auth, u, "RS256");
    const es = await registered(auth, u, "ES256");
    const config = listed(auth);
    const r = AGENT_APPROVAL_PREFIX + newId(auth.clock.now());
    expect(await approvalPasskeyState(config, u.id)).toEqual(HAS);
    const out = await approvalPasskeyChallenge(config, { user: u, approvalId: r, ip: IP });
    if (!out.ok) throw new Error(out.code);
    expect(out.value.allowCredentials?.map((c) => c.id)).toEqual([es.credentialId]);
  });

  it("approvalPasskeyState: { false, null } with no passkey and with no passkey config", async () => {
    const auth = makeAuth({ passkey: RP });
    const u = await auth.seedUser("ada@example.com");
    expect(await approvalPasskeyState(auth.config, u.id)).toEqual(NONE);
    const off = makeAuth();
    expect(await approvalPasskeyState(off.config, u.id)).toEqual(NONE);
  });
});

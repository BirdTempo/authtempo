import { describe, expect, it } from "vitest";
import {
  approvalPasskeyChallenge,
  passkeyRegistrationOptions,
  verifyPasskeyRegistration,
} from "../src/engine/passkeys.js";
import { newId } from "../src/primitives/ids.js";
import { AGENT_APPROVAL_PREFIX, type UserRow } from "../src/schema.js";
import { SoftAuthenticator } from "../src/testing/soft-authenticator.js";
import { APP_ORIGIN, makeAuth, sessionFor } from "./helpers.js";

/**
 * The options of the passkey proof of one approval (plan 14d Task 1, contract section 4):
 * `approvalPasskeyChallenge`. Each passkey comes from a registration of a `SoftAuthenticator`
 * through the engine, as `reauth-proofs.test.ts` does.
 */

const RP = { rpID: "example.com", rpName: "Example", origins: [APP_ORIGIN] };
const IP = "203.0.113.7";
const CHALLENGE_TTL_MS = 5 * 60_000;

type Auth = ReturnType<typeof makeAuth>;

async function registered(auth: Auth, user: UserRow): Promise<SoftAuthenticator> {
  const soft = await SoftAuthenticator.create({ rpID: RP.rpID, origin: APP_ORIGIN });
  const options = await passkeyRegistrationOptions(auth.config, {
    session: await sessionFor(auth.config, user),
  });
  if (!options.ok) throw new Error(options.code);
  const r = await verifyPasskeyRegistration(auth.config, {
    session: await sessionFor(auth.config, user),
    response: await soft.register(options.value.challenge, new TextEncoder().encode(user.id)),
  });
  if (!r.ok) throw new Error(r.code);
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
});

import { describe, expect, it } from "vitest";
import type { ApprovalPresence } from "../src/config.js";
import {
  type ApprovalProof,
  type DecideApprovalInput,
  decideApproval,
} from "../src/engine/agent-approval.js";
import {
  approvalPasskeyChallenge,
  approvalPasskeyState,
  passkeyAuthenticationOptions,
  passkeyRegistrationOptions,
  reauthPasskeyChallenge,
  secondFactorPasskeyOptions,
  verifyPasskeyRegistration,
} from "../src/engine/passkeys.js";
import { createSession } from "../src/engine/sessions.js";
import { detailsHashOf } from "../src/primitives/canonical-json.js";
import { fromBase64Url, sha256Hex, toBase64Url } from "../src/primitives/crypto.js";
import { newId } from "../src/primitives/ids.js";
import { AGENT_APPROVAL_PREFIX, type AgentApprovalRow, type UserRow } from "../src/schema.js";
import { createSimpleWebAuthnSeam, type WebAuthnSeam } from "../src/seams/webauthn.js";
import {
  type SoftAuthenticationResponse,
  SoftAuthenticator,
} from "../src/testing/soft-authenticator.js";
import { callsOf, grantOf, grantWorld, type World } from "./agent-use-world.js";
import { APP_ORIGIN, BASE_URL, sessionFor } from "./helpers.js";
import { signedIn } from "./oauth-helpers.js";

/**
 * The proof of presence of an allow (plan 14d Task 1, contract sections 3 and 4, rulings P2,
 * P3, P5, P6, P11, and D-R1 to D-R3). U holds the live root grant G of the client "Mail app",
 * from a real delegation at the token route; V is another user. Each passkey comes from a
 * registration of a `SoftAuthenticator` through the engine, as `reauth-proofs.test.ts` does.
 * Each pending row comes from `asked`, with the fields of the ask of plan 14c (the world of
 * `agent-approval-decide.test.ts`).
 */

const MINUTE_MS = 60_000;
const WINDOW_MS = 5 * MINUTE_MS;
// Ruling P21: mode "passkey" needs the origin of baseURL in `origins`. The assertions of this
// file come from the trusted app origin, which stays allowed beside it.
const RP = { rpID: "example.com", rpName: "Example", origins: [BASE_URL, APP_ORIGIN] };
const IP = "203.0.113.7";

const NOT_FOUND = { ok: false, code: "not_found", status: 404 };
const INVALID = { ok: false, code: "invalid_body", status: 400 };
const NOT_FRESH = { ok: false, code: "session_not_fresh", status: 403 };
const REQUIRED = { ok: false, code: "approval_presence_required", status: 403 };
const FAILED = { ok: false, code: "approval_presence_failed", status: 403 };
const APPROVED = { ok: true, value: { state: "approved" } };
const DENIED = { ok: true, value: { state: "denied" } };

const ALLOW_CALLS = ["findOne:agentApproval", "findOne:agentGrant", "update:agentApproval"];
const PROOF_CALLS = [
  "findOne:agentApproval",
  "findOne:agentGrant",
  "findOne:verification",
  "update:verification",
  "findOne:passkey",
  "update:passkey",
  "update:agentApproval",
];

/** A pending approval of the grant `gid`, as the ask of plan 14c Task 4 writes it. */
async function asked(h: World, gid: string): Promise<AgentApprovalRow> {
  const grant = await grantOf(h, gid);
  const approval = h.config.agents?.approval;
  if (!approval) throw new Error("approval is off");
  const now = h.clock.now();
  const hash = await detailsHashOf({ to: "team@example.com", subject: "Weekly report" });
  if (hash === null) throw new Error("no hash");
  return h.storage.create("agentApproval", {
    id: AGENT_APPROVAL_PREFIX + newId(now),
    grantId: grant.id,
    userId: grant.userId,
    clientId: grant.clientId,
    tool: "send_mail",
    summary: "Send the weekly report",
    detailsHash: hash,
    state: "pending",
    expiresAt: new Date(now.getTime() + approval.ttlMinutes * MINUTE_MS),
    decidedAt: null,
    notifyDueAt: null,
    createdAt: now,
    updatedAt: now,
  });
}

/**
 * The seam of the product, with an assertion check that accepts each assertion: a replaced
 * seam that does not check user verification. The registration stays the real one.
 */
function acceptingSeam(): WebAuthnSeam {
  const seam = createSimpleWebAuthnSeam();
  return {
    ...seam,
    verifyAuthentication: async (input) => ({
      newCounter: input.credential.counter + 1,
      deviceType: "singleDevice",
      backedUp: false,
    }),
  };
}

/**
 * U, G, the pending R of G, the session of V, and the mode `presence`. Mode `"passkey"` sets
 * `passkeyAgeMinutes: 0`: the rows of this file test the proof of the branch before rule A, and
 * each registers a passkey and uses it at once. Rule A has its own file, `passkey-age.test.ts`.
 */
async function presenceWorld(presence: ApprovalPresence, webauthn?: WebAuthnSeam) {
  const w = await grantWorld(null, {
    passkey: RP,
    agents: {
      approval: { presence, ...(presence === "passkey" ? { passkeyAgeMinutes: 0 } : {}) },
    },
    ...(webauthn ? { webauthn } : {}),
  });
  const r = await asked(w.h, w.gid);
  const v = await signedIn(w.h, "bob@example.com");
  return { ...w, u: w.s.user, v, r };
}

/** A passkey of `user`, by a registration through the engine. */
async function registered(h: World, user: UserRow): Promise<SoftAuthenticator> {
  const soft = await SoftAuthenticator.create({ rpID: RP.rpID, origin: APP_ORIGIN });
  const options = await passkeyRegistrationOptions(h.config, {
    session: await sessionFor(h.config, user),
  });
  if (!options.ok) throw new Error(options.code);
  const r = await verifyPasskeyRegistration(h.config, {
    session: await sessionFor(h.config, user),
    response: await soft.register(options.value.challenge, new TextEncoder().encode(user.id)),
  });
  if (!r.ok) throw new Error(r.code);
  return soft;
}

/** The assertion of `soft` over the challenge of `approvalPasskeyChallenge` for `approvalId`. */
async function assertionFor(
  h: World,
  user: UserRow,
  approvalId: string,
  soft: SoftAuthenticator,
): Promise<SoftAuthenticationResponse> {
  const o = await approvalPasskeyChallenge(h.config, { user, approvalId, ip: null });
  if (!o.ok) throw new Error(o.code);
  return soft.authenticate(o.value.challenge);
}

/** The in-process api of the decide. */
function decideOf(h: World): (input: DecideApprovalInput) => ReturnType<typeof decideApproval> {
  const decide = h.auth.api.oauth?.decideApproval;
  if (!decide) throw new Error("decideApproval is off");
  return decide;
}

async function rowOf(h: World, id: string) {
  const row = await h.storage.findOne("agentApproval", [{ field: "id", op: "eq", value: id }]);
  if (!row) throw new Error(`no approval ${id}`);
  return row;
}

/** The `agents.approval` events after the first `from` events. */
async function approvalEvents(h: World, from: number) {
  return (await h.events()).slice(from).filter((e) => e.name === "agents.approval");
}

/** The challenge row of the assertion `a`. */
async function challengeRowOf(h: World, a: SoftAuthenticationResponse) {
  const { challenge } = JSON.parse(
    new TextDecoder().decode(fromBase64Url(a.response.clientDataJSON)),
  ) as { challenge: string };
  const rows = await h.storage.findMany("verification", [
    { field: "purpose", op: "eq", value: "passkey-challenge" },
  ]);
  const hash = await sha256Hex(challenge);
  const row = rows.find((v) => v.valueHash === hash);
  if (!row) throw new Error("no challenge row");
  return row;
}

/** The assertion `a` with the authenticator data `data`. */
function withData(a: SoftAuthenticationResponse, data: string): SoftAuthenticationResponse {
  return { ...a, response: { ...a.response, authenticatorData: data } };
}

/** The authenticator data of `a` with the flag bits `bits` of byte 32 cleared. */
function clearedFlags(a: SoftAuthenticationResponse, bits: number): string {
  const bytes = fromBase64Url(a.response.authenticatorData);
  bytes[32] = (bytes[32] ?? 0) & ~bits;
  return toBase64Url(bytes);
}

const MODES: ApprovalPresence[] = ["none", "fresh", "passkey"];

describe("the presence rule of an allow (plan 14d Task 1)", () => {
  it("none: an allow with no proof, and with the proof of a stale session of V: approved; 3 calls; presence none", async () => {
    const { h, gid, u, v, r } = await presenceWorld("none");
    const r2 = await asked(h, gid);
    const from = (await h.events()).length;
    const first = await callsOf(h, () =>
      decideOf(h)({ userId: u.id, approvalId: r.id, decision: "allow" }),
    );
    expect(first).toEqual({ value: APPROVED, calls: ALLOW_CALLS });
    h.clock.advance(WINDOW_MS + MINUTE_MS);
    const stale = await callsOf(h, () =>
      decideOf(h)({
        userId: u.id,
        approvalId: r2.id,
        decision: "allow",
        proof: { session: v.session },
      }),
    );
    expect(stale).toEqual({ value: APPROVED, calls: ALLOW_CALLS });
    expect(await approvalEvents(h, from)).toEqual([
      expect.objectContaining({ name: "agents.approval", change: "approved", presence: "none" }),
      expect.objectContaining({ name: "agents.approval", change: "approved", presence: "none" }),
    ]);
  });

  it("shape (D-R1): in each mode a proof of another form answers invalid_body with 0 calls, for an allow and a deny", async () => {
    const shapes: unknown[] = [
      "x",
      null,
      {},
      { session: null },
      { session: { id: "s", freshAt: null } },
      { session: { id: "s", userId: 7, freshAt: null } },
      { session: { id: "s", userId: "u", freshAt: null }, passkey: {} },
      { passkey: {}, ip: IP },
    ];
    for (const mode of MODES) {
      const { h, u, r } = await presenceWorld(mode);
      const loose = decideOf(h) as unknown as (i: unknown) => Promise<unknown>;
      for (const proof of shapes)
        for (const decision of ["allow", "deny"])
          expect(
            await callsOf(h, () => loose({ userId: u.id, approvalId: r.id, decision, proof })),
            `${mode} ${decision} ${JSON.stringify(proof)}`,
          ).toEqual({ value: INVALID, calls: [] });
      expect(await rowOf(h, r.id)).toEqual(r);
    }
  });

  it("fresh ok: U's session with freshAt now - 5 min + 1 ms: approved; 3 calls; presence fresh", async () => {
    const { h, s, u, r } = await presenceWorld("fresh");
    h.clock.advance(WINDOW_MS - 1);
    const from = (await h.events()).length;
    const out = await callsOf(h, () =>
      decideOf(h)({
        userId: u.id,
        approvalId: r.id,
        decision: "allow",
        proof: { session: s.session },
      }),
    );
    expect(out).toEqual({ value: APPROVED, calls: ALLOW_CALLS });
    expect(await approvalEvents(h, from)).toEqual([
      expect.objectContaining({ change: "approved", presence: "fresh" }),
    ]);
  });

  it("fresh edge: freshAt now - 5 min: session_not_fresh; R pending; 2 calls; no event", async () => {
    const { h, s, u, r } = await presenceWorld("fresh");
    h.clock.advance(WINDOW_MS);
    const from = (await h.events()).length;
    const out = await callsOf(h, () =>
      decideOf(h)({
        userId: u.id,
        approvalId: r.id,
        decision: "allow",
        proof: { session: s.session },
      }),
    );
    expect(out).toEqual({
      value: NOT_FRESH,
      calls: ["findOne:agentApproval", "findOne:agentGrant"],
    });
    expect(await rowOf(h, r.id)).toEqual(r);
    expect(await approvalEvents(h, from)).toEqual([]);
  });

  it("fresh refused: no proof, a passkey proof, an impersonation session of U (freshAt null), and the fresh session of V: session_not_fresh each; R pending", async () => {
    const { h, u, v, r } = await presenceWorld("fresh");
    // The session row of an impersonation of U, as `openSession` writes it: no fresh time.
    const { session: acted } = await createSession(h.config, {
      userId: u.id,
      ip: null,
      userAgent: null,
      proved: true,
      impersonation: {
        actorId: v.user.id,
        expiresAt: new Date(h.clock.now().getTime() + 3600_000),
      },
    });
    expect(acted.freshAt).toBeNull();
    const proofs: (ApprovalProof | undefined)[] = [
      undefined,
      { passkey: {} },
      { session: acted },
      { session: v.session },
    ];
    for (const proof of proofs)
      expect(
        await decideOf(h)({
          userId: u.id,
          approvalId: r.id,
          decision: "allow",
          ...(proof ? { proof } : {}),
        }),
      ).toEqual(NOT_FRESH);
    expect(await rowOf(h, r.id)).toEqual(r);
  });

  it("api no proof (RF4): auth.api.oauth.decideApproval with no proof: session_not_fresh in fresh, approval_presence_required in passkey; R pending", async () => {
    for (const [mode, answer] of [
      ["fresh", NOT_FRESH],
      ["passkey", REQUIRED],
    ] as const) {
      const { h, u, r } = await presenceWorld(mode);
      expect(await decideOf(h)({ userId: u.id, approvalId: r.id, decision: "allow" })).toEqual(
        answer,
      );
      expect(await rowOf(h, r.id)).toEqual(r);
    }
  });

  it("api other session (RF4): mode fresh; the fresh session of V for R of U: session_not_fresh; R pending", async () => {
    const { h, u, v, r } = await presenceWorld("fresh");
    expect(
      await decideOf(h)({
        userId: u.id,
        approvalId: r.id,
        decision: "allow",
        proof: { session: v.session },
      }),
    ).toEqual(NOT_FRESH);
    expect(await rowOf(h, r.id)).toEqual(r);
  });

  it("order (P5): an unknown id, an id of V, and a decided id, each with and without a good proof: not_found, 1 call, no challenge spent", async () => {
    for (const mode of ["fresh", "passkey"] as const) {
      const { h, gid, s, u, v, r } = await presenceWorld(mode);
      const soft = await registered(h, u);
      const decided = await asked(h, gid);
      expect(await decideOf(h)({ userId: u.id, approvalId: decided.id, decision: "deny" })).toEqual(
        DENIED,
      );
      const unknown = AGENT_APPROVAL_PREFIX + newId(h.clock.now());
      const cases = [
        { userId: u.id, approvalId: unknown },
        { userId: v.user.id, approvalId: r.id },
        { userId: u.id, approvalId: decided.id },
      ];
      const results: unknown[] = [];
      for (const c of cases) {
        const proof: ApprovalProof =
          mode === "fresh"
            ? { session: s.session }
            : { passkey: await assertionFor(h, u, c.approvalId, soft) };
        for (const input of [c, { ...c, proof }])
          results.push(await callsOf(h, () => decideOf(h)({ ...input, decision: "allow" })));
      }
      for (const out of results)
        expect(out, mode).toEqual({ value: NOT_FOUND, calls: ["findOne:agentApproval"] });
      const challenges = await h.storage.findMany("verification", [
        { field: "purpose", op: "eq", value: "passkey-challenge" },
      ]);
      expect(challenges.filter((c) => c.consumedAt !== null)).toEqual(
        // The registration of the passkey spent its own row.
        challenges.filter((c) => (c.data as { kind?: unknown }).kind === "registration"),
      );
      expect(await rowOf(h, r.id)).toEqual(r);
    }
  });

  it("passkey form: no proof and a session proof: approval_presence_required; R pending; 2 calls", async () => {
    const { h, s, u, r } = await presenceWorld("passkey");
    for (const proof of [undefined, { session: s.session }]) {
      const out = await callsOf(h, () =>
        decideOf(h)({
          userId: u.id,
          approvalId: r.id,
          decision: "allow",
          ...(proof ? { proof } : {}),
        }),
      );
      expect(out).toEqual({
        value: REQUIRED,
        calls: ["findOne:agentApproval", "findOne:agentGrant"],
      });
    }
    expect(await rowOf(h, r.id)).toEqual(r);
  });

  it("passkey ok: U's assertion over the challenge of R: approved; the 7 calls; the challenge spent now; the counter moved; presence passkey", async () => {
    const { h, u, r } = await presenceWorld("passkey");
    const soft = await registered(h, u);
    const passkey = await assertionFor(h, u, r.id, soft);
    h.clock.advance(MINUTE_MS);
    const from = (await h.events()).length;
    const out = await callsOf(h, () =>
      decideOf(h)({ userId: u.id, approvalId: r.id, decision: "allow", proof: { passkey } }),
    );
    expect(out).toEqual({ value: APPROVED, calls: PROOF_CALLS });
    expect((await challengeRowOf(h, passkey)).consumedAt).toEqual(h.clock.now());
    const key = await h.storage.findOne("passkey", [
      { field: "credentialId", op: "eq", value: soft.credentialId },
    ]);
    expect(key?.counter).toBe(soft.counter);
    expect(await rowOf(h, r.id)).toMatchObject({ state: "approved" });
    expect(await approvalEvents(h, from)).toEqual([
      expect.objectContaining({ change: "approved", presence: "passkey" }),
    ]);
  });

  it("A for B (RF1): the assertion over the challenge of A for B, then for A: approval_presence_failed both; A and B pending; the challenge of A spent", async () => {
    const { h, gid, u, r: a } = await presenceWorld("passkey");
    const b = await asked(h, gid);
    const soft = await registered(h, u);
    const passkey = await assertionFor(h, u, a.id, soft);
    const decide = decideOf(h);
    expect(
      await decide({ userId: u.id, approvalId: b.id, decision: "allow", proof: { passkey } }),
    ).toEqual(FAILED);
    expect(
      await decide({ userId: u.id, approvalId: a.id, decision: "allow", proof: { passkey } }),
    ).toEqual(FAILED);
    expect(await rowOf(h, a.id)).toEqual(a);
    expect(await rowOf(h, b.id)).toEqual(b);
    expect((await challengeRowOf(h, passkey)).consumedAt).not.toBeNull();
  });

  it("other ceremony (RF2): assertions over the options of a sign-in, a re-authentication, and a second factor: approval_presence_failed each; R pending", async () => {
    const { h, u, r } = await presenceWorld("passkey");
    const soft = await registered(h, u);
    const options = [
      await passkeyAuthenticationOptions(h.config, { ip: null }),
      await reauthPasskeyChallenge(h.config, { user: u, ip: null }),
      await secondFactorPasskeyOptions(h.config, { userId: u.id, challengeId: "tf_x" }),
    ];
    for (const o of options) {
      if (!o.ok) throw new Error(o.code);
      const passkey = await soft.authenticate(o.value.challenge);
      expect(
        await decideOf(h)({
          userId: u.id,
          approvalId: r.id,
          decision: "allow",
          proof: { passkey },
        }),
      ).toEqual(FAILED);
    }
    expect(await rowOf(h, r.id)).toEqual(r);
  });

  it("other key: the challenge of R for U, an assertion of V's authenticator: approval_presence_failed; R pending; V's counter stays", async () => {
    const { h, u, v, r } = await presenceWorld("passkey");
    await registered(h, u);
    const other = await registered(h, v.user);
    const passkey = await assertionFor(h, u, r.id, other);
    expect(
      await decideOf(h)({ userId: u.id, approvalId: r.id, decision: "allow", proof: { passkey } }),
    ).toEqual(FAILED);
    expect(await rowOf(h, r.id)).toEqual(r);
    const key = await h.storage.findOne("passkey", [
      { field: "credentialId", op: "eq", value: other.credentialId },
    ]);
    expect(key?.counter).toBe(0);
  });

  it("flags P3 (RF3): a seam that accepts each assertion, UV clear: approval_presence_failed; R pending; no update:passkey; with UV set the same seam allows", async () => {
    const { h, u, r } = await presenceWorld("passkey", acceptingSeam());
    const soft = await registered(h, u);
    soft.userVerified = false;
    const passkey = await assertionFor(h, u, r.id, soft);
    const out = await callsOf(h, () =>
      decideOf(h)({ userId: u.id, approvalId: r.id, decision: "allow", proof: { passkey } }),
    );
    expect(out.value).toEqual(FAILED);
    expect(out.calls).not.toContain("update:passkey");
    expect(await rowOf(h, r.id)).toEqual(r);
    soft.userVerified = true;
    const verified = await assertionFor(h, u, r.id, soft);
    expect(
      await decideOf(h)({
        userId: u.id,
        approvalId: r.id,
        decision: "allow",
        proof: { passkey: verified },
      }),
    ).toEqual(APPROVED);
  });

  it("flags UP: the same seam; byte 32 with 0x01 clear: approval_presence_failed; R pending", async () => {
    const { h, u, r } = await presenceWorld("passkey", acceptingSeam());
    const soft = await registered(h, u);
    const a = await assertionFor(h, u, r.id, soft);
    const passkey = withData(a, clearedFlags(a, 0x01));
    expect(
      await decideOf(h)({ userId: u.id, approvalId: r.id, decision: "allow", proof: { passkey } }),
    ).toEqual(FAILED);
    expect(await rowOf(h, r.id)).toEqual(r);
  });

  it("flags short: the same seam; authenticator data of 36 bytes, then text that is not base64url: approval_presence_failed each", async () => {
    const { h, u, r } = await presenceWorld("passkey", acceptingSeam());
    const soft = await registered(h, u);
    const a = await assertionFor(h, u, r.id, soft);
    const short = withData(
      a,
      toBase64Url(fromBase64Url(a.response.authenticatorData).slice(0, 36)),
    );
    const b = await assertionFor(h, u, r.id, soft);
    const garbled = withData(b, `${b.response.authenticatorData}*`);
    for (const passkey of [short, garbled])
      expect(
        await decideOf(h)({
          userId: u.id,
          approvalId: r.id,
          decision: "allow",
          proof: { passkey },
        }),
      ).toEqual(FAILED);
    expect(await rowOf(h, r.id)).toEqual(r);
  });

  it("race: a deny of R lands after the proof and before the update: not_found; R denied; the challenge spent", async () => {
    const { h, u, r } = await presenceWorld("passkey");
    const soft = await registered(h, u);
    const passkey = await assertionFor(h, u, r.id, soft);
    let rival = false;
    // The rival runs at the first update of the approval, which comes after the proof.
    h.meter.before = async (call) => {
      if (call !== "update:agentApproval" || rival) return;
      rival = true;
      expect(
        await decideApproval(h.config, { userId: u.id, approvalId: r.id, decision: "deny" }),
      ).toEqual(DENIED);
    };
    const out = await decideOf(h)({
      userId: u.id,
      approvalId: r.id,
      decision: "allow",
      proof: { passkey },
    });
    h.meter.before = undefined;
    expect(rival).toBe(true);
    expect(out).toEqual(NOT_FOUND);
    expect((await rowOf(h, r.id)).state).toBe("denied");
    expect((await challengeRowOf(h, passkey)).consumedAt).not.toBeNull();
  });

  it("deny (P2): in modes passkey and fresh a deny with no proof: denied; 3 calls; presence of the mode", async () => {
    for (const mode of ["passkey", "fresh"] as const) {
      const { h, u, r } = await presenceWorld(mode);
      const from = (await h.events()).length;
      const out = await callsOf(h, () =>
        decideOf(h)({ userId: u.id, approvalId: r.id, decision: "deny" }),
      );
      expect(out).toEqual({ value: DENIED, calls: ALLOW_CALLS });
      expect(await approvalEvents(h, from)).toEqual([
        expect.objectContaining({ change: "denied", presence: mode }),
      ]);
    }
  });

  it("verify limit (P11): 20 proofs from one IP, then a good proof from it: approval_presence_failed and its challenge not spent; from another IP it allows", async () => {
    const { h, u, r } = await presenceWorld("passkey");
    const soft = await registered(h, u);
    const decide = decideOf(h);
    for (let i = 0; i < 20; i++)
      expect(
        await decide({
          userId: u.id,
          approvalId: r.id,
          decision: "allow",
          proof: { passkey: {} },
          ip: IP,
        }),
      ).toEqual(FAILED);
    const passkey = await assertionFor(h, u, r.id, soft);
    h.meter.limits = true;
    const out = await callsOf(h, () =>
      decide({ userId: u.id, approvalId: r.id, decision: "allow", proof: { passkey }, ip: IP }),
    );
    h.meter.limits = false;
    expect(out).toEqual({
      value: FAILED,
      calls: ["findOne:agentApproval", "findOne:agentGrant", "limit:passkey-verify:ip"],
    });
    expect((await challengeRowOf(h, passkey)).consumedAt).toBeNull();
    expect(await rowOf(h, r.id)).toEqual(r);
    expect(
      await decide({
        userId: u.id,
        approvalId: r.id,
        decision: "allow",
        proof: { passkey },
        ip: "203.0.113.8",
      }),
    ).toEqual(APPROVED);
  });
});

describe("the presence rule: the fix round of Task 1 (review M1, M2, M5, M6)", () => {
  it("hidden session (M1): a session key on the prototype or not enumerable answers invalid_body with 0 calls, in each mode and for each decision", async () => {
    for (const mode of MODES) {
      const { h, s, u, r } = await presenceWorld(mode);
      // A fresh session of U, hidden so that a read of the own enumerable keys does not see it.
      const fresh = { id: s.session.id, userId: u.id, freshAt: h.clock.now() };
      const hidden: unknown[] = [
        Object.assign(Object.create({ session: fresh }) as object, { passkey: {} }),
        Object.create({ session: fresh }),
        Object.defineProperty({ passkey: {} }, "session", { value: fresh, enumerable: false }),
        Object.defineProperty({}, "session", { value: fresh, enumerable: false }),
      ];
      const loose = decideOf(h) as unknown as (i: unknown) => Promise<unknown>;
      for (const proof of hidden)
        for (const decision of ["allow", "deny"])
          expect(
            await callsOf(h, () => loose({ userId: u.id, approvalId: r.id, decision, proof })),
            `${mode} ${decision}`,
          ).toEqual({ value: INVALID, calls: [] });
      expect(await rowOf(h, r.id)).toEqual(r);
    }
  });

  it("unknown mode (M2): a resolved presence outside the three, forced by a cast, answers approval_presence_required; R pending", async () => {
    // The state of a later fourth member of `ApprovalPresence` that this code does not name.
    const { h, s, u, r } = await presenceWorld("fresh");
    const approval = h.config.agents?.approval as { presence: string } | null | undefined;
    if (!approval) throw new Error("approval is off");
    approval.presence = "always";
    expect(
      await decideApproval(h.config, {
        userId: u.id,
        approvalId: r.id,
        decision: "allow",
        proof: { session: s.session },
      }),
    ).toEqual(REQUIRED);
    expect(await rowOf(h, r.id)).toEqual(r);
  });

  it("skew (M5, ruling P17): a freshAt 60 s after now passes; 61 s after now answers session_not_fresh", async () => {
    // The clock of this server stands behind the clock of the server that opened the session.
    for (const [skewMs, answer] of [
      [60_000, APPROVED],
      [61_000, NOT_FRESH],
    ] as const) {
      const { h, s, u, r } = await presenceWorld("fresh");
      h.clock.advance(-skewMs);
      expect(s.session.freshAt?.getTime()).toBe(h.clock.now().getTime() + skewMs);
      expect(
        await decideOf(h)({
          userId: u.id,
          approvalId: r.id,
          decision: "allow",
          proof: { session: s.session },
        }),
      ).toEqual(answer);
    }
  });

  it("ended (M6): the challenge of R at 5 minutes and 1 ms: approval_presence_failed; R pending; the row not spent", async () => {
    const { h, u, r } = await presenceWorld("passkey");
    const soft = await registered(h, u);
    const passkey = await assertionFor(h, u, r.id, soft);
    h.clock.advance(WINDOW_MS + 1);
    expect(
      await decideOf(h)({ userId: u.id, approvalId: r.id, decision: "allow", proof: { passkey } }),
    ).toEqual(FAILED);
    expect(await rowOf(h, r.id)).toEqual(r);
    expect((await challengeRowOf(h, passkey)).consumedAt).toBeNull();
  });

  it("bad signature (M6): the real seam; the last byte of the signature changed: approval_presence_failed; R pending; no counter move", async () => {
    const { h, u, r } = await presenceWorld("passkey");
    const soft = await registered(h, u);
    const a = await assertionFor(h, u, r.id, soft);
    const bytes = fromBase64Url(a.response.signature);
    bytes[bytes.length - 1] = (bytes[bytes.length - 1] ?? 0) ^ 0xff;
    const passkey = { ...a, response: { ...a.response, signature: toBase64Url(bytes) } };
    const out = await callsOf(h, () =>
      decideOf(h)({ userId: u.id, approvalId: r.id, decision: "allow", proof: { passkey } }),
    );
    expect(out.value).toEqual(FAILED);
    expect(out.calls).not.toContain("update:passkey");
    expect(await rowOf(h, r.id)).toEqual(r);
    const key = await h.storage.findOne("passkey", [
      { field: "credentialId", op: "eq", value: soft.credentialId },
    ]);
    expect(key?.counter).toBe(0);
  });

  it("deny with a proof (M6, P2): mode passkey; a deny with a well-formed assertion over the challenge of R: denied; 3 calls; the challenge not spent", async () => {
    const { h, u, r } = await presenceWorld("passkey");
    const soft = await registered(h, u);
    const passkey = await assertionFor(h, u, r.id, soft);
    const out = await callsOf(h, () =>
      decideOf(h)({ userId: u.id, approvalId: r.id, decision: "deny", proof: { passkey } }),
    );
    expect(out).toEqual({ value: DENIED, calls: ALLOW_CALLS });
    expect((await challengeRowOf(h, passkey)).consumedAt).toBeNull();
  });

  it("approvalPasskeyState (M4, ruling P29): one storage read and no limiter count; a passkey for U, none for V", async () => {
    const { h, u, v } = await presenceWorld("passkey");
    await registered(h, u);
    h.meter.limits = true;
    const mine = await callsOf(h, () => approvalPasskeyState(h.config, u.id));
    const other = await callsOf(h, () => approvalPasskeyState(h.config, v.user.id));
    h.meter.limits = false;
    expect(mine).toEqual({
      value: { hasPasskey: true, passkeyReadyAt: null },
      calls: ["findMany:passkey"],
    });
    expect(other).toEqual({
      value: { hasPasskey: false, passkeyReadyAt: null },
      calls: ["findMany:passkey"],
    });
  });
});

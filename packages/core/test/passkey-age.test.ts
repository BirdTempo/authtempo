import { describe, expect, it } from "vitest";
import type { DecideApprovalInput, decideApproval } from "../src/engine/agent-approval.js";
import {
  approvalPasskeyChallenge,
  approvalPasskeyState,
  passkeyAuthenticationOptions,
  passkeyRegistrationOptions,
  reauthPasskeyChallenge,
  secondFactorPasskeyOptions,
  verifyPasskeyRegistration,
} from "../src/engine/passkeys.js";
import { type ApprovalPageInput, defaultApprovalPage } from "../src/http/approve-page.js";
import { noncePagePolicy, noScriptPagePolicy } from "../src/http/csp.js";
import { TRACE_HEADER } from "../src/observe/trace.js";
import { detailsHashOf } from "../src/primitives/canonical-json.js";
import { fromBase64Url, sha256Hex } from "../src/primitives/crypto.js";
import { newId } from "../src/primitives/ids.js";
import { AGENT_APPROVAL_PREFIX, type AgentApprovalRow, type UserRow } from "../src/schema.js";
import { createSimpleWebAuthnSeam, type WebAuthnSeam } from "../src/seams/webauthn.js";
import {
  type SoftAuthenticationResponse,
  SoftAuthenticator,
} from "../src/testing/soft-authenticator.js";
import {
  callsOf,
  delegated,
  delegator,
  gidOf,
  grantOf,
  IP,
  resourceServer,
  userToken,
  type World,
  world,
} from "./agent-use-world.js";
import { BASE_URL, sessionFor } from "./helpers.js";
import { signedIn } from "./oauth-helpers.js";

/**
 * Rule A of the extension of plan 14d (contract a3d 11.1, rulings P24 and P29, E-R4): a passkey
 * younger than `agents.approval.passkeyAgeMinutes` cannot confirm an allow. The options, the
 * state of the page, and the proof each apply it. U and V are users; C is the client "Mail
 * app". Each passkey comes from a registration of a `SoftAuthenticator` through the engine, and
 * its age comes from `h.clock.advance`. Each grant and each approval comes after the clock
 * moved (`askNow`): a grant lives only as long as the access token of its delegation.
 */

const MINUTE_MS = 60_000;
/** The default of `passkeyAgeMinutes` (1440), in milliseconds. */
const DAY_MS = 1440 * MINUTE_MS;
const RP = { rpID: "example.com", rpName: "Example", origins: [BASE_URL] };
const APPROVE = `${BASE_URL}/auth/oauth/approve`;

const FAILED = { ok: false, code: "approval_presence_failed", status: 403 };
const UNAVAILABLE = { ok: false, code: "approval_presence_unavailable", status: 409 };
const APPROVED = { ok: true, value: { state: "approved" } };
/** The calls of an allow with a passkey proof (the 14d row "passkey ok"). */
const PROOF_CALLS = [
  "findOne:agentApproval",
  "findOne:agentGrant",
  "findOne:verification",
  "update:verification",
  "findOne:passkey",
  "update:passkey",
  "update:agentApproval",
];
/** The calls of an allow that rule A refuses: no seam call and no counter write follow the read. */
const YOUNG_CALLS = PROOF_CALLS.slice(0, 5);
const PASSKEY_BUTTON = '<button type="button" id="allow">';

/** The seam of the product, with a count of the calls of `verifyAuthentication`. */
function countedSeam(): { seam: WebAuthnSeam; calls: () => number } {
  const real = createSimpleWebAuthnSeam();
  let n = 0;
  return {
    seam: {
      ...real,
      verifyAuthentication: (input) => {
        n += 1;
        return real.verifyAuthentication(input);
      },
    },
    calls: () => n,
  };
}

/** U, V, and C in mode passkey; `age` is `passkeyAgeMinutes`, or the default with none. */
async function ageWorld(age?: number, webauthn?: WebAuthnSeam) {
  const h = world({
    passkey: RP,
    agents: {
      approval: { presence: "passkey", ...(age === undefined ? {} : { passkeyAgeMinutes: age }) },
    },
    ...(webauthn ? { webauthn } : {}),
  });
  const c = await delegator(h);
  await resourceServer(h);
  const u = (await signedIn(h)).user;
  const v = (await signedIn(h, "bob@example.com")).user;
  return { h, c, u, v };
}
type AgeWorld = Awaited<ReturnType<typeof ageWorld>>;

/** A passkey of `user`, by a registration through the engine at the time of the clock. */
async function registered(h: World, user: UserRow): Promise<SoftAuthenticator> {
  const soft = await SoftAuthenticator.create({ rpID: RP.rpID, origin: BASE_URL });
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

/** A session of U that opens now, the live root grant of C from it, and the pending R of that grant. */
async function askNow(w: AgeWorld): Promise<{ cookie: string; r: AgentApprovalRow }> {
  const s = await sessionFor(w.h.config, w.u);
  const cookie = `__Host-tempo_session=${s.token}`;
  const token = await userToken(w.h, w.c, cookie);
  const t = await delegated(w.h, w.c, token.access_token);
  return { cookie, r: await asked(w.h, gidOf(t.access_token)) };
}

/** The real options of the approval `approvalId` for U. */
async function optionsOf(w: AgeWorld, approvalId: string) {
  const o = await approvalPasskeyChallenge(w.h.config, { user: w.u, approvalId, ip: null });
  if (!o.ok) throw new Error(o.code);
  return o.value;
}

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

async function passkeyOf(h: World, soft: SoftAuthenticator) {
  const row = await h.storage.findOne("passkey", [
    { field: "credentialId", op: "eq", value: soft.credentialId },
  ]);
  if (!row) throw new Error("no passkey row");
  return row;
}

/** The challenge rows of kind `approval`. */
async function approvalChallenges(h: World) {
  const rows = await h.storage.findMany("verification", [
    { field: "purpose", op: "eq", value: "passkey-challenge" },
  ]);
  return rows.filter((row) => (row.data as { kind?: unknown } | null)?.kind === "approval");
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

/** The status, the text, and each header but the trace id of a GET of the page of `id`. */
async function pageOf(h: World, id: string, cookie: string) {
  const res = await h.auth.handle(
    new Request(`${APPROVE}?id=${encodeURIComponent(id)}`, {
      headers: { cookie, "cf-connecting-ip": IP },
    }),
  );
  const headers = Object.fromEntries(res.headers);
  delete headers[TRACE_HEADER];
  return { status: res.status, text: await res.text(), headers };
}

/** The headers of a page of core with `policy`, for a GET. */
const pageHeaders = (policy: string) => ({
  "content-type": "text/html; charset=utf-8",
  "cache-control": "no-store",
  "referrer-policy": "strict-origin",
  "x-robots-tag": "noindex",
  "content-security-policy": policy,
});

/** The input of the step `ask` of R for U, with `presence` and `nonce`. */
function askOf(
  w: AgeWorld,
  r: AgentApprovalRow,
  presence: Extract<ApprovalPageInput, { step: "ask" }>["presence"],
  nonce: string | null,
): ApprovalPageInput {
  return {
    step: "ask",
    action: "/auth/oauth/approve",
    appName: w.h.config.appName,
    email: "ada@example.com",
    clientName: "Mail app",
    clientId: w.c.id,
    agentName: "sorter",
    purpose: "sort mail",
    tool: "send_mail",
    summary: "Send the weekly report",
    expiresAt: r.expiresAt,
    fields: { id: r.id },
    presence,
    nonce,
  };
}

/** Each nonce of each `<script` tag of a page. */
const scriptNonces = (text: string) =>
  [...text.matchAll(/<script\b[^>]*>/gi)].map((m) => /nonce="([^"]*)"/.exec(m[0])?.[1] ?? null);

/** Each nonce of the policy header. */
const policyNonces = (policy: string | undefined) =>
  [...(policy ?? "").matchAll(/'nonce-([^']*)'/g)].map((m) => m[1]);

/** The storage calls of the GET of the page in mode passkey: the session, the approval, the passkeys. */
const GET_CALLS = [
  "findOne:session",
  "findOne:user",
  "findOne:agentApproval",
  "findOne:agentGrant",
  "findOne:oauthClient",
  "findMany:passkey",
];

/**
 * U with P1, made two days ago, and P2, made one minute ago, the pending R, and the real options
 * of R. The options do not list P2.
 */
async function mixedWorld(webauthn?: WebAuthnSeam) {
  const w = await ageWorld(undefined, webauthn);
  const p1 = await registered(w.h, w.u);
  w.h.clock.advance(2 * DAY_MS - MINUTE_MS);
  const p2 = await registered(w.h, w.u);
  w.h.clock.advance(MINUTE_MS);
  const { r } = await askNow(w);
  const options = await optionsOf(w, r.id);
  expect(options.allowCredentials?.map((c) => c.id)).toEqual([p1.credentialId]);
  return { ...w, p1, p2, r, options };
}

describe("rule A: the options and the state of the page (extension of plan 14d, Task 10)", () => {
  it("options young: age 1440; U's one passkey 10 min old: approval_presence_unavailable 409; no row", async () => {
    const w = await ageWorld();
    await registered(w.h, w.u);
    w.h.clock.advance(10 * MINUTE_MS);
    const { r } = await askNow(w);
    expect(
      await approvalPasskeyChallenge(w.h.config, { user: w.u, approvalId: r.id, ip: IP }),
    ).toEqual(UNAVAILABLE);
    expect(await approvalChallenges(w.h)).toEqual([]);
  });

  it("options mixed: P1 2 days old, P2 10 min old: allowCredentials holds P1 only", async () => {
    const w = await ageWorld();
    const p1 = await registered(w.h, w.u);
    w.h.clock.advance(2 * DAY_MS - 10 * MINUTE_MS);
    await registered(w.h, w.u);
    w.h.clock.advance(10 * MINUTE_MS);
    const { r } = await askNow(w);
    const options = await optionsOf(w, r.id);
    expect(options.allowCredentials?.map((c) => c.id)).toEqual([p1.credentialId]);
  });

  it("state: no passkey; P2 only (made at T); P2 and P3 (T < T3); P2 old and P3 young; P1 of V only: { false, null }; { false, T + 1440 min } two times; { true, null }; { false, null } for U and { true, null } for V; 1 storage call each", async () => {
    const w = await ageWorld();
    const ONE = ["findMany:passkey"];
    const stateOf = (user: UserRow) =>
      callsOf(w.h, () => approvalPasskeyState(w.h.config, user.id));
    expect(await stateOf(w.u)).toEqual({
      value: { hasPasskey: false, passkeyReadyAt: null },
      calls: ONE,
    });
    const t = w.h.clock.now();
    const readyAt = new Date(t.getTime() + DAY_MS);
    await registered(w.h, w.u);
    w.h.clock.advance(10 * MINUTE_MS);
    expect(await stateOf(w.u)).toEqual({
      value: { hasPasskey: false, passkeyReadyAt: readyAt },
      calls: ONE,
    });
    await registered(w.h, w.u);
    w.h.clock.advance(10 * MINUTE_MS);
    expect(await stateOf(w.u)).toEqual({
      value: { hasPasskey: false, passkeyReadyAt: readyAt },
      calls: ONE,
    });
    // At T + 1440 min P2 is old enough and P3 is not.
    w.h.clock.advance(DAY_MS - 20 * MINUTE_MS);
    expect(w.h.clock.now()).toEqual(readyAt);
    expect(await stateOf(w.u)).toEqual({
      value: { hasPasskey: true, passkeyReadyAt: null },
      calls: ONE,
    });

    const other = await ageWorld();
    await registered(other.h, other.v);
    other.h.clock.advance(2 * DAY_MS);
    for (const [user, hasPasskey] of [
      [other.u, false],
      [other.v, true],
    ] as const)
      expect(await callsOf(other.h, () => approvalPasskeyState(other.h.config, user.id))).toEqual({
        value: { hasPasskey, passkeyReadyAt: null },
        calls: ONE,
      });
  });

  it("state off: with no passkey config: { false, null } with no storage call", async () => {
    const h = world();
    const u = (await signedIn(h)).user;
    expect(await callsOf(h, () => approvalPasskeyState(h.config, u.id))).toEqual({
      value: { hasPasskey: false, passkeyReadyAt: null },
      calls: [],
    });
  });
});

describe("rule A at the proof of an allow (extension of plan 14d, Task 10, ruling P24)", () => {
  it("young at proof (RF2): P1 old, P2 young; the real challenge of R; an assertion by P2: approval_presence_failed; R pending; the challenge spent; P2 counter and updatedAt unchanged; 0 seam calls", async () => {
    const seam = countedSeam();
    const w = await mixedWorld(seam.seam);
    const passkey = await w.p2.authenticate(w.options.challenge);
    const before = await passkeyOf(w.h, w.p2);
    const seen = seam.calls();
    const out = await callsOf(w.h, () =>
      decideOf(w.h)({ userId: w.u.id, approvalId: w.r.id, decision: "allow", proof: { passkey } }),
    );
    expect(out).toEqual({ value: FAILED, calls: YOUNG_CALLS });
    expect(await rowOf(w.h, w.r.id)).toEqual(w.r);
    expect((await challengeRowOf(w.h, passkey)).consumedAt).toEqual(w.h.clock.now());
    expect(await passkeyOf(w.h, w.p2)).toEqual(before);
    expect(seam.calls() - seen).toBe(0);
  });

  it("old at proof: the same world; an assertion by P1: approved; the 7 calls of the 14d row passkey ok; 1 seam call; the counter of P1 moved", async () => {
    const seam = countedSeam();
    const w = await mixedWorld(seam.seam);
    const passkey = await w.p1.authenticate(w.options.challenge);
    const seen = seam.calls();
    const out = await callsOf(w.h, () =>
      decideOf(w.h)({ userId: w.u.id, approvalId: w.r.id, decision: "allow", proof: { passkey } }),
    );
    expect(out).toEqual({ value: APPROVED, calls: PROOF_CALLS });
    expect(seam.calls() - seen).toBe(1);
    expect((await passkeyOf(w.h, w.p1)).counter).toBe(w.p1.counter);
    expect((await rowOf(w.h, w.r.id)).state).toBe("approved");
  });

  it("edge: P2 made at now - 1440 min: approved; P2 made at now - 1440 min + 1 ms: approval_presence_failed", async () => {
    for (const [shortMs, answer] of [
      [0, APPROVED],
      [1, FAILED],
    ] as const) {
      const w = await ageWorld();
      // P1 is old, so the options of R exist; the assertion is by P2.
      await registered(w.h, w.u);
      w.h.clock.advance(2 * DAY_MS);
      const p2 = await registered(w.h, w.u);
      w.h.clock.advance(DAY_MS - shortMs);
      const { r } = await askNow(w);
      const passkey = await p2.authenticate((await optionsOf(w, r.id)).challenge);
      expect(
        await decideOf(w.h)({
          userId: w.u.id,
          approvalId: r.id,
          decision: "allow",
          proof: { passkey },
        }),
        String(shortMs),
      ).toEqual(answer);
    }
  });

  it("age 0 (RF5): age 0; a passkey made now: allowCredentials 1; the page shows the passkey button; the allow is approved", async () => {
    const w = await ageWorld(0);
    const soft = await registered(w.h, w.u);
    const { cookie, r } = await askNow(w);
    expect(await approvalPasskeyState(w.h.config, w.u.id)).toEqual({
      hasPasskey: true,
      passkeyReadyAt: null,
    });
    const page = await pageOf(w.h, r.id, cookie);
    expect(page.text).toContain(PASSKEY_BUTTON);
    expect(scriptNonces(page.text)).toHaveLength(1);
    const options = await optionsOf(w, r.id);
    expect(options.allowCredentials?.map((c) => c.id)).toEqual([soft.credentialId]);
    const passkey = await soft.authenticate(options.challenge);
    expect(
      await decideOf(w.h)({
        userId: w.u.id,
        approvalId: r.id,
        decision: "allow",
        proof: { passkey },
      }),
    ).toEqual(APPROVED);
  });

  it("other ceremony: assertions of an old passkey over the options of a sign-in, a re-authentication, and a second factor: approval_presence_failed each; R pending", async () => {
    const w = await ageWorld();
    const soft = await registered(w.h, w.u);
    w.h.clock.advance(2 * DAY_MS);
    const { r } = await askNow(w);
    const options = [
      await passkeyAuthenticationOptions(w.h.config, { ip: null }),
      await reauthPasskeyChallenge(w.h.config, { user: w.u, ip: null }),
      await secondFactorPasskeyOptions(w.h.config, { userId: w.u.id, challengeId: "tf_x" }),
    ];
    for (const o of options) {
      if (!o.ok) throw new Error(o.code);
      const passkey = await soft.authenticate(o.value.challenge);
      expect(
        await decideOf(w.h)({
          userId: w.u.id,
          approvalId: r.id,
          decision: "allow",
          proof: { passkey },
        }),
      ).toEqual(FAILED);
    }
    expect(await rowOf(w.h, r.id)).toEqual(r);
  });
});

describe("rule A on the GET of the approve page (extension of plan 14d, Task 10)", () => {
  it("page young: P2 only, 10 min old: no Allow button, no script, the paragraph with the ready time and the end, noScriptPagePolicy, the calls of the 14d row get passkey", async () => {
    const w = await ageWorld();
    const readyAt = new Date(w.h.clock.now().getTime() + DAY_MS);
    await registered(w.h, w.u);
    w.h.clock.advance(10 * MINUTE_MS);
    const { cookie, r } = await askNow(w);
    const out = await callsOf(w.h, () => pageOf(w.h, r.id, cookie));
    const presence = {
      mode: "passkey" as const,
      ready: false,
      hasPasskey: false,
      until: null,
      passkeyReadyAt: readyAt,
    };
    expect(out.value).toEqual({
      status: 200,
      text: defaultApprovalPage(askOf(w, r, presence, null)),
      headers: pageHeaders(noScriptPagePolicy(w.h.config)),
    });
    expect(out.value.text).not.toContain('value="allow"');
    expect(out.value.text).not.toContain(PASSKEY_BUTTON);
    expect(out.value.text.toLowerCase()).not.toContain("<script");
    expect(out.value.text).toContain(
      `<p>A new passkey cannot confirm an allow yet. A passkey of your account can confirm an allow after ${readyAt.toUTCString()}. This approval ends before then, so the agent must ask again later. If you did not add a passkey to your account, deny this action and contact the support of ${w.h.config.appName}. You can deny now.</p>`,
    );
    expect(out.calls).toEqual(GET_CALLS);
  });

  it("page old: P1: one <script nonce=; one nonce in the policy, equal to it; the same calls", async () => {
    const w = await ageWorld();
    await registered(w.h, w.u);
    w.h.clock.advance(2 * DAY_MS);
    const { cookie, r } = await askNow(w);
    const out = await callsOf(w.h, () => pageOf(w.h, r.id, cookie));
    const [nonce, ...more] = scriptNonces(out.value.text);
    expect(more).toEqual([]);
    if (typeof nonce !== "string") throw new Error("no script nonce");
    expect(policyNonces(out.value.headers["content-security-policy"])).toEqual([nonce]);
    expect(out.value).toEqual({
      status: 200,
      text: defaultApprovalPage(
        askOf(
          w,
          r,
          { mode: "passkey", ready: true, hasPasskey: true, until: null, passkeyReadyAt: null },
          nonce,
        ),
      ),
      headers: pageHeaders(noncePagePolicy(w.h.config, nonce)),
    });
    expect(out.calls).toEqual(GET_CALLS);
  });
});

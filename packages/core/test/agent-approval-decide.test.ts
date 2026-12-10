import { describe, expect, it } from "vitest";
import { deleteAccount } from "../src/engine/account-delete.js";
import { approvalView, decideApproval } from "../src/engine/agent-approval.js";
import { revokeAgentGrant } from "../src/engine/oauth-grants.js";
import { resolveSession } from "../src/engine/sessions.js";
import { sweepExpired } from "../src/engine/sweep.js";
import { detailsHashOf } from "../src/primitives/canonical-json.js";
import { newId } from "../src/primitives/ids.js";
import { AGENT_APPROVAL_PREFIX, type AgentApprovalRow } from "../src/schema.js";
import { apiUse, callerOf, callsOf, grantOf, grantWorld, type World } from "./agent-use-world.js";
import { signedIn } from "./oauth-helpers.js";

/**
 * The decide of a pending approval by its user (plan 14c Task 5, contract
 * sections 3.1 and 6, rulings A9 and A17). U holds the live root grant G of
 * the client "Mail app", from a real delegation at the token route. V is
 * another user.
 *
 * No code of this tree writes an approval row yet: the ask is Task 4. So
 * `asked` writes the pending row R with exactly the fields of the ask of
 * Task 4 (plan state table, row "none to pending"; the conformance row of
 * Task 0): the grant, its user, and its client as read; the tool, the
 * summary, and the hash of `details`; `pending`; the end at now plus
 * `ttlMinutes`; no decision; and `notifyDueAt` null, because the world has
 * no notify port (plan ruling P-R3). The ask runs only on a live grant (the
 * rule `live` comes first), and `asked` runs on a live grant too. Each
 * `approved` and `denied` row comes from `decideApproval`. Each row past its
 * end comes from the test clock.
 */

const MINUTE_MS = 60_000;
const TTL_MS = 10 * MINUTE_MS;

/** The pending approval R of the grant `gid`, as the ask of Task 4 writes it. */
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

/** U, the live grant G of U, the pending R of G at t0, and the user V. */
async function decideWorld() {
  const w = await grantWorld(null);
  const r = await asked(w.h, w.gid);
  const v = await signedIn(w.h, "bob@example.com");
  return { ...w, u: w.s.user.id, v: v.user.id, r };
}

/** The approval row `id`. */
async function rowOf(h: World, id: string) {
  const row = await h.storage.findOne("agentApproval", [{ field: "id", op: "eq", value: id }]);
  if (!row) throw new Error(`no approval ${id}`);
  return row;
}

/** The `agents.approval` events after the first `from` events. */
async function approvalEvents(h: World, from: number) {
  return (await h.events()).slice(from).filter((e) => e.name === "agents.approval");
}

/** The in-process api of the decide. */
function decideOf(h: World) {
  const decide = h.auth.api.oauth?.decideApproval;
  if (!decide) throw new Error("decideApproval is off");
  return decide;
}

/**
 * Holds each storage call `call` until `n` calls reached it, then until `open`.
 * `before` runs on the base storage, so the hold adds no counted call.
 */
function holdAt(h: World, call: string, n = 1) {
  let reach: () => void = () => {};
  let release: () => void = () => {};
  const reached = new Promise<void>((r) => {
    reach = r;
  });
  const opened = new Promise<void>((r) => {
    release = r;
  });
  let count = 0;
  h.meter.before = async (c) => {
    if (c !== call) return;
    count += 1;
    if (count === n) reach();
    await opened;
  };
  return {
    reached,
    open: () => {
      h.meter.before = undefined;
      release();
    },
  };
}

const NOT_FOUND = { ok: false, code: "not_found", status: 404 };
const INVALID = { ok: false, code: "invalid_body", status: 400 };

describe("decideApproval (plan 14c Task 5)", () => {
  it("allow: U allows R: ok { state: approved }; R approved with decidedAt now; one agents.approval approved", async () => {
    const { h, u, r } = await decideWorld();
    h.clock.advance(MINUTE_MS);
    const now = h.clock.now();
    const from = (await h.events()).length;
    const out = await callsOf(h, () =>
      decideOf(h)({ userId: u, approvalId: r.id, decision: "allow" }),
    );
    expect(out.value).toEqual({ ok: true, value: { state: "approved" } });
    expect(out.calls).toEqual([
      "findOne:agentApproval",
      "findOne:agentGrant",
      "update:agentApproval",
    ]);
    expect(await rowOf(h, r.id)).toEqual({
      ...r,
      state: "approved",
      decidedAt: now,
      updatedAt: now,
    });
    expect(await approvalEvents(h, from)).toMatchObject([
      { name: "agents.approval", change: "approved" },
    ]);
  });

  it("deny: U denies R: ok { state: denied }; R denied; one agents.approval denied", async () => {
    const { h, u, r } = await decideWorld();
    const from = (await h.events()).length;
    expect(await decideOf(h)({ userId: u, approvalId: r.id, decision: "deny" })).toEqual({
      ok: true,
      value: { state: "denied" },
    });
    expect(await rowOf(h, r.id)).toMatchObject({ state: "denied", decidedAt: h.clock.now() });
    expect(await approvalEvents(h, from)).toMatchObject([{ change: "denied" }]);
  });

  it("other user: V allows R: not_found, exactly as an unknown id (same answer, same calls, no write); R pending; no event", async () => {
    const { h, v, r } = await decideWorld();
    const decide = decideOf(h);
    const from = (await h.events()).length;
    const unknown = await callsOf(h, () =>
      decide({
        userId: v,
        approvalId: AGENT_APPROVAL_PREFIX + newId(new Date(0)),
        decision: "allow",
      }),
    );
    const cross = await callsOf(h, () =>
      decide({ userId: v, approvalId: r.id, decision: "allow" }),
    );
    expect(unknown.value).toEqual(NOT_FOUND);
    expect(cross.value).toEqual(unknown.value);
    expect(unknown.calls).toEqual(["findOne:agentApproval"]);
    expect(cross.calls).toEqual(unknown.calls);
    expect(await rowOf(h, r.id)).toEqual(r);
    expect(await approvalEvents(h, from)).toEqual([]);
  });

  it("attacker's row: a row by hand that names V on the grant of U: V's allow answers not_found after the grant read; the row stays pending", async () => {
    // No code writes such a row: the ask copies `userId` from the grant. The test writes it by
    // hand to model an attacker's write to the store, and the grant read refuses it.
    const { h, v, r } = await decideWorld();
    const forged = await h.storage.create("agentApproval", {
      ...r,
      id: AGENT_APPROVAL_PREFIX + newId(h.clock.now()),
      userId: v,
    });
    const out = await callsOf(h, () =>
      decideOf(h)({ userId: v, approvalId: forged.id, decision: "allow" }),
    );
    expect(out).toEqual({
      value: NOT_FOUND,
      calls: ["findOne:agentApproval", "findOne:agentGrant"],
    });
    expect(await rowOf(h, forged.id)).toEqual(forged);
  });

  it("unknown: an id of the form that names no row and the id x each answer not_found; x reads nothing", async () => {
    const { h, u, r } = await decideWorld();
    const decide = decideOf(h);
    const none = await callsOf(h, () =>
      decide({
        userId: u,
        approvalId: AGENT_APPROVAL_PREFIX + newId(h.clock.now()),
        decision: "allow",
      }),
    );
    expect(none).toEqual({ value: NOT_FOUND, calls: ["findOne:agentApproval"] });
    const x = await callsOf(h, () => decide({ userId: u, approvalId: "x", decision: "allow" }));
    expect(x).toEqual({ value: NOT_FOUND, calls: [] });
    expect(await rowOf(h, r.id)).toEqual(r);
  });

  it("twice: U allows R, then allows it again: not_found; decidedAt unchanged; one event", async () => {
    const { h, u, r } = await decideWorld();
    const decide = decideOf(h);
    const from = (await h.events()).length;
    expect((await decide({ userId: u, approvalId: r.id, decision: "allow" })).ok).toBe(true);
    const first = await rowOf(h, r.id);
    h.clock.advance(MINUTE_MS);
    const again = await callsOf(h, () =>
      decide({ userId: u, approvalId: r.id, decision: "allow" }),
    );
    expect(again).toEqual({ value: NOT_FOUND, calls: ["findOne:agentApproval"] });
    expect(await decide({ userId: u, approvalId: r.id, decision: "deny" })).toEqual(NOT_FOUND);
    expect(await rowOf(h, r.id)).toEqual(first);
    expect(await approvalEvents(h, from)).toHaveLength(1);
  });

  it("end time (Review Focus 5): at expiresAt exactly U's allow answers not_found and R stays pending; 1 ms before it succeeds", async () => {
    const { h, u, r } = await decideWorld();
    const decide = decideOf(h);
    h.clock.advance(TTL_MS);
    expect(h.clock.now()).toEqual(r.expiresAt);
    const at = await callsOf(h, () => decide({ userId: u, approvalId: r.id, decision: "allow" }));
    expect(at).toEqual({ value: NOT_FOUND, calls: ["findOne:agentApproval"] });
    expect(await rowOf(h, r.id)).toEqual(r);
    h.clock.advance(-1);
    expect(await decide({ userId: u, approvalId: r.id, decision: "allow" })).toEqual({
      ok: true,
      value: { state: "approved" },
    });
  });

  it("end time at the update: the checks run 1 ms before expiresAt, the clock reaches expiresAt during the grant read: the update changes nothing; not_found; R pending; no event", async () => {
    const { h, u, r } = await decideWorld();
    h.clock.advance(TTL_MS - 1);
    const from = (await h.events()).length;
    const hold = holdAt(h, "findOne:agentGrant");
    const decided = decideOf(h)({ userId: u, approvalId: r.id, decision: "allow" });
    await hold.reached;
    h.clock.advance(1);
    hold.open();
    expect(await decided).toEqual(NOT_FOUND);
    expect(await rowOf(h, r.id)).toEqual(r);
    expect(await approvalEvents(h, from)).toEqual([]);
  });

  it("ended grant: G ended by revokeAgentGrant, then U allows R: not_found; R pending; no event", async () => {
    const { h, u, gid, r } = await decideWorld();
    expect(await revokeAgentGrant(h.config, { userId: u, grantId: gid })).toEqual({
      ok: true,
      value: { ok: true },
    });
    expect((await grantOf(h, gid)).endedAt).not.toBeNull();
    const from = (await h.events()).length;
    const out = await callsOf(h, () =>
      decideOf(h)({ userId: u, approvalId: r.id, decision: "allow" }),
    );
    expect(out).toEqual({
      value: NOT_FOUND,
      calls: ["findOne:agentApproval", "findOne:agentGrant"],
    });
    expect(await rowOf(h, r.id)).toEqual(r);
    expect(await approvalEvents(h, from)).toEqual([]);
  });

  it("expired grant: an ask in the last minute of G, then G reaches its expiresAt before R: U's allow answers not_found; the row stays pending", async () => {
    // A grant lives at most `maxLifeHours`, so its end can come inside the 10 minutes of a row.
    const { h, u, gid } = await decideWorld();
    const grant = await grantOf(h, gid);
    h.clock.advance(grant.expiresAt.getTime() - h.clock.now().getTime() - MINUTE_MS);
    const late = await asked(h, gid);
    h.clock.advance(MINUTE_MS);
    expect(h.clock.now()).toEqual(grant.expiresAt);
    expect(late.expiresAt.getTime()).toBeGreaterThan(h.clock.now().getTime());
    const out = await callsOf(h, () =>
      decideOf(h)({ userId: u, approvalId: late.id, decision: "allow" }),
    );
    expect(out).toEqual({
      value: NOT_FOUND,
      calls: ["findOne:agentApproval", "findOne:agentGrant"],
    });
    expect(await rowOf(h, late.id)).toEqual(late);
  });

  it("gone grant: U deleted, then the sweep deletes G: U's allow of R answers not_found", async () => {
    const { h, s, u, gid, r } = await decideWorld();
    const session = await resolveSession(h.config, s.token);
    if (!session) throw new Error("no session");
    expect(await deleteAccount(h.config, { session, ip: null, userAgent: null })).toEqual({
      ok: true,
      value: { ok: true },
    });
    expect((await sweepExpired(h.config)).goneUserGrants).toBe(1);
    expect(
      await h.storage.findOne("agentGrant", [{ field: "id", op: "eq", value: gid }]),
    ).toBeNull();
    // Task 10 adds the delete of the approvals of a gone user; before it, R stays.
    expect(await decideOf(h)({ userId: u, approvalId: r.id, decision: "allow" })).toEqual(
      NOT_FOUND,
    );
    const left = await h.storage.findOne("agentApproval", [{ field: "id", op: "eq", value: r.id }]);
    expect(left === null || left.state === "pending").toBe(true);
  });

  it("race: an allow and a deny of R held at the update: one ok, one not_found; one event; R holds the state of the winner", async () => {
    const { h, u, r } = await decideWorld();
    const decide = decideOf(h);
    const from = (await h.events()).length;
    const hold = holdAt(h, "update:agentApproval", 2);
    const allow = decide({ userId: u, approvalId: r.id, decision: "allow" });
    const deny = decide({ userId: u, approvalId: r.id, decision: "deny" });
    await hold.reached;
    hold.open();
    const answers = await Promise.all([allow, deny]);
    const won = answers.filter((a) => a.ok);
    expect(won).toHaveLength(1);
    expect(answers.filter((a) => !a.ok)).toEqual([NOT_FOUND]);
    const state = won[0]?.ok ? won[0].value.state : null;
    expect((await rowOf(h, r.id)).state).toBe(state);
    expect((await approvalEvents(h, from)).map((e) => e.change)).toEqual([state]);
  });

  it("split: G ends between the grant read and the update; R becomes approved, and a use of G still denies grant_ended", async () => {
    // No transaction joins the read of G and the update of R (rulings C45, A27). So an end of G
    // in that gap can leave R approved on an ended grant. No use can consume it: each use reads
    // G first (the rule `live`), and the spend of an approved use writes G with `endedAt` null
    // (Task 4, ruling P-R2).
    const { h, u, gid, t, r } = await decideWorld();
    const caller = await callerOf(h, t.access_token);
    const hold = holdAt(h, "update:agentApproval");
    const decided = decideOf(h)({ userId: u, approvalId: r.id, decision: "allow" });
    await hold.reached;
    expect(await revokeAgentGrant(h.config, { userId: u, grantId: gid })).toEqual({
      ok: true,
      value: { ok: true },
    });
    hold.open();
    expect(await decided).toEqual({ ok: true, value: { state: "approved" } });
    expect((await rowOf(h, r.id)).state).toBe("approved");
    expect(
      await apiUse(h, caller, {
        tool: "send_mail",
        effect: "write",
        details: { to: "team@example.com", subject: "Weekly report" },
      }),
    ).toEqual({ ok: true, value: { decision: "deny", reason: "grant_ended" } });
  });

  it("wrong input: decision maybe, userId 1, approvalId 7, and no input each answer invalid_body with 0 reads", async () => {
    const { h, u, r } = await decideWorld();
    const loose = decideOf(h) as unknown as (i: unknown) => Promise<unknown>;
    for (const input of [
      { userId: u, approvalId: r.id, decision: "maybe" },
      { userId: 1, approvalId: r.id, decision: "allow" },
      { userId: u, approvalId: 7, decision: "allow" },
      undefined,
    ])
      expect(await callsOf(h, () => loose(input))).toEqual({ value: INVALID, calls: [] });
    expect(await rowOf(h, r.id)).toEqual(r);
  });

  it("engine: decideApproval of the module answers as the api", async () => {
    const { h, u, r } = await decideWorld();
    expect(
      await decideApproval(h.config, { userId: u, approvalId: r.id, decision: "deny" }),
    ).toEqual({ ok: true, value: { state: "denied" } });
  });
});

describe("approvalView (plan 14c Task 5)", () => {
  it("view: U reads R: ok with R, G, and the client name, with three reads and no write; V: not_found", async () => {
    const { h, u, v, gid, r } = await decideWorld();
    const out = await callsOf(h, () => approvalView(h.config, { userId: u, approvalId: r.id }));
    expect(out.value).toEqual({
      ok: true,
      value: { approval: r, grant: await grantOf(h, gid), clientName: "Mail app" },
    });
    expect(out.calls).toEqual([
      "findOne:agentApproval",
      "findOne:agentGrant",
      "findOne:oauthClient",
    ]);
    const cross = await callsOf(h, () => approvalView(h.config, { userId: v, approvalId: r.id }));
    expect(cross).toEqual({ value: NOT_FOUND, calls: ["findOne:agentApproval"] });
  });

  it("view refusals: x, a decided R, R at its end, and an ended G each answer not_found", async () => {
    const { h, u, gid, r } = await decideWorld();
    const view = (approvalId: string) => approvalView(h.config, { userId: u, approvalId });
    expect(await callsOf(h, () => view("x"))).toEqual({ value: NOT_FOUND, calls: [] });
    // An ended G.
    const other = await grantWorld(null);
    const r2 = await asked(other.h, other.gid);
    await revokeAgentGrant(other.h.config, { userId: other.s.user.id, grantId: other.gid });
    expect(
      await approvalView(other.h.config, { userId: other.s.user.id, approvalId: r2.id }),
    ).toEqual(NOT_FOUND);
    // R at its end.
    h.clock.advance(TTL_MS);
    expect(await view(r.id)).toEqual(NOT_FOUND);
    // A decided R, 1 ms before its end.
    h.clock.advance(-1);
    expect((await decideOf(h)({ userId: u, approvalId: r.id, decision: "deny" })).ok).toBe(true);
    expect(await view(r.id)).toEqual(NOT_FOUND);
    expect((await grantOf(h, gid)).endedAt).toBeNull();
  });

  it("view: a wrong input answers invalid_body with 0 reads", async () => {
    const { h, r } = await decideWorld();
    const loose = approvalView as unknown as (c: unknown, i: unknown) => Promise<unknown>;
    for (const input of [
      { userId: 1, approvalId: r.id },
      { userId: "u", approvalId: 7 },
      undefined,
    ])
      expect(await callsOf(h, () => loose(h.config, input))).toEqual({
        value: INVALID,
        calls: [],
      });
  });
});

describe("auth.api.oauth.decideApproval (plan 14c Task 5, ruling A17)", () => {
  it("off: with approval false the api has no decideApproval; with the default it has one", async () => {
    const off = await grantWorld(null, { agents: { approval: false } });
    expect(off.h.auth.api.oauth).toBeDefined();
    expect(off.h.auth.api.oauth?.decideApproval).toBeUndefined();
    const on = await grantWorld(null);
    expect(typeof on.h.auth.api.oauth?.decideApproval).toBe("function");
  });
});

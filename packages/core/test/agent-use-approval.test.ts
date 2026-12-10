import { afterEach, describe, expect, it, vi } from "vitest";
import type { ApprovalNotice, ApprovalNotifyPort, AuthConfig, MailMessage } from "../src/config.js";
import {
  AGENT_APPROVAL_ASKS,
  APPROVAL_ID_RE,
  approvalUrl,
  decideApproval,
} from "../src/engine/agent-approval.js";
import { WAIT_RECEIPT_TRIES } from "../src/engine/agent-approval-ask.js";
import { taintGrants } from "../src/engine/agent-grants.js";
import { type UseAnswer, type UseInput, useGrant } from "../src/engine/agent-use.js";
import { createMemoryLimiter } from "../src/limiter/memory.js";
import { detailsHashOf } from "../src/primitives/canonical-json.js";
import { newId } from "../src/primitives/ids.js";
import {
  AGENT_APPROVAL_PREFIX,
  AGENT_APPROVALS_PENDING_MAX,
  AGENT_CANARY_MARK,
} from "../src/schema.js";
import {
  apiUse,
  atResource,
  callerOf,
  callsOf,
  delegated,
  ended,
  gidOf,
  grantOf,
  grantWorld,
  receiptsOf,
  userToken,
  type World,
} from "./agent-use-world.js";
import { recordCredential } from "./helpers.js";
import { RESOURCE, signedIn } from "./oauth-helpers.js";

/**
 * The rule `approval` and the consume before the spend (plan 14c Task 4,
 * contract section 5, rulings A3 to A11, A22 to A24, A32, P-R1 to P-R5).
 *
 * The cases: approval on, `ttlMinutes` 10, a port double P. G is a clean root
 * grant with no budget, from a real delegation. T is G after a real untrusted
 * use of the tool "fetch". Receipts have the default `record: "writes"`.
 * D = { path: "a.txt" }, H its hash. t0 is the time after the setup. The user
 * token lives 60 minutes, so the grant lives past t0 + 600 s.
 *
 * Each `approved` and `denied` row comes from `decideApproval`. Each `used`
 * row comes from a use. Each row past its end comes from the test clock.
 */

const SCOPES = { read: "Read your mail", write: "Change your mail" };
const D = { path: "a.txt" };
const MINUTE_MS = 60_000;

/** The port double P: it records each notice, and `behave` gives the answer of each call. */
function portDouble() {
  const calls: ApprovalNotice[] = [];
  const state = { behave: (_n: ApprovalNotice): Promise<void> => Promise.resolve() };
  const port: ApprovalNotifyPort = {
    send: (n) => {
      calls.push(n);
      return state.behave(n);
    },
  };
  return { calls, port, state };
}

type Agents = Exclude<AuthConfig["agents"], false | undefined>;

/**
 * The world of the cases. `ttl`: `ttlMinutes`, default 10. `port` false: no
 * notify port. `approval` false: `agents.approval` off. `agents`: more keys of
 * `agents`.
 */
async function approvalWorld(
  opts: {
    budget?: { units: number; per_minute?: number } | null;
    ttl?: number;
    port?: boolean;
    approval?: false;
    agents?: Partial<Agents>;
    /** Each mail of the world goes to this list (a trip notice, for one). */
    mail?: MailMessage[];
  } = {},
) {
  const p = portDouble();
  const approval =
    opts.approval === false
      ? false
      : { ttlMinutes: opts.ttl ?? 10, ...(opts.port === false ? {} : { notify: p.port }) };
  const mail = opts.mail;
  const w = await grantWorld(opts.budget ?? null, {
    oauth: {
      resources: [RESOURCE],
      scopes: SCOPES,
      registration: { cimd: false, dynamic: true },
      accessTtlMinutes: 60,
    },
    agents: { approval, ...opts.agents },
    ...(mail === undefined ? {} : { mail: { send: async (m) => void mail.push(m) } }),
  });
  const H = await detailsHashOf(D);
  if (H === null) throw new Error("no hash");
  return { ...w, p, t0: w.h.clock.now(), H };
}
type ApprovalWorld = Awaited<ReturnType<typeof approvalWorld>>;

/** The time t0 + `seconds`. */
const at = (w: ApprovalWorld, seconds: number) => new Date(w.t0.getTime() + seconds * 1000);

/** A write of the tool "save" with D that asks for an approval, with `extra`. */
const save = (extra: Partial<UseInput> = {}): UseInput => ({
  tool: "save",
  effect: "write",
  approval: "always",
  details: D,
  ...extra,
});

/** One use of the grant `gid` (default G) in process, with no caller. */
const use = (w: ApprovalWorld, input: UseInput, gid = w.gid) => useGrant(w.h.config, gid, input);

/** The id of a `wait` answer; another answer fails the test. */
function idOf(answer: UseAnswer): string {
  if (answer.decision !== "wait") throw new Error(`no wait: ${JSON.stringify(answer)}`);
  return answer.approval_id;
}

/** The wait answer of the row `id` with `expires` seconds to its end. */
const waitOf = (w: ApprovalWorld, id: string, expires: number) => ({
  decision: "wait",
  approval_id: id,
  approval_url: approvalUrl(w.h.config, id),
  interval: 5,
  expires_in: expires,
});

const deny = (reason: string) => ({ decision: "deny", reason });

/** The decision of the user of G on the row `id`, by the engine of Task 5. */
async function decide(w: ApprovalWorld, id: string, decision: "allow" | "deny") {
  const r = await decideApproval(w.h.config, { userId: w.s.user.id, approvalId: id, decision });
  expect(r).toEqual({ ok: true, value: { state: decision === "allow" ? "approved" : "denied" } });
}

/** The approval rows of the grant `gid` (default G). */
const rowsOf = (w: ApprovalWorld, gid = w.gid) =>
  w.h.storage.findMany("agentApproval", [{ field: "grantId", op: "eq", value: gid }]);

/** The approval row `id`. */
async function rowOf(w: ApprovalWorld, id: string) {
  const row = await w.h.storage.findOne("agentApproval", [{ field: "id", op: "eq", value: id }]);
  if (!row) throw new Error(`no approval ${id}`);
  return row;
}

/**
 * The events of the world with the name `name`. `h.config` is a second resolve of the same input
 * with its own buffer, so the in-process use of these cases flushes it too.
 */
async function named(w: { h: World }, name: string) {
  await w.h.config.observe.flush();
  return (await w.h.events()).filter((e) => e.name === name) as unknown as Record<
    string,
    unknown
  >[];
}

/** Taints G by a real use: an untrusted read of 0 units of the tool "fetch". */
async function taint(w: ApprovalWorld) {
  expect(
    await use(w, { tool: "fetch", effect: "read", source: "untrusted", units: 0 }),
  ).toStrictEqual({ decision: "allow" });
  expect((await grantOf(w.h, w.gid)).taintedBy).toBe("fetch");
}

/** The reads of `agentApproval` in a call list. */
const approvalReads = (calls: string[]) =>
  calls.filter((c) => c === "findMany:agentApproval" || c === "findOne:agentApproval");

/**
 * Two pending rows of one action from two asks in a race (ruling A23). The
 * first ask holds before its insert, so the second ask, 1 s later, reads no
 * row of the action and inserts its own. Then the first insert goes on.
 */
async function raced(w: ApprovalWorld): Promise<{ older: string; newer: string }> {
  let reach: () => void = () => {};
  const reached = new Promise<void>((r) => {
    reach = r;
  });
  let release: () => void = () => {};
  const opened = new Promise<void>((r) => {
    release = r;
  });
  let n = 0;
  w.h.meter.before = async (call) => {
    if (call !== "create:agentApproval") return;
    n += 1;
    if (n !== 1) return;
    reach();
    await opened;
  };
  const one = use(w, save());
  await reached;
  w.h.clock.advance(1_000);
  const newer = idOf(await use(w, save()));
  release();
  const older = idOf(await one);
  w.h.meter.before = undefined;
  const rows = await rowsOf(w);
  expect(rows.map((r) => [r.id, r.state, r.createdAt]).sort()).toEqual(
    [
      [older, "pending", w.t0],
      [newer, "pending", at(w, 1)],
    ].sort(),
  );
  return { older, newer };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("the rule approval: the ask and the poll (plan 14c Task 4)", () => {
  it("first ask: wait with a new id; one pending row; the receipt wait; the events; one call of P; notifyDueAt null", async () => {
    const w = await approvalWorld();
    w.h.meter.limits = true;
    const r = await callsOf(w.h, () => use(w, save()));
    w.h.meter.limits = false;
    const id = idOf(r.value);
    expect(id).toMatch(APPROVAL_ID_RE);
    expect(r.value).toStrictEqual(waitOf(w, id, 600));
    expect(Object.keys(r.value)).toEqual([
      "decision",
      "approval_id",
      "approval_url",
      "interval",
      "expires_in",
    ]);
    const grant = await grantOf(w.h, w.gid);
    // Hand-off 3: the fields of the helper `asked` of agent-approval-decide.test.ts.
    expect(await rowsOf(w)).toStrictEqual([
      {
        id,
        grantId: w.gid,
        userId: grant.userId,
        clientId: grant.clientId,
        tool: "save",
        summary: null,
        detailsHash: w.H,
        state: "pending",
        expiresAt: at(w, 600),
        decidedAt: null,
        notifyDueAt: null,
        createdAt: w.t0,
        updatedAt: w.t0,
      },
    ]);
    expect(await receiptsOf(w.h, w.gid)).toMatchObject([
      {
        seq: 1,
        decision: "wait",
        units: 0,
        reason: null,
        approvalId: id,
        tool: "save",
        detailsHash: w.H,
      },
    ]);
    expect(await named(w, "agents.approval")).toMatchObject([{ change: "asked" }]);
    expect(await named(w, "agents.use")).toMatchObject([{ decision: "wait" }]);
    expect(w.p.calls.map((n) => n.approvalId)).toEqual([id]);
    // P-R3 with ruling A32: the live read, the two limiters, the insert with notifyDueAt due,
    // the read of the grant after the insert (ruling A36), the receipt, then the notice: the user
    // read and the clear after the port resolved.
    expect(r.calls).toEqual([
      "findOne:agentGrant",
      "findMany:agentApproval",
      "limit:agents-approval:grant",
      "limit:agents-approval:user",
      "create:agentApproval",
      "findOne:agentGrant",
      // Ruling A40: the delete of the dead rows of the grant.
      "delete:agentApproval",
      "transaction",
      "update:agentGrant",
      "create:agentReceipt",
      "findOne:user",
      "update:agentApproval",
    ]);
  });

  it("summary: the row holds the summary of the use", async () => {
    const w = await approvalWorld();
    const id = idOf(await use(w, save({ summary: "save a.txt" })));
    expect((await rowOf(w, id)).summary).toBe("save a.txt");
    expect(w.p.calls[0]?.summary).toBe("save a.txt");
  });

  it("poll: at t0 + 5 s the same use answers wait with the same id, expires_in 595, and no write", async () => {
    const w = await approvalWorld();
    const id = idOf(await use(w, save()));
    w.h.clock.advance(5_000);
    const r = await callsOf(w.h, () => use(w, save()));
    expect(r.value).toStrictEqual(waitOf(w, id, 595));
    expect(r.calls).toEqual(["findOne:agentGrant", "findMany:agentApproval"]);
    expect(w.p.calls).toHaveLength(1);
    expect(await named(w, "agents.use")).toMatchObject([
      { decision: "wait" },
      { decision: "wait" },
    ]);
  });

  it("expires_in is at least 1: a poll 0.5 s before the end answers 1", async () => {
    const w = await approvalWorld();
    const id = idOf(await use(w, save()));
    w.h.clock.advance(599_500);
    expect(await use(w, save())).toStrictEqual(waitOf(w, id, 1));
  });

  /** Moves the clock of `w` to `ms` milliseconds before the end of G. */
  async function beforeGrantEnd(w: ApprovalWorld, ms: number) {
    const end = (await grantOf(w.h, w.gid)).expiresAt;
    w.h.clock.advance(end.getTime() - w.h.clock.now().getTime() - ms);
    return end;
  }

  it("the end of the grant (A9): an ask 2 minutes before G ends gets the end of G, not now plus ttlMinutes: expires_in 120; the row and the notice end with G", async () => {
    const w = await approvalWorld();
    const end = await beforeGrantEnd(w, 120_000);
    const id = idOf(await use(w, save()));
    expect(await use(w, save())).toStrictEqual(waitOf(w, id, 120));
    expect((await rowOf(w, id)).expiresAt).toEqual(end);
    expect(w.p.calls.map((n) => n.expiresAt)).toEqual([end]);
  });

  it("the end of the grant: an ask 1 ms before G ends answers expires_in 1, and the row ends with G; at the end itself the rule live denies first and asks nothing", async () => {
    const w = await approvalWorld();
    const end = await beforeGrantEnd(w, 1);
    const r = await use(w, save());
    const id = idOf(r);
    expect(r).toStrictEqual(waitOf(w, id, 1));
    expect((await rowOf(w, id)).expiresAt).toEqual(end);
    w.h.clock.advance(1);
    expect(await use(w, save({ tool: "other" }))).toStrictEqual(deny("grant_ended"));
    expect((await rowsOf(w)).map((x) => x.id)).toEqual([id]);
  });

  it("the end of the grant comes between the rule live and the ask (re-review N-1): deny grant_ended with its receipt; no insert, no row, no asked, no call of P", async () => {
    const w = await approvalWorld();
    const end = await beforeGrantEnd(w, 2);
    // A store double: the read of the live rows answers, then the clock reaches the end of G.
    w.h.meter.before = async (call) => {
      if (call !== "findMany:agentApproval") return;
      w.h.meter.before = undefined;
      w.h.clock.advance(end.getTime() - w.h.clock.now().getTime());
    };
    const r = await callsOf(w.h, () => use(w, save()));
    expect(r.value).toStrictEqual(deny("grant_ended"));
    expect(w.h.clock.now()).toEqual(end);
    expect(r.calls.filter((c) => c.endsWith(":agentApproval"))).toEqual(["findMany:agentApproval"]);
    expect(await rowsOf(w)).toEqual([]);
    expect((await receiptsOf(w.h, w.gid)).map((x) => [x.decision, x.reason])).toEqual([
      ["deny", "grant_ended"],
    ]);
    expect(w.p.calls).toEqual([]);
    expect(await named(w, "agents.approval")).toEqual([]);
  });

  it("the end of ttlMinutes still holds: an ask 11 minutes before G ends gets now plus 10 minutes", async () => {
    const w = await approvalWorld();
    await beforeGrantEnd(w, 660_000);
    const id = idOf(await use(w, save()));
    expect((await rowOf(w, id)).expiresAt).toEqual(new Date(w.h.clock.now().getTime() + 600_000));
  });

  it("poll, port threw at the ask: the poll at t0 + 30 s takes the lease of the row that it read and sends again", async () => {
    const w = await approvalWorld();
    w.p.state.behave = () => Promise.reject(new TypeError("port down"));
    const id = idOf(await use(w, save()));
    expect((await rowOf(w, id)).notifyDueAt).toEqual(at(w, 30));
    w.p.state.behave = () => Promise.resolve();
    w.h.clock.advance(29_000);
    expect(idOf(await use(w, save()))).toBe(id);
    expect(w.p.calls).toHaveLength(1);
    w.h.clock.advance(1_000);
    expect(idOf(await use(w, save()))).toBe(id);
    expect(w.p.calls.map((n) => n.approvalId)).toEqual([id, id]);
    expect((await rowOf(w, id)).notifyDueAt).toBeNull();
  });

  it("ask, limiter fault (ruling A32): wait; no call of P; notifyDueAt t0 + 30 s; one fault event", async () => {
    const w = await approvalWorld();
    w.h.meter.limiterFails = "agents-approval:user";
    const id = idOf(await use(w, save()));
    expect(w.p.calls).toEqual([]);
    expect((await rowOf(w, id)).notifyDueAt).toEqual(at(w, 30));
    expect(await named(w, "agents.approval_notify_failed")).toMatchObject([{ rowId: id }]);
  });

  it("no port: wait; notifyDueAt null; no call of the limiter agents-approval:user", async () => {
    const w = await approvalWorld({ port: false });
    w.h.meter.limits = true;
    const r = await callsOf(w.h, () => use(w, save()));
    w.h.meter.limits = false;
    const id = idOf(r.value);
    expect((await rowOf(w, id)).notifyDueAt).toBeNull();
    expect(r.calls).not.toContain("limit:agents-approval:user");
    expect(r.calls).toContain("limit:agents-approval:grant");
  });

  it("wait receipt fault: the receipt insert throws; wait stands; one agents.receipt_failed", async () => {
    const w = await approvalWorld();
    w.h.meter.before = async (call) => {
      if (call === "create:agentReceipt") throw new TypeError("receipt store down");
    };
    const id = idOf(await use(w, save()));
    w.h.meter.before = undefined;
    expect((await rowOf(w, id)).state).toBe("pending");
    expect(await receiptsOf(w.h, w.gid)).toEqual([]);
    expect(await named(w, "agents.receipt_failed")).toMatchObject([
      { rowId: w.gid, errorName: "TypeError" },
    ]);
  });

  /**
   * Runs `act` before the first read of the grant after the insert of an approval row: the
   * read of ruling A36. It holds no other call.
   */
  function afterInsert(w: ApprovalWorld, act: () => Promise<unknown>) {
    let inserted = false;
    w.h.meter.before = async (call) => {
      if (call === "create:agentApproval") inserted = true;
      if (call !== "findOne:agentGrant" || !inserted) return;
      w.h.meter.before = undefined;
      await act();
    };
  }

  it("A36: the grant ends between the insert and the read; deny grant_ended; the row is gone; no receipt wait, no asked, no call of P", async () => {
    const w = await approvalWorld();
    afterInsert(w, () => ended(w.h, w.gid));
    const r = await callsOf(w.h, () => use(w, save()));
    expect(r.value).toStrictEqual(deny("grant_ended"));
    // The delete of the own row only: no delete of dead rows on this path (ruling A40).
    expect(r.calls.filter((c) => c === "delete:agentApproval")).toEqual(["delete:agentApproval"]);
    expect(await rowsOf(w)).toEqual([]);
    expect((await receiptsOf(w.h, w.gid)).map((x) => [x.decision, x.reason])).toEqual([
      ["deny", "grant_ended"],
    ]);
    expect(w.p.calls).toEqual([]);
    expect(await named(w, "agents.approval")).toEqual([]);
    expect(await named(w, "agents.use")).toMatchObject([
      { decision: "deny", reason: "grant_ended" },
    ]);
  });

  it("A36: the grant row is deleted between the insert and the read (the client delete of C); deny grant_ended; the row is gone", async () => {
    const w = await approvalWorld();
    const clients = w.h.auth.api.oauth?.clients;
    if (!clients) throw new Error("oauth is off");
    afterInsert(w, async () => {
      expect((await clients.delete({ clientId: w.c.id })).ok).toBe(true);
      expect(
        await w.h.storage.findOne("agentGrant", [{ field: "id", op: "eq", value: w.gid }]),
      ).toBeNull();
    });
    expect(await use(w, save())).toStrictEqual(deny("grant_ended"));
    expect(await rowsOf(w)).toEqual([]);
    expect(w.p.calls).toEqual([]);
  });

  it("A36: the grant ends between the insert and the read, and the delete of the own row throws: deny grant_ended with its receipt, no reject; the row stays pending", async () => {
    const w = await approvalWorld();
    afterInsert(w, async () => {
      await ended(w.h, w.gid);
      w.h.meter.before = async (call) => {
        if (call === "delete:agentApproval") throw new TypeError("store down");
      };
    });
    const r = await use(w, save()).catch((e: unknown) => e);
    w.h.meter.before = undefined;
    expect(r).toStrictEqual(deny("grant_ended"));
    // The row stays to its end. Its grant is ended, so no use and no decide can use it.
    expect((await rowsOf(w)).map((x) => x.state)).toEqual(["pending"]);
    expect((await receiptsOf(w.h, w.gid)).map((x) => [x.decision, x.reason])).toEqual([
      ["deny", "grant_ended"],
    ]);
    expect(w.p.calls).toEqual([]);
  });

  it("A40 with one clock: the clock passes the end of the new row between the insert and the delete of the dead rows; the delete keeps the new row", async () => {
    const w = await approvalWorld();
    afterInsert(w, async () => {
      w.h.clock.advance(600_001);
    });
    const id = idOf(await use(w, save()));
    expect((await rowsOf(w)).map((x) => [x.id, x.state])).toEqual([[id, "pending"]]);
  });

  it("A36: a throw of the read after the insert rejects the use, and the ask deletes its row first", async () => {
    const w = await approvalWorld();
    afterInsert(w, () => Promise.reject(new TypeError("store down")));
    await expect(use(w, save())).rejects.toThrow("store down");
    expect(await rowsOf(w)).toEqual([]);
    expect(await receiptsOf(w.h, w.gid)).toEqual([]);
    expect(w.p.calls).toEqual([]);
  });

  it("states WAIT_RECEIPT_TRIES as 9", () => {
    expect(WAIT_RECEIPT_TRIES).toBe(9);
  });
});

describe("the rule approval: the approved use and the consume (plan 14c Task 4)", () => {
  it("approved: allow with approval_id; the row used; receipt seq 2 allow with approvalId; event used", async () => {
    const w = await approvalWorld();
    const id = idOf(await use(w, save()));
    await decide(w, id, "allow");
    const r = await use(w, save({ approvalId: id }));
    expect(r).toStrictEqual({ decision: "allow", approval_id: id });
    expect(Object.keys(r)).toEqual(["decision", "approval_id"]);
    expect((await rowOf(w, id)).state).toBe("used");
    expect(await receiptsOf(w.h, w.gid)).toMatchObject([
      { seq: 1, decision: "wait", approvalId: id },
      { seq: 2, decision: "allow", approvalId: id, units: 1, reason: null, detailsHash: w.H },
    ]);
    expect(await named(w, "agents.approval")).toMatchObject([
      { change: "asked" },
      { change: "approved" },
      { change: "used" },
    ]);
    expect(await named(w, "agents.use")).toMatchObject([
      { decision: "wait" },
      { decision: "allow" },
    ]);
  });

  it("one use: after the row is used, the same use with no id answers wait with a new id", async () => {
    const w = await approvalWorld();
    const id = idOf(await use(w, save()));
    await decide(w, id, "allow");
    expect(await use(w, save())).toStrictEqual({ decision: "allow", approval_id: id });
    const next = idOf(await use(w, save()));
    expect(next).not.toBe(id);
    expect((await rowOf(w, id)).state).toBe("used");
    expect((await rowOf(w, next)).state).toBe("pending");
  });

  it("approved read (P-R2, A24): a read with approval always allows, with a receipt under writes", async () => {
    const w = await approvalWorld();
    const read: UseInput = { tool: "search", effect: "read", approval: "always", details: D };
    const id = idOf(await use(w, read));
    await decide(w, id, "allow");
    expect(await use(w, read)).toStrictEqual({ decision: "allow", approval_id: id });
    expect(await receiptsOf(w.h, w.gid)).toMatchObject([
      { seq: 1, decision: "wait", effect: "read", approvalId: id },
      { seq: 2, decision: "allow", effect: "read", approvalId: id },
    ]);
  });

  it("approved read under record all and with receipts off: one allow receipt, and none", async () => {
    const all = await approvalWorld({ agents: { receipts: { record: "all" } } });
    const read: UseInput = { tool: "search", effect: "read", approval: "always", details: D };
    const id = idOf(await use(all, read));
    await decide(all, id, "allow");
    expect(await use(all, read)).toStrictEqual({ decision: "allow", approval_id: id });
    expect((await receiptsOf(all.h, all.gid)).map((r) => [r.decision, r.approvalId])).toEqual([
      ["wait", id],
      ["allow", id],
    ]);
    const off = await approvalWorld({ agents: { receipts: false } });
    const offId = idOf(await use(off, read));
    await decide(off, offId, "allow");
    expect(await use(off, read)).toStrictEqual({ decision: "allow", approval_id: offId });
    expect(await receiptsOf(off.h, off.gid)).toEqual([]);
  });

  it("denied: at t0 + 10 s deny approval_denied with a receipt of the id, no new row, no call of P; at t0 + 600 s wait with a new id", async () => {
    const w = await approvalWorld();
    const id = idOf(await use(w, save()));
    await decide(w, id, "deny");
    w.h.clock.advance(10_000);
    expect(await use(w, save())).toStrictEqual(deny("approval_denied"));
    expect(await use(w, save({ approvalId: id }))).toStrictEqual(deny("approval_denied"));
    expect((await rowsOf(w)).map((r) => r.id)).toEqual([id]);
    expect(w.p.calls).toHaveLength(1);
    expect(await receiptsOf(w.h, w.gid)).toMatchObject([
      { seq: 1, decision: "wait", approvalId: id },
      { seq: 2, decision: "deny", reason: "approval_denied", units: 0, approvalId: id },
      { seq: 3, decision: "deny", reason: "approval_denied", units: 0, approvalId: id },
    ]);
    w.h.clock.advance(590_000);
    const next = idOf(await use(w, save()));
    expect(next).not.toBe(id);
    // Ruling A40: the new ask deleted the denied row, which ended at t0 + 600 s.
    expect((await rowsOf(w)).map((r) => [r.id, r.state])).toEqual([[next, "pending"]]);
  });

  it("denied, then a child grant (A55 (3)): the deny binds to G only; a child that G delegates to asks for the same call with its own row, as the deny page says", async () => {
    const w = await approvalWorld();
    const id = idOf(await use(w, save()));
    await decide(w, id, "deny");
    expect(await use(w, save())).toStrictEqual(deny("approval_denied"));
    const child = gidOf((await delegated(w.h, w.c, w.t.access_token)).access_token);
    const asked = idOf(await use(w, save(), child));
    expect(asked).not.toBe(id);
    expect((await rowOf(w, asked)).state).toBe("pending");
    expect(w.p.calls.map((n) => n.approvalId)).toEqual([id, asked]);
    // G still denies before the end of its approval.
    expect(await use(w, save())).toStrictEqual(deny("approval_denied"));
  });

  it("changed args: an approval for D does not allow { path: b.txt }: wait with a new id; the first row stays approved", async () => {
    const w = await approvalWorld();
    const id = idOf(await use(w, save()));
    await decide(w, id, "allow");
    const other = idOf(await use(w, save({ details: { path: "b.txt" } })));
    expect(other).not.toBe(id);
    expect((await rowOf(w, id)).state).toBe("approved");
    // The id of the approval of D does not move it to the other action (ruling A3).
    expect(await use(w, save({ details: { path: "b.txt" }, approvalId: id }))).toStrictEqual(
      waitOf(w, other, 600),
    );
    expect((await rowOf(w, id)).state).toBe("approved");
  });

  it("other tool: an approval of save does not allow delete with the same D", async () => {
    const w = await approvalWorld();
    const id = idOf(await use(w, save()));
    await decide(w, id, "allow");
    const other = idOf(await use(w, save({ tool: "delete" })));
    expect(other).not.toBe(id);
    expect((await rowOf(w, id)).state).toBe("approved");
  });
});

describe("the summary is part of the bind (ruling A42)", () => {
  /** The summary and the approval id of each receipt of G, in `seq` order. */
  const summaries = async (w: ApprovalWorld) =>
    (await receiptsOf(w.h, w.gid)).map((r) => [r.decision, r.summary, r.approvalId]);

  it("other summary: an approval asked with S1 does not allow a retry with S2: a new wait with a new id; the S1 row stays approved; S1 then allows", async () => {
    const w = await approvalWorld();
    const s1 = idOf(await use(w, save({ summary: "S1" })));
    await decide(w, s1, "allow");
    const s2 = idOf(await use(w, save({ summary: "S2" })));
    expect(s2).not.toBe(s1);
    expect((await rowOf(w, s1)).state).toBe("approved");
    expect((await rowOf(w, s2)).summary).toBe("S2");
    // The id of the S1 row names a row of another action: it is ignored.
    expect(await use(w, save({ summary: "S2", approvalId: s1 }))).toStrictEqual(waitOf(w, s2, 600));
    expect((await rowOf(w, s1)).state).toBe("approved");
    expect(await use(w, save({ summary: "S1" }))).toStrictEqual({
      decision: "allow",
      approval_id: s1,
    });
    // Each receipt holds the summary of its own use.
    expect(await summaries(w)).toEqual([
      ["wait", "S1", s1],
      ["wait", "S2", s2],
      ["allow", "S1", s1],
    ]);
  });

  it("same summary: the retry with S1 binds; the poll answers the same id", async () => {
    const w = await approvalWorld();
    const id = idOf(await use(w, save({ summary: "S1" })));
    expect(idOf(await use(w, save({ summary: "S1" })))).toBe(id);
    await decide(w, id, "allow");
    expect(await use(w, save({ summary: "S1", approvalId: id }))).toStrictEqual({
      decision: "allow",
      approval_id: id,
    });
  });

  it("deny with S1 does not deny S2: the S2 use asks; a retry with S1 denies approval_denied", async () => {
    const w = await approvalWorld();
    const s1 = idOf(await use(w, save({ summary: "S1" })));
    await decide(w, s1, "deny");
    const s2 = idOf(await use(w, save({ summary: "S2" })));
    expect(s2).not.toBe(s1);
    expect(await use(w, save({ summary: "S1" }))).toStrictEqual(deny("approval_denied"));
    expect(await summaries(w)).toEqual([
      ["wait", "S1", s1],
      ["wait", "S2", s2],
      ["deny", "S1", s1],
    ]);
  });

  it("null is a value: an approval with no summary does not allow S1, and an approval of S1 does not allow a use with no summary", async () => {
    const w = await approvalWorld();
    const none = idOf(await use(w, save()));
    await decide(w, none, "allow");
    const s1 = idOf(await use(w, save({ summary: "S1" })));
    expect(s1).not.toBe(none);
    await decide(w, s1, "allow");
    expect(await use(w, save())).toStrictEqual({ decision: "allow", approval_id: none });
    expect(idOf(await use(w, save()))).not.toBe(s1);
    expect(await use(w, save({ summary: "S1" }))).toStrictEqual({
      decision: "allow",
      approval_id: s1,
    });
    expect((await rowOf(w, none)).summary).toBeNull();
  });

  it("an empty summary stays a wrong input: invalid_body with 0 storage calls", async () => {
    const w = await approvalWorld();
    const caller = await callerOf(w.h, w.t.access_token);
    const r = await callsOf(w.h, () => apiUse(w.h, caller, { ...save(), summary: "" }));
    expect([r.value, r.calls]).toEqual([{ ok: false, code: "invalid_body", status: 400 }, []]);
  });

  it("the bound of A11 (1) still counts by the grant: 3 pending rows of one action with S1, S2, S3; a 4th summary denies rate_limited", async () => {
    const w = await approvalWorld();
    for (const summary of ["S1", "S2", "S3"]) idOf(await use(w, save({ summary })));
    expect(await use(w, save({ summary: "S4" }))).toStrictEqual(deny("rate_limited"));
    expect(await rowsOf(w)).toHaveLength(3);
  });
});

describe("the rule approval: the approved use and the consume, continued (plan 14c Task 4)", () => {
  it("stale id: row 1 used and no live row; the use with approvalId row 1 denies approval_expired with a receipt of row 1, and no new row", async () => {
    const w = await approvalWorld();
    const id = idOf(await use(w, save()));
    await decide(w, id, "allow");
    expect(await use(w, save({ approvalId: id }))).toStrictEqual({
      decision: "allow",
      approval_id: id,
    });
    expect(await use(w, save({ approvalId: id }))).toStrictEqual(deny("approval_expired"));
    expect((await rowsOf(w)).map((r) => [r.id, r.state])).toEqual([[id, "used"]]);
    expect((await receiptsOf(w.h, w.gid)).at(-1)).toMatchObject({
      seq: 3,
      decision: "deny",
      reason: "approval_expired",
      approvalId: id,
    });
  });

  it("expired id: row 1 pending at t0 + 600 s; the use with approvalId row 1 denies approval_expired", async () => {
    const w = await approvalWorld();
    const id = idOf(await use(w, save()));
    w.h.clock.advance(600_000);
    const r = await callsOf(w.h, () => use(w, save({ approvalId: id })));
    expect(r.value).toStrictEqual(deny("approval_expired"));
    // The read of the live rows does not hold row 1, so one read by its id.
    expect(approvalReads(r.calls)).toEqual(["findMany:agentApproval", "findOne:agentApproval"]);
    expect((await rowsOf(w)).map((r) => [r.id, r.state])).toEqual([[id, "pending"]]);
    expect((await receiptsOf(w.h, w.gid)).at(-1)).toMatchObject({
      decision: "deny",
      reason: "approval_expired",
      approvalId: id,
    });
  });

  it("end time: an approved row at expiresAt exactly does not allow; 1 ms before it allows", async () => {
    const late = await approvalWorld();
    const id = idOf(await use(late, save()));
    await decide(late, id, "allow");
    late.h.clock.advance(600_000);
    expect(await use(late, save({ approvalId: id }))).toStrictEqual(deny("approval_expired"));
    expect((await rowOf(late, id)).state).toBe("approved");
    // With no id the row is no live row: a new ask.
    expect(idOf(await use(late, save()))).not.toBe(id);
    const edge = await approvalWorld();
    const edgeId = idOf(await use(edge, save()));
    await decide(edge, edgeId, "allow");
    edge.h.clock.advance(599_999);
    expect(await use(edge, save({ approvalId: edgeId }))).toStrictEqual({
      decision: "allow",
      approval_id: edgeId,
    });
  });

  it("foreign id (Review Focus 2): an id of a row of grant B, then of tool delete, is ignored: the answer of the same use with no id, and no write to that row", async () => {
    const w = await approvalWorld();
    const mine = idOf(await use(w, save()));
    // B: another grant of the same user, with an approved row of the same tool and details.
    const bid = gidOf((await delegated(w.h, w.c, w.u.access_token)).access_token);
    const ofB = idOf(await use(w, save(), bid));
    await decide(w, ofB, "allow");
    // A row of G of the tool delete, approved.
    const ofDelete = idOf(await use(w, save({ tool: "delete" })));
    await decide(w, ofDelete, "allow");
    // An id of the form that names no row.
    const none = AGENT_APPROVAL_PREFIX + newId(w.h.clock.now());
    expect(await use(w, save())).toStrictEqual(waitOf(w, mine, 600));
    for (const foreign of [ofB, ofDelete, none]) {
      const before = await w.h.storage.findOne("agentApproval", [
        { field: "id", op: "eq", value: foreign },
      ]);
      expect(await use(w, save({ approvalId: foreign })), foreign).toStrictEqual(
        waitOf(w, mine, 600),
      );
      expect(
        await w.h.storage.findOne("agentApproval", [{ field: "id", op: "eq", value: foreign }]),
      ).toEqual(before);
    }
    expect((await rowOf(w, ofB)).state).toBe("approved");
    expect((await rowOf(w, ofDelete)).state).toBe("approved");
  });

  it("race, no id (A23): two pending rows of one action; the user approves the older; a retry with no id allows with the older id; the newer stays pending", async () => {
    const w = await approvalWorld();
    const { older, newer } = await raced(w);
    await decide(w, older, "allow");
    expect(await use(w, save())).toStrictEqual({ decision: "allow", approval_id: older });
    expect((await rowOf(w, older)).state).toBe("used");
    expect((await rowOf(w, newer)).state).toBe("pending");
  });

  it("race, no id (A23): with both rows pending, a poll answers the newer row", async () => {
    const w = await approvalWorld();
    const { newer } = await raced(w);
    expect(idOf(await use(w, save()))).toBe(newer);
  });

  it("race, two approved (A23): the oldest approved row allows first", async () => {
    const w = await approvalWorld();
    const { older, newer } = await raced(w);
    await decide(w, newer, "allow");
    await decide(w, older, "allow");
    expect(await use(w, save())).toStrictEqual({ decision: "allow", approval_id: older });
    expect(await use(w, save())).toStrictEqual({ decision: "allow", approval_id: newer });
  });

  it("deny wins (A23): one row denied and one approved; the use with no id denies approval_denied; the approved row stays approved", async () => {
    for (const denied of ["older", "newer"] as const) {
      const w = await approvalWorld();
      const ids = await raced(w);
      const approved = denied === "older" ? ids.newer : ids.older;
      await decide(w, ids[denied], "deny");
      await decide(w, approved, "allow");
      expect(await use(w, save()), denied).toStrictEqual(deny("approval_denied"));
      expect((await rowOf(w, approved)).state).toBe("approved");
    }
  });

  // Ruling A43 changed this case: under A23 the named approved row won over the denied row and
  // allowed. A denied live row of the action now wins first, also over the row that the caller
  // names.
  it("deny wins over the named row (A43): the use with the id of the approved row denies approval_denied; the approved row stays approved", async () => {
    const w = await approvalWorld();
    const { older, newer } = await raced(w);
    await decide(w, newer, "deny");
    await decide(w, older, "allow");
    expect(await use(w, save({ approvalId: older }))).toStrictEqual(deny("approval_denied"));
    expect((await rowOf(w, older)).state).toBe("approved");
    expect((await rowOf(w, newer)).state).toBe("denied");
    expect((await receiptsOf(w.h, w.gid)).at(-1)).toMatchObject({
      decision: "deny",
      reason: "approval_denied",
      approvalId: newer,
    });
  });

  it("deny wins over a named pending row (A43): two pending rows; the user denies the older; the agent names the newer: deny approval_denied, no wait, no notice", async () => {
    const w = await approvalWorld();
    const { older, newer } = await raced(w);
    await decide(w, older, "deny");
    const sent = w.p.calls.length;
    expect(await use(w, save({ approvalId: newer }))).toStrictEqual(deny("approval_denied"));
    expect(await use(w, save())).toStrictEqual(deny("approval_denied"));
    expect((await rowOf(w, newer)).state).toBe("pending");
    expect(w.p.calls).toHaveLength(sent);
  });

  it("consume race (Review Focus 1): two uses held between the read and the update; one allow, one deny approval_expired; the row used; one receipt of each", async () => {
    const w = await approvalWorld();
    const id = idOf(await use(w, save()));
    await decide(w, id, "allow");
    let open: () => void = () => {};
    const gate = new Promise<void>((r) => {
      open = r;
    });
    let arrived = 0;
    w.h.meter.before = async (call) => {
      if (call !== "update:agentApproval") return;
      arrived += 1;
      if (arrived === 2) open();
      await gate;
    };
    const answers = await Promise.all([use(w, save()), use(w, save())]);
    w.h.meter.before = undefined;
    expect(arrived).toBe(2);
    expect(answers.map((a) => a.decision).sort()).toEqual(["allow", "deny"]);
    expect(answers).toContainEqual({ decision: "allow", approval_id: id });
    expect(answers).toContainEqual(deny("approval_expired"));
    expect((await rowOf(w, id)).state).toBe("used");
    const after = (await receiptsOf(w.h, w.gid)).slice(1);
    expect(after.map((r) => [r.decision, r.reason, r.approvalId]).sort()).toEqual([
      ["allow", null, id],
      ["deny", "approval_expired", id],
    ]);
    expect(await named(w, "agents.approval")).toMatchObject([
      { change: "asked" },
      { change: "approved" },
      { change: "used" },
    ]);
  });

  it("rate keeps (A7): approved; G with perMinute 1 used; deny rate_limited; the row stays approved; after 60 s allow", async () => {
    const w = await approvalWorld({ budget: { units: 10, per_minute: 1 } });
    const id = idOf(await use(w, save()));
    await decide(w, id, "allow");
    expect(await use(w, { tool: "search", effect: "read" })).toStrictEqual({ decision: "allow" });
    expect(await use(w, save())).toStrictEqual(deny("rate_limited"));
    expect((await rowOf(w, id)).state).toBe("approved");
    w.h.clock.advance(60_000);
    expect(await use(w, save())).toStrictEqual({ decision: "allow", approval_id: id });
    expect((await rowOf(w, id)).state).toBe("used");
  });

  it("spend after (A7): approved; a rival use takes the last unit after the budget check of the rule approval and before the consume; the consume wins, the spend denies budget_exhausted; the row used", async () => {
    const w = await approvalWorld({ budget: { units: 1 } });
    const id = idOf(await use(w, save()));
    await decide(w, id, "allow");
    // The rival is a read of another call of the agent. It runs before the update of the consume,
    // after the rule approval found 1 unit left, so the consume goes on and the spend finds 0.
    w.h.meter.before = async (call) => {
      if (call !== "update:agentApproval") return;
      w.h.meter.before = undefined;
      expect(await use(w, { tool: "search", effect: "read" })).toStrictEqual({
        decision: "allow",
      });
    };
    expect(await use(w, save())).toStrictEqual(deny("budget_exhausted"));
    expect((await grantOf(w.h, w.gid)).unitsLeft).toBe(0);
    expect((await rowOf(w, id)).state).toBe("used");
    expect((await receiptsOf(w.h, w.gid)).at(-1)).toMatchObject({
      decision: "deny",
      reason: "budget_exhausted",
      approvalId: id,
    });
  });

  it("A38: an ask with units above the units left denies budget_exhausted; no approval row; no limiter call of the approval families", async () => {
    const w = await approvalWorld({ budget: { units: 5 } });
    w.h.meter.limits = true;
    const r = await callsOf(w.h, () => use(w, save({ units: 6 })));
    w.h.meter.limits = false;
    expect(r.value).toStrictEqual(deny("budget_exhausted"));
    expect(r.calls.filter((c) => c.includes("agentApproval") || c.includes("approval"))).toEqual(
      [],
    );
    expect(await rowsOf(w)).toEqual([]);
    expect(w.p.calls).toEqual([]);
    expect(await receiptsOf(w.h, w.gid)).toMatchObject([
      { decision: "deny", reason: "budget_exhausted", units: 0, approvalId: null },
    ]);
    expect((await grantOf(w.h, w.gid)).unitsLeft).toBe(5);
  });

  it("A38: units equal to the units left ask; then another use takes a unit, and the retry denies budget_exhausted with the row still approved", async () => {
    const w = await approvalWorld({ budget: { units: 2 } });
    const id = idOf(await use(w, save({ units: 2 })));
    await decide(w, id, "allow");
    expect(await use(w, { tool: "search", effect: "read" })).toStrictEqual({ decision: "allow" });
    expect(await use(w, save({ units: 2 }))).toStrictEqual(deny("budget_exhausted"));
    expect((await rowOf(w, id)).state).toBe("approved");
    expect(await named(w, "agents.approval")).toMatchObject([
      { change: "asked" },
      { change: "approved" },
    ]);
  });

  // Item 7 of the final fix wave: the budget check of A38 runs before each answer of the rule
  // approval. A budget deny carries no approval id, and it writes or changes no approval row.
  it("A38 first: a use above the units left denies budget_exhausted before approval_denied, approval_expired, and wait", async () => {
    const w = await approvalWorld({ budget: { units: 3 } });
    const lastDeny = async () => (await receiptsOf(w.h, w.gid)).at(-1);
    // A denied action: the same action above the budget denies by the budget.
    const denied = idOf(await use(w, save({ tool: "a" })));
    await decide(w, denied, "deny");
    expect(await use(w, save({ tool: "a" }))).toStrictEqual(deny("approval_denied"));
    expect(await use(w, save({ tool: "a", units: 4 }))).toStrictEqual(deny("budget_exhausted"));
    expect(await lastDeny()).toMatchObject({ reason: "budget_exhausted", approvalId: null });
    // A used row named again: approval_expired, but above the budget the budget decides.
    const used = idOf(await use(w, save({ tool: "b" })));
    await decide(w, used, "allow");
    expect(await use(w, save({ tool: "b" }))).toStrictEqual({
      decision: "allow",
      approval_id: used,
    });
    expect(await use(w, save({ tool: "b", approvalId: used }))).toStrictEqual(
      deny("approval_expired"),
    );
    expect(await use(w, save({ tool: "b", units: 3, approvalId: used }))).toStrictEqual(
      deny("budget_exhausted"),
    );
    expect(await lastDeny()).toMatchObject({ reason: "budget_exhausted", approvalId: null });
    // A pending row: a poll waits, but above the budget the budget decides.
    const pending = idOf(await use(w, save({ tool: "c" })));
    expect(idOf(await use(w, save({ tool: "c" })))).toBe(pending);
    expect(await use(w, save({ tool: "c", units: 3 }))).toStrictEqual(deny("budget_exhausted"));
    expect(await lastDeny()).toMatchObject({ reason: "budget_exhausted", approvalId: null });
    expect((await rowsOf(w)).map((r) => [r.id, r.state]).sort()).toEqual(
      [
        [denied, "denied"],
        [used, "used"],
        [pending, "pending"],
      ].sort(),
    );
  });

  it("units 0 (item 7 of the final fix wave): a use of 0 units asks as each other use, also on a grant with no unit left; the allow spends no unit", async () => {
    const w = await approvalWorld({ budget: { units: 1 } });
    expect(await use(w, { tool: "search", effect: "read" })).toStrictEqual({ decision: "allow" });
    expect((await grantOf(w.h, w.gid)).unitsLeft).toBe(0);
    const id = idOf(await use(w, save({ units: 0 })));
    await decide(w, id, "allow");
    expect(await use(w, save({ units: 0 }))).toStrictEqual({ decision: "allow", approval_id: id });
    expect((await grantOf(w.h, w.gid)).unitsLeft).toBe(0);
    expect((await receiptsOf(w.h, w.gid)).map((r) => [r.decision, r.units])).toEqual([
      ["wait", 0],
      ["allow", 0],
    ]);
  });

  it("M1: the clock reaches expiresAt between the approval read and the consume; deny approval_expired; the row stays approved", async () => {
    const w = await approvalWorld();
    const id = idOf(await use(w, save()));
    await decide(w, id, "allow");
    const end = (await rowOf(w, id)).expiresAt;
    // A store double: the read of the live rows answers, then the clock reaches the end.
    const read = w.h.storage.findMany.bind(w.h.storage);
    vi.spyOn(w.h.storage, "findMany").mockImplementation(async (...args) => {
      const rows = await read(...(args as Parameters<typeof read>));
      if (args[0] === "agentApproval") w.h.clock.advance(end.getTime() - w.h.clock.now().getTime());
      return rows;
    });
    expect(await use(w, save())).toStrictEqual(deny("approval_expired"));
    expect(w.h.clock.now()).toEqual(end);
    expect((await rowOf(w, id)).state).toBe("approved");
  });

  it("hand-off 1: the grant ends after the live read and before the consume; the consume wins, the spend denies grant_ended, and the row stays used", async () => {
    const w = await approvalWorld();
    const id = idOf(await use(w, save()));
    await decide(w, id, "allow");
    w.h.meter.before = async (call) => {
      if (call !== "update:agentApproval") return;
      w.h.meter.before = undefined;
      await ended(w.h, w.gid);
    };
    expect(await use(w, save())).toStrictEqual(deny("grant_ended"));
    // Ruling A7: the end shows at the spend, after the consume. A deny of the spend keeps used.
    expect((await rowOf(w, id)).state).toBe("used");
    expect((await receiptsOf(w.h, w.gid)).at(-1)).toMatchObject({
      decision: "deny",
      reason: "grant_ended",
      approvalId: id,
    });
  });

  it("hand-off 1, receipts off: an approved use with nothing to write still writes the grant where endedAt is null, so the end denies grant_ended", async () => {
    const w = await approvalWorld({ agents: { receipts: false } });
    const id = idOf(await use(w, save()));
    await decide(w, id, "allow");
    w.h.meter.before = async (call) => {
      if (call !== "update:agentApproval") return;
      w.h.meter.before = undefined;
      await ended(w.h, w.gid);
    };
    const r = await callsOf(w.h, () => use(w, save()));
    expect(r.value).toStrictEqual(deny("grant_ended"));
    expect(r.calls).toEqual([
      "findOne:agentGrant",
      "findMany:agentApproval",
      "update:agentApproval",
      "update:agentGrant",
      "findOne:agentGrant",
    ]);
    expect((await rowOf(w, id)).state).toBe("used");
  });

  it("hand-off 2: an approved row of a grant that ended between the decide read and its update never allows; the rule live denies first", async () => {
    const w = await approvalWorld();
    const id = idOf(await use(w, save()));
    // The decide reads the grant live, then the user ends it, then the decide updates.
    w.h.meter.before = async (call) => {
      if (call !== "update:agentApproval") return;
      w.h.meter.before = undefined;
      await ended(w.h, w.gid);
    };
    await decide(w, id, "allow");
    expect((await grantOf(w.h, w.gid)).endedAt).not.toBeNull();
    const r = await callsOf(w.h, () => use(w, save({ approvalId: id })));
    expect(r.value).toStrictEqual(deny("grant_ended"));
    expect(approvalReads(r.calls)).toEqual([]);
    expect((await rowOf(w, id)).state).toBe("approved");
  });

  it("canary: a decoy call with approval always never reaches the rule approval", async () => {
    const w = await approvalWorld();
    const r = await callsOf(w.h, () => use(w, save({ canary: true })));
    expect(r.value).toStrictEqual(deny("canary"));
    expect(approvalReads(r.calls)).toEqual([]);
    expect(await rowsOf(w)).toEqual([]);
  });
});

describe("the rule approval on a tainted grant (plan 14c Task 4, spec 6.7 item 4)", () => {
  it("tainted write: T, no approval field; a write with D waits; T stays tainted", async () => {
    const w = await approvalWorld();
    await taint(w);
    const before = await grantOf(w.h, w.gid);
    const id = idOf(await use(w, { tool: "save", effect: "write", details: D }));
    expect((await rowOf(w, id)).state).toBe("pending");
    const after = await grantOf(w.h, w.gid);
    expect([after.taintedAt, after.taintedBy]).toEqual([before.taintedAt, "fetch"]);
  });

  it("tainted approved: the write with D allows one time; taintedAt unchanged; the next write waits again", async () => {
    const w = await approvalWorld();
    await taint(w);
    const before = await grantOf(w.h, w.gid);
    const write: UseInput = { tool: "save", effect: "write", details: D };
    const id = idOf(await use(w, write));
    await decide(w, id, "allow");
    expect(await use(w, write)).toStrictEqual({ decision: "allow", approval_id: id });
    const after = await grantOf(w.h, w.gid);
    expect([after.taintedAt, after.taintedBy]).toEqual([before.taintedAt, "fetch"]);
    expect(idOf(await use(w, write))).not.toBe(id);
  });

  it("never: T, approval never; a write with D denies grant_tainted, with no read of agentApproval", async () => {
    const w = await approvalWorld();
    await taint(w);
    const r = await callsOf(w.h, () =>
      use(w, { tool: "save", effect: "write", details: D, approval: "never" }),
    );
    expect(r.value).toStrictEqual(deny("grant_tainted"));
    expect(approvalReads(r.calls)).toEqual([]);
  });

  it("no details: T; a write with no details denies grant_tainted; 0 reads of agentApproval", async () => {
    const w = await approvalWorld();
    await taint(w);
    const r = await callsOf(w.h, () => use(w, { tool: "save", effect: "write" }));
    expect(r.value).toStrictEqual(deny("grant_tainted"));
    expect(approvalReads(r.calls)).toEqual([]);
  });

  it("taint off: T, a write with D and no approval field allows with no read of agentApproval", async () => {
    const w = await approvalWorld({ agents: { taint: false } });
    const r = await callsOf(w.h, () => use(w, { tool: "save", effect: "write", details: D }));
    expect(r.value).toStrictEqual({ decision: "allow" });
    expect(approvalReads(r.calls)).toEqual([]);
  });

  it("tainted read: T, a read with D allows with no read of agentApproval", async () => {
    const w = await approvalWorld();
    await taint(w);
    const r = await callsOf(w.h, () => use(w, { tool: "search", effect: "read", details: D }));
    expect(r.value).toStrictEqual({ decision: "allow" });
    expect(approvalReads(r.calls)).toEqual([]);
  });
});

describe("a taint by a canary trip is not open to an approval (ruling A41)", () => {
  /** A world with `onTrip` "read-only", so a trip taints the tree of the grant. */
  const readOnlyWorld = (mail?: MailMessage[]) =>
    approvalWorld({
      agents: { canary: { onTrip: "read-only" } },
      ...(mail === undefined ? {} : { mail }),
    });

  /** A credential trip: the canary of G at `auth.caller`, as a stolen value reaches a resource. */
  async function credentialTrip(w: ApprovalWorld) {
    const made = await w.h.auth.api.agents?.canaries?.create({
      grantId: w.gid,
      shape: "access-token",
    });
    if (!made?.ok) throw new Error("no canary");
    expect(await w.h.auth.caller(atResource(recordCredential(made.value.value)))).toBeNull();
  }

  /** A tool trip: one call of a decoy tool. */
  async function toolTrip(w: ApprovalWorld) {
    expect(await use(w, { tool: "export", effect: "read", canary: true })).toStrictEqual(
      deny("canary"),
    );
  }

  /** The writes of the scene: with D and no approval field, with D and always, and with no details. */
  const writes: UseInput[] = [
    { tool: "save", effect: "write", details: D },
    save(),
    { tool: "save", effect: "write" },
  ];

  for (const [name, trip] of [
    ["a credential trip", credentialTrip],
    ["a decoy tool trip", toolTrip],
  ] as const)
    it(`${name} with onTrip read-only: each write denies grant_tainted with 0 approval rows and 0 port calls; a read is as before; after clearTaint the write allows with no approval`, async () => {
      const w = await readOnlyWorld();
      await trip(w);
      expect((await grantOf(w.h, w.gid)).taintedBy).toBe(AGENT_CANARY_MARK);
      for (const input of writes) {
        const r = await callsOf(w.h, () => use(w, input));
        expect(r.value, JSON.stringify(input)).toStrictEqual(deny("grant_tainted"));
        expect(approvalReads(r.calls)).toEqual([]);
      }
      expect(await rowsOf(w)).toEqual([]);
      expect(w.p.calls).toEqual([]);
      // A read with no approval field allows; a read with always asks, as on a clean grant.
      expect(await use(w, { tool: "search", effect: "read", details: D })).toStrictEqual({
        decision: "allow",
      });
      const read = idOf(
        await use(w, { tool: "search", effect: "read", approval: "always", details: D }),
      );
      expect((await rowOf(w, read)).state).toBe("pending");
      // The clear of the user opens the writes again, with no approval.
      const cleared = await w.h.auth.api.oauth?.clearTaint?.({
        userId: w.s.user.id,
        grantId: w.gid,
      });
      expect(cleared).toEqual({ ok: true, value: { ok: true } });
      expect(await use(w, { tool: "save", effect: "write", details: D })).toStrictEqual({
        decision: "allow",
      });
      expect((await rowsOf(w)).map((x) => x.id)).toEqual([read]);
    });

  it("a child grant made after the trip copies the canary mark: a write with D and with always denies grant_tainted, and asks nothing", async () => {
    const w = await readOnlyWorld();
    await toolTrip(w);
    const child = gidOf((await delegated(w.h, w.c, w.t.access_token)).access_token);
    expect((await grantOf(w.h, child)).taintedBy).toBe(AGENT_CANARY_MARK);
    for (const input of writes.slice(0, 2))
      expect(await use(w, input, child)).toStrictEqual(deny("grant_tainted"));
    expect(await rowsOf(w, child)).toEqual([]);
    expect(w.p.calls).toEqual([]);
  });

  it("a taint by an untrusted read stays open to an approval: the same write with D waits", async () => {
    const w = await readOnlyWorld();
    await taint(w);
    idOf(await use(w, { tool: "save", effect: "write", details: D }));
    expect(w.p.calls).toHaveLength(1);
  });

  describe("a trip on a tree that an untrusted read tainted (ruling A49)", () => {
    /** `n` new child grants of G, each from a real delegation of the token of G. */
    async function children(w: ApprovalWorld, n: number): Promise<string[]> {
      const ids: string[] = [];
      for (let i = 0; i < n; i++)
        ids.push(gidOf((await delegated(w.h, w.c, w.t.access_token)).access_token));
      return ids;
    }

    /** An untrusted read of 0 units of the tool "fetch" on the grant `gid`: it taints a clean grant. */
    async function untrusted(w: ApprovalWorld, gid: string) {
      expect(
        await use(w, { tool: "fetch", effect: "read", source: "untrusted", units: 0 }, gid),
      ).toStrictEqual({ decision: "allow" });
      expect((await grantOf(w.h, gid)).taintedBy).toBe("fetch");
    }

    /** The two taint fields of the grant `gid`. */
    async function markOf(w: ApprovalWorld, gid: string) {
      const row = await grantOf(w.h, gid);
      return { taintedAt: row.taintedAt, taintedBy: row.taintedBy };
    }

    const trips = [
      ["a credential trip", credentialTrip],
      ["a decoy tool trip", toolTrip],
    ] as const;

    for (const [name, trip] of trips)
      it(`${name} after the read: G and each live grant below it get the canary mark and the time of the trip; each write then denies grant_tainted with 0 approval rows and 0 port calls`, async () => {
        const w = await readOnlyWorld();
        const [clean] = await children(w, 1);
        await untrusted(w, w.gid);
        // A child made after the read copies the taint of G, with the tool name.
        const [copied] = await children(w, 1);
        expect((await markOf(w, copied ?? "")).taintedBy).toBe("fetch");
        w.h.clock.advance(1_000);
        const at = w.h.clock.now();
        await trip(w);
        for (const gid of [w.gid, clean ?? "", copied ?? ""])
          expect({ gid, mark: await markOf(w, gid) }).toEqual({
            gid,
            mark: { taintedAt: at, taintedBy: AGENT_CANARY_MARK },
          });
        for (const input of writes) {
          const r = await callsOf(w.h, () => use(w, input));
          expect(r.value, JSON.stringify(input)).toStrictEqual(deny("grant_tainted"));
          expect(approvalReads(r.calls)).toEqual([]);
        }
        expect(await rowsOf(w)).toEqual([]);
        expect(w.p.calls).toEqual([]);
      });

    it("repeat: a second decoy call on the marked tree changes no row and takes the path of a trip that changed nothing: the limiter agents-trip:grant, no second trip mail, no second agents.taint", async () => {
      const mail: MailMessage[] = [];
      const w = await readOnlyWorld(mail);
      await untrusted(w, w.gid);
      await toolTrip(w);
      // The first trip changed rows, so it sent the trip mail.
      expect(mail).toHaveLength(1);
      const taints = (await named(w, "agents.taint")).length;
      const before = await grantOf(w.h, w.gid);
      w.h.meter.limits = true;
      const r = await callsOf(w.h, () => toolTrip(w));
      // Only the number of the trip receipt moves.
      expect(await grantOf(w.h, w.gid)).toEqual({ ...before, seq: before.seq + 1 });
      expect(r.calls).toContain("limit:agents-trip:grant");
      expect(r.calls).not.toContain("limit:agents-trip:user");
      expect(mail).toHaveLength(1);
      expect(await named(w, "agents.taint")).toHaveLength(taints);
    });

    it("an ended grant of the tree keeps its taint fields: an ended clean child, and an ended child that copied the taint of the read", async () => {
      const w = await readOnlyWorld();
      const [clean] = await children(w, 1);
      await ended(w.h, clean ?? "");
      await untrusted(w, w.gid);
      const [copied] = await children(w, 1);
      await ended(w.h, copied ?? "");
      const before = [await grantOf(w.h, clean ?? ""), await grantOf(w.h, copied ?? "")];
      expect(before.map((r) => r.taintedBy)).toEqual([null, "fetch"]);
      w.h.clock.advance(1_000);
      await toolTrip(w);
      expect([await grantOf(w.h, clean ?? ""), await grantOf(w.h, copied ?? "")]).toEqual(before);
      expect((await markOf(w, w.gid)).taintedBy).toBe(AGENT_CANARY_MARK);
    });

    for (const [name, trip] of trips)
      it(`${name} of a clean G: a child that an untrusted read tainted and its clean sibling both get the mark`, async () => {
        const w = await readOnlyWorld();
        const [read, sibling] = await children(w, 2);
        await untrusted(w, read ?? "");
        expect((await markOf(w, sibling ?? "")).taintedBy).toBeNull();
        w.h.clock.advance(1_000);
        const at = w.h.clock.now();
        await trip(w);
        for (const gid of [w.gid, read ?? "", sibling ?? ""])
          expect({ gid, mark: await markOf(w, gid) }).toEqual({
            gid,
            mark: { taintedAt: at, taintedBy: AGENT_CANARY_MARK },
          });
      });

    it("the clear of the user after such a trip opens the write again with no approval", async () => {
      const w = await readOnlyWorld();
      await untrusted(w, w.gid);
      await toolTrip(w);
      const write: UseInput = { tool: "save", effect: "write", details: D };
      expect(await use(w, write)).toStrictEqual(deny("grant_tainted"));
      const cleared = await w.h.auth.api.oauth?.clearTaint?.({
        userId: w.s.user.id,
        grantId: w.gid,
      });
      expect(cleared).toEqual({ ok: true, value: { ok: true } });
      expect(await use(w, write)).toStrictEqual({ decision: "allow" });
      expect(await rowsOf(w)).toEqual([]);
    });

    it("taintGrants with a mark other than the canary mark sends one update and keeps the first mark of each row", async () => {
      // The trip code is the one caller in core, always with the canary mark. This pins the rule
      // of the function for each other mark.
      const w = await readOnlyWorld();
      await untrusted(w, w.gid);
      const before = await grantOf(w.h, w.gid);
      w.h.clock.advance(1_000);
      const r = await callsOf(w.h, () =>
        taintGrants(
          w.h.config.storage,
          { rootId: before.rootId, path: before.path },
          { at: w.h.clock.now(), by: "search" },
        ),
      );
      expect(r).toEqual({ value: 0, calls: ["update:agentGrant"] });
      expect(await grantOf(w.h, w.gid)).toEqual(before);
    });
  });

  describe("the spend of an approved write sees a taint after the read (ruling A50)", () => {
    /**
     * An approved row of `save()` on the clean G, and a store double: before the consume, so
     * after the rule `live` read G clean, `taint` runs once. The use of the case then sends the
     * consume and the spend. The calls of `taint` are not counted.
     */
    async function racedTaint(w: ApprovalWorld, taint: () => Promise<void>) {
      const id = idOf(await use(w, save()));
      await decide(w, id, "allow");
      w.h.meter.before = async (call) => {
        if (call !== "update:agentApproval") return;
        w.h.meter.before = undefined;
        const calls = w.h.meter.calls;
        w.h.meter.calls = null;
        await taint();
        w.h.meter.calls = calls;
      };
      return id;
    }

    /** The spend updates of a call list: each try of the spend sends one. */
    const spendTries = (calls: string[]) => calls.filter((c) => c === "update:agentGrant");

    it("a canary trip in the race: the spend update changes no row, the read again finds the mark, and the use denies grant_tainted; the approval row is used", async () => {
      const w = await readOnlyWorld();
      const made = await w.h.auth.api.agents?.canaries?.create({
        grantId: w.gid,
        shape: "access-token",
      });
      if (!made?.ok) throw new Error("no canary");
      const value = made.value.value;
      const id = await racedTaint(w, async () => {
        expect(await w.h.auth.caller(atResource(recordCredential(value)))).toBeNull();
      });
      const r = await callsOf(w.h, () => use(w, save()));
      expect(r.value).toStrictEqual(deny("grant_tainted"));
      // One spend try that loses and reads G again, then the deny receipt.
      expect(r.calls).toEqual([
        "findOne:agentGrant",
        "findMany:agentApproval",
        "update:agentApproval",
        "transaction",
        "update:agentGrant",
        "findOne:agentGrant",
        "transaction",
        "update:agentGrant",
        "create:agentReceipt",
      ]);
      expect((await grantOf(w.h, w.gid)).taintedBy).toBe(AGENT_CANARY_MARK);
      // Ruling A7: the consume ran before the spend, so the row is used. The user must approve
      // again after the clear of the taint.
      expect((await rowOf(w, id)).state).toBe("used");
      expect((await receiptsOf(w.h, w.gid)).at(-1)).toMatchObject({
        decision: "deny",
        reason: "grant_tainted",
        approvalId: id,
      });
    });

    it("the same race with receipts off: no seq term, so only the term on taintedAt makes the spend lose; deny grant_tainted, and the row is used", async () => {
      const w = await approvalWorld({
        agents: { canary: { onTrip: "read-only" }, receipts: false },
      });
      const id = await racedTaint(w, () => toolTrip(w));
      const r = await callsOf(w.h, () => use(w, save()));
      expect(r.value).toStrictEqual(deny("grant_tainted"));
      expect(r.calls).toEqual([
        "findOne:agentGrant",
        "findMany:agentApproval",
        "update:agentApproval",
        "update:agentGrant",
        "findOne:agentGrant",
      ]);
      expect((await grantOf(w.h, w.gid)).taintedBy).toBe(AGENT_CANARY_MARK);
      expect((await rowOf(w, id)).state).toBe("used");
    });

    it("a taint by an untrusted read in the race: the spend tries again with the new taint and allows; the grant keeps the taint of the read", async () => {
      const w = await readOnlyWorld();
      const id = await racedTaint(w, () => taint(w));
      const r = await callsOf(w.h, () => use(w, save()));
      expect(r.value).toStrictEqual({ decision: "allow", approval_id: id });
      expect(spendTries(r.calls)).toHaveLength(2);
      expect((await grantOf(w.h, w.gid)).taintedBy).toBe("fetch");
      expect((await rowOf(w, id)).state).toBe("used");
      expect((await receiptsOf(w.h, w.gid)).at(-1)).toMatchObject({
        decision: "allow",
        approvalId: id,
      });
    });

    describe("a trip on a grant that an untrusted read tainted (ruling A54)", () => {
      /**
       * A world with a budget of 10 units and `onTrip` "read-only". Receipts off by default: the
       * trip receipt moves `seq`, so with receipts on the term on `seq` alone makes the spend lose.
       */
      const budgetWorld = (receipts = false) =>
        approvalWorld({
          budget: { units: 10 },
          agents: { canary: { onTrip: "read-only" }, ...(receipts ? {} : { receipts: false }) },
        });

      /**
       * G tainted by a real untrusted read, then an approved row of `save()` on G, and the race
       * of `racedTaint`: a decoy call after the rule `live` read G, `ms` after the read taint.
       */
      async function tripAfter(w: ApprovalWorld, ms: number) {
        await taint(w);
        const read = await grantOf(w.h, w.gid);
        const id = await racedTaint(w, async () => {
          w.h.clock.advance(ms);
          await toolTrip(w);
        });
        return { id, read };
      }

      for (const [name, ms] of [
        ["in the same millisecond as the read taint", 0],
        ["1 s after the read taint", 1_000],
      ] as const)
        it(`a canary trip ${name}, receipts off: the spend update changes no row, the use denies grant_tainted, no unit goes, and the approval row is used`, async () => {
          const w = await budgetWorld();
          const { id, read } = await tripAfter(w, ms);
          const units = (await grantOf(w.h, w.gid)).unitsLeft;
          const r = await callsOf(w.h, () => use(w, save()));
          expect(r.value).toStrictEqual(deny("grant_tainted"));
          // One spend try that loses and reads G again.
          expect(r.calls).toEqual([
            "findOne:agentGrant",
            "findMany:agentApproval",
            "update:agentApproval",
            "update:agentGrant",
            "findOne:agentGrant",
          ]);
          const after = await grantOf(w.h, w.gid);
          // At 0 ms the trip writes the same taintedAt as the read: only taintedBy changes.
          expect([after.taintedAt, after.taintedBy]).toEqual([
            new Date((read.taintedAt?.getTime() ?? 0) + ms),
            AGENT_CANARY_MARK,
          ]);
          expect(after.unitsLeft).toBe(units);
          // Ruling A7: the consume ran before the spend, so the row is used.
          expect((await rowOf(w, id)).state).toBe("used");
        });

      for (const [receipts, spend] of [
        [false, ["update:agentGrant"]],
        [true, ["transaction", "update:agentGrant", "create:agentReceipt"]],
      ] as const)
        it(`no trip, receipts ${receipts ? "on" : "off"}: the approved write allows with one spend try, spends one unit, and keeps the taint of the read`, async () => {
          const w = await budgetWorld(receipts);
          await taint(w);
          const id = idOf(await use(w, save()));
          await decide(w, id, "allow");
          const before = await grantOf(w.h, w.gid);
          const r = await callsOf(w.h, () => use(w, save()));
          expect(r.value).toStrictEqual({ decision: "allow", approval_id: id });
          expect(r.calls).toEqual([
            "findOne:agentGrant",
            "findMany:agentApproval",
            "update:agentApproval",
            ...spend,
          ]);
          const after = await grantOf(w.h, w.gid);
          expect([after.taintedAt, after.taintedBy, after.unitsLeft]).toEqual([
            before.taintedAt,
            "fetch",
            (before.unitsLeft ?? 0) - 1,
          ]);
        });

      it("a clear and a new taint by another tool in the same millisecond, receipts off: only taintedBy changes, so the spend tries again with the new row and allows", async () => {
        // The busy rule compares taintedBy too: with taintedAt alone the loss reads as no rival
        // write, and the use answers busy.
        const w = await budgetWorld();
        await taint(w);
        const id = await racedTaint(w, async () => {
          const cleared = await w.h.auth.api.oauth?.clearTaint?.({
            userId: w.s.user.id,
            grantId: w.gid,
          });
          expect(cleared).toEqual({ ok: true, value: { ok: true } });
          expect(
            await use(w, { tool: "search", effect: "read", source: "untrusted", units: 0 }),
          ).toStrictEqual({ decision: "allow" });
        });
        const read = await grantOf(w.h, w.gid);
        const r = await callsOf(w.h, () => use(w, save()));
        expect(r.value).toStrictEqual({ decision: "allow", approval_id: id });
        expect(spendTries(r.calls)).toHaveLength(2);
        const after = await grantOf(w.h, w.gid);
        expect([after.taintedAt, after.taintedBy]).toEqual([read.taintedAt, "search"]);
        expect(after.unitsLeft).toBe((read.unitsLeft ?? 0) - 1);
      });

      it("taint off: an approved write on a clean grant allows with one spend try, as before", async () => {
        const w = await approvalWorld({ budget: { units: 10 }, agents: { taint: false } });
        const id = idOf(await use(w, save()));
        await decide(w, id, "allow");
        const r = await callsOf(w.h, () => use(w, save()));
        expect(r.value).toStrictEqual({ decision: "allow", approval_id: id });
        expect(r.calls).toEqual([
          "findOne:agentGrant",
          "findMany:agentApproval",
          "update:agentApproval",
          "transaction",
          "update:agentGrant",
          "create:agentReceipt",
        ]);
        expect((await grantOf(w.h, w.gid)).unitsLeft).toBe(9);
      });
    });
  });
});

describe("the inputs of the rule approval (plan 14c Task 4, rulings A4, A5, P-R4)", () => {
  const INVALID_BODY = { ok: false, code: "invalid_body", status: 400 };

  it("always, no details (A4): invalid_body in process with 0 storage calls; useGrant throws a RangeError", async () => {
    const w = await approvalWorld();
    const caller = await callerOf(w.h, w.t.access_token);
    const r = await callsOf(w.h, () =>
      apiUse(w.h, caller, { tool: "save", effect: "write", approval: "always" }),
    );
    expect([r.value, r.calls]).toEqual([INVALID_BODY, []]);
    const thrown = await callsOf(w.h, () =>
      use(w, { tool: "save", effect: "write", approval: "always" }).catch((e: unknown) => e),
    );
    expect(thrown.value).toBeInstanceOf(RangeError);
    expect((thrown.value as RangeError).message).toContain("approval");
    expect(thrown.calls).toEqual([]);
  });

  it("wrong approval and approvalId (P-R4): invalid_body with 0 storage calls", async () => {
    const w = await approvalWorld();
    const caller = await callerOf(w.h, w.t.access_token);
    const wrong: Partial<Record<keyof UseInput, unknown>>[] = [
      { approval: "x" },
      { approval: "ALWAYS" },
      { approval: null },
      { approval: true },
      { approvalId: "abc" },
      { approvalId: null },
      { approvalId: 5 },
      { approvalId: "" },
      { approvalId: `${AGENT_APPROVAL_PREFIX}${"a".repeat(26)}` },
      { approvalId: `ag_${newId(w.h.clock.now())}` },
      { approvalId: `${AGENT_APPROVAL_PREFIX}${newId(w.h.clock.now())}x` },
    ];
    for (const extra of wrong) {
      const r = await callsOf(w.h, () =>
        apiUse(w.h, caller, { tool: "save", effect: "write", details: D, ...extra }),
      );
      expect([r.value, r.calls], JSON.stringify(extra)).toEqual([INVALID_BODY, []]);
    }
    expect(await rowsOf(w)).toEqual([]);
    // An id of the form with approval never is no wrong input: it is ignored.
    const id = AGENT_APPROVAL_PREFIX + newId(w.h.clock.now());
    expect(
      await apiUse(w.h, caller, {
        tool: "save",
        effect: "write",
        approval: "never",
        approvalId: id,
      }),
    ).toEqual({ ok: true, value: { decision: "allow" } });
  });

  it("off (A5): with approval false, always is invalid_body; never allows; a write with D on T denies grant_tainted", async () => {
    const w = await approvalWorld({ approval: false });
    expect(w.h.config.agents?.approval).toBeNull();
    const caller = await callerOf(w.h, w.t.access_token);
    const r = await callsOf(w.h, () =>
      apiUse(w.h, caller, { tool: "save", effect: "write", approval: "always", details: D }),
    );
    expect([r.value, r.calls]).toEqual([INVALID_BODY, []]);
    expect(await use(w, save({ approval: "never" }))).toStrictEqual({ decision: "allow" });
    await taint(w);
    const t = await callsOf(w.h, () => use(w, { tool: "save", effect: "write", details: D }));
    expect(t.value).toStrictEqual(deny("grant_tainted"));
    expect(approvalReads(t.calls)).toEqual([]);
  });

  // Ruling A44: a decoy call passes the input rules of the approval fields and of `details`, so
  // the rule canary decides it. Before, each of these answered invalid_body with no trip.
  it("decoy (A44): in process, a canary use with always and no details, details with no canonical form, approval off, or a wrong approval field trips", async () => {
    const decoy = { tool: "export", effect: "read", canary: true };
    const cases: [string, { approval?: false }, Partial<Record<keyof UseInput, unknown>>][] = [
      ["always, no details", {}, { approval: "always" }],
      [
        "always, details above the cap",
        {},
        { approval: "always", details: { a: "x".repeat(8185) } },
      ],
      ["always, a lone surrogate", {}, { approval: "always", details: { a: "\ud800" } }],
      ["details with no JSON form, no approval", {}, { details: () => 1 }],
      ["always with approval off", { approval: false }, { approval: "always", details: D }],
      ["a wrong approval", {}, { approval: "x" }],
      ["a wrong approvalId", {}, { approvalId: "abc" }],
    ];
    for (const [name, opts, extra] of cases) {
      const w = await approvalWorld(opts);
      const caller = await callerOf(w.h, w.t.access_token);
      // Soft: a failure names each case that does not trip, not only the first.
      expect
        .soft(await apiUse(w.h, caller, { ...decoy, ...extra }), name)
        .toEqual({ ok: true, value: deny("canary") });
      expect.soft((await grantOf(w.h, w.gid)).endReason, name).toBe("canary");
      expect.soft(await rowsOf(w), name).toEqual([]);
      const other = await approvalWorld(opts);
      expect
        .soft(await use(other, { ...decoy, ...extra } as UseInput).catch((e: unknown) => e), name)
        .toStrictEqual(deny("canary"));
    }
  });

  it("no need: G, a write with D and no approval field allows with the storage calls of 0.6.0 and 0 reads of agentApproval", async () => {
    const w = await approvalWorld();
    const r = await callsOf(w.h, () => use(w, { tool: "save", effect: "write", details: D }));
    expect(r.value).toStrictEqual({ decision: "allow" });
    expect(Object.keys(r.value)).toEqual(["decision"]);
    expect(r.calls).toEqual([
      "findOne:agentGrant",
      "transaction",
      "update:agentGrant",
      "create:agentReceipt",
    ]);
    const caller = await callerOf(w.h, w.t.access_token);
    const api = await callsOf(w.h, () =>
      apiUse(w.h, caller, { tool: "save", effect: "write", details: D }),
    );
    expect(api.value).toEqual({ ok: true, value: { decision: "allow" } });
    expect(api.calls).toEqual([
      "findOne:agentGrant",
      "findOne:user",
      "transaction",
      "update:agentGrant",
      "create:agentReceipt",
    ]);
  });
});

describe("the bounds of the asks (plan 14c Task 4, ruling A11)", () => {
  it("bound 1: 3 pending rows of G (tools a, b, c); a 4th ask (tool d) denies rate_limited; no row; no receipt; no limiter call", async () => {
    expect(AGENT_APPROVALS_PENDING_MAX).toBe(3);
    const w = await approvalWorld();
    for (const tool of ["a", "b", "c"]) idOf(await use(w, save({ tool })));
    w.h.meter.limits = true;
    const r = await callsOf(w.h, () => use(w, save({ tool: "d" })));
    w.h.meter.limits = false;
    expect(r.value).toStrictEqual(deny("rate_limited"));
    expect(r.calls).toEqual(["findOne:agentGrant", "findMany:agentApproval"]);
    expect((await rowsOf(w)).map((x) => x.tool).sort()).toEqual(["a", "b", "c"]);
    expect(await receiptsOf(w.h, w.gid)).toHaveLength(3);
  });

  it("bound 1 edge: 2 pending rows; an ask waits; 3 pending rows", async () => {
    const w = await approvalWorld();
    for (const tool of ["a", "b"]) idOf(await use(w, save({ tool })));
    idOf(await use(w, save({ tool: "c" })));
    expect((await rowsOf(w)).filter((x) => x.state === "pending")).toHaveLength(3);
  });

  it("bound 1 counts only live pending rows: a row past its end and a denied row do not count", async () => {
    const w = await approvalWorld();
    idOf(await use(w, save({ tool: "a" })));
    w.h.clock.advance(600_000);
    const b = idOf(await use(w, save({ tool: "b" })));
    await decide(w, b, "deny");
    idOf(await use(w, save({ tool: "c" })));
    idOf(await use(w, save({ tool: "d" })));
    idOf(await use(w, save({ tool: "e" })));
    expect(await use(w, save({ tool: "f" }))).toStrictEqual(deny("rate_limited"));
  });

  it("bound 2: 6 asks of G in 600 s, each denied by the user; a 7th ask denies rate_limited; no row", async () => {
    expect(AGENT_APPROVAL_ASKS).toEqual({ seconds: 600, max: 6 });
    const w = await approvalWorld();
    for (let i = 1; i <= 6; i++) {
      const id = idOf(await use(w, save({ tool: `t${i}` })));
      await decide(w, id, "deny");
      w.h.clock.advance(10_000);
    }
    expect(await use(w, save({ tool: "t7" }))).toStrictEqual(deny("rate_limited"));
    expect(await rowsOf(w)).toHaveLength(6);
    expect(await receiptsOf(w.h, w.gid)).toHaveLength(6);
    expect(await named(w, "limit.hit")).toMatchObject([{ family: "agents-approval:grant" }]);
  });

  it("bound 3: 10 notices to the user in 3600 s; an 11th ask on another grant waits; its row has notifyDueAt null; 0 calls of P", async () => {
    const w = await approvalWorld();
    const another = async () => gidOf((await delegated(w.h, w.c, w.u.access_token)).access_token);
    // Four grants of the user: 3 + 3 + 3 + 1 asks, inside the bounds (1) and (2) of each grant.
    const asks: [string, number][] = [[w.gid, 3]];
    for (const count of [3, 3, 1]) asks.push([await another(), count]);
    for (const [g, count] of asks)
      for (let i = 0; i < count; i++) idOf(await use(w, save({ tool: `t${i}` }), g));
    expect(w.p.calls).toHaveLength(10);
    const last = await another();
    const id = idOf(await use(w, save(), last));
    expect((await rowOf(w, id)).notifyDueAt).toBeNull();
    expect(w.p.calls).toHaveLength(10);
  });

  it("one read (A22): after 40 asks of the action, each past expiresAt, an ask sends 1 read of agentApproval, by grantId and expiresAt after now only, and waits with a new id", async () => {
    // ttlMinutes 1: each row ends 60 s after its ask, so 40 asks fit in the life of G. Each ask
    // runs on its own memory limiter, as 40 isolates of a deployment with the default limiter
    // do: the count of A11 (2) is for each isolate. Ruling A40: each ask deletes the dead rows
    // of the asks before it, so one dead row stays, the row of the last ask.
    const w = await approvalWorld({ ttl: 1 });
    const isolate = () => ({ ...w.h.config, limiter: createMemoryLimiter(w.h.clock) });
    for (let i = 0; i < 40; i++) {
      idOf(await useGrant(isolate(), w.gid, save()));
      w.h.clock.advance(MINUTE_MS);
    }
    const rows = await rowsOf(w);
    expect(rows).toHaveLength(1);
    expect(rows.every((r) => r.expiresAt.getTime() <= w.h.clock.now().getTime())).toBe(true);
    const findMany = vi.spyOn(w.h.storage, "findMany");
    const r = await callsOf(w.h, () => useGrant(isolate(), w.gid, save()));
    const id = idOf(r.value);
    expect(rows.map((x) => x.id)).not.toContain(id);
    expect(approvalReads(r.calls)).toEqual(["findMany:agentApproval"]);
    expect(findMany.mock.calls.filter((c) => c[0] === "agentApproval")).toEqual([
      [
        "agentApproval",
        [
          { field: "grantId", op: "eq", value: w.gid },
          { field: "expiresAt", op: "gt", value: w.h.clock.now() },
        ],
      ],
    ]);
  });
});

describe("the delete of the dead rows at each new ask (plan 14c Task 12b, ruling A40)", () => {
  /** The `delete:agentApproval` calls of a call list. */
  const deletes = (calls: string[]) => calls.filter((c) => c === "delete:agentApproval");
  /** The ids and states of the rows of the grant `gid`, sorted by id. */
  const states = async (w: ApprovalWorld, gid = w.gid) =>
    (await rowsOf(w, gid)).map((r) => [r.id, r.state]).sort();

  it("dead rows go: 3 rows past expiresAt (pending, denied, approved and never used); a new ask of another action deletes them; the new row is pending", async () => {
    const w = await approvalWorld();
    idOf(await use(w, save({ tool: "a" })));
    const b = idOf(await use(w, save({ tool: "b" })));
    await decide(w, b, "deny");
    const c = idOf(await use(w, save({ tool: "c" })));
    await decide(w, c, "allow");
    w.h.clock.advance(601_000);
    const r = await callsOf(w.h, () => use(w, save({ tool: "d" })));
    const id = idOf(r.value);
    expect(r.value).toStrictEqual(waitOf(w, id, 600));
    expect(deletes(r.calls)).toEqual(["delete:agentApproval"]);
    expect(await states(w)).toEqual([[id, "pending"]]);
  });

  it("live rows stay: a pending row and an approved row of other actions stay, and the count of A11 (1) still sees the pending one", async () => {
    const w = await approvalWorld();
    const a = idOf(await use(w, save({ tool: "a" })));
    const b = idOf(await use(w, save({ tool: "b" })));
    await decide(w, b, "allow");
    w.h.clock.advance(60_000);
    const c = idOf(await use(w, save({ tool: "c" })));
    expect(await states(w)).toEqual(
      [
        [a, "pending"],
        [b, "approved"],
        [c, "pending"],
      ].sort(),
    );
    idOf(await use(w, save({ tool: "d" })));
    // Pending: a, c, d. The 3 of the bound: a, the row that stayed, counts.
    expect(await use(w, save({ tool: "e" }))).toStrictEqual(deny("rate_limited"));
  });

  it("at the end exactly: a row whose expiresAt equals now is deleted", async () => {
    const w = await approvalWorld();
    const a = idOf(await use(w, save({ tool: "a" })));
    w.h.clock.advance(600_000);
    expect((await rowOf(w, a)).expiresAt).toEqual(w.h.clock.now());
    const b = idOf(await use(w, save({ tool: "b" })));
    expect(await states(w)).toEqual([[b, "pending"]]);
  });

  it("other grants: a dead row of another grant of the same user, and of a grant of another user, stay", async () => {
    const w = await approvalWorld();
    const mine = gidOf((await delegated(w.h, w.c, w.u.access_token)).access_token);
    const bob = await signedIn(w.h, "bob@example.com");
    const bobToken = await userToken(w.h, w.c, bob.cookie);
    const his = gidOf((await delegated(w.h, w.c, bobToken.access_token)).access_token);
    const ofMine = idOf(await use(w, save(), mine));
    const ofHis = idOf(await use(w, save(), his));
    w.h.clock.advance(601_000);
    idOf(await use(w, save()));
    expect(await states(w, mine)).toEqual([[ofMine, "pending"]]);
    expect(await states(w, his)).toEqual([[ofHis, "pending"]]);
  });

  it("no ask, no delete: a poll, a denied action, a use past bound 1, and a use that A38 refuses send no delete", async () => {
    const w = await approvalWorld({ budget: { units: 5 } });
    // Pending a, b, c (the cap of A11 (1)), and d denied.
    const a = idOf(await use(w, save({ tool: "a" })));
    const d = idOf(await use(w, save({ tool: "d" })));
    await decide(w, d, "deny");
    idOf(await use(w, save({ tool: "b" })));
    idOf(await use(w, save({ tool: "c" })));
    w.h.clock.advance(1_000);
    const uses: UseInput[] = [
      save({ tool: "a" }),
      save({ tool: "d" }),
      save({ tool: "e" }),
      save({ tool: "f", units: 6 }),
    ];
    const answers: string[] = [];
    for (const input of uses) {
      const r = await callsOf(w.h, () => use(w, input));
      expect(deletes(r.calls), input.tool).toEqual([]);
      answers.push(r.value.decision === "deny" ? r.value.reason : r.value.decision);
    }
    expect(answers).toEqual(["wait", "approval_denied", "rate_limited", "budget_exhausted"]);
    expect((await rowOf(w, a)).state).toBe("pending");
  });

  it("named dead row: the id of a row that an earlier ask removed is ignored; the use asks again with a new id", async () => {
    const w = await approvalWorld();
    const gone = idOf(await use(w, save()));
    w.h.clock.advance(600_000);
    idOf(await use(w, save({ tool: "other" })));
    expect(
      await w.h.storage.findOne("agentApproval", [{ field: "id", op: "eq", value: gone }]),
    ).toBeNull();
    const next = idOf(await use(w, save({ approvalId: gone })));
    expect(next).not.toBe(gone);
    expect((await rowOf(w, next)).state).toBe("pending");
  });

  it("named dead row, not yet removed: the id of a row past its end, with no ask since, denies approval_expired", async () => {
    const w = await approvalWorld();
    const id = idOf(await use(w, save()));
    w.h.clock.advance(600_000);
    expect(await use(w, save({ approvalId: id }))).toStrictEqual(deny("approval_expired"));
    expect((await rowOf(w, id)).state).toBe("pending");
  });

  it("the delete throws: the answer is wait; the new row stays; no reject", async () => {
    const w = await approvalWorld();
    const old = idOf(await use(w, save({ tool: "a" })));
    w.h.clock.advance(601_000);
    w.h.meter.before = async (call) => {
      if (call === "delete:agentApproval") throw new TypeError("store down");
    };
    const id = idOf(await use(w, save({ tool: "b" })));
    w.h.meter.before = undefined;
    expect(await states(w)).toEqual(
      [
        [old, "pending"],
        [id, "pending"],
      ].sort(),
    );
    expect(w.p.calls.map((n) => n.approvalId)).toEqual([old, id]);
    expect((await receiptsOf(w.h, w.gid)).at(-1)).toMatchObject({
      decision: "wait",
      approvalId: id,
    });
  });

  it("the bound of the rows: 40 asks with new arguments in groups of 3, the clock moved by ttlMinutes plus one minute between groups; the grant never holds more than one group", async () => {
    // ttlMinutes 1, so 40 asks fit in the life of G. Each group runs on its own memory limiter,
    // as a later isolate of a deployment with the default limiter does (A11 (2) counts for each
    // isolate).
    const w = await approvalWorld({ ttl: 1 });
    let most = 0;
    let isolate = { ...w.h.config, limiter: createMemoryLimiter(w.h.clock) };
    for (let i = 0; i < 40; i++) {
      if (i > 0 && i % AGENT_APPROVALS_PENDING_MAX === 0) {
        w.h.clock.advance(2 * MINUTE_MS);
        isolate = { ...w.h.config, limiter: createMemoryLimiter(w.h.clock) };
      }
      idOf(await useGrant(isolate, w.gid, save({ details: { path: `${i}.txt` } })));
      most = Math.max(most, (await rowsOf(w)).length);
    }
    expect(most).toBe(AGENT_APPROVALS_PENDING_MAX);
    expect((await rowsOf(w)).length).toBeLessThanOrEqual(AGENT_APPROVALS_PENDING_MAX);
  });
});

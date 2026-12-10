import { afterEach, describe, expect, it, vi } from "vitest";
import type { ApprovalNotice, ApprovalNotifyPort, AuthConfig } from "../src/config.js";
import {
  AGENT_APPROVAL_NOTICES,
  AGENT_APPROVAL_NOTIFY_MS,
  approvalUrl,
  decideApproval,
} from "../src/engine/agent-approval.js";
import {
  type NoticeAnswer,
  noticeAllowed,
  renoticeApproval,
  sendApprovalNotice,
} from "../src/engine/agent-approval-notice.js";
import { limit } from "../src/limiter/limit.js";
import { createMemoryLimiter } from "../src/limiter/memory.js";
import type { LimiterPort, LimitWindow } from "../src/limiter/port.js";
import type { AuthEvent } from "../src/observe/port.js";
import { detailsHashOf } from "../src/primitives/canonical-json.js";
import { newId } from "../src/primitives/ids.js";
import {
  AGENT_APPROVAL_PREFIX,
  AGENT_APPROVAL_RENOTIFY_SECONDS,
  type AgentApprovalRow,
  type AgentGrantRow,
  type ModelName,
  type Models,
  type UserRow,
} from "../src/schema.js";
import { createMemoryAdapter } from "../src/storage/memory.js";
import type { Where } from "../src/storage/port.js";
import { type Around, layered, logged, seedRoot } from "./agent-receipts-world.js";
import { makeAuth, recordAddress } from "./helpers.js";

// Plan 14c Task 3: the notice of an approval and its lease (rulings A11 (3), A12, A13, P-R3).
// A port double P records each call. User U has the address "u@a.test". Grant G of U has the
// agent "planner", the purpose "file the report", and the client C. R is pending: the tool
// "save", the summary "save a.txt", created at t0, `expiresAt` t0 + 600 s, `notifyDueAt` t0 + 30 s.

const RESOURCE = "https://mcp.example.com";
const T0 = new Date("2026-12-10T08:00:00.000Z");
const C = "c_app";
const at = (seconds: number) => new Date(T0.getTime() + seconds * 1000);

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

/** One update that a test saw: its data and the count of rows that it changed. */
interface SeenUpdate {
  model: string;
  data: Record<string, unknown>;
  changed: number;
}

/**
 * The world of a notice: one memory store with a log of each port call (`calls`) and of each
 * update (`updates`), a test clock at t0, a limiter double on a memory limiter, and P. Set
 * `beforeUpdate` to run a write of a rival between the read of a caller and its next update.
 */
function noticeWorld(opts: { agents?: AuthConfig["agents"] } = {}) {
  let current = T0;
  const clock = {
    now: () => current,
    advance(ms: number) {
      current = new Date(current.getTime() + ms);
    },
  };
  const mem = createMemoryAdapter();
  const calls: string[] = [];
  const updates: SeenUpdate[] = [];
  const hooks: { beforeUpdate: (() => Promise<void>) | null } = { beforeUpdate: null };
  const around: Around = (s) => ({
    async update<M extends ModelName>(
      model: M,
      where: Where<M>[],
      data: Partial<Omit<Models[M], "id">>,
    ): Promise<number> {
      const rival = hooks.beforeUpdate;
      hooks.beforeUpdate = null;
      if (rival) await rival();
      const changed = await s.update(model, where, data);
      updates.push({ model, data: { ...data }, changed });
      return changed;
    },
  });
  const storage = logged(layered(mem, around), calls);
  const inner = createMemoryLimiter(clock);
  const limits: { keys: string[]; throws: Error | null } = { keys: [], throws: null };
  const limiter: LimiterPort = {
    allow(key: string, window: LimitWindow) {
      limits.keys.push(key);
      if (limits.throws) return Promise.reject(limits.throws);
      return inner.allow(key, window);
    },
  };
  const p = portDouble();
  const batches: AuthEvent[][] = [];
  const config = makeAuth({
    storage,
    clock,
    limiter,
    oauth: {
      resources: [RESOURCE],
      scopes: { "mcp:read": "Read your documents" },
      registration: { cimd: false, dynamic: true },
    },
    agents: opts.agents ?? { approval: { notify: p.port } },
    observe: { sink: { write: (b: readonly AuthEvent[]) => void batches.push([...b]) } },
  }).config;
  calls.length = 0;
  /** Each event so far with the name `name`. */
  const events = async (name: string) => {
    await config.observe.flush();
    return batches.flat().filter((e) => e.name === name);
  };
  return { mem, calls, updates, hooks, clock, limits, p, config, events };
}
type NoticeWorld = ReturnType<typeof noticeWorld>;

/** User U, as a sign-up writes it. `email` null: a user with no address (schema version 15). */
function seedUser(w: NoticeWorld, email: string | null = "u@a.test"): Promise<UserRow> {
  if (email !== null) recordAddress(email);
  return w.mem.create("user", {
    id: newId(T0),
    email,
    emailVerified: email !== null,
    name: null,
    image: null,
    bannedAt: null,
    banReason: null,
    banUntil: null,
    username: null,
    displayUsername: null,
    phone: email === null ? "+15550100" : null,
    isAnonymous: false,
    createdAt: T0,
    updatedAt: T0,
  });
}

/**
 * A pending approval as the ask of Task 4 writes it at the time of the clock: a port exists and
 * the limiter allowed, so `notifyDueAt` is the creation time plus 30 s (ruling P-R3).
 */
async function seedApproval(w: NoticeWorld, g: AgentGrantRow): Promise<AgentApprovalRow> {
  const now = w.clock.now();
  const hash = await detailsHashOf({ path: "a.txt" });
  if (hash === null) throw new Error("no hash");
  return w.mem.create("agentApproval", {
    id: `${AGENT_APPROVAL_PREFIX}${newId(now)}`,
    grantId: g.id,
    userId: g.userId,
    clientId: g.clientId,
    tool: "save",
    summary: "save a.txt",
    detailsHash: hash,
    state: "pending",
    expiresAt: new Date(now.getTime() + 600_000),
    decidedAt: null,
    notifyDueAt: new Date(now.getTime() + AGENT_APPROVAL_RENOTIFY_SECONDS * 1000),
    createdAt: now,
    updatedAt: now,
  });
}

/** U, G, and R at t0. */
async function scene(w: NoticeWorld, email: string | null = "u@a.test") {
  const u = await seedUser(w, email);
  const g = await seedRoot(w, { userId: u.id, clientId: C, purpose: "file the report" });
  const r = await seedApproval(w, g);
  return { u, g, r };
}

/** The row `id` as the store holds it. */
async function rowOf(w: NoticeWorld, id: string): Promise<AgentApprovalRow> {
  const row = await w.mem.findOne("agentApproval", [{ field: "id", op: "eq", value: id }]);
  if (row === null) throw new Error("no approval row");
  return row;
}

/** The leases that a test saw: each update that sets `notifyDueAt` to a time. */
const leasesOf = (w: NoticeWorld) => w.updates.filter((u) => u.data.notifyDueAt instanceof Date);
/** The clears that a test saw: each update that sets `notifyDueAt` to null. */
const clearsOf = (w: NoticeWorld) =>
  w.updates.filter((u) => "notifyDueAt" in u.data && u.data.notifyDueAt === null);

/** A port call that holds until the test settles it. `called` resolves at the call. */
function heldPort(w: NoticeWorld) {
  const hold: { resolve: () => void; reject: (e: unknown) => void } = {
    resolve: () => {},
    reject: () => {},
  };
  const held = new Promise<void>((resolve, reject) => {
    hold.resolve = resolve;
    hold.reject = reject;
  });
  const called = new Promise<void>((done) => {
    w.p.state.behave = () => {
      done();
      return held;
    };
  });
  return { hold, called };
}

/**
 * The unhandled rejections of the process while `run` runs, and one turn of the event loop
 * after it. Node emits `unhandledRejection` after the microtasks of a turn. Core's typecheck has
 * no Node types, so the test reads `process` through `globalThis`.
 */
async function unhandledDuring(run: () => Promise<void>): Promise<unknown[]> {
  const node = globalThis as unknown as {
    process: {
      on(event: "unhandledRejection", fn: (reason: unknown) => void): void;
      off(event: "unhandledRejection", fn: (reason: unknown) => void): void;
    };
    setImmediate(fn: () => void): void;
  };
  const seen: unknown[] = [];
  const fn = (reason: unknown) => void seen.push(reason);
  node.process.on("unhandledRejection", fn);
  try {
    await run();
    await new Promise<void>((done) => node.setImmediate(done));
    await new Promise<void>((done) => node.setImmediate(done));
  } finally {
    node.process.off("unhandledRejection", fn);
  }
  return seen;
}

afterEach(() => {
  vi.useRealTimers();
});

describe("the bound of the port wait (ruling A31)", () => {
  it("states the bound as 5000 ms", () => {
    expect(AGENT_APPROVAL_NOTIFY_MS).toBe(5000);
  });

  it("never resolves: the call returns at the bound, one event, notifyDueAt stays, and a later poll sends again", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const w = noticeWorld();
    const { g, r } = await scene(w);
    const { called } = heldPort(w);
    let done = false;
    const first = sendApprovalNotice(w.config, r, g).then(() => {
      done = true;
    });
    await called;
    await vi.advanceTimersByTimeAsync(AGENT_APPROVAL_NOTIFY_MS - 1);
    expect(done).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect(done).toBe(true);
    await first;
    expect(vi.getTimerCount()).toBe(0);
    expect(clearsOf(w)).toEqual([]);
    expect((await rowOf(w, r.id)).notifyDueAt).toEqual(at(30));
    const failed = await w.events("agents.approval_notify_failed");
    expect(failed).toHaveLength(1);
    expect(failed[0]).toMatchObject({ rowId: r.id, errorName: "ApprovalNotifyTimeoutError" });
    // The poll at the due time takes the lease and sends again; this port resolves.
    w.p.state.behave = () => Promise.resolve();
    w.clock.advance(30_000);
    await renoticeApproval(w.config, await rowOf(w, r.id), g);
    expect(w.p.calls).toHaveLength(2);
    expect((await rowOf(w, r.id)).notifyDueAt).toBeNull();
    expect(vi.getTimerCount()).toBe(0);
  });

  it("throws after the bound: no unhandled rejection, no second event, and notifyDueAt stays", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const w = noticeWorld();
    const { g, r } = await scene(w);
    const { hold, called } = heldPort(w);
    const seen = await unhandledDuring(async () => {
      const first = sendApprovalNotice(w.config, r, g);
      await called;
      await vi.advanceTimersByTimeAsync(AGENT_APPROVAL_NOTIFY_MS);
      await first;
      hold.reject(new TypeError("late port fault"));
    });
    expect(seen).toEqual([]);
    expect(await w.events("agents.approval_notify_failed")).toHaveLength(1);
    expect(clearsOf(w)).toEqual([]);
    expect((await rowOf(w, r.id)).notifyDueAt).toEqual(at(30));
  });

  it("resolves after the bound: no clear, and notifyDueAt stays for the lease", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const w = noticeWorld();
    const { g, r } = await scene(w);
    const { hold, called } = heldPort(w);
    const first = sendApprovalNotice(w.config, r, g);
    await called;
    await vi.advanceTimersByTimeAsync(AGENT_APPROVAL_NOTIFY_MS);
    await first;
    hold.resolve();
    await vi.advanceTimersByTimeAsync(0);
    expect(clearsOf(w)).toEqual([]);
    expect((await rowOf(w, r.id)).notifyDueAt).toEqual(at(30));
  });

  it("resolves inside the bound: the clear, and no timer left", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const w = noticeWorld();
    const { g, r } = await scene(w);
    const { hold, called } = heldPort(w);
    let done = false;
    const first = sendApprovalNotice(w.config, r, g).then(() => {
      done = true;
    });
    await called;
    expect(vi.getTimerCount()).toBe(1);
    await vi.advanceTimersByTimeAsync(AGENT_APPROVAL_NOTIFY_MS - 1);
    hold.resolve();
    await first;
    expect(done).toBe(true);
    expect(vi.getTimerCount()).toBe(0);
    expect((await rowOf(w, r.id)).notifyDueAt).toBeNull();
    expect(await w.events("agents.approval_notify_failed")).toEqual([]);
  });
});

describe("the row and the grant agree (review M4)", () => {
  /** Two grants that do not match R: another grant of U, and G with the user V. */
  async function wrongGrants(w: NoticeWorld, g: AgentGrantRow): Promise<AgentGrantRow[]> {
    const other = await seedRoot(w, { userId: g.userId, clientId: C, purpose: "file the report" });
    // A caller fault: a grant object whose user is not the user of R. No stored row has it.
    return [other, { ...g, userId: "u_other" }];
  }

  it("sendApprovalNotice: no call of P, one event each, and no storage call", async () => {
    const w = noticeWorld();
    const { g, r } = await scene(w);
    for (const wrong of await wrongGrants(w, g))
      await expect(sendApprovalNotice(w.config, r, wrong)).resolves.toBeUndefined();
    expect(w.p.calls).toEqual([]);
    expect(w.calls).toEqual([]);
    const failed = await w.events("agents.approval_notify_failed");
    expect(failed).toHaveLength(2);
    expect(failed[0]).toMatchObject({ rowId: r.id, errorName: "ApprovalGrantMismatchError" });
    expect((await rowOf(w, r.id)).notifyDueAt).toEqual(at(30));
  });

  it("renoticeApproval: no lease, no call of P, one event each", async () => {
    const w = noticeWorld();
    const { g, r } = await scene(w);
    const wrong = await wrongGrants(w, g);
    w.clock.advance(30_000);
    const read = await rowOf(w, r.id);
    for (const grant of wrong)
      await expect(renoticeApproval(w.config, read, grant)).resolves.toBeUndefined();
    expect(w.p.calls).toEqual([]);
    expect(w.calls).toEqual([]);
    expect(w.limits.keys).toEqual([]);
    const failed = await w.events("agents.approval_notify_failed");
    expect(failed).toHaveLength(2);
    expect(failed[1]).toMatchObject({ rowId: r.id, errorName: "ApprovalGrantMismatchError" });
    expect((await rowOf(w, r.id)).notifyDueAt).toEqual(at(30));
  });
});

describe("sendApprovalNotice (ruling A13)", () => {
  it("send: one call with the eleven fields, then notifyDueAt null", async () => {
    const w = noticeWorld();
    const { u, g, r } = await scene(w);
    await sendApprovalNotice(w.config, r, g);
    expect(w.p.calls).toHaveLength(1);
    expect(w.p.calls[0]).toStrictEqual({
      approvalId: r.id,
      url: approvalUrl(w.config, r.id),
      user: { id: u.id, email: "u@a.test" },
      grantId: g.id,
      clientId: C,
      agentName: "planner",
      purpose: "file the report",
      tool: "save",
      summary: "save a.txt",
      expiresAt: at(600),
    });
    // Eleven fields: ten keys, and `user` holds two of them.
    expect(Object.keys(w.p.calls[0] ?? {})).toHaveLength(10);
    expect((await rowOf(w, r.id)).notifyDueAt).toBeNull();
    expect(await w.events("agents.approval_notify_failed")).toEqual([]);
  });

  it("port throws: resolves, one event, and notifyDueAt stays t0 + 30 s", async () => {
    const w = noticeWorld();
    const { g, r } = await scene(w);
    w.p.state.behave = () => Promise.reject(new TypeError("port down"));
    await expect(sendApprovalNotice(w.config, r, g)).resolves.toBeUndefined();
    expect(w.p.calls).toHaveLength(1);
    const failed = await w.events("agents.approval_notify_failed");
    expect(failed).toHaveLength(1);
    expect(failed[0]).toMatchObject({ rowId: r.id, errorName: "TypeError" });
    expect((await rowOf(w, r.id)).notifyDueAt).toEqual(at(30));
  });

  it("gone user: no call of P, and notifyDueAt null", async () => {
    const w = noticeWorld();
    const { u, g, r } = await scene(w);
    await w.mem.delete("user", [{ field: "id", op: "eq", value: u.id }]);
    await sendApprovalNotice(w.config, r, g);
    expect(w.p.calls).toEqual([]);
    expect((await rowOf(w, r.id)).notifyDueAt).toBeNull();
  });

  it("no address: one call with user.email null", async () => {
    const w = noticeWorld();
    const { u, g, r } = await scene(w, null);
    await sendApprovalNotice(w.config, r, g);
    expect(w.p.calls).toHaveLength(1);
    expect(w.p.calls[0]?.user).toStrictEqual({ id: u.id, email: null });
    expect((await rowOf(w, r.id)).notifyDueAt).toBeNull();
  });

  it("clear lost: a port that does not end, a poll that takes the lease, then a clear of 0 rows", async () => {
    // No wall-clock bound: the first call holds until the test releases it, and the poll runs
    // on the test clock.
    const w = noticeWorld();
    const { g, r } = await scene(w);
    let release: () => void = () => {};
    const held = new Promise<void>((done) => {
      release = done;
    });
    const called = new Promise<void>((done) => {
      w.p.state.behave = () => {
        done();
        return held;
      };
    });
    const first = sendApprovalNotice(w.config, r, g);
    await called;
    // The first send has not ended, so the notice is still owed. A poll at the due time sends again.
    w.clock.advance(30_000);
    w.p.state.behave = () => Promise.reject(new TypeError("port down"));
    await renoticeApproval(w.config, await rowOf(w, r.id), g);
    expect(w.p.calls).toHaveLength(2);
    expect(leasesOf(w)).toEqual([
      {
        model: "agentApproval",
        data: expect.objectContaining({ notifyDueAt: at(60) }),
        changed: 1,
      },
    ]);
    release();
    await expect(first).resolves.toBeUndefined();
    // The clear of the first call names t0 + 30 s; the lease of the poll moved it.
    expect(clearsOf(w)).toEqual([
      { model: "agentApproval", data: expect.objectContaining({ notifyDueAt: null }), changed: 0 },
    ]);
    expect((await rowOf(w, r.id)).notifyDueAt).toEqual(at(60));
  });
});

describe("renoticeApproval (ruling A13)", () => {
  it("due: one lease to t0 + 60 s, one call of P, then notifyDueAt null", async () => {
    const w = noticeWorld();
    const { g, r } = await scene(w);
    w.clock.advance(30_000);
    await renoticeApproval(w.config, await rowOf(w, r.id), g);
    expect(leasesOf(w)).toEqual([
      {
        model: "agentApproval",
        data: expect.objectContaining({ notifyDueAt: at(60) }),
        changed: 1,
      },
    ]);
    expect(w.p.calls).toHaveLength(1);
    expect(w.p.calls[0]?.approvalId).toBe(r.id);
    expect((await rowOf(w, r.id)).notifyDueAt).toBeNull();
  });

  it("early: at t0 + 29 s no storage call and no call of P", async () => {
    const w = noticeWorld();
    const { g, r } = await scene(w);
    w.clock.advance(29_000);
    await renoticeApproval(w.config, await rowOf(w, r.id), g);
    expect(w.calls).toEqual([]);
    expect(w.limits.keys).toEqual([]);
    expect(w.p.calls).toEqual([]);
  });

  it("lost lease: a rival lease commits between the read and the update; 0 rows, no call of P", async () => {
    const w = noticeWorld();
    const { g, r } = await scene(w);
    w.clock.advance(30_000);
    const read = await rowOf(w, r.id);
    // The rival is another poll: it takes the same lease first.
    w.hooks.beforeUpdate = async () => {
      await w.mem.update(
        "agentApproval",
        [
          { field: "id", op: "eq", value: r.id },
          { field: "state", op: "eq", value: "pending" },
          { field: "notifyDueAt", op: "eq", value: at(30) },
        ],
        { notifyDueAt: at(60), updatedAt: at(30) },
      );
    };
    await renoticeApproval(w.config, read, g);
    expect(w.updates).toEqual([
      {
        model: "agentApproval",
        data: expect.objectContaining({ notifyDueAt: at(60) }),
        changed: 0,
      },
    ]);
    expect(w.limits.keys).toEqual([]);
    expect(w.p.calls).toEqual([]);
    expect((await rowOf(w, r.id)).notifyDueAt).toEqual(at(60));
  });

  it("decided between the read and the lease: approved or denied, the lease changes 0 rows and P gets no call", async () => {
    for (const state of ["approved", "denied"] as const) {
      const w = noticeWorld();
      const { g, r } = await scene(w);
      w.clock.advance(30_000);
      const read = await rowOf(w, r.id);
      // The rival is the user: the decide update of Task 5 commits first. It keeps `notifyDueAt`.
      w.hooks.beforeUpdate = async () => {
        await w.mem.update(
          "agentApproval",
          [
            { field: "id", op: "eq", value: r.id },
            { field: "state", op: "eq", value: "pending" },
          ],
          { state, decidedAt: at(30), updatedAt: at(30) },
        );
      };
      await renoticeApproval(w.config, read, g);
      expect(w.updates).toEqual([
        {
          model: "agentApproval",
          data: expect.objectContaining({ notifyDueAt: at(60) }),
          changed: 0,
        },
      ]);
      expect(w.limits.keys).toEqual([]);
      expect(w.p.calls).toEqual([]);
      expect(await rowOf(w, r.id)).toMatchObject({ state, notifyDueAt: at(30) });
    }
  });

  it("poll past the cap: the lease, no call of P, and notifyDueAt null (ruling A32: refused)", async () => {
    const w = noticeWorld();
    const { u, g, r } = await scene(w);
    // Ten notices of other approvals of U filled the window of this hour.
    for (let i = 0; i < AGENT_APPROVAL_NOTICES.max; i++)
      await limit(w.config, "agents-approval:user", u.id, AGENT_APPROVAL_NOTICES);
    w.clock.advance(30_000);
    await renoticeApproval(w.config, await rowOf(w, r.id), g);
    expect(leasesOf(w)).toMatchObject([{ changed: 1 }]);
    expect(w.p.calls).toEqual([]);
    expect(await w.events("agents.approval_notify_failed")).toEqual([]);
    expect((await rowOf(w, r.id)).notifyDueAt).toBeNull();
  });

  it("poll, limiter throws: the lease, no call of P, one event, and the due time of the lease (ruling A32: fault)", async () => {
    const w = noticeWorld();
    const { g, r } = await scene(w);
    class LimiterDownError extends Error {
      override name = "LimiterDownError";
    }
    w.limits.throws = new LimiterDownError("limiter down");
    w.clock.advance(30_000);
    await renoticeApproval(w.config, await rowOf(w, r.id), g);
    expect(leasesOf(w)).toMatchObject([{ changed: 1 }]);
    expect(clearsOf(w)).toEqual([]);
    expect(w.p.calls).toEqual([]);
    const failed = await w.events("agents.approval_notify_failed");
    expect(failed).toHaveLength(1);
    expect(failed[0]).toMatchObject({ rowId: r.id, errorName: "LimiterDownError" });
    expect((await rowOf(w, r.id)).notifyDueAt).toEqual(at(60));
  });

  it("two polls at one time: one lease wins, and P gets one call", async () => {
    const w = noticeWorld();
    const { g, r } = await scene(w);
    w.clock.advance(30_000);
    const read = await rowOf(w, r.id);
    await Promise.all([renoticeApproval(w.config, read, g), renoticeApproval(w.config, read, g)]);
    expect(
      leasesOf(w)
        .map((u) => u.changed)
        .sort(),
    ).toEqual([0, 1]);
    expect(w.p.calls).toHaveLength(1);
    expect((await rowOf(w, r.id)).notifyDueAt).toBeNull();
  });

  it("poll, port throws: 18 polls every 5 s call P at t0 + 30, 60, and 90 s, with 3 events", async () => {
    const w = noticeWorld();
    const { g, r } = await scene(w);
    const callTimes: Date[] = [];
    w.p.state.behave = () => {
      callTimes.push(w.clock.now());
      return Promise.reject(new TypeError("port down"));
    };
    let polls = 0;
    for (let s = 5; s <= 90; s += 5) {
      w.clock.advance(5_000);
      await renoticeApproval(w.config, await rowOf(w, r.id), g);
      polls++;
    }
    expect(polls).toBe(18);
    expect(callTimes).toEqual([at(30), at(60), at(90)]);
    expect(await w.events("agents.approval_notify_failed")).toHaveLength(3);
    expect((await rowOf(w, r.id)).notifyDueAt).toEqual(at(120));
  });

  it("decided: an approved row with notifyDueAt set gets no storage call", async () => {
    const w = noticeWorld();
    const { u, g, r } = await scene(w);
    // The decide of Task 5 at t0 + 10 s. It does not change `notifyDueAt`.
    w.clock.advance(10_000);
    expect(
      await decideApproval(w.config, { userId: u.id, approvalId: r.id, decision: "allow" }),
    ).toEqual({ ok: true, value: { state: "approved" } });
    w.clock.advance(20_000);
    w.calls.length = 0;
    const read = await rowOf(w, r.id);
    expect(read).toMatchObject({ state: "approved", decidedAt: at(10) });
    expect(read.notifyDueAt).toEqual(at(30));
    await renoticeApproval(w.config, read, g);
    expect(w.calls).toEqual([]);
    expect(w.p.calls).toEqual([]);
  });

  it("expired: at t0 + 600 s no storage call", async () => {
    const w = noticeWorld();
    const { g, r } = await scene(w);
    w.clock.advance(600_000);
    await renoticeApproval(w.config, await rowOf(w, r.id), g);
    expect(w.calls).toEqual([]);
    expect(w.p.calls).toEqual([]);
  });

  it("lease throws: resolves, one event, and no call of P", async () => {
    const w = noticeWorld();
    const { g, r } = await scene(w);
    w.clock.advance(30_000);
    const read = await rowOf(w, r.id);
    class StoreFaultError extends Error {
      override name = "StoreFaultError";
    }
    w.hooks.beforeUpdate = () => Promise.reject(new StoreFaultError("store down"));
    await expect(renoticeApproval(w.config, read, g)).resolves.toBeUndefined();
    expect(w.p.calls).toEqual([]);
    const failed = await w.events("agents.approval_notify_failed");
    expect(failed).toHaveLength(1);
    expect(failed[0]).toMatchObject({ rowId: r.id, errorName: "StoreFaultError" });
    expect((await rowOf(w, r.id)).notifyDueAt).toEqual(at(30));
  });
});

describe("noticeAllowed (ruling A11 (3))", () => {
  it("cap: 10 notices to U in 3600 s, and the 11th row is refused", async () => {
    expect(AGENT_APPROVAL_NOTICES).toEqual({ seconds: 3600, max: 10 });
    const w = noticeWorld();
    const u = await seedUser(w);
    const g = await seedRoot(w, { userId: u.id, clientId: C, purpose: "file the report" });
    // One new row each 5 minutes: at most 2 live rows at one time, inside the bounds A11 (1)
    // and (2). The 11th row comes at t0 + 3000 s, inside the window of the first.
    const answers: NoticeAnswer[] = [];
    for (let i = 0; i < 11; i++) {
      if (i > 0) w.clock.advance(300_000);
      answers.push(await noticeAllowed(w.config, await seedApproval(w, g)));
    }
    expect(answers).toEqual([...Array(10).fill("allowed"), "refused"]);
    expect(w.limits.keys).toEqual(Array(11).fill(`agents-approval:user:${u.id}`));
    expect(await w.events("limit.hit")).toMatchObject([{ family: "agents-approval:user" }]);
    expect(w.calls).toEqual([]);
  });

  it("no port: notify null answers refused with no limiter call and no storage call", async () => {
    const w = noticeWorld({ agents: { approval: {} } });
    expect(w.config.agents?.approval).toEqual({
      ttlMinutes: 10,
      notify: null,
      // Plan 14d Task 0: the presence keys at their defaults. Task 9 of the extension: the
      // passkey age at its default.
      presence: "none",
      presenceMinutes: 5,
      passkeyAgeMinutes: 1440,
    });
    const { r } = await scene(w);
    expect(await noticeAllowed(w.config, r)).toBe("refused");
    expect(w.limits.keys).toEqual([]);
    expect(w.calls).toEqual([]);
  });

  it("no port: approval false answers refused with no limiter call and no storage call", async () => {
    const w = noticeWorld({ agents: { approval: false } });
    expect(w.config.agents?.approval).toBeNull();
    const { r } = await scene(w);
    expect(await noticeAllowed(w.config, r)).toBe("refused");
    expect(w.limits.keys).toEqual([]);
    expect(w.calls).toEqual([]);
  });

  it("limiter throws: fault (ruling A32), and one event with rowId R", async () => {
    const w = noticeWorld();
    const { r } = await scene(w);
    class LimiterDownError extends Error {
      override name = "LimiterDownError";
    }
    w.limits.throws = new LimiterDownError("limiter down");
    expect(await noticeAllowed(w.config, r)).toBe("fault");
    const failed = await w.events("agents.approval_notify_failed");
    expect(failed).toHaveLength(1);
    expect(failed[0]).toMatchObject({ rowId: r.id, errorName: "LimiterDownError" });
  });
});

import { afterEach, describe, expect, it, vi } from "vitest";
import type { AgentsConfig, AuthConfig, ResolvedConfig } from "../src/config.js";
import { spendUnits } from "../src/engine/agent-budget.js";
import { insertReceipt, type ReceiptDraft } from "../src/engine/agent-receipts.js";
import {
  AGENT_TOOL_TRIPS,
  AGENT_TRIP_STEP_MS,
  RESEND_RECEIPT_TRIES,
  resendTrip,
  TRIP_RECEIPT_TRIES,
  type Trip,
  tripGrant,
} from "../src/engine/agent-trip.js";
import type { AuthEvent } from "../src/observe/port.js";
import { sha256Hex } from "../src/primitives/crypto.js";
import { newId } from "../src/primitives/ids.js";
import {
  AGENT_CANARY_PREFIX,
  AGENT_TRIP_RESEND_SECONDS,
  type AgentCanaryRow,
  type AgentGrantRow,
  type ModelName,
  type Models,
} from "../src/schema.js";
import type { StorageAdapter, Where } from "../src/storage/port.js";
import {
  type Around,
  grantRow,
  layered,
  receiptsOf,
  receiptWorld,
  seedChild,
  seedRoot,
} from "./agent-receipts-world.js";
import { makeAuth, recordAddress } from "./helpers.js";

// Plan 14c Task 8: the owed signal of a trip (rulings A14, A15, A20, A21; plan rulings P-R8,
// P-R9, P-R13). A root G "planner" has a child C "coder". K is a canary of G with the shape
// "api-token". `onTrip` is "end" and receipts are on, unless a case says other. The user u_ada
// has an address. t0 is the time of the world clock at the start.

const RESOURCE = "https://mcp.example.com";
const RESEND_MS = AGENT_TRIP_RESEND_SECONDS * 1000;

/** The fault of a store double. */
class StoreFaultError extends Error {
  constructor() {
    super("store fault");
    this.name = "StoreFaultError";
  }
}

/** The named writes of a trip and of a resend, by the data of the update. */
type StepName = "owed" | "act" | "mark" | "seq" | "clear" | "lease" | "other";

function stepOf(model: ModelName, data: object): StepName {
  if (model === "agentCanary" && "trippedAt" in data) return "mark";
  if (model !== "agentGrant") return "other";
  if ("endReason" in data || "taintedBy" in data) return "act";
  if ("tripOwed" in data)
    return (data as { tripOwed: unknown }).tripOwed === null ? "clear" : "owed";
  if ("tripDueAt" in data) return "lease";
  if ("seq" in data) return "seq";
  return "other";
}

/** A fault of the double: a throw, or a stop (a promise that never settles, as a process that stops). */
interface Rule {
  step: StepName;
  nth: number;
  kind: "throw" | "stop";
}

/**
 * A store double that names each write (`stepOf`), logs it with the count of rows that it
 * changed, keeps each grant row at each action, and throws or stops at the `nth` write of one
 * step. `fired` settles when the rule acts. `before` runs before each write that passes. The
 * state is outside `around`, so each layer of a transaction shares it.
 */
function probe(rule?: Rule) {
  const log: { step: StepName; changed: number | "threw" | "stopped" }[] = [];
  const seen = new Map<StepName, number>();
  const atAction: AgentGrantRow[][] = [];
  let fire: () => void = () => {};
  const fired = new Promise<void>((r) => {
    fire = r;
  });
  const state = {
    before: null as null | ((step: StepName, s: StorageAdapter) => Promise<void>),
  };
  const around: Around = (s) => ({
    async update<M extends ModelName>(
      model: M,
      where: Where<M>[],
      data: Partial<Omit<Models[M], "id">>,
    ): Promise<number> {
      const step = stepOf(model, data);
      const nth = (seen.get(step) ?? 0) + 1;
      seen.set(step, nth);
      if (step === "act") atAction.push(await s.findMany("agentGrant", []));
      if (rule !== undefined && rule.step === step && rule.nth === nth) {
        fire();
        if (rule.kind === "throw") {
          log.push({ step, changed: "threw" });
          throw new StoreFaultError();
        }
        log.push({ step, changed: "stopped" });
        return new Promise<number>(() => {});
      }
      await state.before?.(step, s);
      const n = await s.update(model, where, data);
      log.push({ step, changed: n });
      return n;
    },
  });
  return { around, log, atAction, fired, state, steps: () => log.map((l) => l.step) };
}
type Probe = ReturnType<typeof probe>;

/** A world with agents on, a probe on its store, the events, and each hook call. */
function owedWorld(
  opts: {
    agents?: AgentsConfig;
    probe?: Probe;
    around?: Around;
    /** The answer of the hook after its record: a promise that the test controls. */
    hook?: () => Promise<void>;
    extra?: Partial<AuthConfig>;
  } = {},
) {
  const batches: AuthEvent[][] = [];
  const hooks: { at: Date; action: string; via: string }[] = [];
  const p = opts.probe ?? probe();
  const extra: Partial<AuthConfig> = {
    oauth: {
      resources: [RESOURCE],
      scopes: { "mcp:read": "Read your documents" },
      registration: { cimd: false, dynamic: true },
    },
    agents: opts.agents ?? {},
    observe: { sink: { write: (b: readonly AuthEvent[]) => void batches.push([...b]) } },
    hooks: {
      agents: {
        tripped: (e: { at: Date; action: string; via: string }) => {
          hooks.push(e);
          return opts.hook?.();
        },
      },
    },
    ...opts.extra,
  };
  const around: Around = opts.around
    ? (s) => ({ ...p.around(s), ...opts.around?.(layered(s, p.around)) })
    : p.around;
  const w = receiptWorld(extra, around);
  const configs: ResolvedConfig[] = [w.config];
  /** A config of the same app with `agents` changed, on the same store, events, hooks, mail, and clock. */
  const withAgents = (agents: AgentsConfig, storage: StorageAdapter = w.storage) => {
    const config = makeAuth({
      ...extra,
      agents,
      storage,
      clock: w.clock,
      mail: { send: async (m) => void w.mail.push(m) },
    }).config;
    configs.push(config);
    return config;
  };
  const events = async (name: string) => {
    for (const config of configs) await config.observe.flush();
    return batches.flat().filter((e) => e.name === name);
  };
  return { ...w, probe: p, hooks, events, withAgents };
}
type OwedWorld = ReturnType<typeof owedWorld>;

/** The user `u_ada` with an address, G, its child C, and the canary K of G. */
async function scene(w: OwedWorld) {
  const now = w.clock.now();
  await w.mem.create("user", {
    id: "u_ada",
    email: recordAddress("ada@example.com"),
    emailVerified: true,
    name: null,
    image: null,
    bannedAt: null,
    banReason: null,
    banUntil: null,
    username: null,
    displayUsername: null,
    phone: null,
    isAnonymous: false,
    createdAt: now,
    updatedAt: now,
  });
  const root = await seedRoot(w);
  const c = await seedChild(w, root);
  const g = (await grantRow(w, root.id)) as AgentGrantRow;
  const k = await w.mem.create("agentCanary", {
    id: AGENT_CANARY_PREFIX + newId(now),
    grantId: g.id,
    userId: "u_ada",
    // The hash of a value that the test makes at run time. No test holds a canary value.
    valueHash: await sha256Hex(`tk_${newId(now)}`),
    shape: "api-token",
    trippedAt: null,
    createdAt: now,
    updatedAt: now,
  });
  return { g, c, k };
}

const viaCaller = (k: AgentCanaryRow): Trip => ({
  via: "credential",
  reader: "caller",
  shape: "api-token",
  canaryId: k.id,
});

/** The draft of a call of the decoy tool "export", as the use check builds it. */
async function exportUse(): Promise<ReceiptDraft> {
  return {
    tool: "export",
    effect: "write",
    source: "untrusted",
    units: 1,
    detailsHash: await sha256Hex('{"list":"all"}'),
    summary: "export the list",
    decision: "allow",
    reason: null,
    approvalId: null,
  };
}

const viaTool = (use: ReceiptDraft): Trip => ({ via: "tool", reader: "use", use });

/** The owed facts of a credential trip of K at `at`. */
const owedCredential = (k: AgentCanaryRow, at: Date, action = "end") => ({
  at: at.toISOString(),
  action,
  via: "credential",
  reader: "caller",
  shape: "api-token",
  canaryId: k.id,
});

const dueAt = (at: Date) => new Date(at.getTime() + RESEND_MS);
const endedBy = (at: Date) => ({ endedAt: at, endReason: "canary", endedBy: null });
const live = { endedAt: null, endReason: null, endedBy: null };
const canaryRow = (w: OwedWorld, id: string) =>
  w.mem.findOne("agentCanary", [{ field: "id", op: "eq", value: id }]);
const read = async (w: OwedWorld, id: string) => (await grantRow(w, id)) as AgentGrantRow;

/** A grant G owed by a credential trip of K at t0 that threw at its action ("stop after owed"). */
async function owedByStop(
  opts: { agents?: AgentsConfig; hook?: () => Promise<void>; extra?: Partial<AuthConfig> } = {},
) {
  const w = owedWorld({ ...opts, probe: probe({ step: "act", nth: 1, kind: "throw" }) });
  const { g, c, k } = await scene(w);
  const t0 = w.clock.now();
  await expect(tripGrant(w.config, g, viaCaller(k))).rejects.toThrow(StoreFaultError);
  return { w, g, c, k, t0 };
}

describe("the owed write and the clear of tripGrant (plan 14c Task 8, ruling A14)", () => {
  it("owed credential: the owed fields are set at the action, and null after the call", async () => {
    const w = owedWorld();
    const { g, c, k } = await scene(w);
    const t0 = w.clock.now();
    expect(await tripGrant(w.config, g, viaCaller(k))).toEqual({ signal: true, action: "end" });
    const atAction = w.probe.atAction[0]?.find((r) => r.id === g.id);
    expect(atAction).toMatchObject({
      ...live,
      tripDueAt: dueAt(t0),
      tripOwed: owedCredential(k, t0),
    });
    expect(await read(w, g.id)).toMatchObject({ ...endedBy(t0), tripDueAt: null, tripOwed: null });
    expect(await read(w, c.id)).toMatchObject(endedBy(t0));
    expect(w.probe.steps()).toEqual(["owed", "act", "mark", "act", "seq", "clear"]);
    expect(w.probe.log.find((l) => l.step === "clear")?.changed).toBe(1);
    expect(await receiptsOf(w, g.id)).toHaveLength(1);
    expect(w.hooks).toHaveLength(1);
    expect(w.mail).toHaveLength(1);
  });

  it("stop after owed: a throw at the first endGrants rejects; G and C stay live, K has no mark, and G holds the owed fields", async () => {
    const { w, g, c, k, t0 } = await owedByStop();
    expect(await read(w, g.id)).toEqual({
      ...g,
      tripDueAt: dueAt(t0),
      tripOwed: owedCredential(k, t0),
    });
    expect(await read(w, c.id)).toEqual(c);
    expect(await canaryRow(w, k.id)).toMatchObject({ trippedAt: null });
    expect(await receiptsOf(w, g.id)).toEqual([]);
    expect(w.hooks).toEqual([]);
    expect(w.mail).toEqual([]);
  });

  it("stop after the action, before the mark: G and C are ended, K has no mark, and the owed fields stay", async () => {
    const w = owedWorld({ probe: probe({ step: "mark", nth: 1, kind: "stop" }) });
    const { g, c, k } = await scene(w);
    const t0 = w.clock.now();
    void tripGrant(w.config, g, viaCaller(k));
    await w.probe.fired;
    expect(await read(w, g.id)).toMatchObject({
      ...endedBy(t0),
      tripDueAt: dueAt(t0),
      tripOwed: owedCredential(k, t0),
    });
    expect(await read(w, c.id)).toMatchObject(endedBy(t0));
    expect(await canaryRow(w, k.id)).toMatchObject({ trippedAt: null });
    expect(w.hooks).toEqual([]);
    expect(w.mail).toEqual([]);
  });

  it("stop after the mark, before the signal (ruling C43): K is marked, and the owed fields stay for the sweep", async () => {
    const w = owedWorld({ probe: probe({ step: "act", nth: 2, kind: "stop" }) });
    const { g, k } = await scene(w);
    const t0 = w.clock.now();
    void tripGrant(w.config, g, viaCaller(k));
    await w.probe.fired;
    expect(await canaryRow(w, k.id)).toMatchObject({ trippedAt: t0 });
    expect(await read(w, g.id)).toMatchObject({
      ...endedBy(t0),
      tripDueAt: dueAt(t0),
      tripOwed: owedCredential(k, t0),
    });
    expect(await receiptsOf(w, g.id)).toEqual([]);
    expect(w.hooks).toEqual([]);
    expect(w.mail).toEqual([]);
  });

  it("repeat: a trip of a tripped K writes nothing owed and emits the event only", async () => {
    const w = owedWorld();
    const { g, k } = await scene(w);
    await tripGrant(w.config, g, viaCaller(k));
    w.probe.log.length = 0;
    w.calls.length = 0;
    const events = (await w.events("agents.canary_tripped")).length;
    expect(await tripGrant(w.config, await read(w, g.id), viaCaller(k))).toEqual({
      signal: false,
      action: "end",
    });
    expect(w.calls).toEqual(["findOne:agentCanary"]);
    expect(w.probe.steps()).toEqual([]);
    expect(await w.events("agents.canary_tripped")).toHaveLength(events + 1);
    expect(w.hooks).toHaveLength(1);
  });

  it("tool end: the decoy on a live G writes the owed fields with the use draft, clears them, and sends one mail", async () => {
    const w = owedWorld();
    const { g, c } = await scene(w);
    const t0 = w.clock.now();
    const use = await exportUse();
    expect(await tripGrant(w.config, g, viaTool(use))).toEqual({ signal: true, action: "end" });
    expect(w.probe.atAction[0]?.find((r) => r.id === g.id)).toMatchObject({
      tripDueAt: dueAt(t0),
      tripOwed: { at: t0.toISOString(), action: "end", via: "tool", reader: "use", use },
    });
    expect(w.probe.steps()).toEqual(["owed", "act", "act", "seq", "clear"]);
    expect(await read(w, g.id)).toMatchObject({ ...endedBy(t0), tripDueAt: null, tripOwed: null });
    expect(await read(w, c.id)).toMatchObject(endedBy(t0));
    expect(w.mail).toHaveLength(1);
  });

  it("tool no change: report, read-only on a tainted G, and end on an ended G write nothing owed, and keep the rule of C48", async () => {
    const use = await exportUse();
    const report = owedWorld({ agents: { canary: { onTrip: "report" } } });
    const r = await scene(report);
    const readOnly = owedWorld({ agents: { canary: { onTrip: "read-only" } } });
    const ro = await scene(readOnly);
    // The first decoy call taints G and C (an owed trip); the next call reads G tainted.
    await tripGrant(readOnly.config, ro.g, viaTool(use));
    const end = owedWorld();
    const e = await scene(end);
    // The first decoy call ends G and C (an owed trip); the next call reads G ended.
    await tripGrant(end.config, e.g, viaTool(use));
    for (const [w, g, action] of [
      [report, r.g, "report"],
      [readOnly, ro.g, "read-only"],
      [end, e.g, "end"],
    ] as const) {
      const before = await read(w, g.id);
      w.probe.log.length = 0;
      const hooks = w.hooks.length;
      const mails = w.mail.length;
      expect(await tripGrant(w.config, before, viaTool(use))).toEqual({ signal: true, action });
      // The action runs and changes no row; no owed write and no clear. Ruling A49: each run of
      // "read-only" is two updates (the clean rows, then the rows that a use tainted).
      expect({ action, steps: w.probe.steps() }).toEqual({
        action,
        steps:
          action === "report"
            ? ["seq"]
            : action === "read-only"
              ? ["act", "act", "act", "act", "seq"]
              : ["act", "act", "seq"],
      });
      expect(await read(w, g.id)).toEqual({ ...before, seq: before.seq + 1 });
      expect(w.hooks).toHaveLength(hooks + 1);
      expect(w.mail).toHaveLength(mails);
      expect((await w.events("limit.hit")).map((x) => x.name)).toEqual([]);
    }
  });

  // Ruling A53 (3): a "read-only" trip changes a row that a use tainted (ruling A49), so it owes
  // its signal. The rule is "the row is live and its taintedBy is not the canary mark".
  it("tool read-only on G that a use tainted (ruling A53 (3)): a stop after the action and before the signal leaves the owed fields; the resend signals one time; a repeat owes nothing and changes no row", async () => {
    // The stop is at the second run of the action. The update of the use is the first "act"
    // write, and the first run of the trip is the second and the third.
    const w = owedWorld({
      agents: { canary: { onTrip: "read-only" } },
      probe: probe({ step: "act", nth: 4, kind: "stop" }),
    });
    const { g, c } = await scene(w);
    // G reads content from an untrusted source: the one update of its use writes the tool name.
    const step = { receipt: null, taint: "mail", clean: false };
    expect(await spendUnits(w.config, await read(w, g.id), 0, step)).toBe("spent");
    expect(await read(w, g.id)).toMatchObject({ taintedBy: "mail" });
    w.clock.advance(1000);
    const t1 = w.clock.now();
    const use = await exportUse();
    w.probe.log.length = 0;
    void tripGrant(w.config, await read(w, g.id), viaTool(use));
    await w.probe.fired;
    // The run of the action is two updates: the clean rows (C), then the rows that a use
    // tainted (G).
    expect(w.probe.log).toEqual([
      { step: "owed", changed: 1 },
      { step: "act", changed: 1 },
      { step: "act", changed: 1 },
      { step: "act", changed: "stopped" },
    ]);
    expect(await read(w, g.id)).toMatchObject({
      ...live,
      taintedBy: "canary",
      taintedAt: t1,
      tripDueAt: dueAt(t1),
      tripOwed: { at: t1.toISOString(), action: "read-only", via: "tool", reader: "use", use },
    });
    expect(await read(w, c.id)).toMatchObject({ taintedBy: "canary", taintedAt: t1 });
    expect(await receiptsOf(w, g.id)).toEqual([]);
    expect(w.hooks).toEqual([]);
    expect(w.mail).toEqual([]);
    // The sweep sends the signal that the stop lost, one time.
    w.clock.advance(RESEND_MS);
    expect(await resendTrip(w.config, await read(w, g.id))).toBe("sent");
    expect(await read(w, g.id)).toMatchObject({ tripDueAt: null, tripOwed: null });
    expect((await receiptsOf(w, g.id)).map((r) => [r.decision, r.reason, r.tool])).toEqual([
      ["trip", "read-only", "export"],
    ]);
    expect(w.hooks).toMatchObject([{ via: "tool", action: "read-only", at: t1 }]);
    expect(w.mail).toHaveLength(1);
    // A repeat on the marked tree: no owed write, no row of the tree changes, and the rule of
    // ruling C48 (a signal with no mail).
    const before = { g: await read(w, g.id), c: await read(w, c.id) };
    w.probe.log.length = 0;
    expect(await tripGrant(w.config, before.g, viaTool(use))).toEqual({
      signal: true,
      action: "read-only",
    });
    expect(w.probe.log).toEqual([
      { step: "act", changed: 0 },
      { step: "act", changed: 0 },
      { step: "act", changed: 0 },
      { step: "act", changed: 0 },
      { step: "seq", changed: 1 },
    ]);
    expect(await read(w, g.id)).toEqual({ ...before.g, seq: before.g.seq + 1 });
    expect(await read(w, c.id)).toEqual(before.c);
    expect(w.mail).toHaveLength(1);
  });

  it("second trip (A15): G owed by trip 1 at t0; trip 2 at t0 + 1 s signals one time, writes nothing owed, and clears nothing", async () => {
    const { w, g, c, k, t0 } = await owedByStop();
    w.clock.advance(1000);
    w.probe.log.length = 0;
    expect(await tripGrant(w.config, await read(w, g.id), viaCaller(k))).toEqual({
      signal: true,
      action: "end",
    });
    expect(w.probe.log[0]).toEqual({ step: "owed", changed: 0 });
    expect(w.probe.steps()).not.toContain("clear");
    const t1 = w.clock.now();
    expect(await read(w, g.id)).toMatchObject({
      ...endedBy(t1),
      tripDueAt: dueAt(t0),
      tripOwed: owedCredential(k, t0),
    });
    expect(await read(w, c.id)).toMatchObject(endedBy(t1));
    expect(await receiptsOf(w, g.id)).toHaveLength(1);
    expect(w.hooks).toHaveLength(1);
    expect(w.mail).toHaveLength(1);
  });

  it("clear lost: a lease of the sweep moves tripDueAt before the clear; the clear changes 0 rows and the fields stay", async () => {
    const w = owedWorld();
    const { g, k } = await scene(w);
    const t0 = w.clock.now();
    let reached: () => void = () => {};
    const leased = new Promise<void>((r) => {
      reached = r;
    });
    // The rival: a sweep run that takes the lease and then stops at its action.
    const rival = w.withAgents(
      {},
      layered(w.mem, (s) => ({
        async update<M extends ModelName>(
          model: M,
          where: Where<M>[],
          data: Partial<Omit<Models[M], "id">>,
        ): Promise<number> {
          if (stepOf(model, data) === "act") {
            reached();
            return new Promise<number>(() => {});
          }
          return s.update(model, where, data);
        },
      })),
    );
    w.probe.state.before = async (step, s) => {
      if (step !== "clear") return;
      w.probe.state.before = null;
      // The trip is slow: the due time passes before its clear, and the sweep reads G.
      w.clock.advance(RESEND_MS);
      const due = (await s.findOne("agentGrant", [
        { field: "id", op: "eq", value: g.id },
      ])) as AgentGrantRow;
      void resendTrip(rival, due);
      await leased;
    };
    expect(await tripGrant(w.config, g, viaCaller(k))).toEqual({ signal: true, action: "end" });
    expect(w.probe.log.at(-1)).toEqual({ step: "clear", changed: 0 });
    expect(await read(w, g.id)).toMatchObject({
      ...endedBy(t0),
      tripDueAt: dueAt(dueAt(t0)),
      tripOwed: owedCredential(k, t0),
    });
  });
});

describe("resendTrip (plan 14c Task 8, rulings A20 and A21, plan rulings P-R8 and P-R13)", () => {
  it("resend: G owed by a stop after owed; at t0 + 300 s it ends G and C, marks K, and signals one time with at t0", async () => {
    const { w, g, c, k, t0 } = await owedByStop();
    w.clock.advance(RESEND_MS);
    const t1 = w.clock.now();
    w.probe.log.length = 0;
    expect(await resendTrip(w.config, await read(w, g.id))).toBe("sent");
    expect(w.probe.steps()).toEqual(["lease", "act", "mark", "act", "seq", "clear"]);
    expect(await read(w, g.id)).toMatchObject({ ...endedBy(t1), tripDueAt: null, tripOwed: null });
    expect(await read(w, c.id)).toMatchObject(endedBy(t1));
    // Ruling A34 (3): the mark has the time of the trip, and `updatedAt` the time of the write.
    expect(await canaryRow(w, k.id)).toMatchObject({ trippedAt: t0, updatedAt: t1 });
    const receipts = await receiptsOf(w, g.id);
    expect(receipts.map((r) => [r.decision, r.reason, r.tool])).toEqual([
      ["trip", "end", "canary"],
    ]);
    expect(await w.events("agents.canary_tripped")).toMatchObject([
      { via: "credential", reader: "caller", action: "end", shape: "api-token" },
    ]);
    expect(await w.events("agents.end")).toMatchObject([{ reason: "canary", count: 2 }]);
    expect(w.hooks).toEqual([
      {
        grantId: g.id,
        rootId: g.rootId,
        userId: g.userId,
        clientId: g.clientId,
        via: "credential",
        reader: "caller",
        action: "end",
        at: t0,
      },
    ]);
    expect(w.mail).toHaveLength(1);
    expect(w.mail[0]?.to).toBe("ada@example.com");
  });

  it("resend read-only (ruling A49): an untrusted read taints G after the stop; the resend writes the canary mark and its own time over that taint, on G and on C", async () => {
    const { w, g, c } = await owedByStop({ agents: { canary: { onTrip: "read-only" } } });
    // G reads content from an untrusted source: the one update of its use writes the tool name.
    const step = { receipt: null, taint: "mail", clean: false };
    expect(await spendUnits(w.config, await read(w, g.id), 0, step)).toBe("spent");
    expect(await read(w, g.id)).toMatchObject({ taintedBy: "mail" });
    w.clock.advance(RESEND_MS);
    const t1 = w.clock.now();
    w.probe.log.length = 0;
    expect(await resendTrip(w.config, await read(w, g.id))).toBe("sent");
    // Each run of "read-only" is two updates: 2 more than the steps of a resend with "end".
    expect(w.probe.steps()).toEqual(["lease", "act", "act", "mark", "act", "act", "seq", "clear"]);
    for (const id of [g.id, c.id])
      expect({ id, row: await read(w, id) }).toMatchObject({
        id,
        row: { taintedBy: "canary", taintedAt: t1 },
      });
    expect(await read(w, g.id)).toMatchObject({ tripDueAt: null, tripOwed: null });
    expect(w.mail).toHaveLength(1);
  });

  it("resend marked: K marked at t0 by a trip that stopped before its signal; the mark of the resend changes no row, K keeps the mark of the trip, and the resend signals one time", async () => {
    const w = owedWorld({ probe: probe({ step: "act", nth: 2, kind: "stop" }) });
    const { g, k } = await scene(w);
    const t0 = w.clock.now();
    void tripGrant(w.config, g, viaCaller(k));
    await w.probe.fired;
    w.clock.advance(RESEND_MS);
    w.probe.log.length = 0;
    expect(await resendTrip(w.config, await read(w, g.id))).toBe("sent");
    expect(w.probe.log.find((l) => l.step === "mark")).toEqual({ step: "mark", changed: 0 });
    // The trip wrote the mark at t0. The resend wrote no mark: `updatedAt` stays t0 too.
    expect(await canaryRow(w, k.id)).toMatchObject({ trippedAt: t0, updatedAt: t0 });
    expect((await receiptsOf(w, g.id)).map((r) => r.decision)).toEqual(["trip"]);
    expect(w.hooks).toMatchObject([{ at: t0, action: "end" }]);
    expect(w.mail).toHaveLength(1);
    expect(await read(w, g.id)).toMatchObject({ ...endedBy(t0), tripDueAt: null, tripOwed: null });
  });

  it("resend after a stop before the mark: the resend marks K and signals one time", async () => {
    const w = owedWorld({ probe: probe({ step: "mark", nth: 1, kind: "stop" }) });
    const { g, k } = await scene(w);
    const t0 = w.clock.now();
    void tripGrant(w.config, g, viaCaller(k));
    await w.probe.fired;
    w.clock.advance(RESEND_MS);
    expect(await resendTrip(w.config, await read(w, g.id))).toBe("sent");
    // Ruling A34 (3): the mark has the time `at` of the trip, not the time of the resend.
    expect(await canaryRow(w, k.id)).toMatchObject({ trippedAt: t0, updatedAt: w.clock.now() });
    expect(await read(w, g.id)).toMatchObject({ ...endedBy(t0), tripDueAt: null, tripOwed: null });
    expect(w.hooks).toMatchObject([{ at: t0 }]);
    expect(w.mail).toHaveLength(1);
  });

  it("resend lost: a rival lease first; the resend answers lost and writes nothing after the lease", async () => {
    const { w, g } = await owedByStop();
    w.clock.advance(RESEND_MS);
    const asRead = await read(w, g.id);
    expect(await resendTrip(w.config, asRead)).toBe("sent");
    w.calls.length = 0;
    w.probe.log.length = 0;
    expect(await resendTrip(w.config, asRead)).toBe("lost");
    expect(w.calls).toEqual(["update:agentGrant"]);
    expect(w.probe.log).toEqual([{ step: "lease", changed: 0 }]);
    expect(w.hooks).toHaveLength(1);
    expect(w.mail).toHaveLength(1);
    expect(await receiptsOf(w, g.id)).toHaveLength(1);
  });

  it("resend tool: G owed by a decoy trip; the receipt has the use draft, and one mail goes (P-R13)", async () => {
    const w = owedWorld({ probe: probe({ step: "act", nth: 1, kind: "throw" }) });
    const { g, c } = await scene(w);
    const t0 = w.clock.now();
    const use = await exportUse();
    await expect(tripGrant(w.config, g, viaTool(use))).rejects.toThrow(StoreFaultError);
    expect(await read(w, g.id)).toMatchObject({
      ...live,
      tripDueAt: dueAt(t0),
      tripOwed: { at: t0.toISOString(), action: "end", via: "tool", reader: "use", use },
    });
    w.clock.advance(RESEND_MS);
    expect(await resendTrip(w.config, await read(w, g.id))).toBe("sent");
    const receipts = await receiptsOf(w, g.id);
    expect(receipts).toHaveLength(1);
    expect(receipts[0]).toMatchObject({
      tool: "export",
      effect: "write",
      source: "untrusted",
      summary: "export the list",
      detailsHash: use.detailsHash,
      units: 0,
      decision: "trip",
      reason: "end",
      approvalId: null,
    });
    expect(await read(w, c.id)).toMatchObject(endedBy(w.clock.now()));
    expect(w.hooks).toMatchObject([{ via: "tool", action: "end", at: t0 }]);
    const [event] = await w.events("agents.canary_tripped");
    expect(event).toMatchObject({ via: "tool", reader: "use", action: "end" });
    expect(w.mail).toHaveLength(1);
  });

  it("resend gone user (C24): sent, with no mail, and the fields null", async () => {
    const { w, g } = await owedByStop();
    await w.mem.delete("user", [{ field: "id", op: "eq", value: "u_ada" }]);
    w.clock.advance(RESEND_MS);
    expect(await resendTrip(w.config, await read(w, g.id))).toBe("sent");
    expect(w.mail).toEqual([]);
    expect(w.hooks).toHaveLength(1);
    expect((await receiptsOf(w, g.id)).map((r) => r.decision)).toEqual(["trip"]);
    expect(await read(w, g.id)).toMatchObject({ tripDueAt: null, tripOwed: null });
  });

  it("resend gone grant: the grant rows are gone; the lease changes 0 rows, so lost, and nothing after it", async () => {
    const { w, g } = await owedByStop();
    w.clock.advance(RESEND_MS);
    const asRead = await read(w, g.id);
    await w.mem.delete("agentGrant", [{ field: "rootId", op: "eq", value: g.rootId }]);
    w.calls.length = 0;
    expect(await resendTrip(w.config, asRead)).toBe("lost");
    expect(w.calls).toEqual(["update:agentGrant"]);
    expect(w.hooks).toEqual([]);
    expect(w.mail).toEqual([]);
    expect(await w.events("agents.canary_tripped")).toEqual([]);
  });

  it("resend keeps the action (A21): owed with report, then the config changes to end; the resend signals report and ends nothing", async () => {
    const w = owedWorld({
      agents: { canary: { onTrip: "report" } },
      probe: probe({ step: "mark", nth: 1, kind: "throw" }),
    });
    const { g, c, k } = await scene(w);
    const t0 = w.clock.now();
    await expect(tripGrant(w.config, g, viaCaller(k))).rejects.toThrow(StoreFaultError);
    expect(await read(w, g.id)).toMatchObject({ tripOwed: owedCredential(k, t0, "report") });
    const changed = w.withAgents({ canary: { onTrip: "end" } });
    w.clock.advance(RESEND_MS);
    expect(await resendTrip(changed, await read(w, g.id))).toBe("sent");
    expect(await read(w, g.id)).toMatchObject({ ...live, tripDueAt: null, tripOwed: null });
    expect(await read(w, c.id)).toMatchObject(live);
    expect((await receiptsOf(w, g.id)).map((r) => [r.decision, r.reason])).toEqual([
      ["trip", "report"],
    ]);
    expect(w.hooks).toMatchObject([{ action: "report", at: t0 }]);
    expect(await w.events("agents.canary_tripped")).toMatchObject([{ action: "report" }]);
    expect(await w.events("agents.end")).toEqual([]);
  });

  it("resend receipt tries (A20): each of RESEND_RECEIPT_TRIES number tries loses; the resend still signals and clears", async () => {
    // Ruling A53 (2): 2 to 1, so that the worst resend of a "read-only" trip fits the 16 calls
    // that the sweep keeps for one resend.
    expect(RESEND_RECEIPT_TRIES).toBe(1);
    expect(RESEND_RECEIPT_TRIES).toBeLessThan(TRIP_RECEIPT_TRIES);
    const tries = { n: 0, on: false };
    // While `on`, a rival deny of another call takes each number before the try of the resend.
    const rivals: Around = (s) => ({
      async update<M extends ModelName>(
        model: M,
        where: Where<M>[],
        data: Partial<Omit<Models[M], "id">>,
      ): Promise<number> {
        if (tries.on && model === "agentGrant" && Object.keys(data).join() === "seq") {
          tries.n++;
          const id = (where.find((t) => t.field === "id")?.value ?? "") as string;
          const row = (await s.findOne("agentGrant", [
            { field: "id", op: "eq", value: id },
          ])) as AgentGrantRow;
          await s.update("agentGrant", [{ field: "id", op: "eq", value: id }], {
            seq: row.seq + 1,
          });
          await insertReceipt(s, row, row.seq + 1, ["rival"], RIVAL_DENY, row.updatedAt);
        }
        return s.update(model, where, data);
      },
    });
    const w = owedWorld({ probe: probe({ step: "act", nth: 1, kind: "throw" }), around: rivals });
    const { g, k } = await scene(w);
    await expect(tripGrant(w.config, g, viaCaller(k))).rejects.toThrow(StoreFaultError);
    w.clock.advance(RESEND_MS);
    tries.on = true;
    expect(await resendTrip(w.config, await read(w, g.id))).toBe("sent");
    expect(tries.n).toBe(RESEND_RECEIPT_TRIES);
    expect((await receiptsOf(w, g.id)).map((r) => r.actors)).toEqual(
      Array.from({ length: RESEND_RECEIPT_TRIES }, () => ["rival"]),
    );
    expect(await w.events("agents.receipt_failed")).toMatchObject([
      { rowId: g.id, errorName: "ReceiptBusyError" },
    ]);
    expect(w.hooks).toHaveLength(1);
    expect(w.mail).toHaveLength(1);
    expect(await read(w, g.id)).toMatchObject({ tripDueAt: null, tripOwed: null });
  });
});

/** The receipt of a rival deny of another call. */
const RIVAL_DENY: ReceiptDraft = {
  tool: "search",
  effect: "read",
  source: "trusted",
  units: 0,
  detailsHash: null,
  summary: null,
  decision: "deny",
  reason: "grant_ended",
  approvalId: null,
};

/** The Node process events, as `observer.test.ts` reads `process`: core has no Node types. */
const proc = (
  globalThis as unknown as {
    process: {
      on(name: "unhandledRejection", f: (e: unknown) => void): void;
      off(name: "unhandledRejection", f: (e: unknown) => void): void;
    };
  }
).process;
/** One turn of the Node event loop (a real `setImmediate`, not a fake timer). */
const nextTurn = () =>
  new Promise<void>((r) =>
    (globalThis as unknown as { setImmediate: (f: () => void) => void }).setImmediate(r),
  );

/** A promise and the function that resolves it. */
function deferred() {
  let done: () => void = () => {};
  const promise = new Promise<void>((r) => {
    done = r;
  });
  return { promise, done };
}

// Review I1 of Task 8: the owner of the owed slot clears it also when it does not signal.
describe("the owner clears the slot when it does not signal (review I1)", () => {
  it("race: T1 owns the slot, T2 marks K first and signals; T1 loses the mark and clears; a later resend finds nothing due", async () => {
    const w = owedWorld();
    const { g, k } = await scene(w);
    const t1Owed = deferred();
    const t2Done = deferred();
    // T1: its owed write passes first; it waits for the end of T2 before its mark.
    const t1 = w.withAgents(
      {},
      layered(w.mem, (s) => ({
        async update<M extends ModelName>(
          model: M,
          where: Where<M>[],
          data: Partial<Omit<Models[M], "id">>,
        ): Promise<number> {
          const step = stepOf(model, data);
          if (step === "mark") await t2Done.promise;
          const n = await s.update(model, where, data);
          if (step === "owed") t1Owed.done();
          return n;
        },
      })),
    );
    // T2: its owed write comes after the one of T1, so it changes 0 rows (ruling A15).
    const t2 = w.withAgents(
      {},
      layered(w.mem, (s) => ({
        async update<M extends ModelName>(
          model: M,
          where: Where<M>[],
          data: Partial<Omit<Models[M], "id">>,
        ): Promise<number> {
          if (stepOf(model, data) === "owed") await t1Owed.promise;
          return s.update(model, where, data);
        },
      })),
    );
    const [a, b] = await Promise.all([
      tripGrant(t1, g, viaCaller(k)),
      tripGrant(t2, g, viaCaller(k)).then((r) => {
        t2Done.done();
        return r;
      }),
    ]);
    expect([a.signal, b.signal]).toEqual([false, true]);
    expect(await read(w, g.id)).toMatchObject({
      ...endedBy(w.clock.now()),
      tripDueAt: null,
      tripOwed: null,
    });
    expect(await receiptsOf(w, g.id)).toHaveLength(1);
    expect(w.hooks).toHaveLength(1);
    expect(w.mail).toHaveLength(1);
    // No signal is owed: a later resend finds nothing due and sends nothing.
    w.clock.advance(RESEND_MS);
    expect(await resendTrip(w.config, await read(w, g.id))).toBe("lost");
    expect(w.hooks).toHaveLength(1);
    expect(w.mail).toHaveLength(1);
  });

  it("cap: a decoy call in flight that read G live owns the slot, changes no row, is past the cap of C48, and clears", async () => {
    const w = owedWorld();
    const { g } = await scene(w);
    const trip = viaTool(await exportUse());
    // The first decoy call ends G and C (an owed trip that clears).
    expect(await tripGrant(w.config, g, trip)).toEqual({ signal: true, action: "end" });
    // Each later call reads G ended: it owes nothing and counts on agents-trip:grant.
    const ended = await read(w, g.id);
    for (let i = 0; i < AGENT_TOOL_TRIPS.max; i++)
      expect(await tripGrant(w.config, ended, trip)).toEqual({ signal: true, action: "end" });
    // A call that read G live before the first end (`g`) owns the slot; its action changes no
    // row, and the cap is full.
    w.probe.log.length = 0;
    expect(await tripGrant(w.config, g, trip)).toEqual({ signal: false, action: "end" });
    expect(w.probe.log).toEqual([
      { step: "owed", changed: 1 },
      { step: "act", changed: 0 },
      { step: "act", changed: 0 },
      { step: "clear", changed: 1 },
    ]);
    expect(await read(w, g.id)).toMatchObject({ tripDueAt: null, tripOwed: null });
    expect(w.hooks).toHaveLength(1 + AGENT_TOOL_TRIPS.max);
    w.clock.advance(RESEND_MS);
    expect(await resendTrip(w.config, await read(w, g.id))).toBe("lost");
    expect(w.hooks).toHaveLength(1 + AGENT_TOOL_TRIPS.max);
    expect(w.mail).toHaveLength(1);
  });
});

// Ruling A34 (2): a broken owed row. The product cannot write it: the owed write sets both
// fields in one update. Each test writes the row by hand to model a broken row.
describe("a broken owed row (ruling A34 (2))", () => {
  for (const [name, broken] of [
    ["null", null],
    ["of an unknown form", { at: "2026-01-01T00:00:00.000Z", action: "explode", via: "fax" }],
  ] as const) {
    it(`tripOwed ${name}: one conditional update clears both fields, agents.trip_failed, and lost`, async () => {
      const w = owedWorld();
      const { g } = await scene(w);
      const due = w.clock.now();
      // The hand write that models a broken row.
      await w.mem.update("agentGrant", [{ field: "id", op: "eq", value: g.id }], {
        tripDueAt: due,
        tripOwed: broken as unknown as AgentGrantRow["tripOwed"],
      });
      w.clock.advance(RESEND_MS);
      w.calls.length = 0;
      w.probe.log.length = 0;
      await expect(resendTrip(w.config, await read(w, g.id))).resolves.toBe("lost");
      expect(w.calls).toEqual(["update:agentGrant"]);
      expect(w.probe.log).toEqual([{ step: "clear", changed: 1 }]);
      expect(await read(w, g.id)).toMatchObject({ ...live, tripDueAt: null, tripOwed: null });
      expect(await w.events("agents.trip_failed")).toMatchObject([{ rowId: g.id }]);
      expect(w.hooks).toEqual([]);
      expect(w.mail).toEqual([]);
    });
  }

  // Final fix wave, parked item 1: a tool form checks each field of the use draft with its type
  // and its values. The base is the draft that a decoy use writes (`draftOf(use, "trip", null,
  // 0)` in agent-use.ts); each case changes one field, or keeps `tool` only.
  const draft = {
    tool: "export",
    effect: "write",
    source: "untrusted",
    units: 0,
    detailsHash: "d".repeat(64),
    summary: "export the list",
    decision: "trip",
    reason: null,
    approvalId: null,
  };
  for (const [name, use] of [
    ["only use.tool", { tool: "export" }],
    ["an empty tool", { ...draft, tool: "" }],
    ["a tool of 129 characters", { ...draft, tool: "t".repeat(129) }],
    ["an effect of null", { ...draft, effect: null }],
    ["an unknown effect", { ...draft, effect: "delete" }],
    ["an unknown source", { ...draft, source: "maybe" }],
    ["units of -1", { ...draft, units: -1 }],
    ["units of 1.5", { ...draft, units: 1.5 }],
    ["units as text", { ...draft, units: "0" }],
    ["a hash that is not 64 hex", { ...draft, detailsHash: "xyz" }],
    ["an empty summary", { ...draft, summary: "" }],
    ["a summary of 201 characters", { ...draft, summary: "s".repeat(201) }],
    ["an unknown decision", { ...draft, decision: "maybe" }],
    ["an unknown reason", { ...draft, reason: "boom" }],
    ["an approval id of a wrong form", { ...draft, approvalId: "aa_bad" }],
    ["no approvalId key", { ...draft, approvalId: undefined }],
  ] as const) {
    it(`tripOwed of the tool form with ${name}: cleared as a broken row, agents.trip_failed, and lost`, async () => {
      const w = owedWorld();
      const { g } = await scene(w);
      const due = w.clock.now();
      // The hand write that models a broken row: JSON drops a key of value undefined.
      const owed = JSON.parse(
        JSON.stringify({ at: due.toISOString(), action: "end", via: "tool", reader: "use", use }),
      );
      await w.mem.update("agentGrant", [{ field: "id", op: "eq", value: g.id }], {
        tripDueAt: due,
        tripOwed: owed as AgentGrantRow["tripOwed"],
      });
      w.clock.advance(RESEND_MS);
      w.calls.length = 0;
      await expect(resendTrip(w.config, await read(w, g.id))).resolves.toBe("lost");
      expect(w.calls).toEqual(["update:agentGrant"]);
      expect(await read(w, g.id)).toMatchObject({ ...live, tripDueAt: null, tripOwed: null });
      expect(await w.events("agents.trip_failed")).toMatchObject([{ rowId: g.id }]);
      expect(await w.events("agents.receipt_failed")).toEqual([]);
      expect(w.hooks).toEqual([]);
      expect(w.mail).toEqual([]);
    });
  }

  it("tripOwed of the tool form with each field of the draft in its values: the resend sends it", async () => {
    for (const use of [
      draft,
      { ...draft, effect: "read", source: "trusted", summary: null, detailsHash: null },
      { ...draft, units: 3, decision: "deny", reason: "grant_tainted" },
      { ...draft, reason: "read-only", approvalId: `aa_${"0".repeat(26)}` },
    ]) {
      const w = owedWorld();
      const { g } = await scene(w);
      const due = w.clock.now();
      // The same hand write, with a draft whose fields each have a value of their type.
      await w.mem.update("agentGrant", [{ field: "id", op: "eq", value: g.id }], {
        tripDueAt: due,
        tripOwed: {
          at: due.toISOString(),
          action: "end",
          via: "tool",
          reader: "use",
          use,
        } as AgentGrantRow["tripOwed"],
      });
      w.clock.advance(RESEND_MS);
      expect({ use, answer: await resendTrip(w.config, await read(w, g.id)) }).toEqual({
        use,
        answer: "sent",
      });
    }
  });
});

// Ruling A34 (1): in a resend the hook and the notice each have the wait bound
// AGENT_TRIP_STEP_MS. Fake timers: no wall-clock wait.
describe("the wait bound of a resend step (ruling A34 (1))", () => {
  afterEach(() => {
    vi.useRealTimers();
  });
  const fake = () => vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });

  it("a hook that never settles: the resend answers sent after the bound, hook.after_failed fires, and the fields are null", async () => {
    expect(AGENT_TRIP_STEP_MS).toBe(10_000);
    const called = deferred();
    const { w, g } = await owedByStop({
      hook: () => {
        called.done();
        return new Promise(() => {});
      },
    });
    w.clock.advance(RESEND_MS);
    const row = await read(w, g.id);
    fake();
    let done = false;
    const p = resendTrip(w.config, row).then((r) => {
      done = true;
      return r;
    });
    await called.promise;
    await vi.advanceTimersByTimeAsync(AGENT_TRIP_STEP_MS - 1);
    expect(done).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect(await p).toBe("sent");
    expect(vi.getTimerCount()).toBe(0);
    vi.useRealTimers();
    expect(await w.events("hook.after_failed")).toMatchObject([
      { hook: "agents.tripped", rowId: g.id, errorName: "TripStepTimeoutError" },
    ]);
    expect(w.mail).toHaveLength(1);
    expect(await read(w, g.id)).toMatchObject({ tripDueAt: null, tripOwed: null });
  });

  it("a hook that throws after the bound: no unhandled rejection, and one hook.after_failed", async () => {
    const called = deferred();
    const { w, g } = await owedByStop({
      hook: () => {
        called.done();
        return new Promise((_, reject) =>
          setTimeout(() => reject(new Error("late hook")), AGENT_TRIP_STEP_MS * 2),
        );
      },
    });
    w.clock.advance(RESEND_MS);
    const row = await read(w, g.id);
    const unhandled: unknown[] = [];
    const listen = (e: unknown) => void unhandled.push(e);
    proc.on("unhandledRejection", listen);
    try {
      fake();
      const p = resendTrip(w.config, row);
      await called.promise;
      await vi.advanceTimersByTimeAsync(AGENT_TRIP_STEP_MS);
      expect(await p).toBe("sent");
      // The hook throws now, after the bound.
      await vi.advanceTimersByTimeAsync(AGENT_TRIP_STEP_MS);
      vi.useRealTimers();
      // Node reports an unhandled rejection after the microtasks of a turn: wait two turns.
      await nextTurn();
      await nextTurn();
    } finally {
      proc.off("unhandledRejection", listen);
    }
    expect(unhandled).toEqual([]);
    expect(await w.events("hook.after_failed")).toHaveLength(1);
  });

  it("a hook that settles inside the bound: no fault event, and no timer left", async () => {
    const called = deferred();
    const { w, g } = await owedByStop({
      hook: () => {
        called.done();
        return new Promise<void>((r) => setTimeout(r, AGENT_TRIP_STEP_MS / 2));
      },
    });
    w.clock.advance(RESEND_MS);
    const row = await read(w, g.id);
    fake();
    const p = resendTrip(w.config, row);
    await called.promise;
    await vi.advanceTimersByTimeAsync(AGENT_TRIP_STEP_MS / 2);
    expect(await p).toBe("sent");
    expect(vi.getTimerCount()).toBe(0);
    vi.useRealTimers();
    expect(await w.events("hook.after_failed")).toEqual([]);
    expect(await read(w, g.id)).toMatchObject({ tripDueAt: null, tripOwed: null });
  });

  it("a mail port that never settles: the resend answers sent after the bound, notice.mail_failed fires, and the fields are null", async () => {
    const called = deferred();
    const { w, g } = await owedByStop({
      extra: {
        mail: {
          send: () => {
            called.done();
            return new Promise(() => {});
          },
        },
      },
    });
    w.clock.advance(RESEND_MS);
    const row = await read(w, g.id);
    fake();
    let done = false;
    const p = resendTrip(w.config, row).then((r) => {
      done = true;
      return r;
    });
    await called.promise;
    await vi.advanceTimersByTimeAsync(AGENT_TRIP_STEP_MS - 1);
    expect(done).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect(await p).toBe("sent");
    expect(vi.getTimerCount()).toBe(0);
    vi.useRealTimers();
    expect(await w.events("notice.mail_failed")).toMatchObject([
      { event: "agent_tripped", errorName: "TripStepTimeoutError" },
    ]);
    expect(await read(w, g.id)).toMatchObject({ tripDueAt: null, tripOwed: null });
  });

  it("the trip of a reader keeps its wait: a hook of 20 s holds tripGrant, with no fault event", async () => {
    const called = deferred();
    const w = owedWorld({
      hook: () => {
        called.done();
        return new Promise<void>((r) => setTimeout(r, AGENT_TRIP_STEP_MS * 2));
      },
    });
    const { g, k } = await scene(w);
    fake();
    let done = false;
    const p = tripGrant(w.config, g, viaCaller(k)).then((r) => {
      done = true;
      return r;
    });
    await called.promise;
    await vi.advanceTimersByTimeAsync(AGENT_TRIP_STEP_MS);
    expect(done).toBe(false);
    await vi.advanceTimersByTimeAsync(AGENT_TRIP_STEP_MS);
    expect(await p).toEqual({ signal: true, action: "end" });
    vi.useRealTimers();
    expect(await w.events("hook.after_failed")).toEqual([]);
  });
});

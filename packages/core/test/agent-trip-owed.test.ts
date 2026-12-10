import { describe, expect, it } from "vitest";
import type { AgentsConfig, AuthConfig, ResolvedConfig } from "../src/config.js";
import { insertReceipt, type ReceiptDraft } from "../src/engine/agent-receipts.js";
import {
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
function owedWorld(opts: { agents?: AgentsConfig; probe?: Probe; around?: Around } = {}) {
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
        },
      },
    },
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
async function owedByStop(opts: { agents?: AgentsConfig } = {}) {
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
      // The action runs and changes no row; no owed write and no clear.
      expect({ action, steps: w.probe.steps() }).toEqual({
        action,
        steps: action === "report" ? ["seq"] : ["act", "act", "seq"],
      });
      expect(await read(w, g.id)).toEqual({ ...before, seq: before.seq + 1 });
      expect(w.hooks).toHaveLength(hooks + 1);
      expect(w.mail).toHaveLength(mails);
      expect((await w.events("limit.hit")).map((x) => x.name)).toEqual([]);
    }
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
    expect(await canaryRow(w, k.id)).toMatchObject({ trippedAt: t1 });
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

  it("resend marked: K marked by a trip that stopped before its signal; the resend does not stop at the mark", async () => {
    const w = owedWorld({ probe: probe({ step: "act", nth: 2, kind: "stop" }) });
    const { g, k } = await scene(w);
    const t0 = w.clock.now();
    void tripGrant(w.config, g, viaCaller(k));
    await w.probe.fired;
    w.clock.advance(RESEND_MS);
    w.probe.log.length = 0;
    expect(await resendTrip(w.config, await read(w, g.id))).toBe("sent");
    expect(w.probe.log.find((l) => l.step === "mark")).toEqual({ step: "mark", changed: 0 });
    expect(await canaryRow(w, k.id)).toMatchObject({ trippedAt: t0 });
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
    expect(await canaryRow(w, k.id)).toMatchObject({ trippedAt: w.clock.now() });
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
    expect(RESEND_RECEIPT_TRIES).toBe(2);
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
    expect((await receiptsOf(w, g.id)).map((r) => r.actors)).toEqual([["rival"], ["rival"]]);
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

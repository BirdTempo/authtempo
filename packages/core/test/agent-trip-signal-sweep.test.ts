import { describe, expect, it } from "vitest";
import type { AgentsConfig, AuthConfig, ResolvedConfig } from "../src/config.js";
import { spendUnits } from "../src/engine/agent-budget.js";
import { endGrants } from "../src/engine/agent-grants.js";
import { insertReceipt } from "../src/engine/agent-receipts.js";
import { RESEND_RECEIPT_TRIES, type Trip, tripGrant } from "../src/engine/agent-trip.js";
import { ANONYMOUS_PAGE_CALLS } from "../src/engine/anonymous.js";
import {
  AGENT_RECEIPT_SWEEP_CALLS,
  AGENT_SWEEP_CALLS,
  AGENT_TRIP_RESEND_CALLS,
  AGENT_TRIP_SIGNAL_CALLS,
  AGENT_TRIP_SIGNALS_MAX,
  GONE_RECEIPT_CALLS,
  GONE_RECEIPT_CURSOR,
  GONE_RECEIPT_PAGE,
  GONE_USER_CALLS,
  GONE_USER_CURSOR,
  goneReceiptFloor,
  SWEEP_CALL_BUDGET,
  sweepExpired,
  sweepTripSignals,
} from "../src/engine/sweep.js";
import { SWEEP_FLAG_KEYS, SWEEP_KEYS } from "../src/engine/sweep-keys.js";
import { EVENTS } from "../src/observe/events.js";
import type { AuthEvent } from "../src/observe/port.js";
import { sha256Hex } from "../src/primitives/crypto.js";
import { newId } from "../src/primitives/ids.js";
import {
  AGENT_APPROVAL_PREFIX,
  AGENT_CANARY_PREFIX,
  AGENT_RECEIPT_PREFIX,
  AGENT_TRIP_RESEND_SECONDS,
  type AgentCanaryRow,
  type AgentGrantRow,
  type ModelName,
  type Models,
} from "../src/schema.js";
import { meterOf } from "../src/storage/meter.js";
import type { FindManyOptions, Where } from "../src/storage/port.js";
import {
  type Around,
  grantRow,
  RIVAL_DENY,
  receiptWorld,
  seedChild,
  seedRoot,
} from "./agent-receipts-world.js";
import { makeAuth, recordAddress } from "./helpers.js";

// Plan 14c Task 9: the sweep step "agent trip signals" (rulings A14, A20, A21, A33, A34; plan
// ruling P-R10). Each owed row comes from `tripGrant` with a store double that throws at its
// action ("stop after owed" of Task 8): G is live, its canary K has no mark, and G holds
// `tripDueAt` (the trip time plus 300 s) and `tripOwed`. The user u_ada has an address. The
// limiter is open and has no sweep, so the meter of a sweep counts the storage statements only.

const RESOURCE = "https://mcp.example.com";
const RESEND_MS = AGENT_TRIP_RESEND_SECONDS * 1000;
/** The most calls of the agent steps after the trip step (ruling A48): the old grants and the old receipts. */
const RETENTION_CALLS = AGENT_SWEEP_CALLS + AGENT_RECEIPT_SWEEP_CALLS;

/** The fault of the store double. */
class StoreFaultError extends Error {
  constructor() {
    super("store fault");
    this.name = "StoreFaultError";
  }
}

/** The trip action of core: an end with the reason "canary", or a taint with a mark. */
const isTripAction = (model: ModelName, data: object) =>
  model === "agentGrant" &&
  (("endReason" in data && (data as { endReason: unknown }).endReason === "canary") ||
    "taintedBy" in data);

/** A lease or a clear of the owed fields: an update of `tripDueAt` alone, or of both owed fields. */
const isLease = (model: ModelName, data: object) =>
  model === "agentGrant" && "tripDueAt" in data && !("tripOwed" in data);

/** A clear of the owed fields: both to null. */
const isClear = (model: ModelName, data: object) =>
  model === "agentGrant" && "tripOwed" in data && (data as { tripOwed: unknown }).tripOwed === null;

/** The first statement of each agent step of a sweep, in the order of the sweep. */
type StepMark = "gone grants" | "gone receipts" | "trip" | "old grants" | "old receipts";

/**
 * A memory store with a double on it. `acts`: the count of the next trip actions that throw.
 * `brokenRoot`: each trip action on this tree throws. `clearThrows`: each clear of the owed
 * fields throws, so the row keeps the value of its lease and is due again after
 * `AGENT_TRIP_RESEND_SECONDS`. `readThrows`: the read of the step throws. `onRead`: runs before
 * each read of the step. `extra`: statements that the counter adds after each read of the
 * outbox, as a busy outbox would send in each sweep. `resendPad`: statements that the counter
 * adds at each lease of a resend; the memory store counts 6 for the resend of `owedChild`, where
 * D1 sends 10 (MEASURED_WORST_TRIPS of adapter-d1), so a pad of 4 gives the meter the D1 cost.
 * Each read of the step, each lease, and the cursor read of the gone users is logged with the
 * counter value before it. `marks` logs the first statement of each agent step with the counter
 * value before it. `anonymous`: the anonymous users are on, so each agent step keeps the share of
 * the anonymous step.
 */
function sweepWorld(opts: { agents?: AgentsConfig; anonymous?: boolean } = {}) {
  const state = {
    acts: 0,
    brokenRoot: null as string | null,
    clearThrows: false,
    readThrows: false,
    onRead: null as null | (() => Promise<void>),
    extra: 0,
    jumps: 0,
    resendPad: 0,
    padded: 0,
    // Ruling A53 (2): `rivals` receipt tries lose to a rival number first; with `insertFails`
    // each insert of a receipt then throws, and `failedInserts` counts them.
    rivals: 0,
    insertFails: false,
    failedInserts: 0,
  };
  const marks: { name: StepMark; at: number }[] = [];
  const reads: {
    where: Where<"agentGrant">[];
    options: FindManyOptions<"agentGrant"> | undefined;
    at: number;
  }[] = [];
  const leases: number[] = [];
  const goneAt: number[] = [];
  /** The counter value before each page read of the walk of the gone-user receipts. */
  const receiptPages: number[] = [];
  const batches: AuthEvent[][] = [];
  const around: Around = (s) => {
    const sent = () => (s.statementsSent?.() ?? 0) + state.jumps * state.extra + state.padded;
    return {
      statementsSent: () => sent(),
      async update<M extends ModelName>(
        model: M,
        where: Where<M>[],
        data: Partial<Omit<Models[M], "id">>,
      ): Promise<number> {
        if (isTripAction(model, data)) {
          const root = where.find((x) => x.field === "rootId")?.value;
          if (state.acts > 0 || (state.brokenRoot !== null && root === state.brokenRoot)) {
            if (state.acts > 0) state.acts--;
            throw new StoreFaultError();
          }
        }
        if (isLease(model, data)) {
          leases.push(sent());
          state.padded += state.resendPad;
        }
        if (state.clearThrows && isClear(model, data)) throw new StoreFaultError();
        if (state.rivals > 0 && model === "agentGrant" && Object.keys(data).join() === "seq") {
          // A rival deny of another call takes the number first, so this try loses.
          state.rivals--;
          const id = (where.find((x) => x.field === "id")?.value ?? "") as string;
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
      async create<M extends ModelName>(model: M, data: Models[M]): Promise<Models[M]> {
        if (state.insertFails && model === "agentReceipt") {
          state.failedInserts++;
          throw new StoreFaultError();
        }
        return s.create(model, data);
      },
      async findMany<M extends ModelName>(
        model: M,
        where: Where<M>[],
        options?: FindManyOptions<M>,
      ): Promise<Models[M][]> {
        const by = (field: string, op: string) =>
          where.some((x) => x.field === field && x.op === op);
        if (model === "agentGrant" && by("expiresAt", "lt"))
          marks.push({ name: "old grants", at: sent() });
        if (model === "agentReceipt" && by("createdAt", "lt"))
          marks.push({ name: "old receipts", at: sent() });
        if (model === "agentReceipt" && by("userId", "gt")) receiptPages.push(sent());
        if (model === "agentGrant" && where.some((x) => x.field === "tripDueAt")) {
          marks.push({ name: "trip", at: sent() });
          reads.push({
            where: where as Where<"agentGrant">[],
            options: options as FindManyOptions<"agentGrant"> | undefined,
            at: sent(),
          });
          await state.onRead?.();
          if (state.readThrows) throw new StoreFaultError();
        }
        const out = await s.findMany(model, where, options);
        if (model === "oauthLogout") state.jumps++;
        return out;
      },
      async findOne<M extends ModelName>(model: M, where: Where<M>[]): Promise<Models[M] | null> {
        if (model === "verification" && where.some((x) => x.value === GONE_USER_CURSOR)) {
          goneAt.push(sent());
          marks.push({ name: "gone grants", at: sent() });
        }
        if (model === "verification" && where.some((x) => x.value === GONE_RECEIPT_CURSOR))
          marks.push({ name: "gone receipts", at: sent() });
        return s.findOne(model, where);
      },
    };
  };
  const extra: Partial<AuthConfig> = {
    oauth: {
      resources: [RESOURCE],
      scopes: { "mcp:read": "Read your documents" },
      registration: { cimd: false, dynamic: true },
    },
    agents: opts.agents ?? {},
    limiter: { allow: async () => true },
    observe: { sink: { write: (b: readonly AuthEvent[]) => void batches.push([...b]) } },
    ...(opts.anonymous ? { anonymous: { isolateLimiter: "allow" as const } } : {}),
  };
  const w = receiptWorld(extra, around);
  const configs: ResolvedConfig[] = [w.config];
  /** A config of the same app with `agents` changed, on the same store, events, mail, and clock. */
  const withAgents = (agents: AgentsConfig | false) => {
    const config = makeAuth({
      ...extra,
      agents,
      storage: w.storage,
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
  return { ...w, state, reads, leases, goneAt, marks, receiptPages, events, withAgents };
}
type SweepWorld = ReturnType<typeof sweepWorld>;

/** The user u_ada with an address. */
async function seedUser(w: SweepWorld) {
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
}

/** A canary of `g` with the shape "api-token". No test holds a canary value. */
async function canaryOf(w: SweepWorld, g: AgentGrantRow): Promise<AgentCanaryRow> {
  const now = w.clock.now();
  return w.mem.create("agentCanary", {
    id: AGENT_CANARY_PREFIX + newId(now),
    grantId: g.id,
    userId: g.userId,
    valueHash: await sha256Hex(`tk_${newId(now)}`),
    shape: "api-token",
    trippedAt: null,
    createdAt: now,
    updatedAt: now,
  });
}

const viaCaller = (k: AgentCanaryRow): Trip => ({
  via: "credential",
  reader: "caller",
  shape: "api-token",
  canaryId: k.id,
});

const read = async (w: SweepWorld, id: string) => (await grantRow(w, id)) as AgentGrantRow;

/**
 * A root G of u_ada with a child C and a canary K of G, owed by a credential trip of K at the
 * time of the clock (t0) that threw at its action. Then the clock moves 1 ms, so the next owed
 * row has a later due time.
 */
async function owed(w: SweepWorld) {
  const t0 = w.clock.now();
  const g = await seedRoot(w);
  const c = await seedChild(w, g);
  const k = await canaryOf(w, g);
  w.state.acts = 1;
  await expect(tripGrant(w.config, await read(w, g.id), viaCaller(k))).rejects.toThrow(
    StoreFaultError,
  );
  expect(await read(w, g.id)).toMatchObject({
    endedAt: null,
    tripDueAt: new Date(t0.getTime() + RESEND_MS),
  });
  w.clock.advance(1);
  return { g, c, k, t0 };
}

/**
 * As `owed`, but the canary K is of the child C, and C holds the owed fields: the worst resend
 * that a trip with no rival reaches (`actorsOf` reads the root; MEASURED_WORST_TRIPS of adapter-d1).
 */
async function owedChild(w: SweepWorld) {
  const t0 = w.clock.now();
  const g = await seedRoot(w);
  const c = await seedChild(w, g);
  const k = await canaryOf(w, c);
  w.state.acts = 1;
  await expect(tripGrant(w.config, await read(w, c.id), viaCaller(k))).rejects.toThrow(
    StoreFaultError,
  );
  expect(await read(w, c.id)).toMatchObject({
    endedAt: null,
    tripDueAt: new Date(t0.getTime() + RESEND_MS),
  });
  w.clock.advance(1);
  return { g, c, k, t0 };
}

/** A world with u_ada and `n` owed rows, each 1 ms after the one before. */
async function owedRows(n: number, opts: { agents?: AgentsConfig; anonymous?: boolean } = {}) {
  const w = sweepWorld(opts);
  await seedUser(w);
  const rows: Awaited<ReturnType<typeof owed>>[] = [];
  for (let i = 0; i < n; i++) rows.push(await owed(w));
  return { w, rows };
}

/** Moves the clock of `w` to `at`. */
const moveTo = (w: SweepWorld, at: Date) => w.clock.advance(at.getTime() - w.clock.now().getTime());
const due = (t0: Date, ms = 0) => new Date(t0.getTime() + RESEND_MS + ms);
const owedNull = { tripDueAt: null, tripOwed: null };

describe("the sweep step of the owed trip signals (plan 14c Task 9, rulings A14, A21, P-R10)", () => {
  it("idle: no owed row; agentTripSignals 0, the flag false, and 1 call of the step", async () => {
    const w = sweepWorld();
    await seedUser(w);
    const result = await sweepExpired(w.config);
    expect(result).toMatchObject({ agentTripSignals: 0, agentTripSignalsLeft: false });
    expect(w.reads).toHaveLength(1);
    expect(w.leases).toEqual([]);
  });

  it("one due: G at exactly t0 + 300 s is taken; G and C ended, K marked, one mail, the fields null, the flag false", async () => {
    const { w, rows } = await owedRows(1);
    const [{ g, c, k, t0 }] = rows as [Awaited<ReturnType<typeof owed>>];
    moveTo(w, due(t0));
    const result = await sweepExpired(w.config);
    expect(result).toMatchObject({ agentTripSignals: 1, agentTripSignalsLeft: false });
    const now = w.clock.now();
    expect(await read(w, g.id)).toMatchObject({ endedAt: now, endReason: "canary", ...owedNull });
    expect(await read(w, c.id)).toMatchObject({ endedAt: now, endReason: "canary" });
    expect(
      await w.mem.findOne("agentCanary", [{ field: "id", op: "eq", value: k.id }]),
    ).toMatchObject({ trippedAt: t0 });
    expect(w.mail).toHaveLength(1);
    expect(await w.events("sweep.agent_trip_signals_stopped")).toEqual([]);
  });

  it("not due: G at t0 + 299 s is not taken; no lease, and G keeps its fields", async () => {
    const { w, rows } = await owedRows(1);
    const [{ g, t0 }] = rows as [Awaited<ReturnType<typeof owed>>];
    moveTo(w, due(t0, -1000));
    const before = await read(w, g.id);
    const result = await sweepExpired(w.config);
    expect(result).toMatchObject({ agentTripSignals: 0, agentTripSignalsLeft: false });
    expect(w.reads).toHaveLength(1);
    expect(w.leases).toEqual([]);
    expect(await read(w, g.id)).toEqual(before);
    expect(w.mail).toEqual([]);
  });

  it("the read: tripDueAt at or before now, oldest due time first, at most AGENT_TRIP_SIGNALS_MAX rows", async () => {
    const w = sweepWorld();
    await seedUser(w);
    await sweepExpired(w.config);
    // The index `[tripDueAt]` serves the read. A row with `tripDueAt` null never matches `lte`
    // (the null rules of port.ts), so the read reaches the owed rows only.
    expect(w.reads).toEqual([
      {
        where: [{ field: "tripDueAt", op: "lte", value: w.clock.now() }],
        options: { sort: [{ field: "tripDueAt", dir: "asc" }], limit: AGENT_TRIP_SIGNALS_MAX },
        at: expect.any(Number),
      },
    ]);
  });

  it("cap: 6 due rows with callBudget 1000; 5 sent, oldest due first, the flag true; the next sweep sends the last", async () => {
    const { w, rows } = await owedRows(6);
    moveTo(w, due((rows.at(-1) as Awaited<ReturnType<typeof owed>>).t0));
    const first = await sweepExpired(w.config, { callBudget: 1000 });
    expect(first).toMatchObject({ agentTripSignals: 5, agentTripSignalsLeft: true });
    for (const r of rows.slice(0, 5)) expect(await read(w, r.g.id)).toMatchObject(owedNull);
    const last = rows[5] as Awaited<ReturnType<typeof owed>>;
    expect(await read(w, last.g.id)).toMatchObject({ endedAt: null, tripDueAt: due(last.t0) });
    expect(w.mail).toHaveLength(5);
    const second = await sweepExpired(w.config, { callBudget: 1000 });
    expect(second).toMatchObject({ agentTripSignals: 1, agentTripSignalsLeft: false });
    expect(await read(w, last.g.id)).toMatchObject({ endReason: "canary", ...owedNull });
    expect(w.mail).toHaveLength(6);
  });

  it("the share: the step starts while the read and one resend fit after the erase steps; at 1 call more it does not start", async () => {
    // The counter double adds `extra` statements after the read of the outbox, so the calls
    // used before the step are the calls of the steps before it plus `extra`. Ruling A48: the
    // erase steps run before the step, and the step reserves no call for them (A39 reserved
    // `GONE_USER_CALLS` here).
    const run = async (extra: number) => {
      const { w, rows } = await owedRows(1);
      moveTo(w, due((rows[0] as Awaited<ReturnType<typeof owed>>).t0));
      w.state.extra = extra;
      const start = w.storage.statementsSent?.() ?? 0;
      const result = await sweepExpired(w.config);
      return { w, result, start };
    };
    const probe = await run(0);
    const before = (probe.w.reads[0]?.at ?? 0) - probe.start;
    const most = SWEEP_CALL_BUDGET - AGENT_TRIP_SIGNAL_CALLS;
    expect(before).toBeLessThan(most);
    const fits = await run(most - before);
    expect((fits.w.reads[0]?.at ?? 0) - fits.start).toBe(most);
    expect(fits.result).toMatchObject({ agentTripSignals: 1, agentTripSignalsLeft: false });
    // The two erase steps ran before the step, each in full.
    expect(fits.w.marks.map((m) => m.name).slice(0, 3)).toEqual([
      "gone grants",
      "gone receipts",
      "trip",
    ]);
    expect(fits.result).toMatchObject({ goneUserGrantsLeft: false, goneUserReceiptsLeft: false });
    const over = await run(most + 1 - before);
    expect(over.w.reads).toEqual([]);
    expect(over.result).toMatchObject({
      agentTripSignals: 0,
      agentTripSignalsLeft: true,
      goneUserGrantsLeft: false,
      agentGrantsLeft: false,
    });
  });

  it("no fit: the steps before leave 16 calls; the step does not run, the flag is true, and the old grants and the old receipts run", async () => {
    // Ruling A48: the erase steps run before the step. The steps before it leave 16 calls, one
    // less than `AGENT_TRIP_SIGNAL_CALLS` (A39 checked 15 before the gone users).
    const { w, rows } = await owedRows(1);
    const [{ g, t0 }] = rows as [Awaited<ReturnType<typeof owed>>];
    moveTo(w, due(t0));
    // A probe sweep of another world with the same rows gives the calls before the step.
    const probe = await owedRows(1);
    moveTo(probe.w, due((probe.rows[0] as Awaited<ReturnType<typeof owed>>).t0));
    const probeStart = probe.w.storage.statementsSent?.() ?? 0;
    await sweepExpired(probe.w.config);
    const before = (probe.w.reads[0]?.at ?? 0) - probeStart;
    w.state.extra = SWEEP_CALL_BUDGET - (AGENT_TRIP_SIGNAL_CALLS - 1) - before;
    const start = w.storage.statementsSent?.() ?? 0;
    const result = await sweepExpired(w.config);
    expect(w.reads).toEqual([]);
    const oldGrantsAt = w.marks.find((m) => m.name === "old grants")?.at ?? 0;
    expect(oldGrantsAt - start).toBe(SWEEP_CALL_BUDGET - (AGENT_TRIP_SIGNAL_CALLS - 1));
    expect(result).toMatchObject({
      agentTripSignals: 0,
      agentTripSignalsLeft: true,
      goneUserGrantsLeft: false,
      goneUserReceiptsLeft: false,
      agentGrantsLeft: false,
      agentReceiptsLeft: false,
    });
    expect(await read(w, g.id)).toMatchObject({ endedAt: null, tripDueAt: due(t0) });
  });

  it("each later row leaves the calls of the old grants and the old receipts: with callBudget 66 the step stops before the row that does not fit", async () => {
    // Ruling A48: the step comes after the erase steps, and each later row leaves the most calls
    // of the two retention steps only. With a budget of 66 the limit of the later rows (66 - 7 =
    // 59) stops the step inside its page of 5 on the memory store (it was 80 - 22 with the step
    // before the erase steps).
    const { w, rows } = await owedRows(5);
    moveTo(w, due((rows.at(-1) as Awaited<ReturnType<typeof owed>>).t0));
    const start = w.storage.statementsSent?.() ?? 0;
    const result = await sweepExpired(w.config, { callBudget: 66 });
    const limit = 66 - RETENTION_CALLS;
    const sent = result.agentTripSignals;
    expect(sent).toBeGreaterThan(1);
    expect(sent).toBeLessThan(5);
    expect(result.agentTripSignalsLeft).toBe(true);
    // The meter counts the statements and, for each resend, the limiter and the notice `fetch`
    // (2). Each lease after the first started while one more resend fit under the limit.
    expect(w.leases).toHaveLength(sent);
    w.leases.forEach((at, i) => {
      if (i > 0) expect(at - start + 2 * i + AGENT_TRIP_RESEND_CALLS).toBeLessThanOrEqual(limit);
    });
    // The next row did not fit, and the later agent steps each ran.
    const oldGrantsAt = w.marks.find((m) => m.name === "old grants")?.at ?? 0;
    expect(oldGrantsAt - start + 2 * sent + AGENT_TRIP_RESEND_CALLS).toBeGreaterThan(limit);
    expect(result).toMatchObject({
      goneUserGrantsLeft: false,
      goneUserReceiptsLeft: false,
      agentGrantsLeft: false,
      agentReceiptsLeft: false,
    });
  });

  it("the reserve of a later row, at the D1 cost of a resend: a row that would end inside the 7 calls of the old grants and the old receipts waits, and both of them run", async () => {
    // Re-review of lane FC, F1. A resend costs 10 on the meter of the memory store and 16 at
    // its worst on D1 (MEASURED_RESEND). The pad of 6 at each lease gives the meter the D1 cost,
    // so a later row can end inside the 7 reserved calls. Each world has work for both retention
    // steps: a grant that expired 31 days ago, and a receipt 91 days old.
    const DAY = 86_400_000;
    const seed = async () => {
      const { w, rows } = await owedRows(5);
      const now = w.clock.now();
      const old = await seedRoot(w, { expiresAt: new Date(now.getTime() - 31 * DAY) });
      await receiptsOf(w, "u_ada", 1, new Date(now.getTime() - 91 * DAY));
      moveTo(w, due((rows.at(-1) as Awaited<ReturnType<typeof owed>>).t0));
      w.state.resendPad = 6;
      return { w, old };
    };
    // A probe at a budget of 1000 gives M, the meter after the read of the step.
    const probe = await seed();
    const probed = await sweepOf(probe.w, 1000);
    const M = (probed.at("trip") ?? 0) - probed.start + 1;
    // The D1 cost: the lease of each row 16 calls after the one before, the limiter and the
    // `fetch` of the meter (2) aside.
    expect(probe.w.leases.slice(1).map((at, i) => at - (probe.w.leases[i] ?? 0))).toEqual([
      14, 14, 14, 14,
    ]);
    // Rows start at M, M + 16, M + 32. With the reserve (limit B - 7) the third row needs
    // M + 48 <= B - 7: no. With no reserve it needs M + 48 <= B: yes, and then the old grants
    // (M + 53) and the old receipts (M + 50) do not fit in B.
    const B = M + 49;
    const { w, old } = await seed();
    const run = await sweepOf(w, B);
    expect(run.result).toMatchObject({
      agentTripSignals: 2,
      agentTripSignalsLeft: true,
      agentGrants: 1,
      agentGrantsLeft: false,
      agentReceipts: 1,
      agentReceiptsLeft: false,
    });
    expect(await grantRow(w, old.id)).toBeNull();
    expect(
      await w.mem.findMany("agentReceipt", [
        { field: "createdAt", op: "lt", value: new Date(w.clock.now().getTime() - 90 * DAY) },
      ]),
    ).toEqual([]);
  });

  it("stop: the read throws; one event sweep.agent_trip_signals_stopped, the flag true, and the later steps run", async () => {
    const { w, rows } = await owedRows(1);
    moveTo(w, due((rows[0] as Awaited<ReturnType<typeof owed>>).t0));
    w.state.readThrows = true;
    const result = await sweepExpired(w.config);
    expect(result).toMatchObject({
      agentTripSignals: 0,
      agentTripSignalsLeft: true,
      goneUserGrantsLeft: false,
      agentGrantsLeft: false,
      agentReceiptsLeft: false,
    });
    expect(w.goneAt).toHaveLength(1);
    expect(await w.events("sweep.agent_trip_signals_stopped")).toHaveLength(1);
  });

  it("a row whose resend throws (hand-off 1 of the Task 8 review): one event, the next row is sent, and the lease keeps the row out of the read for 300 s", async () => {
    const { w, rows } = await owedRows(2);
    const [g1, g2] = rows as [Awaited<ReturnType<typeof owed>>, Awaited<ReturnType<typeof owed>>];
    moveTo(w, due(g2.t0));
    w.state.brokenRoot = g1.g.id;
    const first = await sweepExpired(w.config, { callBudget: 1000 });
    expect(first).toMatchObject({ agentTripSignals: 1, agentTripSignalsLeft: true });
    expect(await w.events("sweep.agent_trip_signals_stopped")).toHaveLength(1);
    const lease = new Date(w.clock.now().getTime() + RESEND_MS);
    expect(await read(w, g1.g.id)).toMatchObject({ endedAt: null, tripDueAt: lease });
    expect(await read(w, g2.g.id)).toMatchObject({ endReason: "canary", ...owedNull });
    expect(w.mail).toHaveLength(1);
    // The same time: the row is not due, so the read does not take it again.
    const again = await sweepExpired(w.config, { callBudget: 1000 });
    expect(again).toMatchObject({ agentTripSignals: 0, agentTripSignalsLeft: false });
    expect(await w.events("sweep.agent_trip_signals_stopped")).toHaveLength(1);
    // After the lease the read takes it again; with the fault gone it is sent.
    w.state.brokenRoot = null;
    moveTo(w, lease);
    const later = await sweepExpired(w.config, { callBudget: 1000 });
    expect(later).toMatchObject({ agentTripSignals: 1, agentTripSignalsLeft: false });
    expect(await read(w, g1.g.id)).toMatchObject({ endReason: "canary", ...owedNull });
    expect(w.mail).toHaveLength(2);
  });

  it("two sweeps at once on G: one sent, one lost that counts nothing; one mail", async () => {
    const { w, rows } = await owedRows(1);
    const [{ g, t0 }] = rows as [Awaited<ReturnType<typeof owed>>];
    moveTo(w, due(t0));
    // Each sweep waits at its read until both have read G as due.
    let arrive: () => void = () => {};
    const both = new Promise<void>((r) => {
      arrive = r;
    });
    let n = 0;
    w.state.onRead = async () => {
      n++;
      if (n === 2) arrive();
      await both;
    };
    // One memory store counts the statements of both sweeps, and each meter reads that count. So
    // each sweep has a budget of 1000, and the step of each starts.
    const results = await Promise.all([
      sweepExpired(w.config, { callBudget: 1000 }),
      sweepExpired(w.config, { callBudget: 1000 }),
    ]);
    expect(w.reads).toHaveLength(2);
    expect(w.leases).toHaveLength(2);
    expect(results.map((r) => r.agentTripSignals).sort()).toEqual([0, 1]);
    expect(w.mail).toHaveLength(1);
    expect(await w.events("agents.canary_tripped")).toHaveLength(1);
    expect(await read(w, g.id)).toMatchObject({ endReason: "canary", ...owedNull });
  });

  it("off (A21): agents false, or canary false; 0 reads of the step, the flag false, and the owed rows stay", async () => {
    for (const agents of [false, { canary: false }] as const) {
      const { w, rows } = await owedRows(1);
      const [{ g, t0 }] = rows as [Awaited<ReturnType<typeof owed>>];
      moveTo(w, due(t0));
      const before = await read(w, g.id);
      const result = await sweepExpired(w.withAgents(agents));
      expect({ agents, reads: w.reads.length, leases: w.leases.length }).toEqual({
        agents,
        reads: 0,
        leases: 0,
      });
      expect(result).toMatchObject({ agentTripSignals: 0, agentTripSignalsLeft: false });
      expect(await read(w, g.id)).toEqual(before);
      expect(w.mail).toEqual([]);
    }
  });

  it("a gone user: the resend sends no mail, and the owed fields are cleared", async () => {
    const { w, rows } = await owedRows(1);
    const [{ g, t0 }] = rows as [Awaited<ReturnType<typeof owed>>];
    // The account delete takes the user row and keeps the grant rows (ruling O-R7).
    await w.mem.delete("user", [{ field: "id", op: "eq", value: "u_ada" }]);
    moveTo(w, due(t0));
    const now = w.clock.now();
    const step = await sweepTripSignals(
      w.config,
      w.storage,
      now,
      meterOf(w.storage, 0),
      SWEEP_CALL_BUDGET,
    );
    expect(step).toEqual({ sent: 1, full: false });
    expect(await read(w, g.id)).toMatchObject({ endedAt: now, ...owedNull });
    expect(w.mail).toEqual([]);
  });

  it("an ended grant and an expired grant still get their owed signal", async () => {
    const { w, rows } = await owedRows(2);
    const [ended, expired] = rows as [
      Awaited<ReturnType<typeof owed>>,
      Awaited<ReturnType<typeof owed>>,
    ];
    // The user ends the first tree before the due time.
    await endGrants(
      w.mem,
      { rootId: ended.g.rootId, path: ended.g.path },
      { reason: "user", by: "u_ada", at: w.clock.now() },
    );
    // The second grant expires: a root lives one hour.
    moveTo(w, new Date(expired.g.expiresAt.getTime() + 1));
    const result = await sweepExpired(w.config, { callBudget: 1000 });
    expect(result).toMatchObject({ agentTripSignals: 2, agentTripSignalsLeft: false });
    expect(await read(w, ended.g.id)).toMatchObject({ endReason: "user", ...owedNull });
    expect(await read(w, expired.g.id)).toMatchObject({ endReason: "canary", ...owedNull });
    expect(w.mail).toHaveLength(2);
    expect(await w.events("agents.canary_tripped")).toHaveLength(2);
  });

  it("keys: SWEEP_KEYS, SWEEP_FLAG_KEYS, and the sweep event hold the count and the flag", async () => {
    expect(SWEEP_KEYS.agentTripSignals).toBe(true);
    expect(SWEEP_KEYS.agentTripSignalsLeft).toBe(true);
    expect(SWEEP_FLAG_KEYS).toHaveProperty("agentTripSignalsLeft", true);
    expect(SWEEP_FLAG_KEYS).not.toHaveProperty("agentTripSignals");
    expect(EVENTS.sweep.fields).toMatchObject({
      agentTripSignals: { kind: "count" },
      agentTripSignalsLeft: { kind: "flag" },
    });
    const { w, rows } = await owedRows(1);
    moveTo(w, due((rows[0] as Awaited<ReturnType<typeof owed>>).t0));
    await sweepExpired(w.config);
    const [sweep] = await w.events("sweep");
    expect(sweep).toMatchObject({ agentTripSignals: 1, agentTripSignalsLeft: false });
  });

  it("the constants: 5 rows, 16 calls of a resend, and 17 for the read and the first resend", () => {
    expect([AGENT_TRIP_SIGNALS_MAX, AGENT_TRIP_RESEND_CALLS, AGENT_TRIP_SIGNAL_CALLS]).toEqual([
      5, 16, 17,
    ]);
  });
});

/**
 * The calls of the port calls `calls` by the count rule of D1 (adapter-d1
 * agent-receipts-budget.test.ts): an update in a transaction sends 2 (the undo read and the
 * update, one batch), the transaction itself sends none, and each other call 1. D1 undoes each
 * failed insert by 1 update of `seq`, which the memory store does with no call: `undos` adds them.
 */
const d1Calls = (calls: string[], undos: number) =>
  calls.reduce((n, c) => n + (c === "transaction" ? 0 : c.startsWith("tx.update") ? 2 : 1), 0) +
  undos;

// Ruling A53 (2): the worst resend of each action fits the calls that the sweep keeps for one
// resend. The worst: a credential trip of a child (so `actorsOf` reads the root) whose receipt
// tries each lose but the last, and the last insert fails (its undo is one more call).
describe("the calls of the worst resend (ruling A53 (2))", () => {
  for (const [action, worst] of [
    ["end", 13],
    ["read-only", 15],
  ] as const)
    it(`${action}: a child of a tree that a use tainted, each receipt try but the last lost, and the last insert failed: the resend sends ${worst} calls at the count rule of D1, at or under AGENT_TRIP_RESEND_CALLS`, async () => {
      const w = sweepWorld({ agents: { canary: { onTrip: action } } });
      await seedUser(w);
      const g = await seedRoot(w);
      const c = await seedChild(w, g);
      // An untrusted read of each grant: the one update of its use writes the tool name.
      for (const id of [g.id, c.id]) {
        const step = { receipt: null, taint: "fetch", clean: false };
        expect(await spendUnits(w.config, await read(w, id), 0, step)).toBe("spent");
      }
      const k = await canaryOf(w, c);
      const t0 = w.clock.now();
      w.state.acts = 1;
      await expect(tripGrant(w.config, await read(w, c.id), viaCaller(k))).rejects.toThrow(
        StoreFaultError,
      );
      moveTo(w, due(t0));
      w.state.rivals = RESEND_RECEIPT_TRIES - 1;
      w.state.insertFails = true;
      w.calls.length = 0;
      // The meter reads the counter of the D1 rule, and adds the limiter and the notice `fetch`.
      const counted = new Proxy(w.storage, {
        get(target, key, receiver) {
          if (key === "statementsSent") return () => d1Calls(w.calls, w.state.failedInserts);
          return Reflect.get(target, key, receiver);
        },
      });
      const meter = meterOf(counted, 0);
      expect(
        await sweepTripSignals(w.config, counted, w.clock.now(), meter, SWEEP_CALL_BUDGET),
      ).toEqual({ sent: 1, full: false });
      expect(w.state.failedInserts).toBe(1);
      expect(await read(w, c.id)).toMatchObject({ tripDueAt: null, tripOwed: null });
      expect(w.mail).toHaveLength(1);
      // The step sends the read and the resend.
      const resend = meter.used - 1;
      expect({ action, resend }).toEqual({ action, resend: worst });
      expect(resend).toBeLessThanOrEqual(AGENT_TRIP_RESEND_CALLS);
    });
});

/**
 * The rows of the user `id` after an account delete: the act took the user row and kept the
 * agent rows for the sweep (ruling O-R7). Each of `grants` root grants has a canary and a pending
 * approval that an ask wrote before the delete, and the first grant has `receipts` receipts.
 */
async function goneUser(w: SweepWorld, id: string, grants: number, receipts: number) {
  for (let i = 0; i < grants; i++) {
    const g = await seedRoot(w, { userId: id });
    await canaryOf(w, g);
    const now = w.clock.now();
    await w.mem.create("agentApproval", {
      id: AGENT_APPROVAL_PREFIX + newId(now),
      grantId: g.id,
      userId: id,
      clientId: g.clientId,
      tool: "send",
      summary: null,
      detailsHash: await sha256Hex("{}"),
      state: "pending",
      expiresAt: new Date(now.getTime() + 600_000),
      decidedAt: null,
      notifyDueAt: null,
      createdAt: now,
      updatedAt: now,
    });
    for (let seq = 1; i === 0 && seq <= receipts; seq++)
      await w.mem.create("agentReceipt", {
        id: AGENT_RECEIPT_PREFIX + newId(now),
        grantId: g.id,
        seq,
        rootId: g.rootId,
        userId: id,
        clientId: g.clientId,
        actors: [g.agentName],
        tool: "send",
        effect: "write",
        source: "trusted",
        units: 0,
        detailsHash: null,
        summary: null,
        decision: "allow",
        reason: null,
        approvalId: null,
        createdAt: now,
        updatedAt: now,
      });
  }
}

/** The agent rows of the user `id` that stay, by model. */
async function rowsOf(w: SweepWorld, id: string) {
  const of = { field: "userId", op: "eq", value: id } as const;
  return {
    grants: (await w.mem.findMany("agentGrant", [of])).length,
    canaries: (await w.mem.findMany("agentCanary", [of])).length,
    approvals: (await w.mem.findMany("agentApproval", [of])).length,
    receipts: (await w.mem.findMany("agentReceipt", [of])).length,
  };
}
const NO_ROWS = { grants: 0, canaries: 0, approvals: 0, receipts: 0 };

/** The calls of the steps before the agent steps in a sweep of a world with no work. */
async function callsBefore(): Promise<number> {
  const w = sweepWorld();
  await seedUser(w);
  const start = w.storage.statementsSent?.() ?? 0;
  await sweepExpired(w.config);
  return (w.marks[0]?.at ?? 0) - start;
}

/** One sweep of `w` at `callBudget`: the result, the counter at its start, and its step marks. */
async function sweepOf(w: SweepWorld, callBudget = SWEEP_CALL_BUDGET, config = w.config) {
  const from = w.marks.length;
  const pagesFrom = w.receiptPages.length;
  const start = w.storage.statementsSent?.() ?? 0;
  const result = await sweepExpired(config, { callBudget });
  const pages = w.receiptPages.length - pagesFrom;
  const marks = w.marks.slice(from);
  const at = (name: StepMark) => marks.find((m) => m.name === name)?.at;
  const receiptsAt = marks.findIndex((m) => m.name === "gone receipts");
  // The calls that the two erase steps left: the counter at the first statement after them.
  const eraseEnd = receiptsAt < 0 ? undefined : marks[receiptsAt + 1]?.at;
  return { result, start, marks, at, eraseEnd, pages, tried: at("trip") !== undefined };
}

describe("the trip step after the erase steps (ruling A48)", () => {
  it("the scene of the finding: one owed row due at each sweep, a deleted user, a budget of 50; the user's rows go, and the row is tried when the erase steps leave its calls", async () => {
    // Final review part 3, M1: the clear of the owed row throws at each resend, so the lease keeps
    // the row and it is due again after 300 s. The sweeps run at that pace. The steps before the
    // agent steps send 25 (`anonymous` off) or 20 (on): the most with which the trip step of A39
    // started before the gone users. There the trip step held the gone receipts at each sweep.
    const before = await callsBefore();
    for (const anonymous of [false, true]) {
      const share = anonymous ? ANONYMOUS_PAGE_CALLS : 0;
      const w = sweepWorld({ anonymous });
      await seedUser(w);
      const { t0 } = await owedChild(w);
      await goneUser(w, "u_gone", 3, 3);
      w.state.clearThrows = true;
      w.state.resendPad = 4;
      w.state.extra =
        SWEEP_CALL_BUDGET - share - GONE_USER_CALLS - AGENT_TRIP_SIGNAL_CALLS - before;
      moveTo(w, due(t0));
      // Steps 11 and 12 of the account delete page: the sweep until `goneUserGrantsLeft` is false
      // two times, then until `goneUserReceiptsLeft` is false two times after it.
      const runs: Awaited<ReturnType<typeof sweepOf>>[] = [];
      let grantFalses = 0;
      let receiptFalses = 0;
      while (receiptFalses < 2 && runs.length < 12) {
        const run = await sweepOf(w);
        runs.push(run);
        if (grantFalses < 2) {
          if (!run.result.goneUserGrantsLeft) grantFalses++;
        } else if (!run.result.goneUserReceiptsLeft) receiptFalses++;
        w.clock.advance(RESEND_MS);
      }
      // An erase step never loses a sweep to the trip step: each sweep starts both erase steps.
      // With the trip step first (ruling A45 before A48), the first sweep had no gone receipts.
      const erase = (r: (typeof runs)[number]) =>
        r.marks.filter((m) => m.name === "gone grants" || m.name === "gone receipts").length;
      expect({ anonymous, erase: runs.map(erase) }).toEqual({
        anonymous,
        erase: runs.map(() => 2),
      });
      expect({ anonymous, receiptFalses, rows: await rowsOf(w, "u_gone") }).toEqual({
        anonymous,
        receiptFalses: 2,
        rows: NO_ROWS,
      });
      // Each sweep tries the row exactly when the calls that the erase steps left hold one resend.
      const fits = runs.map(
        (r) =>
          r.eraseEnd !== undefined &&
          r.eraseEnd - r.start + AGENT_TRIP_SIGNAL_CALLS <= SWEEP_CALL_BUDGET - share,
      );
      expect(runs.map((r) => r.tried)).toEqual(fits);
      // The first sweep erases the rows and leaves too few calls; the next sweep tries the row.
      expect(runs[0]?.result.goneUserGrants).toBe(3);
      expect(runs[0]?.result.goneUserReceipts).toBe(3);
      expect(runs.map((r) => r.tried).slice(0, 2)).toEqual([false, true]);
      expect(runs.every((r, i) => i === 0 || r.tried)).toBe(true);
    }
  });

  it("idle erase steps, a budget of 50, anonymous on: the trip step starts and sends one signal", async () => {
    // D1 sends 18 calls before the agent steps (MEASURED_WORST of adapter-d1): one more here.
    const { w, rows } = await owedRows(1, { anonymous: true });
    moveTo(w, due((rows[0] as Awaited<ReturnType<typeof owed>>).t0));
    w.state.extra = 18 - (await callsBefore());
    const run = await sweepOf(w);
    expect(run.result).toMatchObject({
      goneUserGrants: 0,
      goneUserReceipts: 0,
      agentTripSignals: 1,
      agentTripSignalsLeft: false,
    });
    expect(run.tried).toBe(true);
    const tripAt = (run.at("trip") ?? 0) - run.start;
    expect(tripAt + AGENT_TRIP_SIGNAL_CALLS).toBeLessThanOrEqual(
      SWEEP_CALL_BUDGET - ANONYMOUS_PAGE_CALLS,
    );
    expect(w.mail).toHaveLength(1);
  });

  it("each erase step with a full first page: with anonymous off the trip step starts; with anonymous on it waits and starts in the next sweep", async () => {
    for (const anonymous of [false, true]) {
      const { w, rows } = await owedRows(1, { anonymous });
      const [{ g, t0 }] = rows as [Awaited<ReturnType<typeof owed>>];
      // 1000 deleted users before u_ada in the order of `userId`, each with one grant and one
      // receipt: one full page of each erase step.
      for (let i = 0; i < 1000; i++) await goneUser(w, `u_a${String(i).padStart(4, "0")}`, 1, 1);
      moveTo(w, due(t0));
      w.state.extra = 18 - (await callsBefore());
      const first = await sweepOf(w);
      const grantsAt = first.at("gone grants") ?? 0;
      const receiptsAt = first.at("gone receipts") ?? 0;
      expect({
        anonymous,
        grantCalls: receiptsAt - grantsAt,
        receiptCalls: (first.eraseEnd ?? 0) - receiptsAt,
        erased: [first.result.goneUserGrants, first.result.goneUserReceipts],
      }).toEqual({
        anonymous,
        grantCalls: GONE_USER_CALLS,
        receiptCalls: GONE_RECEIPT_CALLS,
        erased: [1000, 1000],
      });
      // 18 + 8 + 7 = 33, and 33 + 17 = 50: the trip step fits only with no anonymous share.
      expect((first.eraseEnd ?? 0) - first.start).toBe(18 + GONE_USER_CALLS + GONE_RECEIPT_CALLS);
      expect(first.tried).toBe(!anonymous);
      expect(first.result.agentTripSignals).toBe(anonymous ? 0 : 1);
      expect(first.result.agentTripSignalsLeft).toBe(anonymous);
      if (anonymous) {
        const second = await sweepOf(w);
        expect(second.tried).toBe(true);
        expect(second.result).toMatchObject({ agentTripSignals: 1, agentTripSignalsLeft: false });
      }
      expect(await read(w, g.id)).toMatchObject({ endReason: "canary", ...owedNull });
    }
  });

  it("a budget of 1000: a full page of owed rows and both erase steps in one sweep", async () => {
    const { w, rows } = await owedRows(AGENT_TRIP_SIGNALS_MAX);
    await goneUser(w, "u_gone", 3, 3);
    moveTo(w, due((rows.at(-1) as Awaited<ReturnType<typeof owed>>).t0));
    const run = await sweepOf(w, 1000);
    expect(run.result).toMatchObject({
      goneUserGrants: 3,
      goneUserReceipts: 3,
      agentTripSignals: AGENT_TRIP_SIGNALS_MAX,
      agentTripSignalsLeft: true,
    });
    expect(await rowsOf(w, "u_gone")).toEqual(NO_ROWS);
    for (const r of rows) expect(await read(w, r.g.id)).toMatchObject(owedNull);
    expect(w.mail).toHaveLength(AGENT_TRIP_SIGNALS_MAX);
  });

  it("the order: gone user grants, gone user receipts, trip signals, old grants, old receipts", async () => {
    const { w, rows } = await owedRows(1);
    await goneUser(w, "u_gone", 1, 1);
    moveTo(w, due((rows[0] as Awaited<ReturnType<typeof owed>>).t0));
    const run = await sweepOf(w, 1000);
    expect(run.marks.map((m) => m.name)).toEqual([
      "gone grants",
      "gone receipts",
      "trip",
      "old grants",
      "old receipts",
    ]);
  });
});

/**
 * `n` receipts of `userId` at `now`, of a grant row that is gone (a receipt outlives its grant).
 */
async function receiptsOf(w: SweepWorld, userId: string, n: number, now = w.clock.now()) {
  const grantId = `ag_${userId}`;
  await w.mem.createMany(
    "agentReceipt",
    Array.from({ length: n }, (_, i) => ({
      id: AGENT_RECEIPT_PREFIX + newId(now),
      grantId,
      seq: i + 1,
      rootId: grantId,
      userId,
      clientId: "c_app",
      actors: ["planner"],
      tool: "send",
      effect: "write" as const,
      source: "trusted" as const,
      units: 0,
      detailsHash: null,
      summary: null,
      decision: "allow" as const,
      reason: null,
      approvalId: null,
      createdAt: now,
      updatedAt: now,
    })),
  );
}

/** `n` live users before u_ada in the order of `userId`, each with one page of receipts. */
async function liveReceipts(w: SweepWorld, n: number) {
  const now = w.clock.now();
  for (let i = 0; i < n; i++) {
    const id = `u_a${String(i).padStart(4, "0")}`;
    await w.mem.create("user", {
      id,
      email: recordAddress(`${id}@example.com`),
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
    await receiptsOf(w, id, GONE_RECEIPT_PAGE);
  }
}

// Ruling A51 (lane FC of the final fix wave): the walk of the gone-user receipts reads its floor
// pages (`goneReceiptFloor`, the count of the delete guide), and past the floor it takes a page
// only while one resend (`AGENT_TRIP_SIGNAL_CALLS`) still fits. The memory store sends 17 calls
// before the agent steps, and 3 for the idle step of the gone users (the grants of u_ada).
describe("the floor of the walk and the room of one resend (ruling A51)", () => {
  it("the floor holds with an owed row due: a backlog of a deleted user's receipts reads 4 pages with anonymous off and 3 with anonymous on", {
    timeout: 60_000,
  }, async () => {
    for (const anonymous of [false, true]) {
      const share = anonymous ? ANONYMOUS_PAGE_CALLS : 0;
      const { w, rows } = await owedRows(1, { anonymous });
      await receiptsOf(w, "u_gone", 6 * GONE_RECEIPT_PAGE);
      moveTo(w, due((rows[0] as Awaited<ReturnType<typeof owed>>).t0));
      const run = await sweepOf(w);
      // F: the free calls at the start of the walk, less the 7 of the old grants and old receipts.
      const free =
        SWEEP_CALL_BUDGET - share - RETENTION_CALLS - ((run.at("gone receipts") ?? 0) - run.start);
      expect({ anonymous, pages: run.pages }).toEqual({
        anonymous,
        pages: goneReceiptFloor(free),
      });
      expect({ anonymous, pages: run.pages }).toEqual({ anonymous, pages: anonymous ? 3 : 4 });
      expect(run.result.goneUserReceipts).toBe(run.pages * GONE_RECEIPT_PAGE);
    }
  });

  it("past the floor, anonymous off, a budget of 50: the walk over live receipts reads its 4 floor pages, and the trip step then sends one owed signal", {
    timeout: 60_000,
  }, async () => {
    const { w, rows } = await owedRows(1);
    await liveReceipts(w, 10);
    moveTo(w, due((rows[0] as Awaited<ReturnType<typeof owed>>).t0));
    const run = await sweepOf(w);
    // 20 before the walk, the cursor read, 4 pages of 2 (29), and the cursor write (30). A fifth
    // page needs 29 + 6 + 17 <= 43: no. The trip step starts at 30: 30 + 17 <= 50.
    expect(run.pages).toBe(4);
    expect((run.eraseEnd ?? 0) - run.start).toBe(30);
    expect(run.tried).toBe(true);
    expect(run.result).toMatchObject({ agentTripSignals: 1, agentTripSignalsLeft: false });
    expect(w.mail).toHaveLength(1);
  });

  it("past the floor, anonymous on, a budget of 50: the trip step starts when the 3 floor pages end at its start limit of 28, and not one call later", {
    timeout: 60_000,
  }, async () => {
    const runs: unknown[] = [];
    for (const extra of [0, 1]) {
      const { w, rows } = await owedRows(1, { anonymous: true });
      await liveReceipts(w, 10);
      moveTo(w, due((rows[0] as Awaited<ReturnType<typeof owed>>).t0));
      w.state.extra = extra;
      const run = await sweepOf(w);
      runs.push({
        extra,
        pages: run.pages,
        end: (run.eraseEnd ?? 0) - run.start,
        tried: run.tried,
        signals: run.result.agentTripSignals,
        left: run.result.agentTripSignalsLeft,
      });
    }
    // The start limit: 50 - 5 - 17 = 28. 20 (21) before the walk, the cursor read, 3 pages of 2,
    // and the cursor write: 28 (29). The floor stays 3 pages in both.
    expect(runs).toEqual([
      { extra: 0, pages: 3, end: 28, tried: true, signals: 1, left: false },
      { extra: 1, pages: 3, end: 29, tried: false, signals: 0, left: true },
    ]);
  });

  it("agents.canary off: no trip step, so the walk reads each page that fits, as before this release", {
    timeout: 60_000,
  }, async () => {
    const { w } = await owedRows(1);
    await liveReceipts(w, 10);
    const run = await sweepOf(w, SWEEP_CALL_BUDGET, w.withAgents({ canary: false }));
    // 20 before the walk, the cursor read, then pages of 2 while 21 + 2k + 6 <= 43: 9 pages. The
    // same count as the walk of the base 2648a523c, which left no room.
    expect(run.pages).toBe(9);
    expect(run.tried).toBe(false);
  });
});

import { describe, expect, it } from "vitest";
import type { AgentsConfig, AuthConfig, ResolvedConfig } from "../src/config.js";
import { endGrants } from "../src/engine/agent-grants.js";
import { type Trip, tripGrant } from "../src/engine/agent-trip.js";
import {
  AGENT_RECEIPT_SWEEP_CALLS,
  AGENT_SWEEP_CALLS,
  AGENT_TRIP_RESEND_CALLS,
  AGENT_TRIP_SIGNAL_CALLS,
  AGENT_TRIP_SIGNALS_MAX,
  GONE_RECEIPT_CALLS,
  GONE_USER_CALLS,
  GONE_USER_CURSOR,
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
  AGENT_CANARY_PREFIX,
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
/** The most calls of the agent steps after the trip step, each with its first page. */
const LATER_CALLS =
  GONE_USER_CALLS + GONE_RECEIPT_CALLS + AGENT_SWEEP_CALLS + AGENT_RECEIPT_SWEEP_CALLS;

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

/**
 * A memory store with a double on it. `acts`: the count of the next trip actions that throw.
 * `brokenRoot`: each trip action on this tree throws. `readThrows`: the read of the step throws.
 * `onRead`: runs before each read of the step. `extra`: statements that the counter adds after
 * the read of the outbox, as a busy outbox would send. Each read of the step, each lease, and
 * the cursor read of the gone users is logged with the counter value before it.
 */
function sweepWorld(opts: { agents?: AgentsConfig } = {}) {
  const state = {
    acts: 0,
    brokenRoot: null as string | null,
    readThrows: false,
    onRead: null as null | (() => Promise<void>),
    extra: 0,
    jumped: false,
  };
  const reads: {
    where: Where<"agentGrant">[];
    options: FindManyOptions<"agentGrant"> | undefined;
    at: number;
  }[] = [];
  const leases: number[] = [];
  const goneAt: number[] = [];
  const batches: AuthEvent[][] = [];
  const around: Around = (s) => {
    const sent = () => (s.statementsSent?.() ?? 0) + (state.jumped ? state.extra : 0);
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
        if (isLease(model, data)) leases.push(sent());
        return s.update(model, where, data);
      },
      async findMany<M extends ModelName>(
        model: M,
        where: Where<M>[],
        options?: FindManyOptions<M>,
      ): Promise<Models[M][]> {
        if (model === "agentGrant" && where.some((x) => x.field === "tripDueAt")) {
          reads.push({
            where: where as Where<"agentGrant">[],
            options: options as FindManyOptions<"agentGrant"> | undefined,
            at: sent(),
          });
          await state.onRead?.();
          if (state.readThrows) throw new StoreFaultError();
        }
        const out = await s.findMany(model, where, options);
        if (model === "oauthLogout") state.jumped = true;
        return out;
      },
      async findOne<M extends ModelName>(model: M, where: Where<M>[]): Promise<Models[M] | null> {
        if (model === "verification" && where.some((x) => x.value === GONE_USER_CURSOR))
          goneAt.push(sent());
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
  return { ...w, state, reads, leases, goneAt, events, withAgents };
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

/** A world with u_ada and `n` owed rows, each 1 ms after the one before. */
async function owedRows(n: number, opts: { agents?: AgentsConfig } = {}) {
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

  it("the share: the step starts while the read and one resend fit and leave GONE_USER_CALLS; at 1 call more it does not start", async () => {
    // The counter double adds `extra` statements after the read of the outbox, so the calls
    // used before the step are the calls of the steps before it plus `extra`.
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
    const most = SWEEP_CALL_BUDGET - GONE_USER_CALLS - AGENT_TRIP_SIGNAL_CALLS;
    expect(before).toBeLessThan(most);
    const fits = await run(most - before);
    expect((fits.w.reads[0]?.at ?? 0) - fits.start).toBe(most);
    expect(fits.result).toMatchObject({ agentTripSignals: 1, agentTripSignalsLeft: false });
    // The step of the gone users still gets its full share after the step. The meter counts the
    // limiter and the notice `fetch` of the resend too (2).
    expect((fits.w.goneAt[0] ?? 0) - fits.start + 2 + GONE_USER_CALLS).toBeLessThanOrEqual(
      SWEEP_CALL_BUDGET,
    );
    const over = await run(most + 1 - before);
    expect(over.w.reads).toEqual([]);
    expect(over.result).toMatchObject({
      agentTripSignals: 0,
      agentTripSignalsLeft: true,
      goneUserGrantsLeft: false,
      agentGrantsLeft: false,
    });
  });

  it("no fit: the steps before use all but 15 calls; the step does not run, the flag is true, and the later agent steps run", async () => {
    const { w, rows } = await owedRows(1);
    const [{ g, t0 }] = rows as [Awaited<ReturnType<typeof owed>>];
    moveTo(w, due(t0));
    // A probe sweep of another world with the same rows gives the calls before the step.
    const probe = await owedRows(1);
    moveTo(probe.w, due((probe.rows[0] as Awaited<ReturnType<typeof owed>>).t0));
    const probeStart = probe.w.storage.statementsSent?.() ?? 0;
    await sweepExpired(probe.w.config);
    const before = (probe.w.reads[0]?.at ?? 0) - probeStart;
    w.state.extra = SWEEP_CALL_BUDGET - 15 - before;
    const start = w.storage.statementsSent?.() ?? 0;
    const result = await sweepExpired(w.config);
    expect(w.reads).toEqual([]);
    expect((w.goneAt[0] ?? 0) - start).toBe(SWEEP_CALL_BUDGET - 15);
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

  it("each later row leaves the calls of the later agent steps: with callBudget 80 the step stops before the row that does not fit", async () => {
    // With a budget of 80 the limit of the later rows (80 - 19 = 61) stops the step inside its
    // page of 5 on the memory store.
    const { w, rows } = await owedRows(5);
    moveTo(w, due((rows.at(-1) as Awaited<ReturnType<typeof owed>>).t0));
    const start = w.storage.statementsSent?.() ?? 0;
    const result = await sweepExpired(w.config, { callBudget: 80 });
    const limit = 80 - LATER_CALLS;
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
    expect((w.goneAt[0] ?? 0) - start + 2 * sent + AGENT_TRIP_RESEND_CALLS).toBeGreaterThan(limit);
    expect(result).toMatchObject({
      goneUserGrantsLeft: false,
      goneUserReceiptsLeft: false,
      agentGrantsLeft: false,
      agentReceiptsLeft: false,
    });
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

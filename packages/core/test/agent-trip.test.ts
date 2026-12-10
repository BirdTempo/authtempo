import { describe, expect, it } from "vitest";
import type { AgentsConfig, AuthConfig, ResolvedConfig } from "../src/config.js";
import { RECEIPT_TRIES, spendUnits } from "../src/engine/agent-budget.js";
import {
  AGENT_DENY_RECEIPTS,
  insertReceipt,
  type ReceiptDraft,
} from "../src/engine/agent-receipts.js";
import {
  AGENT_TOOL_TRIPS,
  AGENT_TRIP_NOTICES,
  TRIP_RECEIPT_TRIES,
  type Trip,
  tripGrant,
} from "../src/engine/agent-trip.js";
import type { AuthEvent } from "../src/observe/port.js";
import { sha256Hex } from "../src/primitives/crypto.js";
import { newId } from "../src/primitives/ids.js";
import {
  AGENT_CANARY_PREFIX,
  type AgentCanaryRow,
  type AgentGrantRow,
  type ModelName,
  type Models,
} from "../src/schema.js";
import type { StorageAdapter, Where } from "../src/storage/port.js";
import {
  type Around,
  grantRow,
  insertFault,
  layered,
  type ReceiptWorld,
  receiptsOf,
  receiptWorld,
  seedChild,
  seedRoot,
} from "./agent-receipts-world.js";
import { makeAuth, recordAddress } from "./helpers.js";

// Plan 14b Task 4: the trip of a grant (`tripGrant`), rulings P-R1, P-R10, P-R14, C18, and
// C24. A root G "planner" (no budget, seq 0) has a child C "coder". K is a canary of G with the
// shape "api-token". Receipts are on with `record: "writes"`. The user has an address.

const RESOURCE = "https://mcp.example.com";
const NOTICE = "A canary of an agent grant of your account was used.";

/** A world with agents on, the events in `events`, and each call of `hooks.agents.tripped` in `hooks`. */
function tripWorld(
  opts: {
    agents?: AgentsConfig;
    extra?: Partial<AuthConfig>;
    around?: Around;
    hook?: () => void;
  } = {},
) {
  const batches: AuthEvent[][] = [];
  const hooks: unknown[] = [];
  const extra: Partial<AuthConfig> = {
    oauth: {
      resources: [RESOURCE],
      scopes: { "mcp:read": "Read your documents" },
      registration: { cimd: false, dynamic: true },
    },
    agents: opts.agents ?? {},
    observe: { sink: { write: (b: readonly AuthEvent[]) => void batches.push([...b]) } },
    // With the canary off, `hooks.agents` is a config error: the hooks would never run.
    ...(opts.agents?.canary === false
      ? {}
      : {
          hooks: {
            agents: {
              tripped: (e: unknown) => {
                hooks.push(e);
                opts.hook?.();
              },
            },
          },
        }),
    ...opts.extra,
  };
  const w = receiptWorld(extra, opts.around);
  /** The configs of other callers on this world. */
  const others: ResolvedConfig[] = [];
  /** A config of another caller with its own `storage`, on the same events, hooks, mail, and clock. */
  const callerOn = (storage: StorageAdapter): ResolvedConfig => {
    const config = makeAuth({
      ...extra,
      storage,
      clock: w.clock,
      mail: { send: async (m) => void w.mail.push(m) },
    }).config;
    others.push(config);
    return config;
  };
  /** Each event so far with the name `name`. */
  const events = async (name: string) => {
    for (const config of [w.config, ...others]) await config.observe.flush();
    return batches.flat().filter((e) => e.name === name);
  };
  return { ...w, hooks, events, callerOn };
}
type TripWorld = ReturnType<typeof tripWorld>;

/** The port calls that write: each update, create, delete, and transaction. */
const writesOf = (calls: readonly string[]) =>
  calls.filter((c) => /^(tx\.)?(update|create|createMany|delete|deleteRows|transaction)\b/.test(c));

/** An update of grant rows by the action of a trip: the end or the taint. */
const actionWrite = (model: string, data: object) =>
  model === "agentGrant" && ("endReason" in data || "taintedBy" in data);

/**
 * Two first trips A and B of one canary on a store with no isolation, the form of D1 and
 * SQLite (review C1). The calls run in one outer memory transaction `o`. Each transaction of a
 * caller opens as a nested transaction of `o`: it takes no lock, each write shows at once, and
 * a throw undoes only its own writes. The order of finding C1: B (the loser) writes its action
 * first; then A writes its action (it changes no row), marks K, and ends its call; then B's
 * mark changes no row.
 */
async function raceOnD1(w: TripWorld, g: AgentGrantRow, trip: () => Trip) {
  let bActed: () => void = () => {};
  const bActedP = new Promise<void>((r) => {
    bActed = r;
  });
  let aDone: () => void = () => {};
  const aDoneP = new Promise<void>((r) => {
    aDone = r;
  });
  let aWaited = false;
  return w.mem.transaction(async (o) => {
    const party = (who: "A" | "B") =>
      w.callerOn(
        layered(o, (s) => ({
          async update<M extends ModelName>(
            model: M,
            where: Where<M>[],
            data: Partial<Omit<Models[M], "id">>,
          ): Promise<number> {
            if (who === "A" && !aWaited && actionWrite(model, data)) {
              aWaited = true;
              await bActedP;
            }
            if (who === "B" && model === "agentCanary") await aDoneP;
            const n = await s.update(model, where, data);
            if (who === "B" && actionWrite(model, data)) bActed();
            return n;
          },
        })),
      );
    const a = party("A");
    const b = party("B");
    const pa = tripGrant(a, g, trip()).then((r) => {
      aDone();
      return r;
    });
    return Promise.all([pa, tripGrant(b, g, trip())]);
  });
}

/** Each try of a receipt number loses, and the row shows no change: `appendReceipt` answers "busy". */
const numberLost: Around = (s) => ({
  async update<M extends ModelName>(
    model: M,
    where: Where<M>[],
    data: Partial<Omit<Models[M], "id">>,
  ): Promise<number> {
    if (model === "agentGrant" && Object.keys(data).join() === "seq") return 0;
    return s.update(model, where, data);
  },
});

/**
 * Ruling C41: before each try of a receipt number (an update of `seq` alone), a rival takes the
 * number and writes its row while `lose(n)` answers true, so the try loses to a real change.
 * `tries.n` counts the tries. The rival writes through the same store, as a parallel deny of
 * another call does on D1, where a transaction has no isolation.
 */
const rivalNumbers =
  (tries: { n: number }, lose: (n: number) => boolean): Around =>
  (s) => ({
    async update<M extends ModelName>(
      model: M,
      where: Where<M>[],
      data: Partial<Omit<Models[M], "id">>,
    ): Promise<number> {
      if (model === "agentGrant" && Object.keys(data).join() === "seq") {
        if (lose(tries.n++)) {
          const id = (where.find((t) => t.field === "id")?.value ?? "") as string;
          const row = await s.findOne("agentGrant", [{ field: "id", op: "eq", value: id }]);
          if (row === null) throw new Error("no grant");
          await s.update("agentGrant", [{ field: "id", op: "eq", value: id }], {
            seq: row.seq + 1,
          });
          await insertReceipt(s, row, row.seq + 1, ["rival"], RIVAL_DENY, row.updatedAt);
        }
      }
      return s.update(model, where, data);
    },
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

/** The user `u_ada` with an address, G, its child C, and the canary K of G. */
async function scene(w: Pick<ReceiptWorld, "mem" | "clock">) {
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

/** The trip of the canary credential `k` at `auth.caller`. */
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

/** A trip of the decoy tool "export" at the use check. */
const viaTool = (use: ReceiptDraft): Trip => ({
  via: "tool",
  reader: "use",
  use,
});

/** Each grant, canary, and receipt row of the store. */
async function rowsOf(w: Pick<ReceiptWorld, "mem">) {
  return {
    grants: await w.mem.findMany("agentGrant", []),
    canaries: await w.mem.findMany("agentCanary", []),
    receipts: await w.mem.findMany("agentReceipt", []),
  };
}

function canaryRow(w: Pick<ReceiptWorld, "mem">, id: string) {
  return w.mem.findOne("agentCanary", [{ field: "id", op: "eq", value: id }]);
}

/** The end of a grant by the canary rule at `at`: an end of core. */
const endedBy = (at: Date) => ({ endedAt: at, endReason: "canary", endedBy: null });

/** The hook event of a trip of G, with each field of contract section 4. */
const hookOf = (g: AgentGrantRow, trip: Trip, action: string, at: Date) => ({
  grantId: g.id,
  rootId: g.rootId,
  userId: g.userId,
  clientId: g.clientId,
  via: trip.via,
  reader: trip.reader,
  action,
  at,
});

describe("tripGrant (plan 14b Task 4)", () => {
  it("trip end: ends G and C, marks K, writes the receipt, and signals once", async () => {
    const w = tripWorld();
    const { g, c, k } = await scene(w);
    const now = w.clock.now();
    const trip = viaCaller(k);
    expect(await tripGrant(w.config, g, trip)).toEqual({ signal: true, action: "end" });
    expect(await grantRow(w, g.id)).toMatchObject({ ...endedBy(now), seq: 1 });
    expect(await grantRow(w, c.id)).toMatchObject({ ...endedBy(now), seq: 0 });
    expect(await canaryRow(w, k.id)).toMatchObject({ trippedAt: now });
    const receipts = await receiptsOf(w, g.id);
    expect(receipts).toHaveLength(1);
    expect(receipts[0]).toMatchObject({
      seq: 1,
      tool: "canary",
      decision: "trip",
      reason: "end",
      units: 0,
      effect: null,
      source: null,
      summary: null,
      detailsHash: null,
      actors: ["planner"],
    });
    expect(await receiptsOf(w, c.id)).toEqual([]);
    expect(await w.events("agents.canary_tripped")).toMatchObject([
      { via: "credential", reader: "caller", action: "end", shape: "api-token" },
    ]);
    expect(await w.events("agents.end")).toMatchObject([{ reason: "canary", count: 2 }]);
    expect(w.hooks).toEqual([hookOf(g, trip, "end", now)]);
    expect(w.mail).toHaveLength(1);
    expect(w.mail[0]?.to).toBe("ada@example.com");
    expect(w.mail[0]?.text).toContain(NOTICE);
  });

  it("trip again: a second trip of K emits the event only, and changes no row", async () => {
    const w = tripWorld();
    const { g, k } = await scene(w);
    expect(await tripGrant(w.config, g, viaCaller(k))).toEqual({ signal: true, action: "end" });
    const before = await rowsOf(w);
    const hooks = w.hooks.length;
    const mails = w.mail.length;
    const ends = (await w.events("agents.end")).length;
    w.clock.advance(60_000);
    w.calls.length = 0;
    expect(await tripGrant(w.config, g, viaCaller(k))).toEqual({ signal: false, action: "end" });
    expect(await rowsOf(w)).toEqual(before);
    expect(await w.events("agents.canary_tripped")).toHaveLength(2);
    expect(await w.events("agents.end")).toHaveLength(ends);
    expect(w.hooks).toHaveLength(hooks);
    expect(w.mail).toHaveLength(mails);
    // One read of K, and no transaction (ruling P-R1: a flood writes nothing).
    expect(w.calls).toEqual(["findOne:agentCanary"]);
  });

  it("a race of two first trips: one signals, and one receipt, one hook, and one mail", async () => {
    const w = tripWorld();
    const { g, k } = await scene(w);
    const answers = await Promise.all([
      tripGrant(w.config, g, viaCaller(k)),
      tripGrant(w.config, g, viaCaller(k)),
    ]);
    expect(answers.map((a) => a.signal).sort()).toEqual([false, true]);
    expect((await receiptsOf(w, g.id)).map((r) => r.seq)).toEqual([1]);
    expect(await grantRow(w, g.id)).toMatchObject({ seq: 1 });
    expect(w.hooks).toHaveLength(1);
    expect(w.mail).toHaveLength(1);
    expect(await w.events("agents.canary_tripped")).toHaveLength(2);
  });

  it("read-only: taints G and C by the canary mark, and both stay live", async () => {
    const w = tripWorld({ agents: { canary: { onTrip: "read-only" } } });
    const { g, c, k } = await scene(w);
    const now = w.clock.now();
    expect(await tripGrant(w.config, g, viaCaller(k))).toEqual({
      signal: true,
      action: "read-only",
    });
    for (const id of [g.id, c.id])
      expect(await grantRow(w, id)).toMatchObject({
        taintedBy: "canary",
        taintedAt: now,
        endedAt: null,
      });
    expect(await w.events("agents.taint")).toMatchObject([{ change: "set" }]);
    expect(await w.events("agents.end")).toEqual([]);
    expect((await receiptsOf(w, g.id)).map((r) => r.reason)).toEqual(["read-only"]);
  });

  it("read-only marks over a taint of a use (ruling A49): a child that its own use tainted gets the canary mark and the time of the trip", async () => {
    const w = tripWorld({ agents: { canary: { onTrip: "read-only" } } });
    const { g, c, k } = await scene(w);
    const first = w.clock.now();
    // C reads content from an untrusted source: the one update of its use sets the mark.
    const step = { receipt: null, taint: "mail", clean: false };
    expect(await spendUnits(w.config, c, 0, step)).toBe("spent");
    expect(await grantRow(w, c.id)).toMatchObject({ taintedBy: "mail", taintedAt: first });
    w.clock.advance(60_000);
    expect(await tripGrant(w.config, g, viaCaller(k))).toMatchObject({ signal: true });
    // Ruling A49 changes the first-mark rule for a trip: the canary mark replaces the tool name,
    // so a write on C is denied and is not open to an approval.
    expect(await grantRow(w, c.id)).toMatchObject({
      taintedBy: "canary",
      taintedAt: w.clock.now(),
    });
    expect(await grantRow(w, g.id)).toMatchObject({
      taintedBy: "canary",
      taintedAt: w.clock.now(),
    });
  });

  it("read-only on an ended grant (final review 3, M2): taints no ended row, and still signals", async () => {
    const w = tripWorld({ agents: { canary: { onTrip: "read-only" } } });
    const { g, c, k } = await scene(w);
    // The user ended G and C before a reader found the canary of G.
    const ended = {
      endedAt: w.clock.now(),
      endReason: "user" as const,
      endedBy: null,
      updatedAt: w.clock.now(),
    };
    await w.mem.update("agentGrant", [{ field: "rootId", op: "eq", value: g.rootId }], ended);
    const before = { g: await grantRow(w, g.id), c: await grantRow(w, c.id) };
    w.clock.advance(60_000);
    expect(await tripGrant(w.config, g, viaCaller(k))).toEqual({
      signal: true,
      action: "read-only",
    });
    expect(await grantRow(w, g.id)).toEqual({ ...before.g, seq: 1 });
    expect(await grantRow(w, c.id)).toEqual(before.c);
    expect(await w.events("agents.taint")).toEqual([]);
    expect((await receiptsOf(w, g.id)).map((r) => r.reason)).toEqual(["read-only"]);
    expect(w.hooks).toHaveLength(1);
    expect(w.mail).toHaveLength(1);
  });

  it("report: changes no grant, and writes the receipt, the hook, and the mail", async () => {
    const w = tripWorld({ agents: { canary: { onTrip: "report" } } });
    const { g, c, k } = await scene(w);
    expect(await tripGrant(w.config, g, viaCaller(k))).toEqual({ signal: true, action: "report" });
    expect(await grantRow(w, g.id)).toEqual({ ...g, seq: 1 });
    expect(await grantRow(w, c.id)).toEqual(c);
    expect((await receiptsOf(w, g.id)).map((r) => r.reason)).toEqual(["report"]);
    expect(w.hooks).toHaveLength(1);
    expect(w.mail).toHaveLength(1);
  });

  it("tool report: the receipt has the tool of the use, the hook runs, and no mail goes", async () => {
    const w = tripWorld({ agents: { canary: { onTrip: "report" } } });
    const { g } = await scene(w);
    const use = await exportUse();
    const trip = viaTool(use);
    expect(await tripGrant(w.config, g, trip)).toEqual({ signal: true, action: "report" });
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
      reason: "report",
    });
    expect(w.hooks).toEqual([hookOf(g, trip, "report", w.clock.now())]);
    expect(w.mail).toEqual([]);
    const [event] = await w.events("agents.canary_tripped");
    expect(event).toMatchObject({ via: "tool", reader: "use", action: "report" });
    expect(Object.keys(event ?? {})).not.toContain("shape");
  });

  it("tool end: ends G, runs the hook, and sends one mail", async () => {
    const w = tripWorld();
    const { g, c } = await scene(w);
    expect(await tripGrant(w.config, g, viaTool(await exportUse()))).toEqual({
      signal: true,
      action: "end",
    });
    expect(await grantRow(w, g.id)).toMatchObject(endedBy(w.clock.now()));
    expect(await grantRow(w, c.id)).toMatchObject(endedBy(w.clock.now()));
    expect(w.hooks).toHaveLength(1);
    expect(w.mail).toHaveLength(1);
  });

  it("second run (R18): a child inserted after the first end update ends too", async () => {
    const late: { add: (() => Promise<unknown>) | null } = { add: null };
    const around: Around = (s) => ({
      async update<M extends ModelName>(
        model: M,
        where: Where<M>[],
        data: Partial<Omit<Models[M], "id">>,
      ): Promise<number> {
        const n = await s.update(model, where, data);
        const add = late.add;
        if (model === "agentGrant" && "endReason" in data && add !== null) {
          late.add = null;
          await add();
        }
        return n;
      },
    });
    const w = tripWorld({ around });
    const { g, k } = await scene(w);
    let d: AgentGrantRow | null = null;
    // A delegation that read G live commits its child after the snapshot of the first end.
    late.add = async () => {
      d = await seedChild(w, g, { agentName: "tester" });
    };
    expect(await tripGrant(w.config, g, viaCaller(k))).toEqual({ signal: true, action: "end" });
    const child = d as AgentGrantRow | null;
    if (child === null) throw new Error("the double added no child");
    expect(await grantRow(w, child.id)).toMatchObject(endedBy(w.clock.now()));
    expect(await w.events("agents.end")).toMatchObject([
      { reason: "canary", count: 2 },
      { reason: "canary", count: 1 },
    ]);
  });

  it("hook throws: the same answer and rows, and one log line", async () => {
    const w = tripWorld({
      hook: () => {
        throw new Error("hook down");
      },
    });
    const { g, c, k } = await scene(w);
    expect(await tripGrant(w.config, g, viaCaller(k))).toEqual({ signal: true, action: "end" });
    expect(await grantRow(w, g.id)).toMatchObject(endedBy(w.clock.now()));
    expect(await grantRow(w, c.id)).toMatchObject(endedBy(w.clock.now()));
    expect(await receiptsOf(w, g.id)).toHaveLength(1);
    expect(await w.events("hook.after_failed")).toMatchObject([{ hook: "agents.tripped" }]);
    expect(w.mail).toHaveLength(1);
  });

  it("notices off: no mail; the hook and the event fire", async () => {
    const w = tripWorld({ extra: { account: { notices: false } } });
    const { g, k } = await scene(w);
    expect(await tripGrant(w.config, g, viaCaller(k))).toEqual({ signal: true, action: "end" });
    expect(w.mail).toEqual([]);
    expect(w.hooks).toHaveLength(1);
    expect(await w.events("agents.canary_tripped")).toHaveLength(1);
  });

  it("gone user (C24): the trip acts, records, and signals, and sends no mail", async () => {
    const w = tripWorld();
    const { g, c, k } = await scene(w);
    // The account delete keeps the grant rows and the canary for the sweep (ruling C2).
    await w.mem.delete("user", [{ field: "id", op: "eq", value: "u_ada" }]);
    expect(await tripGrant(w.config, g, viaCaller(k))).toEqual({ signal: true, action: "end" });
    expect(await grantRow(w, g.id)).toMatchObject(endedBy(w.clock.now()));
    expect(await grantRow(w, c.id)).toMatchObject(endedBy(w.clock.now()));
    expect((await receiptsOf(w, g.id)).map((r) => r.decision)).toEqual(["trip"]);
    expect(await w.events("agents.canary_tripped")).toHaveLength(1);
    expect(w.hooks).toHaveLength(1);
    expect(w.mail).toEqual([]);
  });

  it("receipts off: the trip acts and writes no receipt", async () => {
    const w = tripWorld({ agents: { receipts: false } });
    const { g, k } = await scene(w);
    expect(await tripGrant(w.config, g, viaCaller(k))).toEqual({ signal: true, action: "end" });
    expect(await receiptsOf(w, g.id)).toEqual([]);
    expect(await grantRow(w, g.id)).toMatchObject({ ...endedBy(w.clock.now()), seq: 0 });
  });

  it("canary off: a trip writes nothing and signals nothing (as ruling P-R15)", async () => {
    const w = tripWorld({ agents: { canary: false } });
    const { g, k } = await scene(w);
    const before = await rowsOf(w);
    w.calls.length = 0;
    expect(await tripGrant(w.config, g, viaCaller(k))).toEqual({ signal: false, action: "report" });
    expect(await rowsOf(w)).toEqual(before);
    expect(w.calls).toEqual([]);
    expect(await w.events("agents.canary_tripped")).toEqual([]);
    expect(w.mail).toEqual([]);
  });
});

// Ruling C27 (review of Task 4, C1 and I1): a trip never undoes its action. One transaction
// holds the action and the canary mark; the receipt comes after the commit.
describe("a trip keeps its action (ruling C27)", () => {
  it("race on D1: the loser ends G and C first, the winner marks K; the end stays, one signal", async () => {
    const w = tripWorld();
    const { g, c, k } = await scene(w);
    const [a, b] = await raceOnD1(w, g, () => viaCaller(k));
    expect([a.signal, b.signal]).toEqual([true, false]);
    for (const id of [g.id, c.id])
      expect(await grantRow(w, id)).toMatchObject(endedBy(w.clock.now()));
    expect(await canaryRow(w, k.id)).toMatchObject({ trippedAt: w.clock.now() });
    expect((await receiptsOf(w, g.id)).map((r) => [r.seq, r.reason])).toEqual([[1, "end"]]);
    expect(await grantRow(w, g.id)).toMatchObject({ seq: 1 });
    expect(w.mail).toHaveLength(1);
    expect(w.hooks).toHaveLength(1);
    // The loser ended both rows, so it emits the one end event.
    expect(await w.events("agents.end")).toMatchObject([{ reason: "canary", count: 2 }]);
    expect(await w.events("agents.canary_tripped")).toHaveLength(2);
  });

  it("race on D1 with read-only: G and C stay tainted by the canary mark, one signal", async () => {
    const w = tripWorld({ agents: { canary: { onTrip: "read-only" } } });
    const { g, c, k } = await scene(w);
    const [a, b] = await raceOnD1(w, g, () => viaCaller(k));
    expect([a.signal, b.signal]).toEqual([true, false]);
    for (const id of [g.id, c.id])
      expect(await grantRow(w, id)).toMatchObject({
        taintedBy: "canary",
        taintedAt: w.clock.now(),
        endedAt: null,
      });
    expect((await receiptsOf(w, g.id)).map((r) => [r.seq, r.reason])).toEqual([[1, "read-only"]]);
    expect(w.mail).toHaveLength(1);
    expect(w.hooks).toHaveLength(1);
  });

  it("receipt busy: each number try loses; the trip stands, signals, and writes one log line", async () => {
    const w = tripWorld({ around: numberLost });
    const { g, c, k } = await scene(w);
    const trip = viaCaller(k);
    expect(await tripGrant(w.config, g, trip)).toEqual({ signal: true, action: "end" });
    for (const id of [g.id, c.id])
      expect(await grantRow(w, id)).toMatchObject(endedBy(w.clock.now()));
    expect(await canaryRow(w, k.id)).toMatchObject({ trippedAt: w.clock.now() });
    expect(await w.mem.findMany("agentReceipt", [])).toEqual([]);
    expect(await grantRow(w, g.id)).toMatchObject({ seq: 0 });
    expect(await w.events("agents.canary_tripped")).toHaveLength(1);
    expect(w.hooks).toEqual([hookOf(g, trip, "end", w.clock.now())]);
    expect(w.mail).toHaveLength(1);
    expect(await w.events("agents.receipt_failed")).toMatchObject([
      { rowId: g.id, errorName: "ReceiptBusyError" },
    ]);
  });

  it("receipt insert throws: the trip stands, the number goes back, and one log line", async () => {
    const w = tripWorld({ around: insertFault });
    const { g, c, k } = await scene(w);
    expect(await tripGrant(w.config, g, viaCaller(k))).toEqual({ signal: true, action: "end" });
    for (const id of [g.id, c.id])
      expect(await grantRow(w, id)).toMatchObject(endedBy(w.clock.now()));
    expect(await canaryRow(w, k.id)).toMatchObject({ trippedAt: w.clock.now() });
    expect(await w.mem.findMany("agentReceipt", [])).toEqual([]);
    // The insert and its number are one transaction: no number with no row.
    expect(await grantRow(w, g.id)).toMatchObject({ seq: 0 });
    expect(await w.events("agents.canary_tripped")).toHaveLength(1);
    expect(w.hooks).toHaveLength(1);
    expect(w.mail).toHaveLength(1);
    expect(await w.events("agents.receipt_failed")).toMatchObject([
      { rowId: g.id, errorName: "Error" },
    ]);
  });

  it("C41: a trip whose receipt loses each of its TRIP_RECEIPT_TRIES tries stands, takes no number, and emits one agents.receipt_failed", async () => {
    expect(TRIP_RECEIPT_TRIES).toBeLessThan(RECEIPT_TRIES);
    const tries = { n: 0 };
    const w = tripWorld({ around: rivalNumbers(tries, () => true) });
    const { g, c, k } = await scene(w);
    const trip = viaCaller(k);
    expect(await tripGrant(w.config, g, trip)).toEqual({ signal: true, action: "end" });
    for (const id of [g.id, c.id])
      expect(await grantRow(w, id)).toMatchObject(endedBy(w.clock.now()));
    expect(await canaryRow(w, k.id)).toMatchObject({ trippedAt: w.clock.now() });
    // Each try of the trip lost to a rival number: each row is a rival's, each number has its row.
    expect(tries.n).toBe(TRIP_RECEIPT_TRIES);
    const rows = await receiptsOf(w, g.id);
    expect(rows.map((r) => [r.seq, r.actors])).toEqual(
      upTo(TRIP_RECEIPT_TRIES).map((n) => [n, ["rival"]]),
    );
    expect(await grantRow(w, g.id)).toMatchObject({ seq: TRIP_RECEIPT_TRIES });
    expect(await w.events("agents.canary_tripped")).toHaveLength(1);
    expect(w.hooks).toEqual([hookOf(g, trip, "end", w.clock.now())]);
    expect(w.mail).toHaveLength(1);
    expect(await w.events("agents.receipt_failed")).toMatchObject([
      { rowId: g.id, errorName: "ReceiptBusyError" },
    ]);
  });

  it("C41: a trip whose receipt wins at its last allowed try writes the receipt", async () => {
    const tries = { n: 0 };
    const w = tripWorld({ around: rivalNumbers(tries, (n) => n < TRIP_RECEIPT_TRIES - 1) });
    const { g, k } = await scene(w);
    expect(await tripGrant(w.config, g, viaCaller(k))).toEqual({ signal: true, action: "end" });
    expect(tries.n).toBe(TRIP_RECEIPT_TRIES);
    expect((await receiptsOf(w, g.id)).at(-1)).toMatchObject({
      seq: TRIP_RECEIPT_TRIES,
      decision: "trip",
      reason: "end",
      actors: ["planner"],
    });
    expect(await w.events("agents.receipt_failed")).toEqual([]);
  });

  it("the type of a trip (ruling C29): a credential needs its canary row; a tool comes from the use check", async () => {
    // @ts-expect-error A credential trip with no canary row has no bound of ruling P-R1.
    const noCanary: Trip = { via: "credential", reader: "caller", shape: "api-token" };
    // @ts-expect-error A tool trip comes from the use check only.
    const toolAtCaller: Trip = { via: "tool", reader: "caller", use: await exportUse() };
    expect([noCanary.via, toolAtCaller.via]).toEqual(["credential", "tool"]);
  });

  it("a repeat of a tripped canary: one event and zero storage writes", async () => {
    const w = tripWorld();
    const { g, k } = await scene(w);
    await tripGrant(w.config, g, viaCaller(k));
    const events = (await w.events("agents.canary_tripped")).length;
    w.calls.length = 0;
    expect(await tripGrant(w.config, g, viaCaller(k))).toEqual({ signal: false, action: "end" });
    expect(writesOf(w.calls)).toEqual([]);
    expect(w.calls).toHaveLength(1);
    expect(await w.events("agents.canary_tripped")).toHaveLength(events + 1);
  });
});

/** The numbers 1 to `n`. */
const upTo = (n: number) => Array.from({ length: n }, (_, i) => i + 1);

/** The fault of a store double. Its name goes to the fault event as `errorName`. */
class StoreFaultError extends Error {
  constructor() {
    super("store fault");
    this.name = "StoreFaultError";
  }
}

/**
 * Ruling C42: a store double that throws `StoreFaultError` at the `n`th call `call` (as
 * `<method>:<model>`), also inside a transaction (with `layered`). Each other call passes.
 * `fired` counts the throws.
 */
function faultAt(call: `${"update" | "findOne"}:${ModelName}`, n: number) {
  const state = { seen: 0, fired: 0 };
  const hit = (method: string, model: string) => {
    if (`${method}:${model}` !== call || ++state.seen !== n) return false;
    state.fired++;
    return true;
  };
  const around: Around = (s) => ({
    async update<M extends ModelName>(
      model: M,
      where: Where<M>[],
      data: Partial<Omit<Models[M], "id">>,
    ): Promise<number> {
      if (hit("update", model)) throw new StoreFaultError();
      return s.update(model, where, data);
    },
    async findOne<M extends ModelName>(model: M, where: Where<M>[]): Promise<Models[M] | null> {
      if (hit("findOne", model)) throw new StoreFaultError();
      return s.findOne(model, where);
    },
  });
  return { around, fired: () => state.fired };
}

// Ruling C42 (Task 14, defect D1): after the commit of a trip, a throw of one step does not stop
// the steps after it, and `tripGrant` answers as for a trip with no fault. A fault before the
// commit or inside the transaction still rejects, and leaves the canary to trip again.
describe("each step of a trip after its commit stands alone (ruling C42)", () => {
  it("a throw at the second run of the end: the grant is ended, K is marked, and the receipt, the event, the hook, and the mail each run once", async () => {
    // Call 1 of `update:agentGrant` is the owed write (plan 14c, ruling A14), call 2 the end, and
    // call 3 the second run.
    const fault = faultAt("update:agentGrant", 3);
    const w = tripWorld({ around: fault.around });
    const { g, c, k } = await scene(w);
    const trip = viaCaller(k);
    await expect(tripGrant(w.config, g, trip)).resolves.toEqual({ signal: true, action: "end" });
    expect(fault.fired()).toBe(1);
    for (const id of [g.id, c.id])
      expect(await grantRow(w, id)).toMatchObject(endedBy(w.clock.now()));
    expect(await canaryRow(w, k.id)).toMatchObject({ trippedAt: w.clock.now() });
    expect((await receiptsOf(w, g.id)).map((r) => [r.seq, r.decision])).toEqual([[1, "trip"]]);
    expect(await w.events("agents.end")).toMatchObject([{ reason: "canary", count: 2 }]);
    expect(await w.events("agents.canary_tripped")).toHaveLength(1);
    expect(w.hooks).toEqual([hookOf(g, trip, "end", w.clock.now())]);
    expect(w.mail).toHaveLength(1);
    expect(await w.events("agents.trip_failed")).toMatchObject([
      { rowId: k.id, errorName: "StoreFaultError" },
    ]);
    expect(await w.events("agents.receipt_failed")).toEqual([]);
  });

  it("a throw at the user read of the notice: the trip signals with the receipt and the hook, and sends no mail", async () => {
    const fault = faultAt("findOne:user", 1);
    const w = tripWorld({ around: fault.around });
    const { g, c, k } = await scene(w);
    await expect(tripGrant(w.config, g, viaCaller(k))).resolves.toEqual({
      signal: true,
      action: "end",
    });
    expect(fault.fired()).toBe(1);
    for (const id of [g.id, c.id])
      expect(await grantRow(w, id)).toMatchObject(endedBy(w.clock.now()));
    expect(await canaryRow(w, k.id)).toMatchObject({ trippedAt: w.clock.now() });
    expect((await receiptsOf(w, g.id)).map((r) => r.decision)).toEqual(["trip"]);
    expect(await w.events("agents.canary_tripped")).toHaveLength(1);
    expect(w.hooks).toHaveLength(1);
    expect(w.mail).toEqual([]);
    expect(await w.events("agents.trip_failed")).toMatchObject([
      { rowId: k.id, errorName: "StoreFaultError" },
    ]);
  });

  it("a throw of the limiter in a tool trip that changed no row: past the cap (the event only), and one agents.trip_failed with the grant as rowId (review N2)", async () => {
    const w = tripWorld({
      agents: { canary: { onTrip: "report" } },
      extra: {
        limiter: {
          allow: async () => {
            throw new StoreFaultError();
          },
        },
      },
    });
    const { g } = await scene(w);
    const before = await rowsOf(w);
    await expect(tripGrant(w.config, g, viaTool(await exportUse()))).resolves.toEqual({
      signal: false,
      action: "report",
    });
    expect(await rowsOf(w)).toEqual(before);
    expect(await w.events("agents.canary_tripped")).toMatchObject([
      { via: "tool", reader: "use", action: "report" },
    ]);
    expect(w.hooks).toEqual([]);
    expect(w.mail).toEqual([]);
    const failed = await w.events("agents.trip_failed");
    // A tool trip has no canary, so the event names the grant of the call (review N2).
    expect(failed).toMatchObject([{ rowId: g.id, errorName: "StoreFaultError" }]);
  });

  it("a throw of the action (the end): tripGrant rejects, with no end, no mark, and no signal; the next trip signals", async () => {
    // Ruling C45: a fault of the action rejects with no mark. A fault of the mark is below.
    // Call 1 of `update:agentGrant` is the owed write (plan 14c, ruling A14); call 2 is the end.
    const fault = faultAt("update:agentGrant", 2);
    const w = tripWorld({ around: fault.around });
    const { g, c, k } = await scene(w);
    const t0 = w.clock.now();
    await expect(tripGrant(w.config, g, viaCaller(k))).rejects.toThrow(StoreFaultError);
    expect(fault.fired()).toBe(1);
    // G holds the owed signal for the sweep (agent-trip-owed.test.ts), and nothing else changed.
    const owed = {
      tripDueAt: new Date(t0.getTime() + 300_000),
      tripOwed: {
        at: t0.toISOString(),
        action: "end",
        via: "credential",
        reader: "caller",
        shape: "api-token",
        canaryId: k.id,
      },
    };
    expect(await grantRow(w, g.id)).toEqual({ ...g, ...owed });
    expect(await grantRow(w, c.id)).toEqual(c);
    expect(await canaryRow(w, k.id)).toMatchObject({ trippedAt: null });
    expect(await receiptsOf(w, g.id)).toEqual([]);
    expect(await w.events("agents.end")).toEqual([]);
    expect(await w.events("agents.canary_tripped")).toEqual([]);
    expect(await w.events("agents.trip_failed")).toEqual([]);
    expect(w.hooks).toEqual([]);
    expect(w.mail).toEqual([]);
    // The canary has no mark, so the next use trips again. It does not own the owed fields
    // (ruling A15), so it leaves them for the sweep.
    expect(await tripGrant(w.config, g, viaCaller(k))).toEqual({ signal: true, action: "end" });
    expect(w.hooks).toHaveLength(1);
    expect(await grantRow(w, g.id)).toMatchObject(owed);
  });
});

/**
 * Ruling C45 (final review 2, I1): the order of the finding on a store with no isolation, the
 * form of D1 and SQLite. Trip A ends G and C. Trip B's end then changes 0 rows; B marks K and
 * signals. Then the mark update of A throws a store fault. The calls run in one outer memory
 * transaction `o`, as in `raceOnD1`: a transaction of a caller is a nested one of `o`, and its
 * throw undoes each row that it wrote, as the undo log of D1 does for a column that no other
 * call wrote. The answer of A: its error, or its answer.
 */
async function markFaultAfterRival(w: TripWorld, g: AgentGrantRow, k: AgentCanaryRow) {
  let aActed: () => void = () => {};
  const aActedP = new Promise<void>((r) => {
    aActed = r;
  });
  let bDone: () => void = () => {};
  const bDoneP = new Promise<void>((r) => {
    bDone = r;
  });
  return w.mem.transaction(async (o) => {
    const party = (who: "A" | "B") =>
      w.callerOn(
        layered(o, (s) => ({
          async update<M extends ModelName>(
            model: M,
            where: Where<M>[],
            data: Partial<Omit<Models[M], "id">>,
          ): Promise<number> {
            if (who === "B" && actionWrite(model, data)) await aActedP;
            if (who === "A" && model === "agentCanary") {
              await bDoneP;
              throw new StoreFaultError();
            }
            const n = await s.update(model, where, data);
            if (who === "A" && actionWrite(model, data)) aActed();
            return n;
          },
        })),
      );
    const a = party("A");
    const b = party("B");
    const pa = tripGrant(a, g, viaCaller(k)).then(
      (answer) => ({ answer }),
      (e: unknown) => ({ error: e }),
    );
    const pb = tripGrant(b, g, viaCaller(k)).then((r) => {
      bDone();
      return r;
    });
    return Promise.all([pa, pb]);
  });
}

// Ruling C45 (final review 2, I1; replaces the transaction of C27): the action and the mark of a
// trip are two writes with no transaction, the action first. A fault of the mark rejects with the
// action done, and the next use of the value marks and signals.
describe("the action and the mark are two writes (ruling C45)", () => {
  it("the order of the finding on D1: A ends G, B marks K and signals, A's mark throws: G and C stay ended, and one call signalled", async () => {
    const w = tripWorld();
    const { g, c, k } = await scene(w);
    const [a, b] = await markFaultAfterRival(w, g, k);
    expect(a).toEqual({ error: expect.any(StoreFaultError) });
    expect(b).toEqual({ signal: true, action: "end" });
    for (const id of [g.id, c.id])
      expect(await grantRow(w, id)).toMatchObject(endedBy(w.clock.now()));
    expect(await canaryRow(w, k.id)).toMatchObject({ trippedAt: w.clock.now() });
    expect((await receiptsOf(w, g.id)).map((r) => [r.seq, r.reason])).toEqual([[1, "end"]]);
    expect(w.hooks).toHaveLength(1);
    expect(w.mail).toHaveLength(1);
    // A ended both rows, so A emits the one end event, also when its mark then fails.
    expect(await w.events("agents.end")).toMatchObject([{ reason: "canary", count: 2 }]);
    expect(await w.events("agents.canary_tripped")).toHaveLength(1);
  });

  it("a throw of the mark with no rival: the call rejects, G and C are ended, K has no mark; the next use marks K and signals one time", async () => {
    const fault = faultAt("update:agentCanary", 1);
    const w = tripWorld({ around: fault.around });
    const { g, c, k } = await scene(w);
    const trip = viaCaller(k);
    await expect(tripGrant(w.config, g, trip)).rejects.toThrow(StoreFaultError);
    expect(fault.fired()).toBe(1);
    const at = w.clock.now();
    for (const id of [g.id, c.id]) expect(await grantRow(w, id)).toMatchObject(endedBy(at));
    expect(await canaryRow(w, k.id)).toMatchObject({ trippedAt: null });
    expect(await receiptsOf(w, g.id)).toEqual([]);
    expect(await w.events("agents.end")).toMatchObject([{ reason: "canary", count: 2 }]);
    expect(await w.events("agents.canary_tripped")).toEqual([]);
    expect(await w.events("agents.trip_failed")).toEqual([]);
    expect(w.hooks).toEqual([]);
    expect(w.mail).toEqual([]);
    // The next use of the value: the end changes no row, the mark takes K, and the trip signals.
    w.clock.advance(60_000);
    expect(await tripGrant(w.config, g, trip)).toEqual({ signal: true, action: "end" });
    for (const id of [g.id, c.id]) expect(await grantRow(w, id)).toMatchObject(endedBy(at));
    expect(await canaryRow(w, k.id)).toMatchObject({ trippedAt: w.clock.now() });
    expect((await receiptsOf(w, g.id)).map((r) => [r.seq, r.reason])).toEqual([[1, "end"]]);
    expect(w.hooks).toEqual([hookOf(g, trip, "end", w.clock.now())]);
    expect(w.mail).toHaveLength(1);
    expect(await w.events("agents.end")).toHaveLength(1);
    expect(await w.events("agents.canary_tripped")).toHaveLength(1);
    // A third use is a repeat: the event only.
    expect(await tripGrant(w.config, g, trip)).toEqual({ signal: false, action: "end" });
    expect(w.hooks).toHaveLength(1);
    expect(w.mail).toHaveLength(1);
  });
});

// Ruling C28 (review of Task 4, I2): a tool trip whose action changed a grant row signals. A
// tool trip whose action changed no row passes a limiter first: inside the cap the receipt and
// the hook, with no mail; past the cap the event only. Ruling C48 moves it from agents-deny:grant
// to its own family agents-trip:grant (AGENT_TOOL_TRIPS).
describe("the bound of a tool trip (rulings C28 and C48)", () => {
  it("report: calls 1 to 60 write a receipt and call the hook with no mail; call 61 emits the event only", async () => {
    const w = tripWorld({ agents: { canary: { onTrip: "report" } } });
    const { g } = await scene(w);
    const other = await seedRoot(w, { agentName: "other" });
    const trip = viaTool(await exportUse());
    // Ruling C48: the same number as the deny cap, on a family of its own.
    expect(AGENT_TOOL_TRIPS).toEqual({ seconds: 60, max: 60 });
    expect(AGENT_TOOL_TRIPS).toEqual(AGENT_DENY_RECEIPTS);
    const signals: boolean[] = [];
    for (let i = 0; i < 61; i++) signals.push((await tripGrant(w.config, g, trip)).signal);
    expect(signals).toEqual([...Array(60).fill(true), false]);
    expect((await receiptsOf(w, g.id)).map((r) => r.seq)).toEqual(upTo(60));
    expect(w.hooks).toHaveLength(60);
    expect(w.mail).toEqual([]);
    expect(await w.events("agents.canary_tripped")).toHaveLength(61);
    expect(await w.events("limit.hit")).toMatchObject([{ family: "agents-trip:grant" }]);
    // The cap counts for each grant: another grant is not affected.
    expect(await tripGrant(w.config, other, trip)).toEqual({ signal: true, action: "report" });
    expect((await receiptsOf(w, other.id)).map((r) => r.seq)).toEqual([1]);
    expect(w.hooks).toHaveLength(61);
  });

  it("read-only: call 1 taints, signals, and mails; calls 2 and later follow the cap rule", async () => {
    const w = tripWorld({ agents: { canary: { onTrip: "read-only" } } });
    const { g, c } = await scene(w);
    const trip = viaTool(await exportUse());
    expect(await tripGrant(w.config, g, trip)).toEqual({ signal: true, action: "read-only" });
    for (const id of [g.id, c.id])
      expect(await grantRow(w, id)).toMatchObject({ taintedBy: "canary" });
    expect(w.mail).toHaveLength(1);
    expect(w.hooks).toHaveLength(1);
    // Calls 2 to 62: the grant is tainted, so the action changes no row. The cap gives 60.
    const signals: boolean[] = [];
    for (let i = 0; i < 61; i++) signals.push((await tripGrant(w.config, g, trip)).signal);
    expect(signals).toEqual([...Array(60).fill(true), false]);
    expect(w.mail).toHaveLength(1);
    expect(w.hooks).toHaveLength(61);
    expect((await receiptsOf(w, g.id)).map((r) => r.seq)).toEqual(upTo(61));
    expect(await w.events("agents.taint")).toHaveLength(1);
  });

  it("end: call 1 ends and signals with the mail; a later call on the ended grant follows the cap rule", async () => {
    const w = tripWorld();
    const { g } = await scene(w);
    const trip = viaTool(await exportUse());
    expect(await tripGrant(w.config, g, trip)).toEqual({ signal: true, action: "end" });
    expect(await grantRow(w, g.id)).toMatchObject(endedBy(w.clock.now()));
    expect(w.mail).toHaveLength(1);
    expect(await tripGrant(w.config, g, trip)).toEqual({ signal: true, action: "end" });
    expect(w.mail).toHaveLength(1);
    expect(w.hooks).toHaveLength(2);
    expect((await receiptsOf(w, g.id)).map((r) => r.seq)).toEqual([1, 2]);
  });
});

/** A canary of the shape "api-token" of `grant`, as the mint writes it. */
async function canaryFor(w: Pick<ReceiptWorld, "mem" | "clock">, grant: AgentGrantRow) {
  const now = w.clock.now();
  return w.mem.create("agentCanary", {
    id: AGENT_CANARY_PREFIX + newId(now),
    grantId: grant.id,
    userId: grant.userId,
    // The hash of a value that the test makes at run time. No test holds a canary value.
    valueHash: await sha256Hex(`tk_${newId(now)}`),
    shape: "api-token",
    trippedAt: null,
    createdAt: now,
    updatedAt: now,
  });
}

/** The user `id` with the address `email`. */
async function userOf(w: Pick<ReceiptWorld, "mem" | "clock">, id: string, email: string) {
  const now = w.clock.now();
  await w.mem.create("user", {
    id,
    email: recordAddress(email),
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

/** `n` new root grants of `u_ada`, each with one canary. */
async function rootsWithCanaries(w: TripWorld, n: number) {
  const out: { g: AgentGrantRow; k: AgentCanaryRow }[] = [];
  for (let i = 0; i < n; i++) {
    const g = await seedRoot(w);
    out.push({ g, k: await canaryFor(w, g) });
  }
  return out;
}

// Ruling C44 (Task 14, I2): the notice of a trip has a bound for each user, the limiter family
// agents-trip:user keyed by the user id (AGENT_TRIP_NOTICES). Past it a trip sends no mail; the
// action, the receipt, the event, and the hook do not change.
describe("the bound of the trip notices of one user (ruling C44)", () => {
  it("six first trips of six canaries of one user in one hour: 5 mails, 6 hook calls, 6 receipts, and 6 events", async () => {
    expect(AGENT_TRIP_NOTICES).toEqual({ seconds: 3600, max: 5 });
    const w = tripWorld();
    await scene(w);
    const roots = await rootsWithCanaries(w, 6);
    for (const { g, k } of roots) {
      expect(await tripGrant(w.config, g, viaCaller(k))).toEqual({ signal: true, action: "end" });
      w.clock.advance(60_000);
    }
    expect(w.mail).toHaveLength(AGENT_TRIP_NOTICES.max);
    expect(w.hooks).toHaveLength(6);
    for (const { g } of roots)
      expect((await receiptsOf(w, g.id)).map((r) => r.decision)).toEqual(["trip"]);
    expect(await w.events("agents.canary_tripped")).toHaveLength(6);
    expect(await w.events("limit.hit")).toMatchObject([{ family: "agents-trip:user" }]);
    for (const { g } of roots)
      expect(await grantRow(w, g.id)).toMatchObject({ endReason: "canary" });
    // A new window: the next trip mails again.
    w.clock.advance(AGENT_TRIP_NOTICES.seconds * 1000);
    const [next] = await rootsWithCanaries(w, 1);
    if (!next) throw new Error("no root");
    await tripGrant(w.config, next.g, viaCaller(next.k));
    expect(w.mail).toHaveLength(AGENT_TRIP_NOTICES.max + 1);
  });

  it("another user is not affected: the mail of a trip of bob goes after ada used each of hers", async () => {
    const w = tripWorld();
    await scene(w);
    for (const { g, k } of await rootsWithCanaries(w, 6))
      await tripGrant(w.config, g, viaCaller(k));
    expect(w.mail).toHaveLength(AGENT_TRIP_NOTICES.max);
    await userOf(w, "u_bob", "bob@example.com");
    const g = await seedRoot(w, { userId: "u_bob" });
    expect(await tripGrant(w.config, g, viaCaller(await canaryFor(w, g)))).toEqual({
      signal: true,
      action: "end",
    });
    expect(w.mail.map((m) => m.to).slice(-1)).toEqual(["bob@example.com"]);
    expect(w.mail).toHaveLength(AGENT_TRIP_NOTICES.max + 1);
  });

  it("notices off: the trip calls no limiter; notices on: one call, on the key of the user", async () => {
    for (const notices of [false, true]) {
      const keys: string[] = [];
      const w = tripWorld({
        extra: {
          ...(notices ? {} : { account: { notices: false } }),
          limiter: {
            allow: async (key: string) => {
              keys.push(key);
              return true;
            },
          },
        },
      });
      const { g, k } = await scene(w);
      expect(await tripGrant(w.config, g, viaCaller(k))).toEqual({ signal: true, action: "end" });
      expect({ notices, keys }).toEqual({
        notices,
        keys: notices ? ["agents-trip:user:u_ada"] : [],
      });
      expect(w.mail).toHaveLength(notices ? 1 : 0);
      expect(w.hooks).toHaveLength(1);
    }
  });

  it("a limiter that throws: no mail, one agents.trip_failed, and the trip stands", async () => {
    const w = tripWorld({
      extra: {
        limiter: {
          allow: async () => {
            throw new StoreFaultError();
          },
        },
      },
    });
    const { g, c, k } = await scene(w);
    const trip = viaCaller(k);
    await expect(tripGrant(w.config, g, trip)).resolves.toEqual({ signal: true, action: "end" });
    for (const id of [g.id, c.id])
      expect(await grantRow(w, id)).toMatchObject(endedBy(w.clock.now()));
    expect(await canaryRow(w, k.id)).toMatchObject({ trippedAt: w.clock.now() });
    expect((await receiptsOf(w, g.id)).map((r) => r.decision)).toEqual(["trip"]);
    expect(await w.events("agents.canary_tripped")).toHaveLength(1);
    expect(w.hooks).toEqual([hookOf(g, trip, "end", w.clock.now())]);
    expect(w.mail).toEqual([]);
    expect(await w.events("agents.trip_failed")).toMatchObject([
      { rowId: k.id, errorName: "StoreFaultError" },
    ]);
  });
});

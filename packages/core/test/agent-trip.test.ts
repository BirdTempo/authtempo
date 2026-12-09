import { describe, expect, it } from "vitest";
import type { AgentsConfig, AuthConfig } from "../src/config.js";
import { spendUnits } from "../src/engine/agent-budget.js";
import type { ReceiptDraft } from "../src/engine/agent-receipts.js";
import { type Trip, tripGrant } from "../src/engine/agent-trip.js";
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
import type { Where } from "../src/storage/port.js";
import {
  type Around,
  grantRow,
  type ReceiptWorld,
  receiptsOf,
  receiptWorld,
  seedChild,
  seedRoot,
} from "./agent-receipts-world.js";
import { recordAddress } from "./helpers.js";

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
  const w = receiptWorld(
    {
      oauth: {
        resources: [RESOURCE],
        scopes: { "mcp:read": "Read your documents" },
        registration: { cimd: false, dynamic: true },
      },
      agents: opts.agents ?? {},
      observe: { sink: { write: (b: readonly AuthEvent[]) => void batches.push([...b]) } },
      hooks: {
        agents: {
          tripped: (e) => {
            hooks.push(e);
            opts.hook?.();
          },
        },
      },
      ...opts.extra,
    },
    opts.around,
  );
  /** Each event so far with the name `name`. */
  const events = async (name: string) => {
    await w.config.observe.flush();
    return batches.flat().filter((e) => e.name === name);
  };
  return { ...w, hooks, events };
}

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
  use: null,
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
  };
}

/** A trip of the decoy tool "export" at the use check. */
const viaTool = (use: ReceiptDraft): Trip => ({
  via: "tool",
  reader: "use",
  shape: null,
  canaryId: null,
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

  it("read-only keeps the first mark: a child that its own use tainted keeps that mark", async () => {
    const w = tripWorld({ agents: { canary: { onTrip: "read-only" } } });
    const { g, c, k } = await scene(w);
    const first = w.clock.now();
    // C reads content from an untrusted source: the one update of its use sets the mark.
    const step = { receipt: null, taint: "mail", clean: false };
    expect(await spendUnits(w.config, c, 0, step)).toBe("spent");
    w.clock.advance(60_000);
    expect(await tripGrant(w.config, g, viaCaller(k))).toMatchObject({ signal: true });
    expect(await grantRow(w, c.id)).toMatchObject({ taintedBy: "mail", taintedAt: first });
    expect(await grantRow(w, g.id)).toMatchObject({
      taintedBy: "canary",
      taintedAt: w.clock.now(),
    });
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
    expect(w.hooks).toEqual([]);
    expect(w.mail).toEqual([]);
  });
});

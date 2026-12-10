import type { AuthConfig } from "../src/config.js";
import { agentGrantId, childPath } from "../src/engine/agent-grants.js";
import type { ReceiptDraft } from "../src/engine/agent-receipts.js";
import type { AgentGrantRow, AgentReceiptRow, ModelName, Models } from "../src/schema.js";
import { createMemoryAdapter } from "../src/storage/memory.js";
import type { StorageAdapter } from "../src/storage/port.js";
import { makeAuth } from "./helpers.js";

/**
 * The world of the grant writes of plan 14b Task 4: one memory store, a
 * double on it, and a log of each port call. A test seeds and reads through
 * `mem`, so those calls are not in the log.
 */

/** A double: the port calls that it replaces on one store. */
export type Around = (s: StorageAdapter) => Partial<StorageAdapter>;

/** Each create of a receipt throws "insert fault", also inside a transaction (with `layered`). */
export const insertFault: Around = (s) => ({
  create<M extends ModelName>(model: M, data: Models[M]): Promise<Models[M]> {
    if (model === "agentReceipt") return Promise.reject(new Error("insert fault"));
    return s.create(model, data);
  },
});

/**
 * Puts the double `around` on `base` and on each transaction of it, so that
 * the double also sees the calls inside a transaction. The memory adapter
 * gives each transaction a store object of its own. Keep the state of a
 * double outside `around`: each layer calls `around` again.
 */
export function layered(base: StorageAdapter, around: Around): StorageAdapter {
  const own = around(base);
  const open = own.transaction ?? base.transaction;
  return {
    ...base,
    ...own,
    transaction: <T>(fn: (tx: StorageAdapter) => Promise<T>) =>
      open((tx) => fn(layered(tx, around))),
  };
}

/** Logs each port call as `<method>:<model>`. A call inside a transaction starts with `tx.`. */
export function logged(s: StorageAdapter, calls: string[], prefix = ""): StorageAdapter {
  return new Proxy(s, {
    get(target, key, receiver) {
      const value = Reflect.get(target, key, receiver);
      if (typeof value !== "function") return value;
      if (key === "transaction")
        return (fn: (tx: StorageAdapter) => Promise<unknown>) => {
          calls.push(`${prefix}transaction`);
          return value.call(target, (tx: StorageAdapter) => fn(logged(tx, calls, "tx.")));
        };
      return (...args: unknown[]) => {
        calls.push(`${prefix}${String(key)}${typeof args[0] === "string" ? `:${args[0]}` : ""}`);
        return value.apply(target, args);
      };
    },
  });
}

/** The draft of an allowed write of 1 unit of the tool "export", as the use check builds it. */
export const ALLOW_WRITE: ReceiptDraft = {
  tool: "export",
  effect: "write",
  source: "trusted",
  units: 1,
  detailsHash: null,
  summary: null,
  decision: "allow",
  reason: null,
  approvalId: null,
};

/** The draft of a deny of a rival use: a write on a tainted grant. */
export const RIVAL_DENY: ReceiptDraft = {
  tool: "rival",
  effect: "write",
  source: "trusted",
  units: 0,
  detailsHash: null,
  summary: null,
  decision: "deny",
  reason: "grant_tainted",
  approvalId: null,
};

/** A memory store with the double `around` on it, a log of each port call, and `extra` in the config. */
export function receiptWorld(extra: Partial<AuthConfig> = {}, around?: Around) {
  const mem = createMemoryAdapter();
  const calls: string[] = [];
  const storage = logged(around ? layered(mem, around) : mem, calls);
  const made = makeAuth({ ...extra, storage });
  calls.length = 0;
  return { mem, storage, calls, config: made.config, clock: made.clock, mail: made.mail };
}
export type ReceiptWorld = ReturnType<typeof receiptWorld>;

/** A live root grant of one hour of the user `u_ada`, as the delegation writes it: no budget, clean, seq 0. */
export function seedRoot(
  w: Pick<ReceiptWorld, "mem" | "clock">,
  over: Partial<AgentGrantRow> = {},
): Promise<AgentGrantRow> {
  const at = w.clock.now();
  const id = agentGrantId(at);
  return w.mem.create("agentGrant", {
    id,
    rootId: id,
    parentId: null,
    path: childPath(null, id),
    depth: 1,
    userId: "u_ada",
    clientId: "c_app",
    rootClientId: "c_app",
    agentName: "planner",
    purpose: "plan the work",
    scopes: ["mcp:read"],
    resource: "https://mcp.example.com",
    expiresAt: new Date(at.getTime() + 3_600_000),
    endedAt: null,
    endReason: null,
    endedBy: null,
    dpopJkt: null,
    unitsTotal: over.unitsLeft ?? null,
    unitsLeft: null,
    perMinute: null,
    children: 0,
    seq: 0,
    taintedAt: null,
    taintedBy: null,
    tripDueAt: null,
    tripOwed: null,
    createdAt: at,
    updatedAt: at,
    ...over,
  });
}

/** A live child of `parent` with the agent name "coder", as the delegation writes it. */
export async function seedChild(
  w: Pick<ReceiptWorld, "mem" | "clock">,
  parent: AgentGrantRow,
  over: Partial<AgentGrantRow> = {},
): Promise<AgentGrantRow> {
  const at = w.clock.now();
  const id = agentGrantId(at);
  await w.mem.update("agentGrant", [{ field: "id", op: "eq", value: parent.id }], {
    children: parent.children + 1,
  });
  return w.mem.create("agentGrant", {
    ...parent,
    id,
    parentId: parent.id,
    path: childPath(parent, id),
    depth: parent.depth + 1,
    agentName: "coder",
    unitsTotal: null,
    unitsLeft: null,
    children: 0,
    seq: 0,
    createdAt: at,
    updatedAt: at,
    ...over,
  });
}

/** The grant row `id` as the store holds it. */
export function grantRow(w: Pick<ReceiptWorld, "mem">, id: string): Promise<AgentGrantRow | null> {
  return w.mem.findOne("agentGrant", [{ field: "id", op: "eq", value: id }]);
}

/** The receipts of the grant `grantId`, in `seq` order. */
export function receiptsOf(
  w: Pick<ReceiptWorld, "mem">,
  grantId: string,
): Promise<AgentReceiptRow[]> {
  return w.mem.findMany("agentReceipt", [{ field: "grantId", op: "eq", value: grantId }], {
    sort: { field: "seq", dir: "asc" },
  });
}

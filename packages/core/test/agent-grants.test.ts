import { beforeEach, describe, expect, it } from "vitest";
import {
  AGENT_DELETE_PAGE,
  agentGrantId,
  childPath,
  deleteTreesOf,
  deleteTreesPage,
  endGrants,
  endGrantsOfClient,
  endHeldOf,
  endTreesOf,
  grantLive,
  treePageOf,
} from "../src/engine/agent-grants.js";
import { idTime } from "../src/primitives/ids.js";
import { AGENT_CHILDREN_MAX, type AgentGrantRow } from "../src/schema.js";
import { createMemoryAdapter } from "../src/storage/memory.js";
import type { StorageAdapter } from "../src/storage/port.js";

const now = new Date("2026-11-27T10:00:00.000Z");
const at = new Date("2026-11-27T10:05:00.000Z");
const later = new Date("2026-11-28T10:00:00.000Z");

/**
 * A grant row as the product writes it: the path and the depth come from
 * the parent, and the root fields from the root.
 */
function grant(
  id: string,
  parent: AgentGrantRow | null,
  over: Partial<Omit<AgentGrantRow, "rootClientId">> = {},
  consent?: string,
): AgentGrantRow {
  const clientId = over.clientId ?? parent?.clientId ?? "cl_C";
  const row: AgentGrantRow = {
    id,
    rootId: parent?.rootId ?? id,
    parentId: parent?.id ?? null,
    path: childPath(parent, id),
    depth: (parent?.depth ?? 0) + 1,
    userId: parent?.userId ?? "u1",
    clientId,
    // A root holds the client of the consent, or `consent` for a root that the
    // consent client gives to another client (Task 7). A child keeps the client of its root.
    rootClientId: parent?.rootClientId ?? consent ?? clientId,
    agentName: "sorter",
    purpose: "sort mail",
    scopes: ["read"],
    resource: "https://api.example.com/mcp",
    expiresAt: later,
    endedAt: null,
    endReason: null,
    endedBy: null,
    dpopJkt: null,
    unitsTotal: null,
    unitsLeft: null,
    perMinute: null,
    children: 0,
    seq: 0,
    taintedAt: null,
    taintedBy: null,
    tripDueAt: null,
    tripOwed: null,
    createdAt: now,
    updatedAt: now,
    ...over,
  };
  // A delegation counts in its parent, as `reserveUnits` counts it.
  if (parent !== null) parent.children += 1;
  return row;
}

async function seed(storage: StorageAdapter, rows: AgentGrantRow[]): Promise<void> {
  for (const row of rows) await storage.create("agentGrant", row);
}

async function read(storage: StorageAdapter, id: string): Promise<AgentGrantRow | null> {
  return storage.findOne("agentGrant", [{ field: "id", op: "eq", value: id }]);
}

/**
 * A refresh row, as `writeRefresh` writes it. The row of a grant has the
 * user and the client of the grant. Null: a refresh row of a user's consent.
 */
async function refresh(storage: StorageAdapter, id: string, of: AgentGrantRow | null) {
  await storage.create("oauthToken", {
    id,
    tokenHash: `r-${id}`,
    familyId: `f-${id}`,
    userId: of?.userId ?? "u1",
    clientId: of?.clientId ?? "cl_C",
    scopes: ["offline_access"],
    resource: "https://api.example.com/mcp",
    expiresAt: later,
    usedAt: null,
    parentId: null,
    dpopJkt: null,
    grantId: of?.id ?? null,
    createdAt: now,
    updatedAt: now,
  });
}

/**
 * One approval of `of`, as the ask of the use check writes it (plan 14c): pending, with no notice
 * owed. No engine of this lane writes one yet (Task 4 adds the ask), so the row goes in by hand
 * in that form.
 */
async function approval(storage: StorageAdapter, of: AgentGrantRow): Promise<void> {
  await storage.create("agentApproval", {
    id: `aa_${of.id}`,
    grantId: of.id,
    userId: of.userId,
    clientId: of.clientId,
    tool: "send_mail",
    summary: null,
    detailsHash: of.id.padEnd(64, "0"),
    state: "pending",
    expiresAt: new Date(at.getTime() + 10 * 60_000),
    decidedAt: null,
    notifyDueAt: null,
    createdAt: at,
    updatedAt: at,
  });
}

/** The grant ids of the approvals that stay, sorted. */
async function approvalGrants(storage: StorageAdapter): Promise<string[]> {
  return (await storage.findMany("agentApproval", [])).map((r) => r.grantId).sort();
}

/** Records the method, the model, and the `where` of each port call. */
function recording(inner: StorageAdapter) {
  const calls: { method: string; model: unknown; where: unknown }[] = [];
  const wrap = (s: StorageAdapter): StorageAdapter =>
    new Proxy(s, {
      get(target, prop, receiver) {
        const value = Reflect.get(target, prop, receiver);
        if (typeof value !== "function") return value;
        // A transaction is one entry, and the calls inside it are recorded too.
        if (prop === "transaction")
          return (fn: (tx: StorageAdapter) => Promise<unknown>) => {
            calls.push({ method: "transaction", model: null, where: null });
            return value.call(target, (tx: StorageAdapter) => fn(wrap(tx)));
          };
        return (...args: unknown[]) => {
          calls.push({ method: String(prop), model: args[0], where: args[1] });
          return value.apply(target, args);
        };
      },
    });
  return { storage: wrap(inner), calls };
}

/** Each call as `method:model`. */
const steps = (calls: { method: string; model: unknown }[]) =>
  calls.map((c) => (c.method === "transaction" ? "transaction" : `${c.method}:${String(c.model)}`));

describe("grantLive", () => {
  it("live: no end, and the expiry 1 ms after now", () => {
    const row = grant("ag_R", null, { expiresAt: new Date(now.getTime() + 1) });
    expect(grantLive(row, now)).toBe(true);
  });

  it("expired: the expiry equal to now", () => {
    expect(grantLive(grant("ag_R", null, { expiresAt: now }), now)).toBe(false);
  });

  it("ended: an end, and the expiry in the future", () => {
    expect(grantLive(grant("ag_R", null, { endedAt: now }), now)).toBe(false);
  });
});

describe("childPath and agentGrantId", () => {
  it("path: a root is its id and a slash, a child adds its id and a slash", () => {
    const root = grant("ag_R", null);
    expect(childPath(null, "ag_R")).toBe("ag_R/");
    expect(childPath(root, "ag_C")).toBe("ag_R/ag_C/");
  });

  it("id: ag_ and 26 Crockford characters that hold the time", () => {
    const id = agentGrantId(now);
    expect(id).toMatch(/^ag_[0-9A-HJKMNP-TV-Z]{26}$/);
    expect(idTime(id.slice("ag_".length))).toBe(now.getTime());
  });
});

describe("endGrants", () => {
  // Fresh rows for each test: `grant` adds a child to its parent row (final review M-T4).
  let root: AgentGrantRow;
  let a: AgentGrantRow;
  let b: AgentGrantRow;
  let a1: AgentGrantRow;
  beforeEach(() => {
    root = grant("ag_R", null);
    a = grant("ag_A", root);
    b = grant("ag_B", root);
    a1 = grant("ag_A1", a);
  });
  const end = { reason: "user" as const, by: "u1", at };
  const ended = { endedAt: at, endReason: "user", endedBy: "u1", updatedAt: at };

  it("subtree: ends A and A1, and keeps R and B live", async () => {
    const storage = createMemoryAdapter();
    await seed(storage, [root, a, b, a1]);
    expect(await endGrants(storage, { rootId: "ag_R", path: a.path }, end)).toBe(2);
    expect(await read(storage, "ag_A")).toEqual({ ...a, ...ended });
    expect(await read(storage, "ag_A1")).toEqual({ ...a1, ...ended });
    expect(await read(storage, "ag_R")).toEqual(root);
    expect(await read(storage, "ag_B")).toEqual(b);
  });

  it("twice: the same call again ends nothing and keeps the first end", async () => {
    const storage = createMemoryAdapter();
    await seed(storage, [root, a, b, a1]);
    await endGrants(storage, { rootId: "ag_R", path: a.path }, end);
    const again = { reason: "holder" as const, by: "cl_C", at: later };
    expect(await endGrants(storage, { rootId: "ag_R", path: a.path }, again)).toBe(0);
    expect(await read(storage, "ag_A")).toEqual({ ...a, ...ended });
  });

  it("second run: a row that commits below A after the first end ends on the second", async () => {
    const storage = createMemoryAdapter();
    await seed(storage, [root, a, b, a1]);
    await endGrants(storage, { rootId: "ag_R", path: a.path }, end);
    // The child passed its parent check before the first end (ruling R18).
    const a2 = grant("ag_A2", a);
    await seed(storage, [a2]);
    expect(await endGrants(storage, { rootId: "ag_R", path: a.path }, end)).toBe(1);
    expect(await read(storage, "ag_A2")).toEqual({ ...a2, ...ended });
  });

  it("sibling prefix: the end of ag_A keeps ag_AB live", async () => {
    const storage = createMemoryAdapter();
    const ab = grant("ag_AB", root);
    await seed(storage, [root, a, ab]);
    expect(await endGrants(storage, { rootId: "ag_R", path: a.path }, end)).toBe(1);
    expect(await read(storage, "ag_AB")).toEqual(ab);
  });

  it("where: one update by rootId eq, path startsWith, and endedAt eq null", async () => {
    const memory = createMemoryAdapter();
    await seed(memory, [root, a, b, a1]);
    const { storage, calls } = recording(memory);
    await endGrants(storage, { rootId: "ag_R", path: a.path }, end);
    expect(calls).toEqual([
      {
        method: "update",
        model: "agentGrant",
        where: [
          { field: "rootId", op: "eq", value: "ag_R" },
          { field: "path", op: "startsWith", value: "ag_R/ag_A/" },
          { field: "endedAt", op: "eq", value: null },
        ],
      },
    ]);
  });
});

describe("endTreesOf", () => {
  // Fresh rows for each test (final review M-T4).
  let c1: AgentGrantRow;
  let c1x: AgentGrantRow;
  let c2: AgentGrantRow;
  let d1: AgentGrantRow;
  let d1x: AgentGrantRow;
  let v1: AgentGrantRow;
  let rows: AgentGrantRow[];
  beforeEach(() => {
    c1 = grant("ag_C1", null, { userId: "U", clientId: "cl_C" });
    c1x = grant("ag_C1X", c1, { clientId: "cl_F" });
    c2 = grant("ag_C2", null, { userId: "U", clientId: "cl_C" });
    d1 = grant("ag_D1", null, { userId: "U", clientId: "cl_D" });
    d1x = grant("ag_D1X", d1);
    v1 = grant("ag_V1", null, { userId: "V", clientId: "cl_C" });
    rows = [c1, c1x, c2, d1, d1x, v1];
  });
  const ended = { endedAt: at, endReason: "consent", endedBy: null, updatedAt: at };

  it("trees of a client: ends each row of the C trees, keeps the D trees", async () => {
    const storage = createMemoryAdapter();
    await seed(storage, rows);
    const n = await endTreesOf(
      storage,
      { userId: "U", rootClientId: "cl_C" },
      { reason: "consent", at },
    );
    expect(n).toBe(3);
    for (const row of [c1, c1x, c2])
      expect(await read(storage, row.id)).toEqual({ ...row, ...ended });
    for (const row of [d1, d1x, v1]) expect(await read(storage, row.id)).toEqual(row);
  });

  it("trees of a user: ends every row of U, keeps the rows of V", async () => {
    const storage = createMemoryAdapter();
    await seed(storage, rows);
    expect(await endTreesOf(storage, { userId: "U" }, { reason: "ban", at })).toBe(5);
    for (const row of [c1, c1x, c2, d1, d1x])
      expect(await read(storage, row.id)).toEqual({ ...row, ...ended, endReason: "ban" });
    expect(await read(storage, "ag_V1")).toEqual(v1);
  });

  it("keeps the first end of a row that ended before", async () => {
    const storage = createMemoryAdapter();
    const first = { endedAt: now, endReason: "holder" as const, endedBy: "cl_C" };
    await seed(storage, [{ ...c1, ...first }, c2]);
    expect(await endTreesOf(storage, { userId: "U" }, { reason: "ban", at })).toBe(1);
    expect(await read(storage, "ag_C1")).toEqual({ ...c1, ...first });
  });
});

describe("endGrantsOfClient (rulings T10-R1, T10-R4, and T10-R6)", () => {
  const ended = { endedAt: at, endReason: "operator", endedBy: null, updatedAt: at };
  const byClient = (field: "rootClientId" | "clientId") => [
    "update",
    [
      { field, op: "eq", value: "cl_C" },
      { field: "endedAt", op: "eq", value: null },
    ],
  ];
  // The live rows that the client holds in trees of other root clients, by the prefix of the
  // index [clientId, userId] (T10-R6, R3-M3, F-R2, F-R4).
  const heldRead = [
    "findMany",
    [
      { field: "clientId", op: "eq", value: "cl_C" },
      { field: "endedAt", op: "eq", value: null },
      { field: "expiresAt", op: "gt", value: at },
      { field: "rootClientId", op: "ne", value: "cl_C" },
    ],
  ];

  it("ends the trees of the client, the rows that it holds, and each row below a held row", async () => {
    const memory = createMemoryAdapter();
    const cr = grant("ag_CR", null, { clientId: "cl_C" });
    const cr1 = grant("ag_CR1", cr, { clientId: "cl_F" });
    // A root that C gives to B (Task 7), a subtree of C below a root of E, and its row of G.
    const br = grant("ag_BR", null, { clientId: "cl_B" }, "cl_C");
    const er = grant("ag_ER", null, { clientId: "cl_E" });
    const es = grant("ag_ES", er, { clientId: "cl_C" });
    const es1 = grant("ag_ES1", es, { clientId: "cl_G" });
    const first = { endedAt: now, endReason: "holder" as const, endedBy: "cl_C" };
    const done = { ...grant("ag_CD", null, { clientId: "cl_C" }), ...first };
    await seed(memory, [cr, cr1, br, er, es, es1, done]);
    const { storage, calls } = recording(memory);

    const n = await endGrantsOfClient(storage, { clientId: "cl_C" }, { reason: "operator", at });

    expect(n).toBe(5);
    // The row of G below the subtree of C ends too (T10-R4).
    for (const row of [cr, cr1, br, es, es1])
      expect(await read(memory, row.id)).toEqual({ ...row, ...ended });
    expect(await read(memory, "ag_ER")).toEqual(er);
    expect(await read(memory, "ag_CD")).toEqual(done);
    // One update by rootClientId, then the held pages until a page is empty. No update by
    // clientId: each live row of C is in a tree of C or below a held row (T10-R6 item 3).
    // Each held top gets its second run after its page (final review I2).
    const topEnd = [
      "update",
      [
        { field: "rootId", op: "eq", value: "ag_ER" },
        { field: "path", op: "startsWith", value: "ag_ER/ag_ES/" },
        { field: "endedAt", op: "eq", value: null },
      ],
    ];
    expect(calls.map((c) => [c.method, c.where])).toEqual([
      byClient("rootClientId"),
      heldRead,
      topEnd,
      topEnd,
      heldRead,
    ]);
  });

  it("a held row below another held row goes with the upper one: one top, two runs", async () => {
    const memory = createMemoryAdapter();
    const er = grant("ag_ER", null, { clientId: "cl_E" });
    const es = grant("ag_ES", er, { clientId: "cl_C" });
    const eg = grant("ag_EG", es, { clientId: "cl_G" });
    const es2 = grant("ag_ES2", eg, { clientId: "cl_C" });
    await seed(memory, [er, es, eg, es2]);
    const { storage, calls } = recording(memory);
    expect(await endGrantsOfClient(storage, { clientId: "cl_C" }, { reason: "operator", at })).toBe(
      3,
    );
    // The update by rootClientId, and the two runs of the one top.
    expect(calls.filter((c) => c.method === "update")).toHaveLength(3);
    expect(await read(memory, "ag_EG")).toEqual({ ...eg, ...ended });
  });

  it("more held subtrees than one page: reads 3 pages, the last one empty, and ends each subtree, with its row of a third client", async () => {
    const memory = createMemoryAdapter();
    const rows: AgentGrantRow[] = [];
    for (let i = 0; i <= AGENT_DELETE_PAGE; i++) {
      const tag = String(i).padStart(3, "0");
      const er = grant(`ag_E${tag}`, null, { clientId: "cl_E" });
      const es = grant(`ag_S${tag}`, er, { clientId: "cl_C" });
      rows.push(er, es, grant(`ag_G${tag}`, es, { clientId: "cl_G" }));
    }
    await seed(memory, rows);
    const { storage, calls } = recording(memory);

    const n = await endGrantsOfClient(storage, { clientId: "cl_C" }, { reason: "operator", at });

    expect(n).toBe(2 * (AGENT_DELETE_PAGE + 1));
    expect(calls.filter((c) => c.method === "findMany")).toHaveLength(3);
    expect(calls.filter((c) => c.method === "update")).toHaveLength(
      1 + 2 * (AGENT_DELETE_PAGE + 1),
    );
    expect(
      await memory.findMany("agentGrant", [
        { field: "clientId", op: "eq", value: "cl_G" },
        { field: "endedAt", op: "eq", value: null },
      ]),
    ).toEqual([]);
  });

  it("R3-M3: the held read leaves an expired row that no end met: no update for it", async () => {
    const memory = createMemoryAdapter();
    const er = grant("ag_ER", null, { clientId: "cl_E" });
    const live = grant("ag_S1", er, { clientId: "cl_C" });
    const old = grant("ag_S2", er, { clientId: "cl_C", expiresAt: new Date(at.getTime() - 1) });
    await seed(memory, [er, live, old]);
    const { storage, calls } = recording(memory);
    const done = await endHeldOf(storage, { clientId: "cl_C" }, { reason: "operator", at });
    expect(done).toEqual({ count: 1, calls: 4, done: true });
    // The two runs of the live top only.
    expect(calls.filter((c) => c.method === "update")).toHaveLength(2);
    expect(await read(memory, "ag_S2")).toEqual(old);
  });

  it("N3: the second run of each top comes right after its first run", async () => {
    const memory = createMemoryAdapter();
    const er = grant("ag_ER", null, { clientId: "cl_E" });
    const tops = ["ag_S1", "ag_S2"].map((id) => grant(id, er, { clientId: "cl_C" }));
    await seed(memory, [er, ...tops]);
    const { storage, calls } = recording(memory);
    await endHeldOf(storage, { clientId: "cl_C" }, { reason: "operator", at });
    const paths = calls
      .filter((c) => c.method === "update")
      .map(
        (c) =>
          (c.where as { field: string; value: unknown }[]).find((w) => w.field === "path")?.value,
      );
    expect(paths).toEqual(["ag_ER/ag_S1/", "ag_ER/ag_S1/", "ag_ER/ag_S2/", "ag_ER/ag_S2/"]);
  });

  it("endHeldOf with maxCalls: stops at its room, keeps what it ended, and a later call reads only the rows left", async () => {
    const memory = createMemoryAdapter();
    const er = grant("ag_ER", null, { clientId: "cl_E" });
    const tops = ["ag_S1", "ag_S2", "ag_S3"].map((id) => grant(id, er, { clientId: "cl_C" }));
    await seed(memory, [er, ...tops]);
    const end = { reason: "operator" as const, at };
    // 1 read and the two runs of 2 tops fit in 5 calls.
    const first = await endHeldOf(memory, { clientId: "cl_C" }, end, { maxCalls: 5 });
    expect(first).toEqual({ count: 2, calls: 5, done: false });
    const { storage, calls } = recording(memory);
    const second = await endHeldOf(storage, { clientId: "cl_C" }, end);
    expect(second).toEqual({ count: 1, calls: 4, done: true });
    // The second call reads the one row that is left, then an empty page.
    expect(calls.filter((c) => c.method === "findMany")).toHaveLength(2);
    for (const top of tops) expect((await read(memory, top.id))?.endReason).toBe("operator");
  });

  it("T10-R6: a call that D1 stops keeps each subtree that it ended, and no ended row is read again", async () => {
    const memory = createMemoryAdapter();
    const rows: AgentGrantRow[] = [];
    for (let i = 0; i < 120; i++) {
      const tag = String(i).padStart(3, "0");
      // 2 users, 60 live roots each: inside the cap of 100 roots (final review I-T1).
      const er = grant(`ag_E${tag}`, null, { clientId: "cl_E", userId: `u${i % 2}` });
      const es = grant(`ag_S${tag}`, er, { clientId: "cl_C" });
      rows.push(er, es);
      // A row of a third client below a subtree in a late page.
      if (i === 110) rows.push(grant("ag_G110", es, { clientId: "cl_G" }));
    }
    await seed(memory, rows);
    const readIds: string[][] = [];
    // As D1 at its query limit: each call stops at its 31st storage call.
    const limited = (): StorageAdapter => {
      let n = 0;
      const ids: string[] = [];
      readIds.push(ids);
      return new Proxy(memory, {
        get(target, prop, receiver) {
          const value = Reflect.get(target, prop, receiver);
          if (typeof value !== "function") return value;
          return async (...args: unknown[]) => {
            n++;
            if (n > 30) throw new Error("D1: too many API requests by single worker invocation");
            const out = await value.apply(target, args);
            if (prop === "findMany" && Array.isArray(out))
              for (const r of out as AgentGrantRow[]) ids.push(r.id);
            return out;
          };
        },
      });
    };
    const end = { reason: "operator" as const, at };
    const live = async () =>
      (
        await memory.findMany("agentGrant", [
          { field: "clientId", op: "ne", value: "cl_E" },
          { field: "endedAt", op: "eq", value: null },
        ])
      ).length;
    const counts = [await live()];
    let finished = false;
    for (let call = 0; call < 10 && !finished; call++) {
      try {
        await endGrantsOfClient(limited(), { clientId: "cl_C" }, end);
        finished = true;
      } catch {
        // The call stopped; the next one goes on.
      }
      counts.push(await live());
    }
    expect(finished).toBe(true);
    // 121 live rows, about 28 subtrees a call: 5 calls, and each call ends rows.
    expect(counts.at(-1)).toBe(0);
    for (let i = 1; i < counts.length; i++) expect(counts[i] ?? 0).toBeLessThan(counts[i - 1] ?? 0);
    // A row that an earlier call ended is never read again. More than one call ran, so the loop
    // below compares at least one pair (final review M-T4).
    expect(readIds.length).toBeGreaterThan(1);
    for (let i = 1; i < readIds.length; i++) {
      const before = new Set(readIds.slice(0, i).flat());
      const again = (readIds[i] ?? []).filter((id) => before.has(id));
      // Only the rows of the stopped page that the stop left live come back: at most one page.
      expect(again.length).toBeLessThanOrEqual(AGENT_DELETE_PAGE);
      for (const id of again) expect(readIds[i - 1]).toContain(id);
    }
    expect((await read(memory, "ag_G110"))?.endReason).toBe("operator");
  });
});

describe("deleteTreesOf", () => {
  it("client delete: removes the C trees, the C subtree, and their refresh rows", async () => {
    const storage = createMemoryAdapter();
    // A tree of root client C, with a row that client F holds.
    const cr = grant("ag_CR", null, { clientId: "cl_C" });
    const cr1 = grant("ag_CR1", cr);
    const cr2 = grant("ag_CR2", cr, { clientId: "cl_F" });
    // A tree of root client E, with a subtree that client C holds (Task 7).
    const er = grant("ag_ER", null, { clientId: "cl_E" });
    const eb = grant("ag_EB", er);
    const es = grant("ag_ES", er, { clientId: "cl_C" });
    const es1 = grant("ag_ES1", es, { clientId: "cl_G" });
    await seed(storage, [cr, cr1, cr2, er, eb, es, es1]);
    await refresh(storage, "t_CR", cr);
    await refresh(storage, "t_CR2", cr2);
    await refresh(storage, "t_ES1", es1);
    await refresh(storage, "t_ER", er);
    await refresh(storage, "t_plain", null);

    expect(await deleteTreesOf(storage, { clientId: "cl_C" })).toBe(5);

    const left = await storage.findMany("agentGrant", [], { sort: { field: "id", dir: "asc" } });
    expect(left).toEqual([eb, er]);
    const tokens = await storage.findMany("oauthToken", [], { sort: { field: "id", dir: "asc" } });
    expect(tokens.map((t) => t.id)).toEqual(["t_ER", "t_plain"]);
  });

  it("one page in each transaction: 51 one-row trees, then a held subtree, then the end read", async () => {
    const memory = createMemoryAdapter();
    const roots = Array.from({ length: AGENT_DELETE_PAGE + 1 }, (_, i) =>
      grant(`ag_P${String(i).padStart(3, "0")}`, null),
    );
    const er = grant("ag_ER", null, { clientId: "cl_E" });
    const es = grant("ag_ZS", er, { clientId: "cl_C" });
    await seed(memory, [...roots, er, es]);
    for (const row of [...roots, es, er]) await refresh(memory, `t_${row.id}`, row);
    // One approval of each grant: more rows than one page (plan 14c Task 10).
    for (const row of [...roots, es, er]) await approval(memory, row);
    const { storage, calls } = recording(memory);

    expect(await deleteTreesOf(storage, { clientId: "cl_C" })).toBe(AGENT_DELETE_PAGE + 2);

    // Each transaction deletes its refresh rows before its grants (CR16). A page of trees
    // costs 3 statements, a page of a held subtree 4, and the end 2 (plan 14a T10-R1 I2).
    // Plan 14b Task 9 (ruling C14): each page deletes the canaries of its grants last (P-R10),
    // so a page of trees costs 4 statements and a page of a held subtree 5.
    // Plan 14c Task 10 (rulings A27, A29 (1)): the reads of a page come before its transaction,
    // then the approval delete by the ids of the page, with no transaction. So a page of trees
    // costs 5 statements and a page of a held subtree 7. The end has no delete.
    const tree = [
      "findMany:agentGrant",
      "delete:agentApproval",
      "transaction",
      "delete:oauthToken",
      "delete:agentGrant",
      "delete:agentCanary",
    ];
    expect(steps(calls)).toEqual([
      ...tree,
      ...tree,
      "findMany:agentGrant",
      "findMany:agentGrant",
      "findMany:agentGrant",
      "delete:agentApproval",
      "transaction",
      "delete:oauthToken",
      "delete:agentGrant",
      "delete:agentCanary",
      "findMany:agentGrant",
      "findMany:agentGrant",
    ]);
    // Ruling A22: each approval delete by the prefix grantId of [grantId, expiresAt], with the
    // ids of its page.
    const deletes = calls.filter((c) => c.method === "delete" && c.model === "agentApproval");
    expect(deletes.map((c) => (c.where as { field: string; op: string }[])[0])).toEqual(
      Array(3).fill(expect.objectContaining({ field: "grantId", op: "in" })),
    );
    expect(deletes.map((c) => ((c.where as { value: string[] }[])[0]?.value ?? []).length)).toEqual(
      [AGENT_DELETE_PAGE, 1, 1],
    );
    expect(await memory.findMany("agentGrant", [])).toEqual([er]);
    expect((await memory.findMany("oauthToken", [])).map((t) => t.id)).toEqual(["t_ag_ER"]);
    expect(await approvalGrants(memory)).toEqual(["ag_ER"]);
  });

  it("A27: a fault of the transaction of a page after its approval delete keeps the grants of the page; their approvals are gone; a later call goes on", async () => {
    const memory = createMemoryAdapter();
    const roots = Array.from({ length: AGENT_DELETE_PAGE + 1 }, (_, i) =>
      grant(`ag_P${String(i).padStart(3, "0")}`, null),
    );
    const other = grant("ag_OTHER", null, { clientId: "cl_E" });
    await seed(memory, [...roots, other]);
    for (const row of [...roots, other]) await approval(memory, row);
    let txs = 0;
    // The second transaction throws at its last delete: the undo keeps its grant deletes.
    const failing: StorageAdapter = {
      ...memory,
      transaction: (work) => {
        const n = ++txs;
        return memory.transaction((tx) =>
          work({
            ...tx,
            delete: (model, where) =>
              n === 2 && model === "agentCanary"
                ? Promise.reject(new Error("too many queries"))
                : tx.delete(model, where),
          }),
        );
      },
    };
    await expect(deleteTreesOf(failing, { clientId: "cl_C" })).rejects.toThrow("too many queries");
    // The first page committed. The approval of the second page is gone; its grant stays.
    expect((await memory.findMany("agentGrant", [])).map((r) => r.id).sort()).toEqual([
      "ag_OTHER",
      "ag_P050",
    ]);
    expect(await approvalGrants(memory)).toEqual(["ag_OTHER"]);
    expect(await deleteTreesOf(memory, { clientId: "cl_C" })).toBe(1);
    expect((await memory.findMany("agentGrant", [])).map((r) => r.id)).toEqual(["ag_OTHER"]);
    expect(await approvalGrants(memory)).toEqual(["ag_OTHER"]);
  });

  it("a held subtree of more rows than a page goes deepest first: the top stays until the last page", async () => {
    const memory = createMemoryAdapter();
    const er = grant("ag_ER", null, { clientId: "cl_E" });
    const es = grant("ag_ES", er, { clientId: "cl_C" });
    const rows = [er, es];
    for (let k = 0; k < AGENT_CHILDREN_MAX; k++) {
      const kid = grant(`ag_K${String(k).padStart(2, "0")}`, es, { clientId: "cl_G" });
      rows.push(kid, grant(`${kid.id}a`, kid), grant(`${kid.id}b`, kid));
    }
    expect(rows.length - 1).toBeGreaterThan(AGENT_DELETE_PAGE);
    await seed(memory, rows);

    const ids = await treePageOf(memory, { clientId: "cl_C" });
    expect(ids).toHaveLength(AGENT_DELETE_PAGE);
    expect(await memory.transaction((tx) => deleteTreesPage(tx, ids))).toBe(AGENT_DELETE_PAGE);
    // The 40 rows of depth 4 went first, then 10 of depth 3. The top and 10 kids stay.
    expect(await read(memory, "ag_ES")).toEqual(es);
    expect(await memory.findMany("agentGrant", [{ field: "depth", op: "eq", value: 4 }])).toEqual(
      [],
    );
    expect(await deleteTreesOf(memory, { clientId: "cl_C" })).toBe(11);
    expect(await memory.findMany("agentGrant", [])).toEqual([er]);
  });

  it("a call that stops at a later page keeps the pages that committed", async () => {
    const memory = createMemoryAdapter();
    const roots = Array.from({ length: AGENT_DELETE_PAGE + 1 }, (_, i) =>
      grant(`ag_P${String(i).padStart(3, "0")}`, null),
    );
    await seed(memory, roots);
    let reads = 0;
    // As D1 at its query limit: the second page read throws.
    const stopping = (s: StorageAdapter): StorageAdapter =>
      new Proxy(s, {
        get(target, prop, receiver) {
          const value = Reflect.get(target, prop, receiver);
          if (typeof value !== "function") return value;
          if (prop === "transaction")
            return (fn: (tx: StorageAdapter) => Promise<unknown>) =>
              value.call(target, (tx: StorageAdapter) => fn(stopping(tx)));
          if (prop !== "findMany") return value.bind(target);
          return (...args: unknown[]) => {
            reads++;
            if (reads === 2)
              throw new Error("D1: too many API requests by single worker invocation");
            return value.apply(target, args);
          };
        },
      });
    await expect(deleteTreesOf(stopping(memory), { clientId: "cl_C" })).rejects.toThrow("D1");
    expect(await memory.findMany("agentGrant", [])).toHaveLength(1);
    expect(await deleteTreesOf(memory, { clientId: "cl_C" })).toBe(1);
  });

  it("CR19: a root that client B holds under the consent of C goes with each row below it and their refresh rows", async () => {
    const memory = createMemoryAdapter();
    // C gives B a root from a user token (Task 7): clientId B, rootClientId C.
    const br = grant("ag_BR", null, { clientId: "cl_B" }, "cl_C");
    const br1 = grant("ag_BR1", br);
    const br2 = grant("ag_BR2", br1, { clientId: "cl_G" });
    // A root of B under its own consent stays.
    const own = grant("ag_OWN", null, { clientId: "cl_B" });
    await seed(memory, [br, br1, br2, own]);
    for (const row of [br, br1, br2, own]) await refresh(memory, `t_${row.id}`, row);

    await deleteTreesOf(memory, { clientId: "cl_C" });

    expect(await memory.findMany("agentGrant", [])).toEqual([own]);
    expect((await memory.findMany("oauthToken", [])).map((t) => t.id)).toEqual(["t_ag_OWN"]);
  });

  it("CR19 and CR25: the reads go by rootClientId eq, then by clientId", async () => {
    const memory = createMemoryAdapter();
    await seed(memory, [grant("ag_R", null)]);
    const { storage, calls } = recording(memory);
    await deleteTreesOf(storage, { clientId: "cl_C" });
    const reads = calls
      .filter((c) => c.method === "findMany")
      .map((c) => (c.where as { field: string; op: string }[]).map((w) => `${w.field} ${w.op}`));
    expect(reads).toEqual([
      ["rootClientId eq"],
      ["rootClientId eq"],
      ["clientId eq", "rootClientId ne"],
    ]);
  });
});

import { describe, expect, it } from "vitest";
import {
  AGENT_DELETE_PAGE,
  agentGrantId,
  childPath,
  deleteTreesOf,
  endGrants,
  endGrantsOfClient,
  endTreesOf,
  grantLive,
} from "../src/engine/agent-grants.js";
import { idTime } from "../src/primitives/ids.js";
import { AGENT_CHILDREN_MAX, type AgentGrantRow } from "../src/schema.js";
import { IN_CHUNK, LIST_MAX } from "../src/storage/batch.js";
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
    createdAt: now,
    updatedAt: now,
    ...over,
  };
  // A delegation counts in its parent, as `reserveUnits` counts it.
  if (parent !== null) parent.children += 1;
  return row;
}

/**
 * A tree of three levels, in the limits of the product: at most
 * `AGENT_CHILDREN_MAX` children per grant. The root id is `ag_0<tag>`, and
 * the other ids start with `ag_1`, so the roots of many trees sort first.
 */
function tree(rootId: string, kids: number, grandkids: number): AgentGrantRow[] {
  expect(Math.max(kids, grandkids)).toBeLessThanOrEqual(AGENT_CHILDREN_MAX);
  const tag = rootId.slice("ag_0".length);
  const root = grant(rootId, null);
  const rows = [root];
  for (let k = 0; k < kids; k++) {
    const kid = grant(`ag_1${tag}_${k}`, root);
    rows.push(kid);
    for (let g = 0; g < grandkids; g++) rows.push(grant(`ag_1${tag}_${k}_${g}`, kid));
  }
  return rows;
}

/** The length of the id list of each refresh delete. */
function refreshLists(calls: { method: string; model: unknown; where: unknown }[]): number[] {
  return calls
    .filter((c) => c.method === "delete" && c.model === "oauthToken")
    .map((c) => (c.where as { value: string[] }[])[0]?.value.length ?? 0);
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

/** Records the method, the model, and the `where` of each port call. */
function recording(inner: StorageAdapter) {
  const calls: { method: string; model: unknown; where: unknown }[] = [];
  const storage = new Proxy(inner, {
    get(target, prop, receiver) {
      const value = Reflect.get(target, prop, receiver);
      if (typeof value !== "function") return value;
      return (...args: unknown[]) => {
        calls.push({ method: String(prop), model: args[0], where: args[1] });
        return value.apply(target, args);
      };
    },
  });
  return { storage, calls };
}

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
  const root = grant("ag_R", null);
  const a = grant("ag_A", root);
  const b = grant("ag_B", root);
  const a1 = grant("ag_A1", a);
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
  const c1 = grant("ag_C1", null, { userId: "U", clientId: "cl_C" });
  const c1x = grant("ag_C1X", c1, { clientId: "cl_F" });
  const c2 = grant("ag_C2", null, { userId: "U", clientId: "cl_C" });
  const d1 = grant("ag_D1", null, { userId: "U", clientId: "cl_D" });
  const d1x = grant("ag_D1X", d1);
  const v1 = grant("ag_V1", null, { userId: "V", clientId: "cl_C" });
  const rows = [c1, c1x, c2, d1, d1x, v1];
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

describe("endGrantsOfClient (ruling T10-R1)", () => {
  it("ends each live row of the trees of the client and each live row that it holds, in 2 updates", async () => {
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

    expect(n).toBe(4);
    const ended = { endedAt: at, endReason: "operator", endedBy: null, updatedAt: at };
    for (const row of [cr, cr1, br, es])
      expect(await read(memory, row.id)).toEqual({ ...row, ...ended });
    // The row of G below the subtree of C stays live: the page work of deleteTreesOf deletes it.
    for (const row of [er, es1]) expect(await read(memory, row.id)).toEqual(row);
    expect(await read(memory, "ag_CD")).toEqual(done);
    expect(calls.map((c) => [c.method, c.where])).toEqual([
      [
        "update",
        [
          { field: "rootClientId", op: "eq", value: "cl_C" },
          { field: "endedAt", op: "eq", value: null },
        ],
      ],
      [
        "update",
        [
          { field: "clientId", op: "eq", value: "cl_C" },
          { field: "endedAt", op: "eq", value: null },
        ],
      ],
    ]);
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

    await storage.transaction((tx) => deleteTreesOf(tx, { clientId: "cl_C" }));

    const left = await storage.findMany("agentGrant", [], { sort: { field: "id", dir: "asc" } });
    expect(left).toEqual([eb, er]);
    const tokens = await storage.findMany("oauthToken", [], { sort: { field: "id", dir: "asc" } });
    expect(tokens.map((t) => t.id)).toEqual(["t_ER", "t_plain"]);
  });

  it("reads the top rows in pages: one page and one more row, each with its refresh row", async () => {
    const storage = createMemoryAdapter();
    const roots = Array.from({ length: AGENT_DELETE_PAGE + 1 }, (_, i) =>
      grant(`ag_P${String(i).padStart(3, "0")}`, null),
    );
    const other = grant("ag_OTHER", null, { clientId: "cl_E" });
    await seed(storage, [...roots, other]);
    for (const root of roots) await refresh(storage, `t_${root.id}`, root);
    await refresh(storage, "t_other", other);

    const sent = await storage.transaction(async (tx) => {
      const before = tx.statementsSent?.() ?? 0;
      await deleteTreesOf(tx, { clientId: "cl_C" });
      return (tx.statementsSent?.() ?? 0) - before;
    });
    // Two page reads by rootClientId and two by clientId: each second page has
    // fewer rows than a page, so no read follows. Then one refresh delete and one
    // tree delete: 2 * floor(51 / 50) + 4 (plan 14a Task 10, CR16 and CR19; 6 before).
    expect(sent).toBe(6);

    expect(await storage.findMany("agentGrant", [])).toEqual([other]);
    const tokens = await storage.findMany("oauthToken", []);
    expect(tokens.map((t) => t.id)).toEqual(["t_other"]);
  });

  it("deletes the refresh rows of a page with more grants than IN_CHUNK in one call", async () => {
    const memory = createMemoryAdapter();
    const rows = tree("ag_0T", 3, 19);
    expect(rows.length).toBeGreaterThan(IN_CHUNK);
    await seed(memory, rows);
    for (const row of rows) await refresh(memory, `t_${row.id}`, row);
    const { storage, calls } = recording(memory);

    await deleteTreesOf(storage, { clientId: "cl_C" });

    expect(refreshLists(calls)).toEqual([rows.length]);
    // Each first page is full, so one more read finds the end: 2 reads by
    // rootClientId and 2 by clientId. Then the refresh delete and the tree delete,
    // in that order (CR16).
    expect(calls.map((c) => `${c.method}:${String(c.model)}`)).toEqual([
      "findMany:agentGrant",
      "findMany:agentGrant",
      "findMany:agentGrant",
      "findMany:agentGrant",
      "delete:oauthToken",
      "delete:agentGrant",
    ]);
    expect(await memory.findMany("oauthToken", [])).toEqual([]);
    expect(await memory.findMany("agentGrant", [])).toEqual([]);
  });

  it("splits the refresh delete of a page at LIST_MAX ids", async () => {
    const memory = createMemoryAdapter();
    // Five trees of 421 rows, 2105 rows of the client. The read takes them in pages of
    // 50, and the five roots sort first, so the first page holds the five roots. The
    // refresh deletes come after the last page.
    const rows = ["A", "B", "C", "D", "E"].flatMap((t) => tree(`ag_0${t}`, 20, 20));
    expect(rows.length).toBeGreaterThan(LIST_MAX);
    await seed(memory, rows);
    for (const row of rows) await refresh(memory, `t_${row.id}`, row);
    const { storage, calls } = recording(memory);

    await deleteTreesOf(storage, { clientId: "cl_C" });

    expect(refreshLists(calls)).toEqual([LIST_MAX, rows.length - LIST_MAX]);
    expect(await memory.findMany("oauthToken", [])).toEqual([]);
    expect(await memory.findMany("agentGrant", [])).toEqual([]);
  });

  it("deletes a subtree of the client with one delete, also its rows of the client", async () => {
    const memory = createMemoryAdapter();
    const er = grant("ag_ER", null, { clientId: "cl_E" });
    // The deeper rows have the lower ids, so the page reads them first.
    const es = grant("ag_ES9", er, { clientId: "cl_C" });
    const es1 = grant("ag_ES1", es);
    const es2 = grant("ag_ES0", es1);
    await seed(memory, [er, es, es1, es2]);
    const { storage, calls } = recording(memory);

    await deleteTreesOf(storage, { clientId: "cl_C" });

    expect(calls.filter((c) => c.method === "delete" && c.model === "agentGrant")).toEqual([
      {
        method: "delete",
        model: "agentGrant",
        where: [
          { field: "rootId", op: "eq", value: "ag_ER" },
          { field: "path", op: "startsWith", value: "ag_ER/ag_ES9/" },
        ],
      },
    ]);
    expect(await memory.findMany("agentGrant", [])).toEqual([er]);
  });

  it("lock order (CR16): each refresh delete comes before each grant delete, also over two pages", async () => {
    const memory = createMemoryAdapter();
    const roots = Array.from({ length: AGENT_DELETE_PAGE + 1 }, (_, i) =>
      grant(`ag_P${String(i).padStart(3, "0")}`, null),
    );
    // A subtree of the client below a root of client E, read on the second page.
    const er = grant("ag_ER", null, { clientId: "cl_E" });
    const es = grant("ag_ZS", er, { clientId: "cl_C" });
    await seed(memory, [...roots, er, es]);
    for (const row of [...roots, es]) await refresh(memory, `t_${row.id}`, row);
    const { storage, calls } = recording(memory);

    await deleteTreesOf(storage, { clientId: "cl_C" });

    const deletes = calls
      .filter((c) => c.method === "delete" || c.method === "deleteRows")
      .map((c) => String(c.model));
    expect(deletes).toEqual(["oauthToken", "agentGrant", "agentGrant"]);
    expect(await memory.findMany("agentGrant", [])).toEqual([er]);
    expect(await memory.findMany("oauthToken", [])).toEqual([]);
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

  it("CR19: the reads go by rootClientId and by clientId, each in pages by id", async () => {
    const memory = createMemoryAdapter();
    await seed(memory, [grant("ag_R", null)]);
    const { storage, calls } = recording(memory);
    await deleteTreesOf(storage, { clientId: "cl_C" });
    const reads = calls
      .filter((c) => c.method === "findMany")
      .map((c) => (c.where as { field: string }[]).map((w) => w.field));
    expect(reads).toEqual([["rootClientId"], ["clientId"]]);
  });
});

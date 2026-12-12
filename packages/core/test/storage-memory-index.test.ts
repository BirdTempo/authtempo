/**
 * The unique index of the memory adapter. Before 0.10.1 each write scanned
 * the whole table for a unique clash, so a seed of n rows cost n squared.
 * The index must keep the old behaviour exactly: the same error, the same
 * order of checks, and no partial write. These tests hold that against a
 * copy of the old adapter (storage-memory-reference.ts), and hold the cost
 * by a count of value reads, never by a clock.
 */
import { describe, expect, it } from "vitest";
import { type ModelName, schema } from "../src/schema.js";
import { createMemoryAdapter, normCalls, rowVisits, uniqueKeyOf } from "../src/storage/memory.js";
import { type StorageAdapter, StorageError, type Op as WhereOp } from "../src/storage/port.js";
import { createReferenceAdapter, sameUniqueKey } from "./storage-memory-reference.js";

type Row = Record<string, unknown>;
type W = { field: string; op: WhereOp; value: unknown }[];
type FieldDef = { type: string; nullable?: boolean };

const AT = new Date("2026-12-12T00:00:00.000Z");

/** A seeded generator (mulberry32), so each failure repeats from its seed. */
function rand(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const pick = <T>(r: () => number, list: readonly T[]): T =>
  list[Math.floor(r() * list.length)] as T;

/**
 * user: three single keys, each nullable. identity: one composite key.
 * oauthSubject: two keys, one of them composite. agentReceipt: a composite
 * key with an integer field.
 */
const MODELS = ["user", "identity", "oauthSubject", "agentReceipt"] as const;
type M = (typeof MODELS)[number];

const fieldsOf = (model: ModelName) => schema[model].fields as Record<string, FieldDef>;
const keyFields = (model: ModelName): string[] => [
  ...new Set((schema[model].unique as readonly (readonly string[])[]).flat()),
];

function filler(def: FieldDef): unknown {
  if (def.nullable) return null;
  switch (def.type) {
    case "string":
      return "x";
    case "boolean":
      return false;
    case "integer":
      return 0;
    case "date":
      return AT;
    default:
      return {};
  }
}

/** A value from a small pool, so keys clash often. A nullable field is null at times. */
function keyValue(r: () => number, def: FieldDef): unknown {
  if (def.nullable && r() < 0.3) return null;
  return def.type === "integer" ? pick(r, [1, 2, 3]) : pick(r, ["a", "b", "c"]);
}

/** A whole row of `model` as the product writes it: each field, with the type of the schema. */
function rowOf(model: ModelName, id: string, keys: Row): Row {
  const out: Row = {};
  for (const [f, def] of Object.entries(fieldsOf(model))) {
    out[f] = f === "id" ? id : Object.hasOwn(keys, f) ? keys[f] : filler(def);
  }
  return out;
}

function randomRow(r: () => number, model: M, id: string): Row {
  const keys: Row = {};
  for (const f of keyFields(model)) keys[f] = keyValue(r, fieldsOf(model)[f] as FieldDef);
  return rowOf(model, id, keys);
}

const idOf = (r: () => number, model: M) => `${model}-${Math.floor(r() * 6)}`;

function whereOf(r: () => number, model: M): W {
  const x = r();
  if (x < 0.5) return [{ field: "id", op: "eq", value: idOf(r, model) }];
  if (x < 0.7) return [{ field: "id", op: "in", value: [idOf(r, model), idOf(r, model)] }];
  const f = pick(r, keyFields(model));
  return [{ field: f, op: "eq", value: keyValue(r, fieldsOf(model)[f] as FieldDef) }];
}

function patchOf(r: () => number, model: M): Row {
  if (r() < 0.2) return { updatedAt: new Date(AT.getTime() + Math.floor(r() * 1000)) };
  const data: Row = {};
  for (const f of keyFields(model)) {
    if (r() < 0.6) data[f] = keyValue(r, fieldsOf(model)[f] as FieldDef);
  }
  return data;
}

type Op =
  | { kind: "create"; model: M; row: Row }
  | { kind: "createMany"; model: M; rows: Row[] }
  | { kind: "update"; model: M; where: W; data: Row }
  | { kind: "delete" | "deleteRows"; model: M; where: W }
  | { kind: "deleteOnlyWhile"; model: M; where: W; whileModel: M; whileWhere: W }
  | { kind: "keep" }
  | { kind: "undoOnlyWhile"; model: M; where: W }
  | { kind: "outside"; op: Op }
  | { kind: "transaction"; ops: Op[]; end: "commit" | "throw" };

function writeOf(r: () => number): Op {
  const model = pick(r, MODELS);
  const x = r();
  if (x < 0.3) return { kind: "create", model, row: randomRow(r, model, idOf(r, model)) };
  if (x < 0.45) {
    const n = 1 + Math.floor(r() * 4);
    const rows = Array.from({ length: n }, () => randomRow(r, model, idOf(r, model)));
    return { kind: "createMany", model, rows };
  }
  if (x < 0.7) return { kind: "update", model, where: whereOf(r, model), data: patchOf(r, model) };
  if (x < 0.8) return { kind: "delete", model, where: whereOf(r, model) };
  if (x < 0.9) return { kind: "deleteRows", model, where: whereOf(r, model) };
  const whileModel = pick(r, MODELS);
  return {
    kind: "deleteOnlyWhile",
    model,
    where: whereOf(r, model),
    whileModel,
    whileWhere: [{ field: "id", op: "eq", value: idOf(r, whileModel) }],
  };
}

/**
 * One step. A transaction holds up to 5 steps and may nest once. Inside one,
 * a step can be `keep`, `undoOnlyWhile`, or a write of an outside caller,
 * which does not wait for the transaction (the port allows it).
 */
function opOf(r: () => number, depth: number): Op {
  const x = r();
  if (depth < 2 && x < 0.2) {
    const n = 1 + Math.floor(r() * 5);
    const ops = Array.from({ length: n }, () => opOf(r, depth + 1));
    return { kind: "transaction", ops, end: r() < 0.5 ? "commit" : "throw" };
  }
  if (depth > 0 && x < 0.3) return { kind: "outside", op: writeOf(r) };
  if (depth > 0 && x < 0.35) return { kind: "keep" };
  if (depth > 0 && x < 0.42) {
    const model = pick(r, MODELS);
    return {
      kind: "undoOnlyWhile",
      model,
      where: [{ field: "id", op: "eq", value: idOf(r, model) }],
    };
  }
  return writeOf(r);
}

/**
 * After each step: two creates of new ids per model in a transaction that
 * throws. The answers show the keys that the index holds, so a fault of the
 * index shows at the step that made it.
 */
function probeOf(r: () => number): Op {
  const ops: Op[] = MODELS.flatMap((model) =>
    [0, 1].map((k): Op => ({ kind: "create", model, row: randomRow(r, model, `probe-${k}`) })),
  );
  return { kind: "transaction", ops, end: "throw" };
}

class Rollback extends Error {}

type Outcome = { ok: unknown } | { error: Record<string, unknown> };

function errorOf(e: unknown): Record<string, unknown> {
  if (e instanceof StorageError) {
    return {
      class: "StorageError",
      name: e.name,
      code: e.code,
      message: e.message,
      fields: [...e.fields],
    };
  }
  if (e instanceof Rollback) return { class: "Rollback" };
  return { class: "other", text: String(e) };
}

async function attempt(trace: Outcome[], f: () => Promise<unknown>): Promise<void> {
  try {
    trace.push({ ok: await f() });
  } catch (e) {
    trace.push({ error: errorOf(e) });
  }
}

/** Runs `op` on `db`. `top` is the adapter outside each transaction. Each answer goes on `trace`. */
async function apply(db: StorageAdapter, top: StorageAdapter, op: Op, trace: Outcome[]) {
  switch (op.kind) {
    case "create":
      return attempt(trace, () => db.create(op.model, op.row as never));
    case "createMany":
      return attempt(trace, () => db.createMany(op.model, op.rows as never));
    case "update":
      return attempt(trace, () => db.update(op.model, op.where as never, op.data as never));
    case "delete":
      return attempt(trace, () => db.delete(op.model, op.where as never));
    case "deleteRows":
      return attempt(trace, () => db.deleteRows(op.model, op.where as never));
    case "deleteOnlyWhile":
      return attempt(trace, async () =>
        db.deleteOnlyWhile?.(op.model, op.where as never, op.whileModel, op.whileWhere as never),
      );
    case "keep":
      return attempt(trace, () => db.keep());
    case "undoOnlyWhile":
      return attempt(trace, async () => db.undoOnlyWhile?.(op.model, op.where as never));
    case "outside":
      return apply(top, top, op.op, trace);
    case "transaction":
      return attempt(trace, () =>
        db.transaction(async (tx) => {
          for (const inner of op.ops) await apply(tx, top, inner, trace);
          if (op.end === "throw") throw new Rollback("rollback");
          return "commit";
        }),
      );
  }
}

/** Each row of each model in table order, and the count of statements. */
async function tables(db: StorageAdapter) {
  const sent = db.statementsSent?.();
  const rows: Record<string, unknown> = {};
  for (const m of MODELS) rows[m] = await db.findMany(m, []);
  return { sent, rows };
}

interface Tally {
  outcomes: number;
  unique: number;
  rolledBack: number;
}

async function differential(seed: number, steps: number, tally: Tally): Promise<void> {
  const r = rand(seed);
  const shipped = createMemoryAdapter();
  const reference = createReferenceAdapter();
  for (let step = 0; step < steps; step++) {
    for (const op of [opOf(r, 0), probeOf(r)]) {
      const a: Outcome[] = [];
      const b: Outcome[] = [];
      await apply(shipped, shipped, op, a);
      await apply(reference, reference, op, b);
      expect(a, `seed ${seed}, step ${step}`).toStrictEqual(b);
      for (const o of a) {
        tally.outcomes++;
        if ("error" in o && o.error.code === "unique_violation") tally.unique++;
        if ("error" in o && o.error.class === "Rollback") tally.rolledBack++;
      }
    }
    expect(await tables(shipped), `seed ${seed}, step ${step}`).toStrictEqual(
      await tables(reference),
    );
  }
}

describe("memory unique index: differential against the old full scan", () => {
  it("gives equal answers, errors, and tables for 16 seeds of 250 random steps", {
    timeout: 60_000,
  }, async () => {
    const tally: Tally = { outcomes: 0, unique: 0, rolledBack: 0 };
    for (let seed = 1; seed <= 16; seed++) await differential(seed, 250, tally);
    // The generator must reach the paths it is for, or a pass proves nothing.
    // The seeds are fixed, so the counts are too: 44 021, 17 131, and 4 671 (2026-12-12).
    expect(tally.outcomes).toBeGreaterThan(40_000);
    expect(tally.unique).toBeGreaterThan(15_000);
    expect(tally.rolledBack).toBeGreaterThan(4_000);
  });
});

const user = (id: string, keys: Row) =>
  rowOf("user", id, { email: null, username: null, phone: null, ...keys });

const violation = (model: string, fields: string[]) => ({
  name: "StorageError",
  code: "unique_violation",
  message: `unique_violation on ${model} (${fields.join(", ")})`,
  fields,
});

async function refusal(p: Promise<unknown>): Promise<unknown> {
  try {
    await p;
  } catch (e) {
    return e;
  }
  throw new Error("the write did not fail");
}

async function refused(p: Promise<unknown>, model: string, fields: string[]): Promise<void> {
  const e = await refusal(p);
  expect(e).toBeInstanceOf(StorageError);
  expect(e).toMatchObject(violation(model, fields));
}

const ids = async (db: StorageAdapter, model: M) => (await db.findMany(model, [])).map((r) => r.id);
const byId = (id: string) => [{ field: "id" as const, op: "eq" as const, value: id }];

// Each row runs on the shipped adapter and on the old one, so each expectation is the old behaviour.
describe.each([
  ["shipped", createMemoryAdapter],
  ["reference", createReferenceAdapter],
] as const)("memory unique keys, case by case (%s)", (_name, make) => {
  it("a duplicate of a stored row fails on its key and writes nothing", async () => {
    const db = make();
    await db.create("user", user("u1", { email: "a", phone: "p" }) as never);
    await refused(db.create("user", user("u2", { email: "a" }) as never), "user", ["email"]);
    await refused(db.create("user", user("u3", { phone: "p" }) as never), "user", ["phone"]);
    expect(await ids(db, "user")).toEqual(["u1"]);
  });

  it("a row that clashes on two keys names the first key of the schema", async () => {
    const db = make();
    await db.create("user", user("u1", { email: "a", username: "n" }) as never);
    await refused(db.create("user", user("u2", { username: "n", email: "a" }) as never), "user", [
      "email",
    ]);
  });

  it("a duplicate inside one batch: the first row that clashes names the key, and no row stays", async () => {
    const db = make();
    // u2 clashes with u1 on username before u3 clashes with u1 on email.
    const batch = [
      user("u1", { email: "a", username: "x" }),
      user("u2", { email: "b", username: "x" }),
      user("u3", { email: "a" }),
    ];
    await refused(db.createMany("user", batch as never), "user", ["username"]);
    expect(await ids(db, "user")).toEqual([]);
    const twins = [user("u1", { email: "a" }), user("u1", { email: "b" })];
    await refused(db.createMany("user", twins as never), "user", ["id"]);
    await db.create("user", user("u0", { phone: "p" }) as never);
    const late = [user("u1", { email: "a" }), user("u2", { phone: "p" })];
    await refused(db.createMany("user", late as never), "user", ["phone"]);
    expect(await ids(db, "user")).toEqual(["u0"]);
  });

  it("an update that moves a row onto the key of another row fails and changes no row", async () => {
    const db = make();
    await db.createMany("user", [user("u1", { email: "a" }), user("u2", { email: "b" })] as never);
    await refused(db.update("user", byId("u2"), { email: "a" }), "user", ["email"]);
    const both = [{ field: "id" as const, op: "in" as const, value: ["u1", "u2"] }];
    await refused(db.update("user", both, { email: "c" }), "user", ["email"]);
    const rows = await db.findMany("user", []);
    expect(rows.map((r) => [r.id, r.email])).toEqual([
      ["u1", "a"],
      ["u2", "b"],
    ]);
  });

  it("an update that keeps its own key passes, and an update frees the key it leaves", async () => {
    const db = make();
    await db.create("user", user("u1", { email: "a" }) as never);
    expect(await db.update("user", byId("u1"), { email: "a", name: "n" })).toBe(1);
    expect(await db.update("user", byId("u1"), { email: "z" })).toBe(1);
    await db.create("user", user("u2", { email: "a" }) as never);
    await refused(db.create("user", user("u3", { email: "z" }) as never), "user", ["email"]);
  });

  it("a delete, a deleteRows, and a deleteOnlyWhile free the key for a new row", async () => {
    const db = make();
    await db.createMany("user", [
      user("u1", { email: "a" }),
      user("u2", { email: "b" }),
      user("u3", { email: "c" }),
    ] as never);
    await db.delete("user", byId("u1"));
    await db.deleteRows("user", byId("u2"));
    await db.deleteOnlyWhile?.("user", byId("u3"), "user", byId("u3"));
    await db.createMany("user", [
      user("v1", { email: "a" }),
      user("v2", { email: "b" }),
      user("v3", { email: "c" }),
    ] as never);
    expect(await ids(db, "user")).toEqual(["v1", "v2", "v3"]);
  });

  it("a rolled-back transaction frees no key and takes no key", async () => {
    const db = make();
    await db.create("user", user("u1", { email: "a" }) as never);
    await expect(
      db.transaction(async (tx) => {
        await tx.delete("user", byId("u1"));
        await tx.create("user", user("u2", { email: "a" }) as never);
        await tx.create("user", user("u3", { email: "b" }) as never);
        await tx.update("user", byId("u2"), { email: "c" });
        throw new Error("stop");
      }),
    ).rejects.toThrow("stop");
    expect(await ids(db, "user")).toEqual(["u1"]);
    await refused(db.create("user", user("v1", { email: "a" }) as never), "user", ["email"]);
    await db.create("user", user("v2", { email: "b" }) as never);
    await db.create("user", user("v3", { email: "c" }) as never);
  });

  it("a rollback that puts back a row whose key an outside write took leaves two holders; the key stays taken until both go", async () => {
    const db = make();
    await db.create("user", user("u1", { email: "a" }) as never);
    await expect(
      db.transaction(async (tx) => {
        await tx.delete("user", byId("u1"));
        // An outside caller does not wait for the transaction.
        await db.create("user", user("u2", { email: "a" }) as never);
        throw new Error("stop");
      }),
    ).rejects.toThrow("stop");
    expect(await ids(db, "user")).toEqual(["u2", "u1"]);
    await refused(db.create("user", user("v", { email: "a" }) as never), "user", ["email"]);
    await db.delete("user", byId("u2"));
    await refused(db.create("user", user("v", { email: "a" }) as never), "user", ["email"]);
    await db.delete("user", byId("u1"));
    await db.create("user", user("v", { email: "a" }) as never);
  });

  it("a composite key clashes only on all of its fields, and each key of a model is checked", async () => {
    const db = make();
    const identity = (id: string, provider: string, subject: string) =>
      rowOf("identity", id, { provider, subject });
    await db.createMany("identity", [
      identity("i1", "g", "s1"),
      identity("i2", "g", "s2"),
      identity("i3", "h", "s1"),
    ] as never);
    await refused(db.create("identity", identity("i4", "g", "s1") as never), "identity", [
      "provider",
      "subject",
    ]);
    const receipt = (id: string, grantId: string, seq: number) =>
      rowOf("agentReceipt", id, { grantId, seq });
    await db.createMany("agentReceipt", [receipt("r1", "g", 1), receipt("r2", "g", 2)] as never);
    await refused(db.create("agentReceipt", receipt("r3", "g", 1) as never), "agentReceipt", [
      "grantId",
      "seq",
    ]);
    const subject = (id: string, sector: string, userId: string, sub: string) =>
      rowOf("oauthSubject", id, { sector, userId, subject: sub });
    await db.create("oauthSubject", subject("o1", "a", "u", "s1") as never);
    await refused(
      db.create("oauthSubject", subject("o2", "a", "u", "s2") as never),
      "oauthSubject",
      ["sector", "userId"],
    );
    await refused(
      db.create("oauthSubject", subject("o3", "b", "u", "s1") as never),
      "oauthSubject",
      ["subject"],
    );
  });

  it("a null in a unique field never clashes, by create, by createMany, and by update", async () => {
    const db = make();
    await db.create("user", user("u1", {}) as never);
    await db.createMany("user", [user("u2", {}), user("u3", { email: "a" })] as never);
    const all = [{ field: "isAnonymous" as const, op: "eq" as const, value: false }];
    expect(await db.update("user", all, { email: null })).toBe(3);
    await refused(db.update("user", all, { phone: "p" }), "user", ["phone"]);
    expect(await ids(db, "user")).toEqual(["u1", "u2", "u3"]);
  });
});

describe("uniqueKeyOf", () => {
  it("is null when any field of the key is null, missing, or NaN", () => {
    expect(uniqueKeyOf(["a"], { a: null })).toBeNull();
    expect(uniqueKeyOf(["a"], {})).toBeNull();
    expect(uniqueKeyOf(["a"], { a: Number.NaN })).toBeNull();
    expect(uniqueKeyOf(["a", "b"], { a: 1, b: null })).toBeNull();
    expect(uniqueKeyOf(["a", "b"], { a: null, b: 1 })).toBeNull();
    expect(uniqueKeyOf(["a", "b"], { a: 1, b: 2 })).not.toBeNull();
  });

  const VALUES: unknown[] = [
    null,
    undefined,
    0,
    -0,
    1,
    1.5,
    Number.NaN,
    Number.POSITIVE_INFINITY,
    Number.NEGATIVE_INFINITY,
    1n,
    0n,
    "",
    "0",
    "1",
    "1n",
    "a",
    "A",
    "a,b",
    '"',
    '","',
    "\\",
    "\u0000",
    "\ud800",
    "𐀀",
    "true",
    "null",
    "Infinity",
    true,
    false,
    new Date(0),
    new Date(1),
    { a: 1 },
    '{"a":1}',
    [1],
    "[1]",
    ["a", "b"],
    // No tag: the adapter cannot store these (structuredClone refuses them), and uniqueKeyOf throws.
    Symbol("x"),
    Symbol("x"),
    () => 1,
  ];
  const storable = (v: unknown) => typeof v !== "symbol" && typeof v !== "function";
  const STORABLE = VALUES.filter(storable);

  it("throws a TypeError for a value with no tag, such as a Symbol, also in a composite key", () => {
    expect(() => uniqueKeyOf(["f"], { f: Symbol("x") })).toThrow(TypeError);
    expect(() => uniqueKeyOf(["f"], { f: () => 1 })).toThrow(TypeError);
    expect(() => uniqueKeyOf(["f", "g"], { f: "a", g: Symbol("x") })).toThrow(TypeError);
  });

  it("gives two rows one key exactly when the old compare finds a clash: each pair of one field", () => {
    for (const x of VALUES) {
      for (const y of VALUES) {
        const a = { f: x };
        const b = { f: y };
        if (!storable(x) || !storable(y)) {
          // The key text refuses the value; it never claims a clash or no clash.
          const bad = storable(x) ? b : a;
          expect(() => uniqueKeyOf(["f"], bad)).toThrow(TypeError);
          continue;
        }
        const ka = uniqueKeyOf(["f"], a);
        const same = ka !== null && ka === uniqueKeyOf(["f"], b);
        expect(same, `${String(x)} and ${String(y)}`).toBe(sameUniqueKey(["f"], a, b));
      }
    }
  });

  it("gives two rows one key exactly when the old compare finds a clash: 20 000 pairs of two fields", () => {
    const r = rand(7);
    for (let i = 0; i < 20_000; i++) {
      const a = { f: pick(r, STORABLE), g: pick(r, STORABLE) };
      // Half the pairs share a field, so a clash is common.
      const b =
        r() < 0.5
          ? { f: a.f, g: r() < 0.5 ? a.g : pick(r, STORABLE) }
          : { f: pick(r, STORABLE), g: pick(r, STORABLE) };
      const ka = uniqueKeyOf(["f", "g"], a);
      const same = ka !== null && ka === uniqueKeyOf(["f", "g"], b);
      expect(same).toBe(sameUniqueKey(["f", "g"], a, b));
    }
  });
});

/**
 * The cost, counted and not timed, so a loaded machine cannot make it flake.
 * Two test hooks of memory.ts:
 * - `normCalls` counts each read of a value by `norm`, the one reader of each
 *   compare. The key of agentReceipt has two fields, and a write reads each
 *   field of each unique key once: 2 reads a row. The bound allows 4.
 * - `rowVisits` counts each row that a walk of a table visits. The rows of a
 *   table are a private field, and `Table.scan` is the one walk. So a scan
 *   with no `norm` call (an id compare, or a select with no where) counts too.
 * The old full scan read about n squared values for a seed of n rows.
 */
describe("memory unique index: the cost of a write does not grow with the table", () => {
  const N = 20_000;
  const PER_ROW = 4;
  const receipt = (i: number) =>
    rowOf("agentReceipt", `r${i}`, { grantId: `g${i % 100}`, seq: Math.floor(i / 100) });
  /** The reads by `norm` and the row visits of `f`. */
  const cost = async (f: () => Promise<unknown>) => {
    const reads = normCalls.count;
    const visits = rowVisits.count;
    await f();
    return { reads: normCalls.count - reads, visits: rowVisits.count - visits };
  };
  const seeded = async () => {
    const db = createMemoryAdapter();
    await db.createMany("agentReceipt", Array.from({ length: N }, (_, i) => receipt(i)) as never);
    return db;
  };

  it(`a seed of ${N} rows by create reads at most ${PER_ROW} values a row and visits no row`, {
    timeout: 120_000,
  }, async () => {
    const db = createMemoryAdapter();
    const c = await cost(async () => {
      for (let i = 0; i < N; i++) await db.create("agentReceipt", receipt(i) as never);
    });
    expect(c.reads).toBeLessThanOrEqual(PER_ROW * N);
    // The count is live: each row reads its key.
    expect(c.reads).toBeGreaterThanOrEqual(N);
    expect(c.visits).toBe(0);
  });

  it(`a seed of ${N} rows by one createMany reads at most ${PER_ROW} values a row, and so does a second batch into the full table; neither visits a row`, {
    timeout: 120_000,
  }, async () => {
    const db = createMemoryAdapter();
    const rows = Array.from({ length: N }, (_, i) => receipt(i));
    const c = await cost(() => db.createMany("agentReceipt", rows as never));
    expect(c.reads).toBeLessThanOrEqual(PER_ROW * N);
    expect(c.reads).toBeGreaterThanOrEqual(N);
    expect(c.visits).toBe(0);
    const more = Array.from({ length: 1000 }, (_, i) => receipt(N + i));
    const m = await cost(() => db.createMany("agentReceipt", more as never));
    expect(m.reads).toBeLessThanOrEqual(PER_ROW * 1000);
    expect(m.visits).toBe(0);
  });

  it(`one create into a table of ${N} rows reads at most ${PER_ROW} values and visits no row, also when it is refused`, {
    timeout: 120_000,
  }, async () => {
    const db = await seeded();
    const c = await cost(() => db.create("agentReceipt", receipt(N) as never));
    expect(c.reads).toBeLessThanOrEqual(PER_ROW);
    expect(c.visits).toBe(0);
    const twin = { ...receipt(5), id: "twin" };
    const t = await cost(() =>
      refused(db.create("agentReceipt", twin as never), "agentReceipt", ["grantId", "seq"]),
    );
    expect(t.reads).toBeLessThanOrEqual(PER_ROW);
    expect(t.visits).toBe(0);
  });

  it(`one update by id in a table of ${N} rows visits each row once, for its select, and no more, also when it is refused`, {
    timeout: 120_000,
  }, async () => {
    const db = await seeded();
    const where = [{ field: "id" as const, op: "eq" as const, value: "r7" }];
    // A new key: the select reads 2 values a row (the field and the where value), and the check
    // reads the key of the one next row.
    const c = await cost(() => db.update("agentReceipt", where, { seq: 999 }));
    expect(c.visits).toBe(N);
    expect(c.reads).toBeLessThanOrEqual(2 * N + PER_ROW * 2);
    // The key of another row: refused, and still one walk.
    const t = await cost(() =>
      refused(db.update("agentReceipt", where, { grantId: "g8", seq: 0 }), "agentReceipt", [
        "grantId",
        "seq",
      ]),
    );
    expect(t.visits).toBe(N);
    expect(t.reads).toBeLessThanOrEqual(2 * N + PER_ROW * 2);
  });
});

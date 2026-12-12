/**
 * The memory adapter as it was before its unique index (0.10.0), for tests
 * only. Each write scans the whole table for a unique clash, so a seed of n
 * rows costs n squared. The differential test drives this copy and the
 * shipped adapter with the same operations, and asserts equal answers and
 * equal tables. Do not ship it and do not fix its cost: it is the reference.
 * The code is the code of src/storage/memory.ts at tag v0.10.0, with fewer
 * comments.
 */
import { type ModelName, type Models, schema } from "../src/schema.js";
import {
  type FindManyOptions,
  type StorageAdapter,
  StorageError,
  type Where,
} from "../src/storage/port.js";
import {
  assertWhereText,
  coreStatements,
  D1_BOUND_PARAMS,
  insertChunks,
  rowsPerInsertOf,
  SQLITE,
  sortsOf,
} from "../src/storage/sql.js";

type Store = Map<ModelName, Map<string, Record<string, unknown>>>;

function norm(v: unknown): string | number | boolean | null {
  if (v === undefined || v === null) return null;
  if (v instanceof Date) return v.getTime();
  if (typeof v === "object") return JSON.stringify(v);
  return v as string | number | boolean;
}

function assertFields(model: ModelName, fields: Iterable<string>): void {
  const def = schema[model];
  for (const f of fields) {
    if (!(f in def.fields)) throw new StorageError("unknown_field", model, [f]);
  }
}

function matches<M extends ModelName>(row: Record<string, unknown>, where: Where<M>[]): boolean {
  return where.every((w) => {
    const v = norm(row[w.field]);
    switch (w.op) {
      case "eq":
        return v === norm(w.value);
      case "ne": {
        const t = norm(w.value);
        return t === null ? v !== null : v !== null && v !== t;
      }
      case "in":
        return v !== null && (w.value as unknown[]).some((x) => norm(x) === v);
      case "startsWith":
        return typeof v === "string" && v.startsWith(w.value as string);
      case "lt":
      case "lte":
      case "gt":
      case "gte": {
        const t = norm(w.value);
        if (v === null || t === null) return false;
        if (w.op === "lt") return v < t;
        if (w.op === "lte") return v <= t;
        if (w.op === "gt") return v > t;
        return v >= t;
      }
      default:
        return false;
    }
  });
}

function clone<T>(v: T): T {
  return structuredClone(v);
}

/** True when two rows hold the same values for a unique key. Null in any field never conflicts, as in SQL. */
export function sameUniqueKey(
  key: readonly string[],
  a: Record<string, unknown>,
  b: Record<string, unknown>,
): boolean {
  return key.every((f) => {
    const x = norm(a[f]);
    return x !== null && x === norm(b[f]);
  });
}

/** The old check: each unique key in schema order, against each row of `others`. */
export function checkUnique(
  model: ModelName,
  others: Iterable<Record<string, unknown>>,
  row: Record<string, unknown>,
): void {
  const rows = [...others];
  for (const key of schema[model].unique as readonly (readonly string[])[]) {
    for (const other of rows) {
      if (sameUniqueKey(key, other, row)) {
        throw new StorageError("unique_violation", model, key);
      }
    }
  }
}

type Undo = () => void;

interface UndoGuard {
  model: ModelName;
  where: Where<ModelName>[];
  also: { model: ModelName; where: Where<ModelName>[] } | null;
}

interface Lock {
  tail: Promise<void>;
}

function assertPrefixes<M extends ModelName>(model: M, where: Where<M>[]): void {
  const fields = schema[model].fields as Record<string, { type: string }>;
  for (const w of where) {
    assertWhereText(model, w.field, w.value);
    if (w.op !== "startsWith") continue;
    if (fields[w.field]?.type !== "string" || typeof w.value !== "string" || w.value === "") {
      throw new StorageError("invalid_argument", model, [w.field]);
    }
  }
}

function adapterOn(
  store: Store,
  lock: Lock,
  log: Undo[] | null,
  sent: { statements: number },
  inherited: UndoGuard | null = null,
): StorageAdapter {
  const table = (model: ModelName) => {
    if (!Object.hasOwn(schema, model)) throw new StorageError("unknown_model", model);
    let t = store.get(model);
    if (!t) {
      t = new Map();
      store.set(model, t);
    }
    return t;
  };

  const select = <M extends ModelName>(model: M, where: Where<M>[]) => {
    const t = table(model);
    assertFields(
      model,
      where.map((w) => w.field),
    );
    assertPrefixes(model, where);
    return [...t.values()].filter((r) => matches(r, where));
  };

  const d1 = coreStatements(SQLITE);

  let guard: UndoGuard | null = inherited;
  const putBack = (t: Map<string, Record<string, unknown>>, r: Record<string, unknown>): Undo => {
    const g = guard;
    return () => {
      if (g && select(g.model, g.where).length === 0) return;
      if (g?.also && select(g.also.model, g.also.where).length === 0) return;
      t.set(r.id as string, r);
    };
  };

  return {
    isolated: false,
    async create<M extends ModelName>(model: M, data: Models[M]): Promise<Models[M]> {
      sent.statements++;
      const t = table(model);
      assertFields(model, Object.keys(data));
      const row = clone(data as unknown as Record<string, unknown>);
      if (t.has(row.id as string)) throw new StorageError("unique_violation", model, ["id"]);
      checkUnique(model, t.values(), row);
      t.set(row.id as string, row);
      log?.push(() => t.delete(row.id as string));
      return clone(row) as unknown as Models[M];
    },
    async createMany<M extends ModelName>(
      model: M,
      rows: readonly Models[M][],
    ): Promise<Models[M][]> {
      const t = table(model);
      if (rows.length === 0) return [];
      const added: Record<string, unknown>[] = [];
      for (const data of rows) {
        assertFields(model, Object.keys(data));
        const row = clone(data as unknown as Record<string, unknown>);
        if (t.has(row.id as string) || added.some((r) => r.id === row.id))
          throw new StorageError("unique_violation", model, ["id"]);
        checkUnique(model, [...t.values(), ...added], row);
        added.push(row);
      }
      sent.statements += insertChunks(d1, model, rows, D1_BOUND_PARAMS).length;
      for (const row of added) {
        t.set(row.id as string, row);
        log?.push(() => t.delete(row.id as string));
      }
      return added.map((r) => clone(r) as unknown as Models[M]);
    },
    rowsPerInsert(model: ModelName): number {
      table(model);
      return rowsPerInsertOf(d1, model, D1_BOUND_PARAMS);
    },
    async findOne<M extends ModelName>(model: M, where: Where<M>[]): Promise<Models[M] | null> {
      sent.statements++;
      const rows = select(model, where);
      return rows.length ? (clone(rows[0]) as unknown as Models[M]) : null;
    },
    async findMany<M extends ModelName>(
      model: M,
      where: Where<M>[],
      opts?: FindManyOptions<M>,
    ): Promise<Models[M][]> {
      sent.statements++;
      let rows = select(model, where);
      const limit = opts?.limit;
      if (limit !== undefined && !(Number.isSafeInteger(limit) && limit >= 0)) {
        throw new StorageError("invalid_argument", model, ["limit"]);
      }
      const sorts = sortsOf(model, opts);
      if (sorts.length > 0) {
        rows = rows.sort((a, b) => {
          for (const { field, dir } of sorts) {
            const x = norm(a[field]);
            const y = norm(b[field]);
            const c = x === y ? 0 : x === null ? 1 : y === null ? -1 : x < y ? -1 : 1;
            if (c !== 0) return dir === "asc" ? c : -c;
          }
          return 0;
        });
      }
      if (limit !== undefined) rows = rows.slice(0, limit);
      return rows.map((r) => clone(r) as unknown as Models[M]);
    },
    async update<M extends ModelName>(
      model: M,
      where: Where<M>[],
      data: Partial<Omit<Models[M], "id">>,
    ): Promise<number> {
      sent.statements++;
      const t = table(model);
      assertFields(model, Object.keys(data));
      if (Object.hasOwn(data, "id")) throw new StorageError("unknown_field", model, ["id"]);
      if (where.length === 0) throw new StorageError("invalid_argument", model, ["where"]);
      const rows = select(model, where);
      const patch = clone(data as unknown as Record<string, unknown>);
      const touched = new Set(rows.map((r) => r.id as string));
      const applied = [...t.values()].filter((r) => !touched.has(r.id as string));
      const nexts: Record<string, unknown>[] = [];
      for (const r of rows) {
        const next = { ...r, ...clone(patch) };
        checkUnique(model, applied, next);
        applied.push(next);
        nexts.push(next);
      }
      for (const next of nexts) t.set(next.id as string, next);
      for (const r of rows) log?.push(() => t.set(r.id as string, r));
      return rows.length;
    },
    async delete<M extends ModelName>(model: M, where: Where<M>[]): Promise<number> {
      sent.statements++;
      const t = table(model);
      if (where.length === 0) throw new StorageError("invalid_argument", model, ["where"]);
      const rows = select(model, where);
      for (const r of rows) {
        t.delete(r.id as string);
        log?.push(putBack(t, r));
      }
      return rows.length;
    },
    async deleteRows<M extends ModelName>(model: M, where: Where<M>[]): Promise<Models[M][]> {
      sent.statements++;
      const t = table(model);
      if (where.length === 0) throw new StorageError("invalid_argument", model, ["where"]);
      const rows = select(model, where);
      for (const r of rows) {
        t.delete(r.id as string);
        log?.push(putBack(t, r));
      }
      return rows.map((r) => clone(r) as unknown as Models[M]);
    },
    async deleteOnlyWhile<M extends ModelName, G extends ModelName>(
      model: M,
      where: Where<M>[],
      whileModel: G,
      whileWhere: Where<G>[],
    ): Promise<number> {
      sent.statements++;
      const t = table(model);
      if (where.length === 0) throw new StorageError("invalid_argument", model, ["where"]);
      const rows = select(model, where);
      if (select(whileModel, whileWhere).length === 0) return 0;
      for (const r of rows) {
        t.delete(r.id as string);
        log?.push(putBack(t, r));
      }
      return rows.length;
    },
    async keep() {
      if (log) log.length = 0;
      guard = inherited;
      return true;
    },
    async undoOnlyWhile<M extends ModelName, G extends ModelName = M>(
      model: M,
      where: Where<M>[],
      also?: { model: G; where: Where<G>[] },
    ): Promise<void> {
      select(model, where);
      if (also) select(also.model, also.where);
      const terms = where as Where<ModelName>[];
      const second = also ? { model: also.model, where: also.where as Where<ModelName>[] } : null;
      if (guard && guard !== inherited) {
        guard.model = model;
        guard.where = terms;
        guard.also = second;
      } else guard = { model, where: terms, also: second };
    },
    async transaction<T>(fn: (tx: StorageAdapter) => Promise<T>): Promise<T> {
      const run = async (): Promise<T> => {
        const own: Undo[] = [];
        try {
          const value = await fn(adapterOn(store, lock, own, sent, log ? guard : null));
          log?.push(...own);
          return value;
        } catch (e) {
          for (let i = own.length - 1; i >= 0; i--) own[i]?.();
          throw e;
        }
      };
      if (log) return run();
      const result = lock.tail.then(run);
      lock.tail = result.then(
        () => undefined,
        () => undefined,
      );
      return result;
    },
    statementsSent() {
      return sent.statements;
    },
    async ping() {
      sent.statements++;
    },
  };
}

/** The reference adapter: the old memory adapter with its full-table scan. */
export function createReferenceAdapter(): StorageAdapter {
  return adapterOn(new Map(), { tail: Promise.resolve() }, null, { statements: 0 });
}

import { applyD1Migrations, env } from "cloudflare:test";
import type { OperatorAuditRow } from "@authtempo/core";
import { describe, expect, it } from "vitest";
import { betterAuthSchemaStorage } from "../../src/storage/index.js";
import {
  auditOf,
  engine,
  impersonatedUser,
  newOperator,
  operatorEngine,
  pendingOf,
  rowsOf,
  setupOf,
} from "../account-delete-cascade-suite.js";
import { BETTER_AUTH_SQLITE } from "../fixtures.js";
import { counting } from "./counting.js";
import { execD1 } from "./schema.js";

// Decisions 3 to 5 of plan 12o on the D1 storage of the Better Auth tables.
// A user delete there cascades to the sessions. So the delete records the
// impersonation sessions that its page does not end, and the sweep writes
// their stop rows. Each delete and each sweep runs on a new storage over a
// counting binding. That is one invocation, with 50 queries or fewer (D1
// limits page updated 21 April 2026, read 2026-10-21).

await execD1(BETTER_AUTH_SQLITE);
await applyD1Migrations(env.DB, env.COMPAT_MIGRATIONS);

const database = betterAuthSchemaStorage({ dialect: "d1", db: env.DB });
const APP = { kind: "app", name: "support-tool" } as const;

/**
 * The edge of a secret's delete with the impersonation tool on. The user
 * has no solo organization. The edge counts the organizations that the user
 * owns with another owner. The run of 2026-11-04 gave 3, as each cost 3
 * queries. Plan 13c Task 1 reads one recount for all of them, so each costs
 * 2. The run of 2026-11-24 22:07:31 on the binding (load 2.69, 18 CPUs):
 * the tool on takes 5 and refuses 6; the tool off takes 6 and refuses 7.
 */
const SECRET_EDGE = 5;
/** The queries of the refused delete, of the same delete with the tool off, and of the delete at the edge. */
const SECRET_COUNTS = [14, 45, 45];

/**
 * The most organizations owned with another owner that the delete of an
 * operator with impersonation sessions takes: 3 on 2026-11-04, and 5 after
 * plan 13c Task 1 (the same run of 2026-11-24 22:07:31).
 */
const OPERATOR_EDGE = 5;
/** The queries of the refused delete and of the delete at the edge. */
const OPERATOR_COUNTS = [14, 47];

/** A new storage over a counting view of `binding`: one invocation. */
function invocation(binding: D1Database = env.DB) {
  const { db, count } = counting(binding);
  return { storage: betterAuthSchemaStorage({ dialect: "d1", db }).storage, count };
}

/** The app actor deletes the user at `at`, in one invocation over `binding`. */
async function deleteAt(userId: string, at: Date, binding: D1Database = env.DB) {
  const act = invocation(binding);
  const e = operatorEngine(act.storage, at);
  const answer = await e.auth.api.operator.users.delete({
    actor: APP,
    userId,
    reason: "Ticket 12o-2",
    ip: null,
    userAgent: null,
  });
  return { answer, queries: act.count.queries, ends: e.ends, acted: e.acted };
}

/** One sweep with a budget of 50 at `at`, in one invocation. */
async function sweepAt(at: Date) {
  const run = invocation();
  const e = operatorEngine(run.storage, at);
  await e.auth.api.sweepExpired({ callBudget: 50 });
  return { queries: run.count.queries, acted: e.acted };
}

/** The key that gives the statement of the binding under a racing view. */
const RAW = Symbol("raw");

/**
 * A view of `binding` that runs `between` once, right after the first
 * statement whose SQL matches `match` answers. So another flow lands at that
 * point of the act. D1 has no row lock, so a parallel request can land there.
 */
function racing(binding: D1Database, match: RegExp, between: () => Promise<void>) {
  let fired = false;
  const wrap = (s: D1PreparedStatement, sql: string): D1PreparedStatement =>
    new Proxy(s, {
      get(target, key) {
        if (key === RAW) return target;
        if (key === "bind") return (...values: unknown[]) => wrap(target.bind(...values), sql);
        if (key === "run" || key === "all" || key === "first" || key === "raw")
          return async (...args: unknown[]) => {
            const answer = await (target[key] as (...a: unknown[]) => Promise<unknown>).apply(
              target,
              args,
            );
            if (!fired && match.test(sql)) {
              fired = true;
              await between();
            }
            return answer;
          };
        const value = Reflect.get(target, key);
        return typeof value === "function" ? value.bind(target) : value;
      },
    });
  const view = new Proxy(binding, {
    get(target, key) {
      if (key === "prepare") return (sql: string) => wrap(target.prepare(sql), sql);
      if (key === "batch")
        return (statements: D1PreparedStatement[]) =>
          target.batch(
            statements.map((s) => (s as unknown as Record<symbol, D1PreparedStatement>)[RAW] ?? s),
          );
      const value = Reflect.get(target, key);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
  return { db: view, fired: () => fired };
}

type Scene = Awaited<ReturnType<typeof impersonatedUser>>;

/** The rows of `acted` whose target is the user of `scene`. */
const ofScene = (acted: readonly OperatorAuditRow[], scene: Scene) =>
  acted.filter((r) => r.targetUserId === scene.userId);

/** The id of the first impersonation session of `scene`. */
const imp0 = (scene: Scene) => scene.impersonations[0]?.id;

/** The stop rows of the user of `scene`, oldest first. */
const stopsOf = async (scene: Scene) =>
  (await auditOf(scene.setup, scene.userId)).filter((r) => r.action === "impersonation_stop");

/** The count of the stop entries of each pending-end row of the user of `scene`. */
const owedOf = async (scene: Scene) =>
  (await pendingOf(database.storage, scene.userId)).map((r) =>
    Array.isArray(r.data?.stops) ? r.data.stops.length : 0,
  );

describe("the stop rows of a cascading delete on the compat D1 storage (decisions 3 to 5 of plan 12o)", () => {
  it("records 3 impersonation sessions past a page of 60 own sessions; one sweep writes their stop rows", {
    timeout: 120_000,
  }, async () => {
    const scene = await impersonatedUser(database, 60, 3, 1);
    expect(scene.sessions).toHaveLength(63);
    expect(scene.sessions.slice(-3)).toEqual(scene.impersonations);
    const at = new Date();
    const deleted = await deleteAt(scene.userId, at);
    expect(deleted.answer.ok, JSON.stringify(deleted.answer)).toBe(true);
    expect(deleted.queries).toBeLessThanOrEqual(50);
    expect((await rowsOf(database.storage, scene.userId, "none")).sessions).toBe(0);
    expect(await stopsOf(scene)).toEqual([]);
    expect(await owedOf(scene)).toEqual([3]);
    const later = new Date(at.getTime() + 60_000);
    const swept = await sweepAt(later);
    expect(swept.queries).toBeLessThanOrEqual(50);
    const stops = await stopsOf(scene);
    expect(
      stops.map((r) => ({
        actorId: r.actorId,
        data: r.data,
        createdAt: r.createdAt.toISOString(),
      })),
    ).toEqual(
      scene.impersonations.map((r) => ({
        actorId: r.actorId,
        data: { sessionId: r.id, cause: "account_delete", endedAt: at.toISOString() },
        createdAt: later.toISOString(),
      })),
    );
    // operator.afterAction ran once per stop row.
    expect(ofScene(swept.acted, scene).map((r) => r.id)).toEqual(stops.map((r) => r.id));
    expect(await pendingOf(database.storage, scene.userId)).toEqual([]);
    // Run of 2026-11-04: the queries of the delete, the own sessions that its page ended with
    // the hook, and the queries of the sweep. The sweep's read of the stop rows (ruling 19 of
    // plan 12o) made it 27, from 26. Plan 14a ruling O-R7 (run of 2026-11-29): the step of the
    // agent grants of deleted users sends 2 idle queries, so the sweep sends 29. The act stays.
    // Plan 14b, rulings C15 and C47 (run of 2026-12-09 19:28 CST, head 7fc445c22 with the files
    // of lane FB, Apple M5 Max, 18 cores, load 16.03): the step of the receipts of deleted users
    // sends 2 idle queries, the cursor read and an empty page, so the sweep sends 31. `agents` is
    // off here, so the step of old receipts does not run. The act stays.
    expect([deleted.queries, deleted.ends.length, swept.queries]).toEqual([47, 14, 31]);
  });

  it("writes the stop rows of 100 impersonation sessions of 5 operators over sweeps of 50 calls", {
    timeout: 300_000,
  }, async () => {
    const scene = await impersonatedUser(database, 2, 100, 5);
    expect(scene.impersonations).toHaveLength(100);
    const at = new Date();
    const deleted = await deleteAt(scene.userId, at);
    expect(deleted.answer.ok, JSON.stringify(deleted.answer)).toBe(true);
    expect(deleted.queries).toBeLessThanOrEqual(50);
    // The page ends some impersonation sessions with their stop rows, at the delete time.
    const inPage = (await stopsOf(scene)).length;
    expect(await owedOf(scene)).toEqual([100 - inPage]);
    // Each sweep writes the stop rows that fit, and leaves the rest on the row.
    const written: number[] = [];
    const queries: number[] = [];
    let owed = 100 - inPage;
    for (let i = 1; owed > 0 && i <= 10; i++) {
      const before = (await stopsOf(scene)).length;
      const swept = await sweepAt(new Date(at.getTime() + i * 60_000));
      expect(swept.queries).toBeLessThanOrEqual(50);
      queries.push(swept.queries);
      const now = (await stopsOf(scene)).length - before;
      expect(ofScene(swept.acted, scene)).toHaveLength(now);
      written.push(now);
      owed -= now;
      expect(await owedOf(scene)).toEqual(owed > 0 ? [owed] : []);
    }
    // Run of 2026-11-04: the queries of the delete and the stop rows of its page. Then the
    // stop rows of each sweep, and the queries of each sweep. Each sweep reads the stop rows
    // of the user once (ruling 19 of plan 12o), so it writes 25, not 26. Plan 14a ruling O-R7
    // (run of 2026-11-29): the step of the agent grants of deleted users sends 2 idle queries in
    // the last sweep, 43 to 45. A sweep of 50 has no room for it. The act stays.
    expect([deleted.queries, inPage, ...written, ...queries]).toEqual([
      47, 6, 25, 25, 25, 19, 50, 50, 50, 45,
    ]);
    const stops = await stopsOf(scene);
    expect(stops.map((r) => r.data?.sessionId).sort()).toEqual(
      scene.impersonations.map((r) => r.id).sort(),
    );
    expect(new Set(stops.map((r) => r.actorId)).size).toBe(5);
    // The rows of the sweep hold the delete time.
    expect(stops.slice(inPage).every((r) => r.data?.endedAt === at.toISOString())).toBe(true);
  });

  it("refuses a delete of a user with 101 impersonation sessions with delete_too_large, and changes no row", {
    timeout: 300_000,
  }, async () => {
    const scene = await impersonatedUser(database, 2, 101, 5);
    expect(scene.sessions).toHaveLength(103);
    const state = async () => ({
      rows: await rowsOf(database.storage, scene.userId, "none"),
      audit: (await auditOf(scene.setup, scene.userId)).length,
      pending: await pendingOf(database.storage, scene.userId),
    });
    const before = await state();
    const deleted = await deleteAt(scene.userId, new Date());
    expect(deleted.answer).toMatchObject({ ok: false, code: "delete_too_large" });
    expect(deleted.queries).toBeLessThanOrEqual(50);
    // Run of 2026-11-04: the queries of the refused delete, with its undo.
    expect(deleted.queries).toBe(15);
    expect(deleted.acted).toEqual([]);
    expect(await state()).toEqual(before);
    expect(before.rows).toMatchObject({ user: true, sessions: 103 });
  });
  it("writes no stop row for an impersonation session that expired before the delete", {
    timeout: 120_000,
  }, async () => {
    // An expiry writes no stop row (spec 26 item 9). The delete comes one
    // minute after the expiry of the impersonation session, before any sweep.
    const scene = await impersonatedUser(database, 20, 1, 1);
    const [imp] = scene.impersonations;
    if (!imp) throw new Error("no impersonation session");
    const at = new Date(imp.expiresAt.getTime() + 60_000);
    const deleted = await deleteAt(scene.userId, at);
    expect(deleted.answer.ok, JSON.stringify(deleted.answer)).toBe(true);
    expect(deleted.queries).toBeLessThanOrEqual(50);
    // The own sessions past the page leave the row, with no stop entry.
    expect(await owedOf(scene)).toEqual([0]);
    await sweepAt(new Date(at.getTime() + 60_000));
    expect(await stopsOf(scene)).toEqual([]);
    expect(await pendingOf(database.storage, scene.userId)).toEqual([]);
  });

  it("writes the owed stop rows also when the sweep runs with the impersonation tool off", {
    timeout: 120_000,
  }, async () => {
    const scene = await impersonatedUser(database, 20, 1, 1);
    const at = new Date();
    const deleted = await deleteAt(scene.userId, at);
    expect(deleted.answer.ok, JSON.stringify(deleted.answer)).toBe(true);
    expect(await owedOf(scene)).toEqual([1]);
    const run = invocation();
    const acted: OperatorAuditRow[] = [];
    const later = new Date(at.getTime() + 60_000);
    const { auth } = engine(run.storage, [], {
      operator: { users: true },
      clock: { now: () => new Date(later) },
      hooks: { operator: { afterAction: (e) => void acted.push(e.audit) } },
    });
    await auth.api.sweepExpired();
    const stops = await stopsOf(scene);
    expect(stops.map((r) => r.data)).toEqual([
      { sessionId: imp0(scene), cause: "account_delete", endedAt: at.toISOString() },
    ]);
    expect(ofScene(acted, scene).map((r) => r.id)).toEqual(stops.map((r) => r.id));
    expect(await pendingOf(database.storage, scene.userId)).toEqual([]);
  });

  it("writes no second stop row for a session that a stop ends between the delete's read and its page", {
    timeout: 120_000,
  }, async () => {
    // Ruling 19 of plan 12o. The operator stops the impersonation through the
    // shim right after the delete reads the impersonation sessions. The page
    // then finds no session left, and the pending-end row still names the
    // stopped session. The sweep reads the stop row of the stop, and writes no
    // row for that session.
    const scene = await impersonatedUser(database, 2, 1, 1);
    const [imp] = scene.impersonations;
    const [cookie] = scene.cookies;
    if (!imp || !cookie) throw new Error("no impersonation session");
    let stopped = 0;
    const view = racing(env.DB, /"taActorId" IS NOT NULL/, async () => {
      stopped = (await scene.setup.call("/admin/stop-impersonating", {}, cookie)).status;
    });
    const at = new Date();
    const deleted = await deleteAt(scene.userId, at, view.db);
    expect(deleted.answer.ok, JSON.stringify(deleted.answer)).toBe(true);
    expect([view.fired(), stopped]).toEqual([true, 200]);
    const stops = await stopsOf(scene);
    expect(stops.map((r) => r.data)).toEqual([{ sessionId: imp.id, cause: "stop" }]);
    // The delete cannot see the stop, so its pending-end row names the session.
    expect((await pendingOf(database.storage, scene.userId)).map((r) => r.data?.stops)).toEqual([
      [{ sessionId: imp.id, actorId: imp.actorId }],
    ]);
    const swept = await sweepAt(new Date(at.getTime() + 60_000));
    expect(await stopsOf(scene)).toEqual(stops);
    expect(ofScene(swept.acted, scene)).toEqual([]);
    expect(await pendingOf(database.storage, scene.userId)).toEqual([]);
  });

  it("writes no second stop row for a session that a stop ends between the page and the cascade, with a clock 3 s behind", {
    timeout: 120_000,
  }, async () => {
    // The page ends 14 own sessions, and the pending-end row names the
    // impersonation session. The stop lands right after that row, before the
    // user delete. It runs on an instance whose clock runs 3 s behind the
    // clock of the delete. So its stop row holds a time before the delete.
    const scene = await impersonatedUser(database, 20, 1, 1);
    const [imp] = scene.impersonations;
    const [cookie] = scene.cookies;
    if (!imp || !cookie) throw new Error("no impersonation session");
    const behind = new Date();
    const at = new Date(behind.getTime() + 3_000);
    const other = operatorEngine(database.storage, behind);
    // The shim resolves the session with its own config. The stop of the other instance needs no role read.
    const session = await scene.setup.auth.tempo.api.getSession(
      cookie.slice(cookie.indexOf("=") + 1),
    );
    if (!session) throw new Error("no impersonation session");
    let stopped: unknown = null;
    const view = racing(env.DB, /^INSERT INTO "verification"/, async () => {
      stopped = await other.auth.api.operator.stopImpersonating({
        session,
        ip: null,
        userAgent: null,
      });
    });
    const deleted = await deleteAt(scene.userId, at, view.db);
    expect(deleted.answer.ok, JSON.stringify(deleted.answer)).toBe(true);
    expect(view.fired()).toBe(true);
    expect(stopped).toMatchObject({ ok: true });
    const stops = await stopsOf(scene);
    expect(stops.map((r) => ({ data: r.data, createdAt: r.createdAt.toISOString() }))).toEqual([
      { data: { sessionId: imp.id, cause: "stop" }, createdAt: behind.toISOString() },
    ]);
    expect((await pendingOf(database.storage, scene.userId)).map((r) => r.data?.stops)).toEqual([
      [{ sessionId: imp.id, actorId: imp.actorId }],
    ]);
    const swept = await sweepAt(new Date(at.getTime() + 60_000));
    expect(await stopsOf(scene)).toEqual(stops);
    expect(ofScene(swept.acted, scene)).toEqual([]);
    expect(await pendingOf(database.storage, scene.userId)).toEqual([]);
  });

  it(`counts the read in the size check of a secret's delete: with the tool on, ${SECRET_EDGE + 1} organizations owned with another owner answer delete_too_large`, {
    timeout: 120_000,
  }, async () => {
    // Low 4 of the Task 2 review of plan 12o. A secret with the scope `delete`
    // deletes a user with no solo organization. Each organization that the
    // user owns with another owner costs 2 queries (the owner lock), and one
    // recount read serves all of them (plan 13c Task 1). With the tool on, the
    // read of the impersonation sessions costs 1 more, so `SECRET_EDGE` such
    // organizations fit and 1 more does not. With the tool off the read does
    // not run, and 1 more fits.
    const a = await setupOf(database);
    const coOwner = await a.user("secret-co-owner@example.com");
    const SECRET = { kind: "secret", name: "erasure", scopes: ["users", "delete"] } as const;
    let made = 0;
    const userWith = async (owned: number) => {
      made++;
      const { id } = await a.user(`secret-target-${made}@example.com`);
      const user = await database.storage.findOne("user", [{ field: "id", op: "eq", value: id }]);
      if (!user) throw new Error("no user row");
      for (let i = 0; i < owned; i++) {
        const org = await a.auth.tempo.api.createOrganization({
          user,
          slug: `shared-${made}-${i}`,
          name: `Shared ${i}`,
        });
        if (!org.ok) throw new Error(org.code);
        const added = await a.auth.tempo.api.addMember({
          user,
          organizationId: org.value.organization.id,
          userId: coOwner.id,
          role: "owner",
        });
        if (!added.ok) throw new Error(added.code);
      }
      return id;
    };
    const deleteBy = async (userId: string, tool: boolean) => {
      const act = invocation();
      const at = new Date();
      const { auth } = tool
        ? operatorEngine(act.storage, at)
        : engine(act.storage, [], {
            operator: { users: true },
            clock: { now: () => new Date(at) },
          });
      const answer = await auth.api.operator.users.delete({
        actor: SECRET,
        userId,
        reason: "Ticket 12o-2",
        ip: null,
        userAgent: null,
      });
      return { answer, queries: act.count.queries };
    };
    const over = await userWith(SECRET_EDGE + 1);
    const refused = await deleteBy(over, true);
    expect(refused.answer, `queries ${refused.queries}`).toMatchObject({
      ok: false,
      code: "delete_too_large",
    });
    expect(await rowsOf(database.storage, over, "none")).toMatchObject({
      user: true,
      members: SECRET_EDGE + 1,
    });
    const toolOff = await deleteBy(over, false);
    expect(toolOff.answer.ok, JSON.stringify(toolOff.answer)).toBe(true);
    const edge = await userWith(SECRET_EDGE);
    const fits = await deleteBy(edge, true);
    expect(fits.answer.ok, JSON.stringify(fits.answer)).toBe(true);
    expect(fits.queries).toBeLessThanOrEqual(50);
    // The queries of the refused delete with the tool on and of the same delete with the
    // tool off. Then the queries of the delete of `SECRET_EDGE` such organizations.
    expect([refused.queries, toolOff.queries, fits.queries]).toEqual(SECRET_COUNTS);
  });

  it("counts the read of the impersonation sessions in the size check of the delete", {
    timeout: 120_000,
  }, async () => {
    // An operator who impersonated a user and owns organizations with another
    // owner. The app actor deletes the operator. Each such organization costs
    // 2 calls, one recount read serves all of them (plan 13c Task 1), and the
    // read of the impersonation sessions costs 1. So `OPERATOR_EDGE` + 1
    // organizations answer delete_too_large, and `OPERATOR_EDGE` fit in 50
    // queries.
    const a = await setupOf(database);
    const coOwner = await a.user("co-owner@example.com");
    const target = await a.user("impersonated@example.com");
    const operatorWith = async (owned: number) => {
      const op = await newOperator(a);
      const start = await a.call("/admin/impersonate-user", { userId: target.id }, op.cookie);
      expect(start.status).toBe(200);
      const user = await database.storage.findOne("user", [
        { field: "id", op: "eq", value: op.id },
      ]);
      if (!user) throw new Error("no operator row");
      for (let i = 0; i < owned; i++) {
        const made = await a.auth.tempo.api.createOrganization({
          user,
          slug: `owned-${op.id.toLowerCase()}-${i}`,
          name: `Owned ${i}`,
        });
        if (!made.ok) throw new Error(made.code);
        const added = await a.auth.tempo.api.addMember({
          user,
          organizationId: made.value.organization.id,
          userId: coOwner.id,
          role: "owner",
        });
        if (!added.ok) throw new Error(added.code);
      }
      return op.id;
    };
    const over = await operatorWith(OPERATOR_EDGE + 1);
    const refused = await deleteAt(over, new Date());
    expect(refused.answer, `queries ${refused.queries}`).toMatchObject({
      ok: false,
      code: "delete_too_large",
    });
    // The operator holds 1 member row more than the owned organizations (the pin of
    // 2026-11-04 held 5 member rows for 4 of them).
    expect(await rowsOf(database.storage, over, "none")).toMatchObject({
      user: true,
      members: OPERATOR_EDGE + 2,
    });
    const edge = await operatorWith(OPERATOR_EDGE);
    const deleted = await deleteAt(edge, new Date());
    expect(deleted.answer.ok, JSON.stringify(deleted.answer)).toBe(true);
    expect(deleted.queries).toBeLessThanOrEqual(50);
    // The queries of the refused delete and of the delete that fits.
    expect([refused.queries, deleted.queries]).toEqual(OPERATOR_COUNTS);
  });
});

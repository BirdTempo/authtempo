import { env } from "cloudflare:test";
import { createAuth } from "@authtempo/core";
import { TABLES } from "@authtempo/core/sql";
import { beforeEach, describe, expect, it } from "vitest";
import { createD1Adapter, createD1Limiter } from "../src/index.js";
import {
  grantOf,
  type Hooks,
  hooked,
  clientOf as productClient,
  engineOn as productEngine,
  signIn,
  userToken,
} from "./agent-grants-world.js";
import { countingD1, type Read } from "./d1-counter.js";

// The queries of the agent grant step of the sweep on D1 (plan 14a Task 13, finding M3 of the
// review). D1 Free allows 50 queries per invocation (D1 limits page updated 21 April 2026,
// read 2026-11-27). The core guard trusts `AGENT_SWEEP_CALLS` (3). This file pins the step:
// 1 query while no grant is old, 3 with a page of old grants and refresh rows. The view
// refuses query 51, as D1 Free does. The file holds no user delete pin. Ruling O-R7 (measured
// 2026-11-29): the step of the agent grants of deleted users sends 2 queries while idle and 6 at
// the most, as `GONE_USER_CALLS` of core trusts.
// Plan 14b Task 9 (measured 2026-12-09 on the binding): the step of old grants sends 4 at the
// most (the canary delete), the step of the gone users 8 (the canary and receipt deletes), the
// step of the gone receipts 2 idle and 5 at the most, and the step of old receipts 1 idle and 2
// at the most. A sweep with a full page in each of the four sends 37.
// Ruling C40 (fix round 1 of Task 9, measured 2026-12-09): the step of the gone users sends 7 at
// the most (no receipt delete), and the step of the gone receipts 6 (a canary delete, and a
// receipt delete by the ids of one page). The sweep with four full pages still sends 37.
// Ruling C47 (lane FB of the final fix wave, measured 2026-12-09): the step of the gone users
// deletes the canaries before its transaction, still 7 at the most. The step of the gone receipts
// sends 6 for its first page and 4 for each later page, while the later pages fit under 50 less
// the 6 calls of the old grants and the old receipts. The bound of a sweep is its call budget,
// 50: MEASURED_WORST sends 49, and MEASURED_BOUND, with one more statement before the walk, 50.
// Plan 14c Task 10 (rulings A18 and A27, measured 2026-12-10): each step that deletes canaries
// deletes the approvals by the same key with no transaction, one statement more: old grants 5,
// gone users 8, gone receipts 7 for the first page and 5 for each later page. The walk leaves 7
// for the old grants and the old receipts. MEASURED_WORST now sends 50, the call budget.
// Plan 14c Task 9 (measured 2026-12-10 on the binding): the step of the owed trip signals comes
// first of the agent steps. Idle it sends 1 query, the read by `trip_due_at`, while `agents` and
// `agents.canary` are on, so each such sweep sends 1 more. With due rows it sends the read and one
// resend at the default budget, and leaves the 8 calls of the gone users (core `sweepExpired`).
// Ruling A48 (lane FC of the final fix wave, measured 2026-12-10 15:17 UTC+8 on D1 (Miniflare),
// base 2648a523c with the change of this commit, Apple M5 Max, 18 cores, one-minute load 19.60;
// the query counts do not depend on the load): the step of the owed trip signals runs after the
// two erase steps, in the calls that they left, with no reserve for them. It starts while its 17
// calls fit. So with an erase backlog it does not start, and it sends no read.

const BASE = "https://api.example.com";
const DAY = 86_400_000;
const NOW = new Date("2026-11-27T00:00:00.000Z");

/** A view of `db` that counts each statement and keeps its SQL. Query 51 throws. */
const counting = (db: D1Database) => countingD1(db, 50);

/** The mails that the engines of this file sent: on Workers each is one `fetch` of a mail API. */
const mails = { sent: 0 };

/**
 * `owned`: the D1 limiter of the product on the same view, so its sweep sends one statement.
 * `canary` false: `agents.canary: false`, so the sweep has no step of the owed trip signals.
 * `hooks`: rival writes around the storage calls (plan 14c Task 12, the worst resend).
 */
function engine(db: D1Database, agents: boolean, owned = false, canary = true, hooks: Hooks = {}) {
  return createAuth({
    baseURL: BASE,
    secret: "0123456789abcdef0123456789abcdef",
    trustedOrigins: [],
    // The wrapper only with hooks: it makes each method async, also the sync `statementsSent` that
    // the meter of the sweep reads, so the walk of the gone receipts reads other pages under it.
    // The resend row measures the trip step only, which the wrapper does not change.
    storage:
      Object.keys(hooks).length > 0 ? hooked(createD1Adapter(db), hooks) : createD1Adapter(db),
    clock: { now: () => NOW },
    limiter: owned ? createD1Limiter(db) : { allow: async () => true },
    mail: {
      send: async () => {
        mails.sent += 1;
      },
    },
    oauth: { resources: [`${BASE}/mcp`], scopes: { read: "Read" }, registration: { cimd: false } },
    ...(agents ? (canary ? {} : { agents: { canary: false } }) : { agents: false }),
  });
}

/**
 * One sweep in its own invocation: its queries, the SQL of each agent step, and its counts. The
 * agent steps run last, in the order of `sweepExpired`: the owed trip signals (plan 14c Task 9),
 * the gone users (ruling O-R7), the gone users of the receipts (ruling C15 of plan 14b), the old
 * grants, and the old receipts (plan 14b Task 9). Each part runs from the first statement of its
 * step to the first statement of the next step that ran, or to the end. A gone-user step starts
 * with its cursor read, the statement before its page read.
 */
async function sweep(
  agents: boolean,
  callBudget = 50,
  owned = false,
  canary = true,
  hooks: Hooks = {},
) {
  const { db, count } = countingD1(env.DB, callBudget);
  const swept = await engine(db, agents, owned, canary, hooks).api.sweepExpired({ callBudget });
  const at = (re: RegExp, back = 0) => {
    const i = count.sql.findIndex((s) => re.test(s));
    return i < 0 ? -1 : i - back;
  };
  const starts = {
    trip: at(/FROM ta_agent_grant WHERE trip_due_at <= /),
    gone: at(/FROM ta_agent_grant WHERE user_id > /, 1),
    goneReceipts: at(/FROM ta_agent_receipt WHERE user_id > /, 1),
    step: at(/FROM ta_agent_grant WHERE expires_at < /),
    receipts: at(/FROM ta_agent_receipt WHERE created_at < /),
  };
  const marks = Object.values(starts)
    .filter((i) => i >= 0)
    .sort((a, b) => a - b);
  const part = (i: number) =>
    i < 0 ? [] : count.sql.slice(i, marks.find((m) => m > i) ?? count.sql.length);
  return {
    queries: count.queries,
    reads: count.reads,
    trip: part(starts.trip),
    gone: part(starts.gone),
    goneReceipts: part(starts.goneReceipts),
    step: part(starts.step),
    receipts: part(starts.receipts),
    swept,
  };
}

/** The user row `id`, as a sign-up writes it. */
async function seedUser(id: string) {
  const store = createD1Adapter(env.DB);
  if (await store.findOne("user", [{ field: "id", op: "eq", value: id }])) return;
  await store.create("user", {
    id,
    email: `${id}@example.com`,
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
    createdAt: NOW,
    updatedAt: NOW,
  });
}

/**
 * A root and its child that expired 31 days ago, the child with a refresh row. The user `u1`
 * stands: the step of the gone users takes the rows of a deleted user first (ruling O-R7).
 * `child` is the id of the child: an id of product length (29 characters) needs its own.
 */
async function seedTree(id: string, child = `${id}_c`) {
  await seedUser("u1");
  const store = createD1Adapter(env.DB);
  const expiresAt = new Date(NOW.getTime() - 31 * DAY);
  const base = {
    userId: "u1",
    clientId: "cl_C",
    rootClientId: "cl_C",
    agentName: "sorter",
    purpose: "sort mail",
    scopes: ["read"],
    resource: `${BASE}/mcp`,
    expiresAt,
    endedAt: null,
    endReason: null,
    endedBy: null,
    dpopJkt: null,
    unitsTotal: null,
    unitsLeft: null,
    perMinute: null,
    seq: 0,
    taintedAt: null,
    taintedBy: null,
    tripDueAt: null,
    tripOwed: null,
    createdAt: new Date(expiresAt.getTime() - DAY),
    updatedAt: new Date(expiresAt.getTime() - DAY),
  };
  await store.create("agentGrant", {
    ...base,
    id,
    rootId: id,
    parentId: null,
    path: `${id}/`,
    depth: 1,
    children: 1,
  });
  await store.create("agentGrant", {
    ...base,
    id: child,
    rootId: id,
    parentId: id,
    path: `${id}/${child}/`,
    depth: 2,
    children: 0,
  });
  await store.create("oauthToken", {
    id: `rt_${id}`,
    tokenHash: `r-${id}`,
    familyId: `f-${id}`,
    userId: "u1",
    clientId: "cl_C",
    scopes: ["offline_access"],
    resource: `${BASE}/mcp`,
    expiresAt,
    usedAt: null,
    parentId: null,
    dpopJkt: null,
    grantId: child,
    createdAt: base.createdAt,
    updatedAt: base.createdAt,
  });
}

/** The queries of each sweep, the live held rows after it, and the clients it deleted, for the idle client of 80 held subtrees. */
// Measured again 2026-11-28 on a state that the product can reach: 4 roots of a real client,
// 20 held children each, true counters (final review I-T2). The counts did not change.
// Measured again 2026-11-28 with the user row and the consent of the user for D (review N6):
// the counts did not change.
// Measured again 2026-11-29 with the step of the gone users (ruling O-R7): 23 to 26 and 19 to
// 22. The step reads the cursor, a page of the 84 grant rows, and the one user row; the user
// stands, so it deletes nothing, and the page is not full, so it writes no cursor.
// Measured again 2026-12-09 with the receipt steps of plan 14b Task 9: 26 to 29 and 22 to 25.
// The idle step of the gone receipts sends 2 and the idle step of the old receipts 1.
// Measured again 2026-12-10 (plan 14c Task 9): 29 to 30 and 25 to 26, the idle read of the owed
// trip signals.
const MEASURED_HELD: [number, number, number][] = [
  [30, 80, 0],
  [26, 80, 0],
];

/** The queries, the queries of the step, the count, and the flag of each sweep of the gone users case. */
// Ruling I1A-R1 (2026-11-29): the page is 1000 rows, was 100. The calls do not change.
// Measured again 2026-12-09 (plan 14b Task 9): the step sends 8, with the canary and receipt
// deletes, and each sweep 3 more for the idle receipt steps.
// Ruling C40 (measured 2026-12-09): the step sends 7, with no receipt delete, so a sweep with a
// full page sends 29 (18 of the other steps, 7, 2 idle of the gone receipts, 1 idle of the old
// grants, and 1 idle of the old receipts).
// Plan 14c Task 10 (measured 2026-12-10, as derived): the step sends 8 with the approval delete,
// so 30.
// Plan 14c Task 9 (measured 2026-12-10 after the rebase on Task 10): each sweep 1 more, the idle
// read of the owed trip signals: 30 to 31, 30 to 31, and 24 to 25.
const MEASURED_GONE: [number, number, number, boolean][] = [
  [31, 8, 1000, true],
  [31, 8, 1, false],
  [25, 2, 0, false],
];

/**
 * The JSON bytes of a page of 1000 rows with the longest texts, and the rows that D1 read.
 * Measured 2026-11-29 on the binding: 792 001 bytes and 1000 rows read.
 * Measured again 2026-12-09 at schema version 21 (plan 14b Task 2): 836 001 bytes. Each row
 * has 44 bytes more: seq 0, tainted_at null, and tainted_by null. The rows are clean.
 * Measured again 2026-12-10 11:21 (UTC+8) at schema version 22 (plan 14c Task 1, base
 * ddcf0c19d, Apple M5 Max, 18 cores, one-minute load 19.12): 872 001 bytes. Each row has 36
 * bytes more: trip_due_at null and trip_owed null. No trip is owed.
 */
const MEASURED_PAGE = [872_001, 1000];

/**
 * A live grant row of the user `userId`, whose user row an account delete took. With `long`, the
 * agent name and the purpose have their most characters (80 and 200), for the result size.
 */
async function goneGrant(id: string, userId: string, long = false, tainted = false) {
  await createD1Adapter(env.DB).create("agentGrant", {
    id,
    rootId: id,
    parentId: null,
    path: `${id}/`,
    depth: 1,
    userId,
    clientId: "cl_C",
    rootClientId: "cl_C",
    agentName: long ? "n".repeat(80) : "sorter",
    purpose: long ? "p".repeat(200) : "sort mail",
    scopes: ["read"],
    resource: `${BASE}/mcp`,
    expiresAt: new Date(NOW.getTime() + DAY),
    endedAt: null,
    endReason: null,
    endedBy: null,
    dpopJkt: null,
    unitsTotal: null,
    unitsLeft: null,
    perMinute: null,
    children: 0,
    seq: 0,
    // An untrusted use of a tool of 128 characters (AGENT_TOOL_MAX) writes the longest mark.
    taintedAt: tainted ? NOW : null,
    taintedBy: tainted ? "t".repeat(128) : null,
    tripDueAt: null,
    tripOwed: null,
    createdAt: NOW,
    updatedAt: NOW,
  });
}

/**
 * A live tree of the user `uz` (the root `ag_t<i>` and its child `ag_t<i>_c`), a canary of the
 * child, and the owed fields that a credential trip of that canary wrote on the child before its
 * action threw ("stop after owed" of plan 14c Task 8): the one update of `oweTrip`, where
 * `tripDueAt` is null. The trip was 300 s and `i` ms before NOW, so the row is due at NOW less
 * `i` ms. The tree stays live, and the canary has no mark. This is the worst resend of
 * `AGENT_TRIP_RESEND_CALLS` that a seed can reach with no rival: a credential trip of a child
 * grant with "end" (`actorsOf` reads the root), a receipt at its first try, and a notice to a user
 * who stands. A lost receipt try (3) and the undo of a failed insert (1) need a rival.
 * The rows are written by hand, as the other seeds of this file: the product reaches this state,
 * and core test/agent-trip-signal-sweep.test.ts (`owed`) reaches it through `tripGrant` with a
 * store double that throws at the action. `action` "read-only" (ruling A53 (2)): the trip applied
 * "read-only" to a tree that an untrusted read tainted, so each run of the resend action is two
 * updates (core test "the calls of the worst resend" reaches it through `tripGrant`).
 */
async function owedTrip(i: number, action: "end" | "read-only" = "end") {
  await seedUser("uz");
  const store = createD1Adapter(env.DB);
  const id = `ag_t${i}`;
  const trip = new Date(NOW.getTime() - 300_000 - i);
  // Ruling A53 (2): with "read-only" an untrusted read of each grant tainted the tree before the
  // trip (the one update of each use writes the tool name), so the action changes rows.
  const read = new Date(trip.getTime() - DAY / 4);
  const taint =
    action === "read-only"
      ? { taintedAt: read, taintedBy: "fetch" }
      : { taintedAt: null, taintedBy: null };
  const base = {
    userId: "uz",
    clientId: "cl_C",
    rootClientId: "cl_C",
    agentName: "sorter",
    purpose: "sort mail",
    scopes: ["read"],
    resource: `${BASE}/mcp`,
    expiresAt: new Date(NOW.getTime() + DAY),
    endedAt: null,
    endReason: null,
    endedBy: null,
    dpopJkt: null,
    unitsTotal: null,
    unitsLeft: null,
    perMinute: null,
    seq: 0,
    ...taint,
    tripDueAt: null,
    tripOwed: null,
    createdAt: new Date(trip.getTime() - DAY / 2),
    updatedAt: taint.taintedAt ?? new Date(trip.getTime() - DAY / 2),
  };
  await store.create("agentGrant", {
    ...base,
    id,
    rootId: id,
    parentId: null,
    path: `${id}/`,
    depth: 1,
    children: 1,
  });
  await store.create("agentGrant", {
    ...base,
    id: `${id}_c`,
    rootId: id,
    parentId: id,
    path: `${id}/${id}_c/`,
    depth: 2,
    children: 0,
  });
  const canaryId = `ac_t${i}`;
  await store.create("agentCanary", {
    id: canaryId,
    grantId: `${id}_c`,
    userId: "uz",
    valueHash: `t${i}`.padEnd(64, "h"),
    shape: "api-token",
    trippedAt: null,
    createdAt: base.createdAt,
    updatedAt: base.createdAt,
  });
  const n = await store.update(
    "agentGrant",
    [
      { field: "id", op: "eq", value: `${id}_c` },
      { field: "tripDueAt", op: "eq", value: null },
    ],
    {
      tripDueAt: new Date(trip.getTime() + 300_000),
      tripOwed: {
        at: trip.toISOString(),
        action,
        via: "credential",
        reader: "caller",
        shape: "api-token",
        canaryId,
      },
    },
  );
  expect(n).toBe(1);
}

/**
 * A receipt of `userId` at `createdAt`, as `insertReceipt` writes it: the number `seq` of the
 * grant `grantId`. With no grant id, a grant of its own that the step of old grants removed
 * (ruling C4).
 */
function receiptRow(id: string, userId: string, createdAt: Date, seq = 1, grantId = `ag_${id}`) {
  return {
    id,
    grantId,
    seq,
    rootId: grantId,
    userId,
    clientId: "cl_C",
    actors: ["sorter"],
    tool: "export",
    effect: "write" as const,
    source: "trusted" as const,
    units: 1,
    detailsHash: null,
    summary: null,
    decision: "allow" as const,
    reason: null,
    approvalId: null,
    createdAt,
    updatedAt: createdAt,
  };
}

/** The queries, the queries of the step, the count, and the flag of each sweep of the gone receipts case. */
// Measured 2026-12-09 on the binding (plan 14b Task 9): 27, 27, and 24, with a step of 5.
// Ruling C40 (measured 2026-12-09): the step sends 6 (the canary delete by `userId`, and the
// receipt delete by the ids of the page), so a sweep with a full page sends 28 (22 of the other
// steps and 6). The last user of the first page is gone, so the cursor stops before it, and the
// second sweep reads the last row.
// Ruling C47 (a) (lane FB, measured 2026-12-09 19:21 CST, the conditions of MEASURED_WORST): one
// sweep reads both pages. The step sends 9: the cursor read, the full page (4), and the page of
// the last row (4) from the user before the gone last user of the first page. The round ends,
// and the cursor is back at the start, so no cursor write. The second sweep is idle.
// Plan 14c Task 10 (measured 2026-12-10, as derived): each page sends 5 with the approval
// delete, so the step 11 and the sweep 33.
// Plan 14c Task 9 (measured 2026-12-10 after the rebase on Task 10): each sweep 1 more, the idle
// read of the owed trip signals: 33 to 34, 24 to 25, and 24 to 25.
const MEASURED_GONE_RECEIPTS: [number, number, number, boolean][] = [
  [34, 11, 1001, false],
  [25, 2, 0, false],
  [25, 2, 0, false],
];

/** The queries, the queries of the step, the count, and the flag of each sweep of the old receipts case. */
// Measured 2026-12-09 on the binding (plan 14b Task 9). The step of the gone receipts reads the
// page of the user who stands and writes its cursor too: 27, 26, then 24 idle.
// Plan 14c Task 9 (measured 2026-12-10): each sweep 1 more, the idle read of the owed trip
// signals: 27 to 28, 26 to 27, and 24 to 25.
const MEASURED_OLD_RECEIPTS: [number, number, number, boolean][] = [
  [28, 2, 1000, true],
  [27, 2, 1, false],
  [25, 1, 0, false],
];

/**
 * The queries of a sweep with a full page in each of the four agent steps: 8, 5, 4, and 2
 * queries. Measured 2026-12-09 on the binding (plan 14b Task 9): 37, at or under 50.
 * Ruling C40 (measured 2026-12-09): 7, 6, 4, and 2 queries: still 37.
 */
// Ruling C47 of plan 14b, lane FB of the final fix wave: measured 2026-12-09 19:21 CST on the
// binding, head 7fc445c22 with the files of the lane, Apple M5 Max, 18 cores, one-minute load
// 18.33. Each first run had its pin at 0 and failed. The walk of the gone receipts reads more
// pages while one more page (`GONE_RECEIPT_MORE_CALLS`, 4) and the cursor write fit under 50
// less the 6 most calls of the old grants and the old receipts: 44. This scene sends 49, and it
// is not the bound: a walk that starts one statement later ends at 44 too, and that sweep sends
// 50 (MEASURED_BOUND, final re-review M3).
// Plan 14c Task 10 (measured 2026-12-10, as derived): 50. The walk now ends at 43 here, so this
// scene is the bound.
// Plan 14c Task 9 (after the rebase on Task 10): with `agents.canary` on, the step of the owed
// trip signals reads before the walk, so the scene of Task 10 sends 50 only with `canary: false`
// (MEASURED_WORST_OFF). Each scene below has a pin of its steps, its counts, and its queries.

/** The counts of a worst scene: each other agent step with a full page. */
const FULL_PAGES = {
  goneUserGrants: 994,
  goneUserGrantsLeft: true,
  goneUserReceiptsLeft: true,
  agentGrants: 6,
  agentGrantsLeft: false,
  agentReceipts: 1000,
  agentReceiptsLeft: true,
};

/**
 * The worst scene of Task 10 with `agents.canary` false: no step of the owed trip signals. The
 * steps before send 18 and the gone users 8, so the walk starts at 26 under the limit
 * 50 - 7 = 43: 1 + floor((17 - 7) / 5) = 3 pages: the cursor read, 3 pages of 5 (the page, the
 * users, the canaries, the approvals, the receipts), and the cursor write: 17. Then 5 and 2:
 * 18 + 8 + 17 + 5 + 2 = 50. Before plan 14c: [7, 18, 4, 2], 4000 receipts, and 49.
 */
const MEASURED_WORST_OFF = {
  steps: [0, 8, 17, 5, 2],
  counts: {
    ...FULL_PAGES,
    agentTripSignals: 0,
    agentTripSignalsLeft: false,
    goneUserReceipts: 3000,
  },
  queries: 50,
};

/**
 * The same seed with `agents.canary` on and no owed row: the idle read of the trip step (1) comes
 * before the walk, so it starts at 27: 1 + floor((16 - 7) / 5) = 2 pages, 12. Then 5 and 2:
 * 18 + 1 + 8 + 12 + 5 + 2 = 46. Task 10 measured 50 here, with no trip step.
 * Ruling A48 (the conditions of the file header): the trip step comes after the walk. The walk
 * starts at 26 again and reads 3 pages (17), as in MEASURED_WORST_OFF. Then the trip step needs
 * 43 + 17 <= 50 and does not start: no read, and `agentTripSignalsLeft` is true (a skip counts as
 * rows left). Then 5 and 2: 18 + 8 + 17 + 5 + 2 = 50. Was [1, 8, 12, 5, 2], 2000 receipts, the
 * flag false, and 46.
 */
const MEASURED_WORST = {
  steps: [0, 8, 17, 5, 2],
  counts: {
    ...FULL_PAGES,
    agentTripSignals: 0,
    agentTripSignalsLeft: true,
    goneUserReceipts: 3000,
  },
  queries: 50,
};

/**
 * The seed with a full page of owed trip signals too (`owedTrip`, 5 rows), `canary` on. The trip
 * step starts while 18 + 17 <= 50 - 8, and sends the read and one resend of 10 queries (the lease,
 * the action, the mark, the second run, `actorsOf`, one receipt try of 3, the user read, the
 * clear): 11. The meter adds 2 for the limiter and the notice `fetch` of the resend: 31. A second
 * row needs 31 + 16 <= 50 - 22: no. The gone users send 8 (39). The walk starts while 39 + 7 <= 50:
 * the cursor read, one page of 5, and the cursor write: 7 (46). The old grants need 5 and do not
 * start (51); the old receipts send 2: the meter ends at 48, and the queries at 46.
 * Ruling A48 (the conditions of the file header): the erase steps come first and take the calls
 * that they took with no owed row: 18 + 8 + 17 = 43. The trip step needs 43 + 17 <= 50 and does
 * not start: the 5 owed rows wait until the erase backlog ends. The old grants (5) and the old
 * receipts (2) run: 50. This scene now sends what MEASURED_WORST sends. Was [11, 8, 7, 0, 2], one
 * signal, 1000 receipts, no old grants, and 46.
 */
const MEASURED_WORST_TRIPS = {
  steps: [0, 8, 17, 5, 2],
  counts: {
    ...FULL_PAGES,
    agentTripSignals: 0,
    agentTripSignalsLeft: true,
    goneUserReceipts: 3000,
  },
  queries: 50,
};

/**
 * The bound of the sweep (final re-review M3; lane FZ, measured 2026-12-09 19:48 CST on the
 * binding, head 226f78ad3 with the files of the lane, Apple M5 Max, 18 cores, one-minute load
 * 5.67; the first run had the pin at 0 and failed). The walk ends at S + 2 + 5K (4K before plan
 * 14c), where S is the count at its start and K its pages, and `more` keeps that end at or under
 * 43 (44 before). Each later step checks its own room against the budget, so no scene sends 51.
 * Plan 14c Task 10 (measured 2026-12-10, as derived): the seed of MEASURED_WORST with the owned
 * D1 limiter starts the walk at 27, so it reads 2 pages, ends at 39, and the sweep sends 46. The
 * end is 43, the bound, when S is 26, 31, 36, and so on: MEASURED_WORST is that scene now.
 * Plan 14c Task 9 (after the rebase on Task 10): with `canary` on, the idle trip read moves the
 * walk to S = 28 here: 2 pages, the walk ends at 40, then 5 and 2: 47. MEASURED_WORST_OFF is the
 * scene at the bound (S = 26).
 * Ruling A48 (the conditions of the file header): the trip step comes after the walk, so S = 27
 * again: 2 pages, the walk ends at 39. The trip step needs 39 + 17 <= 50 and does not start. Then
 * 5 and 2: 19 + 8 + 12 + 5 + 2 = 46. Was [1, 8, 12, 5, 2], the flag false, and 47.
 * MEASURED_WORST and MEASURED_WORST_OFF are the scenes at the bound (S = 26).
 */
const MEASURED_BOUND = {
  steps: [0, 8, 12, 5, 2],
  counts: {
    ...FULL_PAGES,
    agentTripSignals: 0,
    agentTripSignalsLeft: true,
    goneUserReceipts: 2000,
  },
  queries: 46,
};

/**
 * The seed of MEASURED_WORST_TRIPS with the owned D1 limiter. Its sweep is one query before the
 * agent steps, and its `agents-trip:user` window is one query of the resend: the trip step sends
 * 12. The meter reads 19 + 11 + 2 (the limiter and the `fetch` of the resend) = 32 after it, the
 * gone users 40, the walk one page (47). The old grants need 5 and do not start; the old receipts
 * send 2: the meter ends at 49 (it also counts the `fetch`), and the queries at 48.
 * Ruling A48 (the conditions of the file header): the erase steps come first, as in
 * MEASURED_BOUND: 19 + 8 + 12 = 39. The trip step needs 39 + 17 <= 50 and does not start. Then 5
 * and 2: 46. This scene now sends what MEASURED_BOUND sends. Was [12, 8, 7, 0, 2], one signal,
 * 1000 receipts, no old grants, and 48.
 */
const MEASURED_BOUND_TRIPS = {
  steps: [0, 8, 12, 5, 2],
  counts: MEASURED_BOUND.counts,
  queries: 46,
};

/**
 * Ruling A48: the trip step in the calls that one full first page of each erase step leaves.
 * 1000 grant rows of gone users (a full page, so the cursor write too) and 1000 receipts of gone
 * users (a full page, then the empty page that ends the round), and a full page of owed trip
 * signals of `uz`, whose rows sort after both pages. Measured 2026-12-10 15:19 UTC+8 on D1
 * (Miniflare), base 2648a523c with the change of this commit, Apple M5 Max, 18 cores, one-minute
 * load 11.93; the first run had the pin at 0 and failed. The steps before send 18, the gone users
 * 8 (26), the walk 7: the cursor read, one page of 5, and the empty page (33). The trip step
 * starts while 33 + 17 <= 50 and sends the read and one resend of 10 (44); the meter adds 2 for
 * the limiter and the `fetch` (46). A second row needs 46 + 16 <= 43: no. The old grants need 5
 * and do not start (51); the idle old receipts send 1: 45 queries, and the meter ends at 47.
 */
const MEASURED_FIRST_PAGES_TRIPS = {
  steps: [11, 8, 7, 0, 1],
  counts: {
    agentTripSignals: 1,
    agentTripSignalsLeft: true,
    goneUserGrants: 1000,
    goneUserGrantsLeft: true,
    goneUserReceipts: 1000,
    goneUserReceiptsLeft: false,
    agentGrants: 0,
    agentGrantsLeft: true,
    agentReceipts: 0,
    agentReceiptsLeft: false,
  },
  queries: 45,
};

/**
 * Ruling A53 (2), lane FH of the final fix wave: the scene of MEASURED_FIRST_PAGES_TRIPS with
 * owed "read-only" trips of trees that an untrusted read tainted, and the one receipt insert of
 * the first resend refused. Derived: the steps before send 18, the gone users 8, the walk 7 (33).
 * The trip step starts at its last start (33 + 17 <= 50) and sends the read and a resend of 13:
 * the lease, two updates of the action, the mark, two of the second run, `actorsOf`, the try (3),
 * the undo, the user read, and the clear (47). The meter adds 2 for the limiter and the `fetch`
 * (49). The next row, the old grants (5), and the old receipts (2) do not fit. So 47 queries and 1
 * mail; with the owned D1 limiter 49 subrequests, at or under 50. Measured 2026-12-10 16:16
 * (UTC+8) on Miniflare, base 907bdc9f8 with the change of this commit, Apple M5 Max, 18 cores,
 * one-minute load 3.78; the first run had the pin empty and failed, and gave the derived counts.
 */
const MEASURED_FIRST_PAGES_READ_ONLY = {
  steps: [14, 8, 7, 0, 0],
  counts: {
    agentTripSignals: 1,
    agentTripSignalsLeft: true,
    goneUserGrants: 1000,
    goneUserGrantsLeft: true,
    goneUserReceipts: 999,
    goneUserReceiptsLeft: false,
    agentGrants: 0,
    agentGrantsLeft: true,
    agentReceipts: 0,
    agentReceiptsLeft: true,
  },
  queries: 47,
  mails: 1,
};

/**
 * Ruling A51: the walk reads the pages of its floor, and past the floor a page only while one
 * resend still fits. 10 users who stand, each with 1000 receipts (a page with no gone user sends
 * 2), and a full page of owed trip signals of `uz`. For `agents.canary` on and off: the queries,
 * the page reads of the walk, the queries of the trip step, and the signals. Measured 2026-12-10
 * 15:36 UTC+8 on D1 (Miniflare), base 2648a523c with the change of this commit, Apple M5 Max, 18
 * cores, one-minute load 6.49; the first run had the pin at 0 and failed. On: 18 before, the
 * idle gone users 3 (the rows of `uz`), the cursor read (22), the floor of 4 pages of 2 (30;
 * free 43 - 21 = 22, 1 + floor(15 / 5) = 4), and the cursor write (31). A fifth page needs
 * 30 + 6 + 17 <= 43: no. The trip step starts (31 + 17 <= 50) and sends 11; the idle old grants
 * and old receipts 1 each: 44. Off: no trip step, so pages while 22 + 2k + 6 <= 43: 8 pages (38),
 * the cursor write, and 1 and 1: 41, as the walk of the base.
 */
const MEASURED_FLOOR_TRIPS: [number, number, number, number][] = [
  [44, 4, 11, 1],
  [41, 8, 0, 0],
];

/**
 * The sweep of a full page of owed trip signals alone (plan 14c Task 9, the conditions of
 * MEASURED_WORST), at the default budget and then at a budget of 1000: the queries, the queries
 * of the trip step, the signals, and the flag. At 50 the step sends the read and one resend of
 * 10, and the flag is true (a full page). At 1000 it sends the read and the 4 rows left, 10 each:
 * 41, and the flag is false. The second sweep runs after the first, so it finds only the 4 rows
 * that the first left. Measured again 2026-12-10 14:11 (UTC+8) on Miniflare, base 455235233 with
 * the change of this commit, Apple M5 Max, 18 cores, one-minute load 7.15: the same.
 * Ruling A48 (the conditions of the file header): the first sweep 37 to 36. The walk of the gone
 * receipts now runs before the resend writes its receipt, so it reads an empty page and no user
 * (2, was 3). The second sweep finds that receipt in both orders: 67 stays.
 */
const MEASURED_TRIP_PAGE: [number, number, number, boolean][] = [
  [36, 11, 1, true],
  [67, 41, 4, false],
];

/**
 * The value of `AGENT_TRIP_RESEND_CALLS` (engine/sweep.ts), which core does not export: the most
 * calls of one resend. `AGENT_TRIP_SIGNAL_CALLS` is this plus the read.
 */
const AGENT_TRIP_RESEND_CALLS_PIN = 16;

/**
 * The worst resend of plan 14c Task 12, in a sweep with the owned D1 limiter: a credential trip
 * of a child grant with "end", its first receipt try lost to a rival number, and its second
 * insert refused. Measured 2026-12-10 13:14 (UTC+8) before the landing of this commit, base
 * da4973c0a with the change of plan 14c Task 12, Apple M5 Max, 18 cores, one-minute load 7.33;
 * the first run had the pin at 0 and failed. The
 * step sends the read and 15 statements: the lease, the action, the mark, the second run,
 * `actorsOf`, the lost try (3), the failed try (3), the undo (1), the limiter, the user read, and
 * the clear. With the mail `fetch` the resend is 16 calls: `AGENT_TRIP_RESEND_CALLS` 16 holds, as
 * the review of Task 9 counted (14 storage statements, the limiter, and the `fetch`), and
 * `AGENT_TRIP_SIGNAL_CALLS` 17 is the read and the resend.
 *
 * Ruling A53 (2), lane FH of the final fix wave (measured 2026-12-10 16:15 (UTC+8) on Miniflare,
 * base 907bdc9f8 with the change of this commit, Apple M5 Max, 18 cores, one-minute load 3.33;
 * the derived counts below held at the first run): `RESEND_RECEIPT_TRIES` 2 to 1, so the scene has
 * no lost try (`RESEND_TRIES` - 1 rivals): the one
 * insert fails. "end": 16 statements to 13, the resend 16 calls to 13. "read-only" on a tree that
 * an untrusted read tainted: each run of the action is two updates, 15 statements, the resend 15
 * calls. With 2 tries it sent 18. `AGENT_TRIP_RESEND_CALLS` 16 and `AGENT_TRIP_SIGNAL_CALLS` 17
 * hold.
 */
const RESEND_HEAD = ["SELECT ta_agent_grant", "UPDATE ta_agent_grant"];
const RESEND_TAIL = [
  "SELECT ta_agent_grant",
  "(batch)",
  "(batch)",
  "INSERT ta_agent_receipt",
  "UPDATE ta_agent_grant",
  "INSERT ta_limit",
  "SELECT ta_user",
  "UPDATE ta_agent_grant",
];
const ACT = "UPDATE ta_agent_grant";
const MARK = "UPDATE ta_agent_canary";
const MEASURED_RESEND = {
  end: {
    statements: 13,
    mails: 1,
    list: [...RESEND_HEAD, ACT, MARK, ACT, ...RESEND_TAIL],
    signals: [1, false],
  },
  "read-only": {
    statements: 15,
    mails: 1,
    list: [...RESEND_HEAD, ACT, ACT, MARK, ACT, ACT, ...RESEND_TAIL],
    signals: [1, false],
  },
};

/**
 * The value of `RESEND_RECEIPT_TRIES` (core engine/agent-trip.ts), which core does not export
 * from its package. Ruling A53 (2): 2 to 1.
 */
const RESEND_TRIES = 1;

/**
 * The query plan of the read of the owed trip signals on the binding (plan 14c Task 9, read
 * 2026-12-10): a range of the index `[tripDueAt]`, and a temp B-tree for the order of the due rows.
 */
const MEASURED_TRIP_PLAN = [
  "SEARCH ta_agent_grant USING INDEX ix_ta_agent_grant__trip_due_at (trip_due_at<?)",
  "USE TEMP B-TREE FOR ORDER BY",
];

/**
 * The step of the gone users for one gone user with 100 grants and 10 canaries each (ruling C47
 * (c), finding M4): the cursor read, the page of 100 rows, the user read, the canary delete of
 * 1000 rows with no transaction (no RETURNING), and the two deletes of the transaction, each a
 * `DELETE ... RETURNING` for the undo. The page is not full and the cursor stays at the start, so
 * no cursor write: 6 queries, and the sweep 18 + 6 + 2 + 1 + 1 = 28. Plan 14c Task 10 (measured
 * 2026-12-10, as derived): the approval delete after the canary delete, with no transaction (no
 * RETURNING): 7, and the sweep 29. Plan 14c Task 9 (measured 2026-12-10 after the rebase on Task
 * 10): 29 to 30, the idle read of the owed trip signals.
 */
const MEASURED_MANY_CANARIES = {
  step: [
    "SELECT ta_verification",
    "SELECT ta_agent_grant",
    "SELECT ta_user",
    "DELETE ta_agent_canary",
    "DELETE ta_agent_approval",
    "DELETE ta_oauth_token",
    "DELETE ta_agent_grant",
  ],
  returning: 2,
  count: [100, false],
  queries: 30,
};

/**
 * For each of two sweeps over 6000 receipts of one gone user: the count, the flag, the page
 * reads, and the queries. The walk starts at 20 (18 and the idle step of the gone users), with
 * 44 - 20 = 24 free calls: 1 + floor((24 - 6) / 4) = 5 pages, 5000 rows. The first sweep: 20, the
 * cursor read, 5 pages of 4, and 2 for the idle later steps: 43. The one user is gone and owns
 * rows past each page, so the cursor stays at the start and is not written. The second sweep:
 * 20, 1, one page of 4, the empty page that ends the round, and 2: 28.
 * Plan 14c Task 10 (measured 2026-12-10, as derived): pages of 5 under the limit 43, so
 * 1 + floor((23 - 7) / 5) = 4 pages: 20, 1, 4 pages of 5, and 2: 43. The second sweep: 20, 1,
 * two pages of 5, the empty page, and 2: 34.
 * Plan 14c Task 9 (measured 2026-12-10 after the rebase on Task 10): the idle read of the owed
 * trip signals comes before the walk, so it starts at 21 with 22 free calls:
 * 1 + floor((22 - 7) / 5) = 4 pages still. 43 to 44, and 34 to 35.
 * Ruling A48 (the conditions of the file header): the trip step comes after the walk. The first
 * sweep walks 4 pages from 20 to 41; the trip step needs 41 + 17 <= 50 and does not start, so it
 * sends no read: 44 to 43. The second sweep walks 3 pages to 32 and the trip step sends its idle
 * read there: 35 stays.
 */
const MEASURED_DEFAULT_PAGES: [number, boolean, number, number][] = [
  [4000, true, 4, 43],
  [2000, false, 3, 35],
];

// Plan 14b Task 12: measured 2026-12-09 17:19 (UTC+8) on the binding, head 16cd88421 with the
// files of the task, Apple M5 Max, 18 cores, one-minute load 17.42. Each first run had its pin
// at 0 and failed.

/**
 * The JSON bytes and the rows read of a page of 1000 tainted rows with the longest texts and a
 * mark (`taintedBy`) of 128 characters: 971 001 bytes, 135 more for each row than the clean
 * rows of MEASURED_PAGE. The comment of `GONE_USER_PAGE` (engine/sweep.ts) names this number.
 * The seed has short client ids (`cl_C`); a grant for another client can hold a CIMD URL of up
 * to 2048 characters in `clientId`, so this is not the widest page (review M7). Fix round after
 * the review (M8): the rows read come from the statement of the step; measured again 2026-12-09
 * 18:24 (UTC+8), head 70bac441a with the files of the round, Apple M5 Max, 18 cores, load 9.22.
 * Measured again 2026-12-10 11:21 (UTC+8) at schema version 22 (plan 14c Task 1, base
 * ddcf0c19d, load 19.12): 1 007 001 bytes, 36 more for each row (trip_due_at and trip_owed
 * null). The comment of `GONE_USER_PAGE` still names 971 001: plan 14c Task 12 moves it.
 * Plan 14c Task 12 (2026-12-10) added the numbers of version 22 to that comment.
 */
const MEASURED_TAINTED_PAGE = [1_007_001, 1000];

/**
 * The JSON bytes and the rows read of a page of 1000 of the widest receipts, by the read of the
 * gone-receipt step (GONE_RECEIPT_PAGE) and of the retention step (AGENT_RECEIPT_SWEEP_MAX). Each
 * step reads whole rows and keeps only ids. Task 12 measured 1 270 001 bytes with a client id of
 * 4 characters (load 8.30). The fix round after the review (M7, M8; measured 2026-12-09 18:24
 * (UTC+8), head 70bac441a with the files of the round, Apple M5 Max, 18 cores, one-minute load
 * 9.22) seeds a client id of 2048 characters, the width of the column, and reads the rows from
 * the statement of each step: 3 310 001 bytes and 1000 rows each.
 */
const MEASURED_RECEIPT_PAGE = {
  goneReceipts: [3_310_001, 1000],
  oldReceipts: [3_310_001, 1000],
};

/**
 * The step of old grants with a full page (AGENT_SWEEP_MAX, 100) and AGENT_CANARIES_MAX (10)
 * canaries for each grant: still 4 queries; the canary delete takes 1000 rows in one list.
 * Plan 14c Task 10 (measured 2026-12-10): 5, with the approval delete before the transaction.
 */
const MEASURED_CANARY_PAGE = [5, 100, true];

/**
 * The most approval rows of one grant that stopped asking (plan 14c Task 12b, ruling A40): each
 * new ask deletes the dead rows of its grant, so a grant holds only the rows of its last window.
 * With the shared D1 limiter that is 2 x AGENT_APPROVAL_ASKS.max - 1 = 11 rows (`ttlMinutes` 10,
 * the window of 600 s): agent-approval-budget.test.ts makes them through the product ("the most
 * rows of one grant through the product"). With a `ttlMinutes` of T minutes it is
 * (ceil(60 T / 600) + 1) x 6 - 1 at most, 41 for T = 60. The default limiter counts for each
 * isolate, so with it each isolate can add its own window. These rows stay until the grant row
 * goes, and the deletes of the sweep and of the client delete take them.
 *
 * Before A40 (plan 14c Task 10, review M1; Task 12) this was 864, the rows of a day at the ask
 * cap, and up to 25 920 for 720 hours: one delete of a page of 100 such grants reached 2 592 000
 * rows. The product can no longer hold them, so no scene here seeds them.
 */
const MEASURED_APPROVAL_ROWS = 11;

/**
 * `MEASURED_APPROVAL_ROWS` approvals of grant `gid` (the `i`th grant of a seed), of the user
 * `userId` and the client `clientId` of that grant (an ask copies both from its grant), in the
 * shape that the product makes (plan 14c Task 12b): 5 asks at `from` + 599 s and 6 at `from` +
 * 600 s, each denied by the user at once, each with its end 10 minutes later (`ttlMinutes`), a
 * tool of 128 characters and a summary of 200. Each id has the length of a product id: `aa_` and
 * 26 characters (review M2 of plan 14c Task 12). The bytes of a row grow with the width of its
 * client id and its user id, and a CIMD client id can have 2048 characters: so the bytes of a
 * seed are a lower bound, not the widest row. Plan 14c Task 12: the rows go in by one SQL insert
 * for each grant, with the columns of migration 0022 (dates as epoch milliseconds), for speed.
 * The product reaches this state: the test "the most rows of one grant through the product" of
 * agent-approval-budget.test.ts makes the 11 rows of one grant through the route (plan 14c Task
 * 12b).
 */
async function seedApprovals(gid: string, i: number, userId: string, clientId: string, from: Date) {
  await env.DB.prepare(
    `INSERT INTO ta_agent_approval (id, created_at, updated_at, grant_id, user_id, client_id, tool,
       summary, details_hash, state, expires_at, decided_at, notify_due_at)
     WITH RECURSIVE k(n) AS (SELECT 0 UNION ALL SELECT n + 1 FROM k WHERE n < ?1 - 1),
       t(n, at) AS (SELECT n, ?3 + 599000 + (CASE WHEN n >= 5 THEN 1000 ELSE 0 END) FROM k)
     SELECT ?2 || printf('%04d', n), at, at, ?4, ?5, ?8, ?6, ?7,
       printf('%064d', n), 'denied', at + 600000, at, NULL FROM t`,
  )
    .bind(
      MEASURED_APPROVAL_ROWS,
      // 25 characters and the 4 of the row number: 29, as `aa_` and the 26 of `newId`.
      `aa_${String(i).padStart(3, "0")}`.padEnd(25, "A"),
      from.getTime(),
      gid,
      userId,
      "t".repeat(128),
      "s".repeat(200),
      clientId,
    )
    .run();
}

/**
 * Each statement of `sql`, in order, with what D1 reported for it: the rows read and written,
 * the bytes of its SQL, its bound parameters, and the bytes of their JSON.
 */
function statementsOf(sql: string[], reads: Read[]) {
  let at = 0;
  return sql.map((q) => {
    const i = reads.findIndex((r, k) => k >= at && r.sql === q);
    const r = reads[i];
    at = i + 1;
    return {
      statement: /^\s*(\w+)[\s\S]*?\b(ta_\w+)/.exec(q)?.slice(1).join(" ") ?? q,
      rowsRead: r?.rows,
      rowsWritten: r?.written,
      sqlBytes: new TextEncoder().encode(q).length,
      params: r?.values.length,
      paramBytes: new TextEncoder().encode(JSON.stringify(r?.values ?? [])).length,
    };
  });
}

/** The bytes of the text columns of each approval row, and 8 for each of its 5 integer columns. */
async function textBytes(): Promise<number> {
  const r = await env.DB.prepare(
    `SELECT sum(length(id) + length(grant_id) + length(user_id) + length(client_id) + length(tool)
       + length(summary) + length(details_hash) + length(state) + 40) AS n FROM ta_agent_approval`,
  ).first<{ n: number }>();
  return r?.n ?? 0;
}

/** The wall time in milliseconds of each statement of `sql`: a record only, never a pin. */
function timesOf(sql: string[], reads: Read[]) {
  let at = 0;
  return sql.map((q) => {
    const i = reads.findIndex((r, k) => k >= at && r.sql === q);
    at = i + 1;
    return reads[i]?.ms;
  });
}

/** The bytes of the SQL of the four deletes of a page by one JSON list of ids (`json_each`). */
const LIST_DELETES = { approvals: 80, tokens: 227, grants: 370, canaries: 165 };

/**
 * Plan 14c Task 12 (A27): the step of old grants with a full page of 100 grants, each with the
 * 864 approvals of a day at the ask cap (`AGENT_APPROVAL_ASKS`). Measured 2026-12-10 13:22
 * (UTC+8) on Miniflare before the landing of this commit, base da4973c0a with the change of plan
 * 14c Task 12, Apple M5 Max, 18 cores, one-minute load 17.37; the first run had the pin at 0 and
 * failed. The seed had ids of 6 to 11 characters. The approval delete is one
 * statement with no transaction: 86 400 rows written, 173 099 rows read (2 for each row: the
 * index of `grant_id` and the table, and the 100 ids of the list), 40 003 200 bytes of row text,
 * 1 bound parameter (one JSON list of 1205 bytes). Its time on Miniflare was 331 ms at load 18.06
 * and 243 ms at load 17.37 (a record only; the D1 service writes each row durably, so it is no
 * bound). The transaction after it reads 201 + 500 + 201 rows. The worst row count of this one
 * statement is 100 grants of the longest life (720 hours) at the ask cap: 2 592 000 rows and
 * about 1.2 GB of row text. The D1 limits page (read 2026-12-10) says that a query that changes
 * hundreds of thousands of rows or hundreds of MB passes the execution limits: plan 14c Task 12
 * gives the choice of a fix to the controller.
 *
 * Plan 14c Task 12b (ruling A40, the fix): each grant holds at most MEASURED_APPROVAL_ROWS (11)
 * rows, so the approval delete of a full page is at most 1100 rows. Task 12b measured that seed
 * on 2026-12-10 13:53 (UTC+8) on Miniflare before the landing of this commit (base da4973c0a with
 * the change of plan 14c Tasks 12 and 12b, Apple M5 Max, 18 cores, one-minute load 11.80): 1100
 * rows written, 2499 read, 508 200 bytes of row text, 1 ms. Before A40: 86 400 rows written,
 * 173 099 read, 40 003 200 bytes of row text.
 *
 * Review M2 of Task 12: the seed now has ids of product length (`aa_` and `ag_` with 26
 * characters) and the client id of each grant. Measured again 2026-12-10 14:08 (UTC+8) on
 * Miniflare, base 455235233 with the change of this commit, Apple M5 Max, 18 cores, one-minute
 * load 4.94; the first run had the old pins and failed. `textBytes` 508 200 to 552 200 (40 more
 * for each row: 18 of the id and 22 of the grant id), and `paramBytes` of each list 1205 to 3405
 * (100 ids of 29 characters). The rows read and written do not change. The client id of these
 * grants is `cl_C` and the user id `u1`; a CIMD client id can have 2048 characters, so 552 200 is
 * a lower bound of the row text of a full page.
 */
const MEASURED_OLD_PAGE = {
  textBytes: 552_200,
  statements: [
    {
      statement: "SELECT ta_agent_grant",
      rowsRead: 200,
      rowsWritten: 0,
      sqlBytes: 380,
      params: 2,
      paramBytes: 19,
    },
    {
      statement: "DELETE ta_agent_approval",
      rowsRead: 2499,
      rowsWritten: 1100,
      sqlBytes: LIST_DELETES.approvals,
      params: 1,
      paramBytes: 3405,
    },
    {
      statement: "DELETE ta_oauth_token",
      rowsRead: 201,
      rowsWritten: 0,
      sqlBytes: LIST_DELETES.tokens,
      params: 1,
      paramBytes: 3405,
    },
    {
      statement: "DELETE ta_agent_grant",
      rowsRead: 500,
      rowsWritten: 100,
      sqlBytes: LIST_DELETES.grants,
      params: 1,
      paramBytes: 3405,
    },
    {
      statement: "DELETE ta_agent_canary",
      rowsRead: 201,
      rowsWritten: 0,
      sqlBytes: LIST_DELETES.canaries,
      params: 1,
      paramBytes: 3405,
    },
  ],
};

/**
 * Plan 14c Task 12 (A27): one page of the client delete (`deleteTreesOf`, AGENT_DELETE_PAGE 50)
 * with 864 approvals for each grant, in the conditions of MEASURED_OLD_PAGE; the first run had
 * the pin at 0 and failed. The call sends 23 queries in all. The page binds the 50 ids as 50
 * parameters (`IN (?, ...)`), under the 100 of a D1 query. The approval delete: 43 200 rows
 * written, 43 299 read, 21 988 800 bytes of row text; 313 ms at load 18.06 and 129 ms at load
 * 17.37 on Miniflare (a record only). The worst of one page: 50 grants of 720 hours, 1 296 000
 * rows.
 *
 * Plan 14c Task 12b (ruling A40): each grant holds at most MEASURED_APPROVAL_ROWS (11) rows, so a
 * page deletes at most 550. Task 12b measured that seed in its run of MEASURED_OLD_PAGE (first
 * run at 0, failed): 550 rows written, 649 read, 279 400 bytes, 1 ms. Before A40: 43 200 rows
 * written, 43 299 read, 21 988 800 bytes.
 *
 * Review M2 and M3 of Task 12: the approval ids have product length, and each row has the client
 * id of its grant, the product client C (no row of `cl_C` any more). Measured again in the run of
 * MEASURED_OLD_PAGE (2026-12-10 14:08, base 455235233 with the change of this commit, load 4.94;
 * the first run had the old pin and failed): `textBytes` 279 400 to 312 400, 60 more for each row
 * (18 of the id, 42 of the client id). The rest does not change. A CIMD client id can have 2048
 * characters, so 312 400 is a lower bound.
 */
const MEASURED_CLIENT_PAGE = {
  queries: 23,
  textBytes: 312_400,
  page: [
    {
      statement: "DELETE ta_agent_approval",
      rowsRead: 649,
      rowsWritten: 550,
      sqlBytes: 198,
      params: 50,
      paramBytes: 1601,
    },
    {
      statement: "DELETE ta_oauth_token",
      rowsRead: 51,
      rowsWritten: 0,
      sqlBytes: 345,
      params: 50,
      paramBytes: 1601,
    },
    {
      statement: "DELETE ta_agent_grant",
      rowsRead: 200,
      rowsWritten: 50,
      sqlBytes: 488,
      params: 50,
      paramBytes: 1601,
    },
    {
      statement: "DELETE ta_agent_canary",
      rowsRead: 51,
      rowsWritten: 0,
      sqlBytes: 283,
      params: 50,
      paramBytes: 1601,
    },
  ],
};

/**
 * For each client delete call: its queries, the grant rows and canaries left, its answer, and
 * its last statement. The first call reads the client, ends the 300 trees, deletes the client
 * row in its transaction, and meets query 51 in `endFamilies`: its last statement is a delete of
 * the refresh rows of one family (1 + 2F statements for F = 300 families). It deletes no grant
 * row. The second call finds no client and deletes the 6 pages of 50 (4 statements each) in 31
 * queries. Fix round after the review (M5, M6; measured 2026-12-09 18:24 (UTC+8), head 70bac441a
 * with the files of the round, Apple M5 Max, 18 cores, one-minute load 9.22): the users hold the
 * consent of C, which the product wrote; the counts are those of Task 12.
 * Plan 14c Task 10 (measured 2026-12-10, as derived): each page deletes its approvals before
 * its transaction (ruling A29 (1)), 5 statements a page, so the second call sends 37: 4 of the
 * start, 6 pages of 5, 2 at the end, and the schema check.
 */
const MEASURED_CLIENT_DELETE = [
  [50, 300, 300, "stopped", "DELETE ta_oauth_token WHERE family_id"],
  [37, 0, 0, false, "SELECT ta_agent_grant WHERE client_id"],
];

async function rows(table: string): Promise<number> {
  const r = await env.DB.prepare(`SELECT count(*) AS n FROM ${table}`).first<{ n: number }>();
  return r?.n ?? 0;
}

describe("the agent grant step of the sweep on D1 (plan 14a Task 13)", () => {
  beforeEach(async () => {
    await env.DB.batch(Object.values(TABLES).map((t) => env.DB.prepare(`DELETE FROM ${t}`)));
  });

  it("an idle step sends 1 query, the read by expiresAt; agents off sends none", async () => {
    const off = await sweep(false);
    const on = await sweep(true);
    expect(off.step).toEqual([]);
    expect(on.step).toHaveLength(1);
    expect(on.step[0]).toMatch(
      /FROM ta_agent_grant WHERE expires_at < \? ORDER BY expires_at ASC, depth DESC LIMIT \?$/,
    );
    // Plan 14c Task 9: the idle step of the owed trip signals sends its read while `agents` and
    // `agents.canary` are on.
    expect(off.trip).toEqual([]);
    expect(on.trip).toHaveLength(1);
    // Measured 2026-12-09 (plan 14b Task 9): 2, was 1. The idle step of the old receipts sends
    // its read too, while `agents` is on. Measured 2026-12-10 (plan 14c Task 9): 3, the read of
    // the owed trip signals.
    expect(on.queries - off.queries).toBe(3);
    expect(on.swept).toMatchObject({ agentGrants: 0, agentGrantsLeft: false });
  });

  it("a page of old grants with refresh rows sends 5 queries: the read, the approval delete, and the three deletes", async () => {
    for (const id of ["ag_a", "ag_b", "ag_c"]) await seedTree(id);
    expect(await rows("ta_agent_grant")).toBe(6);
    const on = await sweep(true);
    // Measured 2026-12-09 (plan 14b, ruling C14): 4, was 3. The canaries of the grants go in
    // the same transaction. Measured 2026-12-10 (plan 14c Task 10, ruling A27): 5. The approvals
    // go first, with no transaction.
    expect(on.step).toHaveLength(5);
    expect(on.step[1]).toMatch(/^DELETE FROM ta_agent_approval WHERE grant_id IN /);
    expect(on.step[2]).toMatch(/^DELETE FROM ta_oauth_token WHERE grant_id IN /);
    expect(on.step[3]).toMatch(/^DELETE FROM ta_agent_grant WHERE id IN /);
    expect(on.step[4]).toMatch(/^DELETE FROM ta_agent_canary WHERE grant_id IN /);
    expect(on.swept).toMatchObject({ agentGrants: 6, agentGrantsLeft: false });
    expect(on.queries).toBeLessThanOrEqual(50);
    expect(await rows("ta_agent_grant")).toBe(0);
    expect(await rows("ta_oauth_token")).toBe(0);
    // The same sweep with the grants gone: the difference is the work of a full step.
    const idle = await sweep(true);
    expect(on.step.length - idle.step.length).toBe(4);
    // Measured 2026-11-29 (ruling O-R7): 3, was 2. The step of the gone users reads the user
    // row of the grants too; the user stands, so it deletes nothing. Measured 2026-12-09 (plan
    // 14b Task 9): 4, with the canary delete. Measured 2026-12-10 (plan 14c Task 10): 5, with
    // the approval delete.
    expect(on.queries - idle.queries).toBe(5);
  });

  it("T10-R6: a whole sweep with an idle client that holds 80 subtrees stays inside 50 queries, and keeps the client when its end does not fit", async () => {
    // Plan 14a Task 10 (ruling T10-R6, review M-N1). The worst case of the idle client step:
    // a client with live held rows. The client step of a whole sweep gets 50 - 24 = 26 calls
    // (the shares of the links and the outbox), and the steps before it take 19. So after its
    // reads no room for the end is left: the step keeps the client (1 update), and no grant
    // changes. After 90 days its grants have run out, and the plain delete takes it.
    const create = async (name: string) => {
      const made = await engine(env.DB, true).api.oauth?.clients.create({
        name,
        authMethod: "none",
        redirectUris: ["https://client.example.com/cb"],
      });
      if (!made?.ok) throw new Error("the client create failed");
      return made.value.client.id;
    };
    const id = await create("Idle agent");
    // The root client D is a real client row that a request saw now (final review I-T2).
    const rootClient = await create("Files app");
    const store = createD1Adapter(env.DB);
    // The user of the roots, and the consent of the user for D that each root of D needs
    // (review N6).
    await store.create("user", {
      id: "u1",
      email: "ada@example.com",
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
      createdAt: NOW,
      updatedAt: NOW,
    });
    await store.create("oauthConsent", {
      id: "consent-d",
      userId: "u1",
      clientId: rootClient,
      // A grant for another client needs `delegate` with its date (`holderOf`, review R2-M2).
      scopes: ["read", "delegate"],
      delegateAt: NOW,
      createdAt: NOW,
      updatedAt: NOW,
    });
    // A client of the register route: the sweep keeps each client of kind `api`.
    await store.update("oauthClient", [{ field: "id", op: "eq", value: id }], {
      kind: "registered",
      lastSeenAt: new Date(NOW.getTime() - 91 * DAY),
    });
    const grant = (gid: string, parent: string | null, clientId: string, children = 0) =>
      store.create("agentGrant", {
        id: gid,
        rootId: parent ?? gid,
        parentId: parent,
        path: parent === null ? `${gid}/` : `${parent}/${gid}/`,
        depth: parent === null ? 1 : 2,
        userId: "u1",
        clientId,
        rootClientId: rootClient,
        agentName: "sorter",
        purpose: "sort mail",
        scopes: ["read"],
        resource: `${BASE}/mcp`,
        expiresAt: new Date(NOW.getTime() + DAY),
        endedAt: null,
        endReason: null,
        endedBy: null,
        dpopJkt: null,
        unitsTotal: null,
        unitsLeft: null,
        perMinute: null,
        children,
        seq: 0,
        taintedAt: null,
        taintedBy: null,
        tripDueAt: null,
        tripOwed: null,
        createdAt: NOW,
        updatedAt: NOW,
      });
    // 4 roots of D, each with the cap of 20 children, all held by the idle client, with true
    // counters (final review I-T2).
    for (let r = 0; r < 4; r++) {
      await grant(`ag_D${r}`, null, rootClient, 20);
      for (let i = 0; i < 20; i++)
        await grant(`ag_H${r}${String(i).padStart(2, "0")}`, `ag_D${r}`, id);
    }
    const live = async () =>
      (
        await env.DB.prepare(
          "SELECT count(*) AS n FROM ta_agent_grant WHERE client_id = ? AND ended_at IS NULL",
        )
          .bind(id)
          .first<{ n: number }>()
      )?.n ?? 0;
    const sweeps: [number, number, number][] = [];
    for (let i = 0; i < 2; i++) {
      const s = await sweep(true);
      sweeps.push([s.queries, await live(), s.swept.oauthClients]);
    }
    for (const [queries] of sweeps) expect(queries).toBeLessThanOrEqual(50);
    // Measured 2026-11-27 on the binding: the queries, the live held rows, and the clients
    // deleted. The first sweep sends 3 reads for the client (the grant read by clientId finds a
    // row, so the read by rootClientId does not run) and the keep; the second finds no idle client.
    expect(sweeps).toEqual(MEASURED_HELD);
    const [row] = await store.findMany("oauthClient", [{ field: "id", op: "eq", value: id }]);
    expect(row?.lastSeenAt).toEqual(NOW);
  });

  it("O-R7: an idle step of the gone users sends 2 queries, the cursor read and the page read, with agents on or off", async () => {
    const off = await sweep(false);
    const on = await sweep(true);
    expect(off.gone).toEqual(on.gone);
    expect(on.gone).toHaveLength(2);
    expect(off.goneReceipts).toEqual(on.goneReceipts);
    expect(on.goneReceipts).toHaveLength(2);
    expect(on.gone[0]).toMatch(/FROM ta_verification WHERE id = \?/);
    expect(on.gone[1]).toMatch(
      /FROM ta_agent_grant WHERE user_id > \? ORDER BY user_id ASC, id ASC LIMIT \?$/,
    );
    expect(on.swept).toMatchObject({ goneUserGrants: 0, goneUserGrantsLeft: false });
  });

  // The core guard trusts `GONE_USER_CALLS` (8, engine/sweep.ts), which core does not export.
  it("O-R7: a full page of gone users sends 8 queries, and the next sweeps take the rest", async () => {
    // 1001 users that an account delete took, each with one grant row, and one refresh row that
    // a delegation wrote after the delete. No user row stands, and no cursor row exists yet. A
    // page is 1000 rows (`GONE_USER_PAGE`, ruling I1A-R1). Each user id has 64 characters, the
    // MySQL width, so the ids of a page make one list. Each row has the longest agent name and
    // purpose.
    const userOf = (i: number) => `ug${String(i).padStart(4, "0")}`.padEnd(64, "x");
    for (let i = 0; i <= 1000; i++)
      await goneGrant(`ag_g${String(i).padStart(4, "0")}`, userOf(i), true);
    // The result of one page, read as the step reads it: its JSON bytes and its rows read.
    const page = await env.DB.prepare(
      "SELECT * FROM ta_agent_grant WHERE user_id > ? ORDER BY user_id ASC, id ASC LIMIT ?",
    )
      .bind("", 1000)
      .all();
    expect([JSON.stringify(page.results).length, page.meta.rows_read]).toEqual(MEASURED_PAGE);
    await createD1Adapter(env.DB).create("oauthToken", {
      id: "rt_g000",
      tokenHash: "r-g000",
      familyId: "f-g000",
      userId: userOf(0),
      clientId: "cl_C",
      scopes: ["offline_access"],
      resource: `${BASE}/mcp`,
      expiresAt: new Date(NOW.getTime() + DAY),
      usedAt: null,
      parentId: null,
      dpopJkt: null,
      grantId: "ag_g0000",
      createdAt: NOW,
      updatedAt: NOW,
    });
    const runs: [number, number, number, boolean][] = [];
    for (let i = 0; i < 3; i++) {
      const s = await sweep(true);
      runs.push([s.queries, s.gone.length, s.swept.goneUserGrants, s.swept.goneUserGrantsLeft]);
      expect(s.queries).toBeLessThanOrEqual(50);
    }
    // Measured 2026-11-29 on the binding: the first sweep reads a full page, deletes it, and
    // creates the cursor (6); the second takes the last row and moves the cursor back to the
    // start (6); the third is idle (2). Plan 14b Task 9 adds the canary delete (7, ruling C40).
    expect(runs).toEqual(MEASURED_GONE);
    expect(await rows("ta_agent_grant")).toBe(0);
    expect(await rows("ta_oauth_token")).toBe(0);
  });

  it("O-R7: the page read of the gone users uses the index on user_id and id, with no sort step", async () => {
    const on = await sweep(true);
    const read = on.gone[1];
    if (read === undefined) throw new Error("no read");
    const plan = await env.DB.prepare(`EXPLAIN QUERY PLAN ${read}`)
      .bind("", 100)
      .all<{ detail: string }>();
    expect(plan.results.map((r) => r.detail)).toEqual([
      "SEARCH ta_agent_grant USING INDEX ix_ta_agent_grant__user_id__id (user_id>?)",
    ]);
  });

  it("C15: an idle step of the gone receipts sends 2 queries; an idle step of the old receipts 1, and none with agents off", async () => {
    const off = await sweep(false);
    const on = await sweep(true);
    expect(on.goneReceipts).toHaveLength(2);
    expect(on.goneReceipts[0]).toMatch(/FROM ta_verification WHERE id = \?/);
    expect(on.goneReceipts[1]).toMatch(
      /FROM ta_agent_receipt WHERE user_id > \? ORDER BY user_id ASC, id ASC LIMIT \?$/,
    );
    expect(off.receipts).toEqual([]);
    expect(on.receipts).toHaveLength(1);
    expect(on.receipts[0]).toMatch(
      /FROM ta_agent_receipt WHERE created_at < \? ORDER BY created_at ASC LIMIT \?$/,
    );
    expect(on.swept).toMatchObject({
      goneUserReceipts: 0,
      goneUserReceiptsLeft: false,
      agentReceipts: 0,
      agentReceiptsLeft: false,
    });
    expect(off.swept).toMatchObject({ agentReceipts: 0, agentReceiptsLeft: false });
  });

  // The core guard trusts `GONE_RECEIPT_CALLS` (7, engine/sweep.ts).
  it("C15, C47: a full page and one more row of the receipts of gone users go in one sweep of 11 step queries", async () => {
    // 1001 users that an account delete took, whose grant rows the step of old grants removed
    // first (ruling C4), each with one receipt. User ids of 64 characters, the MySQL width.
    const userOf = (i: number) => `ur${String(i).padStart(4, "0")}`.padEnd(64, "x");
    await createD1Adapter(env.DB).createMany(
      "agentReceipt",
      Array.from({ length: 1001 }, (_, i) => receiptRow(`ar_r${i}`, userOf(i), NOW)),
    );
    const runs: [number, number, number, boolean][] = [];
    for (let i = 0; i < 3; i++) {
      const s = await sweep(true);
      runs.push([
        s.queries,
        s.goneReceipts.length,
        s.swept.goneUserReceipts,
        s.swept.goneUserReceiptsLeft,
      ]);
      expect(s.queries).toBeLessThanOrEqual(50);
    }
    // The first sweep reads a full page and deletes it, then reads the last row and ends the
    // round (9, ruling C47); the next sweeps are idle (2).
    expect(runs).toEqual(MEASURED_GONE_RECEIPTS);
    expect(await rows("ta_agent_receipt")).toBe(0);
  });

  // The core guard trusts `AGENT_RECEIPT_SWEEP_CALLS` (2, engine/sweep.ts).
  it("a page of old receipts sends 2 queries, the read and the delete, and the next sweep takes the rest", async () => {
    // 1001 receipts of a user who stands, 91 days old: past the default of 90 days.
    await seedUser("u1");
    const at = new Date(NOW.getTime() - 91 * DAY);
    await createD1Adapter(env.DB).createMany(
      "agentReceipt",
      Array.from({ length: 1001 }, (_, i) => receiptRow(`ar_o${i}`, "u1", at, i + 1)),
    );
    const runs: [number, number, number, boolean][] = [];
    for (let i = 0; i < 3; i++) {
      const s = await sweep(true);
      runs.push([s.queries, s.receipts.length, s.swept.agentReceipts, s.swept.agentReceiptsLeft]);
      expect(s.queries).toBeLessThanOrEqual(50);
    }
    expect(runs).toEqual(MEASURED_OLD_RECEIPTS);
    expect(await rows("ta_agent_receipt")).toBe(0);
  });

  /**
   * The seed of the worst sweep: a full page of gone users with a refresh row, a canary, and a
   * receipt each; more pages of the receipts of gone users whose grants went first than one sweep
   * walks; old grants with refresh rows; and a full page of old receipts of a user who stands.
   * That user id sorts after the others, so each page of the gone receipts holds gone users only.
   * With `trips`, also a full page of owed trip signals of that user (plan 14c Task 9).
   */
  async function seedWorst(trips = false) {
    await seedUser("uz");
    const store = createD1Adapter(env.DB);
    const gone = (i: number) => `ug${String(i).padStart(4, "0")}`.padEnd(64, "x");
    for (let i = 0; i <= 1000; i++) await goneGrant(`ag_g${String(i).padStart(4, "0")}`, gone(i));
    await store.create("agentCanary", {
      id: "ac_g0000",
      grantId: "ag_g0000",
      userId: gone(0),
      valueHash: "h".repeat(64),
      shape: "api-token",
      trippedAt: null,
      createdAt: NOW,
      updatedAt: NOW,
    });
    await store.createMany("agentReceipt", [receiptRow("ar_g0000", gone(0), NOW, 1, "ag_g0000")]);
    // Ruling C47 (a): more pages of receipts of gone users than one sweep walks, each user with
    // one receipt, so each page deletes rows.
    const goneReceiptUser = (i: number) => `ur${String(i).padStart(4, "0")}`.padEnd(64, "x");
    await store.createMany(
      "agentReceipt",
      Array.from({ length: 5001 }, (_, i) => receiptRow(`ar_r${i}`, goneReceiptUser(i), NOW)),
    );
    for (const id of ["ag_a", "ag_b", "ag_c"]) await seedTree(id);
    const old = new Date(NOW.getTime() - 91 * DAY);
    await store.createMany(
      "agentReceipt",
      Array.from({ length: 1001 }, (_, i) => receiptRow(`ar_o${i}`, "uz", old, i + 1)),
    );
    // Plan 14c Task 9: a full page of owed trip signals (AGENT_TRIP_SIGNALS_MAX, 5) of `uz`.
    if (trips) for (let i = 0; i < 5; i++) await owedTrip(i);
  }

  /**
   * The agent steps, the counts, and the queries of one sweep of the seed of `seedWorst`. Plan
   * 14c Task 10: the walk of the owned-limiter scene reads one page less, so each scene names its
   * steps and its counts. Plan 14c Task 9 adds the step of the owed trip signals, the first item
   * of `steps`; ruling A48 runs it after the two erase steps (the second and third items). The
   * page of the gone users holds the 6 rows of u1, who stands, and 994 gone rows.
   */
  function worstOf(s: Awaited<ReturnType<typeof sweep>>) {
    return {
      steps: [
        s.trip.length,
        s.gone.length,
        s.goneReceipts.length,
        s.step.length,
        s.receipts.length,
      ],
      counts: {
        agentTripSignals: s.swept.agentTripSignals,
        agentTripSignalsLeft: s.swept.agentTripSignalsLeft,
        goneUserGrants: s.swept.goneUserGrants,
        goneUserGrantsLeft: s.swept.goneUserGrantsLeft,
        goneUserReceipts: s.swept.goneUserReceipts,
        goneUserReceiptsLeft: s.swept.goneUserReceiptsLeft,
        agentGrants: s.swept.agentGrants,
        agentGrantsLeft: s.swept.agentGrantsLeft,
        agentReceipts: s.swept.agentReceipts,
        agentReceiptsLeft: s.swept.agentReceiptsLeft,
      },
      queries: s.queries,
    };
  }

  it("the worst agent sweep with agents.canary false (plan 14c Task 10): each other agent step with a full page sends 50, the call budget", async () => {
    await seedWorst();
    const s = await sweep(true, 50, false, false);
    const worst = worstOf(s);
    console.log(`MEASURED worstOff ${JSON.stringify(worst)}`);
    // At or under 50: the view refuses query 51, as D1 Free does.
    expect(worst).toEqual(MEASURED_WORST_OFF);
  });

  it("the worst agent sweep: each agent step with a full page, and no owed trip, stays inside 50 queries", async () => {
    await seedWorst();
    const s = await sweep(true);
    const worst = worstOf(s);
    console.log(`MEASURED worst ${JSON.stringify(worst)}`);
    expect(worst).toEqual(MEASURED_WORST);
  });

  it("the bound of the sweep (final re-review M3): one more statement before the walk makes the walk read one page less, and the sweep stays inside 50", async () => {
    await seedWorst();
    // The owned D1 limiter: its sweep is one statement before the agent steps.
    const s = await sweep(true, 50, true);
    const bound = worstOf(s);
    console.log(`MEASURED bound ${JSON.stringify(bound)}`);
    expect(s.swept.limits).toBe(0);
    expect(bound).toEqual(MEASURED_BOUND);
  });

  it("plan 14c Task 9: the worst agent sweep with a full page of owed trip signals too stays inside 50 queries", async () => {
    await seedWorst(true);
    const s = await sweep(true);
    const worst = worstOf(s);
    console.log(`MEASURED worstTrips ${JSON.stringify(worst)}`);
    expect(worst).toEqual(MEASURED_WORST_TRIPS);
    // Ruling A48: the erase backlog took the calls, so each owed row waits with its due time.
    for (let i = 0; i < 5; i++)
      expect(await grantOf(`ag_t${i}_c`)).toMatchObject({
        endedAt: null,
        tripDueAt: new Date(NOW.getTime() - i),
      });
  });

  it("plan 14c Task 9: the same with the owned D1 limiter stays inside the call budget", async () => {
    await seedWorst(true);
    // The owned D1 limiter: its sweep is one statement before the agent steps, and the limiter of
    // the trip notice is one more query in the resend.
    const s = await sweep(true, 50, true);
    const bound = worstOf(s);
    console.log(`MEASURED boundTrips ${JSON.stringify(bound)}`);
    expect(s.swept.limits).toBe(0);
    // The view refuses query 51, as D1 Free does: 50 is the budget, and no scene sends more.
    expect(bound).toEqual(MEASURED_BOUND_TRIPS);
  });

  it("ruling A51: over the receipts of users who stand the walk reads its floor pages, and the trip step then sends one signal; with agents.canary false the walk reads each page that fits", async () => {
    const live = (i: number) => `ul${String(i).padStart(4, "0")}`.padEnd(64, "x");
    for (let i = 0; i < 10; i++) {
      await seedUser(live(i));
      await createD1Adapter(env.DB).createMany(
        "agentReceipt",
        Array.from({ length: 1000 }, (_, k) =>
          receiptRow(`ar_l${i}_${k}`, live(i), NOW, k + 1, `ag_l${i}`),
        ),
      );
    }
    for (let i = 0; i < 5; i++) await owedTrip(i);
    const runs: [number, number, number, number][] = [];
    for (const canary of [true, false]) {
      // Each run starts the walk at the start of the round.
      await env.DB.prepare("DELETE FROM ta_verification").run();
      const s = await sweep(true, 50, false, canary);
      const pages = s.goneReceipts.filter((q) => /FROM ta_agent_receipt WHERE user_id > /.test(q));
      runs.push([s.queries, pages.length, s.trip.length, s.swept.agentTripSignals]);
      expect(s.queries).toBeLessThanOrEqual(50);
    }
    console.log(`MEASURED floorTrips ${JSON.stringify(runs)}`);
    expect(runs).toEqual(MEASURED_FLOOR_TRIPS);
  });

  it("ruling A48: after one full first page of each erase step the trip step starts and sends one signal, inside 50 queries", async () => {
    await seedUser("uz");
    const gone = (i: number) => `ug${String(i).padStart(4, "0")}`.padEnd(64, "x");
    for (let i = 0; i < 1000; i++) await goneGrant(`ag_g${String(i).padStart(4, "0")}`, gone(i));
    const goneReceiptUser = (i: number) => `ur${String(i).padStart(4, "0")}`.padEnd(64, "x");
    await createD1Adapter(env.DB).createMany(
      "agentReceipt",
      Array.from({ length: 1000 }, (_, i) => receiptRow(`ar_r${i}`, goneReceiptUser(i), NOW)),
    );
    for (let i = 0; i < 5; i++) await owedTrip(i);
    const s = await sweep(true);
    const first = worstOf(s);
    console.log(`MEASURED firstPagesTrips ${JSON.stringify(first)}`);
    expect(first).toEqual(MEASURED_FIRST_PAGES_TRIPS);
    // The oldest owed row went; the next waits.
    expect(await grantOf("ag_t4_c")).toMatchObject({ endReason: "canary", tripDueAt: null });
    expect(await grantOf("ag_t3_c")).toMatchObject({ endedAt: null });
  });

  it("ruling A53 (2): the scene of ruling A48 with owed read-only trips of trees that a use tainted, and the one receipt insert refused: the trip step starts at its last start and the sweep stays inside 50", async () => {
    await seedUser("uz");
    const gone = (i: number) => `ug${String(i).padStart(4, "0")}`.padEnd(64, "x");
    for (let i = 0; i < 1000; i++) await goneGrant(`ag_g${String(i).padStart(4, "0")}`, gone(i));
    const goneReceiptUser = (i: number) => `ur${String(i).padStart(4, "0")}`.padEnd(64, "x");
    // 999 receipts of gone users and the one receipt of `uz` below: one full page, as in the
    // scene of ruling A48, so the walk sends the same 7.
    await createD1Adapter(env.DB).createMany(
      "agentReceipt",
      Array.from({ length: 999 }, (_, i) => receiptRow(`ar_r${i}`, goneReceiptUser(i), NOW)),
    );
    for (let i = 0; i < 5; i++) await owedTrip(i, "read-only");
    // The oldest owed row goes first. The fault of agent-receipt-undo.test.ts left a receipt
    // with the number that its row gives (a restore of `ta_agent_grant` alone), so the one
    // insert of the resend fails and D1 undoes the update of `seq`: the worst resend. A hook
    // would make the counter of the meter async, so the receipt is there before the sweep.
    await createD1Adapter(env.DB).createMany("agentReceipt", [
      receiptRow("ar_restored", "uz", NOW, 1, "ag_t4_c"),
    ]);
    mails.sent = 0;
    const s = await sweep(true);
    const out = { ...worstOf(s), mails: mails.sent };
    console.log(`MEASURED firstPagesReadOnly ${JSON.stringify(out)}`);
    expect(await grantOf("ag_t4_c")).toMatchObject({ taintedBy: "canary", tripDueAt: null });
    expect(await grantOf("ag_t3_c")).toMatchObject({ taintedBy: "fetch" });
    // D1 queries and the mail `fetch`. With the owned D1 limiter the limiter of the trip mail is
    // one more query; the meter counts it (2 for the limiter and the `fetch`).
    expect(s.queries + out.mails + 1).toBeLessThanOrEqual(50);
    expect(out).toEqual(MEASURED_FIRST_PAGES_READ_ONLY);
  });

  it("plan 14c Task 9: a full page of owed trip signals alone, at the default budget and at 1000", async () => {
    for (let i = 0; i < 5; i++) await owedTrip(i);
    const runs: [number, number, number, boolean][] = [];
    for (const budget of [50, 1000]) {
      const s = await sweep(true, budget);
      runs.push([s.queries, s.trip.length, s.swept.agentTripSignals, s.swept.agentTripSignalsLeft]);
    }
    console.log(`MEASURED tripPage ${JSON.stringify(runs)}`);
    expect(runs).toEqual(MEASURED_TRIP_PAGE);
    expect(await rows("ta_agent_grant")).toBe(10);
    for (let i = 0; i < 5; i++)
      expect(await grantOf(`ag_t${i}_c`)).toMatchObject({ endReason: "canary", tripDueAt: null });
  });

  it.each(["end", "read-only"] as const)(
    "plan 14c Task 12, ruling A53 (2): the worst resend in a sweep (%s), each receipt try lost but the last, and the undo of a failed insert, fits AGENT_TRIP_RESEND_CALLS",
    async (action) => {
      await owedTrip(0, action);
      const gid = "ag_t0_c";
      let rivals = RESEND_TRIES - 1;
      const hooks: Hooks = {
        // A rival deny receipt of another call takes the number first: each try but the last loses.
        beforeUpdate: async (model, data) => {
          if (model !== "agentGrant" || !("seq" in data) || rivals <= 0) return;
          rivals--;
          const row = await grantOf(gid);
          await createD1Adapter(env.DB).update(
            "agentGrant",
            [{ field: "id", op: "eq", value: gid }],
            {
              seq: row.seq + 1,
            },
          );
          const id = `ar_rival${row.seq + 1}`;
          await createD1Adapter(env.DB).createMany("agentReceipt", [
            { ...receiptRow(id, "uz", NOW, row.seq + 1, gid), decision: "deny" as const },
          ]);
        },
        // The last try: D1 refuses the insert by the unique key [grantId, seq], after the update
        // of `seq` ran, so the adapter undoes it. The fault of agent-receipt-undo.test.ts: a
        // restore of `ta_agent_grant` alone leaves a receipt with the number that the row gives.
        beforeCreate: async (model, data) => {
          if (model !== "agentReceipt") return;
          await createD1Adapter(env.DB).create("agentReceipt", {
            ...data,
            id: "ar_restored",
          } as never);
        },
      };
      mails.sent = 0;
      const s = await sweep(true, 50, true, true, hooks);
      const verbs = s.trip.map(
        (q) => /^\s*(\w+)[\s\S]*?\b(ta_\w+)/.exec(q)?.slice(1).join(" ") ?? q,
      );
      const out = {
        statements: s.trip.length,
        mails: mails.sent,
        list: verbs,
        signals: [s.swept.agentTripSignals, s.swept.agentTripSignalsLeft],
      };
      console.log(`MEASURED resend ${action} ${JSON.stringify(out)}`);
      expect(await grantOf(gid)).toMatchObject(
        action === "end"
          ? { endReason: "canary", tripDueAt: null }
          : { endedAt: null, taintedBy: "canary", taintedAt: NOW, tripDueAt: null },
      );
      const receipts = await createD1Adapter(env.DB).findMany("agentReceipt", [
        { field: "grantId", op: "eq", value: gid },
      ]);
      expect(receipts.map((r) => r.id).sort()).toEqual([
        "ar_restored",
        ...Array.from({ length: RESEND_TRIES - 1 }, (_, i) => `ar_rival${i + 1}`),
      ]);
      // The read and one resend: the storage statements and the limiter (owned D1), and the mail.
      expect(out.statements - 1 + out.mails).toBeLessThanOrEqual(AGENT_TRIP_RESEND_CALLS_PIN);
      expect(out).toEqual(MEASURED_RESEND[action]);
    },
  );

  it("plan 14c Task 9: the read of the owed trip signals uses the index on trip_due_at; a null never matches", async () => {
    const on = await sweep(true);
    const [read] = on.trip;
    if (read === undefined) throw new Error("no read");
    expect(read).toMatch(
      /FROM ta_agent_grant WHERE trip_due_at <= \? ORDER BY trip_due_at IS NULL, trip_due_at ASC LIMIT \?$/,
    );
    const plan = await env.DB.prepare(`EXPLAIN QUERY PLAN ${read}`)
      .bind(NOW.getTime(), 5)
      .all<{ detail: string }>();
    // A range of the index: SQLite reads only the entries at or below the bound, and a null is
    // not one of them. The sort of the due rows is a temp B-tree, as the order term `IS NULL` of a
    // nullable column needs (sql.ts, `nullsOrder` "explicit").
    expect(plan.results.map((r) => r.detail)).toEqual(MEASURED_TRIP_PLAN);
  });

  it("C47 (c): one gone user with 100 grants and 10 canaries each: the canary delete comes before the transaction, and the step stays in its calls", async () => {
    const store = createD1Adapter(env.DB);
    const user = "um".padEnd(64, "x");
    const grants = Array.from({ length: 100 }, (_, i) => `ag_m${String(i).padStart(3, "0")}`);
    for (const id of grants) await goneGrant(id, user, true);
    await store.createMany(
      "agentCanary",
      grants.flatMap((g, i) =>
        Array.from({ length: 10 }, (_, k) => ({
          id: `ac_m${String(i).padStart(3, "0")}${k}`,
          grantId: g,
          userId: user,
          valueHash: `m${String(i).padStart(3, "0")}${k}`.padEnd(64, "h"),
          shape: "api-token" as const,
          trippedAt: null,
          createdAt: NOW,
          updatedAt: NOW,
        })),
      ),
    );
    expect([await rows("ta_agent_grant"), await rows("ta_agent_canary")]).toEqual([100, 1000]);
    const s = await sweep(true);
    expect({
      step: s.gone.map((q) => /^\s*(\w+)[\s\S]*?\b(ta_\w+)/.exec(q)?.slice(1).join(" ") ?? q),
      returning: s.gone.filter((q) => /RETURNING/.test(q)).length,
      count: [s.swept.goneUserGrants, s.swept.goneUserGrantsLeft],
      queries: s.queries,
    }).toEqual(MEASURED_MANY_CANARIES);
    expect([await rows("ta_agent_grant"), await rows("ta_agent_canary")]).toEqual([0, 0]);
  });

  it("C47 (a): an otherwise idle sweep of 50 calls walks the pages that fit, and the next sweep ends the round", async () => {
    // One gone user with 6000 receipts: each page deletes 1000 of them.
    const user = "un".padEnd(64, "x");
    await createD1Adapter(env.DB).createMany(
      "agentReceipt",
      Array.from({ length: 6000 }, (_, i) => receiptRow(`ar_n${i}`, user, NOW, i + 1, "ag_n")),
    );
    const runs: [number, boolean, number, number][] = [];
    for (let i = 0; i < 2; i++) {
      const s = await sweep(true);
      const pages = s.goneReceipts.filter((q) => /FROM ta_agent_receipt WHERE user_id > /.test(q));
      runs.push([s.swept.goneUserReceipts, s.swept.goneUserReceiptsLeft, pages.length, s.queries]);
    }
    expect(runs).toEqual(MEASURED_DEFAULT_PAGES);
    expect(await rows("ta_agent_receipt")).toBe(0);
  });

  it("C15 and Task 9: the receipt reads use the indexes on user_id and id, and on created_at, with no sort step", async () => {
    const on = await sweep(true);
    const [, goneRead] = on.goneReceipts;
    const [oldRead] = on.receipts;
    if (goneRead === undefined || oldRead === undefined) throw new Error("no read");
    const plan = async (sql: string, first: unknown) =>
      (
        await env.DB.prepare(`EXPLAIN QUERY PLAN ${sql}`)
          .bind(first, 1000)
          .all<{ detail: string }>()
      ).results.map((r) => r.detail);
    expect(await plan(goneRead, "")).toEqual([
      "SEARCH ta_agent_receipt USING INDEX ix_ta_agent_receipt__user_id__id (user_id>?)",
    ]);
    expect(await plan(oldRead, NOW.getTime())).toEqual([
      "SEARCH ta_agent_receipt USING INDEX ix_ta_agent_receipt__created_at (created_at<?)",
    ]);
  });

  it("Task 12 of plan 14b: a page of 1000 tainted gone-user rows with the longest texts and a mark of 128 characters", async () => {
    // Review M8: the SQL of the page is the statement that the step sends; an idle sweep shows it.
    const sql = (await sweep(true)).gone[1] ?? "";
    const userOf = (i: number) => `ut${String(i).padStart(4, "0")}`.padEnd(64, "x");
    for (let i = 0; i < 1000; i++)
      await goneGrant(`ag_t${String(i).padStart(4, "0")}`, userOf(i), true, true);
    const page = await env.DB.prepare(sql).bind("", 1000).all();
    const bytes = JSON.stringify(page.results).length;
    const s = await sweep(true);
    // Plan 14c Task 10: 8, was 7 (the approval delete).
    expect([s.gone.length, s.swept.goneUserGrants, s.swept.goneUserGrantsLeft]).toEqual([
      8,
      1000,
      true,
    ]);
    // The rows read come from the statement of the step in this sweep.
    const step = s.reads.find((r) => r.sql === sql);
    expect([bytes, step?.rows]).toEqual(MEASURED_TAINTED_PAGE);
  });

  it("Task 12 of plan 14b: a page of 1000 receipts with the longest texts, as each receipt step reads it", async () => {
    // The widest receipt that the use check writes: a tool of 128 characters, a summary of 200, 5
    // actors of 80, a details hash, the longest deny reason, a user id of 64 characters, and a
    // client id of 2048 characters, the width of the column: a grant for another client can
    // hold a CIMD URL as its client id (review M7). One user who stands holds the 1000 old
    // receipts, so the step of the gone receipts reads them and keeps them, and the retention
    // step reads them and deletes them, in one sweep.
    const user = "uw".padEnd(64, "x");
    await seedUser(user);
    // Review M8: the SQL of each page is the statement that its step sends; an idle sweep shows it.
    const idle = await sweep(true);
    const goneSql = idle.goneReceipts[1] ?? "";
    const oldSql = idle.receipts[0] ?? "";
    const old = new Date(NOW.getTime() - 91 * DAY);
    const cimd = `https://agent.example.net/${"c".repeat(2048 - 26)}`;
    expect(cimd).toHaveLength(2048);
    await createD1Adapter(env.DB).createMany(
      "agentReceipt",
      Array.from({ length: 1000 }, (_, i) => ({
        // Ids of the form of core: a prefix and 26 characters.
        ...receiptRow(
          `ar_w${String(i).padStart(4, "0")}`.padEnd(29, "w"),
          user,
          old,
          1,
          `ag_w${String(i).padStart(4, "0")}`.padEnd(29, "w"),
        ),
        clientId: cimd,
        actors: Array.from({ length: 5 }, (_, k) => `${k}`.repeat(80)),
        tool: "t".repeat(128),
        source: "untrusted" as const,
        summary: "s".repeat(200),
        detailsHash: "d".repeat(64),
        decision: "deny" as const,
        reason: "budget_exhausted" as const,
      })),
    );
    const bytes = async (sql: string, first: unknown) =>
      JSON.stringify((await env.DB.prepare(sql).bind(first, 1000).all()).results).length;
    const goneBytes = await bytes(goneSql, "");
    const oldBytes = await bytes(oldSql, NOW.getTime() - 90 * DAY);
    const s = await sweep(true);
    expect([s.swept.goneUserReceipts, s.swept.agentReceipts]).toEqual([0, 1000]);
    const rowsOf = (sql: string) => s.reads.find((r) => r.sql === sql)?.rows;
    expect({
      goneReceipts: [goneBytes, rowsOf(goneSql)],
      oldReceipts: [oldBytes, rowsOf(oldSql)],
    }).toEqual(MEASURED_RECEIPT_PAGE);
  });

  it("Task 12 of plan 14b: a full page of old grants with AGENT_CANARIES_MAX canaries each sends 5 queries", async () => {
    // 50 trees of 2 rows: AGENT_SWEEP_MAX (100) old grants, each with 10 canaries.
    const store = createD1Adapter(env.DB);
    for (let t = 0; t < 50; t++) await seedTree(`ag_k${String(t).padStart(2, "0")}`);
    const grants = await store.findMany("agentGrant", []);
    expect(grants).toHaveLength(100);
    await store.createMany(
      "agentCanary",
      grants.flatMap((g, i) =>
        Array.from({ length: 10 }, (_, k) => ({
          id: `ac_k${String(i).padStart(3, "0")}${k}`,
          grantId: g.id,
          userId: "u1",
          valueHash: `${String(i).padStart(3, "0")}${k}`.padEnd(64, "h"),
          shape: "api-token" as const,
          trippedAt: null,
          createdAt: NOW,
          updatedAt: NOW,
        })),
      ),
    );
    expect(await rows("ta_agent_canary")).toBe(1000);
    const s = await sweep(true);
    expect([s.step.length, s.swept.agentGrants, s.swept.agentGrantsLeft]).toEqual(
      MEASURED_CANARY_PAGE,
    );
    expect(await rows("ta_agent_canary")).toBe(0);
    expect(s.queries).toBeLessThanOrEqual(50);
  });

  it("plan 14c Task 10 (review M1): one old grant with the most approvals that it can hold goes in one approval delete, and the step stays at 5 queries", async () => {
    // Plan 14c Task 12b (ruling A40): a grant that stopped asking holds at most the rows of its
    // last window, MEASURED_APPROVAL_ROWS (11), in the shape that the product makes (5 asks at
    // t + 599 s and 6 at t + 600 s, each denied), each with a summary of 200 characters. Before
    // A40 this scene seeded the 864 rows of a day.
    await seedTree("ag_m");
    const at = new Date(NOW.getTime() - 32 * DAY);
    await createD1Adapter(env.DB).createMany(
      "agentApproval",
      Array.from({ length: MEASURED_APPROVAL_ROWS }, (_, i) => {
        const asked = new Date(at.getTime() + 599_000 + (i >= 5 ? 1000 : 0));
        return {
          id: `aa_m${String(i).padStart(4, "0")}`,
          grantId: "ag_m_c",
          userId: "u1",
          clientId: "cl_C",
          tool: "t".repeat(128),
          summary: "s".repeat(200),
          detailsHash: String(i).padEnd(64, "d"),
          state: "denied" as const,
          expiresAt: new Date(asked.getTime() + 600_000),
          decidedAt: asked,
          notifyDueAt: null,
          createdAt: asked,
          updatedAt: asked,
        };
      }),
    );
    expect(await rows("ta_agent_approval")).toBe(MEASURED_APPROVAL_ROWS);
    const s = await sweep(true);
    expect(s.step).toHaveLength(5);
    expect(s.step[1]).toMatch(/^DELETE FROM ta_agent_approval WHERE grant_id IN /);
    expect(s.swept).toMatchObject({ agentGrants: 2, agentGrantsLeft: false });
    expect(await rows("ta_agent_approval")).toBe(0);
  });

  it("plan 14c Task 12 (A27): a full page of old grants, each with the most approvals that it can hold (A40): the statements, the rows read and written, and the bytes of each", async () => {
    // 50 trees of 2 rows: AGENT_SWEEP_MAX (100) old grants, with refresh rows on the children.
    // Each grant id has the length of a product id: `ag_` and 26 characters (review M2).
    const idOf = (t: number, kind: string) =>
      `ag_p${String(t).padStart(2, "0")}${kind}`.padEnd(29, "G");
    for (let t = 0; t < 50; t++) await seedTree(idOf(t, "R"), idOf(t, "C"));
    const grants = await createD1Adapter(env.DB).findMany("agentGrant", []);
    expect(grants).toHaveLength(100);
    expect(grants.every((g) => g.id.length === 29)).toBe(true);
    for (const [i, g] of grants.entries())
      await seedApprovals(g.id, i, g.userId, g.clientId, new Date(NOW.getTime() - 32 * DAY));
    expect(await rows("ta_agent_approval")).toBe(100 * MEASURED_APPROVAL_ROWS);
    const text = await textBytes();
    const s = await sweep(true);
    // A full page: the flag tells that more old grants can wait.
    expect(s.swept).toMatchObject({ agentGrants: 100, agentGrantsLeft: true });
    expect(await rows("ta_agent_approval")).toBe(0);
    const out = { textBytes: text, statements: statementsOf(s.step, s.reads) };
    console.log(`MEASURED oldGrantsPage ${JSON.stringify(out)}`);
    console.log(`MEASURED oldGrantsPage ms ${JSON.stringify(timesOf(s.step, s.reads))}`);
    expect(s.queries).toBeLessThanOrEqual(50);
    expect(out).toEqual(MEASURED_OLD_PAGE);
  }, 300_000);

  it("plan 14c Task 12 (A27): one page of the client delete, 50 grants, each with the most approvals that it can hold (A40): the statements, the rows read and written, and the bytes of each", async () => {
    // One user with the consent of C, which the product writes, and 50 roots of C with no refresh
    // row: so the end of the trees sends few statements, and the call reaches its page.
    const product = productEngine(env.DB);
    const client = await productClient(product, {
      name: "Mail app",
      authMethod: "none",
      redirectUris: ["https://client.example.com/callback"],
      grantTypes: ["authorization_code", "refresh_token"],
    });
    const c = client.id;
    await userToken(product, client, await signIn(product), "read");
    const [consented] = await createD1Adapter(env.DB).findMany("oauthConsent", [
      { field: "clientId", op: "eq", value: c },
    ]);
    const user = consented?.userId ?? "";
    for (let i = 0; i < 50; i++) {
      const id = `ag_q${String(i).padStart(3, "0")}`.padEnd(29, "x");
      await goneGrant(id, user);
      await createD1Adapter(env.DB).update("agentGrant", [{ field: "id", op: "eq", value: id }], {
        clientId: c,
        rootClientId: c,
      });
      // Review M3: the approvals carry the client id of their grant, as an ask copies it.
      await seedApprovals(id, i, user, c, new Date(NOW.getTime() - DAY));
    }
    expect(await rows("ta_agent_approval")).toBe(50 * MEASURED_APPROVAL_ROWS);
    const text = await textBytes();
    const { db, count } = counting(env.DB);
    const r = await engine(db, true).api.oauth?.clients.delete({ clientId: c });
    expect(r?.ok).toBe(true);
    expect([await rows("ta_agent_grant"), await rows("ta_agent_approval")]).toEqual([0, 0]);
    // The page: from the approval delete to the end of its transaction.
    const from = count.sql.findIndex((q) => /^DELETE FROM ta_agent_approval/.test(q));
    const page = count.sql.slice(from, from + 4);
    const out = { queries: count.queries, textBytes: text, page: statementsOf(page, count.reads) };
    console.log(`MEASURED clientPage ${JSON.stringify(out)}`);
    console.log(`MEASURED clientPage ms ${JSON.stringify(timesOf(page, count.reads))}`);
    expect(out).toEqual(MEASURED_CLIENT_PAGE);
  }, 300_000);

  it("Task 12 of plan 14b: the client delete of 300 one-row trees on D1 Free, call by call", async () => {
    // 300 roots of C, 100 for each of 3 users (the cap of one user under one consent), each with
    // a refresh row and a canary. Each call runs in its own invocation, and query 51 throws, as
    // on D1 Free. A page of trees sends 4 statements (the read and 3 deletes).
    // Review M6: each root needs the consent of its user for C. The product writes it: each user
    // signs in and passes the authorize step and the code exchange of C (agent-grants-world.ts),
    // with the scope `read` only, so no refresh family of the user token comes on top.
    const product = productEngine(env.DB);
    const client = await productClient(product, {
      name: "Mail app",
      authMethod: "none",
      redirectUris: ["https://client.example.com/callback"],
      grantTypes: ["authorization_code", "refresh_token"],
    });
    const c = client.id;
    const users: string[] = [];
    for (let k = 0; k < 3; k++) {
      await userToken(product, client, await signIn(product), "read");
      const consents = await createD1Adapter(env.DB).findMany("oauthConsent", [
        { field: "clientId", op: "eq", value: c },
      ]);
      const fresh = consents.find((x) => !users.includes(x.userId));
      if (!fresh) throw new Error("no consent");
      users.push(fresh.userId);
    }
    expect(await rows("ta_oauth_token")).toBe(0);
    const store = createD1Adapter(env.DB);
    for (const [k, u] of users.entries()) {
      for (let i = 0; i < 100; i++) {
        const id = `ag_${k}r${String(i).padStart(3, "0")}`.padEnd(29, "x");
        await store.create("agentGrant", {
          id,
          rootId: id,
          parentId: null,
          path: `${id}/`,
          depth: 1,
          userId: u,
          clientId: c,
          rootClientId: c,
          agentName: "sorter",
          purpose: "sort mail",
          scopes: ["read"],
          resource: `${BASE}/mcp`,
          expiresAt: new Date(NOW.getTime() + DAY),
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
          createdAt: NOW,
          updatedAt: NOW,
        });
        await store.create("oauthToken", {
          id: `rt_${id}`,
          tokenHash: `r-${id}`,
          familyId: `f-${id}`,
          userId: u,
          clientId: c,
          scopes: ["offline_access"],
          resource: `${BASE}/mcp`,
          expiresAt: new Date(NOW.getTime() + DAY),
          usedAt: null,
          parentId: null,
          dpopJkt: null,
          grantId: id,
          createdAt: NOW,
          updatedAt: NOW,
        });
        await store.create("agentCanary", {
          id: `ac_${id}`,
          grantId: id,
          userId: u,
          valueHash: id.padEnd(64, "h"),
          shape: "api-token",
          trippedAt: null,
          createdAt: NOW,
          updatedAt: NOW,
        });
      }
    }
    const calls: [number, number, number, boolean | string, string][] = [];
    for (let call = 0; call < 5; call++) {
      const { db, count } = counting(env.DB);
      let answer: boolean | string = "stopped";
      try {
        const r = await engine(db, true).api.oauth?.clients.delete({ clientId: c });
        answer = r?.ok ?? false;
      } catch {
        // D1 Free stops the call at its 51st query; the next call goes on.
      }
      // Review M5: the last statement that the call sent, as its verb and its table.
      const last = count.sql.at(-1) ?? "";
      const verb = /^\s*(\w+)/.exec(last)?.[1]?.toUpperCase() ?? "?";
      calls.push([
        count.queries,
        await rows("ta_agent_grant"),
        await rows("ta_agent_canary"),
        answer,
        `${verb} ${/\b(ta_\w+)/.exec(last)?.[1] ?? last} WHERE ${/WHERE (\w+)/.exec(last)?.[1] ?? "-"}`,
      ]);
      if (answer !== "stopped") break;
    }
    expect(calls).toEqual(MEASURED_CLIENT_DELETE);
  });

  it("the read uses the index on expires_at, and a temp B-tree for the depth tie", async () => {
    // Plan 14a Task 15 (parked minor P5). The plan of the binding, read 2026-11-28: the index
    // gives the rows in `expires_at` order. SQLite sorts the rows of each `expires_at` value by
    // `depth` in a temp B-tree. Past the page limit it reads only the rest of the last group.
    const on = await sweep(true);
    const [read] = on.step;
    if (read === undefined) throw new Error("no read");
    const plan = await env.DB.prepare(`EXPLAIN QUERY PLAN ${read}`)
      .bind(NOW.getTime(), 100)
      .all<{ detail: string }>();
    expect(plan.results.map((r) => r.detail)).toEqual([
      "SEARCH ta_agent_grant USING INDEX ix_ta_agent_grant__expires_at (expires_at<?)",
      "USE TEMP B-TREE FOR LAST TERM OF ORDER BY",
    ]);
  });
});

import { env } from "cloudflare:test";
import { createAuth } from "@authtempo/core";
import { TABLES } from "@authtempo/core/sql";
import { beforeEach, describe, expect, it } from "vitest";
import { createD1Adapter } from "../src/index.js";
import { countingD1 } from "./d1-counter.js";

// The queries of a consent revoke of (user U, client C) on the D1 binding, with H subtrees that
// C holds for U below roots of client D (plan 14a final fix wave, ruling F-R2). D1 Free allows
// 50 queries per invocation (D1 limits page updated 21 April 2026, read 2026-11-27). The view
// refuses query 51, as D1 Free does. The held loop runs before the transaction, each update
// alone, so a call that D1 stops keeps the consent and a retry goes on.

const BASE = "https://api.example.com";
const NOW = new Date("2026-11-28T00:00:00.000Z");
const HOUR = 3_600_000;

/**
 * The queries of one revoke for 0, 1, and 10 held subtrees, measured on the binding
 * 2026-11-28. With none: 11, of which 2 are the empty held reads before the transaction and
 * after its commit. With H held tops in one page: 12 + 2H, 1 more read and 2 updates for each
 * top (its first run and its second run). So one call ends at most 19 held tops: from 20 held
 * tops (52 queries) the call stops in its held loop, keeps the consent, and a retry goes on.
 * Measured again 2026-11-28 with the consent of U for D (review N6): the counts did not change.
 */
const MEASURED: [number, number][] = [
  [0, 11],
  [1, 14],
  [10, 32],
];

/** The most held subtrees that one revoke ends inside 50 queries: 12 + 2 * 19 = 50. */
const STOP_FREE_MOST = 19;

/**
 * For H held subtrees: the answer of the first call, the consent rows of C left, the live rows
 * of C for U left, the second call answered `{ ok: true }`, and the live rows left after it.
 * Measured on the binding 2026-11-28, with no refresh family (review R2-M1):
 * - H 20: the 51st query comes after the commit. The consent is gone, the call answers an
 *   error, and the second runs do not run.
 * - H 21: the consent stays, and each held row ended.
 * - H 22: the stop comes inside the transaction, and the undo also hits the limit. The consent
 *   is gone, and the call answers `rollback_failed`.
 * - H 30: the stop comes in the held loop. The consent stays, and 24 subtrees ended.
 * In each case the same call again answers `{ ok: true }`, and no live row of C for U stays.
 */
type Stopped = [number, string, number, number, boolean, number];
const MEASURED_STOPS: Stopped[] = [
  [20, "stopped", 0, 0, true, 0],
  [21, "stopped", 1, 0, true, 0],
  [22, "rollback_failed", 0, 0, true, 0],
  [30, "stopped", 1, 6, true, 0],
];

function engine(db: D1Database) {
  return createAuth({
    baseURL: BASE,
    secret: "0123456789abcdef0123456789abcdef",
    trustedOrigins: [],
    storage: createD1Adapter(db),
    clock: { now: () => NOW },
    limiter: { allow: async () => true },
    mail: { send: async () => {} },
    oauth: { resources: [`${BASE}/mcp`], scopes: { read: "Read" }, registration: { cimd: false } },
  });
}

/** User U, clients C and D as real rows, the consents of U for C and D, and `held` subtrees of C below roots of D. */
async function seed(held: number) {
  const store = createD1Adapter(env.DB);
  const client = async (name: string) => {
    const made = await engine(env.DB).api.oauth?.clients.create({
      name,
      authMethod: "none",
      redirectUris: ["https://client.example.com/cb"],
    });
    if (!made?.ok) throw new Error("the client create failed");
    return made.value.client.id;
  };
  const c = await client("Mail app");
  const d = await client("Files app");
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
    id: "consent-1",
    userId: "u1",
    clientId: c,
    scopes: ["read"],
    delegateAt: null,
    createdAt: NOW,
    updatedAt: NOW,
  });
  // Each root of D needs the consent of U for D (review N6). A held grant for C needs its
  // `delegate` scope with the date of the delegate text (`holderOf`, review R2-M2).
  await store.create("oauthConsent", {
    id: "consent-d",
    userId: "u1",
    clientId: d,
    scopes: ["read", "delegate"],
    delegateAt: NOW,
    createdAt: NOW,
    updatedAt: NOW,
  });
  const grant = (id: string, parent: string | null, clientId: string, children: number) =>
    store.create("agentGrant", {
      id,
      rootId: parent ?? id,
      parentId: parent,
      path: parent === null ? `${id}/` : `${parent}/${id}/`,
      depth: parent === null ? 1 : 2,
      userId: "u1",
      clientId,
      rootClientId: d,
      agentName: "sorter",
      purpose: "sort mail",
      scopes: ["read"],
      resource: `${BASE}/mcp`,
      expiresAt: new Date(NOW.getTime() + HOUR),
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
  // At most 20 children below each root of D, with true counters.
  for (let r = 0; r * 20 < held; r++) {
    const kids = Math.min(20, held - r * 20);
    await grant(`ag_D${r}`, null, d, kids);
    for (let i = 0; i < kids; i++)
      await grant(`ag_H${r}${String(i).padStart(2, "0")}`, `ag_D${r}`, c, 0);
  }
  return { c };
}

async function liveHeld(clientId: string): Promise<number> {
  const r = await env.DB.prepare(
    "SELECT count(*) AS n FROM ta_agent_grant WHERE client_id = ? AND ended_at IS NULL",
  )
    .bind(clientId)
    .first<{ n: number }>();
  return r?.n ?? 0;
}

/** The live grant rows of `clientId` for U. */
async function liveOfUser(clientId: string): Promise<number> {
  const r = await env.DB.prepare(
    "SELECT count(*) AS n FROM ta_agent_grant WHERE client_id = ? AND user_id = ? AND ended_at IS NULL",
  )
    .bind(clientId, "u1")
    .first<{ n: number }>();
  return r?.n ?? 0;
}

/** The consent rows of U for `clientId`. */
async function consentOf(clientId: string): Promise<number> {
  const r = await env.DB.prepare(
    "SELECT count(*) AS n FROM ta_oauth_consent WHERE client_id = ? AND user_id = ?",
  )
    .bind(clientId, "u1")
    .first<{ n: number }>();
  return r?.n ?? 0;
}

describe("a consent revoke with held subtrees on D1 (ruling F-R2)", () => {
  beforeEach(async () => {
    await env.DB.batch(Object.values(TABLES).map((t) => env.DB.prepare(`DELETE FROM ${t}`)));
  });

  it("pins the queries for 0, 1, and 10 held subtrees, each at or under 50, and ends each of them", async () => {
    const counts: [number, number][] = [];
    for (const held of [0, 1, 10]) {
      await env.DB.batch(Object.values(TABLES).map((t) => env.DB.prepare(`DELETE FROM ${t}`)));
      const { c } = await seed(held);
      const { db, count } = countingD1(env.DB, 50);
      const done = await engine(db).api.oauth?.revoke({ userId: "u1", clientId: c });
      expect(done?.ok).toBe(true);
      expect(await liveHeld(c)).toBe(0);
      counts.push([held, count.queries]);
    }
    for (const [, queries] of counts) expect(queries).toBeLessThanOrEqual(50);
    expect(counts).toEqual(MEASURED);
  });

  it("a revoke with more held subtrees than one call can end keeps the consent, and each retry ends more until one ends the rest", async () => {
    // 60 held tops: each call ends the tops that fit, both runs of each (review N3), and
    // stops in the loop. The consent stays until the call that ends the last tops.
    const { c } = await seed(60);
    const lefts: number[] = [];
    for (let call = 0; call < 5; call++) {
      const made = Promise.resolve(
        engine(countingD1(env.DB, 50).db).api.oauth?.revoke({ userId: "u1", clientId: c }),
      );
      const ok = await made.then(
        (r) => r?.ok === true,
        (e: unknown) => {
          expect(String(e)).toContain("Too many API requests");
          return false;
        },
      );
      lefts.push(await liveHeld(c));
      if (ok) break;
      const consent = await env.DB.prepare(
        "SELECT count(*) AS n FROM ta_oauth_consent WHERE client_id = ?",
      )
        .bind(c)
        .first<{ n: number }>();
      expect(consent?.n).toBe(1);
    }
    // Measured on the binding 2026-11-28: each stopped call ends 24 tops with both runs, and
    // the third call ends the last 12 and the consent.
    expect(lefts).toEqual([36, 12, 0]);
  });

  it("R2-M1: the most held subtrees that one call ends with no stop", async () => {
    const { c } = await seed(STOP_FREE_MOST);
    const { db, count } = countingD1(env.DB, 50);
    const done = await engine(db).api.oauth?.revoke({ userId: "u1", clientId: c });
    expect([done?.ok, count.queries, await liveOfUser(c)]).toEqual([true, 50, 0]);
  });

  it("R2-M1: what a call that D1 stops leaves, and what the same call again answers", async () => {
    const seen: Stopped[] = [];
    for (const held of [20, 21, 22, 30]) {
      await env.DB.batch(Object.values(TABLES).map((t) => env.DB.prepare(`DELETE FROM ${t}`)));
      const { c } = await seed(held);
      const first = await Promise.resolve(
        engine(countingD1(env.DB, 50).db).api.oauth?.revoke({ userId: "u1", clientId: c }),
      ).then(
        (r) => (r?.ok === true ? "ok" : "refused"),
        (e: unknown) =>
          String(e).includes("Too many API requests")
            ? "stopped"
            : String(e).includes("rollback_failed")
              ? "rollback_failed"
              : String(e),
      );
      const consent = await consentOf(c);
      const live = await liveOfUser(c);
      const again = await engine(countingD1(env.DB, 50).db).api.oauth?.revoke({
        userId: "u1",
        clientId: c,
      });
      seen.push([held, first, consent, live, again?.ok === true, await liveOfUser(c)]);
    }
    expect(seen).toEqual(MEASURED_STOPS);
  });
});

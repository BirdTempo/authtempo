import { describe, expect, it } from "vitest";
import { listReceipts } from "../src/engine/agent-receipt-list.js";
import { insertReceipt } from "../src/engine/agent-receipts.js";
import { issuerOf, publicKeySet, verifyLocal } from "../src/engine/jwt.js";
import { sweepAgentGrants } from "../src/engine/sweep.js";
import { RECEIPT_HEAD_TYP, receiptRowsHash } from "../src/primitives/canonical-json.js";
import { decodeJws } from "../src/primitives/jwk.js";
import type { ModelName } from "../src/schema.js";
import { meterOf } from "../src/storage/meter.js";
import type { FindManyOptions, Where } from "../src/storage/port.js";
import { pageWorld } from "./agent-receipt-page-world.js";
import { ALLOW_WRITE, grantRow, layered, logged, receiptsOf } from "./agent-receipts-world.js";
import { makeAuth } from "./helpers.js";

// Plan 14b Task 8: the receipt read by pages with a signed head (rulings C4, C17, P-R13).
// User U has grant G with 150 receipts; user V has grant H with 3 receipts.

/** The keys of `AgentReceiptJson`, sorted: the keys of a row, no `userId`, no `updatedAt`. */
const ROW_KEYS = [
  "actors",
  "approvalId",
  "clientId",
  "createdAt",
  "decision",
  "detailsHash",
  "effect",
  "grantId",
  "id",
  "reason",
  "rootId",
  "seq",
  "source",
  "summary",
  "tool",
  "units",
];

/** The page of `listReceipts`, or a throw for a failed result. */
async function page(
  w: Awaited<ReturnType<typeof pageWorld>>,
  input: { userId: string; grantId: string; after?: string },
) {
  const r = await listReceipts(w.h.config, input);
  if (!r.ok) throw new Error(`listReceipts failed: ${r.code}`);
  return r.value;
}

/** A config over the store of `w` whose port calls go to `calls`. The signing key exists first. */
async function countedConfig(w: Awaited<ReturnType<typeof pageWorld>>, calls: string[]) {
  await publicKeySet(w.h.config);
  const { config } = makeAuth({ storage: logged(w.h.storage, calls), clock: w.h.clock });
  return config;
}

describe("listReceipts (plan 14b Task 8)", () => {
  it("last page: after=100 answers 50 rows, seq 101 to 150, and next null", async () => {
    const w = await pageWorld();
    const p = await page(w, { userId: w.u.user.id, grantId: w.g.id, after: "100" });
    expect(p.receipts.map((r) => r.seq)).toEqual(Array.from({ length: 50 }, (_, i) => 101 + i));
    expect(p.next).toBeNull();
    expect(p.head).not.toBeNull();
  });

  it("exactly one page: after=50 answers 100 rows, seq 51 to 150, and next null", async () => {
    const w = await pageWorld();
    const p = await page(w, { userId: w.u.user.id, grantId: w.g.id, after: "50" });
    expect(p.receipts.map((r) => r.seq)).toEqual(Array.from({ length: 100 }, (_, i) => 51 + i));
    expect(p.next).toBeNull();
    expect(p.head).not.toBeNull();
  });

  it("past the end: after=150 and after=9999 answer 0 rows, next null, head null", async () => {
    const w = await pageWorld();
    for (const after of ["150", "9999"])
      expect(await page(w, { userId: w.u.user.id, grantId: w.g.id, after })).toEqual({
        receipts: [],
        next: null,
        head: null,
      });
  });

  it("head claims: typ, gid G, first 1, seq 100, rows of the 100 rows, iss, iat now", async () => {
    const w = await pageWorld();
    const p = await page(w, { userId: w.u.user.id, grantId: w.g.id });
    const d = decodeJws(p.head ?? "");
    expect(d?.header.typ).toBe(RECEIPT_HEAD_TYP);
    expect(d?.header.typ).toBe("agent-receipts+jwt");
    expect(d?.payload).toEqual({
      iss: issuerOf(w.h.config),
      iat: Math.floor(w.h.clock.now().getTime() / 1000),
      gid: w.g.id,
      first: 1,
      seq: 100,
      rows: await receiptRowsHash(p.receipts),
    });
    expect(d?.payload.iss).toBe("https://api.example.com/auth");
  });

  it("head verifies: verifyLocal takes the head under the JWKS key of its kid", async () => {
    const w = await pageWorld();
    const p = await page(w, { userId: w.u.user.id, grantId: w.g.id });
    const verified = await verifyLocal(w.h.config, p.head ?? "");
    expect(verified).not.toBeNull();
    const kids = (await publicKeySet(w.h.config)).keys.map((k) => k.kid);
    expect(kids).toContain(verified?.header.kid);
  });

  it("empty head: after=150 answers head null and signs nothing (no read of a key)", async () => {
    const w = await pageWorld();
    const calls: string[] = [];
    const config = await countedConfig(w, calls);
    const r = await listReceipts(config, { userId: w.u.user.id, grantId: w.g.id, after: "150" });
    expect(r.ok && r.value.head).toBeNull();
    expect(calls).toEqual(["findMany:agentReceipt"]);
  });

  it("row form: the keys of AgentReceiptJson, createdAt an ISO text, actors an array", async () => {
    const w = await pageWorld();
    const p = await page(w, { userId: w.v.user.id, grantId: w.hGrant.id });
    const [stored] = await receiptsOf({ mem: w.h.storage }, w.hGrant.id);
    const [row] = p.receipts;
    expect(Object.keys(row ?? {}).sort()).toEqual(ROW_KEYS);
    expect(row?.createdAt).toBe(stored?.createdAt.toISOString());
    expect(row?.actors).toEqual(["sorter"]);
    expect(row).toEqual({
      id: stored?.id,
      grantId: w.hGrant.id,
      seq: 1,
      rootId: w.hGrant.id,
      clientId: "c_app",
      actors: ["sorter"],
      tool: "fetch",
      effect: "read",
      source: "untrusted",
      units: 0,
      detailsHash: null,
      summary: null,
      decision: "allow",
      reason: null,
      approvalId: null,
      createdAt: stored?.createdAt.toISOString(),
    });
  });

  it("cross tenant: V asks for G and gets 0 rows, next null, head null", async () => {
    const w = await pageWorld();
    expect(await page(w, { userId: w.v.user.id, grantId: w.g.id })).toEqual({
      receipts: [],
      next: null,
      head: null,
    });
  });

  it("cross tenant cost (C34): a grant of another user with 150 receipts reads at most 101 rows", async () => {
    const w = await pageWorld();
    const terms: string[] = [];
    const counts: number[] = [];
    const storage = layered(w.h.storage, (s) => ({
      async findMany<M extends ModelName>(
        model: M,
        where: Where<M>[],
        options?: FindManyOptions<M>,
      ) {
        const rows = await s.findMany(model, where, options);
        if (model === "agentReceipt") {
          terms.push(...where.map((t) => t.field));
          counts.push(rows.length);
        }
        return rows;
      },
    }));
    const { config } = makeAuth({ storage, clock: w.h.clock });
    const r = await listReceipts(config, { userId: w.v.user.id, grantId: w.g.id });
    expect(r).toEqual({ ok: true, value: { receipts: [], next: null, head: null } });
    // No `userId` term: no index holds it, so a term would scan each row of the grant.
    expect(terms.sort()).toEqual(["grantId", "seq"]);
    expect(counts).toHaveLength(1);
    expect(counts[0]).toBeLessThanOrEqual(101);
  });

  it("row guard (C34): a row of another userId in the grant never answers", async () => {
    const w = await pageWorld();
    // Each receipt of a grant holds one userId, so no write of the product makes this state.
    // Only a storage fault does. The test writes it by hand: V's row 151 under grant G.
    const gRow = await grantRow({ mem: w.h.storage }, w.g.id);
    if (gRow === null) throw new Error("the grant row is gone");
    const now = w.h.clock.now();
    await insertReceipt(
      w.h.storage,
      { ...gRow, userId: w.v.user.id },
      151,
      ["x"],
      ALLOW_WRITE,
      now,
    );
    const u = w.u.user.id;
    // The first row of the page has another userId: the empty page, with no head.
    expect(await page(w, { userId: u, grantId: w.g.id, after: "150" })).toEqual({
      receipts: [],
      next: null,
      head: null,
    });
    // A row of another userId inside the page is left out, and the head covers the rest.
    const p = await page(w, { userId: u, grantId: w.g.id, after: "148" });
    expect(p.receipts.map((r) => r.seq)).toEqual([149, 150]);
    expect(p.next).toBeNull();
    expect(decodeJws(p.head ?? "")?.payload.rows).toBe(await receiptRowsHash(p.receipts));
    // V reads the same grant: the first row after 148 is a row of U, so V gets the empty page.
    const v = await page(w, { userId: w.v.user.id, grantId: w.g.id, after: "148" });
    expect(v.receipts).toEqual([]);
  });

  it("outlives grant: the sweep of old grants deletes G's row, and the 150 rows still come (C4)", async () => {
    const w = await pageWorld();
    w.h.clock.advance(31 * 24 * 60 * 60 * 1000);
    const swept = await sweepAgentGrants(w.h.storage, w.h.clock.now(), meterOf(w.h.storage, 0));
    expect(swept.deleted).toBe(2);
    expect(await grantRow({ mem: w.h.storage }, w.g.id)).toBeNull();
    const first = await page(w, { userId: w.u.user.id, grantId: w.g.id });
    const last = await page(w, { userId: w.u.user.id, grantId: w.g.id, after: first.next ?? "" });
    expect([...first.receipts, ...last.receipts].map((r) => r.seq)).toEqual(
      Array.from({ length: 150 }, (_, i) => 1 + i),
    );
  });

  it("api: receipts({ userId: U, grantId: G, after: '100' }) answers the rows of the last page", async () => {
    const w = await pageWorld();
    const r = await w.h.auth.api.oauth?.receipts?.({
      userId: w.u.user.id,
      grantId: w.g.id,
      after: "100",
    });
    expect(r?.ok).toBe(true);
    if (!r?.ok) return;
    expect(r.value.receipts.map((x) => x.seq)).toEqual(
      Array.from({ length: 50 }, (_, i) => 101 + i),
    );
    expect(r.value.next).toBeNull();
    expect(typeof r.value.head).toBe("string");
  });

  it("one read: the first page reads agentReceipt one time, agentGrant never, and the key", async () => {
    const w = await pageWorld();
    const calls: string[] = [];
    const config = await countedConfig(w, calls);
    const r = await listReceipts(config, { userId: w.u.user.id, grantId: w.g.id });
    expect(r.ok && r.value.receipts.length).toBe(100);
    expect(calls.filter((c) => c.endsWith(":agentReceipt"))).toEqual(["findMany:agentReceipt"]);
    expect(calls.filter((c) => c.endsWith(":agentGrant"))).toEqual([]);
    // Each other call is the key read of `signToken`.
    expect(calls.filter((c) => !c.endsWith(":agentReceipt") && !c.endsWith(":jwk"))).toEqual([]);
  });

  it("forms: a wrong grantId, after, or userId answers invalid_body with no read", async () => {
    const w = await pageWorld();
    const calls: string[] = [];
    const config = await countedConfig(w, calls);
    const userId = w.u.user.id;
    const inputs = [
      { userId, grantId: "x" },
      { userId, grantId: `${w.g.id}x` },
      ...["-1", "1.5", "01", "abc", "", " 1"].map((after) => ({ userId, grantId: w.g.id, after })),
      { userId: 7 as unknown as string, grantId: w.g.id },
      { userId, grantId: w.g.id, after: 100 as unknown as string },
    ];
    for (const input of inputs)
      expect(await listReceipts(config, input)).toEqual({
        ok: false,
        code: "invalid_body",
        status: 400,
      });
    expect(calls).toEqual([]);
  });

  it("an after above the largest integer of a seq column reads past it, with no wider bind", async () => {
    const w = await pageWorld();
    const seen: unknown[] = [];
    const storage = layered(w.h.storage, (s) => ({
      findMany<M extends ModelName>(model: M, where: Where<M>[], options?: FindManyOptions<M>) {
        seen.push(...where.filter((t) => t.field === "seq").map((t) => t.value));
        return s.findMany(model, where, options);
      },
    }));
    const { config } = makeAuth({ storage, clock: w.h.clock });
    const r = await listReceipts(config, {
      userId: w.u.user.id,
      grantId: w.g.id,
      after: "9999999999",
    });
    expect(r).toEqual({ ok: true, value: { receipts: [], next: null, head: null } });
    expect(seen).toEqual([2147483647]);
  });
});

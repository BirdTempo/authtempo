import { describe, expect, it } from "vitest";
import { appendReceipt } from "../src/engine/agent-receipts.js";
import { IMPERSONATION_ALLOWED } from "../src/http/impersonation-rules.js";
import { type PageJson, type PageWorld, pageWorld } from "./agent-receipt-page-world.js";
import { grantRow } from "./agent-receipts-world.js";
import { get } from "./helpers.js";

// Plan 14b Task 8: GET /oauth/grants/receipts (rulings C4, C17, P-R13). User U has
// grant G with 150 receipts; user V has grant H with 3 receipts.

const PATH = "/auth/oauth/grants/receipts";

/** The route with the query `query` and the cookie `cookie`, or with no cookie. */
function read(w: PageWorld, query: string, cookie?: string) {
  return w.h.auth.handle(get(`${PATH}${query}`, cookie === undefined ? {} : { cookie }));
}

describe("GET /oauth/grants/receipts (plan 14b Task 8)", () => {
  it("first page: 200, 100 rows of seq 1 to 100 in order, next '100', no userId key", async () => {
    const w = await pageWorld();
    const res = await read(w, `?grantId=${w.g.id}`, w.u.cookie);
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    const body = (await res.json()) as PageJson;
    expect(body.receipts.map((r) => r.seq)).toEqual(Array.from({ length: 100 }, (_, i) => 1 + i));
    expect(body.next).toBe("100");
    expect(typeof body.head).toBe("string");
    expect(body.receipts.filter((r) => "userId" in r)).toEqual([]);
  });

  it("last page: after=100 answers 50 rows, seq 101 to 150, next null", async () => {
    const w = await pageWorld();
    const res = await read(w, `?grantId=${w.g.id}&after=100`, w.u.cookie);
    const body = (await res.json()) as PageJson;
    expect(body.receipts.map((r) => r.seq)).toEqual(Array.from({ length: 50 }, (_, i) => 101 + i));
    expect(body.next).toBeNull();
  });

  it("cross tenant: V's session with grantId=G answers 200, 0 rows, next null, head null", async () => {
    const w = await pageWorld();
    const res = await read(w, `?grantId=${w.g.id}`, w.v.cookie);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ receipts: [], next: null, head: null });
  });

  it("cross tenant: a grant of another user, an unknown grant, and an own grant past its end answer alike", async () => {
    const w = await pageWorld();
    const unknown = `ag_${"0".repeat(26)}`;
    const answers = [
      await read(w, `?grantId=${w.g.id}`, w.v.cookie),
      await read(w, `?grantId=${unknown}`, w.v.cookie),
      await read(w, `?grantId=${w.g.id}&after=150`, w.u.cookie),
    ];
    const seen = await Promise.all(
      answers.map(async (res) => ({
        status: res.status,
        // The trace id is random for each request, so it is the one header that differs.
        headers: [...res.headers]
          .filter(([name]) => name !== "x-authtempo-trace")
          .sort(([a], [b]) => a.localeCompare(b)),
        body: await res.text(),
      })),
    );
    expect(seen[0]?.status).toBe(200);
    expect(seen[0]?.body).toBe(JSON.stringify({ receipts: [], next: null, head: null }));
    expect(seen[1]).toEqual(seen[0]);
    expect(seen[2]).toEqual(seen[0]);
  });

  it("trip receipt: a credential trip answers effect null and source null", async () => {
    const w = await pageWorld();
    const row = await grantRow({ mem: w.h.storage }, w.hGrant.id);
    if (row === null) throw new Error("the grant row is gone");
    // The draft of a credential trip: no effect and no source (agent-trip.ts).
    const got = await appendReceipt(w.h.config, row, {
      tool: "canary",
      effect: null,
      source: null,
      units: 0,
      detailsHash: null,
      summary: null,
      decision: "trip",
      reason: "end",
      approvalId: null,
    });
    expect(got).toBe("written");
    const res = await read(w, `?grantId=${w.hGrant.id}&after=3`, w.v.cookie);
    const body = (await res.json()) as PageJson;
    expect(body.receipts).toMatchObject([{ seq: 4, tool: "canary", effect: null, source: null }]);
  });

  it("forms: grantId=x, no grantId, after=-1, 1.5, 01, abc answer 400 invalid_body each", async () => {
    const w = await pageWorld();
    const g = w.g.id;
    const queries = [
      "?grantId=x",
      "",
      "?after=1",
      ...["-1", "1.5", "01", "abc", ""].map((after) => `?grantId=${g}&after=${after}`),
      // A repeated key is no value: the route refuses it.
      `?grantId=${g}&grantId=${g}`,
      `?grantId=${g}&after=1&after=2`,
    ];
    for (const query of queries) {
      const res = await read(w, query, w.u.cookie);
      expect([query, res.status, await res.json()]).toEqual([
        query,
        400,
        { error: "invalid_body" },
      ]);
    }
  });

  it("no session: the route answers 401 unauthorized", async () => {
    const w = await pageWorld();
    const res = await read(w, `?grantId=${w.g.id}`);
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ error: "unauthorized" });
  });

  it("off: with receipts false the route answers 404 not_found and the api is undefined", async () => {
    const w = await pageWorld({ agents: { receipts: false } });
    const res = await read(w, `?grantId=${w.g.id}`, w.u.cookie);
    expect(res.status).toBe(404);
    expect(((await res.json()) as { error: string }).error).toBe("not_found");
    expect(w.h.auth.api.oauth).toBeDefined();
    expect(w.h.auth.api.oauth?.receipts).toBeUndefined();
    const off = await pageWorld({ agents: false });
    expect(off.h.auth.api.oauth?.receipts).toBeUndefined();
    const offRes = await read(off, `?grantId=${off.g.id}`, off.u.cookie);
    expect(offRes.status).toBe(404);
    expect(((await offRes.json()) as { error: string }).error).toBe("not_found");
  });

  it("impersonation: the route key is in IMPERSONATION_ALLOWED with the reason READ", () => {
    expect(IMPERSONATION_ALLOWED["GET /oauth/grants/receipts"]).toBe(
      "It reads what the user sees.",
    );
  });
});

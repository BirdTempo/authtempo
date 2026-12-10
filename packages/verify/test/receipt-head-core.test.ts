import type { ReceiptPage } from "@authtempo/core";
import { describe, expect, it } from "vitest";
// Core's own receipt write from its source: the use check of Task 5 does not write receipts yet,
// so `appendReceipt` of Task 4 makes the rows, as in core's receipt tests.
import { resolveConfig } from "../../core/src/config.js";
import { appendReceipt } from "../../core/src/engine/agent-receipts.js";
import { createVerifier } from "../src/index.js";
import {
  agentToken,
  BASE,
  ISSUER,
  MCP,
  makeServer,
  SECRET,
  type Server,
  signedIn,
} from "./harness.js";

/**
 * Plan 14b Task 8 against Task 10: a page of the receipt read of a real core
 * instance, with its signed head, passes `checkReceiptHead` of the verifier
 * with the key set of that instance. So core and `@authtempo/verify` agree
 * on the row form, the claims, and the rows hash.
 */

/** Writes `count` receipts of the grant `grantId` through core's receipt write. */
async function receipts(server: Server, grantId: string, count: number) {
  const config = resolveConfig({
    baseURL: BASE,
    secret: SECRET,
    trustedOrigins: [],
    storage: server.storage,
    mail: { send: async () => {} },
    clock: server.clock,
  });
  for (let n = 1; n <= count; n++) {
    server.clock.advance(1000);
    const row = await server.storage.findOne("agentGrant", [
      { field: "id", op: "eq", value: grantId },
    ]);
    if (row === null) throw new Error("no grant row");
    const got = await appendReceipt(config, row, {
      tool: n % 2 === 0 ? "save" : "fetch",
      effect: n % 2 === 0 ? "write" : "read",
      source: "trusted",
      units: n % 2 === 0 ? 1 : 0,
      detailsHash: null,
      summary: n % 2 === 0 ? `save ${n}` : null,
      decision: n % 2 === 0 ? "allow" : "deny",
      reason: n % 2 === 0 ? null : "budget_exhausted",
      approvalId: null,
    });
    if (got !== "written") throw new Error(`receipt ${n} answered ${got}`);
  }
}

describe("a receipt page of core passes checkReceiptHead (plan 14b Tasks 8 and 10)", () => {
  it("reads a page through GET /oauth/grants/receipts and the verifier answers ok", async () => {
    const server = makeServer();
    const s = await signedIn(server);
    const { grantId } = await agentToken(server, s.cookie);
    await receipts(server, grantId, 3);
    const res = await server.fetch(`${ISSUER}/oauth/grants/receipts?grantId=${grantId}`, {
      headers: { cookie: s.cookie },
    });
    expect(res.status).toBe(200);
    const page = (await res.json()) as ReceiptPage;
    expect(page.receipts.map((r) => r.seq)).toEqual([1, 2, 3]);
    expect(page.receipts[0]?.actors).toEqual(["sorter"]);
    const verifier = createVerifier({
      issuer: ISSUER,
      resources: [MCP],
      accept: ["oauth"],
      fetch: server.fetch,
      clock: server.clock,
    });
    expect(
      await verifier.checkReceiptHead({ head: page.head ?? "", receipts: page.receipts }),
    ).toEqual({ ok: true, grantId, first: 1, last: 3 });
  });
});

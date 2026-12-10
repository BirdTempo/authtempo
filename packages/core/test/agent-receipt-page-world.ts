import type { AuthConfig } from "../src/config.js";
import { appendReceipt, type ReceiptDraft } from "../src/engine/agent-receipts.js";
import { detailsHashOf } from "../src/primitives/canonical-json.js";
import { grantRow, seedRoot } from "./agent-receipts-world.js";
import { oauthHandle, signedIn } from "./oauth-helpers.js";

/**
 * The world of the receipt read of plan 14b Task 8. User U has grant G with
 * 150 receipts (seq 1 to 150), and user V has grant H with 3 receipts. Each
 * receipt comes from `appendReceipt` of Task 4, the write of the product.
 * The drafts change by number, so the rows of a page differ.
 */

/** The draft of receipt `n`: an allowed write with a summary and details, a read, or a deny. */
async function draftOf(n: number): Promise<ReceiptDraft> {
  if (n % 3 === 0)
    return {
      tool: "save",
      effect: "write",
      source: "trusted",
      units: 1,
      detailsHash: await detailsHashOf({ path: `/notes/${n}` }),
      summary: `save note ${n}`,
      decision: "allow",
      reason: null,
      approvalId: null,
    };
  if (n % 3 === 1)
    return {
      tool: "fetch",
      effect: "read",
      source: "untrusted",
      units: 0,
      detailsHash: null,
      summary: null,
      decision: "allow",
      reason: null,
      approvalId: null,
    };
  return {
    tool: "save",
    effect: "write",
    source: "trusted",
    units: 0,
    detailsHash: null,
    summary: null,
    decision: "deny",
    reason: "budget_exhausted",
    approvalId: null,
  };
}

/** Writes `count` receipts of the grant `id`, one second apart. */
async function receiptsFor(h: ReturnType<typeof oauthHandle>, id: string, count: number) {
  const w = { mem: h.storage };
  for (let n = 1; n <= count; n++) {
    h.clock.advance(1000);
    const row = await grantRow(w, id);
    if (row === null) throw new Error("the grant row is gone");
    const got = await appendReceipt(h.config, row, await draftOf(n));
    if (got !== "written") throw new Error(`receipt ${n} answered ${got}`);
  }
}

/** The world: U with G and 150 receipts, V with H and 3 receipts. */
export async function pageWorld(extra: Partial<AuthConfig> = {}) {
  const h = oauthHandle(extra);
  const u = await signedIn(h, "ada@example.com");
  const v = await signedIn(h, "bob@example.com");
  const w = { mem: h.storage, clock: h.clock };
  const g = await seedRoot(w, { userId: u.user.id });
  const hGrant = await seedRoot(w, { userId: v.user.id, agentName: "sorter" });
  await receiptsFor(h, g.id, 150);
  await receiptsFor(h, hGrant.id, 3);
  return { h, u, v, g, hGrant };
}
export type PageWorld = Awaited<ReturnType<typeof pageWorld>>;

/** The answer of the receipt read in JSON. */
export interface PageJson {
  receipts: Record<string, unknown>[];
  next: string | null;
  head: string | null;
}

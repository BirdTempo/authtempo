import { describe, expect, it } from "vitest";
import type { AuthConfig } from "../src/config.js";
import { RECEIPT_TRIES } from "../src/engine/agent-budget.js";
import { AGENT_DENY_RECEIPTS, insertReceipt } from "../src/engine/agent-receipts.js";
import type { UseInput } from "../src/engine/agent-use.js";
import type { Caller } from "../src/engine/tokens.js";
import { detailsHashOf } from "../src/primitives/canonical-json.js";
import { randomBase64Url } from "../src/primitives/crypto.js";
import { decodeJws } from "../src/primitives/jwk.js";
import { RIVAL_DENY } from "./agent-receipts-world.js";
import {
  answerOf,
  apiUse,
  callerOf,
  callsOf,
  delegated,
  ended,
  gidOf,
  grantOf,
  grantWorld,
  receiptsOf,
  useEvents,
  usePost,
  type World,
} from "./agent-use-world.js";
import { recordCredential } from "./helpers.js";

/**
 * The receipts of the use check (plan 14b Task 5, spec 6.9, rulings C5, C6,
 * C7, C20, C28, and P-R15). G is a clean root grant with no budget. B has
 * `unitsLeft` 10. Receipts have the default `record: "writes"`. I is the
 * resource server of the world.
 */

const ALLOW = { ok: true, value: { decision: "allow" } };
const deny = (reason: string) => ({ ok: true, value: { decision: "deny", reason } });

/** The events of the world with the name `name`. */
const named = async (h: World, name: string) => (await h.events()).filter((e) => e.name === name);

/** Taints the grant of `token` by a real use: an untrusted read of 0 units. */
async function taint(h: World, token: string) {
  const r = await apiUse(h, await callerOf(h, token), {
    tool: "fetch",
    source: "untrusted",
    units: 0,
  });
  expect(r).toEqual(ALLOW);
}

/** G tainted, then `n` denied writes in one window. */
async function deniedWrites(n: number, extra: Partial<AuthConfig> = {}) {
  const w = await grantWorld(null, extra);
  await taint(w.h, w.t.access_token);
  const caller = await callerOf(w.h, w.t.access_token);
  const answers = [];
  for (let i = 0; i < n; i++)
    answers.push(await apiUse(w.h, caller, { tool: "save", effect: "write" }));
  return { ...w, caller, answers };
}

describe("the receipts of the use check (plan 14b Task 5)", () => {
  it("write recorded: a write on G allows and takes seq 1, with the receipt of the use", async () => {
    const { h, t, gid } = await grantWorld(null);
    const caller = await callerOf(h, t.access_token);
    const r = await apiUse(h, caller, {
      tool: "save",
      effect: "write",
      summary: "save a.txt",
      details: { path: "a.txt" },
    });
    expect(r).toEqual(ALLOW);
    expect((await grantOf(h, gid)).seq).toBe(1);
    const hash = await detailsHashOf({ path: "a.txt" });
    expect(hash).toMatch(/^[0-9a-f]{64}$/);
    expect(await receiptsOf(h, gid)).toMatchObject([
      {
        grantId: gid,
        seq: 1,
        decision: "allow",
        reason: null,
        tool: "save",
        effect: "write",
        source: "trusted",
        units: 1,
        summary: "save a.txt",
        detailsHash: hash,
        actors: ["sorter"],
        approvalId: null,
      },
    ]);
  });

  it("read not recorded: a read under writes allows with no receipt, no update, and the call count of plan 14a", async () => {
    const { h, t, gid } = await grantWorld(null);
    const caller = await callerOf(h, t.access_token);
    const r = await callsOf(h, () => apiUse(h, caller));
    expect(r.value).toEqual(ALLOW);
    expect(r.calls).toEqual(["findOne:agentGrant", "findOne:user"]);
    expect(await receiptsOf(h, gid)).toEqual([]);
  });

  it("read recorded: a read under all allows with the receipt seq 1", async () => {
    const { h, t, gid } = await grantWorld(null, { agents: { receipts: { record: "all" } } });
    expect(await apiUse(h, await callerOf(h, t.access_token))).toEqual(ALLOW);
    expect(await receiptsOf(h, gid)).toMatchObject([
      { seq: 1, decision: "allow", effect: "read", units: 1 },
    ]);
  });

  it("receipts off: a write on G allows with no receipt, seq 0, and the call count of plan 14a", async () => {
    const { h, t, gid } = await grantWorld(null, { agents: { receipts: false } });
    const caller = await callerOf(h, t.access_token);
    const r = await callsOf(h, () => apiUse(h, caller, { tool: "save", effect: "write" }));
    expect(r.value).toEqual(ALLOW);
    expect(r.calls).toEqual(["findOne:agentGrant", "findOne:user"]);
    expect((await grantOf(h, gid)).seq).toBe(0);
    expect(await receiptsOf(h, gid)).toEqual([]);
  });

  it("exhausted: a write on B with 0 left denies budget_exhausted with a receipt of 0 units", async () => {
    const { h, t, gid } = await grantWorld({ units: 10 });
    const caller = await callerOf(h, t.access_token);
    expect(await apiUse(h, caller, { units: 10 })).toEqual(ALLOW);
    expect(await apiUse(h, caller, { tool: "save", effect: "write" })).toEqual(
      deny("budget_exhausted"),
    );
    expect(await receiptsOf(h, gid)).toMatchObject([
      { seq: 1, decision: "deny", reason: "budget_exhausted", units: 0 },
    ]);
    expect((await grantOf(h, gid)).unitsLeft).toBe(0);
  });

  it("busy (R22): a recorded write that loses each try denies rate_limited with no receipt", async () => {
    const { h, t, gid } = await grantWorld({ units: 100 });
    const caller = await callerOf(h, t.access_token);
    // A rival read of one unit lands before each update of the grant, so each try loses.
    h.meter.before = async (call) => {
      if (call !== "update:agentGrant") return;
      const row = await grantOf(h, gid);
      await h.storage.update("agentGrant", [{ field: "id", op: "eq", value: gid }], {
        unitsLeft: (row.unitsLeft ?? 0) - 1,
      });
    };
    expect(await apiUse(h, caller, { tool: "save", effect: "write" })).toEqual(
      deny("rate_limited"),
    );
    h.meter.before = undefined;
    const row = await grantOf(h, gid);
    // A write with a receipt has RECEIPT_TRIES tries (ruling C23): 11 rival reads.
    expect([row.unitsLeft, row.seq]).toEqual([100 - RECEIPT_TRIES, 0]);
    expect(RECEIPT_TRIES).toBe(11);
    expect(await receiptsOf(h, gid)).toEqual([]);
    // Ruling C33: the receipt of the allow was lost by contention, so one fault event names it.
    expect(await named(h, "agents.receipt_failed")).toMatchObject([
      { rowId: gid, errorName: "ReceiptBusyError" },
    ]);
  });

  it("a recorded spend whose receipt insert throws: one agents.receipt_failed, then the call rejects", async () => {
    const { h, t, gid } = await grantWorld(null);
    const caller = await callerOf(h, t.access_token);
    h.meter.before = async (call) => {
      if (call === "create:agentReceipt") throw new Error("insert fault");
    };
    await expect(apiUse(h, caller, { tool: "save", effect: "write" })).rejects.toThrow(
      "insert fault",
    );
    h.meter.before = undefined;
    expect(await named(h, "agents.receipt_failed")).toMatchObject([
      { rowId: gid, errorName: "Error" },
    ]);
    // The transaction undid the number.
    expect((await grantOf(h, gid)).seq).toBe(0);
    expect(useEvents(await h.events())).toEqual([]);
  });

  it("a deny receipt that loses each number try: deny, no receipt, and one agents.receipt_failed", async () => {
    const { h, t, gid } = await grantWorld(null);
    await taint(h, t.access_token);
    const caller = await callerOf(h, t.access_token);
    // A rival receipt takes the number before each update of the append.
    h.meter.before = async (call) => {
      if (call !== "update:agentGrant") return;
      const row = await grantOf(h, gid);
      await h.storage.update("agentGrant", [{ field: "id", op: "eq", value: gid }], {
        seq: row.seq + 1,
      });
      await insertReceipt(h.storage, row, row.seq + 1, ["rival"], RIVAL_DENY, h.clock.now());
    };
    expect(await apiUse(h, caller, { tool: "save", effect: "write" })).toEqual(
      deny("grant_tainted"),
    );
    h.meter.before = undefined;
    expect((await receiptsOf(h, gid)).map((r) => r.tool)).toEqual(
      Array.from({ length: RECEIPT_TRIES }, () => "rival"),
    );
    expect(await named(h, "agents.receipt_failed")).toMatchObject([
      { rowId: gid, errorName: "ReceiptBusyError" },
    ]);
  });

  it("a deny receipt whose insert throws: the deny stands, and one agents.receipt_failed", async () => {
    const { h, t, gid } = await grantWorld(null);
    await taint(h, t.access_token);
    const caller = await callerOf(h, t.access_token);
    h.meter.before = async (call) => {
      if (call === "create:agentReceipt") throw new Error("insert fault");
    };
    expect(await apiUse(h, caller, { tool: "save", effect: "write" })).toEqual(
      deny("grant_tainted"),
    );
    h.meter.before = undefined;
    expect(await receiptsOf(h, gid)).toEqual([]);
    expect((await grantOf(h, gid)).seq).toBe(0);
    expect(await named(h, "agents.receipt_failed")).toMatchObject([
      { rowId: gid, errorName: "Error" },
    ]);
  });

  // M4 of the review: the call list of each deny with a receipt, and of a deny past the cap.
  it("the calls of each deny with a receipt, and of a deny past the cap (C20)", async () => {
    const append = [
      "limit:agents-deny:grant",
      "transaction",
      "update:agentGrant",
      "create:agentReceipt",
    ];
    // The in-process base: the grant and the user of the caller. G is a root: no actorsOf read.
    const base = ["findOne:agentGrant", "findOne:user"];
    const calls = async (
      w: Awaited<ReturnType<typeof grantWorld>>,
      input: Partial<Record<keyof UseInput, unknown>>,
      before?: Caller,
    ) => {
      const caller = before ?? (await callerOf(w.h, w.t.access_token));
      w.h.meter.limits = true;
      const r = await callsOf(w.h, () => apiUse(w.h, caller, input));
      w.h.meter.limits = false;
      return [r.value, r.calls];
    };
    // auth.caller refuses an ended grant, so the caller comes from before the end.
    const ended_ = await grantWorld(null);
    const early = await callerOf(ended_.h, ended_.t.access_token);
    await ended(ended_.h, ended_.gid);
    expect(await calls(ended_, {}, early)).toEqual([deny("grant_ended"), [...base, ...append]]);
    const tainted = await grantWorld(null);
    await taint(tainted.h, tainted.t.access_token);
    expect(await calls(tainted, { effect: "write" })).toEqual([
      deny("grant_tainted"),
      [...base, ...append],
    ]);
    const off = await grantWorld(null, { agents: { canary: false } });
    expect(await calls(off, { canary: true })).toEqual([deny("canary"), [...base, ...append]]);
    // budget_exhausted at the first check of the spend: no spend call, then the append.
    const empty = await grantWorld({ units: 1 });
    await apiUse(empty.h, await callerOf(empty.h, empty.t.access_token));
    expect(await calls(empty, { effect: "write" })).toEqual([
      deny("budget_exhausted"),
      [...base, ...append],
    ]);
    // Past the cap: the limiter only.
    const capped = await deniedWrites(60);
    expect(await calls(capped, { effect: "write" })).toEqual([
      deny("grant_tainted"),
      [...base, "limit:agents-deny:grant"],
    ]);
  });

  // C5: an unknown token names no grant, so it takes no number. The use route looks a value
  // that no key verifies, and a tk_ value, up as a canary first (plan 14b Task 6, C36): a value
  // that is no canary still writes nothing.
  it("unknown token: x, an unknown tk_ value, and a JWS that no key verifies deny invalid_token and write no receipt", async () => {
    const { h, rs, t, gid } = await grantWorld(null);
    const [head, body, sig] = t.access_token.split(".");
    const bytes = decodeJws(t.access_token)?.signature.length;
    if (!head || !body || !sig || bytes === undefined) throw new Error("no JWS");
    const unsigned = recordCredential(`${head}.${body}.${randomBase64Url(bytes)}`);
    const tk = recordCredential(`tk_${randomBase64Url(32)}`);
    for (const token of ["x", tk, unsigned]) {
      const r = await answerOf(
        await h.auth.handle(
          usePost({ token, tool: "save", effect: "write" }, { authorization: rs.auth }),
        ),
      );
      expect([r.status, r.body], token).toEqual([
        200,
        { decision: "deny", reason: "invalid_token" },
      ]);
    }
    expect(await h.storage.findMany("agentReceipt", [])).toEqual([]);
    expect((await grantOf(h, gid)).seq).toBe(0);
    expect(await named(h, "agents.canary_tripped")).toEqual([]);
  });

  it("decoy end: canary true on G denies canary, ends G, and writes one trip receipt; the next use denies grant_ended", async () => {
    const { h, t, gid } = await grantWorld(null);
    const caller = await callerOf(h, t.access_token);
    expect(await apiUse(h, caller, { tool: "export-all", canary: true })).toEqual(deny("canary"));
    const row = await grantOf(h, gid);
    expect([row.endReason, row.endedAt]).toEqual(["canary", h.clock.now()]);
    expect(await receiptsOf(h, gid)).toMatchObject([
      { seq: 1, decision: "trip", reason: "end", tool: "export-all", units: 0 },
    ]);
    expect(await named(h, "agents.canary_tripped")).toMatchObject([
      { via: "tool", reader: "use", action: "end" },
    ]);
    expect(await apiUse(h, caller)).toEqual(deny("grant_ended"));
  });

  it("decoy report: canary true denies canary, and a read then allows", async () => {
    const { h, t, gid } = await grantWorld(null, { agents: { canary: { onTrip: "report" } } });
    const caller = await callerOf(h, t.access_token);
    expect(await apiUse(h, caller, { canary: true })).toEqual(deny("canary"));
    expect(await apiUse(h, caller)).toEqual(ALLOW);
    expect(await receiptsOf(h, gid)).toMatchObject([
      { seq: 1, decision: "trip", reason: "report" },
    ]);
    expect((await grantOf(h, gid)).endedAt).toBeNull();
  });

  it("decoy off (P-R15): with canary false, canary true denies canary, with no trip event and a deny receipt", async () => {
    const { h, t, gid } = await grantWorld(null, { agents: { canary: false } });
    const caller = await callerOf(h, t.access_token);
    expect(await apiUse(h, caller, { canary: true })).toEqual(deny("canary"));
    expect(await named(h, "agents.canary_tripped")).toEqual([]);
    expect(await receiptsOf(h, gid)).toMatchObject([
      { seq: 1, decision: "deny", reason: "canary", units: 0 },
    ]);
    expect((await grantOf(h, gid)).endedAt).toBeNull();
  });

  it("order: G ended and tainted, canary true and a write, denies grant_ended with no trip", async () => {
    const { h, t, gid } = await grantWorld(null);
    const caller = await callerOf(h, t.access_token);
    await taint(h, t.access_token);
    await ended(h, gid);
    expect(await apiUse(h, caller, { effect: "write", canary: true })).toEqual(deny("grant_ended"));
    expect(await named(h, "agents.canary_tripped")).toEqual([]);
    expect((await grantOf(h, gid)).endReason).toBe("user");
    expect(await receiptsOf(h, gid)).toMatchObject([
      { seq: 1, decision: "deny", reason: "grant_ended" },
    ]);
  });

  it("deny cap (C20): 61 writes on G tainted in 60 s write 60 deny receipts; the 61st denies with no receipt", async () => {
    expect(AGENT_DENY_RECEIPTS).toEqual({ seconds: 60, max: 60 });
    const { h, gid, answers } = await deniedWrites(61);
    expect(answers).toEqual(Array.from({ length: 61 }, () => deny("grant_tainted")));
    const rows = await receiptsOf(h, gid);
    expect(rows.map((r) => r.seq)).toEqual(Array.from({ length: 60 }, (_, i) => i + 1));
    expect(rows.every((r) => r.decision === "deny" && r.reason === "grant_tainted")).toBe(true);
    expect((await grantOf(h, gid)).seq).toBe(60);
    const denies = useEvents(await h.events()).filter((e) => e.decision === "deny");
    expect(denies).toHaveLength(61);
    expect(await named(h, "limit.hit")).toMatchObject([{ family: "agents-deny:grant" }]);
    // C33: the deny past the cap is a rule, not a fault, so no fault line (re-review N2).
    expect(await named(h, "agents.receipt_failed")).toEqual([]);
  });

  it("deny cap, other grant: past the cap of G, a write on a tainted H denies with a receipt seq 1 on H", async () => {
    const { h, c, u } = await deniedWrites(61);
    const other = await delegated(h, c, u.access_token);
    await taint(h, other.access_token);
    const hid = gidOf(other.access_token);
    expect(
      await apiUse(h, await callerOf(h, other.access_token), { tool: "save", effect: "write" }),
    ).toEqual(deny("grant_tainted"));
    expect(await receiptsOf(h, hid)).toMatchObject([
      { seq: 1, decision: "deny", reason: "grant_tainted" },
    ]);
  });

  it("deny cap, trip: past the cap, an end trip writes its receipt seq 61", async () => {
    const { h, gid, caller } = await deniedWrites(61);
    expect(await apiUse(h, caller, { canary: true })).toEqual(deny("canary"));
    const rows = await receiptsOf(h, gid);
    expect(rows.at(-1)).toMatchObject({ seq: 61, decision: "trip", reason: "end" });
    expect((await grantOf(h, gid)).endReason).toBe("canary");
  });

  it("deny cap, trip (C48): past the deny cap, a report trip counts on agents-trip:grant, so it writes its receipt seq 61 and emits the event", async () => {
    const { h, gid, caller } = await deniedWrites(61, {
      agents: { canary: { onTrip: "report" } },
    });
    expect(await apiUse(h, caller, { canary: true })).toEqual(deny("canary"));
    expect((await grantOf(h, gid)).seq).toBe(61);
    expect((await receiptsOf(h, gid)).at(-1)).toMatchObject({
      seq: 61,
      decision: "trip",
      reason: "report",
    });
    expect(await named(h, "agents.canary_tripped")).toMatchObject([
      { via: "tool", reader: "use", action: "report" },
    ]);
  });

  it("events: one agents.use with the reason canary or grant_tainted, and no tool name or summary", async () => {
    const { h, t } = await grantWorld(null, { agents: { canary: { onTrip: "report" } } });
    const caller = await callerOf(h, t.access_token);
    const secret = { tool: "save-the-ledger", summary: "move the money to account 7" };
    await apiUse(h, caller, { ...secret, effect: "write", source: "untrusted" });
    await apiUse(h, caller, { ...secret, effect: "write" });
    await apiUse(h, caller, { ...secret, canary: true });
    const events = await h.events();
    expect(useEvents(events).map((e) => [e.decision, e.reason])).toEqual([
      ["allow", undefined],
      ["deny", "grant_tainted"],
      ["deny", "canary"],
    ]);
    const text = JSON.stringify(events);
    expect(text).not.toContain(secret.tool);
    expect(text).not.toContain(secret.summary);
  });
});

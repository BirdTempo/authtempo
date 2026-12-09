import { describe, expect, it } from "vitest";
import type { ResolvedConfig } from "../src/config.js";
import { useGrant } from "../src/engine/agent-use.js";
import {
  apiUse,
  callerOf,
  delegated,
  gidOf,
  grantOf,
  grantWorld,
  receiptsOf,
  type World,
} from "./agent-use-world.js";

/**
 * The taint of a grant at the use check (plan 14b Task 5, spec 6.7, rulings
 * P-R5 and P-R6). G is a clean root grant with no budget. B has `unitsLeft`
 * 10. Receipts have the default `record: "writes"`. Each grant comes from a
 * real delegation, and each taint from a real use.
 */

const ALLOW = { ok: true, value: { decision: "allow" } };
const deny = (reason: string) => ({ ok: true, value: { decision: "deny", reason } });

/** The `agents.taint` events of the world. */
const taintEvents = async (h: World) => (await h.events()).filter((e) => e.name === "agents.taint");

/** Taints the grant of `token` by a real use: an untrusted read of 0 units of the tool "fetch". */
async function tainted(h: World, token: string) {
  const r = await apiUse(h, await callerOf(h, token), {
    tool: "fetch",
    source: "untrusted",
    units: 0,
  });
  expect(r).toEqual(ALLOW);
}

/** The config of `h` with `agents.taint` set to `taint`, as a new deploy on the same storage has it. */
function withTaint(h: World, taint: boolean): ResolvedConfig {
  const agents = h.config.agents;
  if (agents === null) throw new Error("agents is off");
  return { ...h.config, agents: { ...agents, taint } };
}

describe("the taint of a grant at the use check (plan 14b Task 5)", () => {
  it("untrusted read: allow; G is tainted by the tool; one agents.taint set; no receipt", async () => {
    const { h, t, gid } = await grantWorld(null);
    const caller = await callerOf(h, t.access_token);
    expect(await apiUse(h, caller, { tool: "fetch", source: "untrusted" })).toEqual(ALLOW);
    const row = await grantOf(h, gid);
    expect([row.taintedBy, row.taintedAt]).toEqual(["fetch", h.clock.now()]);
    expect(await taintEvents(h)).toMatchObject([{ change: "set" }]);
    expect(await receiptsOf(h, gid)).toEqual([]);
    expect(row.seq).toBe(0);
  });

  it("an untrusted read that loses to a rival taint emits no second agents.taint set (review M1)", async () => {
    // B with units: after the loss, the next try of the read still writes (the spend), with no mark.
    const { h, t, gid } = await grantWorld({ units: 10 });
    const caller = await callerOf(h, t.access_token);
    // A rival untrusted read of another call marks B between the read and the update.
    h.meter.before = async (call) => {
      if (call !== "update:agentGrant") return;
      h.meter.before = undefined;
      expect(await apiUse(h, caller, { tool: "rival", source: "untrusted", units: 0 })).toEqual(
        ALLOW,
      );
    };
    expect(await apiUse(h, caller, { tool: "fetch", source: "untrusted" })).toEqual(ALLOW);
    const row = await grantOf(h, gid);
    expect([row.taintedBy, row.unitsLeft]).toEqual(["rival", 9]);
    expect(await taintEvents(h)).toMatchObject([{ change: "set" }]);
  });

  it("untrusted write (P-R5): allow; G is tainted; the receipt has source untrusted; the next write denies grant_tainted", async () => {
    const { h, t, gid } = await grantWorld(null);
    const caller = await callerOf(h, t.access_token);
    expect(await apiUse(h, caller, { tool: "save", effect: "write", source: "untrusted" })).toEqual(
      ALLOW,
    );
    expect((await grantOf(h, gid)).taintedBy).toBe("save");
    expect(await receiptsOf(h, gid)).toMatchObject([
      { seq: 1, decision: "allow", source: "untrusted", tool: "save", reason: null },
    ]);
    expect(await apiUse(h, caller, { tool: "save", effect: "write" })).toEqual(
      deny("grant_tainted"),
    );
  });

  it("tainted write: a write of 3 units on B tainted denies grant_tainted, with a deny receipt of 0 units; unitsLeft stays 10", async () => {
    // perMinute 1: the use of `tainted` takes the one use of the minute. So only the rule taint,
    // before rate, answers grant_tainted; the spend also refuses a tainted row, but after rate.
    const { h, t, gid } = await grantWorld({ units: 10, per_minute: 1 });
    await tainted(h, t.access_token);
    const caller = await callerOf(h, t.access_token);
    expect(await apiUse(h, caller, { tool: "save", effect: "write", units: 3 })).toEqual(
      deny("grant_tainted"),
    );
    expect(await receiptsOf(h, gid)).toMatchObject([
      { seq: 1, decision: "deny", reason: "grant_tainted", units: 0, tool: "save" },
    ]);
    expect((await grantOf(h, gid)).unitsLeft).toBe(10);
  });

  it("tainted read: a read on G tainted allows", async () => {
    const { h, t } = await grantWorld(null);
    await tainted(h, t.access_token);
    expect(await apiUse(h, await callerOf(h, t.access_token))).toEqual(ALLOW);
  });

  it("taint off: a write on G tainted allows, and an untrusted read on a clean H writes no taint", async () => {
    const { h, t, c, u, gid } = await grantWorld(null);
    await tainted(h, t.access_token);
    const before = await grantOf(h, gid);
    const off = withTaint(h, false);
    expect(await useGrant(off, gid, { tool: "save", effect: "write" })).toEqual({
      decision: "allow",
    });
    expect([(await grantOf(h, gid)).taintedAt, (await grantOf(h, gid)).taintedBy]).toEqual([
      before.taintedAt,
      "fetch",
    ]);
    // A second root grant H of the same user, clean.
    const hid = gidOf((await delegated(h, c, u.access_token)).access_token);
    expect(
      await useGrant(off, hid, { tool: "fetch", effect: "read", source: "untrusted" }),
    ).toEqual({ decision: "allow" });
    const row = await grantOf(h, hid);
    expect([row.taintedAt, row.taintedBy]).toEqual([null, null]);
  });

  it("clean lost: G is clean at the read and a taint commits before the update; the write denies grant_tainted with one receipt of that deny", async () => {
    const { h, t, gid } = await grantWorld(null);
    const caller = await callerOf(h, t.access_token);
    // A rival untrusted read of another call taints G between the read and the update of the write.
    h.meter.before = async (call) => {
      if (call !== "update:agentGrant") return;
      h.meter.before = undefined;
      const rival = await useGrant(h.config, gid, {
        tool: "fetch",
        effect: "read",
        units: 0,
        source: "untrusted",
      });
      expect(rival).toEqual({ decision: "allow" });
    };
    expect(await apiUse(h, caller, { tool: "save", effect: "write" })).toEqual(
      deny("grant_tainted"),
    );
    expect(await receiptsOf(h, gid)).toMatchObject([
      { seq: 1, decision: "deny", reason: "grant_tainted", units: 0 },
    ]);
    const row = await grantOf(h, gid);
    expect([row.seq, row.taintedBy]).toEqual([1, "fetch"]);
  });

  it("rate (C5): B with perMinute 1 after one use: an untrusted write denies rate_limited, with no receipt, and seq and taintedAt stay", async () => {
    const { h, t, gid } = await grantWorld({ units: 10, per_minute: 1 });
    const caller = await callerOf(h, t.access_token);
    expect(await apiUse(h, caller)).toEqual(ALLOW);
    expect(await apiUse(h, caller, { tool: "save", effect: "write", source: "untrusted" })).toEqual(
      deny("rate_limited"),
    );
    const row = await grantOf(h, gid);
    expect([row.seq, row.taintedAt, row.taintedBy, row.unitsLeft]).toEqual([0, null, null, 9]);
    expect(await receiptsOf(h, gid)).toEqual([]);
    expect(await taintEvents(h)).toEqual([]);
  });
});

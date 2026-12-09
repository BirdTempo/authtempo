import { env } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import {
  clientOf,
  clientPost,
  clock,
  delegation,
  engineOn,
  FULL,
  gidOf,
  grantOf,
  REDIRECT,
  raw,
  START,
  signIn,
  tokens,
  userToken,
} from "./agent-grants-world.js";

// Plan 14b Task 14, the row "undo": a receipt insert that fails after the update of `seq` on a
// real D1 binding, through `auth.handle`. D1 has no interactive transaction: the adapter sends
// each statement at once and undoes its own writes on a throw. So the update of `seq` and of
// `unitsLeft` is in the database when the insert fails, and only the undo of the adapter takes
// it back. The answer must be a failed call, never an allow.

/** A world: the client C, the resource server I, a user, and a root grant G with 10 units. */
async function grantWorld() {
  clock.set(START);
  const auth = engineOn(env.DB);
  const c = await clientOf(auth, {
    name: "Mail app",
    authMethod: "client_secret_basic",
    redirectUris: [REDIRECT],
    grantTypes: FULL,
  });
  const rs = await clientOf(auth, {
    name: "Mail server",
    authMethod: "client_secret_basic",
    grantTypes: ["client_credentials"],
    credentialsScopes: ["read"],
    introspect: true,
  });
  const cookie = await signIn(auth);
  const u = await userToken(auth, c, cookie);
  const t = await tokens(
    await auth.handle(
      await delegation(c, u.access_token, { budget: JSON.stringify({ units: 10 }) }),
    ),
  );
  return { auth, c, rs, token: t.access_token, gid: gidOf(t.access_token) };
}

type W = Awaited<ReturnType<typeof grantWorld>>;

/** One recorded write of 1 unit of the token of `w` at the use route, on the engine `auth`. */
async function write(w: W, auth = w.auth) {
  return auth.handle(
    await clientPost(w.rs, "/oauth/agents/use", { token: w.token, tool: "save", effect: "write" }),
  );
}

const receiptsOf = (gid: string) =>
  raw().findMany("agentReceipt", [{ field: "grantId", op: "eq", value: gid }], {
    sort: { field: "seq", dir: "asc" },
  });

describe("the undo of a failed receipt insert on D1 (plan 14b Task 14)", () => {
  it("undo: the insert throws after the update of seq; the use answers a failed call; seq and unitsLeft stay; the next use takes seq 1", async () => {
    const w = await grantWorld();
    const before = await grantOf(w.gid);
    expect({ seq: before.seq, unitsLeft: before.unitsLeft }).toEqual({ seq: 0, unitsLeft: 10 });
    // A fault at the insert: the port call throws, as a store that stops answering does.
    const faulty = engineOn(
      env.DB,
      {},
      {
        beforeCreate: async (model) => {
          if (model === "agentReceipt") throw new Error("the receipt insert failed");
        },
      },
    );
    const res = await write(w, faulty);
    expect(res.status).toBe(500);
    const after = await grantOf(w.gid);
    expect({ seq: after.seq, unitsLeft: after.unitsLeft }).toEqual({ seq: 0, unitsLeft: 10 });
    expect(await receiptsOf(w.gid)).toEqual([]);
    // The row is whole: the next use takes the number 1 and the unit.
    expect(await (await write(w)).json()).toEqual({ decision: "allow" });
    expect(await grantOf(w.gid)).toMatchObject({ seq: 1, unitsLeft: 9 });
    expect((await receiptsOf(w.gid)).map((r) => r.seq)).toEqual([1]);
  });

  it("undo: D1 refuses the insert (the unique key [grantId, seq]) after a restore of the grant table alone; the use answers a failed call; seq and unitsLeft stay", async () => {
    const w = await grantWorld();
    // The product writes receipt 1: one use takes the number and the unit.
    const backup = await grantOf(w.gid);
    expect(await (await write(w)).json()).toEqual({ decision: "allow" });
    expect(await grantOf(w.gid)).toMatchObject({ seq: 1, unitsLeft: 9 });
    // The fault: an operator restores `ta_agent_grant` alone from a backup taken before that
    // use, and keeps `ta_agent_receipt`. The grant row is back at seq 0 and 10 units, and
    // receipt 1 stays. The next use takes number 1 again, and D1 refuses its insert with the
    // unique key, after the update of `seq` and `unitsLeft` ran.
    await raw().update("agentGrant", [{ field: "id", op: "eq", value: w.gid }], {
      seq: backup.seq,
      unitsLeft: backup.unitsLeft,
    });
    const res = await write(w);
    expect(res.status).toBe(500);
    const after = await grantOf(w.gid);
    expect({ seq: after.seq, unitsLeft: after.unitsLeft }).toEqual({ seq: 0, unitsLeft: 10 });
    expect((await receiptsOf(w.gid)).map((r) => [r.seq, r.decision])).toEqual([[1, "allow"]]);
  });
});

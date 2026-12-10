import { describe, expect, it } from "vitest";
import { approvalUrl, decideApproval } from "../src/engine/agent-approval.js";
import { newId } from "../src/primitives/ids.js";
import { AGENT_APPROVAL_PREFIX } from "../src/schema.js";
import {
  answerOf,
  callsOf,
  grantOf,
  grantWorld,
  receiptsOf,
  useEvents,
  usePost,
} from "./agent-use-world.js";

/**
 * The use route with an approval (plan 14c Task 4, contract section 5). I is
 * a resource server with `introspect: true`. G is a clean root grant with no
 * budget, and `agents.approval` has its default `{ ttlMinutes: 10 }`. The form
 * gains `approval` and `approval_id`; a wrong value answers 400
 * `invalid_request` before any read of the token (rulings A4, A5, P-R4).
 */

const DETAILS = '{"path":"a.txt"}';

/** The form of a write of the tool "save" with D that asks for an approval. */
const saved = (token: string, extra: Record<string, string> = {}) => ({
  token,
  tool: "save",
  effect: "write",
  approval: "always",
  details: DETAILS,
  ...extra,
});

describe("the use route with an approval (plan 14c Task 4)", () => {
  it("route: I posts approval=always, approval_id, and details; 200 wait, then 200 allow with approval_id, then deny approval_expired", async () => {
    const w = await grantWorld(null);
    const post = async (extra: Record<string, string> = {}) => {
      const res = await w.h.auth.handle(
        usePost(saved(w.t.access_token, extra), { authorization: w.rs.auth }),
      );
      expect(res.headers.get("cache-control")).toBe("no-store");
      return answerOf(res);
    };
    const first = await post();
    const id = String(first.body.approval_id);
    expect([first.status, first.body]).toEqual([
      200,
      {
        decision: "wait",
        approval_id: id,
        approval_url: approvalUrl(w.h.config, id),
        interval: 5,
        expires_in: 600,
      },
    ]);
    expect(Object.keys(first.body)).toEqual([
      "decision",
      "approval_id",
      "approval_url",
      "interval",
      "expires_in",
    ]);
    // A poll with the id answers the same wait.
    expect((await post({ approval_id: id })).body).toEqual(first.body);
    const decided = await decideApproval(w.h.config, {
      userId: w.s.user.id,
      approvalId: id,
      decision: "allow",
    });
    expect(decided).toEqual({ ok: true, value: { state: "approved" } });
    const second = await post({ approval_id: id });
    expect([second.status, second.body]).toEqual([200, { decision: "allow", approval_id: id }]);
    expect(Object.keys(second.body)).toEqual(["decision", "approval_id"]);
    const third = await post({ approval_id: id });
    expect([third.status, third.body]).toEqual([
      200,
      { decision: "deny", reason: "approval_expired" },
    ]);
    expect(
      (await receiptsOf(w.h, w.gid)).map((r) => [r.seq, r.decision, r.reason, r.approvalId]),
    ).toEqual([
      [1, "wait", null, id],
      [2, "allow", null, id],
      [3, "deny", "approval_expired", id],
    ]);
    expect(useEvents(await w.h.events()).map((e) => e.decision)).toEqual([
      "wait",
      "wait",
      "allow",
      "deny",
    ]);
  });

  it("route: approval=never on a clean grant allows, and an approval_id of the form that names no row is ignored", async () => {
    const w = await grantWorld(null);
    const none = AGENT_APPROVAL_PREFIX + newId(w.h.clock.now());
    const r = await answerOf(
      await w.h.auth.handle(
        usePost(saved(w.t.access_token, { approval: "never", approval_id: none }), {
          authorization: w.rs.auth,
        }),
      ),
    );
    expect([r.status, r.body]).toEqual([200, { decision: "allow" }]);
  });

  it("route wrong (P-R4, A4): approval=x, approval_id=abc, and always with no details answer 400 invalid_request, with no read of the token and no write", async () => {
    const w = await grantWorld(null);
    const token = w.t.access_token;
    const form = new URLSearchParams(saved(token)).toString();
    const noDetails = saved(token);
    delete (noDetails as Partial<typeof noDetails>).details;
    const bodies: (string | Record<string, string>)[] = [
      saved(token, { approval: "x" }),
      saved(token, { approval: "" }),
      saved(token, { approval: "Always" }),
      saved(token, { approval_id: "abc" }),
      saved(token, { approval_id: "" }),
      saved(token, { approval_id: `ag_${newId(w.h.clock.now())}` }),
      noDetails,
      `${form}&approval=never`,
      `${form}&approval_id=${AGENT_APPROVAL_PREFIX}${newId(w.h.clock.now())}&approval_id=${AGENT_APPROVAL_PREFIX}${newId(w.h.clock.now())}`,
    ];
    for (const body of bodies) {
      const r = await callsOf(w.h, async () =>
        answerOf(await w.h.auth.handle(usePost(body, { authorization: w.rs.auth }))),
      );
      expect([r.value.status, r.value.body], JSON.stringify(body)).toEqual([
        400,
        { error: "invalid_request" },
      ]);
      // The client auth reads the client; nothing reads the key, the grant, or an approval.
      expect(
        r.calls.filter((c) => !c.endsWith(":oauthClient")),
        JSON.stringify(body),
      ).toEqual([]);
    }
    const row = await grantOf(w.h, w.gid);
    expect([row.seq, row.unitsLeft]).toEqual([0, null]);
    expect(
      await w.h.storage.findMany("agentApproval", [{ field: "grantId", op: "eq", value: w.gid }]),
    ).toEqual([]);
    expect(useEvents(await w.h.events())).toEqual([]);
  });

  it("route off (A5): with agents.approval false, approval=always answers 400 invalid_request; approval=never allows", async () => {
    const w = await grantWorld(null, { agents: { approval: false } });
    const post = async (extra: Record<string, string>) => {
      const r = await answerOf(
        await w.h.auth.handle(
          usePost(saved(w.t.access_token, extra), { authorization: w.rs.auth }),
        ),
      );
      return [r.status, r.body];
    };
    expect(await post({})).toEqual([400, { error: "invalid_request" }]);
    expect(await post({ approval: "never" })).toEqual([200, { decision: "allow" }]);
  });
});

import { describe, expect, it } from "vitest";
import { createVerifier } from "../src/index.js";
import {
  agentToken,
  expOf,
  ISSUER,
  MCP,
  makeServer,
  signedIn,
  useClient,
  withBearer,
} from "./harness.js";

/**
 * The honest limit of plan 14a (Global Constraints, ownership check; Task 17
 * row "JWT alone"): a resource that verifies the JWT alone accepts a token of
 * an ended grant to its `exp`. Core and a Verifier with introspection refuse
 * it at once. The row pins the limit, so a change of either side shows here.
 */

const SCOPES = { "mcp:tools": "Use the tools" };

describe("an ended agent grant at a resource that verifies the JWT alone (plan 14a Task 17)", () => {
  it("JWT alone: accepted to the second before exp, refused at exp; core and introspection refuse it at the end", async () => {
    const server = makeServer({
      oauth: { resources: [MCP], scopes: SCOPES, registration: { cimd: false, dynamic: true } },
    });
    const s = await signedIn(server);
    const agent = await agentToken(server, s.cookie, { scope: "mcp:tools", budget: { units: 10 } });
    const rs = await useClient(server, "mcp:tools");
    const alone = createVerifier({
      issuer: ISSUER,
      resources: [MCP],
      accept: ["oauth"],
      fetch: server.fetch,
      clock: server.clock,
    });
    const asking = createVerifier({
      issuer: ISSUER,
      resources: [MCP],
      accept: ["oauth"],
      fetch: server.fetch,
      clock: server.clock,
      introspect: { clientId: rs.id, clientSecret: rs.secret },
    });
    const at = () => withBearer(`${MCP}/tools`, agent.token);
    const kindOf = async (v: typeof alone) => {
      const r = await v.verifyRequest(at());
      if (!r.ok) throw new Error(`the verifier failed: ${r.code}`);
      return r.value === null ? null : r.value.kind === "oauth" ? r.value.agent : r.value.kind;
    };
    const live = { grantId: agent.grantId, purpose: "sort mail" };
    expect(await kindOf(alone)).toEqual(live);
    expect(await kindOf(asking)).toEqual(live);
    const ended = await server.auth.api.oauth?.revoke({
      userId: s.user.id,
      grantId: agent.grantId,
    });
    expect(ended).toEqual({ ok: true, value: { ok: true } });
    // Core and the introspection refuse the token at once.
    expect(await server.auth.caller(at())).toBeNull();
    expect(await kindOf(asking)).toBeNull();
    // The JWT alone has no way to know: the token passes until its exp, and not at exp.
    expect(await kindOf(alone)).toEqual(live);
    server.clock.set(expOf(agent.token) * 1000 - 1);
    expect(await kindOf(alone)).toEqual(live);
    server.clock.set(expOf(agent.token) * 1000);
    expect(await kindOf(alone)).toBeNull();
  });
});

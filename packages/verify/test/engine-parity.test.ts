import { createAuth } from "@authtempo/core";
import { ACCESS_TOKEN_TYPE } from "@authtempo/core/credentials";
import { describe, expect, it } from "vitest";
// Core's own copies of the rules, from its source: the public API signs no forged claims (plan 14a Task 12).
import { resolveConfig } from "../../core/src/config.js";
import { signToken } from "../../core/src/engine/jwt.js";
import { agentText } from "../../core/src/primitives/text.js";
import { AGENT_TOOL_MAX } from "../../core/src/schema.js";
import { toolNameHolds } from "../src/agent-use.js";
import { createVerifier, type Verifier } from "../src/index.js";
import {
  accessToken,
  agentToken,
  BASE,
  claimsOf,
  dpopProof,
  expOf,
  FILES,
  ISSUER,
  MCP,
  makeServer,
  SECRET,
  type Server,
  sessionJwt,
  signedIn,
  withBearer,
} from "./harness.js";

/**
 * The verifier's claim rule is a copy of the engine's rule (`verifySessionJwt`
 * and `resolveAccessToken` in core's `engine/jwt.ts` and
 * `engine/oauth-token.ts`). The two copies must stay equal.
 * This file asks both copies about the same tokens, and a real core instance mints each token.
 * A token that the engine accepts must verify. A token that the engine refuses must answer null.
 */

const OTHER = "https://other.example.com";

/** A second core instance on the same storage and secret, so it holds the same keys. */
function twin(server: Server, extra: { audience?: string[]; basePath?: string }) {
  return createAuth({
    baseURL: BASE,
    ...(extra.basePath !== undefined ? { basePath: extra.basePath } : {}),
    secret: SECRET,
    trustedOrigins: [],
    storage: server.storage,
    mail: { send: async () => {} },
    clock: server.clock,
    jwtMint: { audience: extra.audience ?? [FILES] },
    oauth: { resources: [MCP], registration: { cimd: false, dynamic: true } },
  });
}

async function sessionAnswers(
  engine: ReturnType<typeof createAuth>,
  verifier: Verifier,
  token: string,
): Promise<{ engine: boolean; verifier: boolean }> {
  const claims = await engine.api.jwt?.verify(token);
  const r = await verifier.verifyRequest(withBearer(`${FILES}/doc`, token));
  if (!r.ok) throw new Error(`the verifier failed: ${r.code}`);
  return { engine: claims !== null && claims !== undefined, verifier: r.value !== null };
}

describe("the session JWT rule equals the engine's rule (plan 11d, Task 1 review)", () => {
  it("accepts what the engine accepts, up to the last second before exp, and refuses at exp", async () => {
    const server = makeServer();
    const s = await signedIn(server);
    const jwt = await sessionJwt(server, s.sessionToken);
    const v = createVerifier({
      issuer: ISSUER,
      audience: FILES,
      fetch: server.fetch,
      clock: server.clock,
    });
    expect(await sessionAnswers(server.auth, v, jwt)).toEqual({ engine: true, verifier: true });
    // The same claims: the caller's claims are the engine's claims.
    const r = await v.verifyRequest(withBearer(FILES, jwt));
    expect(r.ok && r.value?.kind === "session-jwt" && r.value.claims).toEqual(
      await server.auth.api.jwt?.verify(jwt),
    );
    const exp = expOf(jwt);
    server.clock.set(exp * 1000 - 1);
    expect(await sessionAnswers(server.auth, v, jwt)).toEqual({ engine: true, verifier: true });
    // A strict exp with no clock skew in both copies.
    server.clock.set(exp * 1000);
    expect(await sessionAnswers(server.auth, v, jwt)).toEqual({ engine: false, verifier: false });
  });

  it("refuses a changed signature, another audience, another issuer, and an access token, as the engine does", async () => {
    const server = makeServer();
    const s = await signedIn(server);
    const jwt = await sessionJwt(server, s.sessionToken);
    const v = createVerifier({
      issuer: ISSUER,
      audience: FILES,
      fetch: server.fetch,
      clock: server.clock,
    });
    const changed = `${jwt.slice(0, -2)}${jwt.endsWith("AA") ? "BB" : "AA"}`;
    expect(await sessionAnswers(server.auth, v, changed)).toEqual({
      engine: false,
      verifier: false,
    });

    // Another audience: the twin mints for OTHER with the same key.
    const other = twin(server, { audience: [OTHER] });
    const foreign = await other.api.jwt?.mint({ userId: s.user.id, sessionId: jwtSid(jwt) });
    if (!foreign?.ok) throw new Error("the twin did not mint");
    expect(await sessionAnswers(server.auth, v, foreign.value.token)).toEqual({
      engine: false,
      verifier: false,
    });
    const vOther = createVerifier({
      issuer: ISSUER,
      audience: OTHER,
      fetch: server.fetch,
      clock: server.clock,
    });
    expect(await sessionAnswers(other, vOther, foreign.value.token)).toEqual({
      engine: true,
      verifier: true,
    });

    // Another issuer: the twin at /other holds the same key, and refuses the token of /auth.
    const otherIssuer = twin(server, { basePath: "/other" });
    const vIssuer = createVerifier({
      issuer: `${BASE}/other`,
      audience: FILES,
      clock: server.clock,
      fetch: ((input: RequestInfo | URL, init?: RequestInit) =>
        server.fetch(
          new Request(input, init).url.replace("/other/", "/auth/"),
          init,
        )) as typeof fetch,
    });
    expect(await sessionAnswers(otherIssuer, vIssuer, jwt)).toEqual({
      engine: false,
      verifier: false,
    });

    // An access token has typ at+jwt: both copies refuse it as a session JWT.
    const at = await accessToken(server, s.cookie);
    expect(await sessionAnswers(server.auth, v, at)).toEqual({ engine: false, verifier: false });
  });
});

function jwtSid(token: string): string {
  const part = token.split(".")[1] ?? "";
  return (JSON.parse(atob(part.replace(/-/g, "+").replace(/_/g, "/"))) as { sid: string }).sid;
}

describe("the access token rule equals the engine's rule (plan 11d, Task 1 review)", () => {
  async function oauthAnswers(server: Server, v: Verifier, url: string, token: string) {
    const caller = await server.auth.caller(withBearer(url, token));
    const r = await v.verifyRequest(withBearer(url, token));
    if (!r.ok) throw new Error(`the verifier failed: ${r.code}`);
    return {
      engine: caller?.kind === "oauth",
      verifier: r.value?.kind === "oauth",
    };
  }

  it("accepts under the resource, refuses beside it, and refuses at exp, as auth.caller does", async () => {
    const server = makeServer();
    const s = await signedIn(server);
    const at = await accessToken(server, s.cookie);
    const v = createVerifier({
      issuer: ISSUER,
      resources: [MCP],
      accept: ["oauth"],
      fetch: server.fetch,
      clock: server.clock,
    });
    expect(await oauthAnswers(server, v, `${MCP}/tools`, at)).toEqual({
      engine: true,
      verifier: true,
    });
    expect(await oauthAnswers(server, v, `${BASE}/mcpx`, at)).toEqual({
      engine: false,
      verifier: false,
    });
    expect(await oauthAnswers(server, v, `${OTHER}/mcp`, at)).toEqual({
      engine: false,
      verifier: false,
    });
    const r = await v.verifyRequest(withBearer(`${MCP}/tools`, at));
    const c = await server.auth.caller(withBearer(`${MCP}/tools`, at));
    if (!r.ok || r.value?.kind !== "oauth" || c?.kind !== "oauth")
      throw new Error("no oauth caller");
    expect({
      userId: r.value.userId,
      clientId: r.value.clientId,
      scopes: r.value.scopes,
      resource: r.value.resource,
      tokenId: r.value.tokenId,
      expiresAt: r.value.expiresAt,
    }).toEqual({
      userId: c.user.id,
      clientId: c.clientId,
      scopes: c.scopes,
      resource: c.resource,
      tokenId: c.tokenId,
      expiresAt: c.expiresAt,
    });
    const exp = expOf(at);
    server.clock.set(exp * 1000 - 1);
    expect(await oauthAnswers(server, v, `${MCP}/tools`, at)).toEqual({
      engine: true,
      verifier: true,
    });
    server.clock.set(exp * 1000);
    expect(await oauthAnswers(server, v, `${MCP}/tools`, at)).toEqual({
      engine: false,
      verifier: false,
    });
  });

  it("refuses a DPoP-bound token as a bearer, as auth.caller does (RFC 9449 section 7.2)", async () => {
    const server = makeServer();
    const s = await signedIn(server);
    const proof = { dpop: await dpopProof(server) };
    const bound = await accessToken(server, s.cookie, "openid", MCP, proof);
    const v = createVerifier({
      issuer: ISSUER,
      resources: [MCP],
      accept: ["oauth"],
      fetch: server.fetch,
      clock: server.clock,
    });
    expect(await oauthAnswers(server, v, `${MCP}/tools`, bound)).toEqual({
      engine: false,
      verifier: false,
    });
  });

  it("refuses a session JWT at the resource, as auth.caller does", async () => {
    const server = makeServer();
    const s = await signedIn(server);
    const jwt = await sessionJwt(server, s.sessionToken);
    const v = createVerifier({
      issuer: ISSUER,
      resources: [MCP],
      accept: ["oauth"],
      fetch: server.fetch,
      clock: server.clock,
    });
    expect(await oauthAnswers(server, v, `${MCP}/tools`, jwt)).toEqual({
      engine: false,
      verifier: false,
    });
  });
});

describe("the agent claim rule equals the engine's rule (plan 14a Task 12, CR15)", () => {
  /** A world with one agent token, and a signer of core's own key for claims that core never mints. */
  async function agentWorld() {
    const server = makeServer();
    const s = await signedIn(server);
    const agent = await agentToken(server, s.cookie);
    const plain = await accessToken(server, s.cookie);
    // The same input as makeServer, on the same storage: the config signs with the same key.
    const config = resolveConfig({
      baseURL: BASE,
      secret: SECRET,
      trustedOrigins: [],
      storage: server.storage,
      mail: { send: async () => {} },
      clock: server.clock,
      jwtMint: { audience: [FILES] },
      oauth: { resources: [MCP], registration: { cimd: false, dynamic: true } },
    });
    const claims = claimsOf(agent.token);
    const signed = (over: Record<string, unknown>) =>
      signToken(config, ACCESS_TOKEN_TYPE, { ...claims, jti: crypto.randomUUID(), ...over });
    // Both kinds, so a client token is refused by the gid rule and not by `accept`.
    const v = createVerifier({
      issuer: ISSUER,
      resources: [MCP],
      accept: ["oauth", "oauth-client"],
      fetch: server.fetch,
      clock: server.clock,
    });
    return { server, agent, plain, claims, signed, v };
  }

  /** The agent of each copy for an oauth caller, the kind of another caller, or false for no caller. */
  async function agentAnswers(server: Server, v: Verifier, token: string) {
    const url = `${MCP}/tools`;
    const caller = await server.auth.caller(withBearer(url, token));
    const r = await v.verifyRequest(withBearer(url, token));
    if (!r.ok) throw new Error(`the verifier failed: ${r.code}`);
    const c = r.value;
    return {
      engine: caller === null ? false : caller.kind === "oauth" ? caller.agent : caller.kind,
      verifier: c === null ? false : c.kind === "oauth" ? c.agent : c.kind,
    };
  }

  it("gives agent { grantId, purpose } for an agent token and null for a plain token, as auth.caller does", async () => {
    const { server, agent, plain, signed, v } = await agentWorld();
    const of = { grantId: agent.grantId, purpose: "sort mail" };
    expect(await agentAnswers(server, v, agent.token)).toEqual({ engine: of, verifier: of });
    // The control: the same claims signed again by core's key pass in both copies.
    expect(await agentAnswers(server, v, await signed({}))).toEqual({ engine: of, verifier: of });
    expect(await agentAnswers(server, v, plain)).toEqual({ engine: null, verifier: null });
  });

  it("refuses each form of gid, purpose, and act that core refuses, with no read of the grant", async () => {
    const { server, agent, claims, signed, v } = await agentWorld();
    const gid = agent.grantId;
    const other = `ag_${"0".repeat(26)}`;
    const forms: Record<string, unknown>[] = [
      { gid: 42 },
      { gid: "" },
      { gid: null },
      { gid: true, act: { sub: true, client_id: agent.clientId } },
      { gid: "ag_short", act: { sub: "ag_short", client_id: agent.clientId } },
      { gid: `xx_${gid.slice(3)}`, act: { sub: `xx_${gid.slice(3)}`, client_id: agent.clientId } },
      { gid: gid.toLowerCase(), act: { sub: gid.toLowerCase(), client_id: agent.clientId } },
      { gid: `${gid}0`, act: { sub: `${gid}0`, client_id: agent.clientId } },
      // A gid with no purpose.
      { purpose: undefined },
      { purpose: 42 },
      { purpose: null },
      // M2: an empty purpose. Core refuses it at the row compare, the verifier offline.
      { purpose: "" },
      { act: undefined },
      { act: null },
      { act: gid },
      { act: { client_id: agent.clientId } },
      { act: { sub: other, client_id: agent.clientId } },
      { act: { sub: gid, client_id: "cl_other" } },
      // A client token never has a gid.
      { sub: claims.client_id },
    ];
    for (const over of forms)
      expect({ over, ...(await agentAnswers(server, v, await signed(over))) }).toEqual({
        over,
        engine: false,
        verifier: false,
      });
  });

  it("T12-R4: refuses a purpose or an act with no gid in both copies: core never signs one", async () => {
    const { server, signed, v } = await agentWorld();
    for (const over of [
      { gid: undefined },
      { gid: undefined, act: undefined },
      { gid: undefined, purpose: undefined },
    ])
      expect({ over, ...(await agentAnswers(server, v, await signed(over))) }).toEqual({
        over,
        engine: false,
        verifier: false,
      });
  });

  it("the tool name rule of the guard equals the tool rule of the use check", () => {
    const names: unknown[] = [
      "search",
      "a".repeat(AGENT_TOOL_MAX),
      "a".repeat(AGENT_TOOL_MAX + 1),
      "",
      "a\u0000b",
      "a\u007fb",
      "a\u0085b",
      "a b",
      "a‮b",
      "a​b",
      "a‍b",
      // M3: a paragraph separator (refused) and the zero-width non-joiner (allowed).
      "a b",
      "a‌b",
      "\ud800",
      "a�b",
      "Grüße 🙂",
      7,
      null,
    ];
    for (const name of names)
      expect({ name, guard: toolNameHolds(name) }).toEqual({
        name,
        guard: agentText(name, AGENT_TOOL_MAX),
      });
  });
});

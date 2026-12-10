import { describe, expect, it } from "vitest";
import type { ApprovalPresence, AuthConfig, MailMessage, ResolvedConfig } from "../src/config.js";
import { ANONYMOUS_REFUSED } from "../src/engine/anonymous.js";
import { approvePagePath } from "../src/engine/oauth-authorize.js";
import { addMember } from "../src/engine/organizations.js";
import { passkeyRegistrationOptions, verifyPasskeyRegistration } from "../src/engine/passkeys.js";
import { type ApprovalPageInput, defaultApprovalPage } from "../src/http/approve-page.js";
import { RequestOptionsJson } from "../src/http/contract/shapes.js";
import { formAction, noncePagePolicy, noScriptPagePolicy } from "../src/http/csp.js";
import { IMPERSONATION_REFUSED } from "../src/http/impersonation-rules.js";
import { signInPageResponse } from "../src/http/sign-in-response.js";
import { TRACE_HEADER } from "../src/observe/trace.js";
import { detailsHashOf } from "../src/primitives/canonical-json.js";
import { sha256Hex } from "../src/primitives/crypto.js";
import { newId } from "../src/primitives/ids.js";
import {
  AGENT_APPROVAL_FRESH_SKEW_SECONDS,
  AGENT_APPROVAL_PREFIX,
  AGENT_APPROVAL_PRESENCE_MINUTES,
  type AgentApprovalRow,
  type UserRow,
} from "../src/schema.js";
import { SoftAuthenticator } from "../src/testing/soft-authenticator.js";
import { callsOf, grantOf, grantWorld, IP, type World } from "./agent-use-world.js";
import { APP_ORIGIN, BASE_URL, type makeAuth, post, seedPlatform, sessionFor } from "./helpers.js";
import { signedIn } from "./oauth-helpers.js";
import { OPERATOR_EMAIL, OPERATOR_SECRETS } from "./operator-helpers.js";
import { FAST, signUpAndVerify } from "./password-helpers.js";
import { enrolled, PASSWORD } from "./totp-helpers.js";

/**
 * The two routes of the proof of presence (plan 14d Task 2, contract a3d sections 5 and 6,
 * rulings P11 to P13, D-R4 to D-R6). U holds the live root grant G of the client "Mail app",
 * from a real delegation at the token route; R is a pending approval of G; V is another user.
 * Each passkey comes from a registration of a `SoftAuthenticator` through the engine, as
 * `reauth-proofs.test.ts` does. The page script runs at `baseURL`, so the RP origin is
 * `baseURL`.
 *
 * Each row reads the page bytes of Task 3: the bytes show each fact of the input that the
 * route gives to the page (the Allow button, the line with the end of the window, the script
 * and its nonce). An expected page is `defaultApprovalPage` of the expected input, and a fact
 * row also reads the bytes by name.
 */

const MINUTE_MS = 60_000;
/** `presenceMinutes` of the default (`AGENT_APPROVAL_PRESENCE_MINUTES.default`). */
const WINDOW_MS = AGENT_APPROVAL_PRESENCE_MINUTES.default * MINUTE_MS;
/** The skew of ruling P17. */
const SKEW_MS = AGENT_APPROVAL_FRESH_SKEW_SECONDS * 1000;
/** The Allow button of mode none and fresh, and of the passkey state (page of Task 3). */
const ALLOW_BUTTON = '<button type="submit" name="decision" value="allow">';
const PASSKEY_BUTTON = '<button type="button" id="allow">';
const APPROVE = `${BASE_URL}/auth/oauth/approve`;
const OPTIONS = `${APPROVE}/passkey/options`;
const RP = { rpID: "example.com", rpName: "Example", origins: [BASE_URL] };
/** An id of the approval id form that names no row. */
const UNKNOWN = AGENT_APPROVAL_PREFIX + newId(new Date(0));
/** A second IP, for the per-IP counts. */
const OTHER_IP = "203.0.113.50";
/** The cap of the form field `passkey`, in UTF-8 bytes (contract a3d section 5). */
const FIELD_MAX = 16_384;

const UNAUTHORIZED = { status: 401, body: { error: "unauthorized" } };
const INVALID_BODY = { status: 400, body: { error: "invalid_body" } };
const INVALID_REQUEST = { status: 400, body: { error: "invalid_request" } };
const NOT_FOUND = { status: 404, body: { error: "not_found" } };
const ORIGIN_REFUSED = { status: 403, body: { error: "origin_not_trusted" } };
const RATE_LIMITED = { status: 429, body: { error: "rate_limited" } };

/** A pending approval of the grant `gid`, as the ask of plan 14c Task 4 writes it. */
async function asked(h: World, gid: string): Promise<AgentApprovalRow> {
  const grant = await grantOf(h, gid);
  const approval = h.config.agents?.approval;
  if (!approval) throw new Error("approval is off");
  const now = h.clock.now();
  const hash = await detailsHashOf({ to: "team@example.com", subject: "Weekly report" });
  if (hash === null) throw new Error("no hash");
  return h.storage.create("agentApproval", {
    id: AGENT_APPROVAL_PREFIX + newId(now),
    grantId: grant.id,
    userId: grant.userId,
    clientId: grant.clientId,
    tool: "send_mail",
    summary: "Send the weekly report",
    detailsHash: hash,
    state: "pending",
    expiresAt: new Date(now.getTime() + approval.ttlMinutes * MINUTE_MS),
    decidedAt: null,
    notifyDueAt: null,
    createdAt: now,
    updatedAt: now,
  });
}

/**
 * U with a session, G, the pending R of G, and V with a session, in the mode `presence`. Mode
 * `"passkey"` sets `passkeyAgeMinutes: 0`: the rows of this file test the routes of the branch
 * before rule A, and each registers a passkey and uses it at once. Rule A has its own file,
 * `passkey-age.test.ts`.
 */
async function presenceWorld(presence: ApprovalPresence, extra: Partial<AuthConfig> = {}) {
  const w = await grantWorld(null, {
    passkey: RP,
    agents: {
      approval: { presence, ...(presence === "passkey" ? { passkeyAgeMinutes: 0 } : {}) },
    },
    ...extra,
  });
  const r = await asked(w.h, w.gid);
  const v = await signedIn(w.h, "bob@example.com");
  return { ...w, u: w.s.user, v, r };
}

/**
 * A passkey of `user`, by a registration through the engine. `config` is the config of the
 * registration: a test passes the config of a deployment before it narrowed
 * `passkey.algorithms`, as `passkey-algorithms.test.ts` does with its open view.
 */
async function registered(
  h: World,
  user: UserRow,
  algorithm: "ES256" | "EdDSA" = "ES256",
  config: ResolvedConfig = h.config,
): Promise<SoftAuthenticator> {
  const soft = await SoftAuthenticator.create({ rpID: RP.rpID, origin: BASE_URL, algorithm });
  const options = await passkeyRegistrationOptions(config, {
    session: await sessionFor(h.config, user),
  });
  if (!options.ok) throw new Error(options.code);
  const r = await verifyPasskeyRegistration(config, {
    session: await sessionFor(h.config, user),
    response: await soft.register(options.value.challenge, new TextEncoder().encode(user.id)),
  });
  if (!r.ok) throw new Error(r.code);
  return soft;
}

async function rowOf(h: World, id: string) {
  const row = await h.storage.findOne("agentApproval", [{ field: "id", op: "eq", value: id }]);
  if (!row) throw new Error(`no approval ${id}`);
  return row;
}

/** The challenge rows of kind `approval`. */
async function approvalChallenges(h: World) {
  const rows = await h.storage.findMany("verification", [
    { field: "purpose", op: "eq", value: "passkey-challenge" },
  ]);
  return rows.filter((row) => (row.data as { kind?: unknown } | null)?.kind === "approval");
}

/** A POST of the options route: JSON, Origin `baseURL`, from the IP of the world. */
function optionsPost(body: unknown, headers: Record<string, string> = {}): Request {
  return new Request(OPTIONS, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin: BASE_URL,
      "cf-connecting-ip": IP,
      ...headers,
    },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

/** A GET of the approve page of `id`, from the IP of the world. */
function pageGet(id: string, headers: Record<string, string> = {}): Request {
  return new Request(`${APPROVE}?id=${encodeURIComponent(id)}`, {
    headers: { "cf-connecting-ip": IP, ...headers },
  });
}

/** A post of the page's form: same origin, form encoded, from the IP of the world. */
function pagePost(body: Record<string, string>, headers: Record<string, string> = {}): Request {
  return new Request(APPROVE, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      origin: BASE_URL,
      "cf-connecting-ip": IP,
      ...headers,
    },
    body: new URLSearchParams(body).toString(),
  });
}

/** The status and the JSON body of an answer. */
async function jsonOf(res: Response) {
  return { status: res.status, body: (await res.json()) as unknown };
}

/** The status, the text, and each header but the trace id of an answer. */
async function answerOf(res: Response) {
  const headers = Object.fromEntries(res.headers);
  delete headers[TRACE_HEADER];
  return { status: res.status, text: await res.text(), headers };
}

/** The status, the text, and each header but the trace id of the answer of `request`. */
async function served(h: World, request: Request) {
  return answerOf(await h.auth.handle(request));
}

/** Each nonce of each `<script` tag of a page. */
const scriptNonces = (text: string) =>
  [...text.matchAll(/<script\b[^>]*>/gi)].map((m) => /nonce="([^"]*)"/.exec(m[0])?.[1] ?? null);

/** Each nonce of the policy header. */
const policyNonces = (policy: string | undefined) =>
  [...(policy ?? "").matchAll(/'nonce-([^']*)'/g)].map((m) => m[1]);

/** The action of the one form of a page, and its hidden fields, as the browser reads them. */
function formOf(text: string): { action: string; fields: [string, string][] } {
  const forms = [...text.matchAll(/<form method="post" action="([^"]*)">/g)];
  expect(forms).toHaveLength(1);
  const fields = [...text.matchAll(/<input type="hidden" name="([^"]*)" value="([^"]*)">/g)].map(
    (m): [string, string] => [m[1] ?? "", m[2] ?? ""],
  );
  return { action: forms[0]?.[1] ?? "", fields };
}

/** The options of the route for R, as the page script asks for them. */
async function routeOptions(h: World, cookie: string, id: string) {
  const res = await h.auth.handle(optionsPost({ id }, { cookie }));
  if (res.status !== 200) throw new Error(`options answered ${res.status}`);
  return RequestOptionsJson.parse(await res.json());
}

/** The policy of the script state with the nonce `nonce` (ruling D-R6; the sign-in policy with no captcha). */
function scriptPolicy(h: World, nonce: string): string {
  return `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline'; connect-src 'self'; form-action ${formAction(h.config)}; base-uri 'none'; frame-ancestors 'none'`;
}

/** The input of the step `ask` of R for U, with `presence` and `nonce`. */
function askOf(
  h: World,
  r: AgentApprovalRow,
  clientId: string,
  presence: Extract<ApprovalPageInput, { step: "ask" }>["presence"],
  nonce: string | null,
): ApprovalPageInput {
  return {
    step: "ask",
    action: "/auth/oauth/approve",
    appName: h.config.appName,
    email: "ada@example.com",
    clientName: "Mail app",
    clientId,
    agentName: "sorter",
    purpose: "sort mail",
    tool: "send_mail",
    summary: "Send the weekly report",
    expiresAt: r.expiresAt,
    fields: { id: r.id },
    presence,
    nonce,
  };
}

/** The input of the step `prove` of R in the mode `mode`. */
const proveOf = (h: World, r: AgentApprovalRow, mode: "fresh" | "passkey"): ApprovalPageInput => ({
  step: "prove",
  appName: h.config.appName,
  mode,
  retry: approvePagePath(h.config, r.id),
});

/** The input of the step `done` of R. */
const doneOf = (h: World, r: AgentApprovalRow, decision: "allow" | "deny"): ApprovalPageInput => ({
  step: "done",
  appName: h.config.appName,
  decision,
  expiresAt: r.expiresAt,
});

/** The headers of a page of core with `policy`; a post from `baseURL` adds the CORS headers. */
function pageHeaders(policy: string, posted: boolean) {
  return {
    "content-type": "text/html; charset=utf-8",
    "cache-control": "no-store",
    "referrer-policy": "strict-origin",
    "x-robots-tag": "noindex",
    "content-security-policy": policy,
    ...(posted
      ? {
          "access-control-allow-credentials": "true",
          "access-control-allow-origin": BASE_URL,
          "access-control-expose-headers": TRACE_HEADER,
          vary: "Origin",
        }
      : {}),
  };
}

/** The answer of the page `input` with `status`, with no script. */
function noScriptPage(h: World, input: ApprovalPageInput, status: number, posted: boolean) {
  return {
    status,
    text: defaultApprovalPage(input),
    headers: pageHeaders(noScriptPagePolicy(h.config), posted),
  };
}

/** The cookie of an impersonation session of U, started by a platform operator through the route. */
async function impersonationOf(h: World, user: UserRow, sent: MailMessage[]): Promise<string> {
  // The helpers of the operator fixture take the engine view of `makeAuth`; this is the same view.
  const auth = {
    config: h.config,
    storage: h.storage,
    clock: h.clock,
    mail: sent,
    seedUser: (email: string) => signedIn(h, email).then((x) => x.user),
  } as unknown as ReturnType<typeof makeAuth>;
  const { root, platformOrg } = await seedPlatform(auth);
  await signUpAndVerify(auth, OPERATOR_EMAIL, PASSWORD);
  const operatorUser = await h.storage.findOne("user", [
    { field: "email", op: "eq", value: OPERATOR_EMAIL },
  ]);
  if (!operatorUser) throw new Error("no operator user");
  const added = await addMember(h.config, {
    user: root,
    organizationId: platformOrg.id,
    userId: operatorUser.id,
    role: "operator",
  });
  if (!added.ok) throw new Error(added.code);
  const operator = (await enrolled(auth, OPERATOR_EMAIL)).session;
  const started = await h.auth.handle(
    post(
      "/auth/operator/impersonate",
      { userId: user.id, reason: "Ticket 9: a support call" },
      { cookie: `__Host-tempo_session=${operator.token}` },
    ),
  );
  if (started.status !== 200) throw new Error(`the start answered ${started.status}`);
  const line = started.headers.getSetCookie().find((c) => c.startsWith("__Host-tempo_session="));
  return line?.split(";")[0] ?? "";
}

/** The operator tools of the platform, so that an operator starts an impersonation. */
async function operatorConfig(sent: MailMessage[]): Promise<Partial<AuthConfig>> {
  return {
    mail: { send: async (m) => void sent.push(m) },
    password: { hash: FAST, uniformSignUp: false },
    organizations: {
      platformRole: "operator",
      platformOrganization: "platform-co",
      ranks: { viewer: 1, member: 2, admin: 3, owner: 4, operator: 5 },
    },
    operator: {
      secrets: [
        {
          name: "support",
          secretHash: await sha256Hex(OPERATOR_SECRETS.support),
          scopes: ["users", "sessions", "audit"],
        },
      ],
      users: true,
      impersonation: {},
    },
  };
}

/** The session cookie of a new anonymous user. */
async function anonymousCookie(h: World): Promise<string> {
  const started = await h.auth.handle(
    post("/auth/anonymous/sign-in", {}, { "cf-connecting-ip": "198.51.100.77" }),
  );
  if (started.status !== 200) throw new Error(`the anonymous sign-in answered ${started.status}`);
  const line = started.headers.getSetCookie().find((c) => c.startsWith("__Host-tempo_session="));
  return line?.split(";")[0] ?? "";
}

describe("POST /oauth/approve/passkey/options (plan 14d Task 2)", () => {
  it("mount: mode none and fresh answer 404 not_found; mode passkey mounts the route; the served OpenAPI follows the mount", async () => {
    for (const mode of ["none", "fresh"] as const) {
      const { h, s, r } = await presenceWorld(mode, { openapi: true });
      expect(
        await jsonOf(await h.auth.handle(optionsPost({ id: r.id }, { cookie: s.cookie }))),
        mode,
      ).toEqual(NOT_FOUND);
      const doc = (await (
        await h.auth.handle(new Request(`${BASE_URL}/auth/openapi.json`))
      ).json()) as { paths: Record<string, unknown> };
      expect(Object.keys(doc.paths), mode).not.toContain("/oauth/approve/passkey/options");
      expect(Object.keys(doc.paths), mode).toContain("/oauth/approve");
    }
    const { h, s, u, r } = await presenceWorld("passkey", { openapi: true });
    await registered(h, u);
    expect((await h.auth.handle(optionsPost({ id: r.id }, { cookie: s.cookie }))).status).toBe(200);
    const doc = (await (
      await h.auth.handle(new Request(`${BASE_URL}/auth/openapi.json`))
    ).json()) as {
      paths: Record<string, unknown>;
    };
    expect(Object.keys(doc.paths)).toContain("/oauth/approve/passkey/options");
  });

  it("options ok: U's session, Origin baseURL, R, one passkey: 200, RequestOptionsJson with one credential; one challenge row of kind approval for R", async () => {
    const { h, s, u, r } = await presenceWorld("passkey");
    const soft = await registered(h, u);
    const res = await h.auth.handle(optionsPost({ id: r.id }, { cookie: s.cookie }));
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    const options = RequestOptionsJson.parse(await res.json());
    expect(options.allowCredentials?.map((c) => c.id)).toEqual([soft.credentialId]);
    expect(options.rpId).toBe(RP.rpID);
    const rows = await approvalChallenges(h);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      identifier: u.id,
      consumedAt: null,
      data: { kind: "approval", approvalId: r.id },
      valueHash: await sha256Hex(options.challenge),
    });
  });

  it("options transports: a stored passkey with no transports gives a descriptor without the key", async () => {
    // An authenticator may report no transports (getTransports is optional in WebAuthn).
    const { h, s, u, r } = await presenceWorld("passkey");
    const soft = await SoftAuthenticator.create({ rpID: RP.rpID, origin: BASE_URL });
    const options = await passkeyRegistrationOptions(h.config, {
      session: await sessionFor(h.config, u),
    });
    if (!options.ok) throw new Error(options.code);
    const registration = await soft.register(
      options.value.challenge,
      new TextEncoder().encode(u.id),
    );
    const { transports: _, ...response } = registration.response;
    const stored = await verifyPasskeyRegistration(h.config, {
      session: await sessionFor(h.config, u),
      response: { ...registration, response },
    });
    if (!stored.ok) throw new Error(stored.code);
    const answer = await routeOptions(h, s.cookie, r.id);
    expect(answer.allowCredentials).toEqual([{ id: soft.credentialId, type: "public-key" }]);
  });

  it("options origin (ruling Q2): a foreign Origin: 403 and no read or count; no Origin: 403 before the session read and the count; a trusted app origin: 200", async () => {
    const { h, s, u, r } = await presenceWorld("passkey");
    await registered(h, u);
    h.meter.limits = true;
    const foreign = await callsOf(h, () =>
      h.auth.handle(
        optionsPost({ id: r.id }, { cookie: s.cookie, origin: "https://evil.example" }),
      ),
    );
    expect(await jsonOf(foreign.value)).toEqual(ORIGIN_REFUSED);
    expect(foreign.calls).toEqual([]);
    const none = new Request(OPTIONS, {
      method: "POST",
      headers: { "content-type": "application/json", "cf-connecting-ip": IP, cookie: s.cookie },
      body: JSON.stringify({ id: r.id }),
    });
    const bare = await callsOf(h, () => h.auth.handle(none));
    expect(await jsonOf(bare.value)).toEqual(ORIGIN_REFUSED);
    // The impersonation and anonymous steps of the router peek the session and the user.
    expect(bare.calls).toEqual(["findOne:session", "findOne:user"]);
    expect(await approvalChallenges(h)).toEqual([]);
    const app = await h.auth.handle(
      optionsPost({ id: r.id }, { cookie: s.cookie, origin: APP_ORIGIN }),
    );
    expect(app.status).toBe(200);
    expect(app.headers.get("access-control-allow-origin")).toBe(APP_ORIGIN);
    expect(await approvalChallenges(h)).toHaveLength(1);
    h.meter.limits = false;
  });

  it("options auth: no session: 401 unauthorized", async () => {
    const { h, u, r } = await presenceWorld("passkey");
    await registered(h, u);
    expect(await jsonOf(await h.auth.handle(optionsPost({ id: r.id })))).toEqual(UNAUTHORIZED);
    expect(await approvalChallenges(h)).toEqual([]);
  });

  it("options body: {}, an id of another form, and one more key each answer 400 invalid_body", async () => {
    const { h, s, u, r } = await presenceWorld("passkey");
    await registered(h, u);
    for (const body of [{}, { id: "x" }, { id: r.id, y: 1 }])
      expect(
        await jsonOf(await h.auth.handle(optionsPost(body, { cookie: s.cookie }))),
        JSON.stringify(body),
      ).toEqual(INVALID_BODY);
    expect(await approvalChallenges(h)).toEqual([]);
  });

  it("options same (RF5): an unknown id, the id of another user, and a decided id: 404 each, with equal status, body bytes, headers, storage calls, and limiter calls; no passkey read, no passkey count, no challenge row", async () => {
    const { h, s, u, v, r, gid } = await presenceWorld("passkey");
    await registered(h, u);
    // V has a passkey too, so only the check of the approval refuses V.
    await registered(h, v.user);
    const decided = await asked(h, gid);
    expect(
      (await h.auth.handle(pagePost({ id: decided.id, decision: "deny" }, { cookie: s.cookie })))
        .status,
    ).toBe(200);
    h.meter.limits = true;
    const sent = async (id: string, cookie: string) =>
      callsOf(h, async () => answerOf(await h.auth.handle(optionsPost({ id }, { cookie }))));
    const unknown = await sent(UNKNOWN, s.cookie);
    const cross = await sent(r.id, v.cookie);
    const done = await sent(decided.id, s.cookie);
    h.meter.limits = false;
    expect(unknown.value.status).toBe(404);
    expect(JSON.parse(unknown.value.text)).toEqual(NOT_FOUND.body);
    expect(cross).toEqual(unknown);
    expect(done).toEqual(unknown);
    expect(unknown.calls).toContain("findOne:agentApproval");
    expect(unknown.calls).toContain("limit:oauth-authorize:ip");
    expect(unknown.calls).not.toContain("findMany:passkey");
    expect(unknown.calls).not.toContain("limit:passkey-options:ip");
    expect(await approvalChallenges(h)).toEqual([]);
  });

  it("options none: U has no passkey: 409 approval_presence_unavailable; no challenge row", async () => {
    const { h, s, r } = await presenceWorld("passkey");
    expect(
      await jsonOf(await h.auth.handle(optionsPost({ id: r.id }, { cookie: s.cookie }))),
    ).toEqual({ status: 409, body: { error: "approval_presence_unavailable" } });
    expect(await approvalChallenges(h)).toEqual([]);
  });

  it("options count: after 60 counts of the approve key from one IP, the 61st POST answers 429 rate_limited and writes no challenge row", async () => {
    const { h, s, u, r } = await presenceWorld("passkey");
    await registered(h, u);
    // Each signed-out GET of the page counts on the key of the authorize step.
    for (let i = 0; i < 60; i++) expect((await h.auth.handle(pageGet(r.id))).status).toBe(302);
    const out = await callsOf(h, () =>
      h.auth.handle(optionsPost({ id: r.id }, { cookie: s.cookie })),
    );
    expect(await jsonOf(out.value)).toEqual(RATE_LIMITED);
    expect(out.calls.filter((c) => c.endsWith(":agentApproval") || c.endsWith(":passkey"))).toEqual(
      [],
    );
    expect(await approvalChallenges(h)).toEqual([]);
  });

  it("options ip (ruling P11): the route counts the passkey options on the IP of the request: the 31st from one IP is refused, another IP gets 200", async () => {
    const { h, s, u, r } = await presenceWorld("passkey");
    await registered(h, u);
    for (let i = 0; i < 30; i++)
      expect((await h.auth.handle(optionsPost({ id: r.id }, { cookie: s.cookie }))).status).toBe(
        200,
      );
    expect(
      await jsonOf(await h.auth.handle(optionsPost({ id: r.id }, { cookie: s.cookie }))),
    ).toEqual(RATE_LIMITED);
    const other = await h.auth.handle(
      optionsPost({ id: r.id }, { cookie: s.cookie, "cf-connecting-ip": OTHER_IP }),
    );
    expect(other.status).toBe(200);
  });

  it("options refused: an impersonation session: 403 impersonation_session; an anonymous session: 403 anonymous_refused", async () => {
    const sent: MailMessage[] = [];
    const { h, u, r } = await presenceWorld("passkey", {
      ...(await operatorConfig(sent)),
      anonymous: { isolateLimiter: "allow" },
    });
    await registered(h, u);
    const impersonation = await impersonationOf(h, u, sent);
    expect(
      await jsonOf(await h.auth.handle(optionsPost({ id: r.id }, { cookie: impersonation }))),
    ).toEqual({ status: 403, body: { error: "impersonation_session" } });
    const anonymous = await anonymousCookie(h);
    expect(
      await jsonOf(await h.auth.handle(optionsPost({ id: r.id }, { cookie: anonymous }))),
    ).toEqual({ status: 403, body: { error: "anonymous_refused" } });
    expect(await approvalChallenges(h)).toEqual([]);
  });

  it("lists: IMPERSONATION_REFUSED and ANONYMOUS_REFUSED hold the key", () => {
    expect(IMPERSONATION_REFUSED.has("POST /oauth/approve/passkey/options")).toBe(true);
    expect(ANONYMOUS_REFUSED.has("POST /oauth/approve/passkey/options")).toBe(true);
  });
});

describe("POST /oauth/approve with a proof of presence (plan 14d Task 2)", () => {
  it("impersonation (RF8): mode fresh, an impersonation session of U: 403 impersonation_session; R pending", async () => {
    const sent: MailMessage[] = [];
    const { h, u, r } = await presenceWorld("fresh", await operatorConfig(sent));
    const cookie = await impersonationOf(h, u, sent);
    expect(
      await jsonOf(await h.auth.handle(pagePost({ id: r.id, decision: "allow" }, { cookie }))),
    ).toEqual({ status: 403, body: { error: "impersonation_session" } });
    expect(await rowOf(h, r.id)).toEqual(r);
  });

  it("fresh ok: a sign-in 1 minute ago: 200 done; R approved", async () => {
    const { h, s, r } = await presenceWorld("fresh");
    h.clock.advance(MINUTE_MS);
    const res = await served(h, pagePost({ id: r.id, decision: "allow" }, { cookie: s.cookie }));
    expect(res).toEqual(noScriptPage(h, doneOf(h, r, "allow"), 200, true));
    expect((await rowOf(h, r.id)).state).toBe("approved");
  });

  it("fresh stale: a sign-in 6 minutes ago: the allow answers 403, the step prove of mode fresh, R pending; then the deny answers 200 done, R denied", async () => {
    const { h, s, r } = await presenceWorld("fresh");
    h.clock.advance(6 * MINUTE_MS);
    const allow = await served(h, pagePost({ id: r.id, decision: "allow" }, { cookie: s.cookie }));
    expect(allow).toEqual(noScriptPage(h, proveOf(h, r, "fresh"), 403, true));
    expect(await rowOf(h, r.id)).toEqual(r);
    const deny = await served(h, pagePost({ id: r.id, decision: "deny" }, { cookie: s.cookie }));
    expect(deny).toEqual(noScriptPage(h, doneOf(h, r, "deny"), 200, true));
    expect((await rowOf(h, r.id)).state).toBe("denied");
  });

  it("passkey ok: the fields that the page script sends (the hidden fields of the page, the assertion as JSON text in passkey, one decision allow) to the form action, with the options from the action plus /passkey/options: 200 done; R approved; the challenge is spent; the verify counts on the IP (ruling P11)", async () => {
    const { h, s, u, r } = await presenceWorld("passkey");
    const soft = await registered(h, u);
    const page = await served(h, pageGet(r.id, { cookie: s.cookie }));
    const form = formOf(page.text);
    expect(form).toEqual({
      action: "/auth/oauth/approve",
      fields: [
        ["id", r.id],
        ["passkey", ""],
      ],
    });
    // The script: fetch(form action + "/passkey/options", { id }), same origin.
    const res = await h.auth.handle(
      new Request(`${BASE_URL}${form.action}/passkey/options`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: BASE_URL,
          "cf-connecting-ip": IP,
          cookie: s.cookie,
        },
        body: JSON.stringify({ id: form.fields[0]?.[1] }),
      }),
    );
    expect(res.status).toBe(200);
    const options = RequestOptionsJson.parse(await res.json());
    const assertion = await soft.authenticate(options.challenge);
    // The script writes the JSON text into the field passkey and adds one decision allow.
    const fields = new URLSearchParams(
      form.fields.map(([k, v]): [string, string] => [
        k,
        k === "passkey" ? JSON.stringify(assertion) : v,
      ]),
    );
    fields.append("decision", "allow");
    h.meter.limits = true;
    const out = await callsOf(h, () =>
      served(
        h,
        new Request(`${BASE_URL}${form.action}`, {
          method: "POST",
          headers: {
            "content-type": "application/x-www-form-urlencoded",
            origin: BASE_URL,
            "cf-connecting-ip": IP,
            cookie: s.cookie,
          },
          body: fields.toString(),
        }),
      ),
    );
    h.meter.limits = false;
    expect(out.value).toEqual(noScriptPage(h, doneOf(h, r, "allow"), 200, true));
    expect((await rowOf(h, r.id)).state).toBe("approved");
    expect(out.calls).toContain("limit:passkey-verify:ip");
    expect((await approvalChallenges(h))[0]?.consumedAt).toEqual(h.clock.now());
  });

  it("passkey absent (D-R4): no field and the field empty: 403, the step prove of mode passkey; R pending", async () => {
    const { h, s, u, r } = await presenceWorld("passkey");
    await registered(h, u);
    for (const body of [
      { id: r.id, decision: "allow" },
      { id: r.id, decision: "allow", passkey: "" },
    ]) {
      const res = await served(h, pagePost(body, { cookie: s.cookie }));
      expect(res, JSON.stringify(body)).toEqual(
        noScriptPage(h, proveOf(h, r, "passkey"), 403, true),
      );
      expect(await rowOf(h, r.id)).toEqual(r);
    }
  });

  it("passkey deny (D-R4): the field empty with a deny: 200 done; R denied", async () => {
    const { h, s, u, r } = await presenceWorld("passkey");
    await registered(h, u);
    const res = await served(
      h,
      pagePost({ id: r.id, decision: "deny", passkey: "" }, { cookie: s.cookie }),
    );
    expect(res).toEqual(noScriptPage(h, doneOf(h, r, "deny"), 200, true));
    expect((await rowOf(h, r.id)).state).toBe("denied");
  });

  it("passkey field: an allow with text that is not JSON, JSON of 16 385 bytes, and JSON of 16 386 bytes in 8 194 characters: 400 invalid_request each; R pending; no challenge spent", async () => {
    const { h, s, u, r } = await presenceWorld("passkey");
    await registered(h, u);
    await routeOptions(h, s.cookie, r.id);
    const before = await approvalChallenges(h);
    const long = JSON.stringify("a".repeat(FIELD_MAX - 1));
    const wide = JSON.stringify("é".repeat(FIELD_MAX / 2));
    expect(new TextEncoder().encode(long).length).toBe(FIELD_MAX + 1);
    expect(new TextEncoder().encode(wide).length).toBe(FIELD_MAX + 2);
    expect(wide.length).toBeLessThan(FIELD_MAX);
    for (const field of ["{not json", long, wide])
      expect(
        await jsonOf(
          await h.auth.handle(
            pagePost({ id: r.id, decision: "allow", passkey: field }, { cookie: s.cookie }),
          ),
        ),
        field.slice(0, 12),
      ).toEqual(INVALID_REQUEST);
    expect(await rowOf(h, r.id)).toEqual(r);
    expect(await approvalChallenges(h)).toEqual(before);
  });

  it("deny ignores the field (rulings P2 and P19): a deny with text that is not JSON, and with JSON of 16 385 bytes: 200 done; the row denied", async () => {
    const { h, s, u, gid } = await presenceWorld("passkey");
    await registered(h, u);
    for (const field of ["{not json", JSON.stringify("a".repeat(FIELD_MAX - 1))]) {
      const row = await asked(h, gid);
      const res = await served(
        h,
        pagePost({ id: row.id, decision: "deny", passkey: field }, { cookie: s.cookie }),
      );
      expect(res, field.slice(0, 12)).toEqual(noScriptPage(h, doneOf(h, row, "deny"), 200, true));
      expect((await rowOf(h, row.id)).state, field.slice(0, 12)).toBe("denied");
    }
  });

  it("passkey not an object: JSON 5, null, [], and a string as the field of an allow: the engine answers approval_presence_failed, so 403 and the step prove each; R pending; no challenge spent", async () => {
    const { h, s, u, r } = await presenceWorld("passkey");
    await registered(h, u);
    await routeOptions(h, s.cookie, r.id);
    const before = await approvalChallenges(h);
    for (const field of ["5", "null", "[]", '"x"']) {
      const res = await served(
        h,
        pagePost({ id: r.id, decision: "allow", passkey: field }, { cookie: s.cookie }),
      );
      expect(res, field).toEqual(noScriptPage(h, proveOf(h, r, "passkey"), 403, true));
      expect(await rowOf(h, r.id), field).toEqual(r);
    }
    expect(await approvalChallenges(h)).toEqual(before);
  });

  it("passkey cap: valid JSON of 16 384 bytes that is no assertion: 403, the step prove; R pending", async () => {
    const { h, s, u, r } = await presenceWorld("passkey");
    await registered(h, u);
    const field = JSON.stringify("a".repeat(FIELD_MAX - 2));
    expect(new TextEncoder().encode(field).length).toBe(FIELD_MAX);
    const res = await served(
      h,
      pagePost({ id: r.id, decision: "allow", passkey: field }, { cookie: s.cookie }),
    );
    expect(res).toEqual(noScriptPage(h, proveOf(h, r, "passkey"), 403, true));
    expect(await rowOf(h, r.id)).toEqual(r);
  });

  it("field ignored: mode none and mode fresh do not read the field: a field of 20 000 bytes that is not JSON gives 200 done", async () => {
    for (const mode of ["none", "fresh"] as const) {
      const { h, s, r } = await presenceWorld(mode);
      const res = await served(
        h,
        pagePost(
          { id: r.id, decision: "allow", passkey: `{${"a".repeat(19_999)}` },
          { cookie: s.cookie },
        ),
      );
      expect(res, mode).toEqual(noScriptPage(h, doneOf(h, r, "allow"), 200, true));
      expect((await rowOf(h, r.id)).state, mode).toBe("approved");
    }
  });
});

describe("GET /oauth/approve with a proof of presence (plan 14d Task 2)", () => {
  /** The storage calls of a signed-in GET of an open approval in 0.7.0 (mode none). */
  const GET_CALLS = [
    "findOne:session",
    "findOne:user",
    "findMany:verification",
    "findOne:agentApproval",
    "findOne:agentGrant",
    "findOne:oauthClient",
  ];

  it("get none: the page input, the bytes, and the policy of 0.7.0; the storage calls of 0.7.0", async () => {
    const { h, s, c, r } = await presenceWorld("none");
    const out = await callsOf(h, () => served(h, pageGet(r.id, { cookie: s.cookie })));
    const input = askOf(
      h,
      r,
      c.id,
      { mode: "none", ready: true, hasPasskey: false, until: null, passkeyReadyAt: null },
      null,
    );
    expect(out.value).toEqual(noScriptPage(h, input, 200, false));
    expect(out.calls).toEqual(GET_CALLS);
  });

  it("get fresh: a sign-in 1 minute ago: the line with the end of the window, the Allow button, no script, noScriptPagePolicy; 6 minutes ago: no Allow button and no line; no read more than mode none", async () => {
    const { h, s, c, r } = await presenceWorld("fresh");
    const signedInAt = s.session.freshAt;
    if (!(signedInAt instanceof Date)) throw new Error("the session is not fresh");
    const until = new Date(signedInAt.getTime() + WINDOW_MS);
    h.clock.advance(MINUTE_MS);
    const ready = await callsOf(h, () => served(h, pageGet(r.id, { cookie: s.cookie })));
    expect(ready.value).toEqual(
      noScriptPage(
        h,
        askOf(
          h,
          r,
          c.id,
          { mode: "fresh", ready: true, hasPasskey: false, until, passkeyReadyAt: null },
          null,
        ),
        200,
        false,
      ),
    );
    expect(ready.value.text).toContain(
      `<p class="small">You can allow with no new sign-in before ${until.toUTCString()}.</p>`,
    );
    expect(ready.value.text).toContain(ALLOW_BUTTON);
    expect(ready.value.text.toLowerCase()).not.toContain("<script");
    expect(ready.calls).toEqual(GET_CALLS);
    h.clock.advance(5 * MINUTE_MS);
    const stale = await served(h, pageGet(r.id, { cookie: s.cookie }));
    expect(stale).toEqual(
      noScriptPage(
        h,
        askOf(
          h,
          r,
          c.id,
          { mode: "fresh", ready: false, hasPasskey: false, until: null, passkeyReadyAt: null },
          null,
        ),
        200,
        false,
      ),
    );
    expect(stale.text).not.toContain(ALLOW_BUTTON);
    expect(stale.text).not.toContain("You can allow with no new sign-in");
    expect(stale.text).toContain(
      '<button type="submit" name="decision" value="deny">Deny</button>',
    );
  });

  it("fresh edges (ruling P17, one rule with the engine): freshAt at now minus presenceMinutes, now plus 60 s, and now plus 61 s: the page shows the Allow button exactly when the allow of the same session counts", async () => {
    // The clock of this server stands behind the clock of the server that opened the session
    // (a negative age), or the window has run out (age equal to the window).
    for (const [moveMs, counts] of [
      [WINDOW_MS, false],
      [-SKEW_MS, true],
      [-(SKEW_MS + 1000), false],
    ] as const) {
      const { h, s, c, r } = await presenceWorld("fresh");
      const freshAt = s.session.freshAt;
      if (!(freshAt instanceof Date)) throw new Error("the session is not fresh");
      h.clock.advance(moveMs);
      expect(freshAt.getTime() - h.clock.now().getTime(), String(moveMs)).toBe(-moveMs);
      const page = await served(h, pageGet(r.id, { cookie: s.cookie }));
      const until = counts ? new Date(freshAt.getTime() + WINDOW_MS) : null;
      expect(page, String(moveMs)).toEqual(
        noScriptPage(
          h,
          askOf(
            h,
            r,
            c.id,
            { mode: "fresh", ready: counts, hasPasskey: false, until, passkeyReadyAt: null },
            null,
          ),
          200,
          false,
        ),
      );
      expect(page.text.includes(ALLOW_BUTTON), String(moveMs)).toBe(counts);
      const allow = await served(
        h,
        pagePost({ id: r.id, decision: "allow" }, { cookie: s.cookie }),
      );
      expect(allow.status, String(moveMs)).toBe(counts ? 200 : 403);
      expect((await rowOf(h, r.id)).state, String(moveMs)).toBe(counts ? "approved" : "pending");
    }
  });

  it("get passkey: U with no passkey: no Allow button, no script, noScriptPagePolicy; U with a passkey: the passkey button, one <script nonce=, and the script policy; one passkey read in each", async () => {
    const { h, s, u, c, r } = await presenceWorld("passkey");
    const none = await callsOf(h, () => served(h, pageGet(r.id, { cookie: s.cookie })));
    expect(none.value).toEqual(
      noScriptPage(
        h,
        askOf(
          h,
          r,
          c.id,
          { mode: "passkey", ready: false, hasPasskey: false, until: null, passkeyReadyAt: null },
          null,
        ),
        200,
        false,
      ),
    );
    expect(none.value.text.toLowerCase()).not.toContain("<script");
    expect(none.value.text).not.toContain(ALLOW_BUTTON);
    expect(none.value.text).not.toContain(PASSKEY_BUTTON);
    expect(none.calls).toEqual([...GET_CALLS, "findMany:passkey"]);
    await registered(h, u);
    const withKey = await callsOf(h, () => served(h, pageGet(r.id, { cookie: s.cookie })));
    expect(withKey.calls).toEqual([...GET_CALLS, "findMany:passkey"]);
    const [nonce, ...more] = scriptNonces(withKey.value.text);
    expect(more).toEqual([]);
    if (typeof nonce !== "string") throw new Error("no script nonce");
    expect(nonce).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(withKey.value.text).toContain(`<script nonce="${nonce}">`);
    expect(withKey.value.text).toContain(PASSKEY_BUTTON);
    expect(withKey.value.text).not.toContain(ALLOW_BUTTON);
    expect(withKey.value).toEqual({
      status: 200,
      text: defaultApprovalPage(
        askOf(
          h,
          r,
          c.id,
          { mode: "passkey", ready: true, hasPasskey: true, until: null, passkeyReadyAt: null },
          nonce,
        ),
      ),
      headers: pageHeaders(scriptPolicy(h, nonce), false),
    });
    // The step gone of the same mode and user keeps the policy with no script.
    expect(await served(h, pageGet(UNKNOWN, { cookie: s.cookie }))).toEqual(
      noScriptPage(h, { step: "gone", appName: h.config.appName }, 404, false),
    );
  });

  it("get passkey of V (hasPasskey agrees with the options route): V's passkey does not count for U", async () => {
    const { h, s, v, c, r } = await presenceWorld("passkey");
    await registered(h, v.user);
    expect(await served(h, pageGet(r.id, { cookie: s.cookie }))).toEqual(
      noScriptPage(
        h,
        askOf(
          h,
          r,
          c.id,
          { mode: "passkey", ready: false, hasPasskey: false, until: null, passkeyReadyAt: null },
          null,
        ),
        200,
        false,
      ),
    );
    expect(
      await jsonOf(await h.auth.handle(optionsPost({ id: r.id }, { cookie: s.cookie }))),
    ).toEqual({ status: 409, body: { error: "approval_presence_unavailable" } });
  });

  it("removed algorithm (ruling P17 (4)): U's only passkey has an algorithm outside passkey.algorithms: no Allow button, no script, noScriptPagePolicy; the options route answers 409 approval_presence_unavailable", async () => {
    // ES256 (-7) only. The EdDSA passkey of U comes from the deployment before the list.
    const { h, s, u, c, r } = await presenceWorld("passkey", {
      passkey: { ...RP, algorithms: [-7] },
    });
    const open = {
      ...h.config,
      passkey: h.config.passkey && { ...h.config.passkey, algorithms: null },
    };
    await registered(h, u, "EdDSA", open);
    expect(
      await h.storage.findMany("passkey", [{ field: "userId", op: "eq", value: u.id }]),
    ).toHaveLength(1);
    const page = await served(h, pageGet(r.id, { cookie: s.cookie }));
    expect(page).toEqual(
      noScriptPage(
        h,
        askOf(
          h,
          r,
          c.id,
          { mode: "passkey", ready: false, hasPasskey: false, until: null, passkeyReadyAt: null },
          null,
        ),
        200,
        false,
      ),
    );
    expect(page.text.toLowerCase()).not.toContain("<script");
    expect(page.text).not.toContain(PASSKEY_BUTTON);
    expect(
      await jsonOf(await h.auth.handle(optionsPost({ id: r.id }, { cookie: s.cookie }))),
    ).toEqual({ status: 409, body: { error: "approval_presence_unavailable" } });
    expect(await approvalChallenges(h)).toEqual([]);
  });

  it("one policy text (review M2): for one config and one nonce, each directive of the passkey state policy equals the directive of the sign-in policy; with a captcha page only script-src and frame-src differ", async () => {
    /** The directives of a policy, by name. */
    const directives = (policy: string) =>
      new Map(
        policy
          .split(";")
          .map((d) => d.trim())
          .filter((d) => d !== "")
          .map((d): [string, string] => {
            const [name = "", ...sources] = d.split(/\s+/);
            return [name, sources.join(" ")];
          }),
      );
    const CAPTCHA = "https://captcha.example";
    for (const captcha of [false, true]) {
      const { h } = await presenceWorld(
        "passkey",
        captcha
          ? {
              captcha: {
                port: {
                  verify: async () => "pass",
                  page: {
                    scriptSrc: `${CAPTCHA}/a.js`,
                    widgetHtml: "<div></div>",
                    responseField: "captcha",
                    cspSources: [CAPTCHA],
                  },
                },
              },
            }
          : {},
      );
      const signIn =
        signInPageResponse(h.config, "/auth/oauth/approve").headers.get(
          "content-security-policy",
        ) ?? "";
      const [nonce] = policyNonces(signIn);
      if (nonce === undefined) throw new Error("the sign-in policy has no nonce");
      const approve = directives(noncePagePolicy(h.config, nonce));
      // The sign-in page adds the sources of the captcha widget (plan 12b): its script origin to
      // script-src, and its frame in frame-src. The approve page has no captcha, so it has neither.
      const expected = new Map(approve);
      if (captcha) {
        expected.set("script-src", `${approve.get("script-src")} ${CAPTCHA}`);
        expected.set("frame-src", CAPTCHA);
      }
      expect(directives(signIn), String(captcha)).toEqual(expected);
      expect([...approve.keys()]).toEqual([
        "default-src",
        "script-src",
        "style-src",
        "connect-src",
        "form-action",
        "base-uri",
        "frame-ancestors",
      ]);
    }
  });

  it("one nonce (RF6): two GETs: the policy holds exactly one nonce, equal to the nonce of the one <script tag of the body, connect-src 'self', and form-action of formAction; the two nonces differ", async () => {
    const { h, s, u, r } = await presenceWorld("passkey");
    await registered(h, u);
    const nonces: string[] = [];
    for (let i = 0; i < 2; i++) {
      const page = await served(h, pageGet(r.id, { cookie: s.cookie }));
      const policy = page.headers["content-security-policy"];
      const found = policyNonces(policy);
      expect(found).toHaveLength(1);
      expect(scriptNonces(page.text)).toEqual(found);
      expect(policy).toContain("script-src 'nonce-");
      expect(policy).toContain("connect-src 'self'");
      expect(policy).toContain(`form-action ${formAction(h.config)};`);
      expect(policy).not.toContain("unsafe-eval");
      nonces.push(found[0] ?? "");
    }
    expect(nonces[0]).not.toBe(nonces[1]);
  });
});

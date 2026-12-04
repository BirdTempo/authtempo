import type { ResolvedConfig, ResolvedSso } from "../../config.js";
import { holdsBadText } from "../../http/body-text.js";
import { safeNext } from "../../http/safe-next.js";
import { ipKey } from "../../limiter/ip-key.js";
import { limit } from "../../limiter/limit.js";
import { withSecrets } from "../../observe/observer.js";
import {
  constantTimeEqual,
  randomBase64Url,
  randomToken,
  sha256Base64Url,
  sha256Hex,
} from "../../primitives/crypto.js";
import { isPublicHost } from "../../primitives/host.js";
import { newId } from "../../primitives/ids.js";
import { readCapped } from "../../primitives/read-capped.js";
import { hasControlChar } from "../../primitives/text.js";
import { fail, ok, type Result } from "../../result.js";
import type { SsoConnectionRow, SsoTestRunRow } from "../../schema.js";
import { discover, type OidcEndpoints, oidcProvider } from "../../social/oidc.js";
import { buildQuery, type OidcProvider, stringClaim } from "../../social/provider.js";
import type { SignInChallenge } from "../second-factor.js";
import { exchangeProviderCode, OAUTH_STATE_PREFIX, type SocialComplete } from "../social.js";
import { validImageUrl, validUserName } from "../users.js";
import { connectionSecret, type OidcStored, tokenAuthOf } from "./connections.js";
import { kindOn } from "./discover.js";
import { noteSignIn } from "./expiry.js";
import { resolveSsoUser, type SsoProfile, type SsoSignedIn } from "./resolve.js";
import { startSaml } from "./saml-sp.js";
import { setupRefused } from "./setup-events.js";
import type { OidcStep } from "./steps.js";
import { failTestRun, passTestRun, pendingRun, type SsoTestDone } from "./test-run-store.js";

/**
 * The OIDC sign-in of one SSO connection (plan 12d Task 4, spec 30 item 6).
 * It follows the social flow of section 8.3: the `oauth-state` row, PKCE,
 * the nonce, and the binding cookie. The connection lives in the database,
 * so its redirect URI and its state name the connection id.
 */

/** The most discovery results that one isolate keeps (spec 30 item 6). */
export const SSO_DISCOVERY_MAX = 500;
/** How long one isolate keeps a discovery result. */
export const SSO_DISCOVERY_TTL_MS = 60 * 60 * 1000;

/*
 * The byte caps of the three IdP answers that a connection reads (review m2
 * of plan 12d Task 4b). A tenant names the IdP host, so core bounds each
 * read through `readCapped`, as the DoH answer of the domain proof (16 KB).
 * An IdP document is larger than one TXT answer, so each cap is 64 KiB.
 * The value is an estimate with room: no test reads a real IdP.
 */
/** The byte cap of the discovery document of a connection. */
export const SSO_DISCOVERY_BODY_MAX = 65_536;
/** The byte cap of the token answer of a connection: the ID token, the access token, and the refresh token. */
export const SSO_TOKEN_BODY_MAX = 65_536;
/** The byte cap of the JWKS of a connection. */
export const SSO_JWKS_BODY_MAX = 65_536;

const STATE_RE = /^os_[A-Za-z0-9_-]{43}$/;
const STATE_TTL_MS = 10 * 60_000;
/** `sso-start:ip`: 30 per 15 minutes (spec 30 item 23). */
const START_LIMIT = { seconds: 15 * 60, max: 30 };
/** The identity key of a subject, as the social bound of plan 9c. */
const SUBJECT_MAX = 255;

/** The state row's `identifier` of a connection. The colon is outside `PROVIDER_NAME_RE`, so no social provider has it. */
function stateIdentifier(connectionId: string): string {
  return `sso:${connectionId}`;
}

/** What the start writes into the state row. */
interface SsoStateData {
  verifier: string;
  nonceHash: string;
  bindHash: string;
  next: string;
  connectionId: string;
  /** The pending test run that this state belongs to. Only a test start writes it (plan 13a Task 7). */
  testRunId?: string;
}

/**
 * What a test start does before the state row (plan 13a Task 7): it checks who may test this
 * row, then writes the pending run row. The start of a real sign-in has no such step.
 */
export interface SsoTestStart {
  prepare(row: SsoConnectionRow): Promise<Result<{ runId: string }>>;
}

/** The callback of an OIDC connection: `SocialComplete` with the connection id in place of the provider. */
export type SsoOidcComplete = Omit<SocialComplete, "provider" | "user" | "sessionToken"> & {
  connectionId: string;
};

/** A test seam (plan 12d Task 4): it reads the profile before the resolution. Core passes none. */
export interface SsoOidcSeam {
  onProfile?: (profile: SsoProfile) => void;
}

/** One discovery result, with the issuer that it is for. */
interface Discovered {
  issuer: string;
  endpoints: OidcEndpoints;
  expiresAt: number;
}

/**
 * The discovery results of this isolate, by connection id. A `Map` keeps
 * insert order, so its first key is the oldest entry. An entry holds the
 * issuer that it read. An update of the issuer in another isolate makes the
 * entry miss here. So no old endpoint serves a new issuer.
 */
const discovered = new Map<string, Discovered>();

/** A signal that never aborts, for a call that passes none. */
const NO_SIGNAL = new AbortController().signal;

/**
 * A fetch whose answer body goes through `readCapped`. A body past `max`
 * bytes, a body that is not UTF-8, or an abort throws. So the caller fails
 * as on a network error. The answer is a new response with the status and
 * the content type of the original.
 */
function cappedFetch(fetchFn: typeof fetch, max: number): typeof fetch {
  return async (input, init) => {
    const res = await fetchFn(input, init);
    const text = await readCapped(res, max, init?.signal ?? NO_SIGNAL);
    if (text === null) throw new Error(`the answer is past ${max} bytes, not UTF-8, or late`);
    const type = res.headers.get("content-type");
    return new Response(text, {
      status: res.status,
      headers: type === null ? {} : { "content-type": type },
    });
  };
}

/**
 * The capped JWKS fetch of each `sso.fetch`, made once. The jwt seam keeps
 * one key set per JWKS URL and fetch. A new function per call would make a
 * new set and a new JWKS read for each sign-in.
 */
const jwksFetches = new WeakMap<typeof fetch, typeof fetch>();

function jwksFetchOf(fetchFn: typeof fetch): typeof fetch {
  let capped = jwksFetches.get(fetchFn);
  if (!capped) {
    capped = cappedFetch(fetchFn, SSO_JWKS_BODY_MAX);
    jwksFetches.set(fetchFn, capped);
  }
  return capped;
}

/** Removes the discovery result of one connection (an update or a delete of the row). */
export function dropDiscovery(connectionId: string): void {
  discovered.delete(connectionId);
}

/** The redirect URI of a connection: `<baseURL><basePath>/sso/<connectionId>/callback`. */
export function ssoCallbackUrl(config: ResolvedConfig, connectionId: string): string {
  return `${config.baseURL}${config.basePath}/sso/${connectionId}/callback`;
}

/** A value, or the name of the step that failed. */
type Stepped<T> = { ok: true; value: T } | { ok: false; step: OidcStep };

/**
 * The one fault event of a refused step (Global Constraints of plan 12d):
 * the connection id and the step. The IP is an address input, so only the
 * include rule writes it (plan 12h). A step after the read of the connection
 * also names its organization (plan 13b, C9).
 */
function refused(
  config: ResolvedConfig,
  connectionId: string,
  organizationId: string | undefined,
  step: OidcStep,
  ip: string | null,
): Result<never> {
  // An absent organization adds no key: the check of the event rejects an undefined id.
  config.observe.emit({
    name: "sso.failed",
    connectionId,
    ...(organizationId === undefined ? {} : { organizationId }),
    step,
    ip,
  });
  return fail("sso_failed");
}

/** A discovered endpoint: an https URL of a public host with no credentials (plan 12d deviation 7). */
function publicEndpoint(config: ResolvedConfig, value: string): boolean {
  const u = new URL(value);
  return u.username === "" && u.password === "" && isPublicHost(u.hostname, config.baseURLs);
}

/** The endpoints of a row with no `endpoints`: the kept result, or a read of the issuer's document. */
async function discoveredEndpoints(
  config: ResolvedConfig,
  sso: ResolvedSso,
  row: SsoConnectionRow,
  issuer: string,
): Promise<Stepped<OidcEndpoints>> {
  const now = config.clock.now().getTime();
  const kept = discovered.get(row.id);
  if (kept && kept.issuer === issuer && kept.expiresAt > now)
    return { ok: true, value: kept.endpoints };
  discovered.delete(row.id);
  // `discover` refuses a document whose issuer is not this issuer, so another tenant's document fails.
  const endpoints = await discover(
    config.observe,
    "sso",
    issuer,
    cappedFetch(sso.fetch, SSO_DISCOVERY_BODY_MAX),
  );
  if (!endpoints) return { ok: false, step: "discovery" };
  // The document is on the tenant's host, and core fetches these URLs (spec 30 item 5).
  if (
    ![endpoints.authorizeUrl, endpoints.tokenUrl, endpoints.jwksUrl].every((u) =>
      publicEndpoint(config, u),
    )
  )
    return { ok: false, step: "discovery_host" };
  const oldest = discovered.size >= SSO_DISCOVERY_MAX ? discovered.keys().next().value : undefined;
  if (oldest !== undefined) discovered.delete(oldest);
  discovered.set(row.id, { issuer, endpoints, expiresAt: now + SSO_DISCOVERY_TTL_MS });
  return { ok: true, value: endpoints };
}

/**
 * The provider of a row with the step of its failure: `secret`,
 * `discovery`, or `discovery_host`. `secret` is the opened client secret,
 * for the scrub of the events of the callback. A failure after the open
 * answers it too, so the refusal scrubs it (ruling 83 l2b of plan 12d).
 * The discovery emits through the scrub of the opened secret.
 */
async function providerOf(
  config: ResolvedConfig,
  sso: ResolvedSso,
  row: SsoConnectionRow,
): Promise<
  | { ok: true; value: OidcProvider; secret: string }
  | { ok: false; step: OidcStep; secret: string | null }
> {
  const c = row.config as unknown as OidcStored;
  const clientSecret = await connectionSecret(config, row);
  if (clientSecret === null) return { ok: false, step: "secret", secret: null };
  let endpoints = c.endpoints;
  if (!endpoints) {
    const found = await discoveredEndpoints(
      withSecrets(config, [clientSecret]),
      sso,
      row,
      c.issuer,
    );
    if (!found.ok) return { ...found, secret: clientSecret };
    endpoints = found.value;
  }
  // The name is a log name only: `ssoCallbackUrl` gives the redirect URI.
  const provider = oidcProvider({
    name: "sso",
    label: row.label,
    issuer: c.issuer,
    clientId: c.clientId,
    clientSecret,
    scope: c.scope,
    endpoints,
  });
  // With endpoints, `oidcProvider` builds the provider and never a discovery entry.
  return provider.kind === "oidc"
    ? { ok: true, value: provider, secret: clientSecret }
    : { ok: false, step: "discovery", secret: clientSecret };
}

/** The connection row of a sign-in, or `sso_not_configured`: no row, a row that is off, or a kind that is off. */
async function liveConnection(
  config: ResolvedConfig,
  connectionId: string,
): Promise<Result<{ sso: ResolvedSso; row: SsoConnectionRow }>> {
  const sso = config.sso;
  if (!sso) return fail("sso_not_configured");
  const row = await config.storage.findOne("ssoConnection", [
    { field: "id", op: "eq", value: connectionId },
  ]);
  if (!row?.enabled) return fail("sso_not_configured");
  // A kind that is off signs in no one (`sso.oidc`, `sso.saml`).
  if (!kindOn(sso, row.kind)) return fail("sso_not_configured");
  return ok({ sso, row });
}

/**
 * The connection row of a test run: any state, a draft too, but the kind must be on. Core
 * writes no session from a test run, so a row that is off is safe to test.
 */
async function testConnection(
  config: ResolvedConfig,
  connectionId: string,
): Promise<Result<{ sso: ResolvedSso; row: SsoConnectionRow }>> {
  const sso = config.sso;
  if (!sso) return fail("sso_not_configured");
  const row = await config.storage.findOne("ssoConnection", [
    { field: "id", op: "eq", value: connectionId },
  ]);
  if (!row || !kindOn(sso, row.kind)) {
    // Only a test start reads here. The answer is the one of no credential, so the event names it.
    setupRefused(config, "test_connection");
    return fail("sso_not_configured");
  }
  return ok({ sso, row });
}

/**
 * The start of an SSO sign-in (plan 12d Task 4 Behavior 4). The limit
 * `sso-start:ip` comes first, so it bounds the discovery reads. The row
 * must exist and be enabled, else `sso_not_configured`. The state row has
 * the identifier `sso:<connectionId>` and lives 10 minutes. The answer is
 * the authorize URL and the clear binding value for the cookie. A SAML
 * connection goes to `startSaml` (plan 12d Task 8).
 */
export async function startSso(
  config: ResolvedConfig,
  input: {
    connectionId: string;
    next?: string | undefined;
    ip: string | null;
    /** A test run of a draft (plan 13a Task 7). Only `startTestRun` passes it. */
    test?: SsoTestStart;
  },
): Promise<Result<{ location: string; bindToken: string }>> {
  if (!(await limit(config, "sso-start:ip", ipKey(input.ip), START_LIMIT)))
    return fail("rate_limited");
  // A test run reads a connection in any state, a draft too. A real sign-in needs `enabled`.
  const found = input.test
    ? await testConnection(config, input.connectionId)
    : await liveConnection(config, input.connectionId);
  if (!found.ok) return found;
  const { sso, row } = found.value;
  let runId: string | undefined;
  if (input.test) {
    const prepared = await input.test.prepare(row);
    if (!prepared.ok) return prepared;
    runId = prepared.value.runId;
  }
  const started = await beginSso(config, sso, row, input, runId);
  // A start that fails after the run row is written leaves no run: the person sees no IdP page.
  if (!started.ok && runId !== undefined)
    await config.storage.delete("ssoTestRun", [{ field: "id", op: "eq", value: runId }]);
  return started;
}

/** The part of the start after the limit and the connection: the AuthnRequest or the OIDC state. */
async function beginSso(
  config: ResolvedConfig,
  sso: ResolvedSso,
  row: SsoConnectionRow,
  input: { next?: string | undefined; ip: string | null },
  runId: string | undefined,
): Promise<Result<{ location: string; bindToken: string }>> {
  // A SAML connection sends an AuthnRequest (plan 12d Task 8).
  if (row.kind === "saml") return startSaml(config, row, input, runId);
  const provider = await providerOf(config, sso, row);
  // A refusal after the open of the secret scrubs it (ruling 83 l2b of plan 12d).
  if (!provider.ok)
    return refused(
      withSecrets(config, [provider.secret]),
      row.id,
      row.organizationId,
      provider.step,
      input.ip,
    );
  const now = config.clock.now();
  const state = randomToken(OAUTH_STATE_PREFIX);
  const verifier = randomBase64Url(32);
  const nonce = randomBase64Url(32);
  const bindToken = randomBase64Url(32);
  const data: SsoStateData = {
    verifier,
    nonceHash: await sha256Hex(nonce),
    bindHash: await sha256Hex(bindToken),
    next: safeNext(input.next),
    connectionId: row.id,
    ...(runId === undefined ? {} : { testRunId: runId }),
  };
  await config.storage.create("verification", {
    id: newId(now),
    purpose: "oauth-state",
    identifier: stateIdentifier(row.id),
    valueHash: await sha256Hex(state),
    expiresAt: new Date(now.getTime() + STATE_TTL_MS),
    consumedAt: null,
    data: { ...data },
    createdAt: now,
    updatedAt: now,
    secretVersion: config.keyring.current,
  });
  const query = buildQuery({
    client_id: provider.value.clientId,
    redirect_uri: ssoCallbackUrl(config, row.id),
    response_type: "code",
    scope: provider.value.scope,
    state,
    nonce,
    code_challenge: await sha256Base64Url(verifier),
    code_challenge_method: "S256",
  });
  return ok({ location: `${provider.value.authorizeUrl}?${query}`, bindToken });
}

/** The strings of a list claim, or `[]` when the claim is not a list. */
function stringList(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === "string") : [];
}

/**
 * The profile of verified claims (plan 12d Task 4 Behavior 5), or null for
 * a bad subject. A bad name or image is dropped, as the social bound does.
 * `email_verified` is never read.
 */
function profileOf(claims: Record<string, unknown>): SsoProfile | null {
  const subject = claims.sub;
  if (
    typeof subject !== "string" ||
    subject.length < 1 ||
    subject.length > SUBJECT_MAX ||
    hasControlChar(subject) ||
    holdsBadText(subject) ||
    subject.trim().length === 0
  )
    return null;
  const name = stringClaim(claims, "name");
  const image = stringClaim(claims, "picture");
  return {
    subject,
    email: stringClaim(claims, "email"),
    name: name !== null && validUserName(name) ? name : null,
    image: image !== null && validImageUrl(image) ? image : null,
    amr: stringList(claims.amr),
    acr: typeof claims.acr === "string" ? claims.acr : null,
    // SAML fields: an OIDC sign-in has neither.
    authnContext: null,
    sessionNotOnOrAfter: null,
  };
}

/**
 * The callback of an OIDC connection (plan 12d Task 4 Behavior 5), in the
 * order of `completeSocial`. One conditional update spends the state row
 * first, so a replayed callback fails before any network call. Then the
 * state must name the connection of the path, and the binding cookie must
 * match. Then the code exchange with the connection's redirect URI, the ID
 * token through the jwt seam, and the nonce. Each failure answers
 * `sso_failed` with one `sso.failed` event that names the step.
 */
export async function completeSsoOidc(
  config: ResolvedConfig,
  input: SsoOidcComplete,
  seam: SsoOidcSeam = {},
): Promise<Result<SsoSignedIn | SignInChallenge | SsoTestDone>> {
  const trace: OidcTrace = { run: null, step: null, connection: null };
  const r = await runOidc(config, input, seam, trace);
  if (r.ok) return r;
  // A real sign-in that failed at a step of the connection writes its status (plan 13b Task 9).
  if (trace.run === null) {
    if (trace.connection && trace.step) await noteSignIn(config, trace.connection, trace.step);
    return r;
  }
  // A test run that failed ends in a `failed` row with the closed step of the failure. The page
  // of the run shows the help line. A test run writes no status.
  // `oauth_denied` is a refusal at the IdP, the step `code`. Any other failure with no step is a
  // connection that changed after the start, the step `state_connection`.
  const step = trace.step ?? (r.code === "oauth_denied" ? "code" : "state_connection");
  return ok({ test: await failTestRun(config, trace.run, step) });
}

/**
 * What the callback learns on its way: the pending test run of its state, the last refused
 * step, and the connection after its check.
 */
interface OidcTrace {
  run: SsoTestRunRow | null;
  step: OidcStep | null;
  connection: SsoConnectionRow | null;
}

async function runOidc(
  config: ResolvedConfig,
  input: SsoOidcComplete,
  seam: SsoOidcSeam,
  trace: OidcTrace,
): Promise<Result<SsoSignedIn | SignInChallenge | SsoTestDone>> {
  const id = input.connectionId;
  const no = (step: OidcStep) => {
    trace.step = step;
    return refused(config, id, undefined, step, input.ip);
  };
  const state = input.state ?? "";
  if (!STATE_RE.test(state)) return no("state");
  const now = config.clock.now();
  const row = await config.storage.findOne("verification", [
    { field: "valueHash", op: "eq", value: await sha256Hex(state) },
    { field: "purpose", op: "eq", value: "oauth-state" },
  ]);
  if (!row) return no("state");
  const spent = await config.storage.update(
    "verification",
    [
      { field: "id", op: "eq", value: row.id },
      { field: "consumedAt", op: "eq", value: null },
      { field: "expiresAt", op: "gt", value: now },
    ],
    { consumedAt: now, updatedAt: now },
  );
  if (spent !== 1) return no("state");
  // From here the state is spent. Every failure below sends the person back to start again.
  if (row.identifier !== stateIdentifier(id)) return no("state_connection");
  const data = row.data as SsoStateData | null;
  // The start writes this form into every row of the identifier `sso:<id>`; the check narrows the type.
  if (!data || typeof data.verifier !== "string") return no("state");
  if (!input.bindToken || !constantTimeEqual(await sha256Hex(input.bindToken), data.bindHash))
    return no("binding");
  // The binding holds, so this browser started the test. Only now may a failure end its run: a
  // stolen state with no binding cookie cannot fail the run of another person.
  if (data.testRunId !== undefined) {
    const run = await pendingRun(config, data.testRunId);
    if (!run || run.connectionId !== id) return no("state");
    trace.run = run;
  }
  if (input.error) {
    config.observe.emit({ name: "sso.denied", connectionId: id, ip: input.ip });
    return fail("oauth_denied");
  }
  if (!input.code) return no("code");
  const live = trace.run ? await testConnection(config, id) : await liveConnection(config, id);
  if (!live.ok) return live;
  const { sso, row: connection } = live.value;
  // The run names the organization of the connection that it tested.
  if (trace.run && connection.organizationId !== trace.run.organizationId)
    return fail("sso_not_configured");
  // A state row of `sso:<id>` comes from an OIDC start; a kind change is not possible (Task 3).
  if (connection.kind !== "oidc") return fail("sso_not_configured");
  trace.connection = connection;
  const provider = await providerOf(config, sso, connection);
  // The discovery refusals come after the open of the secret: they scrub it (ruling 83 l2b).
  if (!provider.ok) {
    trace.step = provider.step;
    return refused(
      withSecrets(config, [provider.secret]),
      id,
      connection.organizationId,
      provider.step,
      input.ip,
    );
  }
  const p = provider.value;
  // From here each event of the request scrubs the opened client secret too (plan 12d on 12h).
  const scrubbed = withSecrets(config, [provider.secret]);
  // The refusals from here emit through the scrub of the opened secret too (ruling 81 l2).
  const refuse = (step: OidcStep) => {
    trace.step = step;
    return refused(scrubbed, id, connection.organizationId, step, input.ip);
  };
  // Each IdP call goes through `sso.fetch` with its byte cap (plan 12d), the JWKS read too.
  const token = await exchangeProviderCode(
    scrubbed,
    p,
    input.code,
    data.verifier,
    now,
    ssoCallbackUrl(config, id),
    cappedFetch(sso.fetch, SSO_TOKEN_BODY_MAX),
    tokenAuthOf(connection.config as unknown as OidcStored),
  );
  if (token === null) return refuse("exchange");
  let claims: Record<string, unknown>;
  try {
    claims = await scrubbed.jwt.verifyIdToken({
      token,
      jwksUrl: p.jwksUrl,
      issuer: p.issuer,
      audience: p.clientId,
      now,
      fetch: jwksFetchOf(sso.fetch),
    });
  } catch {
    return refuse("id_token");
  }
  const nonce = claims.nonce;
  if (typeof nonce !== "string" || !constantTimeEqual(await sha256Hex(nonce), data.nonceHash))
    return refuse("nonce");
  const profile = profileOf(claims);
  if (!profile) return refuse("subject");
  seam.onProfile?.(profile);
  // A test run stops here. It never reaches the sign-in resolution: no user, identity, session,
  // SCIM row, sign-in audit row, or `sign_in` event (plan 13a Task 7).
  if (trace.run)
    return ok({ test: await passTestRun(config, trace.run, profile, Object.keys(claims)) });
  return resolveSsoUser(scrubbed, connection, profile, {
    next: safeNext(data.next),
    ip: input.ip,
    userAgent: input.userAgent,
    trustDevice: input.trustDevice,
  });
}

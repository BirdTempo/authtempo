import { describe, expect, it } from "vitest";
import { DEVICE_GRANT } from "../src/engine/oauth-device.js";
import { ACCESS_TOKEN_URN, EXCHANGE_GRANT } from "../src/engine/oauth-grant-types.js";
import { DELEGATE_SCOPE_TEXT } from "../src/engine/oauth-result.js";
import type { TokenAnswer } from "../src/engine/oauth-token.js";
import { decodeJws } from "../src/primitives/jwk.js";
import type { StorageAdapter } from "../src/storage/port.js";
import { BASE_URL, get, post, recordCredential } from "./helpers.js";
import {
  approvedDevice,
  authorizeGet,
  basicHeader,
  consentPost,
  oauthHandle,
  pkce,
  REDIRECT,
  RESOURCE,
  requestIdOf,
  signedIn,
  tokenPost,
} from "./oauth-helpers.js";
import { dpopKey } from "./support/dpop-key.js";

/**
 * The consent to the built-in scope `delegate` is a fact of its own (plan
 * 14a, ruling T17-R1, ruling T19-R1). With `agents: false` an app may own a
 * scope named `delegate`. A consent of that time holds the string, but the
 * user never saw the built-in text. `oauthConsent.delegateAt` holds the time
 * when the user approved the built-in text. While `agents` is on, the
 * consent check and each grant for another client need it. A refresh serves
 * the stored string (ruling T19-R1): the delegation is the gate.
 */

const SCOPES = { read: "Read your mail", write: "Change your mail" };
/** The app scope of the time of `agents: false`. */
const OWN = { ...SCOPES, delegate: "Hand work to a helper" };
const PLAIN = ["authorization_code", "refresh_token"];
const FULL = [...PLAIN, EXCHANGE_GRANT];
/** The redirect of B: another host. */
const OTHER_REDIRECT = "https://agent.example.net/callback";

type Tokens = TokenAnswer & { issued_token_type?: string };
type Handle = ReturnType<typeof oauthHandle>;
interface Client {
  id: string;
  auth: string | null;
}

/**
 * One storage and one clock, with a handle of `agents` on and a handle of
 * `agents: false` and the app scope `delegate` on them. So the world changes
 * its config between two steps, as an app that turns `agents` on. `log.calls`
 * gets each call of the storage as `method:model` while it is not null.
 */
function shared() {
  const outer = oauthHandle();
  const base = outer.storage;
  const log: { calls: string[] | null } = { calls: null };
  const wrapped = new Proxy(base, {
    get(target, key, receiver) {
      const value = Reflect.get(target, key, receiver) as unknown;
      if (typeof value !== "function") return value;
      return (...args: unknown[]) => {
        log.calls?.push(`${String(key)}:${typeof args[0] === "string" ? args[0] : ""}`);
        return (value as (...a: unknown[]) => Promise<unknown>).apply(target, args);
      };
    },
  }) as StorageAdapter;
  // `bare`: agents off and no app scope `delegate` (ruling T19-R5).
  const make = (agents: boolean, scopes: Record<string, string>): Handle => ({
    ...oauthHandle({
      oauth: {
        resources: [RESOURCE],
        scopes,
        registration: { cimd: false, dynamic: true },
        device: {},
      },
      storage: wrapped,
      clock: outer.clock,
      ...(agents ? {} : { agents: false }),
    }),
    storage: base,
    clock: outer.clock,
  });
  return {
    on: make(true, SCOPES),
    off: make(false, OWN),
    bare: make(false, SCOPES),
    // `narrow`: agents on, and the config dropped the app scope `write` (ruling T19-R6).
    narrow: make(true, { read: SCOPES.read }),
    storage: base,
    clock: outer.clock,
    log,
  };
}
type World = ReturnType<typeof shared>;

async function clientOf(
  h: Handle,
  grantTypes: string[],
  kind: "public" | "confidential" = "confidential",
  redirect = REDIRECT,
): Promise<Client> {
  const made = await h.auth.api.oauth?.clients.create({
    name: kind === "public" ? "Helper app" : "Mail app",
    authMethod: kind === "public" ? "none" : "client_secret_basic",
    redirectUris: [redirect],
    grantTypes,
  });
  if (!made?.ok) throw new Error(made?.error ?? "oauth is off");
  if (kind === "public") return { id: made.value.client.id, auth: null };
  const secret = made.value.clientSecret;
  if (!secret) throw new Error("create answered no secret");
  return {
    id: made.value.client.id,
    auth: basicHeader(made.value.client.id, recordCredential(secret)),
  };
}

/** The app turns `agents` on and gives C the exchange grant. */
async function exchangeGrantFor(w: World, c: Client) {
  const updated = await w.on.auth.api.oauth?.clients.update({ clientId: c.id, grantTypes: FULL });
  if (!updated?.ok) throw new Error(updated?.error ?? "oauth is off");
}

function request(c: Client, body: Record<string, string>): Request {
  return tokenPost(
    c.auth === null ? { ...body, client_id: c.id } : body,
    c.auth !== null ? { authorization: c.auth } : {},
  );
}

async function tokens(res: Response): Promise<Tokens> {
  if (res.status !== 200) throw new Error(`token answered ${res.status}: ${await res.text()}`);
  const t = (await res.json()) as Tokens;
  recordCredential(t.access_token);
  if (t.refresh_token) recordCredential(t.refresh_token);
  return t;
}

/** The authorize GET of `scope`: the consent page (200 and its held id) or a redirect. */
async function authorize(
  h: Handle,
  cookie: string,
  c: Client,
  scope: string,
  prompt?: string,
): Promise<{ status: number; html: string; location: URL | null; verifier: string }> {
  const p = await pkce();
  const res = await h.auth.handle(
    authorizeGet(
      { clientId: c.id, challenge: p.challenge, scope, ...(prompt ? { prompt } : {}) },
      cookie,
    ),
  );
  const location = res.headers.get("location");
  return {
    status: res.status,
    html: res.status === 200 ? await res.text() : "",
    location: location === null ? null : new URL(location),
    verifier: p.verifier,
  };
}

/** The allow of a consent page: the code of the redirect. */
async function allow(h: Handle, cookie: string, html: string): Promise<string> {
  const done = await h.auth.handle(
    consentPost({ request_id: requestIdOf(html), decision: "allow" }, { cookie }),
  );
  const code = new URL(done.headers.get("location") ?? "about:blank").searchParams.get("code");
  if (!code) throw new Error(`the allow answered ${done.status} with no code`);
  return recordCredential(code);
}

/** The code of a redirect that came with no consent page. */
function codeOf(step: { status: number; location: URL | null }): string {
  const code = step.location?.searchParams.get("code");
  if (step.status !== 302 || !code) throw new Error(`authorize answered ${step.status}, no code`);
  return recordCredential(code);
}

const exchange = (h: Handle, c: Client, code: string, verifier: string) =>
  h.auth.handle(
    request(c, {
      grant_type: "authorization_code",
      code,
      code_verifier: verifier,
      redirect_uri: REDIRECT,
      resource: RESOURCE,
    }),
  );

/** The user tokens of C for `scope`: the authorize step, the allow of the page, and the exchange. */
async function approved(h: Handle, cookie: string, c: Client, scope: string, prompt?: string) {
  const step = await authorize(h, cookie, c, scope, prompt);
  expect(step.status).toBe(200);
  return tokens(await exchange(h, c, await allow(h, cookie, step.html), step.verifier));
}

const refresh = (h: Handle, c: Client, rt: string | undefined) =>
  h.auth.handle(request(c, { grant_type: "refresh_token", refresh_token: rt ?? "" }));

/** A delegation of C: for B with `target_client_id` and a key, or for C itself. */
function delegation(c: Client, subject: string, extra: Record<string, string> = {}): Request {
  return request(c, {
    grant_type: EXCHANGE_GRANT,
    subject_token: subject,
    subject_token_type: ACCESS_TOKEN_URN,
    scope: "read",
    purpose: "sort mail",
    agent_name: "sorter",
    ...extra,
  });
}

async function forB(h: Handle, c: Client, b: Client, subject: string) {
  const k = await dpopKey();
  return h.auth.handle(delegation(c, subject, { target_client_id: b.id, dpop_jkt: k.jkt }));
}

const answer = async (res: Response) => ({
  status: res.status,
  body: (await res.json()) as Record<string, unknown>,
});

async function consentOf(w: World, userId: string, clientId: string) {
  const row = await w.storage.findOne("oauthConsent", [
    { field: "userId", op: "eq", value: userId },
    { field: "clientId", op: "eq", value: clientId },
  ]);
  if (!row) throw new Error("no consent");
  return row;
}

const grantRows = (w: World) => w.storage.findMany("agentGrant", []);
const scopeOf = (jwt: string) => String(decodeJws(jwt)?.payload.scope);

/** The scopes of the consent of C on the grants page of `h`. */
async function listed(h: Handle, cookie: string): Promise<unknown> {
  const res = await h.auth.handle(get("/auth/oauth/grants", { cookie }));
  const body = (await res.json()) as { grants: { scopes: string[] }[] };
  return body.grants.map((g) => g.scopes);
}

/**
 * A user U, a client C of the code grant, and the consent of U for C to
 * `read delegate offline_access` from the time of `agents: false`: the page
 * showed the app text. Then the app turns `agents` on and gives C the
 * exchange grant; B is another client.
 */
async function oldConsent() {
  const w = shared();
  const s = await signedIn(w.off);
  const c = await clientOf(w.off, PLAIN);
  const step = await authorize(w.off, s.cookie, c, "read delegate offline_access");
  expect(step.status).toBe(200);
  expect(step.html).toContain("Hand work to a helper");
  expect(step.html).not.toContain(DELEGATE_SCOPE_TEXT);
  const old = await tokens(
    await exchange(w.off, c, await allow(w.off, s.cookie, step.html), step.verifier),
  );
  expect(old.scope).toBe("read delegate offline_access");
  w.clock.advance(2_000);
  await exchangeGrantFor(w, c);
  const b = await clientOf(w.on, PLAIN, "public", OTHER_REDIRECT);
  return { w, s, c, b, old };
}

describe("the consent to the built-in delegate (plan 14a, ruling T17-R1)", () => {
  it("finding I1: a consent of the app scope delegate gives no grant for B until the user approves the built-in text", async () => {
    const { w, s, c, b, old } = await oldConsent();
    // With agents off, no path writes a date: the create and a merge of the app scope.
    expect((await consentOf(w, s.user.id, c.id)).delegateAt).toBeNull();
    // The refresh serves the stored string (ruling T19-R1). The delegation is the gate.
    const fresh = await tokens(await refresh(w.on, c, old.refresh_token));
    expect(fresh.scope).toBe("read delegate offline_access");
    // The new access token, and the token from the time of agents off, give B nothing.
    for (const subject of [fresh.access_token, old.access_token])
      expect(await answer(await forB(w.on, c, b, subject))).toEqual({
        status: 400,
        body: { error: "invalid_scope" },
      });
    expect(await grantRows(w)).toEqual([]);
    // The authorize shows the consent page with the built-in text.
    w.clock.advance(2_000);
    const step = await authorize(w.on, s.cookie, c, "read delegate");
    expect(step.status).toBe(200);
    expect(step.html).toContain(DELEGATE_SCOPE_TEXT);
    const code = await allow(w.on, s.cookie, step.html);
    expect((await consentOf(w, s.user.id, c.id)).delegateAt).toEqual(w.clock.now());
    // The next authorize shows no page, and the token of the approve gives B a grant.
    const again = await authorize(w.on, s.cookie, c, "read delegate");
    codeOf(again);
    const t = await tokens(await exchange(w.on, c, code, step.verifier));
    expect(scopeOf(t.access_token)).toBe("read delegate");
    const res = await forB(w.on, c, b, t.access_token);
    expect(res.status).toBe(200);
    recordCredential(((await res.json()) as Tokens).access_token);
    expect((await grantRows(w)).map((g) => [g.clientId, g.rootClientId])).toEqual([[b.id, c.id]]);
  });

  it("a token from before the approve stays refused for B; a token after it gives a grant", async () => {
    const { w, s, c, b, old } = await oldConsent();
    const before = await tokens(await refresh(w.on, c, old.refresh_token));
    w.clock.advance(2_000);
    await approved(w.on, s.cookie, c, "read delegate");
    expect(await answer(await forB(w.on, c, b, before.access_token))).toEqual({
      status: 400,
      body: { error: "invalid_scope" },
    });
    expect(await grantRows(w)).toEqual([]);
    const after = await tokens(await refresh(w.on, c, before.refresh_token));
    expect((await forB(w.on, c, b, after.access_token)).status).toBe(200);
    expect(await grantRows(w)).toHaveLength(1);
  });

  it("after the approve, a root of C with delegate gives a child for B under the consent with the date", async () => {
    const { w, s, c, b, old } = await oldConsent();
    w.clock.advance(2_000);
    await approved(w.on, s.cookie, c, "read delegate");
    // A token of the user after the approve: a root with delegate, then its child for B.
    const t = await tokens(await refresh(w.on, c, old.refresh_token));
    const parent = await tokens(
      await w.on.auth.handle(delegation(c, t.access_token, { scope: "read delegate" })),
    );
    expect((await forB(w.on, c, b, parent.access_token)).status).toBe(200);
    expect((await grantRows(w)).map((g) => [g.clientId, g.depth])).toEqual([
      [c.id, 1],
      [b.id, 2],
    ]);
  });

  it("same client (spec 6.2 item 6, CR5): a consent with no date still gives C a grant of its own, with no delegate", async () => {
    const { w, c, old } = await oldConsent();
    const fresh = await tokens(await refresh(w.on, c, old.refresh_token));
    for (const subject of [fresh.access_token, old.access_token]) {
      const t = await tokens(await w.on.auth.handle(delegation(c, subject)));
      expect(t.scope).toBe("read");
    }
    // The grant cannot take the string as the built-in scope.
    expect(
      await answer(
        await w.on.auth.handle(delegation(c, fresh.access_token, { scope: "read delegate" })),
      ),
    ).toEqual({ status: 400, body: { error: "invalid_scope" } });
    expect((await grantRows(w)).map((g) => [g.clientId, g.scopes])).toEqual([
      [c.id, ["read"]],
      [c.id, ["read"]],
    ]);
  });

  it("prompt=none: a consent with the string and no date answers consent_required; read alone still gives a code", async () => {
    const { w, s, c } = await oldConsent();
    const none = await authorize(w.on, s.cookie, c, "read delegate", "none");
    expect(none.status).toBe(302);
    expect(none.location?.searchParams.get("error")).toBe("consent_required");
    codeOf(await authorize(w.on, s.cookie, c, "read", "none"));
    expect((await consentOf(w, s.user.id, c.id)).delegateAt).toBeNull();
  });

  it("the grants page shows no delegate with no date while agents is on; agents off shows the app scope", async () => {
    const { w, s, c } = await oldConsent();
    expect(await listed(w.on, s.cookie)).toEqual([["read", "offline_access"]]);
    expect(await listed(w.off, s.cookie)).toEqual([["read", "delegate", "offline_access"]]);
    await approved(w.on, s.cookie, c, "read delegate");
    expect(await listed(w.on, s.cookie)).toEqual([["read", "delegate", "offline_access"]]);
  });

  it("a new user with agents on: one approve writes the date, and the exchange for B answers 200", async () => {
    const w = shared();
    const s = await signedIn(w.on);
    const c = await clientOf(w.on, FULL);
    const b = await clientOf(w.on, PLAIN, "public", OTHER_REDIRECT);
    const t = await approved(w.on, s.cookie, c, "read delegate offline_access");
    const consent = await consentOf(w, s.user.id, c.id);
    expect(consent.delegateAt).toEqual(w.clock.now());
    expect(consent.delegateAt).toEqual(consent.createdAt);
    expect((await forB(w.on, c, b, t.access_token)).status).toBe(200);
    // A consent of read alone writes no date.
    const d = await clientOf(w.on, FULL);
    await approved(w.on, s.cookie, d, "read");
    expect((await consentOf(w, s.user.id, d.id)).delegateAt).toBeNull();
  });

  it("merge: a consent of read with no date, then an approve of read delegate, writes the date in the one update", async () => {
    const w = shared();
    const s = await signedIn(w.on);
    const c = await clientOf(w.on, FULL);
    await approved(w.on, s.cookie, c, "read offline_access");
    const first = await consentOf(w, s.user.id, c.id);
    expect(first.delegateAt).toBeNull();
    w.clock.advance(2_000);
    const step = await authorize(w.on, s.cookie, c, "read delegate");
    expect(step.status).toBe(200);
    w.log.calls = [];
    await allow(w.on, s.cookie, step.html);
    const calls = w.log.calls;
    w.log.calls = null;
    expect(calls.filter((x) => x.endsWith(":oauthConsent"))).toEqual([
      "findOne:oauthConsent",
      "update:oauthConsent",
    ]);
    const merged = await consentOf(w, s.user.id, c.id);
    expect(merged).toMatchObject({
      id: first.id,
      scopes: ["read", "offline_access", "delegate"],
      createdAt: first.createdAt,
      delegateAt: w.clock.now(),
    });
  });

  it("keep: an approve without delegate after a consent with a date keeps the date", async () => {
    const w = shared();
    const s = await signedIn(w.on);
    const c = await clientOf(w.on, FULL);
    await approved(w.on, s.cookie, c, "read delegate");
    const at = (await consentOf(w, s.user.id, c.id)).delegateAt;
    expect(at).toEqual(w.clock.now());
    w.clock.advance(2_000);
    await approved(w.on, s.cookie, c, "write", "consent");
    await approved(w.on, s.cookie, c, "read delegate", "consent");
    expect(await consentOf(w, s.user.id, c.id)).toMatchObject({
      scopes: ["read", "delegate", "write"],
      delegateAt: at,
    });
  });

  it("T19-R5, the finding: agents off with an app scope delegate after a date: the page shows the app text, its approve clears the date; agents on again: the built-in page shows, and B is refused until its approve", async () => {
    const w = shared();
    const s = await signedIn(w.on);
    const c = await clientOf(w.on, FULL);
    const b = await clientOf(w.on, PLAIN, "public", OTHER_REDIRECT);
    const built = await approved(w.on, s.cookie, c, "read delegate");
    w.clock.advance(2_000);
    // Agents off and the app scope: the dated row gives no app delegate, and the list hides it.
    expect(await listed(w.off, s.cookie)).toEqual([["read"]]);
    const page = await authorize(w.off, s.cookie, c, "read delegate");
    expect(page.status).toBe(200);
    expect(page.html).toContain("Hand work to a helper");
    const app = await tokens(
      await exchange(w.off, c, await allow(w.off, s.cookie, page.html), page.verifier),
    );
    expect(app.scope).toBe("read delegate");
    expect((await consentOf(w, s.user.id, c.id)).delegateAt).toBeNull();
    expect(await listed(w.off, s.cookie)).toEqual([["read", "delegate"]]);
    // Agents on again: the token of the built-in approve gives B nothing now.
    w.clock.advance(2_000);
    expect(await answer(await forB(w.on, c, b, built.access_token))).toEqual({
      status: 400,
      body: { error: "invalid_scope" },
    });
    const again = await authorize(w.on, s.cookie, c, "read delegate");
    expect(again.status).toBe(200);
    expect(again.html).toContain(DELEGATE_SCOPE_TEXT);
    const t = await tokens(
      await exchange(w.on, c, await allow(w.on, s.cookie, again.html), again.verifier),
    );
    expect((await forB(w.on, c, b, t.access_token)).status).toBe(200);
  });

  it("T19-R5: agents off with no app scope delegate: the scope is not served, and the date stays; agents on again: the date counts", async () => {
    const w = shared();
    const s = await signedIn(w.on);
    const c = await clientOf(w.on, FULL);
    const b = await clientOf(w.on, PLAIN, "public", OTHER_REDIRECT);
    await approved(w.on, s.cookie, c, "read delegate");
    const at = (await consentOf(w, s.user.id, c.id)).delegateAt;
    w.clock.advance(2_000);
    const refused = await authorize(w.bare, s.cookie, c, "read delegate");
    expect(refused.location?.searchParams.get("error")).toBe("invalid_scope");
    codeOf(await authorize(w.bare, s.cookie, c, "read"));
    await approved(w.bare, s.cookie, c, "read write", "consent");
    expect((await consentOf(w, s.user.id, c.id)).delegateAt).toEqual(at);
    // A device row of delegate from the time of agents on: this instance does
    // not serve the scope, so the allow is refused (ruling T19-R6), and the date stays.
    const d = await clientOf(w.on, [...FULL, DEVICE_GRANT]);
    await approved(w.on, s.cookie, d, "read delegate");
    const dated = (await consentOf(w, s.user.id, d.id)).delegateAt;
    const { userCode } = await deviceStart(w.on, d, "read delegate");
    await deviceRefused(w.bare, s.cookie, (await deviceConsent(w.bare, s.cookie, userCode)).fields);
    expect((await consentOf(w, s.user.id, d.id)).delegateAt).toEqual(dated);
    // Agents on again: no page, and the token gives B a grant.
    const step = await authorize(w.on, s.cookie, c, "read delegate");
    const t = await tokens(await exchange(w.on, c, codeOf(step), step.verifier));
    expect((await forB(w.on, c, b, t.access_token)).status).toBe(200);
  });

  it("T19-R5, mixed deploy: a page that agents on showed and agents off took writes the date of the built-in text; the code then answers invalid_grant, and the next page shows the app text", async () => {
    const w = shared();
    const s = await signedIn(w.on);
    const c = await clientOf(w.on, FULL);
    const page = await authorize(w.on, s.cookie, c, "read delegate");
    expect(page.html).toContain(DELEGATE_SCOPE_TEXT);
    const code = await allow(w.off, s.cookie, page.html);
    // The person saw the built-in text, and the date says so.
    expect((await consentOf(w, s.user.id, c.id)).delegateAt).toEqual(w.clock.now());
    expect(await answer(await exchange(w.off, c, code, page.verifier))).toEqual({
      status: 400,
      body: { error: "invalid_grant" },
    });
    const next = await authorize(w.off, s.cookie, c, "read delegate");
    expect(next.status).toBe(200);
    expect(next.html).toContain("Hand work to a helper");
  });
});

/** A device request of client `d` for `scope`: its device code and user code. */
async function deviceStart(h: Handle, d: Client, scope: string) {
  const body = new URLSearchParams({
    scope,
    resource: RESOURCE,
    ...(d.auth === null ? { client_id: d.id } : {}),
  });
  const res = await h.auth.handle(
    new Request(`${BASE_URL}/auth/oauth/device_authorization`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        ...(d.auth !== null ? { authorization: d.auth } : {}),
      },
      body: body.toString(),
    }),
  );
  if (res.status !== 200) throw new Error(`device_authorization answered ${res.status}`);
  const t = (await res.json()) as { device_code: string; user_code: string };
  recordCredential(t.user_code);
  return { deviceCode: recordCredential(t.device_code), userCode: t.user_code };
}

/** A post of the device page of `h`, as the browser of the session `cookie` sends it. */
const devicePost = (h: Handle, cookie: string, body: string) =>
  h.auth.handle(
    new Request(`${BASE_URL}/auth/oauth/device`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", cookie, origin: BASE_URL },
      body,
    }),
  );

/** The hidden fields of the decision form of a page. */
function hiddenFields(html: string): Record<string, string> {
  const re = /<input type="hidden" name="([^"]+)" value="([^"]*)">/g;
  return Object.fromEntries([...html.matchAll(re)].map((m) => [m[1] ?? "", m[2] ?? ""]));
}

/** The consent page of a device code on `h`: its hidden fields and its text. */
async function deviceConsent(h: Handle, cookie: string, userCode: string) {
  const res = await devicePost(h, cookie, new URLSearchParams({ user_code: userCode }).toString());
  expect(res.status).toBe(200);
  const html = await res.text();
  return { html, fields: hiddenFields(html) };
}

/** The allow of a device page with `fields`: the page says the device is connected. */
async function deviceAllow(h: Handle, cookie: string, fields: Record<string, string>) {
  const body = new URLSearchParams({ ...fields, decision: "allow" }).toString();
  const res = await devicePost(h, cookie, body);
  expect(await res.text()).toContain("The device is connected.");
}

const deviceRows = (w: World, d: Client) =>
  w.storage.findMany("oauthDevice", [{ field: "clientId", op: "eq", value: d.id }]);

const poll = (h: Handle, d: Client, deviceCode: string) =>
  h.auth.handle(request(d, { grant_type: DEVICE_GRANT, device_code: deviceCode }));

/**
 * The device approve (ruling T19-R3). The device row holds no mark of its
 * page, so the page of the built-in text of `delegate` posts the hidden
 * field `delegate_text=1`, and only that value writes `delegateAt`.
 */
describe("the delegate consent of a device approve (ruling T19-R3)", () => {
  it("agents on: the page of the built-in text holds delegate_text=1; its allow writes the date, and the device token gives B a grant", async () => {
    const w = shared();
    const s = await signedIn(w.on);
    const d = await clientOf(w.on, [...FULL, DEVICE_GRANT]);
    const b = await clientOf(w.on, PLAIN, "public", OTHER_REDIRECT);
    const { deviceCode, userCode } = await deviceStart(w.on, d, "read delegate");
    const page = await deviceConsent(w.on, s.cookie, userCode);
    expect(page.html).toContain(DELEGATE_SCOPE_TEXT);
    expect(page.fields).toEqual({ user_code: userCode, delegate_text: "1" });
    await deviceAllow(w.on, s.cookie, page.fields);
    expect((await consentOf(w, s.user.id, d.id)).delegateAt).toEqual(w.clock.now());
    w.clock.advance(6_000);
    const t = await tokens(await poll(w.on, d, deviceCode));
    expect((await forB(w.on, d, b, t.access_token)).status).toBe(200);
    // A device page with no delegate holds no field.
    const plain = await deviceStart(w.on, d, "read");
    expect((await deviceConsent(w.on, s.cookie, plain.userCode)).fields).toEqual({
      user_code: plain.userCode,
    });
  });

  it("M3 (ruling T19-R4): a device page that agents off showed and agents on took: the answer is the consent step again with the built-in text, the row stays pending; its post connects, and the token gives B a grant", async () => {
    const w = shared();
    const s = await signedIn(w.off);
    const d = await clientOf(w.off, [...PLAIN, DEVICE_GRANT]);
    // A consent of the string from the time of agents off, with no date.
    await approved(w.off, s.cookie, d, "read delegate offline_access");
    w.clock.advance(2_000);
    const { deviceCode, userCode } = await deviceStart(w.off, d, "read delegate");
    const page = await deviceConsent(w.off, s.cookie, userCode);
    expect(page.html).toContain("Hand work to a helper");
    expect(page.fields).toEqual({ user_code: userCode });
    // The app turns agents on; an instance with agents on takes the post.
    const updated = await w.on.auth.api.oauth?.clients.update({
      clientId: d.id,
      grantTypes: [...FULL, DEVICE_GRANT],
    });
    expect(updated?.ok).toBe(true);
    const b = await clientOf(w.on, PLAIN, "public", OTHER_REDIRECT);
    const again = await devicePost(
      w.on,
      s.cookie,
      new URLSearchParams({ ...page.fields, decision: "allow" }).toString(),
    );
    expect(again.status).toBe(200);
    const html = await again.text();
    expect(html).not.toContain("The device is connected.");
    expect(html).toContain(DELEGATE_SCOPE_TEXT);
    expect(hiddenFields(html)).toEqual({ user_code: userCode, delegate_text: "1" });
    expect((await deviceRows(w, d)).map((r) => r.status)).toEqual(["pending"]);
    expect((await consentOf(w, s.user.id, d.id)).delegateAt).toBeNull();
    // The post of the page of the built-in text connects the device.
    await deviceAllow(w.on, s.cookie, hiddenFields(html));
    expect((await consentOf(w, s.user.id, d.id)).delegateAt).toEqual(w.clock.now());
    w.clock.advance(6_000);
    const t = await tokens(await poll(w.on, d, deviceCode));
    expect(t.scope).toBe("read delegate");
    expect((await forB(w.on, d, b, t.access_token)).status).toBe(200);
  });

  it("agents on, a hand-made form: no field two times, another value, and an empty value each show the consent step again; never connected, no consent, the row pending", async () => {
    const w = shared();
    const s = await signedIn(w.on);
    const d = await clientOf(w.on, [...FULL, DEVICE_GRANT]);
    const { userCode } = await deviceStart(w.on, d, "read delegate");
    // 4 posts, inside the 5 of one session and the 10 of one code.
    for (const extra of [{}, {}, { delegate_text: "true" }, { delegate_text: "" }]) {
      const body = new URLSearchParams({ user_code: userCode, ...extra, decision: "allow" });
      const res = await devicePost(w.on, s.cookie, body.toString());
      const html = await res.text();
      expect([
        extra,
        res.status,
        html.includes("connected"),
        html.includes(DELEGATE_SCOPE_TEXT),
      ]).toEqual([extra, 200, false, true]);
    }
    expect(await w.storage.findMany("oauthConsent", [])).toEqual([]);
    expect((await deviceRows(w, d)).map((r) => r.status)).toEqual(["pending"]);
  });

  it("agents on, a consent with the date: an allow with no field connects as before, and the date stays", async () => {
    const w = shared();
    const s = await signedIn(w.on);
    const d = await clientOf(w.on, [...FULL, DEVICE_GRANT]);
    await approved(w.on, s.cookie, d, "read delegate");
    const at = (await consentOf(w, s.user.id, d.id)).delegateAt;
    w.clock.advance(2_000);
    const { deviceCode, userCode } = await deviceStart(w.on, d, "read delegate");
    await deviceAllow(w.on, s.cookie, { user_code: userCode });
    expect((await consentOf(w, s.user.id, d.id)).delegateAt).toEqual(at);
    w.clock.advance(6_000);
    expect((await tokens(await poll(w.on, d, deviceCode))).scope).toBe("read delegate");
  });

  it("agents on: the field two times answers invalid_request and writes no consent", async () => {
    const w = shared();
    const s = await signedIn(w.on);
    const d = await clientOf(w.on, [...FULL, DEVICE_GRANT]);
    const { userCode } = await deviceStart(w.on, d, "read delegate");
    const twice = `${new URLSearchParams({ user_code: userCode, decision: "allow" })}&delegate_text=1&delegate_text=1`;
    expect(await answer(await devicePost(w.on, s.cookie, twice))).toEqual({
      status: 400,
      body: { error: "invalid_request" },
    });
    expect(await w.storage.findMany("oauthConsent", [])).toEqual([]);
  });

  it("T19-R5, the finding: a device approve of the app text with agents off clears the date; its poll gives the app scope; agents on again: the built-in page shows", async () => {
    const w = shared();
    const s = await signedIn(w.on);
    const d = await clientOf(w.on, [...FULL, DEVICE_GRANT]);
    const first = await deviceStart(w.on, d, "read delegate");
    await deviceAllow(w.on, s.cookie, (await deviceConsent(w.on, s.cookie, first.userCode)).fields);
    expect((await consentOf(w, s.user.id, d.id)).delegateAt).toEqual(w.clock.now());
    w.clock.advance(2_000);
    const { deviceCode, userCode } = await deviceStart(w.off, d, "read delegate");
    const page = await deviceConsent(w.off, s.cookie, userCode);
    expect(page.html).toContain("Hand work to a helper");
    expect(page.fields).toEqual({ user_code: userCode });
    await deviceAllow(w.off, s.cookie, page.fields);
    expect((await consentOf(w, s.user.id, d.id)).delegateAt).toBeNull();
    w.clock.advance(6_000);
    expect((await tokens(await poll(w.off, d, deviceCode))).scope).toBe("read delegate");
    const again = await authorize(w.on, s.cookie, d, "read delegate");
    expect(again.status).toBe(200);
    expect(again.html).toContain(DELEGATE_SCOPE_TEXT);
  });

  it("T19-R5, mixed deploy: a device page that agents on showed and agents off took answers the consent step again with the app text; the row stays pending, and the post of that page connects", async () => {
    const w = shared();
    const s = await signedIn(w.on);
    const d = await clientOf(w.on, [...FULL, DEVICE_GRANT]);
    const { deviceCode, userCode } = await deviceStart(w.on, d, "read delegate");
    const page = await deviceConsent(w.on, s.cookie, userCode);
    expect(page.fields).toEqual({ user_code: userCode, delegate_text: "1" });
    const res = await devicePost(
      w.off,
      s.cookie,
      new URLSearchParams({ ...page.fields, decision: "allow" }).toString(),
    );
    const html = await res.text();
    expect([
      res.status,
      html.includes("connected"),
      html.includes("Hand work to a helper"),
    ]).toEqual([200, false, true]);
    expect(hiddenFields(html)).toEqual({ user_code: userCode });
    expect((await deviceRows(w, d)).map((r) => r.status)).toEqual(["pending"]);
    expect(await w.storage.findMany("oauthConsent", [])).toEqual([]);
    await deviceAllow(w.off, s.cookie, hiddenFields(html));
    expect((await consentOf(w, s.user.id, d.id)).delegateAt).toBeNull();
    w.clock.advance(6_000);
    expect((await tokens(await poll(w.off, d, deviceCode))).scope).toBe("read delegate");
  });
});

/** The allow of a device page that core refuses: the page says that the device is not connected. */
async function deviceRefused(h: Handle, cookie: string, fields: Record<string, string>) {
  const res = await devicePost(
    h,
    cookie,
    new URLSearchParams({ ...fields, decision: "allow" }).toString(),
  );
  expect(res.status).toBe(200);
  expect(await res.text()).toContain("The device is not connected.");
}

/**
 * The device allow gives no scope that this instance does not serve (ruling
 * T19-R6), as the authorize refuses such a request at its check.
 */
describe("a device row of a scope that the config does not serve (ruling T19-R6)", () => {
  it("the finding: agents off and no app scope: the allow of read delegate is refused, the row is denied, and no consent is written; agents on again: a new device request works with the built-in page", async () => {
    const w = shared();
    const s = await signedIn(w.on);
    const d = await clientOf(w.on, [...FULL, DEVICE_GRANT]);
    const old = await deviceStart(w.on, d, "read delegate");
    const page = await deviceConsent(w.bare, s.cookie, old.userCode);
    expect(page.html).not.toContain(DELEGATE_SCOPE_TEXT);
    await deviceRefused(w.bare, s.cookie, page.fields);
    expect(await w.storage.findMany("oauthConsent", [])).toEqual([]);
    expect((await deviceRows(w, d)).map((r) => r.status)).toEqual(["denied"]);
    w.clock.advance(6_000);
    expect(await answer(await poll(w.on, d, old.deviceCode))).toEqual({
      status: 400,
      body: { error: "access_denied" },
    });
    const { deviceCode, userCode } = await deviceStart(w.on, d, "read delegate");
    const fresh = await deviceConsent(w.on, s.cookie, userCode);
    expect(fresh.html).toContain(DELEGATE_SCOPE_TEXT);
    await deviceAllow(w.on, s.cookie, fresh.fields);
    expect((await consentOf(w, s.user.id, d.id)).delegateAt).toEqual(w.clock.now());
    w.clock.advance(6_000);
    expect((await tokens(await poll(w.on, d, deviceCode))).scope).toBe("read delegate");
  });

  it("an app scope that the config dropped: the allow is refused and writes no consent; a row allowed before is refused at the poll with invalid_scope and no token, and polls again when the scope comes back", async () => {
    const w = shared();
    const s = await signedIn(w.on);
    const d = await clientOf(w.on, [...FULL, DEVICE_GRANT]);
    const dropped = await deviceStart(w.on, d, "read write");
    await deviceRefused(
      w.narrow,
      s.cookie,
      (await deviceConsent(w.narrow, s.cookie, dropped.userCode)).fields,
    );
    expect(await w.storage.findMany("oauthConsent", [])).toEqual([]);
    // A row allowed by an instance that serves `write`, polled by one that does not.
    const before = await deviceStart(w.on, d, "read write");
    await deviceAllow(
      w.on,
      s.cookie,
      (await deviceConsent(w.on, s.cookie, before.userCode)).fields,
    );
    w.clock.advance(6_000);
    expect(await answer(await poll(w.narrow, d, before.deviceCode))).toEqual({
      status: 400,
      body: { error: "invalid_scope" },
    });
    expect(await w.storage.findMany("oauthToken", [])).toEqual([]);
    w.clock.advance(6_000);
    expect((await tokens(await poll(w.on, d, before.deviceCode))).scope).toBe("read write");
  });

  it("a plain device allow sends the calls of the base", async () => {
    const w = shared();
    const s = await signedIn(w.on);
    const d = await clientOf(w.on, [...FULL, DEVICE_GRANT]);
    const { userCode } = await deviceStart(w.on, d, "read");
    const page = await deviceConsent(w.on, s.cookie, userCode);
    w.log.calls = [];
    await deviceAllow(w.on, s.cookie, page.fields);
    const calls = w.log.calls;
    w.log.calls = null;
    expect(calls).toEqual(DEVICE_ALLOW_CALLS);
  });
});

/** The calls of a plain device allow on the base 10c155911, read 2026-11-28. */
const DEVICE_ALLOW_CALLS = [
  "findOne:session",
  "findOne:user",
  "findMany:verification",
  "findOne:oauthDevice",
  "findOne:oauthClient",
  "findOne:oauthConsent",
  "create:oauthConsent",
  "update:oauthDevice",
];

/** A public client of the code grant and the device grant, registered through the route of `h`. */
async function deviceClient(h: Handle): Promise<Client> {
  const res = await h.auth.handle(
    post("/auth/oauth/register", {
      redirect_uris: [REDIRECT],
      client_name: "Living room TV",
      grant_types: [...PLAIN, DEVICE_GRANT],
    }),
  );
  expect(res.status).toBe(201);
  return { id: ((await res.json()) as { client_id: string }).client_id, auth: null };
}

const invalidGrant = { status: 400, body: { error: "invalid_grant" } };

/**
 * A page, a code, or a device row of the time of `agents: false`, used after
 * `agents` goes on (review M3 and M4 of Task 19). In a rolling deploy an old
 * instance can show the page and a new one can take the post.
 */
describe("a page, a code, or a device row of the time of agents off", () => {
  it("M3: a page that agents off showed and agents on took writes no date; its code answers invalid_grant, B gets nothing, and the next page shows the built-in text", async () => {
    const { w, s, c, b, old } = await oldConsent();
    w.clock.advance(2_000);
    const page = await authorize(w.off, s.cookie, c, "read delegate", "consent");
    expect(page.html).toContain("Hand work to a helper");
    // The approve goes on: the held request is valid for the config of agents on.
    const code = await allow(w.on, s.cookie, page.html);
    expect((await consentOf(w, s.user.id, c.id)).delegateAt).toBeNull();
    expect(await answer(await exchange(w.on, c, code, page.verifier))).toEqual(invalidGrant);
    const fresh = await tokens(await refresh(w.on, c, old.refresh_token));
    expect(await answer(await forB(w.on, c, b, fresh.access_token))).toEqual({
      status: 400,
      body: { error: "invalid_scope" },
    });
    expect(await grantRows(w)).toEqual([]);
    const next = await authorize(w.on, s.cookie, c, "read delegate");
    expect(next.status).toBe(200);
    expect(next.html).toContain(DELEGATE_SCOPE_TEXT);
  });

  it("M3 after a sign-in: the bind writes the mark of the instance that shows the page; agents on writes the date, agents off writes none", async () => {
    for (const shows of ["on", "off"] as const) {
      const w = shared();
      const s = await signedIn(w.on);
      const c = await clientOf(w.on, FULL);
      // With no session, agents on holds the request and sends the browser to the sign-in page.
      const p = await pkce();
      const start = await w.on.auth.handle(
        authorizeGet({ clientId: c.id, challenge: p.challenge, scope: "read delegate" }),
      );
      const next = new URL(start.headers.get("location") ?? "about:blank").searchParams.get("next");
      if (!next?.includes("request_id=")) throw new Error(`no held request: ${start.status}`);
      // After the sign-in, the instance `shows` shows the page and binds the request.
      const page = await w[shows].auth.handle(
        new Request(`${BASE_URL}${next}`, { headers: { cookie: s.cookie } }),
      );
      expect(page.status).toBe(200);
      const html = await page.text();
      expect(html).toContain(shows === "on" ? DELEGATE_SCOPE_TEXT : "Hand work to a helper");
      // Agents on takes the post.
      await allow(w.on, s.cookie, html);
      expect([shows, (await consentOf(w, s.user.id, c.id)).delegateAt]).toEqual([
        shows,
        shows === "on" ? w.clock.now() : null,
      ]);
    }
  });

  it("M4: a code of read delegate from agents off, exchanged with agents on, answers invalid_grant and writes no token; the next authorize shows the page", async () => {
    const w = shared();
    const s = await signedIn(w.off);
    const c = await clientOf(w.off, PLAIN);
    const step = await authorize(w.off, s.cookie, c, "read delegate offline_access");
    const code = await allow(w.off, s.cookie, step.html);
    w.clock.advance(2_000);
    expect(await answer(await exchange(w.on, c, code, step.verifier))).toEqual(invalidGrant);
    expect(await w.storage.findMany("oauthToken", [])).toEqual([]);
    const next = await authorize(w.on, s.cookie, c, "read delegate offline_access");
    expect(next.status).toBe(200);
    expect(next.html).toContain(DELEGATE_SCOPE_TEXT);
  });

  it("M4: a device row of read delegate approved with agents off, polled with agents on, answers invalid_grant and writes no token; the next authorize shows the page", async () => {
    const w = shared();
    const s = await signedIn(w.off);
    const d = await deviceClient(w.off);
    const deviceCode = await approvedDevice(w.off, d.id, s.cookie, "read delegate");
    w.clock.advance(6_000);
    const poll = await w.on.auth.handle(
      request(d, { grant_type: DEVICE_GRANT, device_code: deviceCode }),
    );
    expect(await answer(poll)).toEqual(invalidGrant);
    expect(await w.storage.findMany("oauthToken", [])).toEqual([]);
    const next = await authorize(w.on, s.cookie, d, "read delegate");
    expect(next.status).toBe(200);
    expect(next.html).toContain(DELEGATE_SCOPE_TEXT);
  });
});

/**
 * The storage calls of the plain path (ruling T17-R1): the approve of a
 * consent with `delegate` and the exchange for B cost the calls of the base
 * e56dbdefa. The date goes in the create and in the merge update, with no
 * read more, and the delegation reads the consent row it read before.
 */
describe("the storage calls of the delegate consent", () => {
  it("the approve and the exchange for B send the calls of the base", async () => {
    const w = shared();
    const s = await signedIn(w.on);
    const c = await clientOf(w.on, FULL);
    const b = await clientOf(w.on, PLAIN, "public", OTHER_REDIRECT);
    const step = await authorize(w.on, s.cookie, c, "read delegate offline_access");
    w.log.calls = [];
    const code = await allow(w.on, s.cookie, step.html);
    const approve = w.log.calls;
    w.log.calls = null;
    const t = await tokens(await exchange(w.on, c, code, step.verifier));
    const k = await dpopKey();
    w.log.calls = [];
    const res = await w.on.auth.handle(
      delegation(c, t.access_token, { target_client_id: b.id, dpop_jkt: k.jkt }),
    );
    const delegated = w.log.calls;
    w.log.calls = null;
    expect(res.status).toBe(200);
    expect(approve).toEqual(APPROVE_CALLS);
    expect(delegated).toEqual(DELEGATE_CALLS);
  });
});

/** The calls of the approve POST on the base e56dbdefa, read 2026-11-28. */
const APPROVE_CALLS = [
  "findOne:session",
  "findOne:user",
  "findMany:verification",
  "findOne:verification",
  "update:verification",
  "findOne:oauthClient",
  "findOne:oauthConsent",
  "create:oauthConsent",
  "create:verification",
];
/** The calls of the exchange for B on the base e56dbdefa, read 2026-11-28. */
const DELEGATE_CALLS = [
  "findOne:oauthClient",
  "findOne:jwk",
  "findOne:user",
  "findMany:verification",
  "findOne:oauthConsent",
  "findOne:oauthClient",
  "findOne:oauthToken",
  "findMany:agentGrant",
  "create:agentGrant",
  "findOne:jwk",
  "create:oauthToken",
  "findMany:agentGrant",
  "findOne:oauthConsent",
  "findOne:oauthClient",
  "findOne:user",
  "findMany:verification",
  "findOne:oauthToken",
];

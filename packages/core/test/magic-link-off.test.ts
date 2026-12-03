import { describe, expect, it } from "vitest";
import type { AuthConfig, MailMessage } from "../src/config.js";
import { createAuth } from "../src/create-auth.js";
import { FEATURE_INFO } from "../src/openapi/features.js";
import { fromBase64Url, randomBase64Url } from "../src/primitives/crypto.js";
import { createMemoryAdapter } from "../src/storage/memory.js";
import { SoftAuthenticator } from "../src/testing/soft-authenticator.js";
import {
  APP_ORIGIN,
  BASE_URL,
  get,
  makeAuth,
  post,
  recordCredential,
  tokenFromMail,
} from "./helpers.js";
import { pkce } from "./oauth-helpers.js";
import { FAST } from "./password-helpers.js";

/**
 * `magicLink: false` (plan 16a, decision D2). The three link routes do not
 * mount, the API answers `not_found` and sends no mail, and core's sign-in
 * page shows no link form. The link life and builder keep their defaults,
 * because other flows read them.
 */

const PASSKEY = { rpID: "api.example.com", rpName: "x", origins: ["https://api.example.com"] };

/** A config input on one storage and one mail list. Passkey sign-in is on, so a config with no link starts. */
function setup(extra: Partial<AuthConfig> = {}) {
  const auth = makeAuth();
  const mails: MailMessage[] = [];
  const input: AuthConfig = {
    baseURL: BASE_URL,
    secret: "0123456789abcdef0123456789abcdef",
    trustedOrigins: [APP_ORIGIN],
    storage: auth.storage,
    mail: {
      send: async (m) => {
        mails.push(m);
      },
    },
    clock: auth.clock,
    passkey: PASSKEY,
    ...extra,
  };
  return { auth: createAuth(input), storage: auth.storage, mails, clock: auth.clock };
}

const off = (extra: Partial<AuthConfig> = {}) => setup({ magicLink: false, ...extra });

async function answer(res: Response): Promise<{ status: number; body: string }> {
  return { status: res.status, body: await res.text() };
}

const UNKNOWN = { status: 404, body: JSON.stringify({ error: "not_found" }) };

/** A request to `path` and the same request to a route that no module mounts. */
function pair(method: "GET" | "POST", path: string, body?: string): [Request, Request] {
  const make = (p: string) =>
    new Request(`${BASE_URL}${p}`, {
      method,
      headers: method === "POST" ? { "content-type": "application/json", origin: APP_ORIGIN } : {},
      ...(body === undefined ? {} : { body }),
    });
  return [make(path), make("/auth/no-such-route")];
}

async function linkRows(storage: ReturnType<typeof makeAuth>["storage"]) {
  return storage.findMany("verification", [{ field: "purpose", op: "eq", value: "magic-link" }]);
}

async function startQuery(): Promise<string> {
  const { challenge } = await pkce();
  return `challenge=${challenge}&redirect=${encodeURIComponent("consumera://auth")}`;
}

describe("magicLink: false (plan 16a)", () => {
  it("T6-1: POST /magic-link/request answers as an unknown route", async () => {
    const { auth, mails, storage } = off();
    // A bad body too: a mounted route answers it 400 before the engine runs.
    for (const body of [{ email: "ada@example.com" }, { email: 5 }]) {
      const [req, unknown] = pair("POST", "/auth/magic-link/request", JSON.stringify(body));
      const got = await answer(await auth.handle(req));
      expect(got, JSON.stringify(body)).toEqual(await answer(await auth.handle(unknown)));
      expect(got, JSON.stringify(body)).toEqual(UNKNOWN);
    }
    expect(mails).toHaveLength(0);
    expect(await linkRows(storage)).toHaveLength(0);
  });

  it("T6-2: GET and POST /magic-link/verify answer as an unknown route", async () => {
    const { auth } = off();
    for (const [req, unknown] of [
      pair("GET", "/auth/magic-link/verify?token=x"),
      pair("POST", "/auth/magic-link/verify?token=x", JSON.stringify({ token: "x" })),
    ]) {
      const got = await answer(await auth.handle(req));
      expect(got, req.method).toEqual(await answer(await auth.handle(unknown)));
      expect(got, req.method).toEqual(UNKNOWN);
    }
  });

  it("T6-3: api.requestMagicLink answers not_found, with no mail and no row", async () => {
    const { auth, mails, storage } = off();
    const r = await auth.api.requestMagicLink({ email: "ada@example.com", ip: null });
    expect(r).toEqual({ ok: false, code: "not_found", status: 404 });
    expect(mails).toHaveLength(0);
    expect(await linkRows(storage)).toHaveLength(0);
  });

  it("T6-4: api.verifyMagicLink answers not_found to a link of the config before", async () => {
    // The app mailed a link with the link on, then turned it off: the same storage.
    const storage = createMemoryAdapter();
    const before = setup({ storage });
    await before.auth.api.requestMagicLink({ email: "ada@example.com", ip: null });
    const token = tokenFromMail(before.mails[0]?.text ?? "");
    const { auth } = off({ storage });
    const r = await auth.api.verifyMagicLink({ token, ip: null, userAgent: null });
    expect(r).toEqual({ ok: false, code: "not_found", status: 404 });
    // The link is not spent, and no user or session exists.
    expect((await linkRows(storage)).map((row) => row.consumedAt)).toEqual([null]);
    expect(await storage.findMany("user", [])).toHaveLength(0);
    expect(await storage.findMany("session", [])).toHaveLength(0);
  });

  it("T6-5: the handoff page has no link form and no link request", async () => {
    const { auth } = off({ handoff: { schemes: ["consumera://"] } });
    const res = await auth.handle(get(`/auth/handoff/start?${await startQuery()}`));
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).not.toContain(`id="magic-link"`);
    expect(html).not.toContain("/magic-link/request");
    expect(html).toContain(`id="passkey"`);
  });

  it("T6-6: the OAuth login page has no link form", async () => {
    const { auth } = off({
      oauth: {
        resources: [`${BASE_URL}/mcp`],
        scopes: { "mcp:read": "Read your documents" },
        registration: { cimd: false },
      },
    });
    const next = encodeURIComponent("/auth/oauth/authorize?client_id=c");
    const res = await auth.handle(get(`/auth/oauth/sign-in?next=${next}`));
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).not.toContain(`id="magic-link"`);
    expect(html).not.toContain("/magic-link/request");
    expect(html).toContain(`id="passkey"`);
  });

  it("T6-7: the OpenAPI document has no link path, and the tags keep the default rule", async () => {
    expect(FEATURE_INFO.magicLink).toEqual({ configKey: "magicLink", default: "on" });
    const read = async (extra: Partial<AuthConfig>) => {
      const res = await setup({ openapi: true, ...extra }).auth.handle(
        new Request(`${BASE_URL}/auth/openapi.json`),
      );
      expect(res.status).toBe(200);
      return (await res.json()) as {
        paths: Record<string, unknown>;
        tags: { name: string; description: string; "x-authtempo-default": string }[];
      };
    };
    const offDoc = await read({ magicLink: false });
    expect(Object.keys(offDoc.paths).filter((p) => p.startsWith("/magic-link"))).toEqual([]);
    expect(offDoc.tags.map((t) => t.name)).not.toContain("magicLink");
    for (const doc of [offDoc, await read({})])
      for (const tag of doc.tags)
        expect(tag["x-authtempo-default"], tag.name).toBe(
          FEATURE_INFO[tag.name as keyof typeof FEATURE_INFO].default,
        );
    const onDoc = await read({});
    expect(Object.keys(onDoc.paths).filter((p) => p.startsWith("/magic-link"))).toEqual([
      "/magic-link/request",
      "/magic-link/verify",
    ]);
    expect(onDoc.tags.find((t) => t.name === "magicLink")?.description).toBe(
      "The routes of the feature `magicLink`. Config: magicLink; default on.",
    );
  });

  it("T6-8: with no magicLink key, the three routes and the page answer as before", async () => {
    const { auth, mails } = setup({ handoff: { schemes: ["consumera://"] } });
    const requested = await auth.handle(
      post("/auth/magic-link/request", { email: "ada@example.com" }),
    );
    expect(requested.status).toBe(200);
    expect(await requested.json()).toEqual({ sent: true });
    expect(mails).toHaveLength(1);
    const token = tokenFromMail(mails[0]?.text ?? "");
    const page = await auth.handle(
      get(`/auth/magic-link/verify?token=${encodeURIComponent(token)}`),
    );
    expect(page.status).toBe(200);
    expect(await page.text()).toContain(token);
    const bad = await auth.handle(get("/auth/magic-link/verify?token=x"));
    expect(bad.status).toBe(302);
    expect(bad.headers.get("location")).toContain("auth_error=invalid_token");
    const verified = await auth.handle(post("/auth/magic-link/verify", { token }));
    expect(verified.status).toBe(200);
    expect(((await verified.json()) as { user: { email: string } }).user.email).toBe(
      "ada@example.com",
    );
    const start = await auth.handle(get(`/auth/handoff/start?${await startQuery()}`));
    const html = await start.text();
    expect(html).toContain(`id="magic-link"`);
    expect(html).toContain("/magic-link/request");
  });

  it("FA-5: magicLink null throws at start (the Breaking line, ruling F-R2)", () => {
    expect(() => setup({ magicLink: null as unknown as false })).toThrow(
      "magicLink must be an object or false",
    );
    // A class instance and a plain object start, as at 0.3.0.
    class LinkSettings {
      ttlMinutes = 10;
    }
    expect(() => setup({ magicLink: new LinkSettings() })).not.toThrow();
    expect(() => setup({ magicLink: { ttlMinutes: 10 } })).not.toThrow();
  });

  it("T6-9: the password verify link keeps the link life of 15 minutes", async () => {
    const { auth, storage, clock } = off({
      password: { hash: FAST, uniformSignUp: false, requireVerified: true },
    });
    const password = recordCredential(randomBase64Url(18));
    const res = await auth.handle(
      post("/auth/password/sign-up", { email: "ada@example.com", password }),
    );
    expect(res.status).toBe(200);
    const rows = await storage.findMany("verification", [
      { field: "purpose", op: "eq", value: "password-verify" },
    ]);
    expect(rows.map((row) => row.expiresAt)).toEqual([
      new Date(clock.now().getTime() + 15 * 60_000),
    ]);
  });
});

/**
 * A user with a verified address and one passkey, made with the link on: a
 * magic link sign-in, then a passkey registration through the routes. The
 * app then turns the link off on the same storage. Answers the session
 * cookie and the passkey id.
 */
async function linkUserWithPasskey(storage: ReturnType<typeof createMemoryAdapter>) {
  const before = setup({ storage });
  await before.auth.api.requestMagicLink({ email: "ada@example.com", ip: null });
  const signedIn = await before.auth.api.verifyMagicLink({
    token: tokenFromMail(before.mails[0]?.text ?? ""),
    ip: null,
    userAgent: null,
  });
  if (!signedIn.ok || !("token" in signedIn.value)) throw new Error("no link session");
  const cookie = `__Host-tempo_session=${recordCredential(signedIn.value.token)}`;
  const options = await before.auth.handle(post("/auth/passkey/register/options", {}, { cookie }));
  const o = (await options.json()) as { challenge: string; user: { id: string } };
  const soft = await SoftAuthenticator.create({ rpID: PASSKEY.rpID, origin: BASE_URL });
  const response = await soft.register(o.challenge, fromBase64Url(o.user.id));
  const made = await before.auth.handle(
    post("/auth/passkey/register/verify", { response }, { cookie }),
  );
  expect(made.status).toBe(200);
  const [passkey] = await storage.findMany("passkey", []);
  if (!passkey) throw new Error("no passkey");
  return { cookie, passkeyId: passkey.id };
}

describe("the last-credential guard with magicLink: false (plan 16a, ruling T6-R1)", () => {
  it("T6-R1a: with the link and the email code off, the last passkey stays: 409 last_credential", async () => {
    const storage = createMemoryAdapter();
    const { cookie, passkeyId } = await linkUserWithPasskey(storage);
    const { auth } = off({ storage, emailOtp: false });
    const res = await auth.handle(post("/auth/passkeys/delete", { id: passkeyId }, { cookie }));
    expect([res.status, await res.json()]).toEqual([409, { error: "last_credential" }]);
    expect(await storage.findMany("passkey", [])).toHaveLength(1);
  });

  it("T6-R1b: with the link off and the email code on, the delete passes as today", async () => {
    const storage = createMemoryAdapter();
    const { cookie, passkeyId } = await linkUserWithPasskey(storage);
    const { auth } = off({ storage });
    const res = await auth.handle(post("/auth/passkeys/delete", { id: passkeyId }, { cookie }));
    expect(res.status).toBe(200);
    expect(await storage.findMany("passkey", [])).toHaveLength(0);
  });
});

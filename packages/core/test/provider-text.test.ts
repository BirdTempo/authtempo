import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { completeSocial, startSocial } from "../src/engine/social.js";
import { normalizeEmail, normalizeEmailPrefix } from "../src/engine/users.js";
import { createRouter } from "../src/http/router.js";
import { coreRoutes } from "../src/http/routes/index.js";
import type { StorageAdapter } from "../src/storage/port.js";
import { makeAuth, post, recordCredential } from "./helpers.js";
import { APPLE, type FakeIdToken, fakeFetch, fakeJwt, socialAuth } from "./social-helpers.js";
import { acmeWithSso, ssoSignIn, ssoSignInWorld } from "./sso/sign-in-helpers.js";

// The text of a provider's answer. A subject or an address with a NUL or a
// lone surrogate gets one answer, and so does a name or an image: the first
// two refuse the sign-in, and the last two are dropped.

const BAD = [
  ["a NUL", "\u0000"],
  ["a lone high surrogate", "\uD800"],
  ["a lone low surrogate", "\uDC00"],
] as const;

type Claims = Record<string, unknown>;

beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => {});
});

afterEach(() => {
  vi.restoreAllMocks();
});

/** The code of a refused call, or the user fields of a sign-in. */
type Answer =
  | { code: string }
  | { email: string | null; name: string | null; image: string | null };

const usersOf = (storage: StorageAdapter) => storage.findMany("user", []);

const signedIn = async (storage: StorageAdapter): Promise<Answer> => {
  const [user] = await usersOf(storage);
  if (!user) throw new Error("no user");
  return { email: user.email, name: user.name, image: user.image };
};

/** LinkedIn: the profile comes from the user info endpoint. */
async function linkedin(claims: Claims, auth?: ReturnType<typeof makeAuth>) {
  const f = fakeFetch((call) =>
    call.url.endsWith("/accessToken")
      ? Response.json({ access_token: "li-access-token-0002", token_type: "Bearer" })
      : Response.json({
          sub: "li-1",
          email: "ada@example.com",
          email_verified: true,
          name: "Ada",
          picture: "https://p.example/a.png",
          ...claims,
        }),
  );
  const a = makeAuth({
    social: { linkedin: { clientId: "li-id", clientSecret: "li-secret" }, fetch: f.fetchFn },
    ...(auth ? { storage: auth.storage } : {}),
  });
  const s = await startSocial(a.config, { provider: "linkedin", ip: "1.1.1.1" });
  if (!s.ok) throw new Error(s.code);
  const r = await completeSocial(a.config, {
    provider: "linkedin",
    state: new URL(s.value.location).searchParams.get("state"),
    code: "code-1",
    error: null,
    bindToken: s.value.bindToken,
    ip: "1.1.1.1",
    userAgent: "ua",
  });
  // makeAuth gives its own store to `config`; a passed store is the one in use.
  const storage = a.config.storage;
  return { answer: r.ok ? await signedIn(storage) : { code: r.code }, storage };
}

/** Google or Apple: the profile comes from the ID token of the callback. */
async function idToken(provider: "google" | "apple", claims: Claims, user?: string) {
  const tokens: Record<string, FakeIdToken> = {};
  const a = socialAuth({}, fakeJwt(tokens));
  const s = await startSocial(a.config, { provider, ip: "1.1.1.1" });
  if (!s.ok) throw new Error(s.code);
  const url = new URL(s.value.location);
  tokens["idtok-default"] = {
    audience: provider === "google" ? "gid" : APPLE.clientId,
    issuer: provider === "google" ? "https://accounts.google.com" : "https://appleid.apple.com",
    claims: {
      sub: "p-1",
      email: "ada@example.com",
      email_verified: provider === "google" ? true : "true",
      ...(provider === "google" ? { name: "Ada", picture: "https://p.example/a.png" } : {}),
      nonce: url.searchParams.get("nonce") ?? "",
      ...claims,
    },
  };
  const r = await completeSocial(a.config, {
    provider,
    state: url.searchParams.get("state"),
    code: "code-1",
    error: null,
    bindToken: s.value.bindToken,
    ip: "1.1.1.1",
    userAgent: "ua",
    ...(user === undefined ? {} : { user }),
  });
  return { answer: r.ok ? await signedIn(a.storage) : { code: r.code }, storage: a.storage };
}

let key: { privateKey: CryptoKey; jwk: Claims };

beforeAll(async () => {
  const pair = await generateKeyPair("RS256", { extractable: true });
  key = {
    privateKey: pair.privateKey,
    jwk: { ...(await exportJWK(pair.publicKey)), kid: "k1", alg: "RS256", use: "sig" },
  };
});

/** The ID-token route that One Tap and a native sheet use. Core's own seam verifies the token. */
async function native(provider: "google" | "apple", claims: Claims, body: Claims = {}) {
  const f = fakeFetch(() => Response.json({ keys: [key.jwk] }));
  const a = makeAuth({
    social: {
      google: { clientId: "gid", clientSecret: "gsecret" },
      apple: APPLE,
      fetch: f.fetchFn,
      idToken: { requireNonce: false },
    },
  });
  const handle = createRouter(a.config, coreRoutes(a.config));
  const iat = Math.floor(a.clock.now().getTime() / 1000);
  const token = await new SignJWT({
    iss: provider === "google" ? "https://accounts.google.com" : "https://appleid.apple.com",
    aud: provider === "google" ? "gid" : APPLE.clientId,
    sub: "n-1",
    email: "ada@example.com",
    email_verified: true,
    ...(provider === "google" ? { name: "Ada", picture: "https://p.example/a.png" } : {}),
    iat,
    exp: iat + 3600,
    ...claims,
  })
    .setProtectedHeader({ alg: "RS256", kid: "k1" })
    .sign(key.privateKey);
  const res = await handle(
    post(
      `/auth/social/${provider}/id-token`,
      { idToken: recordCredential(token), ...body },
      { "cf-connecting-ip": "203.0.113.9" },
    ),
  );
  const answer: Answer =
    res.status === 200
      ? await signedIn(a.storage)
      : { code: ((await res.json()) as { error: string }).error };
  return { answer, storage: a.storage };
}

/** An OIDC connection of an organization. */
async function sso(claims: Claims) {
  const w = ssoSignInWorld();
  const { connectionId } = await acmeWithSso(w);
  const before = (await usersOf(w.storage)).length;
  const r = await ssoSignIn(w, connectionId, "acme", {
    sub: "s-1",
    email: "ada@acme.example",
    name: "Ada",
    picture: "https://p.example/a.png",
    ...claims,
  });
  const made = (await usersOf(w.storage)).slice(before);
  const [user] = made;
  const answer: Answer = user
    ? { email: user.email, name: user.name, image: user.image }
    : { code: r.error ?? `status ${r.res.status}` };
  return { answer, made: made.length };
}

const FLOWS = [
  { name: "LinkedIn user info", run: linkedin },
  { name: "the Google callback", run: (c: Claims) => idToken("google", c) },
  { name: "the Apple callback", run: (c: Claims) => idToken("apple", c) },
  { name: "the Google ID-token route", run: (c: Claims) => native("google", c) },
  { name: "the Apple ID-token route", run: (c: Claims) => native("apple", c) },
] as const;

describe.each(FLOWS)("the text of a provider answer: $name", (flow) => {
  it.each(BAD)("refuses a subject with %s as oauth_failed", async (_name, bad) => {
    const r = await flow.run({ sub: `p${bad}` });
    expect(r.answer).toEqual({ code: "oauth_failed" });
    expect(await usersOf(r.storage)).toEqual([]);
  });

  it.each(BAD)("refuses an address with %s as email_required", async (_name, bad) => {
    for (const email of [`a${bad}@example.com`, `ada@exa${bad}mple.com`]) {
      const r = await flow.run({ email });
      expect(r.answer).toEqual({ code: "email_required" });
      expect(await usersOf(r.storage)).toEqual([]);
    }
  });

  it.each(BAD)("drops a name and an image with %s", async (_name, bad) => {
    const r = await flow.run({ name: `Ada${bad}`, picture: `https://p.example/${bad}.png` });
    expect(r.answer).toEqual({ email: "ada@example.com", name: null, image: null });
  });

  it("signs in with a good subject and address, also beyond ASCII", async () => {
    for (const [sub, email] of [
      ["p-1", "ada@example.com"],
      ["p-\u{1F600}", "\u{1F600}@example.com"],
      ["p-ë", "zoë@bücher.example"],
    ]) {
      const r = await flow.run({ sub, email });
      expect(r.answer).toMatchObject({ email });
    }
  });
});

describe("the text of a provider answer: the other fields and paths", () => {
  it.each(BAD)("drops an Apple name with %s from the form and from the app", async (_name, bad) => {
    const form = await idToken("apple", {}, JSON.stringify({ name: { firstName: `A${bad}` } }));
    expect(form.answer).toEqual({ email: "ada@example.com", name: null, image: null });
    // The body reader of the route refuses the text before the sign-in.
    const app = await native("apple", {}, { name: `A${bad}` });
    expect(app.answer).toEqual({ code: "invalid_body" });
  });

  it.each(BAD)(
    "signs in a known account whose address has %s, as with no address",
    async (_n, bad) => {
      const first = await linkedin({});
      expect(first.answer).toMatchObject({ email: "ada@example.com" });
      const base = { storage: first.storage } as ReturnType<typeof makeAuth>;
      const none = await linkedin({ email: undefined }, base);
      const again = await linkedin({ email: `a${bad}@example.com` }, base);
      expect(again.answer).toEqual(none.answer);
      expect(again.answer).toMatchObject({ email: "ada@example.com" });
      expect(await usersOf(first.storage)).toHaveLength(1);
    },
  );

  it.each(BAD)(
    "answers an SSO OIDC subject and address with %s as invalid ones",
    async (_n, bad) => {
      expect(await sso({ sub: `s${bad}` })).toEqual({ answer: { code: "sso_failed" }, made: 0 });
      for (const email of [`a${bad}@acme.example`, `ada@ac${bad}me.example`])
        expect(await sso({ email })).toEqual({ answer: { code: "email_required" }, made: 0 });
      expect(await sso({ name: `A${bad}`, picture: `https://p.example/${bad}.png` })).toEqual({
        answer: { email: "ada@acme.example", name: null, image: null },
        made: 1,
      });
      expect(await sso({ sub: "s-\u{1F600}", email: "zoë@acme.example" })).toMatchObject({
        answer: { email: "zoë@acme.example" },
        made: 1,
      });
    },
  );

  // A missing address, and an address with each text.
  const ADDRESSES: readonly [name: string, email: string | undefined][] = [
    ["no address", undefined],
    ...BAD.map(([name, bad]): [string, string] => [`${name} in the name`, `a${bad}@acme.example`]),
    ...BAD.map(([name, bad]): [string, string] => [
      `${name} in the domain`,
      `a@ac${bad}me.example`,
    ]),
  ];
  const accountOf = async (storage: StorageAdapter) => ({
    users: await usersOf(storage),
    links: await storage.findMany("identity", []),
  });

  it.each(ADDRESSES)(
    "refuses a linked SSO OIDC account for %s, and changes no row",
    async (_n, email) => {
      const w = ssoSignInWorld();
      const { connectionId } = await acmeWithSso(w);
      const good = { sub: "s-1", email: "ada@acme.example", name: "Ada" };
      expect((await ssoSignIn(w, connectionId, "acme", good)).token).not.toBeNull();
      const account = await accountOf(w.storage);
      expect(account.links.map((l) => l.subject)).toContain("s-1");
      const sessions = await w.storage.findMany("session", []);
      const bad = await ssoSignIn(w, connectionId, "acme", { ...good, email });
      expect({ error: bad.error, token: bad.token, challenge: bad.challenge }).toEqual({
        error: "email_required",
        token: null,
        challenge: null,
      });
      expect(await w.storage.findMany("session", [])).toEqual(sessions);
      expect(await accountOf(w.storage)).toEqual(account);
      // The next sign-in with a good address opens a session of the same account.
      const next = await ssoSignIn(w, connectionId, "acme", good);
      expect(next.error).toBeNull();
      expect(next.token).not.toBeNull();
      expect(await w.storage.findMany("session", [])).toHaveLength(sessions.length + 1);
      expect(await accountOf(w.storage)).toEqual(account);
    },
  );

  it.each(ADDRESSES)(
    "signs in a linked social account for %s, and changes no row",
    async (_n, email) => {
      const first = await linkedin({});
      const account = await accountOf(first.storage);
      const sessions = await first.storage.findMany("session", []);
      expect(account.links.map((l) => l.subject)).toContain("li-1");
      expect(sessions).toHaveLength(1);
      const again = await linkedin({ email }, { storage: first.storage } as ReturnType<
        typeof makeAuth
      >);
      expect(again.answer).toEqual(first.answer);
      expect(await first.storage.findMany("session", [])).toHaveLength(2);
      expect(await accountOf(first.storage)).toEqual(account);
    },
  );
});

describe("normalizeEmail and the text that storage refuses", () => {
  it.each(BAD)("answers null for %s in each part", (_name, bad) => {
    for (const email of [`${bad}a@example.com`, `a@exa${bad}mple.com`, `a@example.co${bad}`]) {
      expect(normalizeEmail(email)).toBeNull();
      expect(normalizeEmailPrefix(email)).toBeNull();
    }
  });

  it("keeps each good address", () => {
    for (const [raw, want] of [
      [" Ada@Example.COM ", "ada@example.com"],
      ["\u{1F600}@example.com", "\u{1F600}@example.com"],
      ["ZoË@bücher.example", "zoë@bücher.example"],
      ["用户@例子.广告", "用户@例子.广告"],
      ["a@xn--bcher-kva.example", "a@xn--bcher-kva.example"],
      ["a+b@example.com", "a+b@example.com"],
      ["\u{10FFFF}@example.com", "\u{10FFFF}@example.com"],
    ] as const)
      expect(normalizeEmail(raw)).toBe(want);
  });
});

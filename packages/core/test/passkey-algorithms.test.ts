import { describe, expect, it } from "vitest";
import { type AuthConfig, resolveConfig } from "../src/config.js";
import { passkeyAuthenticationOptions } from "../src/engine/passkeys.js";
import { enablePasskeyMethod } from "../src/engine/second-factor-methods.js";
import { ROUTES } from "../src/http/route-list.js";
import { createRouter } from "../src/http/router.js";
import { coreRoutes } from "../src/http/routes/index.js";
import type { AuthEvent } from "../src/observe/port.js";
import { fromBase64Url, toBase64Url } from "../src/primitives/crypto.js";
import { createSimpleWebAuthnSeam, type WebAuthnSeam } from "../src/seams/webauthn.js";
import {
  type SoftAuthenticationResponse,
  SoftAuthenticator,
  type SoftAuthenticatorOptions,
  TEST_SECRET,
} from "../src/testing/soft-authenticator.js";
import { APP_ORIGIN, BASE_URL, makeAuth, post, recordCredential, settled } from "./helpers.js";
import { FAST } from "./password-helpers.js";
import { type Auth, EMAIL, PASSWORD, verifiedSession } from "./totp-helpers.js";

/**
 * Plan 16a Task 5 (D1): core refuses a passkey whose key algorithm is
 * outside `passkey.algorithms`, at both registrations and at each assertion.
 * Each key comes from a real ceremony of `SoftAuthenticator`. A stored RS256
 * passkey comes from a registration on a config with no list. The list
 * config then opens on the same store, as an app that sets the list after
 * its users registered.
 */

const RP = { rpID: "example.com", rpName: "Example", origins: [APP_ORIGIN] };
const LIST = [-8, -7];
const ADDED = "A passkey was added to your account.";
const DAY = 86_400_000;

type Algorithm = NonNullable<SoftAuthenticatorOptions["algorithm"]>;
type Handle = (request: Request) => Promise<Response>;

interface View {
  auth: Auth;
  handle: Handle;
  /** The `ceremony` of each `passkey.algorithm_refused` event of this config, in order. */
  refused: () => Promise<unknown[]>;
  /** The names of every event of this config, in order. */
  names: () => Promise<string[]>;
}

/** A recording sink: the router scopes the observer, so the test reads the batches. */
function recording() {
  const batches: AuthEvent[][] = [];
  return {
    batches,
    observe: { sink: { write: (b: readonly AuthEvent[]) => void batches.push([...b]) } },
  };
}

function view(auth: Auth, batches: AuthEvent[][]): View {
  const events = async () => {
    await auth.config.observe.flush();
    return batches.flat() as (AuthEvent & { ceremony?: unknown })[];
  };
  return {
    auth,
    handle: settled(createRouter(auth.config, coreRoutes(auth.config))),
    refused: async () =>
      (await events()).filter((e) => e.name === "passkey.algorithm_refused").map((e) => e.ceremony),
    names: async () => (await events()).map((e) => e.name),
  };
}

/**
 * One store, one clock, and one mail list, with two configs on them: `open`
 * with no list, and `listed` with the list [-8, -7] and the overrides.
 */
function world(listed: Partial<AuthConfig> = {}) {
  const passkey = { ...RP, signUp: { isolateLimiter: "allow" as const } };
  const openSink = recording();
  const listedSink = recording();
  const open = makeAuth({
    password: { hash: FAST, uniformSignUp: false },
    passkey,
    observe: openSink.observe,
  });
  const config = resolveConfig({
    observe: listedSink.observe,
    baseURL: BASE_URL,
    secret: TEST_SECRET,
    trustedOrigins: [APP_ORIGIN],
    storage: open.storage,
    clock: open.clock,
    mail: {
      send: async (m) => {
        open.mail.push(m);
      },
    },
    password: { hash: FAST, uniformSignUp: false },
    passkey: { ...passkey, algorithms: LIST },
    ...listed,
  });
  return {
    open: view(open, openSink.batches),
    listed: view({ ...open, config }, listedSink.batches),
    storage: open.storage,
  };
}

let n = 0;
/** A new client IP, so no per-IP limit decides a test. Core reads `cf-connecting-ip`. */
const ip = () => ({ "cf-connecting-ip": `203.0.113.${(++n % 250) + 1}` });

const cookieOf = (v: View, token: string) => ({ cookie: `${v.auth.config.cookieName}=${token}` });

async function answer(res: Response): Promise<{ status: number; error: unknown }> {
  const body = (await res.json()) as { error?: unknown };
  return { status: res.status, error: body.error };
}

interface CreationOptions {
  challenge: string;
  user: { id: string };
  pubKeyCredParams: { alg: number }[];
  excludeCredentials?: { id: string }[];
}

/** A registration of a new soft key of `algorithm` through the routes of `v`. */
async function register(v: View, cookie: { cookie: string }, algorithm: Algorithm) {
  const soft = await SoftAuthenticator.create({ rpID: RP.rpID, origin: APP_ORIGIN, algorithm });
  const o = await v.handle(post("/auth/passkey/register/options", {}, cookie));
  expect(o.status).toBe(200);
  const options = (await o.json()) as CreationOptions;
  const response = await soft.register(options.challenge, fromBase64Url(options.user.id));
  const res = await v.handle(post("/auth/passkey/register/verify", { response }, cookie));
  return { soft, res, options };
}

/** A passkey-first sign-up of a new soft key of `algorithm` through the routes of `v`. */
async function signUp(v: View, algorithm: Algorithm) {
  const soft = await SoftAuthenticator.create({ rpID: RP.rpID, origin: APP_ORIGIN, algorithm });
  const o = await v.handle(post("/auth/passkey/sign-up/options", { name: "Ana" }, ip()));
  expect(o.status).toBe(200);
  const options = (await o.json()) as CreationOptions;
  const response = await soft.register(options.challenge, fromBase64Url(options.user.id));
  const res = await v.handle(post("/auth/passkey/sign-up/verify", { response }, ip()));
  return { soft, res, options };
}

/** The session token of an answer that set the session cookie of `v`. */
function setToken(v: View, res: Response): string {
  const name = `${v.auth.config.cookieName}=`;
  const line = res.headers.getSetCookie().find((s) => s.startsWith(name));
  const token = line?.slice(name.length).split(";")[0];
  if (!token) throw new Error("no session cookie");
  return recordCredential(token);
}

/** The passkey row id of the credential of `soft`. */
async function passkeyIdOf(storage: Storage, soft: SoftAuthenticator): Promise<string> {
  const row = await storage.findOne("passkey", [
    { field: "credentialId", op: "eq", value: soft.credentialId },
  ]);
  if (!row) throw new Error("no passkey row");
  return row.id;
}

/** A sign-in assertion of `soft` through the routes of `v`. `change` edits the assertion. */
async function signIn(
  v: View,
  soft: SoftAuthenticator,
  change: (r: SoftAuthenticationResponse) => SoftAuthenticationResponse = (r) => r,
) {
  const o = await v.handle(post("/auth/passkey/authenticate/options", {}, ip()));
  expect(o.status).toBe(200);
  const { challenge } = (await o.json()) as { challenge: string };
  const response = change(await soft.authenticate(challenge));
  return v.handle(post("/auth/passkey/authenticate/verify", { response }, ip()));
}

/** The assertion with the last byte of its signature changed. */
function brokenSignature(r: SoftAuthenticationResponse): SoftAuthenticationResponse {
  const bytes = fromBase64Url(r.response.signature);
  bytes[bytes.length - 1] = (bytes[bytes.length - 1] ?? 0) ^ 0xff;
  return { ...r, response: { ...r.response, signature: toBase64Url(bytes) } };
}

type Storage = ReturnType<typeof world>["storage"];

async function counterOf(storage: Storage, credentialId: string): Promise<number | undefined> {
  const row = await storage.findOne("passkey", [
    { field: "credentialId", op: "eq", value: credentialId },
  ]);
  return row?.counter;
}

const addedMails = (v: View) => v.auth.mail.filter((m) => m.text.includes(ADDED));

/** A verified user with a session of `v`, and the RS256 passkey of a registration with no list. */
async function storedRs256(w: ReturnType<typeof world>) {
  const s = await verifiedSession(w.open.auth);
  const { soft, res } = await register(w.open, cookieOf(w.open, s.token), "RS256");
  expect(res.status).toBe(200);
  return { s, soft };
}

describe("core refuses a passkey outside passkey.algorithms (plan 16a Task 5)", () => {
  it("T5-1 offers exactly the list, in its order", async () => {
    const w = world();
    const s = await verifiedSession(w.listed.auth);
    const o = await w.listed.handle(
      post("/auth/passkey/register/options", {}, cookieOf(w.listed, s.token)),
    );
    expect(o.status).toBe(200);
    const options = (await o.json()) as CreationOptions;
    expect(options.pubKeyCredParams.map((p) => p.alg)).toEqual([-8, -7]);
  });

  it("T5-2 refuses an RS256 registration: no row, one event, no notice; the seam gets the list", async () => {
    const seen: unknown[] = [];
    const seam = createSimpleWebAuthnSeam();
    const recording: WebAuthnSeam = {
      ...seam,
      registrationOptions(input) {
        seen.push(["options", input.algorithms]);
        return seam.registrationOptions(input);
      },
      verifyRegistration(input) {
        seen.push(["verify", input.algorithms]);
        return seam.verifyRegistration(input);
      },
    };
    const w = world({ webauthn: recording });
    const s = await verifiedSession(w.listed.auth);
    const { res } = await register(w.listed, cookieOf(w.listed, s.token), "RS256");
    expect(await answer(res)).toEqual({ status: 400, error: "passkey_algorithm" });
    expect(await w.storage.findMany("passkey", [])).toEqual([]);
    expect(await w.listed.refused()).toEqual(["registration"]);
    expect(await w.listed.names()).not.toContain("passkey.registration_rejected");
    expect(addedMails(w.listed)).toEqual([]);
    expect(seen).toEqual([
      ["options", LIST],
      ["verify", LIST],
    ]);
  });

  it("T5-3 refuses an RS256 passkey-first sign-up: no user row, no passkey row", async () => {
    const w = world();
    const { res, options } = await signUp(w.listed, "RS256");
    expect(options.pubKeyCredParams.map((p) => p.alg)).toEqual([-8, -7]);
    expect(await answer(res)).toEqual({ status: 400, error: "passkey_algorithm" });
    expect(await w.storage.findMany("user", [])).toEqual([]);
    expect(await w.storage.findMany("passkey", [])).toEqual([]);
    expect(await w.listed.refused()).toEqual(["registration"]);
  });

  it("T5-4 registers an ES256 passkey with the list", async () => {
    const w = world();
    const s = await verifiedSession(w.listed.auth);
    const { res } = await register(w.listed, cookieOf(w.listed, s.token), "ES256");
    expect(res.status).toBe(200);
    expect(await w.storage.findMany("passkey", [])).toHaveLength(1);
    expect(addedMails(w.listed)).toHaveLength(1);
    expect(await w.listed.refused()).toEqual([]);
  });

  it("T5-5 refuses RS256 by core's own check when the seam drops the list", async () => {
    const seam = createSimpleWebAuthnSeam();
    const blind: WebAuthnSeam = {
      ...seam,
      registrationOptions: ({ algorithms: _a, ...input }) => seam.registrationOptions(input),
      verifyRegistration: ({ algorithms: _a, ...input }) => seam.verifyRegistration(input),
    };
    const w = world({ webauthn: blind });
    const s = await verifiedSession(w.listed.auth);
    const { res } = await register(w.listed, cookieOf(w.listed, s.token), "RS256");
    expect(await answer(res)).toEqual({ status: 400, error: "passkey_algorithm" });
    const up = await signUp(w.listed, "RS256");
    expect(await answer(up.res)).toEqual({ status: 400, error: "passkey_algorithm" });
    expect(await w.storage.findMany("passkey", [])).toEqual([]);
    expect(await w.storage.findMany("user", [])).toHaveLength(1);
    expect(addedMails(w.listed)).toEqual([]);
    expect(await w.listed.refused()).toEqual(["registration", "registration"]);
  });

  it("T5-6 refuses the sign-in of an RS256 passkey stored before the list", async () => {
    const w = world();
    const { soft } = await storedRs256(w);
    const sessions = (await w.storage.findMany("session", [])).length;
    const res = await signIn(w.listed, soft);
    expect(await answer(res)).toEqual({ status: 400, error: "passkey_algorithm" });
    expect(await w.storage.findMany("session", [])).toHaveLength(sessions);
    expect(await counterOf(w.storage, soft.credentialId)).toBe(0);
    expect(await w.listed.refused()).toEqual(["authentication"]);
  });

  it("T5-7 refuses the stored RS256 passkey at the enable, the re-authentication, and the second factor", async () => {
    const w = world();
    const { s, soft } = await storedRs256(w);
    const cookie = cookieOf(w.listed, s.token);
    // The enable: its proof is a sign-in assertion.
    const o = await w.listed.handle(post("/auth/passkey/authenticate/options", {}, ip()));
    const { challenge } = (await o.json()) as { challenge: string };
    const enable = await w.listed.handle(
      post(
        "/auth/second-factor/passkey/enable",
        { password: PASSWORD, response: await soft.authenticate(challenge) },
        cookie,
      ),
    );
    expect(await answer(enable)).toEqual({ status: 400, error: "passkey_failed" });
    expect(await w.storage.findMany("secondFactor", [])).toEqual([]);
    expect(await w.listed.refused()).toEqual(["authentication"]);
    // The re-authentication of a stale session.
    w.open.auth.clock.advance(DAY);
    const before = await w.storage.findOne("session", [
      { field: "id", op: "eq", value: s.session.id },
    ]);
    const r = await w.listed.handle(post("/auth/reauth/passkey/options", {}, cookie));
    expect(r.status).toBe(200);
    const reauthOptions = (await r.json()) as { challenge: string };
    const reauth = await w.listed.handle(
      post("/auth/reauth", { passkey: await soft.authenticate(reauthOptions.challenge) }, cookie),
    );
    expect(await answer(reauth)).toEqual({ status: 400, error: "passkey_failed" });
    const after = await w.storage.findOne("session", [
      { field: "id", op: "eq", value: s.session.id },
    ]);
    expect(after?.freshAt).toEqual(before?.freshAt);
    expect(await w.listed.refused()).toEqual(["authentication", "authentication"]);
    // The second factor: the method turns on with no list, then the list config signs in.
    const fresh = await verifiedSession(w.open.auth);
    const signInOptions = await passkeyAuthenticationOptions(w.open.auth.config, { ip: null });
    if (!signInOptions.ok) throw new Error(signInOptions.code);
    const enabled = await enablePasskeyMethod(w.open.auth.config, {
      session: fresh,
      password: PASSWORD,
      response: await soft.authenticate(signInOptions.value.challenge),
    });
    if (!enabled.ok) throw new Error(enabled.code);
    for (const code of enabled.value.backupCodes) recordCredential(code);
    const counter = await counterOf(w.storage, soft.credentialId);
    const sessions = (await w.storage.findMany("session", [])).length;
    const first = await w.listed.handle(
      post("/auth/password/sign-in", { email: EMAIL, password: PASSWORD }, ip()),
    );
    const { twoFactor } = (await first.json()) as { twoFactor: { challenge: string } };
    const f = await w.listed.handle(
      post("/auth/second-factor/passkey/options", { challenge: twoFactor.challenge }),
    );
    expect(f.status).toBe(200);
    const factorOptions = (await f.json()) as { challenge: string };
    const verify = await w.listed.handle(
      post("/auth/totp/verify", {
        challenge: twoFactor.challenge,
        passkey: await soft.authenticate(factorOptions.challenge),
      }),
    );
    // The second factor answers its own failure (plan 16a deviation 2).
    expect(await answer(verify)).toEqual({ status: 400, error: "invalid_code" });
    expect(await w.storage.findMany("session", [])).toHaveLength(sessions);
    expect(await counterOf(w.storage, soft.credentialId)).toBe(counter);
    expect(await w.listed.refused()).toEqual([
      "authentication",
      "authentication",
      "authentication",
    ]);
  });

  it("T5-8 checks the list before the signature: a broken signature answers passkey_algorithm", async () => {
    const w = world();
    const { soft } = await storedRs256(w);
    // With no list, the same break answers passkey_failed: the signature is broken.
    const control = await signIn(w.open, soft, brokenSignature);
    expect(await answer(control)).toEqual({ status: 400, error: "passkey_failed" });
    const res = await signIn(w.listed, soft, brokenSignature);
    expect(await answer(res)).toEqual({ status: 400, error: "passkey_algorithm" });
    expect(await counterOf(w.storage, soft.credentialId)).toBe(0);
    expect(await w.listed.refused()).toEqual(["authentication"]);
  });

  it("T5-9 with no list, an RS256 passkey registers and signs in as before", async () => {
    const w = world();
    const { soft } = await storedRs256(w);
    const res = await signIn(w.open, soft);
    expect(res.status).toBe(200);
    expect(await counterOf(w.storage, soft.credentialId)).toBe(soft.counter);
    expect(await w.open.refused()).toEqual([]);
  });

  it("T5-10 refuses a key whose algorithm the seam cannot read, at the sign-in and at the registration", async () => {
    const seam = createSimpleWebAuthnSeam();
    const w = world({ webauthn: { ...seam, credentialAlgorithm: () => null } });
    const s = await verifiedSession(w.open.auth);
    const { soft, res } = await register(w.open, cookieOf(w.open, s.token), "ES256");
    expect(res.status).toBe(200);
    const signedIn = await signIn(w.listed, soft);
    expect(await answer(signedIn)).toEqual({ status: 400, error: "passkey_algorithm" });
    expect(await counterOf(w.storage, soft.credentialId)).toBe(0);
    const again = await register(w.listed, cookieOf(w.listed, s.token), "ES256");
    expect(await answer(again.res)).toEqual({ status: 400, error: "passkey_algorithm" });
    expect(await w.storage.findMany("passkey", [])).toHaveLength(1);
    expect(await w.listed.refused()).toEqual(["authentication", "registration"]);
  });

  it("T5-12 reads a throw of credentialAlgorithm as null, at the sign-in and at the registration", async () => {
    const seam = createSimpleWebAuthnSeam();
    const throwing: WebAuthnSeam = {
      ...seam,
      credentialAlgorithm: () => {
        throw new Error("the custom seam cannot decode the key");
      },
    };
    const w = world({ webauthn: throwing });
    const s = await verifiedSession(w.open.auth);
    const { soft, res } = await register(w.open, cookieOf(w.open, s.token), "ES256");
    expect(res.status).toBe(200);
    const signedIn = await signIn(w.listed, soft);
    expect(await answer(signedIn)).toEqual({ status: 400, error: "passkey_algorithm" });
    expect(await counterOf(w.storage, soft.credentialId)).toBe(0);
    const again = await register(w.listed, cookieOf(w.listed, s.token), "ES256");
    expect(await answer(again.res)).toEqual({ status: 400, error: "passkey_algorithm" });
    expect(await w.storage.findMany("passkey", [])).toHaveLength(1);
    expect(await w.listed.refused()).toEqual(["authentication", "registration"]);
  });

  it("T5-11 lists passkey_algorithm on the three verify routes", () => {
    const codesOf = (path: string): readonly string[] =>
      ROUTES.find((r) => r.method === "POST" && r.path === path)?.codes ?? [];
    for (const path of [
      "/passkey/register/verify",
      "/passkey/authenticate/verify",
      "/passkey/sign-up/verify",
    ])
      expect([path, codesOf(path).includes("passkey_algorithm")]).toEqual([path, true]);
  });
});

describe("a passkey outside the list is no way in (plan 16a, rulings F-R1 and F-R2)", () => {
  it("FA-1 keeps the ES256 passkey when only a refused RS256 passkey stays: 409 last_credential", async () => {
    const w = world();
    // A passkey-first user: no address and no password. The RS256 sign-up has no list.
    const up = await signUp(w.open, "RS256");
    expect(up.res.status).toBe(200);
    const cookie = cookieOf(w.listed, setToken(w.open, up.res));
    const { soft, res } = await register(w.listed, cookie, "ES256");
    expect(res.status).toBe(200);
    const id = await passkeyIdOf(w.storage, soft);
    const refused = await w.listed.handle(post("/auth/passkeys/delete", { id }, cookie));
    expect(await answer(refused)).toEqual({ status: 409, error: "last_credential" });
    expect(await w.storage.findMany("passkey", [])).toHaveLength(2);
    // With no list, the RS256 passkey signs in, so the same delete passes.
    const passed = await w.open.handle(post("/auth/passkeys/delete", { id }, cookie));
    expect(passed.status).toBe(200);
    expect(await w.storage.findMany("passkey", [])).toHaveLength(1);
  });

  it("FA-2 keeps the ES256 passkey of the passkey method when only a refused RS256 passkey stays", async () => {
    const w = world();
    const { s } = await storedRs256(w);
    const { soft } = await register(w.listed, cookieOf(w.listed, s.token), "ES256");
    // The method turns on with the list: the ES256 passkey proves the person holds it.
    const fresh = await verifiedSession(w.listed.auth);
    const signInOptions = await passkeyAuthenticationOptions(w.listed.auth.config, { ip: null });
    if (!signInOptions.ok) throw new Error(signInOptions.code);
    const enabled = await enablePasskeyMethod(w.listed.auth.config, {
      session: fresh,
      password: PASSWORD,
      response: await soft.authenticate(signInOptions.value.challenge),
    });
    if (!enabled.ok) throw new Error(enabled.code);
    for (const code of enabled.value.backupCodes) recordCredential(code);
    const cookie = cookieOf(w.listed, fresh.token);
    const id = await passkeyIdOf(w.storage, soft);
    const refused = await w.listed.handle(post("/auth/passkeys/delete", { id }, cookie));
    expect(await answer(refused)).toEqual({ status: 409, error: "second_factor_last_method" });
    expect(await w.storage.findMany("passkey", [])).toHaveLength(2);
    // With no list, the RS256 passkey serves the method, so the same delete passes.
    const passed = await w.open.handle(post("/auth/passkeys/delete", { id }, cookie));
    expect(passed.status).toBe(200);
    expect(await w.storage.findMany("passkey", [])).toHaveLength(1);
  });

  it("FA-3 leaves a passkey outside the list out of excludeCredentials", async () => {
    const w = world();
    const { s, soft: rs256 } = await storedRs256(w);
    const cookie = cookieOf(w.listed, s.token);
    const { soft: es256, res } = await register(w.listed, cookie, "ES256");
    expect(res.status).toBe(200);
    const excluded = async (v: View) => {
      const o = await v.handle(post("/auth/passkey/register/options", {}, cookie));
      expect(o.status).toBe(200);
      const options = (await o.json()) as CreationOptions;
      return (options.excludeCredentials ?? []).map((c) => c.id).sort();
    };
    // So the device of the refused key can make a new key in its place.
    expect(await excluded(w.listed)).toEqual([es256.credentialId]);
    expect(await excluded(w.open)).toEqual([rs256.credentialId, es256.credentialId].sort());
  });
});

import { describe, expect, it } from "vitest";
import { type AuthConfig, type MailMessage, resolveConfig } from "../src/config.js";
import {
  approvalPasskeyChallenge,
  passkeyAuthenticationOptions,
  passkeyRegistrationOptions,
  requirePasskeyProof,
  secondFactorPasskeyOptions,
  verifyPasskeyRegistration,
} from "../src/engine/passkeys.js";
import { fromBase64Url, sha256Hex, toBase64Url } from "../src/primitives/crypto.js";
import { newId } from "../src/primitives/ids.js";
import { AGENT_APPROVAL_PREFIX, type UserRow } from "../src/schema.js";
import { createSimpleWebAuthnSeam, type WebAuthnSeam } from "../src/seams/webauthn.js";
import {
  type SoftAuthenticationResponse,
  SoftAuthenticator,
  type SoftAuthenticatorOptions,
  TEST_SECRET,
} from "../src/testing/soft-authenticator.js";
import { callsOf, type World, world } from "./agent-use-world.js";
import { APP_ORIGIN, BASE_URL, post, sessionFor } from "./helpers.js";
import { signedIn } from "./oauth-helpers.js";

/**
 * Rule B of the extension of plan 14d (Task 11, contract a3d 11.2, rulings P29 to P36): while
 * `agents.approval.presence` is "passkey", a session adds or deletes a passkey of an account
 * that has an admitted passkey only with the proof of one of them. The proof is an assertion
 * over the options of `POST /reauth/passkey/options`, in the body field `passkey`. Each request
 * goes through `auth.handle`. Each passkey of the setup comes from a registration through the
 * engine, as `reauth-proofs.test.ts` does: the in-process calls apply no rule B (ruling P33).
 */

const RP = { rpID: "example.com", rpName: "Example", origins: [BASE_URL] };
const IP = "203.0.113.9";
const MINUTE = 60_000;
/** A credential JSON of the form that `credentialJson` admits, over no challenge. */
const JUNK = { id: "c1", response: { clientDataJSON: "e30" } };
const REQUIRED = { status: 403, body: { error: "passkey_proof_required" } };
const FAILED = { status: 403, body: { error: "passkey_proof_failed" } };
const OK = { status: 200, body: { ok: true } };
const REMOVED_TEXT = "A passkey was removed from your account.";

type Mode = "none" | "fresh" | "passkey" | "off";

/** A world with the passkey feature and the approval mode `mode` ("off": no approval key). */
function proofWorld(mode: Mode, extra: Partial<AuthConfig> = {}) {
  const mails: MailMessage[] = [];
  const h = world({
    passkey: RP,
    mail: {
      send: async (m) => {
        mails.push(m);
      },
    },
    ...(mode === "off" ? {} : { agents: { approval: { presence: mode } } }),
    ...extra,
  });
  h.meter.limits = true;
  return { h, mails };
}

/** A passkey of `user`, by a registration through the engine. */
async function registered(
  h: World,
  user: UserRow,
  opts: Partial<SoftAuthenticatorOptions> = {},
  config = h.config,
): Promise<{ soft: SoftAuthenticator; id: string }> {
  const soft = await SoftAuthenticator.create({ rpID: RP.rpID, origin: BASE_URL, ...opts });
  const options = await passkeyRegistrationOptions(config, {
    session: await sessionFor(config, user),
  });
  if (!options.ok) throw new Error(options.code);
  const r = await verifyPasskeyRegistration(config, {
    session: await sessionFor(config, user),
    response: await soft.register(options.value.challenge, new TextEncoder().encode(user.id)),
  });
  if (!r.ok) throw new Error(r.code);
  return { soft, id: r.value.id };
}

/** The status and the JSON body of one POST of the route `path`, with the cookie and the IP. */
async function call(h: World, path: string, cookie: string | null, body: unknown) {
  const res = await h.auth.handle(
    post(`/auth${path}`, body, {
      ...(cookie === null ? {} : { cookie }),
      "cf-connecting-ip": IP,
    }),
  );
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

/** The challenge of `POST /reauth/passkey/options` for the session of `cookie`. */
async function reauthChallenge(h: World, cookie: string): Promise<string> {
  const r = await call(h, "/reauth/passkey/options", cookie, {});
  if (r.status !== 200) throw new Error(`reauth options answered ${r.status}`);
  return String(r.body.challenge);
}

/** The proof of rule B: the assertion of `soft` over a new re-authentication challenge. */
async function proofOf(
  h: World,
  cookie: string,
  soft: SoftAuthenticator,
): Promise<{ passkey: SoftAuthenticationResponse; challenge: string }> {
  const challenge = await reauthChallenge(h, cookie);
  return { passkey: await soft.authenticate(challenge), challenge };
}

/** The challenge row of the challenge text `challenge`. */
async function challengeRow(h: World, challenge: string) {
  const row = await h.storage.findOne("verification", [
    { field: "valueHash", op: "eq", value: await sha256Hex(challenge) },
  ]);
  if (!row) throw new Error("no challenge row");
  return row;
}

/** The passkey challenge rows of the kind `kind`. */
async function rowsOfKind(h: World, kind: string) {
  const rows = await h.storage.findMany("verification", [
    { field: "purpose", op: "eq", value: "passkey-challenge" },
  ]);
  return rows.filter((v) => (v.data as { kind?: unknown }).kind === kind);
}

const passkeysOf = (h: World, user: UserRow) =>
  h.storage.findMany("passkey", [{ field: "userId", op: "eq", value: user.id }]);

const verifyCounts = (calls: string[]) =>
  calls.filter((c) => c === "limit:passkey-verify:ip").length;

/** The authenticator data of `a` with the flag bits `bits` of byte 32 cleared. */
function clearedFlags(a: SoftAuthenticationResponse, bits: number): SoftAuthenticationResponse {
  const bytes = fromBase64Url(a.response.authenticatorData);
  bytes[32] = (bytes[32] ?? 0) & ~bits;
  return { ...a, response: { ...a.response, authenticatorData: toBase64Url(bytes) } };
}

/**
 * The seam of the product, with an assertion check that accepts each assertion: a replaced
 * seam that does not check user verification. The registration stays the real one.
 */
function acceptingSeam(): WebAuthnSeam {
  const seam = createSimpleWebAuthnSeam();
  return {
    ...seam,
    verifyAuthentication: async (input) => ({
      newCounter: input.credential.counter + 1,
      deviceType: "singleDevice",
      backedUp: false,
    }),
  };
}

describe("rule B at the two routes (extension of plan 14d, Task 11)", () => {
  it.each(["none", "fresh", "off"] as const)(
    "mode %s: U with a passkey; no field, then a field of credential form: register 200; delete 200 { ok: true }; the field is not read",
    async (mode) => {
      const { h } = proofWorld(mode);
      const s = await signedIn(h);
      const p1 = await registered(h, s.user);
      const p2 = await registered(h, s.user);
      const out = await callsOf(h, async () => [
        await call(h, "/passkey/register/options", s.cookie, {}),
        await call(h, "/passkey/register/options", s.cookie, { passkey: JUNK }),
        await call(h, "/passkeys/delete", s.cookie, { id: p1.id }),
        await call(h, "/passkeys/delete", s.cookie, { id: p2.id, passkey: JUNK }),
      ]);
      expect(out.value.map((r) => r.status)).toEqual([200, 200, 200, 200]);
      expect(out.value[2]).toEqual(OK);
      expect(verifyCounts(out.calls)).toBe(0);
      expect(await passkeysOf(h, s.user)).toEqual([]);
    },
  );

  it("no passkey: mode passkey; U with none; no field, then a field over a real reauth challenge: 200 each; the reauth challenge not spent; 0 passkey-verify:ip counts", async () => {
    const { h } = proofWorld("passkey");
    const s = await signedIn(h);
    const stranger = await SoftAuthenticator.create({ rpID: RP.rpID, origin: BASE_URL });
    const { passkey, challenge } = await proofOf(h, s.cookie, stranger);
    const out = await callsOf(h, async () => [
      await call(h, "/passkey/register/options", s.cookie, {}),
      await call(h, "/passkey/register/options", s.cookie, { passkey }),
    ]);
    expect(out.value.map((r) => r.status)).toEqual([200, 200]);
    expect((await challengeRow(h, challenge)).consumedAt).toBeNull();
    expect(verifyCounts(out.calls)).toBe(0);
  });

  it("register no proof: U with P1; no field: 403 passkey_proof_required; no registration challenge row; 0 limiter counts", async () => {
    const { h } = proofWorld("passkey");
    const s = await signedIn(h);
    await registered(h, s.user);
    const before = await rowsOfKind(h, "registration");
    const out = await callsOf(h, () => call(h, "/passkey/register/options", s.cookie, {}));
    expect(out.value).toEqual(REQUIRED);
    expect(await rowsOfKind(h, "registration")).toEqual(before);
    expect(out.calls.filter((c) => c.startsWith("limit:"))).toEqual([]);
  });

  it("delete no proof (RF3): U with P1; no field; then V's id: 403 passkey_proof_required both; P1 and V's passkey stay", async () => {
    const { h } = proofWorld("passkey");
    const s = await signedIn(h);
    const v = await signedIn(h, "bob@example.com");
    const p1 = await registered(h, s.user);
    const pv = await registered(h, v.user);
    expect(await call(h, "/passkeys/delete", s.cookie, { id: p1.id })).toEqual(REQUIRED);
    expect(await call(h, "/passkeys/delete", s.cookie, { id: pv.id })).toEqual(REQUIRED);
    expect((await passkeysOf(h, s.user)).map((p) => p.id)).toEqual([p1.id]);
    expect((await passkeysOf(h, v.user)).map((p) => p.id)).toEqual([pv.id]);
  });

  it("register proof: U with P1; a good proof: 200 options; the reauth challenge spent now; freshAt unchanged; proved on the registration row; verify 200; 2 passkeys", async () => {
    const { h } = proofWorld("passkey");
    const s = await signedIn(h);
    const p1 = await registered(h, s.user);
    h.clock.advance(MINUTE);
    const { passkey, challenge } = await proofOf(h, s.cookie, p1.soft);
    const options = await call(h, "/passkey/register/options", s.cookie, { passkey });
    expect(options.status).toBe(200);
    expect((await challengeRow(h, challenge)).consumedAt).toEqual(h.clock.now());
    const session = await h.storage.findOne("session", [
      { field: "id", op: "eq", value: s.session.id },
    ]);
    expect(session?.freshAt).toEqual(s.session.freshAt);
    const created = String(options.body.challenge);
    expect((await challengeRow(h, created)).data).toEqual({ kind: "registration", proved: true });
    const next = await SoftAuthenticator.create({ rpID: RP.rpID, origin: BASE_URL });
    const response = await next.register(created, new TextEncoder().encode(s.user.id));
    expect((await call(h, "/passkey/register/verify", s.cookie, { response })).status).toBe(200);
    expect(await passkeysOf(h, s.user)).toHaveLength(2);
  });

  it("delete proof: U with P1, P2; a proof by P2: delete P2 200 { ok: true }; P2 gone; notice passkey_removed", async () => {
    const { h, mails } = proofWorld("passkey");
    const s = await signedIn(h);
    const p1 = await registered(h, s.user);
    const p2 = await registered(h, s.user);
    const { passkey } = await proofOf(h, s.cookie, p2.soft);
    const sent = mails.length;
    expect(await call(h, "/passkeys/delete", s.cookie, { id: p2.id, passkey })).toEqual(OK);
    expect((await passkeysOf(h, s.user)).map((p) => p.id)).toEqual([p1.id]);
    expect(mails.slice(sent).map((m) => m.text.includes(REMOVED_TEXT))).toEqual([true]);
  });

  it("other ceremony (RF4): assertions over the sign-in, approval, and second factor options: 403 passkey_proof_failed each at register and delete; nothing written but the spent challenge", async () => {
    const { h } = proofWorld("passkey", {
      agents: { approval: { presence: "passkey", passkeyAgeMinutes: 0 } },
    });
    const s = await signedIn(h);
    const p1 = await registered(h, s.user);
    const approvalId = AGENT_APPROVAL_PREFIX + newId(h.clock.now());
    const challenges = async (): Promise<string[]> => {
      const signIn = await passkeyAuthenticationOptions(h.config, { ip: null });
      const approval = await approvalPasskeyChallenge(h.config, {
        user: s.user,
        approvalId,
        ip: null,
      });
      const second = await secondFactorPasskeyOptions(h.config, {
        userId: s.user.id,
        challengeId: "tf_x",
      });
      if (!signIn.ok || !approval.ok || !second.ok) throw new Error("no options");
      return [signIn.value.challenge, approval.value.challenge, second.value.challenge];
    };
    const registrations = await rowsOfKind(h, "registration");
    for (const path of ["/passkey/register/options", "/passkeys/delete"]) {
      for (const challenge of await challenges()) {
        const passkey = await p1.soft.authenticate(challenge);
        const body = path === "/passkeys/delete" ? { id: p1.id, passkey } : { passkey };
        expect({ challenge, answer: await call(h, path, s.cookie, body) }).toEqual({
          challenge,
          answer: FAILED,
        });
        expect((await challengeRow(h, challenge)).consumedAt).toEqual(h.clock.now());
      }
    }
    const rows = await passkeysOf(h, s.user);
    expect(rows.map((p) => [p.id, p.counter])).toEqual([[p1.id, 0]]);
    expect(await rowsOfKind(h, "registration")).toEqual(registrations);
  });

  it("other user (RF4): U's reauth challenge signed by V's key; V's reauth challenge signed by V, sent by U: 403 passkey_proof_failed both", async () => {
    const { h } = proofWorld("passkey");
    const s = await signedIn(h);
    const v = await signedIn(h, "bob@example.com");
    await registered(h, s.user);
    const pv = await registered(h, v.user);
    const own = await pv.soft.authenticate(await reauthChallenge(h, s.cookie));
    expect(await call(h, "/passkey/register/options", s.cookie, { passkey: own })).toEqual(FAILED);
    const theirs = await proofOf(h, v.cookie, pv.soft);
    expect(
      await call(h, "/passkey/register/options", s.cookie, { passkey: theirs.passkey }),
    ).toEqual(FAILED);
  });

  it("flags P3: a seam that accepts each assertion; UV clear, then UP clear: delete P1 403 passkey_proof_failed; P1 counter unchanged; with both set the same seam passes", async () => {
    const { h } = proofWorld("passkey", { webauthn: acceptingSeam() });
    const s = await signedIn(h);
    const p1 = await registered(h, s.user);
    p1.soft.userVerified = false;
    const noUv = await proofOf(h, s.cookie, p1.soft);
    p1.soft.userVerified = true;
    const set = await proofOf(h, s.cookie, p1.soft);
    const noUp = clearedFlags(set.passkey, 0x01);
    for (const passkey of [noUv.passkey, noUp]) {
      const out = await callsOf(h, () =>
        call(h, "/passkeys/delete", s.cookie, { id: p1.id, passkey }),
      );
      expect(out.value).toEqual(FAILED);
      expect(out.calls).not.toContain("update:passkey");
    }
    expect((await passkeysOf(h, s.user)).map((p) => [p.id, p.counter])).toEqual([[p1.id, 0]]);
    const good = await proofOf(h, s.cookie, p1.soft);
    const options = await call(h, "/passkey/register/options", s.cookie, { passkey: good.passkey });
    expect(options.status).toBe(200);
  });

  it("replay: one good proof: delete P2 200; the same proof for P1 403 passkey_proof_failed", async () => {
    const { h } = proofWorld("passkey");
    const s = await signedIn(h);
    const p1 = await registered(h, s.user);
    const p2 = await registered(h, s.user);
    const { passkey } = await proofOf(h, s.cookie, p1.soft);
    expect(await call(h, "/passkeys/delete", s.cookie, { id: p2.id, passkey })).toEqual(OK);
    expect(await call(h, "/passkeys/delete", s.cookie, { id: p1.id, passkey })).toEqual(FAILED);
    expect((await passkeysOf(h, s.user)).map((p) => p.id)).toEqual([p1.id]);
  });

  it("limit: 20 failed proofs from one IP; the 21st, a good proof: 403 passkey_proof_failed; its challenge not spent", async () => {
    const { h } = proofWorld("passkey");
    const s = await signedIn(h);
    const p1 = await registered(h, s.user);
    for (let i = 0; i < 20; i++)
      expect(await call(h, "/passkey/register/options", s.cookie, { passkey: JUNK })).toEqual(
        FAILED,
      );
    const { passkey, challenge } = await proofOf(h, s.cookie, p1.soft);
    const out = await callsOf(h, () => call(h, "/passkey/register/options", s.cookie, { passkey }));
    expect(out.value).toEqual(FAILED);
    expect(verifyCounts(out.calls)).toBe(1);
    expect((await challengeRow(h, challenge)).consumedAt).toBeNull();
  });

  it("order (E-R1): no session 401; a field 'x' 400 invalid_body; a session 1441 min old with no field 403 session_not_fresh with no proof read", async () => {
    const { h } = proofWorld("passkey");
    const s = await signedIn(h);
    const p1 = await registered(h, s.user);
    const unauthorized = { status: 401, body: { error: "unauthorized" } };
    const invalid = { status: 400, body: { error: "invalid_body" } };
    const stale = { status: 403, body: { error: "session_not_fresh" } };
    expect(await call(h, "/passkey/register/options", null, {})).toEqual(unauthorized);
    expect(await call(h, "/passkeys/delete", null, { id: p1.id })).toEqual(unauthorized);
    expect(await call(h, "/passkey/register/options", s.cookie, { passkey: "x" })).toEqual(invalid);
    expect(await call(h, "/passkeys/delete", s.cookie, { id: p1.id, passkey: "x" })).toEqual(
      invalid,
    );
    h.clock.advance(1441 * MINUTE);
    const out = await callsOf(h, async () => [
      await call(h, "/passkey/register/options", s.cookie, {}),
      await call(h, "/passkeys/delete", s.cookie, { id: p1.id }),
    ]);
    expect(out.value).toEqual([stale, stale]);
    expect(out.calls.filter((c) => c === "findMany:passkey" || c.startsWith("limit:"))).toEqual([]);
  });

  it("young only (Q2, ruling P30): age 1440; U's only passkey 1 minute old; no field: register and delete 403 passkey_proof_required; a proof by that passkey is accepted", async () => {
    const { h } = proofWorld("passkey");
    expect(h.config.agents?.approval?.passkeyAgeMinutes).toBe(1440);
    const s = await signedIn(h);
    const p1 = await registered(h, s.user);
    h.clock.advance(MINUTE);
    expect(await call(h, "/passkey/register/options", s.cookie, {})).toEqual(REQUIRED);
    expect(await call(h, "/passkeys/delete", s.cookie, { id: p1.id })).toEqual(REQUIRED);
    const { passkey } = await proofOf(h, s.cookie, p1.soft);
    expect((await call(h, "/passkey/register/options", s.cookie, { passkey })).status).toBe(200);
  });

  it("refused key (Q3, ruling P31): passkey.algorithms excludes U's only key; no field: register options 200", async () => {
    const { h } = proofWorld("passkey", { passkey: { ...RP, algorithms: [-8, -7] } });
    const s = await signedIn(h);
    // The config of the deployment before it narrowed the list.
    const open = resolveConfig({
      baseURL: BASE_URL,
      secret: TEST_SECRET,
      trustedOrigins: [APP_ORIGIN],
      storage: h.storage,
      clock: h.clock,
      mail: { send: async () => {} },
      passkey: RP,
    });
    await registered(h, s.user, { algorithm: "RS256" }, open);
    expect(await passkeysOf(h, s.user)).toHaveLength(1);
    expect((await call(h, "/passkey/register/options", s.cookie, {})).status).toBe(200);
  });

  it("in process (Q5, ruling P33): U with P1; the api registers and deletes with no proof", async () => {
    const { h } = proofWorld("passkey");
    const s = await signedIn(h);
    const p1 = await registered(h, s.user);
    const session = await sessionFor(h.config, s.user);
    const options = await h.auth.api.passkeyRegistrationOptions({ session });
    if (!options.ok) throw new Error(options.code);
    const next = await SoftAuthenticator.create({ rpID: RP.rpID, origin: BASE_URL });
    const added = await h.auth.api.verifyPasskeyRegistration({
      session,
      response: await next.register(options.value.challenge, new TextEncoder().encode(s.user.id)),
    });
    expect(added.ok).toBe(true);
    expect(await h.auth.api.deletePasskey({ user: s.user, id: p1.id })).toEqual({
      ok: true,
      value: { ok: true },
    });
  });
});

describe("requirePasskeyProof, the engine call (extension of plan 14d, Task 11)", () => {
  it("calls: mode none 0 calls; no passkey 1 call; a good proof the read, the limiter, the spend, and the assertion", async () => {
    const none = proofWorld("none").h;
    const u0 = await signedIn(none);
    await registered(none, u0.user);
    const input = (userId: string, passkey: unknown) => ({ userId, passkey, ip: IP });
    expect(
      await callsOf(none, () => requirePasskeyProof(none.config, input(u0.user.id, JUNK))),
    ).toEqual({ value: { ok: true, value: { proved: false } }, calls: [] });

    const { h } = proofWorld("passkey");
    const s = await signedIn(h);
    expect(await callsOf(h, () => requirePasskeyProof(h.config, input(s.user.id, JUNK)))).toEqual({
      value: { ok: true, value: { proved: false } },
      calls: ["findMany:passkey"],
    });
    const p1 = await registered(h, s.user);
    const { passkey } = await proofOf(h, s.cookie, p1.soft);
    expect(
      await callsOf(h, () => requirePasskeyProof(h.config, input(s.user.id, passkey))),
    ).toEqual({
      value: { ok: true, value: { proved: true } },
      calls: [
        "findMany:passkey",
        "limit:passkey-verify:ip",
        "findOne:verification",
        "update:verification",
        "findOne:passkey",
        "update:passkey",
      ],
    });
    expect(
      await callsOf(h, () => requirePasskeyProof(h.config, input(s.user.id, undefined))),
    ).toEqual({
      value: { ok: false, code: "passkey_proof_required", status: 403 },
      calls: ["findMany:passkey"],
    });
  });
});

describe("the verify of a registration checks rule B again (Q7, ruling P34)", () => {
  /** The calls of `POST /passkey/register/verify` with the registration of `soft` over `challenge`. */
  async function verifyCalls(h: World, cookie: string, user: UserRow, challenge: string) {
    const soft = await SoftAuthenticator.create({ rpID: RP.rpID, origin: BASE_URL });
    const response = await soft.register(challenge, new TextEncoder().encode(user.id));
    return callsOf(h, () => call(h, "/passkey/register/verify", cookie, { response }));
  }

  /**
   * The storage calls of a verify with no rule B read, as before the extension. The first three
   * are the session of the request (`findMany:verification`: the revoke check of the operator
   * guard).
   */
  const BASE_VERIFY = [
    "findOne:session",
    "findOne:user",
    "findMany:verification",
    "findOne:verification",
    "update:verification",
    "create:passkey",
  ];
  /** The same, with the one read of rule B after the spend of the challenge (ruling P34). */
  const READ_VERIFY = [
    "findOne:session",
    "findOne:user",
    "findMany:verification",
    "findOne:verification",
    "update:verification",
    "findMany:passkey",
    "create:passkey",
  ];

  it("(a) U with no passkey; options with no proof; a first passkey added by another flow; the verify of the first options: 403 passkey_proof_required; no second row", async () => {
    const { h } = proofWorld("passkey");
    const s = await signedIn(h);
    const options = await call(h, "/passkey/register/options", s.cookie, {});
    expect(options.status).toBe(200);
    const challenge = String(options.body.challenge);
    expect((await challengeRow(h, challenge)).data).toEqual({
      kind: "registration",
      proved: false,
    });
    await registered(h, s.user);
    const out = await verifyCalls(h, s.cookie, s.user, challenge);
    expect(out.value).toEqual(REQUIRED);
    expect(out.calls).not.toContain("create:passkey");
    expect(await passkeysOf(h, s.user)).toHaveLength(1);
    expect((await challengeRow(h, challenge)).consumedAt).toEqual(h.clock.now());
  });

  it("(e) unmarked (review M1): U with P1; options of the in-process call, with no proved key; the verify route: 403 passkey_proof_required; no passkey row written", async () => {
    const { h } = proofWorld("passkey");
    const s = await signedIn(h);
    await registered(h, s.user);
    const session = await sessionFor(h.config, s.user);
    const options = await h.auth.api.passkeyRegistrationOptions({ session });
    if (!options.ok) throw new Error(options.code);
    const challenge = options.value.challenge;
    expect((await challengeRow(h, challenge)).data).toEqual({ kind: "registration" });
    const out = await verifyCalls(h, s.cookie, s.user, challenge);
    expect(out.value).toEqual(REQUIRED);
    expect(out.calls).not.toContain("create:passkey");
    expect(await passkeysOf(h, s.user)).toHaveLength(1);
  });

  it("(b) U with no passkey; options; verify: 200, with one read of the passkeys", async () => {
    const { h } = proofWorld("passkey");
    const s = await signedIn(h);
    const options = await call(h, "/passkey/register/options", s.cookie, {});
    const out = await verifyCalls(h, s.cookie, s.user, String(options.body.challenge));
    expect(out.value.status).toBe(200);
    expect(out.calls).toEqual(READ_VERIFY);
  });

  it("(c) U with a passkey; options with a good proof; verify: 200, with no read of the passkeys", async () => {
    const { h } = proofWorld("passkey");
    const s = await signedIn(h);
    const p1 = await registered(h, s.user);
    const { passkey } = await proofOf(h, s.cookie, p1.soft);
    const options = await call(h, "/passkey/register/options", s.cookie, { passkey });
    const out = await verifyCalls(h, s.cookie, s.user, String(options.body.challenge));
    expect(out.value.status).toBe(200);
    expect(out.calls).toEqual(BASE_VERIFY);
    expect(await passkeysOf(h, s.user)).toHaveLength(2);
  });

  it.each(["none", "fresh"] as const)(
    "(d) mode %s: U with a passkey; options; verify: 200, with no read of the passkeys",
    async (mode) => {
      const { h } = proofWorld(mode);
      const s = await signedIn(h);
      await registered(h, s.user);
      const options = await call(h, "/passkey/register/options", s.cookie, {});
      const out = await verifyCalls(h, s.cookie, s.user, String(options.body.challenge));
      expect(out.value.status).toBe(200);
      expect(out.calls).toEqual(BASE_VERIFY);
    },
  );
});

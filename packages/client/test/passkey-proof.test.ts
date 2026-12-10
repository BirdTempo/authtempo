import type {
  AuthenticationResponseJSON,
  PublicKeyCredentialCreationOptionsJSON,
  RegistrationResponseJSON,
} from "@authtempo/core";
import { describe, expect, it } from "vitest";
import { CLIENT_CALLS, callOf } from "../src/calls.js";
import { createClient } from "../src/client.js";
import { errorText } from "../src/error-text.js";
import { type BrowserWebAuthn, type CeremonyOptions, WebAuthnCancelled } from "../src/webauthn.js";

/**
 * Rule B of core (extension of plan 14d, contract 11.2): while `agents.approval.presence` is
 * "passkey", a change of the passkeys of an account that has one needs one assertion by a
 * passkey of the account. `passkey.register` and `passkeys.delete` run that proof by themselves:
 * on 403 `passkey_proof_required` they load the options of `POST /reauth/passkey/options`, run
 * one get ceremony, and send the same request one more time with the field `passkey`.
 *
 * A stub fetch answers from a script for each path, so each test names each answer.
 */

const BASE = "https://api.example.com";
const REGISTER = "/passkey/register/options";
const VERIFY = "/passkey/register/verify";
const DELETE = "/passkeys/delete";
const PROOF = "/reauth/passkey/options";
const REAUTH = "/reauth";

type Answer = { status: number; body: unknown };
const answer = (body: unknown): Answer => ({ status: 200, body });
const refused = (code: string, status = 403): Answer => ({ status, body: { error: code } });

/** A fetch that answers each path from its script, in order, and keeps the path and the body of each request. */
function scripted(script: Record<string, Answer[]>) {
  const sent: { path: string; body: unknown }[] = [];
  const fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const req = new Request(input, init);
    const path = new URL(req.url).pathname.replace(/^\/auth/, "");
    const text = await req.text();
    sent.push({ path, body: text === "" ? undefined : JSON.parse(text) });
    const next = script[path]?.shift();
    if (!next) return Response.json({ error: "not_found" }, { status: 404 });
    return Response.json(next.body, { status: next.status });
  }) as typeof globalThis.fetch;
  return { sent, fetch, paths: () => sent.map((s) => s.path) };
}

const PROOF_OPTIONS = { challenge: "proof-1", rpId: "example.com", allowCredentials: [] };
const PROOF_OPTIONS_2 = { challenge: "proof-2", rpId: "example.com", allowCredentials: [] };
const CREATION_OPTIONS = {
  challenge: "reg-1",
  rp: { id: "example.com", name: "Example" },
  user: { id: "dQ", name: "ada@example.com", displayName: "Ada" },
  pubKeyCredParams: [{ type: "public-key", alg: -7 }],
} as unknown as PublicKeyCredentialCreationOptionsJSON;
const NEW_PASSKEY = { id: "p2", name: null, createdAt: "2026-12-10T00:00:00.000Z" };

/** The assertion of the n-th get ceremony: JSON values only, so a body compares with toEqual. */
const signed = (n: number) =>
  ({
    id: `cred-${n}`,
    rawId: `cred-${n}`,
    type: "public-key",
    response: {
      clientDataJSON: `client-${n}`,
      authenticatorData: `data-${n}`,
      signature: `sig-${n}`,
    },
    clientExtensionResults: {},
  }) as unknown as AuthenticationResponseJSON;
const CREATED = {
  id: "cred-new",
  rawId: "cred-new",
  type: "public-key",
  response: { clientDataJSON: "client-new", attestationObject: "att-new" },
  clientExtensionResults: {},
} as unknown as RegistrationResponseJSON;

/** A soft seam that keeps each ceremony as "get <challenge>" or "create <challenge>". */
function softSeam(
  get?: (ceremony: CeremonyOptions | undefined) => Promise<AuthenticationResponseJSON>,
) {
  const log: string[] = [];
  let gets = 0;
  const webauthn: BrowserWebAuthn = {
    create: async (options) => {
      log.push(`create ${options.challenge}`);
      return CREATED;
    },
    get: async (options, ceremony) => {
      log.push(`get ${options.challenge}`);
      if (get) return get(ceremony);
      gets += 1;
      return signed(gets);
    },
  };
  return { log, webauthn };
}

function world(script: Record<string, Answer[]>, seam = softSeam()) {
  const net = scripted(script);
  const client = createClient({ baseURL: BASE, fetch: net.fetch, webauthn: seam.webauthn });
  return { client, net, seam };
}

describe("passkey.register and passkeys.delete run the passkey proof of rule B by themselves", () => {
  it("register plain: with no refusal the call sends the options and the verify, and runs only the create", async () => {
    const w = world({
      [REGISTER]: [answer(CREATION_OPTIONS)],
      [VERIFY]: [answer({ passkey: NEW_PASSKEY })],
    });
    const r = await w.client.passkey.register({ hints: ["hybrid"] });
    expect(r).toEqual({ ok: true, value: NEW_PASSKEY });
    expect(w.net.paths()).toEqual([REGISTER, VERIFY]);
    expect(w.net.sent[0]?.body).toEqual({ hints: ["hybrid"] });
    expect(w.seam.log).toEqual(["create reg-1"]);
  });

  it("register proof: on passkey_proof_required the call proves first, then sends the options again with the field passkey, then creates", async () => {
    const w = world({
      [REGISTER]: [refused("passkey_proof_required"), answer(CREATION_OPTIONS)],
      [PROOF]: [answer(PROOF_OPTIONS)],
      [VERIFY]: [answer({ passkey: NEW_PASSKEY })],
    });
    const r = await w.client.passkey.register({ hints: ["hybrid"] });
    expect(r).toEqual({ ok: true, value: NEW_PASSKEY });
    expect(w.net.paths()).toEqual([REGISTER, PROOF, REGISTER, VERIFY]);
    expect(w.net.sent[0]?.body).toEqual({ hints: ["hybrid"] });
    // The options of the proof have no body field: the route takes none.
    expect(w.net.sent[1]?.body).toEqual({});
    expect(w.net.sent[2]?.body).toEqual({ hints: ["hybrid"], passkey: signed(1) });
    // The proof (a get over the options of the re-authentication) comes before the create.
    expect(w.seam.log).toEqual(["get proof-1", "create reg-1"]);
  });

  it("delete proof: on passkey_proof_required the call proves, then sends { id, passkey }", async () => {
    const w = world({
      [DELETE]: [refused("passkey_proof_required"), answer({ ok: true })],
      [PROOF]: [answer(PROOF_OPTIONS)],
    });
    const r = await w.client.passkeys.delete({ id: "p1" });
    expect(r).toEqual({ ok: true, value: { ok: true } });
    expect(w.net.paths()).toEqual([DELETE, PROOF, DELETE]);
    expect(w.net.sent[0]?.body).toEqual({ id: "p1" });
    expect(w.net.sent[2]?.body).toEqual({ id: "p1", passkey: signed(1) });
    expect(w.seam.log).toEqual(["get proof-1"]);
  });

  it("extension outputs: the proof sends no PRF output and no large blob, also when the options ask for them", async () => {
    // A server that writes the options can ask for a PRF output or a large blob read. The
    // outputs stay in the browser, as at the sign-in and at the create (plan 12i).
    const asking = {
      ...PROOF_OPTIONS,
      extensions: { prf: { eval: { first: "salt" } }, largeBlob: { read: true } },
    };
    const withOutputs = async () =>
      ({
        ...signed(1),
        clientExtensionResults: {
          prf: { enabled: true, results: { first: "prf-out" } },
          largeBlob: { blob: "blob-out" },
        },
      }) as unknown as AuthenticationResponseJSON;
    const kept = {
      ...signed(1),
      clientExtensionResults: { prf: { enabled: true }, largeBlob: {} },
    };
    const del = world(
      {
        [DELETE]: [refused("passkey_proof_required"), answer({ ok: true })],
        [PROOF]: [answer(asking)],
      },
      softSeam(withOutputs),
    );
    expect(await del.client.passkeys.delete({ id: "p1" })).toEqual({
      ok: true,
      value: { ok: true },
    });
    expect(del.net.sent[2]?.body).toEqual({ id: "p1", passkey: kept });
    const reg = world(
      {
        [REGISTER]: [refused("passkey_proof_required"), answer(CREATION_OPTIONS)],
        [PROOF]: [answer(asking)],
        [VERIFY]: [answer({ passkey: NEW_PASSKEY })],
      },
      softSeam(withOutputs),
    );
    expect(await reg.client.passkey.register()).toEqual({ ok: true, value: NEW_PASSKEY });
    expect(reg.net.sent[2]?.body).toEqual({ passkey: kept });
  });

  it("cancelled:a dismissed proof prompt answers cancelled, and the call is not sent again", async () => {
    const dismissed = async (): Promise<AuthenticationResponseJSON> => {
      throw new WebAuthnCancelled();
    };
    const reg = world(
      {
        [REGISTER]: [refused("passkey_proof_required"), answer(CREATION_OPTIONS)],
        [PROOF]: [answer(PROOF_OPTIONS)],
      },
      softSeam(dismissed),
    );
    expect(await reg.client.passkey.register()).toEqual({
      ok: false,
      code: "cancelled",
      status: 0,
    });
    expect(reg.net.paths()).toEqual([REGISTER, PROOF]);
    expect(reg.seam.log).toEqual(["get proof-1"]);
    const del = world(
      {
        [DELETE]: [refused("passkey_proof_required"), answer({ ok: true })],
        [PROOF]: [answer(PROOF_OPTIONS)],
      },
      softSeam(dismissed),
    );
    expect(await del.client.passkeys.delete({ id: "p1" })).toEqual({
      ok: false,
      code: "cancelled",
      status: 0,
    });
    expect(del.net.paths()).toEqual([DELETE, PROOF]);
  });

  it("abort: passkey.abort() ends a waiting proof prompt; the call answers cancelled and is not sent again", async () => {
    for (const run of ["register", "delete"] as const) {
      let waiting: () => void = () => {};
      const started = new Promise<void>((resolve) => {
        waiting = resolve;
      });
      // The prompt waits until the signal of the ceremony aborts, as the browser seam does.
      const seam = softSeam(
        (ceremony) =>
          new Promise((_, reject) => {
            ceremony?.signal?.addEventListener("abort", () => reject(new WebAuthnCancelled()));
            waiting();
          }),
      );
      const w = world(
        {
          [REGISTER]: [refused("passkey_proof_required"), answer(CREATION_OPTIONS)],
          [DELETE]: [refused("passkey_proof_required"), answer({ ok: true })],
          [PROOF]: [answer(PROOF_OPTIONS)],
        },
        seam,
      );
      const pending =
        run === "register" ? w.client.passkey.register() : w.client.passkeys.delete({ id: "p1" });
      await started;
      w.client.passkey.abort();
      expect(await pending, run).toEqual({ ok: false, code: "cancelled", status: 0 });
      expect(w.net.paths(), run).toEqual(run === "register" ? [REGISTER, PROOF] : [DELETE, PROOF]);
      expect(w.seam.log, run).toEqual(["get proof-1"]);
    }
  });

  it("no loop: a second passkey_proof_required is the answer; the call proves one time only", async () => {
    const del = world({
      [DELETE]: [
        refused("passkey_proof_required"),
        refused("passkey_proof_required"),
        answer({ ok: true }),
      ],
      [PROOF]: [answer(PROOF_OPTIONS), answer(PROOF_OPTIONS_2)],
    });
    expect(await del.client.passkeys.delete({ id: "p1" })).toEqual({
      ok: false,
      code: "passkey_proof_required",
      status: 403,
    });
    expect(del.net.paths()).toEqual([DELETE, PROOF, DELETE]);
    expect(del.seam.log).toEqual(["get proof-1"]);
    const reg = world({
      [REGISTER]: [
        refused("passkey_proof_required"),
        refused("passkey_proof_required"),
        answer(CREATION_OPTIONS),
      ],
      [PROOF]: [answer(PROOF_OPTIONS), answer(PROOF_OPTIONS_2)],
    });
    expect(await reg.client.passkey.register()).toEqual({
      ok: false,
      code: "passkey_proof_required",
      status: 403,
    });
    expect(reg.net.paths()).toEqual([REGISTER, PROOF, REGISTER]);
    expect(reg.seam.log).toEqual(["get proof-1"]);
  });

  it("failed: a second answer passkey_proof_failed is the answer, and no create runs", async () => {
    const w = world({
      [REGISTER]: [refused("passkey_proof_required"), refused("passkey_proof_failed")],
      [PROOF]: [answer(PROOF_OPTIONS)],
    });
    expect(await w.client.passkey.register({ hints: ["hybrid"] })).toEqual({
      ok: false,
      code: "passkey_proof_failed",
      status: 403,
    });
    expect(w.net.paths()).toEqual([REGISTER, PROOF, REGISTER]);
    expect(w.seam.log).toEqual(["get proof-1"]);
  });

  it("options fail: a refusal of the proof options is the answer, with no prompt and no second request of the call", async () => {
    const w = world({
      [DELETE]: [refused("passkey_proof_required"), answer({ ok: true })],
      [PROOF]: [refused("rate_limited", 429)],
    });
    expect(await w.client.passkeys.delete({ id: "p1" })).toEqual({
      ok: false,
      code: "rate_limited",
      status: 429,
    });
    expect(w.net.paths()).toEqual([DELETE, PROOF]);
    expect(w.seam.log).toEqual([]);
  });

  it("other code: a refusal that is not passkey_proof_required is the answer, with no proof", async () => {
    const w = world({
      [DELETE]: [refused("session_not_fresh"), answer({ ok: true })],
      [PROOF]: [answer(PROOF_OPTIONS)],
    });
    expect(await w.client.passkeys.delete({ id: "p1" })).toEqual({
      ok: false,
      code: "session_not_fresh",
      status: 403,
    });
    expect(w.net.paths()).toEqual([DELETE]);
    expect(w.seam.log).toEqual([]);
  });

  it("first failed: a first answer passkey_proof_failed is the answer, with no proof and no second request", async () => {
    // Only passkey_proof_required starts the proof. A failed proof that the client did not
    // send must not start a prompt that the app did not ask for.
    const del = world({
      [DELETE]: [refused("passkey_proof_failed"), answer({ ok: true })],
      [PROOF]: [answer(PROOF_OPTIONS)],
    });
    const reg = world({
      [REGISTER]: [refused("passkey_proof_failed"), answer(CREATION_OPTIONS)],
      [PROOF]: [answer(PROOF_OPTIONS)],
      [VERIFY]: [answer({ passkey: NEW_PASSKEY })],
    });
    const failed = { ok: false, code: "passkey_proof_failed", status: 403 };
    // One compare for both calls, so a break shows each call that it changes.
    expect({
      delete: {
        answer: await del.client.passkeys.delete({ id: "p1" }),
        paths: del.net.paths(),
        seam: del.seam.log,
      },
      register: {
        answer: await reg.client.passkey.register(),
        paths: reg.net.paths(),
        seam: reg.seam.log,
      },
    }).toEqual({
      delete: { answer: failed, paths: [DELETE], seam: [] },
      register: { answer: failed, paths: [REGISTER], seam: [] },
    });
  });

  it("options shape: a 200 of the proof options that is not options answers unexpected, with no prompt and no second request", async () => {
    const del = world({
      [DELETE]: [refused("passkey_proof_required"), answer({ ok: true })],
      [PROOF]: [answer({ x: 1 })],
    });
    const reg = world({
      [REGISTER]: [refused("passkey_proof_required"), answer(CREATION_OPTIONS)],
      [PROOF]: [answer({ x: 1 })],
    });
    const unexpected = { ok: false, code: "unexpected", status: 200 };
    expect({
      delete: {
        answer: await del.client.passkeys.delete({ id: "p1" }),
        paths: del.net.paths(),
        seam: del.seam.log,
      },
      register: {
        answer: await reg.client.passkey.register(),
        paths: reg.net.paths(),
        seam: reg.seam.log,
      },
    }).toEqual({
      delete: { answer: unexpected, paths: [DELETE, PROOF], seam: [] },
      register: { answer: unexpected, paths: [REGISTER, PROOF], seam: [] },
    });
  });

  it("verify required (P34): passkey_proof_required at the verify is the answer; the call does not prove or create again", async () => {
    // A registration that started while the account had no passkey: the verify refuses it after
    // the person added one. The new credential is already in the authenticator, so the
    // registration starts again from the options; the client does not do that by itself.
    const w = world({
      [REGISTER]: [answer(CREATION_OPTIONS)],
      [VERIFY]: [refused("passkey_proof_required"), answer({ passkey: NEW_PASSKEY })],
      [PROOF]: [answer(PROOF_OPTIONS)],
    });
    expect(await w.client.passkey.register()).toEqual({
      ok: false,
      code: "passkey_proof_required",
      status: 403,
    });
    expect(w.net.paths()).toEqual([REGISTER, VERIFY]);
    expect(w.seam.log).toEqual(["create reg-1"]);
  });

  it("with fresh: withFresh around the delete runs the re-authentication, then the delete proves; the person sees two prompts", async () => {
    const w = world({
      [DELETE]: [
        refused("session_not_fresh"),
        refused("passkey_proof_required"),
        answer({ ok: true }),
      ],
      [PROOF]: [answer(PROOF_OPTIONS), answer(PROOF_OPTIONS_2)],
      [REAUTH]: [answer({ freshUntil: "2026-12-10T00:05:00.000Z" })],
    });
    const r = await w.client.withFresh(
      () => w.client.passkeys.delete({ id: "p1" }),
      () => w.client.reauth.passkey(),
    );
    expect(r).toEqual({ ok: true, value: { ok: true } });
    expect(w.net.paths()).toEqual([DELETE, PROOF, REAUTH, DELETE, PROOF, DELETE]);
    expect(w.net.sent[2]?.body).toEqual({ passkey: signed(1) });
    expect(w.net.sent[5]?.body).toEqual({ id: "p1", passkey: signed(2) });
    expect(w.seam.log).toEqual(["get proof-1", "get proof-2"]);
  });

  it("texts: errorText knows the two codes of the proof", () => {
    expect(errorText("passkey_proof_required")).toBe(
      "Confirm with a passkey of your account, then try again.",
    );
    expect(errorText("passkey_proof_failed")).toBe(
      "The passkey did not confirm the change. Try again.",
    );
  });

  it("table: the proof reuses the row of the re-authentication options; the table keeps 148 rows", () => {
    expect(callOf("reauth.passkey.options")).toEqual({
      operation: "reauth.passkey.options",
      method: "POST",
      path: PROOF,
    });
    expect(CLIENT_CALLS).toHaveLength(148);
  });
});

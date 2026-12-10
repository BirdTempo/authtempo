import { SoftAuthenticator } from "@authtempo/core/testing";
import { describe, expect, it } from "vitest";
import { createClient } from "../src/client.js";
import type { BrowserWebAuthn } from "../src/webauthn.js";
import { APP_ORIGIN, BASE_URL, inProcessFetch, makeServer, tokenFromMail } from "./harness.js";

/**
 * Rule B through the real client and the real routes of core (extension of plan 14d, Task 13,
 * the row "client flow"). A server of core in mode `"passkey"` at the default age; the person
 * signed in by a magic link; a first passkey P1 from `passkey.register` (no proof: the account
 * has none). Then `passkey.register` gets `passkey_proof_required`, runs the proof over
 * `POST /reauth/passkey/options` by itself, and registers a second passkey; `passkeys.delete`
 * of P1 does the same. The seam records each ceremony.
 */

const RESOURCE = `${BASE_URL}/mcp`;
const RP = {
  rpID: "example.com",
  rpName: "Example",
  origins: [new URL(BASE_URL).origin, APP_ORIGIN],
};

/**
 * A soft seam with one new authenticator for each `create`, and a `get` by the first
 * authenticator that the options allow. `log` holds each ceremony by its kind.
 */
function softSeam(): { seam: BrowserWebAuthn; log: string[]; keys: SoftAuthenticator[] } {
  const log: string[] = [];
  const keys: SoftAuthenticator[] = [];
  return {
    log,
    keys,
    seam: {
      create: async (options) => {
        log.push("create");
        const soft = await SoftAuthenticator.create({ rpID: RP.rpID, origin: APP_ORIGIN });
        keys.push(soft);
        return soft.register(options.challenge);
      },
      get: async (options) => {
        log.push("get");
        const allowed = new Set((options.allowCredentials ?? []).map((c) => c.id));
        const soft = keys.find((k) => allowed.has(k.credentialId));
        if (!soft) throw new Error("no allowed key");
        return soft.authenticate(options.challenge, { origin: APP_ORIGIN });
      },
    },
  };
}

describe("rule B through the client (extension of plan 14d, Task 13)", () => {
  it("client flow: mode passkey; the person's client with P1 and the soft seam: passkey.register() ok with a second passkey; passkeys.delete({ id: P1 }) ok; seam: get, create, get; the account holds the second passkey only", async () => {
    const server = makeServer({
      passkey: RP,
      oauth: {
        resources: [RESOURCE],
        scopes: { read: "Read your mail" },
        registration: { cimd: false, dynamic: true },
      },
      agents: { approval: { presence: "passkey" } },
    });
    const app = inProcessFetch(server.auth, APP_ORIGIN);
    const { seam, log, keys } = softSeam();
    const client = createClient({ baseURL: BASE_URL, fetch: app.fetch, webauthn: seam });
    await client.magicLink.request({ email: "ada@example.com" });
    const v = await client.magicLink.verify({
      token: tokenFromMail(server.mail.at(-1)?.text ?? ""),
    });
    if (!v.ok || "twoFactor" in v.value) throw new Error("no session");
    const first = await client.passkey.register({ name: "laptop" });
    if (!first.ok) throw new Error(first.code);
    expect(log).toEqual(["create"]);
    log.length = 0;

    const second = await client.passkey.register({ name: "phone" });
    expect(second.ok).toBe(true);
    const deleted = await client.passkeys.delete({ id: first.value.id });
    expect(deleted).toEqual({ ok: true, value: { ok: true } });
    expect(log).toEqual(["get", "create", "get"]);
    const rows = await server.storage.findMany("passkey", [
      { field: "userId", op: "eq", value: v.value.user.id },
    ]);
    expect(rows.map((p) => p.credentialId)).toEqual([keys[1]?.credentialId]);
  });
});

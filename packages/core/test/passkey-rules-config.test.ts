import { describe, expect, expectTypeOf, it } from "vitest";
import type {
  AgentsConfig,
  ApprovalNotifyPort,
  ApprovalPresence,
  AuthConfig,
  ResolvedAgents,
  ResolvedConfig,
} from "../src/config.js";
import { ConfigError } from "../src/config.js";
import { passkeyOldEnough } from "../src/engine/passkeys.js";
import { ERRORS } from "../src/errors.js";
import type { ApprovalPageInput } from "../src/http/approve-page.js";
import { deleteBody, optionsBody } from "../src/http/contract/passkeys.js";
import { ROUTES } from "../src/http/route-list.js";
import type * as PublicApi from "../src/index.js";
import { AGENT_APPROVAL_PASSKEY_AGE_MINUTES, type PasskeyRow } from "../src/schema.js";
import { BASE_URL } from "./helpers.js";
import { oauthHandle } from "./oauth-helpers.js";

// Extension of plan 14d, Task 9: the contract of the two passkey rules in code (contract a3d
// section 11, rulings P23 to P36). Rule A: a passkey younger than `passkeyAgeMinutes` confirms
// no allow. Rule B: a change of the passkeys needs the proof of a passkey of the account. Later
// tasks use these names; this file holds each one.

/** The passkey feature of core, so that `presence: "passkey"` can start. */
const PASSKEY = { rpID: "api.example.com", rpName: "Example", origins: [BASE_URL] };

/**
 * The resolved config of one input. `oauthHandle` runs `createAuth` first, so a start check
 * throws there. The input is loose, so a test can give a value that its type refuses.
 */
const configOf = (extra: Record<string, unknown>) =>
  oauthHandle(extra as Partial<AuthConfig>).config;
/** The resolved config of one `approval` input, with the passkey feature on. */
const passkeyConfigOf = (approval: Record<string, unknown>) =>
  configOf({ agents: { approval }, passkey: PASSKEY });
/** The resolved `agents.approval` of one `approval` input, with the passkey feature on. */
const approvalOf = (approval: Record<string, unknown>) =>
  passkeyConfigOf(approval).agents?.approval;

/** A credential JSON of the form that `credentialJson` admits. */
const CREDENTIAL = { id: "c1", response: { clientDataJSON: "e30" } };
const MINUTE = 60_000;

describe("the passkey age key of agents.approval (contract a3d 11.1)", () => {
  it("default: presence passkey with no age key resolves passkeyAgeMinutes 1440", () => {
    expect(approvalOf({ presence: "passkey" })).toEqual({
      ttlMinutes: 10,
      notify: null,
      presence: "passkey",
      presenceMinutes: 5,
      passkeyAgeMinutes: 1440,
    });
  });

  it("default outside passkey: modes none and fresh resolve passkeyAgeMinutes 1440", () => {
    expect(approvalOf({})?.passkeyAgeMinutes).toBe(1440);
    expect(approvalOf({ presence: "fresh" })?.passkeyAgeMinutes).toBe(1440);
  });

  it.each([0, 10080])("range: passkeyAgeMinutes %i is accepted", (passkeyAgeMinutes) => {
    expect(approvalOf({ presence: "passkey", passkeyAgeMinutes })?.passkeyAgeMinutes).toBe(
      passkeyAgeMinutes,
    );
  });

  it.each([-1, 10081, 1.5, "60"])(
    "range: passkeyAgeMinutes %j throws a ConfigError",
    (passkeyAgeMinutes) => {
      const make = () => approvalOf({ presence: "passkey", passkeyAgeMinutes });
      expect(make).toThrow(ConfigError);
      expect(make).toThrow("agents.approval.passkeyAgeMinutes must be an integer from 0 to 10080");
    },
  );

  it.each([
    [{ passkeyAgeMinutes: 60 }],
    [{ presence: "fresh", passkeyAgeMinutes: 60 }],
    [{ presence: "none", passkeyAgeMinutes: 60 }],
  ])("alone: %j throws a ConfigError", (approval) => {
    const make = () => approvalOf(approval);
    expect(make).toThrow(ConfigError);
    expect(make).toThrow(
      'agents.approval.passkeyAgeMinutes needs agents.approval.presence "passkey"',
    );
  });

  it("keys: an unknown key of agents.approval names the five keys, passkeyAgeMinutes last", () => {
    const make = () => approvalOf({ x: 1 });
    expect(make).toThrow(ConfigError);
    expect(make).toThrow(
      "agents.approval.x is not an option; core has ttlMinutes, notify, presence, presenceMinutes, and passkeyAgeMinutes",
    );
  });

  it("constant: AGENT_APPROVAL_PASSKEY_AGE_MINUTES", () => {
    expect(AGENT_APPROVAL_PASSKEY_AGE_MINUTES).toEqual({ min: 0, max: 10080, default: 1440 });
  });

  it("types: the config and the resolved form gain the key; passkeyOldEnough is not public", () => {
    expectTypeOf<Exclude<AgentsConfig["approval"], undefined>>().toEqualTypeOf<
      | false
      | {
          ttlMinutes?: number;
          notify?: ApprovalNotifyPort;
          presence?: ApprovalPresence;
          presenceMinutes?: number;
          passkeyAgeMinutes?: number;
        }
    >();
    expectTypeOf<ResolvedAgents["approval"]>().toEqualTypeOf<{
      ttlMinutes: number;
      notify: ApprovalNotifyPort | null;
      presence: ApprovalPresence;
      presenceMinutes: number;
      passkeyAgeMinutes: number;
    } | null>();
    expectTypeOf(passkeyOldEnough).toEqualTypeOf<
      (config: ResolvedConfig, passkey: Pick<PasskeyRow, "createdAt">, now: Date) => boolean
    >();
    expectTypeOf<
      "passkeyOldEnough" extends keyof typeof PublicApi ? true : false
    >().toEqualTypeOf<false>();
  });
});

describe("the codes, the route rows, and the bodies of rule B (contract a3d 11.2)", () => {
  it("codes: ERRORS holds passkey_proof_required and passkey_proof_failed with 403 each", () => {
    expect({
      passkey_proof_required: ERRORS.passkey_proof_required,
      passkey_proof_failed: ERRORS.passkey_proof_failed,
    }).toEqual({ passkey_proof_required: 403, passkey_proof_failed: 403 });
  });

  it.each([
    [
      "/passkey/register/options",
      [
        "unauthorized",
        "session_not_fresh",
        "invalid_body",
        "passkey_proof_required",
        "passkey_proof_failed",
        "email_unverified",
        "impersonation_session",
        "anonymous_refused",
      ],
    ],
    [
      "/passkeys/delete",
      [
        "unauthorized",
        "session_not_fresh",
        "invalid_body",
        "passkey_proof_required",
        "passkey_proof_failed",
        "last_credential",
        "second_factor_last_method",
        "conflict",
        "impersonation_session",
      ],
    ],
  ])("rows: POST %s holds the two codes after invalid_body", (path, codes) => {
    const row = ROUTES.find((r) => r.method === "POST" && r.path === path);
    expect(row?.codes).toEqual(codes);
  });

  it.each([
    [{}, true],
    [{ passkey: CREDENTIAL }, true],
    [{ hints: ["hybrid"], passkey: CREDENTIAL }, true],
    [{ passkey: "x" }, false],
  ])("options body: optionsBody parses %j: %s", (body, success) => {
    expect(optionsBody.safeParse(body).success).toBe(success);
  });

  it.each([
    [{ id: "p" }, true],
    [{ id: "p", passkey: CREDENTIAL }, true],
    [{ id: "p", passkey: "x" }, false],
  ])("delete body: deleteBody parses %j: %s", (body, success) => {
    expect(deleteBody.safeParse(body).success).toBe(success);
  });

  it("delete body: the parsed proof keeps its fields", () => {
    const parsed = deleteBody.safeParse({ id: "p", passkey: CREDENTIAL });
    expect(parsed.success && parsed.data).toEqual({ id: "p", passkey: CREDENTIAL });
  });
});

describe("passkeyOldEnough, the one compare of rule A (contract a3d 11.1, ruling P29)", () => {
  const now = new Date("2026-12-10T10:00:00.000Z");
  const at = (ms: number) => ({ createdAt: new Date(now.getTime() + ms) });

  it("old enough: age 1440; made now - 1440 min, now - 1440 min + 1 ms, now + 1 s: true, false, false", () => {
    const config = passkeyConfigOf({ presence: "passkey" });
    expect(config.agents?.approval?.passkeyAgeMinutes).toBe(1440);
    expect([
      passkeyOldEnough(config, at(-1440 * MINUTE), now),
      passkeyOldEnough(config, at(-1440 * MINUTE + 1), now),
      passkeyOldEnough(config, at(1000), now),
    ]).toEqual([true, false, false]);
  });

  it("age 0: a passkey made now + 1 s is old enough", () => {
    const config = passkeyConfigOf({ presence: "passkey", passkeyAgeMinutes: 0 });
    expect(passkeyOldEnough(config, at(1000), now)).toBe(true);
  });

  it("age 60: the bound is the key, not the default", () => {
    const config = passkeyConfigOf({ presence: "passkey", passkeyAgeMinutes: 60 });
    expect([
      passkeyOldEnough(config, at(-60 * MINUTE), now),
      passkeyOldEnough(config, at(-60 * MINUTE + 1), now),
    ]).toEqual([true, false]);
  });
});

describe("the page input gains passkeyReadyAt (contract a3d 11.1)", () => {
  it("types: presence of the step ask holds passkeyReadyAt: Date | null", () => {
    expectTypeOf<Extract<ApprovalPageInput, { step: "ask" }>["presence"]>().toEqualTypeOf<{
      mode: ApprovalPresence;
      ready: boolean;
      hasPasskey: boolean;
      until: Date | null;
      passkeyReadyAt: Date | null;
    }>();
  });
});

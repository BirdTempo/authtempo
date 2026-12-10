import { describe, expect, expectTypeOf, it } from "vitest";
import type {
  AgentsConfig,
  ApprovalNotifyPort,
  ApprovalPresence,
  AuthConfig,
  ResolvedAgents,
} from "../src/config.js";
import { ConfigError } from "../src/config.js";
import type { ApprovalProof, DecideApprovalInput } from "../src/engine/agent-approval.js";
import { ANONYMOUS_REFUSED } from "../src/engine/anonymous.js";
import { ERRORS } from "../src/errors.js";
import {
  AGENTS_CONTRACT,
  approveBody,
  approvePasskeyOptionsBody,
} from "../src/http/contract/agents.js";
import { RequestOptionsJson } from "../src/http/contract/shapes.js";
import { IMPERSONATION_REFUSED } from "../src/http/impersonation-rules.js";
import { ROUTES } from "../src/http/route-list.js";
import type * as PublicApi from "../src/index.js";
import { EVENTS, validateEvent } from "../src/observe/events.js";
import {
  AGENT_APPROVAL_PREFIX,
  AGENT_APPROVAL_PRESENCE_MINUTES,
  APPROVAL_PRESENCE,
  type SessionRow,
} from "../src/schema.js";
import { BASE_URL } from "./helpers.js";
import { oauthHandle } from "./oauth-helpers.js";
import { UNMOUNTED_ROUTES } from "./unmounted-routes.js";

// Plan 14d Task 0: the contract of the proof of presence at the approve step, in code (contract
// sections 2 to 7, rulings P11 and P13). Later tasks use these names; this file holds each one.

/** The passkey feature of core, so that `presence: "passkey"` can start. */
const PASSKEY = { rpID: "api.example.com", rpName: "Example", origins: [BASE_URL] };

/**
 * The resolved config of one input. `oauthHandle` runs `createAuth` first, so a start check
 * throws there. The input is loose, so a test can give a value that its type refuses.
 */
const configOf = (extra: Record<string, unknown>) =>
  oauthHandle(extra as Partial<AuthConfig>).config;
/** The resolved `agents.approval` of one `approval` input, with the passkey feature off. */
const approvalOf = (approval: unknown, extra: Record<string, unknown> = {}) =>
  configOf({ agents: { approval }, ...extra }).agents?.approval;

/** A valid approval id: the prefix and 26 characters of the id alphabet. */
const ID = `${AGENT_APPROVAL_PREFIX}${"0".repeat(26)}`;
const KEY = "POST /oauth/approve/passkey/options";

describe("the presence keys of agents.approval (plan 14d Task 0, contract section 2)", () => {
  // Task 9 of the extension: each resolved approval holds passkeyAgeMinutes, 1440 outside
  // mode "passkey".
  it("default: oauth on and no agents resolves approval with presence none and presenceMinutes 5", () => {
    expect(configOf({}).agents?.approval).toEqual({
      ttlMinutes: 10,
      notify: null,
      presence: "none",
      presenceMinutes: 5,
      passkeyAgeMinutes: 1440,
    });
  });

  it("fresh: presence fresh resolves presenceMinutes 5; then 1 and 60 are accepted", () => {
    expect(approvalOf({ presence: "fresh" })).toEqual({
      ttlMinutes: 10,
      notify: null,
      presence: "fresh",
      presenceMinutes: 5,
      passkeyAgeMinutes: 1440,
    });
    for (const presenceMinutes of [1, 60])
      expect(approvalOf({ presence: "fresh", presenceMinutes })?.presenceMinutes).toBe(
        presenceMinutes,
      );
  });

  it.each([0, 61, 1.5, "5"])(
    "minutes range: presenceMinutes %j throws a ConfigError",
    (presenceMinutes) => {
      const make = () => approvalOf({ presence: "fresh", presenceMinutes });
      expect(make).toThrow(ConfigError);
      expect(make).toThrow("agents.approval.presenceMinutes must be an integer from 1 to 60");
    },
  );

  it.each([
    [{ presenceMinutes: 5 }],
    [{ presence: "passkey", presenceMinutes: 5 }],
    [{ presence: "none", presenceMinutes: 5 }],
  ])("minutes alone: %j throws a ConfigError", (approval) => {
    const make = () => approvalOf(approval, { passkey: PASSKEY });
    expect(make).toThrow(ConfigError);
    expect(make).toThrow('agents.approval.presenceMinutes needs agents.approval.presence "fresh"');
  });

  it.each(["always", true, null])("mode: presence %j throws a ConfigError", (presence) => {
    const make = () => approvalOf({ presence });
    expect(make).toThrow(ConfigError);
    expect(make).toThrow('agents.approval.presence must be "none", "fresh", or "passkey"');
  });

  it("passkey off: presence passkey with no passkey feature throws; with the feature it starts", () => {
    const make = () => approvalOf({ presence: "passkey" });
    expect(make).toThrow(ConfigError);
    expect(make).toThrow('agents.approval.presence "passkey" needs passkey');
    expect(approvalOf({ presence: "passkey" }, { passkey: PASSKEY })).toEqual({
      ttlMinutes: 10,
      notify: null,
      presence: "passkey",
      presenceMinutes: 5,
      passkeyAgeMinutes: 1440,
    });
  });

  it("keys: an unknown key of agents.approval names the five keys", () => {
    const make = () => approvalOf({ x: 1 });
    expect(make).toThrow(ConfigError);
    // Task 9 of the extension adds passkeyAgeMinutes, last.
    expect(make).toThrow(
      "agents.approval.x is not an option; core has ttlMinutes, notify, presence, presenceMinutes, and passkeyAgeMinutes",
    );
  });

  it("off: approval false resolves null, with no presence check", () => {
    expect(approvalOf(false)).toBeNull();
  });

  it("constants: APPROVAL_PRESENCE and AGENT_APPROVAL_PRESENCE_MINUTES", () => {
    expect(APPROVAL_PRESENCE).toEqual(["none", "fresh", "passkey"]);
    expect(AGENT_APPROVAL_PRESENCE_MINUTES).toEqual({ min: 1, max: 60, default: 5 });
  });

  it("types: the config, the resolved form, the proof, the input, and the public exports", () => {
    expectTypeOf<ApprovalPresence>().toEqualTypeOf<"none" | "fresh" | "passkey">();
    expectTypeOf<PublicApi.ApprovalPresence>().toEqualTypeOf<ApprovalPresence>();
    expectTypeOf<PublicApi.ApprovalProof>().toEqualTypeOf<ApprovalProof>();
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
    expectTypeOf<ApprovalProof>().toEqualTypeOf<
      { session: Pick<SessionRow, "id" | "userId" | "freshAt"> } | { passkey: unknown }
    >();
    expectTypeOf<DecideApprovalInput>().toEqualTypeOf<{
      userId: string;
      approvalId: string;
      decision: "allow" | "deny";
      proof?: ApprovalProof;
      ip?: string | null;
    }>();
  });
});

describe("the codes, the event, and the route row (plan 14d Task 0)", () => {
  it("codes: ERRORS holds the three codes of the proof with 403, 403, and 409", () => {
    expect({
      approval_presence_required: ERRORS.approval_presence_required,
      approval_presence_failed: ERRORS.approval_presence_failed,
      approval_presence_unavailable: ERRORS.approval_presence_unavailable,
    }).toEqual({
      approval_presence_required: 403,
      approval_presence_failed: 403,
      approval_presence_unavailable: 409,
    });
  });

  it("event: agents.approval keeps change, and gains an optional presence of the three modes", () => {
    expect(EVENTS["agents.approval"]).toEqual({
      level: "info",
      fields: {
        change: { kind: "enum", values: ["asked", "approved", "denied", "used"] },
        presence: { kind: "enum", values: ["none", "fresh", "passkey"], optional: true },
      },
    });
    expect(validateEvent("agents.approval", { change: "approved" }).rejected).toEqual([]);
    expect(
      validateEvent("agents.approval", { change: "approved", presence: "passkey" }).rejected,
    ).toEqual([]);
    expect(
      validateEvent("agents.approval", { change: "approved", presence: "always" }).rejected,
    ).toEqual(["presence"]);
  });

  it("route row: the options route follows POST /oauth/approve, with its codes", () => {
    const at = ROUTES.findIndex((r) => r.method === "POST" && r.path === "/oauth/approve");
    // `not_found` is a router code: no entry lists it (route-list.test.ts, "no router code").
    expect(ROUTES[at + 1]).toEqual({
      method: "POST",
      path: "/oauth/approve/passkey/options",
      feature: "agents",
      auth: ["session"],
      codes: [
        "unauthorized",
        "invalid_body",
        "rate_limited",
        "impersonation_session",
        "anonymous_refused",
        "approval_presence_unavailable",
      ],
      oauthCodes: [],
    });
  });

  it("lists: Task 2 mounts the key, and it is in the impersonation and anonymous lists", () => {
    expect(UNMOUNTED_ROUTES.has(KEY)).toBe(false);
    expect(IMPERSONATION_REFUSED.has(KEY)).toBe(true);
    expect(ANONYMOUS_REFUSED.has(KEY)).toBe(true);
  });

  it.each([
    [{ id: ID }, true],
    [{}, false],
    [{ id: "x" }, false],
    [{ id: ID, y: 1 }, false],
  ])("bodies: approvePasskeyOptionsBody parses %j: %s", (body, success) => {
    expect(approvePasskeyOptionsBody.safeParse(body).success).toBe(success);
  });

  it("contract: the options route reads JSON by zod and answers the options; the POST of the page gains passkey and a 403 page", () => {
    const options = AGENTS_CONTRACT[KEY];
    expect(options.body).toEqual({
      schema: approvePasskeyOptionsBody,
      media: ["json"],
      parsedBy: "zod",
    });
    expect(options.answer).toEqual({ kind: "json", schema: RequestOptionsJson });
    expect(AGENTS_CONTRACT["POST /oauth/approve"].alt).toEqual([
      { kind: "html", status: 404 },
      { kind: "html", status: 403 },
    ]);
    expect(approveBody.safeParse({ id: ID, decision: "allow", passkey: "{}" }).success).toBe(true);
    expect(approveBody.safeParse({ id: ID, decision: "deny" }).success).toBe(true);
  });
});

describe("the origin of baseURL in passkey.origins (ruling P21)", () => {
  const AUTH = "https://auth.example.com";
  const APP = "https://app.example.com";
  /** A passkey feature on the tree of example.com with the origins `origins`. */
  const passkeyOf = (origins: string[]) => ({ rpID: "example.com", rpName: "Example", origins });
  /** The resolved approval of one presence mode, one baseURL, and one list of passkey origins. */
  const startOf = (presence: string, baseURL: string | string[], origins: string[]) =>
    approvalOf({ presence }, { baseURL, trustedOrigins: [AUTH, APP], passkey: passkeyOf(origins) });
  const missing = (origin: string) =>
    `agents.approval.presence "passkey" needs the origin of baseURL in passkey.origins: ${origin}`;

  it("missing: presence passkey with only a trusted app origin in passkey.origins throws and names the origin of baseURL", () => {
    const make = () => startOf("passkey", AUTH, [APP]);
    expect(make).toThrow(ConfigError);
    expect(make).toThrow(missing(AUTH));
  });

  it("present: the origin of baseURL in passkey.origins, beside a trusted app origin, starts", () => {
    expect(startOf("passkey", AUTH, [AUTH, APP])?.presence).toBe("passkey");
  });

  it.each(["fresh", "none"])(
    "other modes: presence %s with no baseURL origin in passkey.origins starts",
    (presence) => {
      expect(startOf(presence, AUTH, [APP])?.presence).toBe(presence);
    },
  );

  it("list: two baseURL entries and one of them in passkey.origins: the error names the missing one", () => {
    const make = () => startOf("passkey", [AUTH, APP], [AUTH]);
    expect(make).toThrow(ConfigError);
    expect(make).toThrow(missing(APP));
    expect(startOf("passkey", [AUTH, APP], [AUTH, APP])?.presence).toBe("passkey");
  });

  it("origin: a baseURL text in another case is compared by its origin; a baseURL with a path never starts", () => {
    // The URL parser lowers the host, so the origin of this text is AUTH.
    expect(startOf("passkey", "https://AUTH.example.com", [AUTH])?.presence).toBe("passkey");
    // The baseURL check refuses a path before any passkey check, so no path reaches a compare.
    expect(() => startOf("passkey", `${AUTH}/base`, [AUTH])).toThrow(
      "baseURL must be an origin with no path and no trailing slash",
    );
  });
});

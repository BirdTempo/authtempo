import { describe, expect, expectTypeOf, it } from "vitest";
import manifestText from "../package.json?raw";
import type {
  ApprovalNotice,
  ApprovalNotifyPort,
  AuthConfig,
  ResolvedAgents,
} from "../src/config.js";
import { APPROVAL_URL_MAX_BYTES, ConfigError, resolveConfig } from "../src/config.js";
import { DELETE_KEEP } from "../src/engine/account-delete.js";
import deleteSource from "../src/engine/account-delete.ts?raw";
import {
  AGENT_APPROVAL_ASKS,
  AGENT_APPROVAL_NOTICES,
  APPROVAL_ID_RE,
  approvalUrl,
} from "../src/engine/agent-approval.js";
import { insertReceipt, type ReceiptDraft } from "../src/engine/agent-receipts.js";
import type { UseAnswer, UseInput } from "../src/engine/agent-use.js";
import { ANONYMOUS_ROWS } from "../src/engine/anonymous.js";
import type { ApprovalPageInput } from "../src/http/approve-page.js";
import { LIMIT_FAMILIES } from "../src/limiter/limit.js";
import { EVENTS, validateEvent } from "../src/observe/events.js";
import * as schemaModule from "../src/schema.js";
import {
  AGENT_APPROVAL_INTERVAL_SECONDS,
  AGENT_APPROVAL_PREFIX,
  AGENT_APPROVAL_RENOTIFY_SECONDS,
  AGENT_APPROVAL_TTL_MINUTES,
  AGENT_APPROVALS_PENDING_MAX,
  AGENT_APPROVALS_VIEW_MAX,
  AGENT_TRIP_RESEND_SECONDS,
  type AgentApprovalRow,
  type AgentGrantRow,
  APPROVAL_STATES,
  type ApprovalState,
  type CanaryReader,
  type CanaryShape,
  type CanaryTripAction,
  RECEIPT_DECISIONS,
  SCHEMA_VERSION,
  schema,
  type TripOwed,
  USE_APPROVALS,
  USE_DECISIONS,
  USE_DENY_REASONS,
  type UseApproval,
  type UseDecision,
  type UseDenyReason,
} from "../src/schema.js";
import { MYSQL_STRINGS } from "../src/storage/ddl.js";
import { createMemoryAdapter } from "../src/storage/memory.js";
import { USER_CHILD_MODELS } from "../src/storage/sql.js";
import { base } from "./every-feature.js";
import { oauthHandle } from "./oauth-helpers.js";

// Schema version 22 (plan 14c Task 0): the approval of one agent action, and the owed signal of
// a trip. Later tasks write and read the rows. This file holds the schema, the constants, the
// config keys, the events, and the limiter families to the contract (sections 2 to 6 and 8).

const AT = new Date("2026-12-10T10:00:00Z");

/** The resolved config of one input. The input is loose, so a test can give a value that its type refuses. */
const configOf = (extra: Record<string, unknown>) =>
  oauthHandle(extra as Partial<AuthConfig>).config;
const agentsOf = (agents: Record<string, unknown>) => configOf({ agents }).agents;

const string = { type: "string" };
const nullString = { type: "string", nullable: true };
const date = { type: "date" };
const nullDate = { type: "date", nullable: true };

/** An approval row as the ask of Task 4 inserts it: pending, with no notice owed. */
function pendingRow(id: string): AgentApprovalRow {
  return {
    id,
    createdAt: AT,
    updatedAt: AT,
    grantId: "ag_R",
    userId: "u_1",
    clientId: "cl_1",
    tool: "send_mail",
    summary: "Send the weekly report",
    detailsHash: "d".repeat(64),
    state: "pending",
    expiresAt: new Date(AT.getTime() + 10 * 60_000),
    decidedAt: null,
    notifyDueAt: null,
  };
}

/** A root grant as the delegation writes it: no receipt, clean, and no owed trip signal. */
const ROOT: AgentGrantRow = {
  id: "ag_R",
  rootId: "ag_R",
  parentId: null,
  path: "ag_R/",
  depth: 1,
  userId: "u_1",
  clientId: "cl_1",
  rootClientId: "cl_1",
  agentName: "sorter",
  purpose: "sort mail",
  scopes: ["mcp:write"],
  resource: "https://api.example.com/mcp",
  expiresAt: new Date(AT.getTime() + 3_600_000),
  endedAt: null,
  endReason: null,
  endedBy: null,
  dpopJkt: null,
  unitsTotal: null,
  unitsLeft: null,
  perMinute: null,
  children: 0,
  seq: 0,
  taintedAt: null,
  taintedBy: null,
  tripDueAt: null,
  tripOwed: null,
  createdAt: AT,
  updatedAt: AT,
};

/** 26 characters of the Crockford base 32 alphabet of `newId`. */
const ULID = "01JF0000000000000000000000";

describe("schema version 22 (plan 14c)", () => {
  it("version: is schema version 22 in schema.ts and in the core package.json", () => {
    expect(SCHEMA_VERSION).toBe(22);
    const manifest = JSON.parse(manifestText) as { authtempo: { schemaVersion: number } };
    expect(manifest.authtempo.schemaVersion).toBe(22);
  });

  it("prefix: AGENT_APPROVAL_PREFIX is aa_, and no other prefix of schema.ts has that value", () => {
    expect(AGENT_APPROVAL_PREFIX).toBe("aa_");
    const prefixes = Object.entries(schemaModule).filter(([name]) => name.endsWith("_PREFIX"));
    expect(prefixes.length).toBeGreaterThan(1);
    expect(prefixes.filter(([, value]) => value === "aa_").map(([name]) => name)).toEqual([
      "AGENT_APPROVAL_PREFIX",
    ]);
  });

  it("approval model: agentApproval has the 13 fields of contract 3.1, no unique key, and the two indexes of A22", () => {
    expect(schema.agentApproval.fields).toEqual({
      id: string,
      createdAt: date,
      updatedAt: date,
      grantId: string,
      userId: string,
      clientId: string,
      tool: string,
      summary: nullString,
      detailsHash: string,
      state: string,
      expiresAt: date,
      decidedAt: nullDate,
      notifyDueAt: nullDate,
    });
    expect(Object.keys(schema.agentApproval.fields)).toHaveLength(13);
    expect(schema.agentApproval.unique).toEqual([]);
    expect(schema.agentApproval.indexes).toEqual([
      ["grantId", "expiresAt"],
      ["userId", "expiresAt"],
    ]);
  });

  it("owed action: each variant of TripOwed needs action, a CanaryTripAction (A21)", () => {
    expectTypeOf<TripOwed>().toEqualTypeOf<
      | {
          at: string;
          action: CanaryTripAction;
          via: "credential";
          reader: CanaryReader;
          shape: CanaryShape;
          canaryId: string;
        }
      | { at: string; action: CanaryTripAction; via: "tool"; reader: "use"; use: ReceiptDraft }
    >();
    // The two values below fail the typecheck (tsconfig.test.json) when a variant loses `action`.
    // @ts-expect-error: a credential trip with no action.
    const credential: TripOwed = {
      at: AT.toISOString(),
      via: "credential",
      reader: "caller",
      shape: "api-token",
      canaryId: "ac_1",
    };
    const use = { ...draft(null), decision: "trip" as const };
    // @ts-expect-error: a tool trip with no action.
    const tool: TripOwed = { at: AT.toISOString(), via: "tool", reader: "use", use };
    expect([credential.via, tool.via]).toEqual(["credential", "tool"]);
  });

  it("grant fields: agentGrant has 28 fields, tripDueAt and tripOwed last, and 8 indexes", () => {
    const fields = Object.entries(schema.agentGrant.fields);
    expect(fields).toHaveLength(28);
    expect(fields.slice(-2)).toEqual([
      ["tripDueAt", nullDate],
      ["tripOwed", { type: "json", nullable: true }],
    ]);
    expect(schema.agentGrant.unique).toEqual([["path"]]);
    expect(schema.agentGrant.indexes).toEqual([
      ["rootId"],
      ["parentId"],
      ["userId", "rootClientId", "depth", "expiresAt"],
      ["userId", "id"],
      ["clientId", "userId"],
      ["rootClientId"],
      ["expiresAt"],
      ["tripDueAt"],
    ]);
  });

  it("conditional: on memory one update of a pending row to approved changes 1 row, then 0", async () => {
    const storage = createMemoryAdapter();
    const id = `aa_${ULID}`;
    await storage.create("agentApproval", pendingRow(id));
    const pending = [
      { field: "id" as const, op: "eq" as const, value: id },
      { field: "state" as const, op: "eq" as const, value: "pending" },
    ];
    const decided = { state: "approved" as const, decidedAt: AT, updatedAt: AT };
    expect(await storage.update("agentApproval", pending, decided)).toBe(1);
    expect(await storage.update("agentApproval", pending, decided)).toBe(0);
    expect(await storage.findOne("agentApproval", [{ field: "id", op: "eq", value: id }])).toEqual({
      ...pendingRow(id),
      ...decided,
    });
  });

  it("user child: USER_CHILD_MODELS ends with agentApproval, LAST_MODELS leaves out the four agent models, and ANONYMOUS_ROWS has it", () => {
    expect(USER_CHILD_MODELS).toHaveLength(21);
    expect(USER_CHILD_MODELS.at(-1)).toBe("agentApproval");
    // LAST_MODELS is not exported: its filter names each model that the act keeps (ruling A18).
    const text = deleteSource.replace(/\s+/g, "");
    const filter = /constLAST_MODELS=USER_CHILD_MODELS\.filter\(\(m\)=>([^;]*)\);/.exec(text);
    expect(filter).not.toBeNull();
    for (const model of ["agentGrant", "agentReceipt", "agentCanary", "agentApproval"])
      expect(filter?.[1], model).toContain(`m!=="${model}"`);
    expect(ANONYMOUS_ROWS.agentApproval).toBe(
      "An approval comes from a use of an agent grant, and an anonymous user has no agent grant (see agentGrant).",
    );
  });

  it("delete keep: DELETE_KEEP keeps its value of a6f34f019, so LAST_MODELS gained no model", () => {
    // SCIM_GROUP_CALLS 2, the 13 deletes of LAST_MODELS, and 2 after the commit. The act keeps
    // the four agent models for the sweep (rulings O-R7, C2, C14, and A18).
    expect(DELETE_KEEP).toBe(17);
  });

  it("widths: the MySQL key strings of agentApproval are ascii 64, and no row names an unkeyed field", () => {
    // test/ddl-columns.test.ts allows a row only for a string that a key holds. After ruling A22
    // no key holds detailsHash or state, so they have no row (a deviation from the plan text).
    const keys = ["agentApproval.id", "agentApproval.grantId", "agentApproval.userId"];
    for (const key of keys)
      expect(MYSQL_STRINGS[key], key).toMatchObject({ length: 64, charset: "ascii" });
    expect(Object.keys(MYSQL_STRINGS).filter((k) => k.startsWith("agentApproval."))).toEqual(keys);
  });

  it("constants: each value of contract section 2 and of section 8", () => {
    expect([...APPROVAL_STATES]).toEqual(["pending", "approved", "denied", "used"]);
    expect([...USE_APPROVALS]).toEqual(["never", "always"]);
    expect([...USE_DECISIONS]).toEqual(["allow", "deny", "wait"]);
    expect([...RECEIPT_DECISIONS]).toEqual(["allow", "deny", "trip", "wait"]);
    expect(AGENT_APPROVAL_TTL_MINUTES).toEqual({ min: 1, max: 60, default: 10 });
    expect(AGENT_APPROVAL_INTERVAL_SECONDS).toBe(5);
    expect(AGENT_APPROVALS_PENDING_MAX).toBe(3);
    expect(AGENT_APPROVALS_VIEW_MAX).toBe(100);
    expect(AGENT_APPROVAL_RENOTIFY_SECONDS).toBe(30);
    expect(AGENT_TRIP_RESEND_SECONDS).toBe(300);
    expect(AGENT_APPROVAL_ASKS).toEqual({ seconds: 600, max: 6 });
    expect(AGENT_APPROVAL_NOTICES).toEqual({ seconds: 3600, max: 10 });
    expectTypeOf<ApprovalState>().toEqualTypeOf<"pending" | "approved" | "denied" | "used">();
    expectTypeOf<UseApproval>().toEqualTypeOf<"never" | "always">();
    expectTypeOf<UseDecision>().toEqualTypeOf<"allow" | "deny" | "wait">();
  });

  it("reasons: USE_DENY_REASONS has 8 entries, the last two the approval reasons", () => {
    // verify's test/agent-use.test.ts holds AGENT_DENY_REASONS equal to this list.
    expect(USE_DENY_REASONS).toHaveLength(8);
    expect(USE_DENY_REASONS.slice(-2)).toEqual(["approval_denied", "approval_expired"]);
  });

  it("receipt copy: insertReceipt copies approvalId of the draft, an id and then null", async () => {
    const storage = createMemoryAdapter();
    const id = `aa_${ULID}`;
    const first = await insertReceipt(storage, ROOT, 1, ["sorter"], draft(id), AT);
    const second = await insertReceipt(storage, ROOT, 2, ["sorter"], draft(null), AT);
    const read = (rowId: string) =>
      storage.findOne("agentReceipt", [{ field: "id", op: "eq", value: rowId }]);
    expect((await read(first.id))?.approvalId).toBe(id);
    expect((await read(second.id))?.approvalId).toBeNull();
  });

  it("types: UseInput, UseAnswer, the notify port, and the page input of contract sections 4 to 6", () => {
    expectTypeOf<UseInput["approval"]>().toEqualTypeOf<UseApproval | undefined>();
    expectTypeOf<UseInput["approvalId"]>().toEqualTypeOf<string | undefined>();
    expectTypeOf<UseAnswer>().toEqualTypeOf<
      | { decision: "allow"; approval_id?: string }
      | { decision: "deny"; reason: UseDenyReason }
      | {
          decision: "wait";
          approval_id: string;
          approval_url: string;
          interval: number;
          expires_in: number;
        }
    >();
    expectTypeOf<ApprovalNotifyPort>().toEqualTypeOf<{
      send(notice: ApprovalNotice): Promise<void>;
    }>();
    expectTypeOf<ApprovalNotice>().toEqualTypeOf<{
      approvalId: string;
      url: string;
      user: { id: string; email: string | null };
      grantId: string;
      clientId: string;
      agentName: string;
      purpose: string;
      tool: string;
      summary: string | null;
      expiresAt: Date;
    }>();
    // Plan 14d Task 0 adds presence and presenceMinutes (contract a3d section 2). Task 9 of
    // the extension adds passkeyAgeMinutes (contract a3d 11.1).
    expectTypeOf<ResolvedAgents["approval"]>().toEqualTypeOf<{
      ttlMinutes: number;
      notify: ApprovalNotifyPort | null;
      presence: "none" | "fresh" | "passkey";
      presenceMinutes: number;
      passkeyAgeMinutes: number;
    } | null>();
    expectTypeOf<ApprovalPageInput>().toEqualTypeOf<
      | {
          step: "ask";
          action: string;
          appName: string;
          email: string | null;
          // Fix round 2 of Task 6: null when the client gave no name.
          clientName: string | null;
          clientId: string;
          agentName: string;
          purpose: string;
          tool: string;
          summary: string | null;
          expiresAt: Date;
          fields: Record<string, string>;
          // Plan 14d Task 0 (ruling P13): the proof of presence and the nonce of the script.
          presence: {
            mode: "none" | "fresh" | "passkey";
            ready: boolean;
            hasPasskey: boolean;
            until: Date | null;
            // Task 9 of the extension (contract a3d 11.1): the time of rule A.
            passkeyReadyAt: Date | null;
          };
          nonce: string | null;
        }
      // Final review, item 21: the done step gives the end of the approval from its row.
      | { step: "done"; appName: string; decision: "allow" | "deny"; expiresAt: Date }
      | { step: "gone"; appName: string }
      // Plan 14d Task 0 (ruling P13): an allow that did not count.
      | { step: "prove"; appName: string; mode: "fresh" | "passkey"; retry: string }
    >();
  });

  it("default on (A19): oauth on and no agents resolves approval with ttlMinutes 10 and no port", () => {
    // Plan 14d Task 0 adds the presence keys at their defaults (ruling P1). Task 9 of the
    // extension adds passkeyAgeMinutes at its default.
    expect(configOf({}).agents?.approval).toEqual({
      ttlMinutes: 10,
      notify: null,
      presence: "none",
      presenceMinutes: 5,
      passkeyAgeMinutes: 1440,
    });
  });

  it("off: approval false resolves null", () => {
    expect(agentsOf({ approval: false })?.approval).toBeNull();
  });

  it.each([1, 60])("ttl: ttlMinutes %i is accepted", (ttlMinutes) => {
    expect(agentsOf({ approval: { ttlMinutes } })?.approval).toEqual({
      ttlMinutes,
      notify: null,
      presence: "none",
      presenceMinutes: 5,
      passkeyAgeMinutes: 1440,
    });
  });

  it.each([0, 61, 1.5, "10"])("ttl: ttlMinutes %j throws a ConfigError", (ttlMinutes) => {
    const make = () => agentsOf({ approval: { ttlMinutes } });
    expect(make).toThrow(ConfigError);
    expect(make).toThrow("agents.approval.ttlMinutes must be an integer from 1 to 60");
  });

  it("notify: an object with a send function resolves to the same object", () => {
    const notify = { send() {} };
    expect(agentsOf({ approval: { notify } })?.approval?.notify).toBe(notify);
  });

  it.each([
    ["an object with no send", {}],
    // A function with a send member: only the object check refuses it.
    ["a function", Object.assign(() => {}, { send: async () => {} })],
    ["a send that is no function", { send: 1 }],
    // Contract section 4: only an absent key means no port.
    ["null", null],
  ])("notify: %s throws a ConfigError", (_, notify) => {
    const make = () => agentsOf({ approval: { notify } });
    expect(make).toThrow(ConfigError);
    expect(make).toThrow("agents.approval.notify must be an object with a send function");
  });

  it.each([
    [
      { approval: { ttl: 1 } },
      // Plan 14d Task 0 adds presence and presenceMinutes; Task 9 of the extension adds
      // passkeyAgeMinutes.
      "agents.approval.ttl is not an option; core has ttlMinutes, notify, presence, presenceMinutes, and passkeyAgeMinutes",
    ],
    [
      { x: 1 },
      "agents.x is not an option; core has accessTtlMinutes, maxDepth, maxLifeHours, dpop, budget, canary, taint, approval, and receipts",
    ],
    [{ approval: true }, "agents.approval must be an object or false"],
  ])("keys: agents %j throws a ConfigError that names the key path", (agents, message) => {
    const make = () => agentsOf(agents);
    expect(make).toThrow(ConfigError);
    expect(make).toThrow(message);
  });

  it("events: agents.approval, agents.approval_notify_failed, agents.use with wait, and the sweep stop", () => {
    expect(EVENTS["agents.approval"]).toEqual({
      level: "info",
      fields: {
        change: { kind: "enum", values: ["asked", "approved", "denied", "used"] },
        // Plan 14d Task 0: the mode of the proof of presence, on an allow and a deny.
        presence: { kind: "enum", values: ["none", "fresh", "passkey"], optional: true },
      },
    });
    expect(EVENTS["agents.approval_notify_failed"]).toMatchObject({
      level: "error",
      fields: { rowId: { kind: "id" }, errorName: { kind: "errorName" } },
    });
    expect(Object.keys(EVENTS["agents.approval_notify_failed"].fields)).toEqual([
      "rowId",
      "errorName",
    ]);
    expect(EVENTS["agents.use"].fields.decision).toEqual({ kind: "enum", values: USE_DECISIONS });
    expect(EVENTS["sweep.agent_trip_signals_stopped"]).toMatchObject({
      level: "error",
      fields: EVENTS["sweep.agent_grants_stopped"].fields,
    });
    expect(validateEvent("agents.use", { decision: "wait" }).rejected).toEqual([]);
    expect(validateEvent("agents.approval", { change: "expired" }).rejected).toEqual(["change"]);
  });

  it("families: LIMIT_FAMILIES has 118 entries, the two approval families after agents-trip:user", () => {
    expect(LIMIT_FAMILIES).toHaveLength(118);
    const at = LIMIT_FAMILIES.indexOf("agents-trip:user");
    expect(LIMIT_FAMILIES.slice(at + 1, at + 3)).toEqual([
      "agents-approval:grant",
      "agents-approval:user",
    ]);
  });

  it("url: approvalUrl joins baseURL, basePath, the page path, and the id", () => {
    const config = resolveConfig({ ...base, baseURL: "https://a.test", basePath: "/api/auth" });
    expect(approvalUrl(config, "aa_X")).toBe("https://a.test/api/auth/oauth/approve?id=aa_X");
  });

  describe("the start bound of the approval URL (final review, item 6)", () => {
    // The approval URL of an id of 29 characters adds "/oauth/approve?id=" and the id to
    // baseURL and basePath: 47 bytes.
    const TAIL = "/oauth/approve?id=".length + 29;
    /** An origin of `n` characters. */
    const origin = (n: number) => `https://${"a".repeat(n - "https://.test".length)}.test`;
    /** A basePath of `n` characters. */
    const path = (n: number) => `/${"p".repeat(n - 1)}`;
    const MESSAGE = "baseURL and basePath";
    // The default appName is the host of baseURL, which has at most 80 characters, and the
    // default audience of a session JWT is baseURL, which has at most 2048.
    const cfg = (extra: Record<string, unknown>) =>
      configOf({
        appName: "Example",
        jwtMint: { audience: ["https://api.example.com"] },
        ...extra,
      });

    it("is 3072 bytes: the longest wait answer then fits USE_ANSWER_MAX_BYTES of verify (4096) with room", () => {
      expect(APPROVAL_URL_MAX_BYTES).toBe(3072);
      // 114 bytes of the wait answer are not the URL (2214 - 2100, the measure of A26).
      expect(4096 - (APPROVAL_URL_MAX_BYTES + 114)).toBeGreaterThanOrEqual(900);
    });

    it("baseURL: an approval URL of APPROVAL_URL_MAX_BYTES bytes resolves; one byte more throws a ConfigError that names baseURL and basePath", () => {
      const at = APPROVAL_URL_MAX_BYTES - "/auth".length - TAIL;
      expect(cfg({ baseURL: origin(at) }).agents?.approval).not.toBeNull();
      const make = () => cfg({ baseURL: origin(at + 1) });
      expect(make).toThrow(ConfigError);
      expect(make).toThrow(MESSAGE);
    });

    it("basePath: the same bound holds for a long basePath, and a character of 2 UTF-8 bytes counts 2", () => {
      const at = APPROVAL_URL_MAX_BYTES - "https://api.example.com".length - TAIL;
      expect(cfg({ basePath: path(at) }).basePath).toHaveLength(at);
      expect(() => cfg({ basePath: path(at + 1) })).toThrow(MESSAGE);
      // The same count of characters with one "é": one byte more.
      expect(() => cfg({ basePath: `${path(at - 1)}é` })).toThrow(MESSAGE);
    });

    it("list: each entry of a baseURL list counts, so a long second entry throws", () => {
      const at = APPROVAL_URL_MAX_BYTES - "/auth".length - TAIL;
      const make = () => cfg({ baseURL: ["https://api.example.com", origin(at + 1)] });
      expect(make).toThrow(MESSAGE);
    });

    it("off: with agents.approval false, or agents false, the long URL resolves", () => {
      const long = origin(APPROVAL_URL_MAX_BYTES);
      expect(cfg({ baseURL: long, agents: { approval: false } }).baseURL).toBe(long);
      expect(cfg({ baseURL: long, agents: false }).baseURL).toBe(long);
    });
  });

  it("id form: APPROVAL_ID_RE takes aa_ and 26 characters of the alphabet only", () => {
    expect(APPROVAL_ID_RE.test(`aa_${ULID}`)).toBe(true);
    expect(APPROVAL_ID_RE.test(`ag_${ULID}`)).toBe(false);
    expect(APPROVAL_ID_RE.test(`aa_${ULID.slice(1)}`)).toBe(false);
    expect(APPROVAL_ID_RE.test(`aa_${ULID.toLowerCase()}`)).toBe(false);
  });
});

/** A receipt draft of one approved write, with `approvalId`. */
function draft(approvalId: string | null): ReceiptDraft {
  return {
    tool: "send_mail",
    effect: "write",
    source: "trusted",
    units: 1,
    detailsHash: "d".repeat(64),
    summary: null,
    decision: "allow",
    reason: null,
    approvalId,
  };
}

import { describe, expect, expectTypeOf, it } from "vitest";
import manifestText from "../package.json?raw";
import type { AuthConfig } from "../src/config.js";
import { ConfigError } from "../src/config.js";
import { configKeyPaths } from "../src/config-paths.js";
import { DELETE_KEEP } from "../src/engine/account-delete.js";
import type { UseInput } from "../src/engine/agent-use.js";
import { ANONYMOUS_ROWS } from "../src/engine/anonymous.js";
import { defaultNoticeMail } from "../src/engine/notices.js";
import { EVENTS, HOOK_EVENTS, validateEvent } from "../src/observe/events.js";
import {
  AGENT_CANARIES_MAX,
  AGENT_CANARY_MARK,
  AGENT_CANARY_PREFIX,
  AGENT_DETAILS_MAX_BYTES,
  AGENT_END_REASONS,
  AGENT_RECEIPT_PAGE_MAX,
  AGENT_RECEIPT_PREFIX,
  AGENT_SUMMARY_MAX,
  type AgentCanaryRow,
  type AgentReceiptJson,
  type AgentReceiptRow,
  CANARY_READERS,
  CANARY_SHAPES,
  CANARY_TRIP_ACTIONS,
  CANARY_VIAS,
  RECEIPT_DECISIONS,
  RECEIPT_RECORDS,
  RECEIPT_RETAIN_DAYS,
  SCHEMA_VERSION,
  schema,
  USE_DENY_REASONS,
  USE_SOURCES,
  type UseSource,
} from "../src/schema.js";
import { MYSQL_STRINGS } from "../src/storage/ddl.js";
import { createMemoryAdapter } from "../src/storage/memory.js";
import { StorageError } from "../src/storage/port.js";
import { USER_CHILD_MODELS } from "../src/storage/sql.js";
import { base } from "./every-feature.js";
import { oauthHandle } from "./oauth-helpers.js";

// Schema version 21 (plan 14b Task 0): receipts, canaries, and taint. Later tasks write and
// read the rows. This file holds the schema, the constants, the config keys, the hook group,
// the notice, and the events to the contract (sections 2, 3, 4, 8, and 11).

const AT = new Date("2026-12-09T10:00:00Z");

/** One allow receipt of a root grant, as the use check of Task 5 writes it. */
function receiptRow(id: string, seq: number): AgentReceiptRow {
  return {
    id,
    createdAt: AT,
    updatedAt: AT,
    grantId: "ag_R",
    seq,
    rootId: "ag_R",
    userId: "u_1",
    clientId: "cl_1",
    actors: ["sorter"],
    tool: "send_mail",
    effect: "write",
    source: "trusted",
    units: 1,
    detailsHash: null,
    summary: null,
    decision: "allow",
    reason: null,
    approvalId: null,
  };
}

/** One canary of a root grant that has not tripped, as the mint of Task 6 writes it. */
function canaryRow(id: string, valueHash: string): AgentCanaryRow {
  return {
    id,
    createdAt: AT,
    updatedAt: AT,
    grantId: "ag_R",
    userId: "u_1",
    valueHash,
    shape: "api-token",
    trippedAt: null,
  };
}

/** The resolved config of one input. The input is loose, so a test can give a value that its type refuses. */
const configOf = (extra: Record<string, unknown>) =>
  oauthHandle(extra as Partial<AuthConfig>).config;
const agentsOf = (agents: Record<string, unknown>) => configOf({ agents }).agents;

const string = { type: "string" };
const nullString = { type: "string", nullable: true };
const integer = { type: "integer" };

describe("schema version 21 (plan 14b)", () => {
  it("version: is schema version 21 or later in schema.ts and in the core package.json", () => {
    // Plan 14c moves the version to 22: test/schema-v22.test.ts pins it.
    expect(SCHEMA_VERSION).toBeGreaterThanOrEqual(21);
    const manifest = JSON.parse(manifestText) as { authtempo: { schemaVersion: number } };
    expect(manifest.authtempo.schemaVersion).toBeGreaterThanOrEqual(21);
  });

  it("grant fields: agentGrant has the three fields of version 21 after children, and its seven indexes", () => {
    // Plan 14c adds two fields and one index after these: test/schema-v22.test.ts pins them.
    const fields = Object.entries(schema.agentGrant.fields);
    const at = fields.findIndex(([name]) => name === "children");
    expect(fields.slice(at + 1, at + 4)).toEqual([
      ["seq", integer],
      ["taintedAt", { type: "date", nullable: true }],
      ["taintedBy", nullString],
    ]);
    expect(schema.agentGrant.unique).toEqual([["path"]]);
    expect(schema.agentGrant.indexes.slice(0, 7)).toEqual([
      ["rootId"],
      ["parentId"],
      ["userId", "rootClientId", "depth", "expiresAt"],
      ["userId", "id"],
      ["clientId", "userId"],
      ["rootClientId"],
      ["expiresAt"],
    ]);
  });

  it("receipt model: agentReceipt has the 15 fields of contract 3.2, one unique key, and two indexes", () => {
    expect(schema.agentReceipt.fields).toEqual({
      id: string,
      createdAt: { type: "date" },
      updatedAt: { type: "date" },
      grantId: string,
      seq: integer,
      rootId: string,
      userId: string,
      clientId: string,
      actors: { type: "json" },
      tool: string,
      effect: nullString,
      source: nullString,
      units: integer,
      detailsHash: nullString,
      summary: nullString,
      decision: string,
      reason: nullString,
      approvalId: nullString,
    });
    expect(Object.keys(schema.agentReceipt.fields)).toHaveLength(18);
    expect(schema.agentReceipt.unique).toEqual([["grantId", "seq"]]);
    expect(schema.agentReceipt.indexes).toEqual([["userId", "id"], ["createdAt"]]);
  });

  it("canary model: agentCanary has 8 fields, userId and no rootId (C14), one unique key, and two indexes", () => {
    expect(schema.agentCanary.fields).toEqual({
      id: string,
      createdAt: { type: "date" },
      updatedAt: { type: "date" },
      grantId: string,
      userId: string,
      valueHash: string,
      shape: string,
      trippedAt: { type: "date", nullable: true },
    });
    expect(Object.keys(schema.agentCanary.fields)).toHaveLength(8);
    expect(schema.agentCanary.fields).not.toHaveProperty("rootId");
    expect(schema.agentCanary.unique).toEqual([["valueHash"]]);
    expect(schema.agentCanary.indexes).toEqual([["grantId"], ["userId"]]);
  });

  it("json form: AgentReceiptJson is the row without userId and updatedAt, with createdAt as text", () => {
    expectTypeOf<AgentReceiptJson>().toEqualTypeOf<
      Omit<AgentReceiptRow, "userId" | "createdAt" | "updatedAt"> & { createdAt: string }
    >();
    expectTypeOf<AgentReceiptJson>().not.toHaveProperty("userId");
    expectTypeOf<AgentReceiptJson["createdAt"]>().toEqualTypeOf<string>();
  });

  it("seq unique: a second receipt with one grantId and seq 1 throws unique_violation on memory", async () => {
    const storage = createMemoryAdapter();
    await storage.create("agentReceipt", receiptRow("ar_A", 1));
    const second = storage.create("agentReceipt", receiptRow("ar_B", 1));
    await expect(second).rejects.toBeInstanceOf(StorageError);
    await expect(second).rejects.toMatchObject({
      code: "unique_violation",
      fields: ["grantId", "seq"],
    });
    expect(await storage.findMany("agentReceipt", [])).toHaveLength(1);
    // The next number of the same grant goes in.
    await storage.create("agentReceipt", receiptRow("ar_C", 2));
    expect(await storage.findMany("agentReceipt", [])).toHaveLength(2);
  });

  it("value unique: a second canary with one valueHash throws unique_violation on memory", async () => {
    const storage = createMemoryAdapter();
    const hash = "a".repeat(64);
    await storage.create("agentCanary", canaryRow("ac_A", hash));
    const second = storage.create("agentCanary", canaryRow("ac_B", hash));
    await expect(second).rejects.toBeInstanceOf(StorageError);
    await expect(second).rejects.toMatchObject({ code: "unique_violation", fields: ["valueHash"] });
    expect(await storage.findMany("agentCanary", [])).toHaveLength(1);
  });

  it("user child: USER_CHILD_MODELS holds both new models, and ANONYMOUS_ROWS has both keys", () => {
    expect(USER_CHILD_MODELS).toEqual(expect.arrayContaining(["agentReceipt", "agentCanary"]));
    expect(Object.keys(ANONYMOUS_ROWS)).toEqual(
      expect.arrayContaining(["agentGrant", "agentReceipt", "agentCanary"]),
    );
    // Each names the guard of agentGrant: no anonymous user holds a grant.
    expect(ANONYMOUS_ROWS.agentReceipt).toMatch(/agent grant/);
    expect(ANONYMOUS_ROWS.agentCanary).toMatch(/agent grant/);
  });

  it("delete keep: DELETE_KEEP keeps its value of eb66ffca8, so LAST_MODELS gained no model", () => {
    // SCIM_GROUP_CALLS 2, the 13 deletes of LAST_MODELS, and 2 after the commit. The act keeps
    // agentGrant, agentReceipt, and agentCanary for the sweep (rulings O-R7, C2, and C14).
    expect(DELETE_KEEP).toBe(17);
  });

  it("widths: the MySQL key strings of both models are ascii 64", () => {
    for (const key of [
      "agentReceipt.id",
      "agentReceipt.grantId",
      "agentReceipt.userId",
      "agentCanary.id",
      "agentCanary.grantId",
      "agentCanary.userId",
      "agentCanary.valueHash",
    ])
      expect(MYSQL_STRINGS[key], key).toMatchObject({ length: 64, charset: "ascii" });
    expect(MYSQL_STRINGS["agentGrant.taintedBy"]).toBeUndefined();
  });

  it("constants: each value of contract section 2", () => {
    expect(AGENT_RECEIPT_PREFIX).toBe("ar_");
    expect(AGENT_CANARY_PREFIX).toBe("ac_");
    expect(AGENT_CANARY_MARK).toBe("canary");
    expect(AGENT_END_REASONS.at(-1)).toBe("canary");
    expect(AGENT_END_REASONS).toHaveLength(9);
    // Plan 14c adds two reasons after these (test/schema-v22.test.ts).
    expect(USE_DENY_REASONS.slice(4, 6)).toEqual(["grant_tainted", "canary"]);
    expect(USE_DENY_REASONS).toHaveLength(8);
    expect([...USE_SOURCES]).toEqual(["trusted", "untrusted"]);
    expect([...CANARY_SHAPES]).toEqual(["api-token", "access-token"]);
    expect([...CANARY_TRIP_ACTIONS]).toEqual(["end", "read-only", "report"]);
    expect([...CANARY_VIAS]).toEqual(["credential", "tool"]);
    // Ruling C37 adds the fifth reader, userinfo, at the end.
    expect([...CANARY_READERS]).toEqual(["caller", "token", "introspect", "use", "userinfo"]);
    expect([...RECEIPT_RECORDS]).toEqual(["writes", "all"]);
    // Plan 14c adds "wait" at the end (test/schema-v22.test.ts).
    expect(RECEIPT_DECISIONS.slice(0, 3)).toEqual(["allow", "deny", "trip"]);
    expect(AGENT_SUMMARY_MAX).toBe(200);
    expect(AGENT_DETAILS_MAX_BYTES).toBe(8192);
    expect(RECEIPT_RETAIN_DAYS).toEqual({ min: 1, max: 3650, default: 90 });
    expect(AGENT_RECEIPT_PAGE_MAX).toBe(100);
    expect(AGENT_CANARIES_MAX).toBe(10);
  });

  it("use input: UseInput takes source, summary, details, and canary true", () => {
    expectTypeOf<UseInput["source"]>().toEqualTypeOf<UseSource | undefined>();
    expectTypeOf<UseInput["summary"]>().toEqualTypeOf<string | undefined>();
    expectTypeOf<UseInput["details"]>().toEqualTypeOf<unknown>();
    expectTypeOf<UseInput["canary"]>().toEqualTypeOf<true | undefined>();
  });

  it("defaults: oauth on and no agents resolves the three new parts on", () => {
    // Plan 14c adds `approval` (test/schema-v22.test.ts).
    expect(configOf({}).agents).toMatchObject({
      accessTtlMinutes: 5,
      maxDepth: 3,
      maxLifeHours: 24,
      dpop: "when-offered",
      budget: true,
      canary: { onTrip: "end" },
      taint: true,
      receipts: { record: "writes", retainDays: 90 },
    });
  });

  it("off parts: canary false, taint false, and receipts false resolve null, false, and null", () => {
    expect(agentsOf({ canary: false, taint: false, receipts: false })).toMatchObject({
      canary: null,
      taint: false,
      receipts: null,
    });
  });

  it("given parts: each value of the lists resolves", () => {
    expect(agentsOf({ canary: { onTrip: "report" } })?.canary).toEqual({ onTrip: "report" });
    expect(agentsOf({ canary: { onTrip: "read-only" } })?.canary).toEqual({
      onTrip: "read-only",
    });
    expect(agentsOf({ canary: {} })?.canary).toEqual({ onTrip: "end" });
    expect(agentsOf({ receipts: { record: "all" } })?.receipts).toEqual({
      record: "all",
      retainDays: 90,
    });
    expect(agentsOf({ receipts: {} })?.receipts).toEqual({ record: "writes", retainDays: 90 });
  });

  it("C9: onTrip read-only with taint false throws a ConfigError", () => {
    const make = () => agentsOf({ canary: { onTrip: "read-only" }, taint: false });
    expect(make).toThrow(ConfigError);
    expect(make).toThrow("agents.canary.onTrip read-only needs agents.taint");
  });

  it("nine keys: an unknown key of agents throws the key message that names the nine keys", () => {
    // Plan 14c adds the key `approval`, and the ConfigError of ruling C10 goes.
    const make = () => agentsOf({ other: {} });
    expect(make).toThrow(ConfigError);
    expect(make).toThrow(
      "agents.other is not an option; core has accessTtlMinutes, maxDepth, maxLifeHours, dpop, budget, canary, taint, approval, and receipts",
    );
  });

  it.each([
    [
      { canary: { onTrip: "stop" } },
      'agents.canary.onTrip must be "end", "read-only", or "report"',
    ],
    [{ canary: true }, "agents.canary must be an object or false"],
    [{ canary: null }, "agents.canary must be an object or false"],
    [{ canary: { action: "end" } }, "agents.canary.action is not an option; core has onTrip"],
    [{ canary: { onTrip: null } }, 'agents.canary.onTrip must be "end", "read-only", or "report"'],
    [{ taint: "yes" }, "agents.taint must be true or false"],
    [{ taint: null }, "agents.taint must be true or false"],
    [{ receipts: { record: null } }, 'agents.receipts.record must be "writes" or "all"'],
    [
      { receipts: { retainDays: null } },
      "agents.receipts.retainDays must be an integer from 1 to 3650",
    ],
    [{ receipts: true }, "agents.receipts must be an object or false"],
    [{ receipts: { record: "reads" } }, 'agents.receipts.record must be "writes" or "all"'],
    [
      { receipts: { retainDays: 0 } },
      "agents.receipts.retainDays must be an integer from 1 to 3650",
    ],
    [
      { receipts: { retainDays: 3651 } },
      "agents.receipts.retainDays must be an integer from 1 to 3650",
    ],
    [
      { receipts: { retainDays: 1.5 } },
      "agents.receipts.retainDays must be an integer from 1 to 3650",
    ],
    [
      { receipts: { retainDays: "90" } },
      "agents.receipts.retainDays must be an integer from 1 to 3650",
    ],
    [
      { receipts: { days: 1 } },
      "agents.receipts.days is not an option; core has record and retainDays",
    ],
  ])("ranges: agents %j throws a ConfigError that names the key path", (agents, message) => {
    const make = () => agentsOf(agents);
    expect(make).toThrow(ConfigError);
    expect(make).toThrow(message);
  });

  it.each([1, 3650])("retain ends: retainDays %i is accepted", (retainDays) => {
    expect(agentsOf({ receipts: { retainDays } })?.receipts).toEqual({
      record: "writes",
      retainDays,
    });
  });

  it("config keys: GET /operator/info lists the three new keys under agents", () => {
    const keys = configKeyPaths({
      ...base,
      agents: { canary: { onTrip: "end" }, taint: true, receipts: { retainDays: 30 } },
    });
    expect(keys).toEqual(
      expect.arrayContaining(["agents", "agents.canary", "agents.taint", "agents.receipts"]),
    );
  });

  it("hook group: hooks.agents.tripped is bound to its group", () => {
    const seen: unknown[] = [];
    const group = {
      tripped(this: unknown) {
        seen.push(this);
      },
    };
    const hooks = configOf({ hooks: { agents: group } }).hooks;
    const event = {
      grantId: "ag_R",
      rootId: "ag_R",
      userId: "u_1",
      clientId: "cl_1",
      via: "credential" as const,
      reader: "caller" as const,
      action: "end" as const,
      at: AT,
    };
    // A detached call: only a bound hook still sees its group as `this`.
    const tripped = hooks.agents.tripped;
    void tripped?.(event);
    expect(seen).toHaveLength(1);
    expect(seen[0]).toBe(group);
    // No group: an empty group, as each other group.
    expect(configOf({}).hooks.agents).toEqual({});
  });

  it("hook group: an unknown point of hooks.agents throws a ConfigError, as other groups do", () => {
    const make = () => configOf({ hooks: { agents: { other() {} } } });
    expect(make).toThrow(ConfigError);
    expect(make).toThrow("hooks.agents.other is not a hook point");
  });

  it("hook group: hooks.agents with agents off throws a ConfigError, as other groups do", () => {
    const make = () => configOf({ agents: false, hooks: { agents: { tripped() {} } } });
    expect(make).toThrow(ConfigError);
    expect(make).toThrow("hooks.agents needs agents: the hooks would never run");
  });

  it("hook group: hooks.agents with agents.canary false throws a ConfigError (ruling R10)", () => {
    const make = () => configOf({ agents: { canary: false }, hooks: { agents: { tripped() {} } } });
    expect(make).toThrow(ConfigError);
    expect(make).toThrow("hooks.agents needs agents.canary: the hooks would never run");
  });

  it("hook events: hooks.agents.tripped maps to agents.canary_tripped", () => {
    expect(HOOK_EVENTS["agents.tripped"]).toBe("agents.canary_tripped");
  });

  it("notice: agent_tripped has the text of the plan", () => {
    const mail = defaultNoticeMail({
      event: "agent_tripped",
      email: "ada@example.com",
      appName: "Example",
      at: AT,
      ip: null,
      userAgent: null,
    });
    expect(mail.text).toBe(
      [
        "A canary of an agent grant of your account was used. The app's canary rule acted on that grant.",
        `Time: ${AT.toISOString()}.`,
        "Open the agent grants of your account to see what the rule did.",
      ].join("\n"),
    );
  });

  it("events: agents.canary_tripped, agents.taint, and the canary end reason", () => {
    expect(EVENTS["agents.canary_tripped"]).toEqual({
      level: "warn",
      fields: {
        via: { kind: "enum", values: CANARY_VIAS },
        reader: { kind: "enum", values: CANARY_READERS },
        action: { kind: "enum", values: CANARY_TRIP_ACTIONS },
        shape: { kind: "enum", values: CANARY_SHAPES, optional: true },
      },
    });
    expect(EVENTS["agents.taint"]).toEqual({
      level: "info",
      fields: { change: { kind: "enum", values: ["set", "clear"] } },
    });
    expect(EVENTS["agents.end"].fields.reason.values).toContain("canary");
    // C22: a tool trip has no shape, and the event keeps each other field.
    expect(
      validateEvent("agents.canary_tripped", { via: "tool", reader: "use", action: "end" }),
    ).toEqual({ fields: { via: "tool", reader: "use", action: "end" }, rejected: [] });
    expect(
      validateEvent("agents.canary_tripped", {
        via: "credential",
        reader: "token",
        action: "read-only",
        shape: "access-token",
      }).rejected,
    ).toEqual([]);
    expect(validateEvent("agents.taint", { change: "drop" }).rejected).toEqual(["change"]);
  });
});

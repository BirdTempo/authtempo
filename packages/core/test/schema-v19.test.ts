import { describe, expect, it } from "vitest";
import type { AuthConfig } from "../src/config.js";
import { ConfigError } from "../src/config.js";
import { configKeyPaths } from "../src/config-paths.js";
import { ANONYMOUS_ROWS } from "../src/engine/anonymous.js";
import {
  ACCESS_TOKEN_URN,
  ALL_GRANT_TYPES,
  EXCHANGE_GRANT,
} from "../src/engine/oauth-grant-types.js";
import { DELEGATE_SCOPE, DELEGATE_SCOPE_TEXT } from "../src/engine/oauth-result.js";
import { newId } from "../src/primitives/ids.js";
import {
  AGENT_CHILDREN_MAX,
  AGENT_DEPTH_MAX,
  AGENT_END_REASONS,
  AGENT_GRANT_KEEP_DAYS,
  AGENT_GRANT_PREFIX,
  AGENT_NAME_MAX,
  AGENT_PURPOSE_MAX,
  AGENT_ROOTS_MAX,
  AGENT_TOOL_MAX,
  AGENT_TREE_LIST_MAX,
  type AgentGrantRow,
  SCHEMA_VERSION,
  schema,
  USE_DENY_REASONS,
  USE_EFFECTS,
} from "../src/schema.js";
import { MYSQL_STRINGS } from "../src/storage/ddl.js";
import { createMemoryAdapter } from "../src/storage/memory.js";
import { StorageError } from "../src/storage/port.js";
import { USER_CHILD_MODELS } from "../src/storage/sql.js";
import { base } from "./every-feature.js";
import { oauthHandle } from "./oauth-helpers.js";

// Schema version 19 (plan 14a Task 0): the agent grants. Later tasks write and read the rows.
// This file holds the schema, the constants, and the config key to the contract.

/** One root grant, as the delegation of Task 5 writes it. */
function grantRow(id: string, path: string): AgentGrantRow {
  const now = new Date("2026-11-27T10:00:00Z");
  return {
    id,
    createdAt: now,
    updatedAt: now,
    rootId: id,
    parentId: null,
    path,
    depth: 1,
    userId: "u_1",
    clientId: "cl_1",
    rootClientId: "cl_1",
    agentName: "sorter",
    purpose: "sort mail",
    scopes: ["read"],
    resource: "https://api.example.com/mcp",
    expiresAt: new Date(now.getTime() + 24 * 3_600_000),
    endedAt: null,
    endReason: null,
    endedBy: null,
    dpopJkt: null,
    unitsTotal: null,
    unitsLeft: null,
    perMinute: null,
    children: 0,
    // Schema version 21 (plan 14b): no receipt, and clean.
    seq: 0,
    taintedAt: null,
    taintedBy: null,
    // Schema version 22 (plan 14c): no trip signal is owed.
    tripDueAt: null,
    tripOwed: null,
  };
}

/**
 * The resolved `agents` of one config input. `oauthHandle` runs `createAuth` first. The input
 * is loose, so a test can clear `oauth` and give `agents` a value that its type refuses.
 */
const agentsOf = (extra: Record<string, unknown>) =>
  oauthHandle(extra as Partial<AuthConfig>).config.agents;

describe("schema version 19 (plan 14a)", () => {
  it("version: is schema version 19 or later", () => {
    // Plan 16a moves the version to 20: test/schema-v20.test.ts pins it.
    expect(SCHEMA_VERSION).toBeGreaterThanOrEqual(19);
  });

  it("model: agentGrant has the 23 fields of the contract first, one unique key, and seven indexes", () => {
    const string = { type: "string" };
    const nullString = { type: "string", nullable: true };
    const integer = { type: "integer" };
    const nullInteger = { type: "integer", nullable: true };
    // Plan 14b adds three fields after these: test/schema-v21.test.ts pins them.
    const first = Object.fromEntries(Object.entries(schema.agentGrant.fields).slice(0, 23));
    expect(first).toEqual({
      id: string,
      createdAt: { type: "date" },
      updatedAt: { type: "date" },
      rootId: string,
      parentId: nullString,
      path: string,
      depth: integer,
      userId: string,
      clientId: string,
      rootClientId: string,
      agentName: string,
      purpose: string,
      scopes: { type: "json" },
      resource: string,
      expiresAt: { type: "date" },
      endedAt: { type: "date", nullable: true },
      endReason: nullString,
      endedBy: nullString,
      dpopJkt: nullString,
      unitsTotal: nullInteger,
      unitsLeft: nullInteger,
      perMinute: nullInteger,
      children: integer,
    });
    expect(Object.keys(first)).toHaveLength(23);
    expect(schema.agentGrant.unique).toEqual([["path"]]);
    // Plan 14c adds one index after these: test/schema-v22.test.ts pins it.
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

  it("grant id column: oauthToken.grantId is a nullable string with its own index", () => {
    expect(schema.oauthToken.fields.grantId).toEqual({ type: "string", nullable: true });
    expect(schema.oauthToken.indexes).toContainEqual(["grantId"]);
  });

  it("consent column: oauthConsent.delegateAt is a nullable date with no index (ruling T17-R1)", () => {
    expect(schema.oauthConsent.fields.delegateAt).toEqual({ type: "date", nullable: true });
    expect(Object.keys(schema.oauthConsent.fields).at(-1)).toBe("delegateAt");
    expect(schema.oauthConsent.indexes).toEqual([["userId"]]);
    expect(schema.oauthConsent.unique).toEqual([["clientId", "userId"]]);
  });

  it("user child: USER_CHILD_MODELS holds agentGrant, and ANONYMOUS_ROWS has its key", () => {
    expect(USER_CHILD_MODELS).toContain("agentGrant");
    expect(Object.keys(ANONYMOUS_ROWS)).toContain("agentGrant");
  });

  it("path unique: a second row with one path throws unique_violation on memory", async () => {
    const storage = createMemoryAdapter();
    await storage.create("agentGrant", grantRow("ag_A", "ag_A/"));
    // The slash rule of the subtree end is in the conformance test of the adapters.
    const second = storage.create("agentGrant", grantRow("ag_B", "ag_A/"));
    await expect(second).rejects.toBeInstanceOf(StorageError);
    await expect(second).rejects.toMatchObject({ code: "unique_violation", fields: ["path"] });
    expect(await storage.findMany("agentGrant", [])).toHaveLength(1);
  });

  it("constants: each value of the contract", () => {
    expect(AGENT_GRANT_PREFIX).toBe("ag_");
    expect(AGENT_CHILDREN_MAX).toBe(20);
    expect(AGENT_ROOTS_MAX).toBe(100);
    expect(AGENT_GRANT_KEEP_DAYS).toBe(30);
    expect(AGENT_TREE_LIST_MAX).toBe(200);
    expect([AGENT_PURPOSE_MAX, AGENT_NAME_MAX, AGENT_TOOL_MAX]).toEqual([200, 80, 128]);
    // Plan 14b appends to both lists: test/schema-v21.test.ts pins the new ends.
    expect(AGENT_END_REASONS.slice(0, 8)).toEqual([
      "holder",
      "user",
      "consent",
      "ban",
      "deprovision",
      "operator",
      "reset",
      "reuse",
    ]);
    expect([...USE_EFFECTS]).toEqual(["read", "write"]);
    expect(USE_DENY_REASONS.slice(0, 4)).toEqual([
      "invalid_token",
      "grant_ended",
      "budget_exhausted",
      "rate_limited",
    ]);
    expect(EXCHANGE_GRANT).toBe("urn:ietf:params:oauth:grant-type:token-exchange");
    expect(ACCESS_TOKEN_URN).toBe("urn:ietf:params:oauth:token-type:access_token");
    expect(ALL_GRANT_TYPES.at(-1)).toBe(EXCHANGE_GRANT);
    expect(DELEGATE_SCOPE).toBe("delegate");
    expect(DELEGATE_SCOPE_TEXT).toBe("Give a part of this access to another app");
  });

  it("default: oauth on and no agents resolves the defaults", () => {
    // Plan 14b adds three keys: test/schema-v21.test.ts pins their defaults.
    expect(agentsOf({})).toMatchObject({
      accessTtlMinutes: 5,
      maxDepth: 3,
      maxLifeHours: 24,
      dpop: "when-offered",
      budget: true,
    });
  });

  it("oauth off: no oauth and no agents resolves null", () => {
    expect(agentsOf({ oauth: undefined })).toBeNull();
  });

  it("off: oauth on and agents false resolves null", () => {
    expect(agentsOf({ agents: false })).toBeNull();
  });

  it("needs oauth: agents as an object with oauth off throws a ConfigError that names oauth", () => {
    const make = () => agentsOf({ oauth: undefined, agents: {} });
    expect(make).toThrow(ConfigError);
    expect(make).toThrow(/oauth/);
  });

  it.each([
    ["oauth on", {}],
    ["oauth off", { oauth: undefined }],
  ])("null block: agents null with %s throws the block message", (_name, extra) => {
    // Only an untyped config can hold null. It must not read as the defaults.
    const make = () => agentsOf({ ...extra, agents: null });
    expect(make).toThrow(ConfigError);
    expect(make).toThrow("agents must be an object or false");
  });

  // Plan 14b makes canary, taint, and receipts keys, and plan 14c makes approval a key.
  // test/schema-v22.test.ts pins the whole message of an unknown key.
  it.each(["other"])("unknown key: agents.%s throws the key message", (key) => {
    const make = () => agentsOf({ agents: { [key]: {} } });
    expect(make).toThrow(ConfigError);
    expect(make).toThrow(
      `agents.${key} is not an option; core has accessTtlMinutes, maxDepth, maxLifeHours, dpop, budget`,
    );
  });

  it.each([
    ["accessTtlMinutes", 0, "agents.accessTtlMinutes must be an integer from 1 to 15"],
    ["accessTtlMinutes", 16, "agents.accessTtlMinutes must be an integer from 1 to 15"],
    ["maxDepth", 0, "agents.maxDepth must be an integer from 1 to 5"],
    ["maxDepth", 6, "agents.maxDepth must be an integer from 1 to 5"],
    ["maxLifeHours", 0, "agents.maxLifeHours must be an integer from 1 to 720"],
    ["maxLifeHours", 721, "agents.maxLifeHours must be an integer from 1 to 720"],
    ["dpop", "always", 'agents.dpop must be "required" or "when-offered"'],
    ["budget", "yes", "agents.budget must be true or false"],
  ])("ranges: agents.%s %j throws a ConfigError", (key, value, message) => {
    const make = () => agentsOf({ agents: { [key]: value } });
    expect(make).toThrow(ConfigError);
    expect(make).toThrow(message);
  });

  it("config keys: GET /operator/info lists agents and each key under it", () => {
    expect(configKeyPaths({ ...base, agents: { maxDepth: 2 } })).toEqual(
      expect.arrayContaining(["agents", "agents.maxDepth"]),
    );
  });

  it("path width: the MySQL path holds AGENT_DEPTH_MAX parts of 30 characters", () => {
    expect(AGENT_DEPTH_MAX).toBe(5);
    expect(MYSQL_STRINGS["agentGrant.path"]).toMatchObject({ length: 150, charset: "ascii" });
    expect(`${AGENT_GRANT_PREFIX}${newId(new Date())}/`).toHaveLength(30);
    expect(MYSQL_STRINGS["oauthToken.grantId"]).toMatchObject({ length: 64, charset: "ascii" });
  });

  it("ranges: each bound of the ranges resolves", () => {
    const low = { accessTtlMinutes: 1, maxDepth: 1, maxLifeHours: 1, dpop: "required" as const };
    expect(agentsOf({ agents: { ...low, budget: false } })).toMatchObject({
      ...low,
      budget: false,
    });
    const high = { accessTtlMinutes: 15, maxDepth: 5, maxLifeHours: 720 };
    expect(agentsOf({ agents: high })).toMatchObject({
      ...high,
      dpop: "when-offered",
      budget: true,
    });
  });
});

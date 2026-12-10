import { type ModelName, schema } from "@authtempo/core";
import { describe, expect, it } from "vitest";
import { MAPPING, type MappedModel } from "../src/storage/mapping.js";
import { resolveNames } from "../src/storage/names.js";
import { CORE_TABLE_MODELS, compatStatements } from "../src/storage/statements.js";

// Better Auth has no approval of an agent action, so agentApproval is core's
// own table in a compat database (plan 14c). Compat migration 0019 creates it.
describe("the core tables of the compat storage (plan 14c)", () => {
  it("serves agentApproval from core's own table: CORE_TABLE_MODELS holds it, and MappedModel leaves it out", () => {
    expect(CORE_TABLE_MODELS.has("agentApproval")).toBe(true);
    expect(Object.keys(MAPPING)).not.toContain("agentApproval");
    // A compile check: the line fails the typecheck when MappedModel holds agentApproval.
    const own: Exclude<"agentApproval", MappedModel> = "agentApproval";
    expect(own).toBe("agentApproval");
  });

  it("serves each core model one way: a Better Auth table of MAPPING or core's own table, never both and never neither", () => {
    for (const model of Object.keys(schema) as ModelName[])
      expect({
        model,
        ways: (model in MAPPING ? 1 : 0) + (CORE_TABLE_MODELS.has(model) ? 1 : 0),
      }).toEqual({ model, ways: 1 });
  });

  it("reads and writes agentApproval with core's statements on ta_agent_approval, in both dialects", () => {
    for (const dialect of ["postgres", "sqlite"] as const) {
      const st = compatStatements(dialect, resolveNames());
      const read = st.select("agentApproval", [{ field: "id", op: "eq", value: "aa_1" }], {});
      expect({ dialect, sql: read?.sql }).toEqual({
        dialect,
        sql: expect.stringContaining("FROM ta_agent_approval"),
      });
      expect({
        dialect,
        sql: st.delete("agentApproval", [{ field: "grantId", op: "eq", value: "ag_1" }])?.sql,
      }).toEqual({ dialect, sql: expect.stringContaining("ta_agent_approval") });
    }
  });
});

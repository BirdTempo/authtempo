import { expect, it } from "vitest";
import { betterAuthSchemaStorage } from "../src/storage/index.js";
import { compatPostgresSteps } from "../src/storage/migration.js";
import { BETTER_AUTH_PG } from "./fixtures.js";
import { freshBetterAuthSchema } from "./pg.js";

// Compat migration 0016 on Postgres (plan 14a). It is the text of core 0019:
// it adds ta_agent_grant and the grant_id of ta_oauth_token, which are core's
// own tables in a compat database. No Better Auth table changes. A refresh row
// of compat 15 keeps its values and reads a null grantId.
it("adds the agent grants of core 19 to a store of compat 15 on Postgres, and changes no Better Auth table (plan 14a)", async () => {
  const pg = await freshBetterAuthSchema(BETTER_AUTH_PG);
  try {
    const s = betterAuthSchemaStorage({ dialect: "postgres", sql: pg.sql });
    // The steps before 0016: a store of compat 15.
    const steps = compatPostgresSteps(s.names);
    const i0016 = steps.findIndex((step) => step.name === "0016_compat_schema_v19");
    expect(i0016).toBe(15);
    for (const step of steps.slice(0, i0016)) await pg.sql.begin((tx) => tx.unsafe(step.text));
    // A refresh row as core 18 writes it.
    await pg.sql.unsafe(
      `INSERT INTO ta_oauth_token (id, created_at, updated_at, token_hash, family_id, user_id, client_id, scopes, resource, expires_at, used_at, parent_id, dpop_jkt) VALUES ('r18', '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z', 'h-r18', 'f18', 'u1', 'cl_x', '["offline_access"]', 'https://api.example.com/mcp', '2026-03-01T00:00:00Z', NULL, NULL, 'jkt')`,
    );
    // A consent row as core 18 writes it: 0016 adds delegate_at (ruling T17-R1).
    await pg.sql.unsafe(
      `INSERT INTO ta_oauth_consent (id, created_at, updated_at, user_id, client_id, scopes) VALUES ('k18', '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z', 'u1', 'cl_x', '["openid","delegate"]')`,
    );
    /** The columns of each table that is not a ta_ table. */
    const betterAuth = () =>
      pg.sql.unsafe<{ t: string; c: string; d: string; n: string }[]>(
        "SELECT table_name AS t, column_name AS c, data_type AS d, is_nullable AS n FROM information_schema.columns WHERE table_schema = current_schema() AND table_name NOT LIKE 'ta\\_%' ORDER BY table_name, ordinal_position",
      );
    const before = [...(await betterAuth())];
    expect(before.length).toBeGreaterThan(0);
    // The runner applies 0016, then 0017 of plan 16a, 0018 of plan 14b, and 0019 of plan 14c.
    // 0017 adds taClient to Better Auth's session and changes no other Better Auth column, so the
    // compare leaves it out.
    expect(await s.migrate()).toEqual([
      "0016_compat_schema_v19",
      "0017_compat_schema_v20",
      "0018_compat_schema_v21",
      "0019_compat_schema_v22",
    ]);
    expect([...(await betterAuth())].filter((r) => r.c !== "taClient")).toEqual(before);
    const meta = await pg.sql.unsafe<{ key: string; value: string }[]>(
      "SELECT key, value FROM ta_meta ORDER BY key",
    );
    expect([...meta]).toEqual([
      { key: "compat_better_auth", value: "19" },
      { key: "schema_version", value: "22" },
    ]);
    // No column of 0016 in ta_agent_grant has a default. The seq of 0018 has the fill 0 (plan 14b).
    const defaults = await pg.sql.unsafe<{ c: string }[]>(
      "SELECT column_name AS c FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'ta_agent_grant' AND column_default IS NOT NULL",
    );
    expect([...defaults]).toEqual([{ c: "seq" }]);
    expect(
      await s.storage.findOne("oauthToken", [{ field: "id", op: "eq", value: "r18" }]),
    ).toEqual({
      id: "r18",
      createdAt: new Date("2026-01-01T00:00:00Z"),
      updatedAt: new Date("2026-01-02T00:00:00Z"),
      tokenHash: "h-r18",
      familyId: "f18",
      userId: "u1",
      clientId: "cl_x",
      scopes: ["offline_access"],
      resource: "https://api.example.com/mcp",
      expiresAt: new Date("2026-03-01T00:00:00Z"),
      usedAt: null,
      parentId: null,
      dpopJkt: "jkt",
      grantId: null,
    });
    expect(
      await s.storage.findOne("oauthConsent", [{ field: "id", op: "eq", value: "k18" }]),
    ).toEqual({
      id: "k18",
      createdAt: new Date("2026-01-01T00:00:00Z"),
      updatedAt: new Date("2026-01-02T00:00:00Z"),
      userId: "u1",
      clientId: "cl_x",
      scopes: ["openid", "delegate"],
      delegateAt: null,
    });
    expect(await s.storage.findMany("agentGrant", [])).toEqual([]);
  } finally {
    await pg.close();
  }
});

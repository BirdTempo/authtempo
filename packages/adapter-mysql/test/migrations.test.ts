import { createHash } from "node:crypto";
import mysql, { type RowDataPacket } from "mysql2/promise";
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import { createMysqlAdapter } from "../src/index.js";
import { statements as baseline } from "../src/migrations/0001_schema_v13.js";
import {
  applyMysqlMigrations,
  applyMysqlMigrationsWith,
  MYSQL_MIGRATIONS,
  stepMade,
} from "../src/migrations.js";
import { readMysqlShape } from "../src/shape.js";
import { freshDatabase, MYSQL_SERVERS, type MysqlDatabase } from "./db.js";

let db: MysqlDatabase | null = null;
afterEach(async () => {
  await db?.close();
  db = null;
});

/** Every step of every migration, as `<name>:<step>`. */
const ALL_STEPS = MYSQL_MIGRATIONS.flatMap((m) => m.statements.map((_, i) => `${m.name}:${i + 1}`));

/** The place of `step` in ALL_STEPS, from 1, as the runner counts the steps that ran. */
const placeOf = (step: string): number => ALL_STEPS.indexOf(step) + 1;

// The stops of the group "finishes a run that stopped between a step and its record". The
// stops include the version row of the baseline, and the ALTER of 0003 with the user columns
// and their unique keys (plan 12i). They also include the column and the fill of 0004 (plan
// 12p), the ALTER of 0005 with the three connection columns and the first new table of 0005
// (plan 13a). They also include the ALTER of 0006 with the audit column and the ALTER with its
// key (plan 13b). They also include the column, the key, and the new table of 0007 (plan 14a),
// the client column of 0008 (plan 16a), the grant columns and the two new tables of 0009 (plan
// 14b), the trip columns, their key, and the approval table of 0010 (plan 14c), and the
// version update of the last file. 0006 adds each column and each key in separate steps
// (final review M3 of plan 13b): 8 ALTER steps and the version update. 0007 has 5 steps: the
// column and the key of ta_oauth_token, the new table, the consent column (ruling T17-R1), and
// the version. 0008 has 2 steps: the column and the version. 0009 has 4 steps: the three
// grant columns in one ALTER, the receipt table, the canary table, and the version. 0010 has
// 4 steps: the two trip columns in one ALTER, the key on trip_due_at, the approval table, and
// the version. The fill sets the same value when it runs again.
//
// Each stop is a test of its own, with its own fresh database. One test with all 21 stops
// passed in 7 s on a local machine, but it went past its 60 s limit on CI in 4 of 5 runs
// (2026-12-12). Each schema version adds stops, so the time of that one test grew with the
// schema. Now the time of one test is the cost of one stop. A new stop is a new entry in STOP
// and in STOPS, and a new pair in the place test of the group.
const STOP = {
  userColumns: placeOf("0003_schema_v15:2"),
  proved: placeOf("0004_schema_v16:1"),
  fill: placeOf("0004_schema_v16:2"),
  connectionColumns: placeOf("0005_schema_v17:1"),
  setupLink: placeOf("0005_schema_v17:4"),
  auditColumn: placeOf("0006_schema_v18:1"),
  auditKey: placeOf("0006_schema_v18:2"),
  grantColumn: placeOf("0007_schema_v19:1"),
  grantKey: placeOf("0007_schema_v19:2"),
  agentGrant: placeOf("0007_schema_v19:3"),
  consentColumn: placeOf("0007_schema_v19:4"),
  clientColumn: placeOf("0008_schema_v20:1"),
  grantColumns: placeOf("0009_schema_v21:1"),
  receiptTable: placeOf("0009_schema_v21:2"),
  canaryTable: placeOf("0009_schema_v21:3"),
  tripColumns: placeOf("0010_schema_v22:1"),
  tripKey: placeOf("0010_schema_v22:2"),
  approvalTable: placeOf("0010_schema_v22:3"),
  last: ALL_STEPS.length,
};

/** Each stop by its place in ALL_STEPS. Each one is a test of its own. */
const STOPS: readonly number[] = [
  2,
  baseline.length,
  STOP.userColumns,
  STOP.proved,
  STOP.fill,
  STOP.connectionColumns,
  STOP.setupLink,
  STOP.auditColumn,
  STOP.auditKey,
  STOP.grantColumn,
  STOP.grantKey,
  STOP.agentGrant,
  STOP.consentColumn,
  STOP.clientColumn,
  STOP.grantColumns,
  STOP.receiptTable,
  STOP.canaryTable,
  STOP.tripColumns,
  STOP.tripKey,
  STOP.approvalTable,
  STOP.last,
];

async function recorded(d: MysqlDatabase): Promise<string[]> {
  const rows = await d.q<RowDataPacket[]>`SELECT name, step FROM ta_migrations ORDER BY name, step`;
  return rows.map((r) => `${r.name}:${r.step}`);
}

/** The version row, or null when ta_meta does not exist or has no row. */
async function version(d: MysqlDatabase): Promise<string | null> {
  const rows = await d.q<RowDataPacket[]>`SELECT TABLE_NAME FROM information_schema.tables
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'ta_meta'`;
  if (rows.length === 0) return null;
  const meta = await d.q<
    RowDataPacket[]
  >`SELECT value FROM ta_meta WHERE ${d.q("key")} = 'schema_version'`;
  return (meta[0]?.value as string | undefined) ?? null;
}

/** The runner that stops after the DDL of step `at` and before its record, as a crash there does. */
async function stopAfter(d: MysqlDatabase, at: number): Promise<void> {
  let ran = 0;
  const stopped = await applyMysqlMigrationsWith(d.pool, async (conn, sql) => {
    ran += 1;
    await conn.query(sql);
    if (ran === at) throw new Error(`stop after step ${at}`);
  }).catch((e: unknown) => e);
  expect(stopped).toMatchObject({ message: `stop after step ${at}` });
}

/** The error of `sql` on the pool's database, or null when it runs. */
async function errorOf(d: MysqlDatabase, sql: string): Promise<unknown> {
  return d.pool.query(sql).then(
    () => null,
    (e: unknown) => e,
  );
}

for (const server of MYSQL_SERVERS) {
  describe(`the MySQL migration runner on ${server.version}`, () => {
    it("applies the baseline once from two pools at once", async () => {
      db = await freshDatabase(server, { migrate: false });
      const results = await Promise.all([
        applyMysqlMigrations(db.pool),
        applyMysqlMigrations(db.pool2()),
      ]);
      // The lock lets one runner apply every step; the other finds each step recorded.
      expect(results.flat()).toEqual(MYSQL_MIGRATIONS.map((m) => m.name));
      expect(await recorded(db)).toEqual(ALL_STEPS);
      expect(await version(db)).toBe("22");
      expect(await applyMysqlMigrations(db.pool)).toEqual([]);
    });

    it("resumes a migration after a failed step", async () => {
      db = await freshDatabase(server, { migrate: false });
      let ran = 0;
      // The runner stops after its second step: the third throws once.
      const stopped = await applyMysqlMigrationsWith(db.pool, async (conn, sql) => {
        ran += 1;
        if (ran === 3) throw new Error("stop at step 3");
        await conn.query(sql);
      }).catch((e: unknown) => e);
      expect(stopped).toMatchObject({ message: "stop at step 3" });
      expect(await recorded(db)).toEqual(["0001_schema_v13:1", "0001_schema_v13:2"]);
      expect(await version(db)).toBeNull();
      expect(await applyMysqlMigrations(db.pool)).toEqual(MYSQL_MIGRATIONS.map((m) => m.name));
      expect(await recorded(db)).toEqual(ALL_STEPS);
      expect(await version(db)).toBe("22");
      // The third step made its table: a step recorded before it ran would leave it out.
      const tables = await db.q<RowDataPacket[]>`SELECT COUNT(*) AS n FROM information_schema.tables
        WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME LIKE 'ta\\_%'`;
      // 27 model tables of version 13, 6 of version 14, 3 of version 17, 1 of version 19 (plan 14a
      // Task 1, measured 40), 2 of version 21 (plan 14b Task 2), 1 of version 22 (plan 14c Task
      // 1), ta_meta, ta_limit, and ta_migrations.
      expect(Number(tables[0]?.n)).toBe(43);
    });

    describe("finishes a run that stopped between a step and its record", () => {
      // The shape of a database that ran every step with no stop. Each stop test compares with it.
      let cleanShape: unknown;
      beforeAll(async () => {
        const clean = await freshDatabase(server);
        try {
          cleanShape = await readMysqlShape(clean.pool);
        } finally {
          await clean.close();
        }
      });

      it("places each stop at the step that the comment of STOP names", () => {
        expect(STOP.userColumns).toBeGreaterThan(baseline.length);
        expect([
          STOP.proved > STOP.userColumns,
          STOP.fill,
          STOP.connectionColumns,
          STOP.setupLink,
          STOP.auditColumn,
          STOP.auditKey,
          STOP.grantColumn,
          STOP.grantKey,
          STOP.agentGrant,
          STOP.consentColumn,
          STOP.clientColumn,
          STOP.grantColumns,
          STOP.receiptTable,
          STOP.canaryTable,
          STOP.tripColumns,
          STOP.tripKey,
          STOP.approvalTable,
          STOP.last,
        ]).toEqual([
          true,
          STOP.proved + 1,
          STOP.fill + 2,
          STOP.connectionColumns + 3,
          STOP.setupLink + 4,
          STOP.auditColumn + 1,
          STOP.auditColumn + 9,
          STOP.grantColumn + 1,
          STOP.grantColumn + 2,
          STOP.grantColumn + 3,
          STOP.grantColumn + 5,
          STOP.clientColumn + 2,
          STOP.grantColumns + 1,
          STOP.grantColumns + 2,
          STOP.grantColumns + 4,
          STOP.tripColumns + 1,
          STOP.tripColumns + 2,
          STOP.tripColumns + 3,
        ]);
      });

      for (const at of STOPS) {
        it(`after step ${at}, ${ALL_STEPS[at - 1]}`, async () => {
          db = await freshDatabase(server, { migrate: false });
          await stopAfter(db, at);
          // The step ran, and its record is missing.
          expect(await recorded(db)).toEqual(ALL_STEPS.slice(0, at - 1));
          // The run changes each file from the one of the step on.
          const file = (ALL_STEPS[at - 1] ?? "").split(":")[0];
          const open = MYSQL_MIGRATIONS.slice(MYSQL_MIGRATIONS.findIndex((m) => m.name === file));
          expect(await applyMysqlMigrations(db.pool)).toEqual(open.map((m) => m.name));
          expect(await recorded(db)).toEqual(ALL_STEPS);
          expect(await version(db)).toBe("22");
          expect(await readMysqlShape(db.pool)).toEqual(cleanShape);
        });
      }
    });

    it("stops when the object of an unrecorded step is not the one the step makes", async () => {
      db = await freshDatabase(server, { migrate: false });
      await stopAfter(db, 2);
      await db.q`ALTER TABLE ta_identity ADD COLUMN extra INT`;
      const stopped = await applyMysqlMigrations(db.pool).catch((e: unknown) => e);
      expect(String((stopped as Error).message)).toMatch(
        /^authtempo migrations: step 2 of 0001_schema_v13 failed with 1050, and its object is not the one the step makes/,
      );
      expect(await recorded(db)).toEqual(ALL_STEPS.slice(0, 1));
      await db.close();
      // The version row of another value is not the row the last step of the baseline makes.
      db = await freshDatabase(server, { migrate: false });
      await stopAfter(db, baseline.length);
      await db.q`UPDATE ta_meta SET value = '12' WHERE ${db.q("key")} = 'schema_version'`;
      const stoppedRow = await applyMysqlMigrations(db.pool).catch((e: unknown) => e);
      expect(String((stoppedRow as Error).message)).toMatch(
        /failed with 1062, and its object is not/,
      );
      expect(await version(db)).toBe("12");
    });

    it("stops with the step when the user cannot make a temporary table", async () => {
      db = await freshDatabase(server, { migrate: false });
      await stopAfter(db, 2);
      // A user with the privileges of the steps, without CREATE TEMPORARY TABLES.
      const user = `ta_nt_${crypto.randomUUID().replaceAll("-", "").slice(0, 16)}`;
      await db.pool.query(`CREATE USER '${user}'@'%' IDENTIFIED BY 'nt'`);
      const u = new URL(server.url);
      const pool = mysql.createPool({
        host: u.hostname,
        port: Number(u.port),
        user,
        password: "nt",
        database: db.name,
        connectionLimit: 1,
      });
      try {
        await db.pool.query(
          `GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX ON \`${db.name}\`.* TO '${user}'@'%'`,
        );
        const stopped = await applyMysqlMigrations(pool).catch((e: unknown) => e);
        expect(String((stopped as Error).message)).toMatch(
          /^authtempo migrations: step 2 of 0001_schema_v13 failed with 1050, and the check of its object failed with 1044\. No later step ran\. The check needs the CREATE TEMPORARY TABLES privilege/,
        );
        expect((stopped as Error).cause).toMatchObject({ errno: 1044 });
        expect(await recorded(db)).toEqual(ALL_STEPS.slice(0, 1));
      } finally {
        await pool.end();
        await db.pool.query(`DROP USER IF EXISTS '${user}'@'%'`);
      }
    });

    it("checks a column and an index step by its live table", async () => {
      db = await freshDatabase(server, { migrate: false });
      await db.q`CREATE TABLE t (id INT PRIMARY KEY, a INT)`;
      const add = "ALTER TABLE `t` ADD COLUMN `b` VARCHAR(10) NOT NULL, ADD KEY `ix_b` (`b`)";
      const index = "CREATE UNIQUE INDEX `ux_a` ON `t` (`a`)";
      await db.pool.query(add);
      await db.pool.query(index);
      const conn = await db.pool.getConnection();
      try {
        expect(await stepMade(conn, add, await errorOf(db, add))).toBe(true);
        expect(await stepMade(conn, index, await errorOf(db, index))).toBe(true);
        // Another type of the column, or another column of the index, is not the step.
        await db.q`ALTER TABLE t MODIFY COLUMN b VARCHAR(20) NOT NULL`;
        expect(await stepMade(conn, add, await errorOf(db, add))).toBe(false);
        await db.q`DROP INDEX ux_a ON t`;
        await db.q`CREATE UNIQUE INDEX ux_a ON t (id, a)`;
        expect(await stepMade(conn, index, await errorOf(db, index))).toBe(false);
        // An error that is not about an object that exists is never a made step.
        const other = "ALTER TABLE `t` ADD COLUMN `c` INT NOT NULL DEFAULT 'x'";
        expect(await stepMade(conn, other, await errorOf(db, other))).toBe(false);
      } finally {
        conn.release();
      }
    });

    it("fills proved from the user of each session at schema version 16 (plan 12p)", async () => {
      const d = await freshDatabase(server, { migrate: false });
      db = d;
      const [column] = MYSQL_MIGRATIONS.find((m) => m.name === "0004_schema_v16")?.statements ?? [];
      // The runner stops before the first step of 0004: the database is at version 15.
      const stopped = await applyMysqlMigrationsWith(d.pool, async (conn, sql) => {
        if (sql === column) throw new Error("stop before 0004");
        await conn.query(sql);
      }).catch((e: unknown) => e);
      expect(stopped).toMatchObject({ message: "stop before 0004" });
      expect(await version(d)).toBe("15");
      // A verified user with an address, a claimant with an unverified address, and a phone
      // user with no address. Each has a live session, as a writer of version 15 makes them.
      const user = (id: string, email: string | null, verified: number, phone: string | null) =>
        d.pool.query(
          "INSERT INTO ta_user (id, created_at, updated_at, email, email_verified, name, image, banned_at, ban_reason, ban_until, username, display_username, phone, is_anonymous) VALUES (?, 1, 1, ?, ?, NULL, NULL, NULL, NULL, NULL, NULL, NULL, ?, 0)",
          [id, email, verified, phone],
        );
      const session = (id: string, userId: string) =>
        d.pool.query(
          "INSERT INTO ta_session (id, created_at, updated_at, user_id, token_hash, expires_at, last_seen_at, ip, user_agent, active_organization_id, fresh_at, actor_id, active_team_id) VALUES (?, 1, 1, ?, ?, 4102444800000, 1, NULL, NULL, NULL, 1, NULL, NULL)",
          [id, userId, `h-${id}`],
        );
      await user("uv", "uv@example.com", 1, null);
      await user("uu", "uu@example.com", 0, null);
      await user("un", null, 0, "+14155550100");
      for (const [id, userId] of [
        ["sv", "uv"],
        ["sv2", "uv"],
        ["su", "uu"],
        ["sn", "un"],
      ] as const)
        await session(id, userId);
      // The runner applies 0004 and the later files (0005 since plan 13a, 0006 since plan 13b,
      // 0007 since plan 14a, 0008 since plan 16a, 0009 since plan 14b, 0010 since plan 14c).
      // 0008 adds client to ta_session with no fill, and no later file changes proved.
      expect(await applyMysqlMigrations(d.pool)).toEqual([
        "0004_schema_v16",
        "0005_schema_v17",
        "0006_schema_v18",
        "0007_schema_v19",
        "0008_schema_v20",
        "0009_schema_v21",
        "0010_schema_v22",
      ]);
      expect(await version(d)).toBe("22");
      const rows = await d.q<RowDataPacket[]>`SELECT id, proved FROM ta_session ORDER BY id`;
      expect(rows.map((r) => [r.id, r.proved])).toEqual([
        ["sn", 0],
        ["su", 0],
        ["sv", 1],
        ["sv2", 1],
      ]);
      const [meta] = await d.pool.query<RowDataPacket[]>(
        "SELECT IS_NULLABLE AS n, COLUMN_DEFAULT AS d, COLUMN_TYPE AS t FROM information_schema.columns WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'ta_session' AND COLUMN_NAME = 'proved'",
      );
      expect(meta.map((r) => [r.n, r.d, r.t])).toEqual([["NO", "0", "tinyint(1)"]]);
      // A writer of version 15 after the fill names no proved: the default gives false.
      await session("sv3", "uv");
      const late = await d.q<RowDataPacket[]>`SELECT proved FROM ta_session WHERE id = 'sv3'`;
      expect(late.map((r) => r.proved)).toEqual([0]);
    });

    it("reads a connection of version 16 as no draft at version 1 after 0005 (plan 13a)", async () => {
      const d = await freshDatabase(server, { migrate: false });
      db = d;
      const [first] = MYSQL_MIGRATIONS.find((m) => m.name === "0005_schema_v17")?.statements ?? [];
      // The runner stops before the first step of 0005: the database is at version 16.
      const stopped = await applyMysqlMigrationsWith(d.pool, async (conn, sql) => {
        if (sql === first) throw new Error("stop before 0005");
        await conn.query(sql);
      }).catch((e: unknown) => e);
      expect(stopped).toMatchObject({ message: "stop before 0005" });
      expect(await version(d)).toBe("16");
      // The rows of the SSO tables as a writer of version 16 makes them.
      const config = { issuer: "https://idp.example.com", clientId: "c1" };
      const connection = (id: string) =>
        d.pool.query(
          "INSERT INTO ta_sso_connection (id, created_at, updated_at, organization_id, kind, label, enabled, jit, default_role, config, client_secret, secret_version, mfa, scim_roles) VALUES (?, 1, 2, 'o1', 'oidc', 'Okta', 1, 1, 'member', ?, 'sealed', 3, NULL, NULL)",
          [id, JSON.stringify(config)],
        );
      await connection("c16");
      await d.pool.query(
        "INSERT INTO ta_sso_domain (id, created_at, updated_at, organization_id, domain, challenge, claimed_domain, connection_id, enforce, include_subdomains, verified_at, checked_at, failures, first_failure_at, expires_at) VALUES ('d16', 1, 1, 'o1', 'example.com', 'ch', 'example.com', 'c16', 0, 0, 5, 5, 0, NULL, NULL)",
      );
      await d.pool.query(
        "INSERT INTO ta_scim_token (id, created_at, updated_at, organization_id, name, token_hash, hint, scopes, expires_at, last_used_at) VALUES ('t16', 1, 1, 'o1', 'Okta', 'h-t16', 'abcd', '[\"users\"]', NULL, NULL)",
      );
      // The runner applies 0005 and the later files (0006 since plan 13b, 0007 since plan 14a,
      // 0008 since plan 16a, 0009 since plan 14b, 0010 since plan 14c).
      expect(await applyMysqlMigrations(d.pool)).toEqual([
        "0005_schema_v17",
        "0006_schema_v18",
        "0007_schema_v19",
        "0008_schema_v20",
        "0009_schema_v21",
        "0010_schema_v22",
      ]);
      expect(await version(d)).toBe("22");
      // The new columns keep the field order of the schema. The defaults live here only. 0006
      // adds columns after them (plan 13b), so the read takes the columns by name.
      const columnsOf = async (table: string, names: string[]) => {
        const [rows] = await d.pool.query<RowDataPacket[]>(
          "SELECT COLUMN_NAME AS c, IS_NULLABLE AS n, COLUMN_DEFAULT AS d, COLUMN_TYPE AS t FROM information_schema.columns WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? ORDER BY ORDINAL_POSITION",
          [table],
        );
        return rows.filter((r) => names.includes(r.c)).map((r) => [r.c, r.n, r.d, r.t]);
      };
      expect(await columnsOf("ta_sso_connection", ["draft", "version", "setup_link_id"])).toEqual([
        ["draft", "NO", "0", "tinyint(1)"],
        ["version", "NO", "1", "int"],
        ["setup_link_id", "YES", null, "text"],
      ]);
      expect(await columnsOf("ta_sso_domain", ["setup_link_id"])).toEqual([
        ["setup_link_id", "YES", null, "text"],
      ]);
      expect(await columnsOf("ta_scim_token", ["pending", "setup_link_id"])).toEqual([
        ["pending", "NO", "0", "tinyint(1)"],
        ["setup_link_id", "YES", null, "text"],
      ]);
      // The gate passes. Each row keeps its values and reads the defaults.
      const adapter = createMysqlAdapter(d.pool);
      expect(
        await adapter.findOne("ssoConnection", [{ field: "id", op: "eq", value: "c16" }]),
      ).toEqual({
        id: "c16",
        createdAt: new Date(1),
        updatedAt: new Date(2),
        organizationId: "o1",
        kind: "oidc",
        label: "Okta",
        enabled: true,
        jit: true,
        defaultRole: "member",
        config,
        clientSecret: "sealed",
        secretVersion: 3,
        mfa: null,
        scimRoles: null,
        draft: false,
        version: 1,
        setupLinkId: null,
        certificateEndsAt: null,
        expiryStage: null,
        expiryNoticeAt: null,
        lastSuccessAt: null,
        lastFailureAt: null,
        lastFailureStep: null,
      });
      expect(
        await adapter.findOne("ssoDomain", [{ field: "id", op: "eq", value: "d16" }]),
      ).toMatchObject({
        domain: "example.com",
        connectionId: "c16",
        setupLinkId: null,
      });
      expect(
        await adapter.findOne("scimToken", [{ field: "id", op: "eq", value: "t16" }]),
      ).toMatchObject({
        tokenHash: "h-t16",
        scopes: ["users"],
        pending: false,
        setupLinkId: null,
      });
      // A writer of version 16 after the migration names no new column: the defaults fill it.
      await connection("c16b");
      expect(
        await adapter.findOne("ssoConnection", [{ field: "id", op: "eq", value: "c16b" }]),
      ).toMatchObject({
        draft: false,
        version: 1,
        setupLinkId: null,
      });
      // The three setup tables exist with their keys.
      const [keys] = await d.pool.query<RowDataPacket[]>(
        "SELECT DISTINCT TABLE_NAME AS t, INDEX_NAME AS i FROM information_schema.statistics WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME IN ('ta_sso_setup_link', 'ta_sso_test_run', 'ta_sso_setup_session')",
      );
      expect(keys.map((r) => `${r.t} ${r.i}`).sort()).toEqual([
        "ta_sso_setup_link PRIMARY",
        // 0006 adds the key of the expiry sweep (plan 13b).
        "ta_sso_setup_link ix_ta_sso_setup_link__expiry_notice_at",
        "ta_sso_setup_link ix_ta_sso_setup_link__organization_id",
        "ta_sso_setup_link ux_ta_sso_setup_link__token_hash",
        "ta_sso_setup_session PRIMARY",
        "ta_sso_setup_session ix_ta_sso_setup_session__link_id",
        "ta_sso_setup_session ux_ta_sso_setup_session__token_hash",
        "ta_sso_test_run PRIMARY",
        "ta_sso_test_run ix_ta_sso_test_run__connection_id",
      ]);
    });

    it("holds the baseline record to its digest", () => {
      // The record 0001_schema_v13 is append-only. On 2026-10-21 its text was
      // schemaDdl(MYSQL). Schema 14 changes schemaDdl, and a compare with it
      // then fails on a record that did not change (plan 12g fix wave, m2).
      // The digest pins the record text alone. The shape suite holds the
      // live tables to the schema.
      const digest = createHash("sha256").update(JSON.stringify(baseline)).digest("hex");
      expect(digest).toBe("1c55f449b21a23f5aa8d489d1877d276c88d504e275929993cedffbe0a94bbd9");
      // Plan 12d appends the file of schema version 14 after it, plan 12i the file of 15,
      // plan 12p the file of 16, plan 13a the file of 17, plan 13b the file of 18, plan 14a the
      // file of 19, plan 16a the file of 20, plan 14b the file of 21, and plan 14c the file of
      // 22.
      expect(MYSQL_MIGRATIONS.map((m) => m.name)).toEqual([
        "0001_schema_v13",
        "0002_schema_v14",
        "0003_schema_v15",
        "0004_schema_v16",
        "0005_schema_v17",
        "0006_schema_v18",
        "0007_schema_v19",
        "0008_schema_v20",
        "0009_schema_v21",
        "0010_schema_v22",
      ]);
    });

    it("holds each shipped record to its digest (ruling 81 l3 of plan 12d)", () => {
      // Each shipped file is append-only, as the baseline is. A later file gets its pin here
      // when it ships, so an edit of a shipped file fails with no compare to schemaDdl.
      const digests = MYSQL_MIGRATIONS.map((m) => [
        m.name,
        createHash("sha256").update(JSON.stringify(m.statements)).digest("hex"),
      ]);
      expect(digests).toEqual([
        ["0001_schema_v13", "1c55f449b21a23f5aa8d489d1877d276c88d504e275929993cedffbe0a94bbd9"],
        ["0002_schema_v14", "35a0f032d884b2ff0f117fa6d4e2b46dbdf76324930afca6e9ba332b8761f03b"],
        // Schema 15 exists only on the plan 12i lane, so its file can still change (ruling 25).
        // Ruling 25 H1 of plan 12i (2026-10-24) added the key on (is_anonymous, created_at)
        // before 0003 left the lane. No database outside the tests ran the old text.
        // Plan 12i Task 18 added the issuer of the logout tables on 2026-10-25.
        ["0003_schema_v15", "d08a803c1d282c2f512b9f0acc857baca8e63ea382d22a2460a1f61d8b48a59e"],
        // Plan 12p Task 1 (2026-11-04): the proof mark of the session and its fill.
        ["0004_schema_v16", "56442d040411910b0b8da831efa1508c2a04fea5b002726e6145ccf9a98a71da"],
        // Plan 13a Task 1 (2026-11-23): the setup tables and the draft columns.
        ["0005_schema_v17", "3a2c5e3c1f0a92a98730757db31d0525c2a5b81175c9ca2b07d6e21cf7faec36"],
        // Plan 13b Task 1 (2026-11-23): the audit organization and the expiry columns. Final
        // review M3 (2026-11-24) split each column and its key into two steps before 0006 left
        // the plan branch. No database outside the tests ran the old text.
        ["0006_schema_v18", "b33605e324dafa9de464c6640a91181f5e0bf5bab94858cc7cc05069e6cec47b"],
        // Plan 14a Task 1 (2026-11-27): the agent grants and the grant id of a refresh row. Task
        // 1b (ruling T10-R2, 2026-11-27) added the key on root_client_id before 0007 left the
        // plan branch. Task 1c (ruling T15-R4, 2026-11-28) put the key on user_id,
        // root_client_id, depth, and expires_at in place of the key on user_id and
        // root_client_id, and added the key on user_id and id (ruling T11-R2). Task 1d (ruling
        // T17-R1, 2026-11-28) added the column delegate_at of ta_oauth_consent as step 4. Task 1e
        // (ruling F-R4, 2026-11-28) put the key on client_id and user_id in place of the key on
        // client_id. No runner records the text of a migration, only its name and step. So a database that ran
        // an old text of a version 19 file skips each change: it has the old keys and no
        // delegate_at. `authtempo check --schema` reports each key and column that differs. Such
        // a database exists only where this branch ran before the change, and it needs a reset.
        ["0007_schema_v19", "cd264318597888ea5c28e8ecf38b52a84a9c9c6076c04272484895435913537d"],
        // Plan 16a Task 1 (2026-12-03): the client label of a session.
        ["0008_schema_v20", "17faa5eb2b9101ade67529ccdc4108d8dfabe565a57f7aefa5d7e017af19eb8b"],
        // Plan 14b Task 2 (2026-12-09): the receipts, the canaries, and the taint of a grant.
        ["0009_schema_v21", "6bdffbb6c9703bf0aab8171e92dec0e3516892b8af734fb093d04471b7912a92"],
        // Plan 14c Task 1 (2026-12-10): the approvals and the owed signal of a trip.
        ["0010_schema_v22", "5cb51a2516d4263c06472c5fec7363bbee0bd443b59a730a594b2b159e7791f9"],
      ]);
    });
  });
}

import { randomBytes } from "node:crypto";
import { applyPostgresMigrations } from "@authtempo/adapter-postgres";
import postgres, { type Sql } from "postgres";

// The test side of a sample on Postgres. No page includes this file.

/** The address of a test server: `node scripts/test-servers.mjs up` writes it, and `pnpm test` passes it. */
function serverUrl(name: string): string {
  const url = process.env[name];
  if (url === undefined || url === "")
    throw new Error(
      `${name} is not set. Run: node scripts/test-servers.mjs up (pnpm test runs it for you)`,
    );
  return url;
}

/**
 * A new schema on the test Postgres of this worktree, with the migrations
 * that `authtempo migrate --target postgres` applies, and a client on it. The
 * schema keeps the tables of one test file apart from each other test.
 * `drop` deletes the schema and ends the client.
 */
export async function freshPostgres(): Promise<{ sql: Sql; drop(): Promise<void> }> {
  const url = serverUrl("TEMPO_AUTH_PG_URL");
  const name = `site_${randomBytes(6).toString("hex")}`;
  const admin = postgres(url, { max: 1, onnotice: () => {} });
  try {
    await admin.unsafe(`CREATE SCHEMA ${name}`);
  } finally {
    await admin.end({ timeout: 5 });
  }
  const sql = postgres(url, { max: 4, onnotice: () => {}, connection: { search_path: name } });
  const drop = async () => {
    await sql.unsafe(`DROP SCHEMA IF EXISTS ${name} CASCADE`);
    await sql.end({ timeout: 5 });
  };
  try {
    await applyPostgresMigrations(sql);
  } catch (e) {
    await drop();
    throw e;
  }
  return { sql, drop };
}

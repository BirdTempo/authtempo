// The test side of a sample on Postgres. The guide "Add authtempo to an
// existing app" shows samples/guides/existing-app-tests.ts, which takes the
// URL of a test database. This file gives that URL in the repo, and no page
// includes it.

/** The address of a test server: `node scripts/test-servers.mjs up` writes it, and `pnpm test` passes it. */
function serverUrl(name: string): string {
  const url = process.env[name];
  if (url === undefined || url === "")
    throw new Error(
      `${name} is not set. Run: node scripts/test-servers.mjs up (pnpm test runs it for you)`,
    );
  return url;
}

/** The test Postgres of this worktree. */
export function testPostgresUrl(): string {
  return serverUrl("TEMPO_AUTH_PG_URL");
}

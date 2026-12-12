import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { isAbsolute } from "node:path";
import { parseJsonc } from "./check-worker-config.ts";
import { SITE_CHECK_ARG } from "./lib/guard.ts";
import { SITE } from "./lib/paths.ts";
import { type CheckReport, requireCounts } from "./lib/report.ts";

/** The folder of the config of the site check: git ignores it, and no deploy reads it. */
const CHECK_DIR = `${SITE}node_modules/.cache/check-deploy/`;

/**
 * The config of the dry run of the site check (ruling G6 of the final review
 * of plan 2026-12-12-site-analytics). It is apps/site/wrangler.jsonc with one
 * change of meaning: its build command passes SITE_CHECK_ARG to the guard, so
 * the container gate of the guard skips, and a check never calls the network.
 * `main` and `assets.directory` become absolute, because wrangler reads them
 * from the folder of the config file. The guard still holds the real
 * apps/site/wrangler.jsonc (check-worker-config reads that file). A
 * `wrangler deploy` with the repository config cannot pass the argument.
 */
export function siteCheckConfig(config: Record<string, unknown>): Record<string, unknown> {
  const { $schema: _schema, ...rest } = config;
  const assets = (rest.assets ?? {}) as Record<string, unknown>;
  const absolute = (path: unknown) =>
    typeof path === "string" && !isAbsolute(path) ? `${SITE}${path.replace(/^\.\//, "")}` : path;
  return {
    ...rest,
    ...(rest.main === undefined ? {} : { main: absolute(rest.main) }),
    assets: { ...assets, directory: absolute(assets.directory) },
    build: {
      command: `node scripts/guard-deploy.ts ${SITE_CHECK_ARG}`,
      cwd: SITE.replace(/\/$/, ""),
    },
  };
}

/**
 * Runs `wrangler deploy --dry-run` with the config of the site check. It
 * uploads nothing. The hidden banner skips wrangler's npm update check: its
 * socket can hold the child (seen 2026-10-18).
 */
export function wranglerDryRun(): { status: number | null; output: string } {
  const config = parseJsonc(readFileSync(`${SITE}wrangler.jsonc`, "utf8")) as Record<
    string,
    unknown
  >;
  mkdirSync(CHECK_DIR, { recursive: true });
  const path = `${CHECK_DIR}wrangler.json`;
  writeFileSync(path, `${JSON.stringify(siteCheckConfig(config), null, 2)}\n`);
  const run = spawnSync("pnpm", ["exec", "wrangler", "deploy", "--dry-run", "--config", path], {
    cwd: SITE,
    encoding: "utf8",
    env: {
      ...process.env,
      WRANGLER_SEND_METRICS: "false",
      WRANGLER_HIDE_BANNER: "true",
      NO_COLOR: "1",
    },
  });
  return { status: run.status, output: `${run.stdout ?? ""}${run.stderr ?? ""}`.trim() };
}

/** The config test of the Worker: the dry run must exit 0. */
export function checkDeploy(run: () => { status: number | null; output: string }): CheckReport {
  const result = run();
  const r: CheckReport = { name: "check-deploy", counts: { runs: 1 }, failures: [] };
  if (result.status !== 0)
    r.failures.push(`wrangler deploy --dry-run exited ${result.status}: ${result.output}`);
  return requireCounts(r, ["runs"]);
}

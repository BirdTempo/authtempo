import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { isAbsolute } from "node:path";
import { parseJsonc } from "./check-worker-config.ts";
import { SITE_CHECK_ARG } from "./lib/guard.ts";
import { SITE } from "./lib/paths.ts";
import { type CheckReport, requireCounts } from "./lib/report.ts";

/** The cache folder of the site: git ignores it, and no deploy reads it. */
const CACHE = `${SITE}node_modules/.cache/`;

/**
 * The Worker name of the config of the site check (third review I-1). It says
 * what the file is, and it is not the name of the site Worker, so a deploy of
 * that file by mistake makes a new Worker and touches no page of the site.
 */
export const SITE_CHECK_WORKER = "authtempo-site-check-not-a-deploy";

/**
 * The config of the dry run of the site check (ruling G6 of the final review
 * of plan 2026-12-12-site-analytics). It is apps/site/wrangler.jsonc with these
 * changes:
 * - its build command passes SITE_CHECK_ARG to the guard, so the container
 *   gate skips, and a check never calls the network;
 * - its name is SITE_CHECK_WORKER, it has no route, and workers_dev and
 *   preview_urls are false, so a deploy of this file reaches no address of the
 *   site (third review I-1);
 * - `main` and `assets.directory` are absolute, because wrangler reads them
 *   from the folder of the config file.
 * The guard still holds the real apps/site/wrangler.jsonc (check-worker-config
 * reads that file). A `wrangler deploy` with that config cannot pass the argument.
 */
export function siteCheckConfig(config: Record<string, unknown>): Record<string, unknown> {
  const { $schema: _schema, routes: _routes, route: _route, ...rest } = config;
  const assets = (rest.assets ?? {}) as Record<string, unknown>;
  const absolute = (path: unknown) =>
    typeof path === "string" && !isAbsolute(path) ? `${SITE}${path.replace(/^\.\//, "")}` : path;
  return {
    ...rest,
    name: SITE_CHECK_WORKER,
    workers_dev: false,
    preview_urls: false,
    ...(rest.main === undefined ? {} : { main: absolute(rest.main) }),
    assets: { ...assets, directory: absolute(assets.directory) },
    build: {
      command: `node scripts/guard-deploy.ts ${SITE_CHECK_ARG}`,
      cwd: SITE.replace(/\/$/, ""),
    },
  };
}

/** One run of wrangler with these arguments: the exit status and the output. */
export type WranglerRunner = (args: readonly string[]) => {
  status: number | null;
  stdout: string;
  stderr: string;
};

/**
 * Runs wrangler from apps/site. The hidden banner skips wrangler's npm update
 * check: its socket can hold the child (seen 2026-10-18).
 */
const spawnWrangler: WranglerRunner = (args) => {
  const run = spawnSync("pnpm", ["exec", "wrangler", ...args], {
    cwd: SITE,
    encoding: "utf8",
    env: {
      ...process.env,
      WRANGLER_SEND_METRICS: "false",
      WRANGLER_HIDE_BANNER: "true",
      NO_COLOR: "1",
    },
  });
  return { status: run.status, stdout: run.stdout ?? "", stderr: run.stderr ?? "" };
};

/** The signals that end a run of the site check, and that the cleanup catches. */
const SIGNALS: readonly NodeJS.Signals[] = ["SIGINT", "SIGTERM", "SIGHUP"];

/**
 * Runs `wrangler deploy --dry-run` with the config of the site check. It
 * uploads nothing. The config lives in a new folder of the cache for this one
 * run, and the folder is deleted in `finally`: after a pass, a failure, and a
 * throw. A caught signal deletes it too, then ends the process with that
 * signal. So no config with the argument stays on disk (third review I-1).
 */
export function wranglerDryRun(run: WranglerRunner = spawnWrangler): {
  status: number | null;
  output: string;
} {
  const config = parseJsonc(readFileSync(`${SITE}wrangler.jsonc`, "utf8")) as Record<
    string,
    unknown
  >;
  mkdirSync(CACHE, { recursive: true });
  const dir = mkdtempSync(`${CACHE}check-deploy-`);
  const remove = () => rmSync(dir, { recursive: true, force: true });
  const onSignal = (signal: NodeJS.Signals) => {
    remove();
    for (const s of SIGNALS) process.removeListener(s, onSignal);
    process.kill(process.pid, signal);
  };
  for (const s of SIGNALS) process.on(s, onSignal);
  try {
    const path = `${dir}/wrangler.json`;
    writeFileSync(path, `${JSON.stringify(siteCheckConfig(config), null, 2)}\n`);
    const result = run(["deploy", "--dry-run", "--config", path]);
    return { status: result.status, output: `${result.stdout}${result.stderr}`.trim() };
  } finally {
    remove();
    for (const s of SIGNALS) process.removeListener(s, onSignal);
  }
}

/** The config test of the Worker: the dry run must exit 0. */
export function checkDeploy(run: () => { status: number | null; output: string }): CheckReport {
  const result = run();
  const r: CheckReport = { name: "check-deploy", counts: { runs: 1 }, failures: [] };
  if (result.status !== 0)
    r.failures.push(`wrangler deploy --dry-run exited ${result.status}: ${result.output}`);
  return requireCounts(r, ["runs"]);
}

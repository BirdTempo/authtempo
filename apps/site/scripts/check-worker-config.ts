// The config of the site Worker (plan 2026-12-12-site-analytics, Task 4). The
// deploy guard runs this check on wrangler.jsonc before each deploy and each
// dry run. It holds the promises that the config keeps:
// - The Worker runs first only for the count patterns of the data file. Each
//   other request is a static asset request, which is free and runs no script
//   (fact P10). `run_worker_first: true` would run and bill each page.
// - No secret is in vars. GA_API_SECRET is a Worker secret that the owner sets
//   with `wrangler secret put`. A value in vars is in the repo and in each log of
//   a deploy. A failure names the key, never the value.
// - No second public address: workers_dev and preview_urls stay false.
// - No log and no tail, by any of the keys that turn one on (review M1).
// - No named environment and no define block (review M2): the rules read the
//   top level only, and a define value goes into the bundle.
// - No Node.js API in the runtime of the Worker: the two flags turn it off. A
//   node: import still bundles with a warning, so the import test of
//   test/check-worker-config.test.ts is the control of the imports.
//
// The check accepts two forms (review I1). The count form has the four keys
// main, assets.binding, assets.run_worker_first, and vars. The static form has
// none of the four: the site is static files again, and the count stops. A
// config with some of the four keys fails with one line that names them.
//
// wrangler reads wrangler.jsonc with comments and trailing commas. The parser
// of packages/cli reads the same form (review M5), so the guard and wrangler
// agree. It imports no package, so the guard runs before any install.
import { type CheckReport, requireCounts } from "./lib/report.ts";

export { parseJsonc } from "../../../packages/cli/src/jsonc.ts";

/** The entry of the Worker. */
export const WORKER_MAIN = "worker/index.ts";
/** The one key of vars. */
const ID_KEY = "GA_MEASUREMENT_ID";
/** The flags that turn the Node.js compatibility off (as packages/mcp/wrangler.jsonc does). */
const NO_NODE_FLAGS = ["no_nodejs_compat", "no_nodejs_compat_v2"];
/** A key of vars that names a secret. */
const SECRET_KEY = /SECRET|TOKEN|PASSWORD|PRIVATE|CREDENTIAL|(^|_)(API_)?KEY$/i;

/**
 * The reason of each no-log rule. A log line, a trace, or a tail event of the
 * Worker holds the URL and the time of a request, and can hold its headers.
 */
const LOG_REASON = "a log line could keep a path with a time, the IP, and the user-agent";

/** The keys of the count form, as a failure names them. */
const FORM_KEYS = ["main", "assets.binding", "assets.run_worker_first", "vars"] as const;

/**
 * True when a pattern of run_worker_first matches a URL path. Fact P9
 * (developers.cloudflare.com/workers/static-assets/binding/, read 2026-12-12):
 * each `*` matches at any depth. Miniflare 5.20261006.0 makes each `*` the
 * pattern `.*` between `^` and `$`. The list of this site has no `!` pattern.
 */
export function matchesPattern(pattern: string, pathname: string): boolean {
  const body = pattern
    .split("*")
    .map((part) => part.replace(/[.+?^${}()|[\]\\]/g, "\\$&"))
    .join(".*");
  return new RegExp(`^${body}$`).test(pathname);
}

const isObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

/** Each key of the count form that the config has, in the order of FORM_KEYS. */
function formKeys(config: unknown): string[] {
  const c = isObject(config) ? config : {};
  const assets = isObject(c.assets) ? c.assets : {};
  const value: Record<(typeof FORM_KEYS)[number], unknown> = {
    main: c.main,
    "assets.binding": assets.binding,
    "assets.run_worker_first": assets.run_worker_first,
    vars: c.vars,
  };
  return FORM_KEYS.filter((k) => value[k] !== undefined);
}

/** True when the config has no Worker script: none of the four keys of the count form. */
export function isStaticForm(config: unknown): boolean {
  return formKeys(config).length === 0;
}

/** The rules of both forms: no second address, no log or tail, no env, no define. */
function commonRules(c: Record<string, unknown>, failures: string[]): void {
  for (const key of ["workers_dev", "preview_urls"])
    if (c[key] !== false)
      failures.push(
        `${key} is ${String(c[key])}; it must be false, or a deploy publishes a second address`,
      );
  if (c.env !== undefined)
    failures.push(
      "env is set; the site has one environment, and the rules of this check read the top level only",
    );
  if (isObject(c.define) ? Object.keys(c.define).length > 0 : c.define !== undefined)
    failures.push(
      "define is set; a define value goes into the bundle, where no rule of vars reads it",
    );
  // Each key that turns on a log, a trace, or a tail of the Worker (wrangler
  // 4.148.0 config schema: observability, tail_consumers,
  // streaming_tail_consumers, logpush). A sub-key that is true fails also
  // under `enabled: false`, so no reading of the precedence is needed.
  const o = isObject(c.observability) ? c.observability : {};
  const logs = isObject(o.logs) ? o.logs : {};
  const traces = isObject(o.traces) ? o.traces : {};
  if (o.enabled !== false)
    failures.push(`observability.enabled is ${String(o.enabled)}; it must be false: ${LOG_REASON}`);
  if (logs.enabled === true) failures.push(`observability.logs.enabled is true; ${LOG_REASON}`);
  if (logs.invocation_logs === true)
    failures.push(`observability.logs.invocation_logs is true; ${LOG_REASON}`);
  if (traces.enabled === true) failures.push(`observability.traces.enabled is true; ${LOG_REASON}`);
  for (const key of ["tail_consumers", "streaming_tail_consumers"]) {
    const list = c[key];
    if (list !== undefined && !(Array.isArray(list) && list.length === 0))
      failures.push(`${key} is set; a tail Worker gets each request and its logs: ${LOG_REASON}`);
  }
  if (c.logpush === true)
    failures.push(
      `logpush is true; Logpush sends a record of each request to a store: ${LOG_REASON}`,
    );
}

/** The config check. `patterns` and `id` come from src/data/site-analytics.ts. */
export function checkWorkerConfig(
  config: unknown,
  patterns: readonly string[],
  id: string,
): CheckReport {
  const r: CheckReport = {
    name: "check-worker-config",
    counts: { patterns: patterns.length },
    failures: [],
  };
  const c = isObject(config) ? config : {};
  commonRules(c, r.failures);
  const has = formKeys(c);
  if (has.length === 0) {
    // The static form: each file is a free static asset, and no script runs.
    r.counts = { static: 1 };
    return r;
  }
  if (has.length < FORM_KEYS.length) {
    const lacks = FORM_KEYS.filter((k) => !has.includes(k));
    r.failures.push(
      `the config is half of each form: it has ${has.join(", ")} and lacks ${lacks.join(", ")}; keep all four keys for the count, or remove all four to serve static files`,
    );
    return r;
  }

  if (c.main !== WORKER_MAIN)
    r.failures.push(`main is ${JSON.stringify(c.main)}; it must be "${WORKER_MAIN}"`);
  const flags = Array.isArray(c.compatibility_flags) ? c.compatibility_flags : [];
  for (const flag of NO_NODE_FLAGS)
    if (!flags.includes(flag))
      r.failures.push(
        `compatibility_flags lacks ${flag}; the Worker uses Web APIs only, and the flag keeps the Node.js APIs out of its runtime`,
      );

  const assets = isObject(c.assets) ? c.assets : {};
  if (assets.binding !== "ASSETS")
    r.failures.push(
      `assets.binding is ${String(assets.binding)}; the Worker reads each file through the binding ASSETS`,
    );
  const first = assets.run_worker_first;
  if (first === true)
    r.failures.push(
      `assets.run_worker_first is true, so each request runs the Worker and is billed; it must list only the ${patterns.length} count patterns: ${patterns.join(", ")}`,
    );
  else if (
    !Array.isArray(first) ||
    first.length !== patterns.length ||
    first.some((p, i) => p !== patterns[i])
  )
    r.failures.push(
      `assets.run_worker_first is ${JSON.stringify(first)}; it must be the ${patterns.length} count patterns of src/data/site-analytics.ts: ${patterns.join(", ")}`,
    );

  const vars = isObject(c.vars) ? c.vars : {};
  // The value is never in a failure: a wrong value can be a secret.
  if (vars[ID_KEY] !== id)
    r.failures.push(`vars.${ID_KEY} is not the MEASUREMENT_ID of src/data/site-analytics.ts`);
  for (const key of Object.keys(vars)) {
    if (key === ID_KEY) continue;
    r.failures.push(
      SECRET_KEY.test(key)
        ? `vars holds ${key}; a secret is set with wrangler secret put`
        : `vars holds ${key}; it holds only ${ID_KEY}`,
    );
  }
  return requireCounts(r, ["patterns"]);
}

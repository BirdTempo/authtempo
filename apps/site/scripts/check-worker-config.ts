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
// - No log: a log of the Worker would hold the IP and the user-agent.
// - No Node.js API in the runtime of the Worker: the two flags turn it off. A
//   node: import still bundles with a warning, so the import test of
//   test/check-worker-config.test.ts is the control of the imports.
import { type CheckReport, requireCounts } from "./lib/report.ts";

/** The entry of the Worker. */
export const WORKER_MAIN = "worker/index.ts";
/** The one key of vars. */
const ID_KEY = "GA_MEASUREMENT_ID";
/** The flags that turn the Node.js compatibility off (as packages/mcp/wrangler.jsonc does). */
const NO_NODE_FLAGS = ["no_nodejs_compat", "no_nodejs_compat_v2"];
/** A key of vars that names a secret. */
const SECRET_KEY = /SECRET|TOKEN|PASSWORD|PRIVATE|CREDENTIAL|(^|_)(API_)?KEY$/i;

/**
 * The value of a JSONC text: JSON with line and block comments. A comment mark
 * inside a string stays. It throws on a text that is not JSON after that.
 */
export function parseJsonc(text: string): unknown {
  let out = "";
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '"') {
      // Copy the string whole, with each escape.
      let j = i + 1;
      while (j < text.length && text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
      out += text.slice(i, j + 1);
      i = j;
    } else if (c === "/" && text[i + 1] === "/") {
      while (i < text.length && text[i] !== "\n") i++;
      out += "\n";
    } else if (c === "/" && text[i + 1] === "*") {
      const end = text.indexOf("*/", i + 2);
      i = end < 0 ? text.length : end + 1;
    } else out += c;
  }
  return JSON.parse(out) as unknown;
}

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
  if (c.main !== WORKER_MAIN)
    r.failures.push(`main is ${JSON.stringify(c.main)}; it must be "${WORKER_MAIN}"`);
  for (const key of ["workers_dev", "preview_urls"])
    if (c[key] !== false)
      r.failures.push(
        `${key} is ${String(c[key])}; it must be false, or a deploy publishes a second address`,
      );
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

  const observability = isObject(c.observability) ? c.observability.enabled : undefined;
  if (observability !== false)
    r.failures.push(
      `observability.enabled is ${String(observability)}; it must be false: a log would hold the IP and the user-agent`,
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

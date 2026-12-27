// The local demo (final review M1 of plan 11b). wrangler dev listens on one
// port over local https, and DEMO_ORIGIN names the same origin. So core
// trusts the origin of each page, and each mail link and provider URL leads
// back to this run. With the planned host as DEMO_ORIGIN, core refuses each
// call of a page with 403 origin_not_trusted.
// The port is DEMO_DEV_PORT of src/facts.ts, or DEMO_PORT when it is set.
// Each other argument goes to wrangler, as `--persist-to <dir>` for a new store.
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { fileURLToPath, pathToFileURL } from "node:url";
import { DEMO_DEV_PORT, demoDevOrigin } from "../src/facts.ts";

/**
 * The arguments of `wrangler` for a local run on `port`. The deployed Worker
 * reads DEMO_HASH_KEY from its secret, and it answers 503 without one. A local
 * run gets `hashKey`, a new random value each run, so no key file is necessary.
 * A cookie of an earlier run then names no sandbox, and the page makes a new one.
 */
export function devArgs(port, hashKey) {
  return [
    "dev",
    "--port",
    String(port),
    "--local-protocol",
    "https",
    // Without it, wrangler takes the host of "routes" in wrangler.jsonc and
    // rewrites the URL and the Origin of each request to demo.authtempo.com.
    "--local-upstream",
    `localhost:${port}`,
    "--var",
    `DEMO_ORIGIN:${demoDevOrigin(port)}`,
    "--var",
    `DEMO_HASH_KEY:${hashKey}`,
  ];
}

/** The port of a run: DEMO_PORT when it is set, else DEMO_DEV_PORT. */
export function devPort(env) {
  const port = Number(env.DEMO_PORT ?? DEMO_DEV_PORT);
  if (!Number.isInteger(port) || port < 1 || port > 65535)
    throw new Error(`dev: DEMO_PORT must be a port number, not "${env.DEMO_PORT}"`);
  return port;
}

const PKG = fileURLToPath(new URL("..", import.meta.url));

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const port = devPort(process.env);
  console.log(`dev: open ${demoDevOrigin(port)}/ and accept the local certificate of wrangler`);
  // The four keys of each wrangler spawn (ruling 40 of plan 11e).
  const args = devArgs(port, randomBytes(32).toString("hex"));
  const child = spawn("pnpm", ["exec", "wrangler", ...args, ...process.argv.slice(2)], {
    cwd: PKG,
    stdio: "inherit",
    env: {
      ...process.env,
      CI: "1",
      WRANGLER_SEND_METRICS: "false",
      NO_COLOR: "1",
      WRANGLER_HIDE_BANNER: "true",
    },
  });
  for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, () => child.kill(signal));
  child.on("exit", (code) => process.exit(code ?? 1));
}

// The bundle check of the example Worker with Node.js compatibility off (plan 9b).
//
// The vitest pool turns Node.js modules on for its own runner whatever the
// flags say (@cloudflare/vitest-plugin 1.4.0, dist/pool/index.mjs, read
// 2026-10-11), so the end-to-end tests cannot show that this Worker runs
// without them. wrangler's bundler can: with no_nodejs_compat it refuses a
// bare `crypto` import and warns on `node:crypto` ("is built into node").
// This script bundles the Worker and fails on either, and on any `node:`
// import left in the bundle.
import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

// The second argument names the bundle file. Wrangler names it after "main":
// src/index.ts gives index.js, the default; packages/mcp has src/worker.ts.
const ENTRY = process.argv[3] ?? "index.js";
// The third argument, when given, is a text that the bundle must hold: the
// proof that the module under check is in the bundle that this script scans
// (plan q2 Task 3, review M4: a Worker that does not import an entry proves
// nothing about it).
const HOLDS = process.argv[4];

const out = mkdtempSync(join(tmpdir(), "authtempo-bundle-"));
try {
  const run = spawnSync("pnpm", ["exec", "wrangler", "deploy", "--dry-run", "--outdir", out], {
    encoding: "utf8",
    // Pin the directory: wrangler reads wrangler.jsonc from here. The first
    // argument names another Worker's directory (plan 11a: examples/worker-d1).
    cwd: process.argv[2] ? resolve(process.argv[2]) : fileURLToPath(new URL("..", import.meta.url)),
    // The hidden banner skips wrangler's npm update check: its socket can hold the child (seen 2026-10-18).
    env: {
      ...process.env,
      WRANGLER_SEND_METRICS: "false",
      WRANGLER_HIDE_BANNER: "true",
      NO_COLOR: "1",
    },
  });
  const log = `${run.stdout}\n${run.stderr}`;
  const failures = [];
  if (run.status !== 0) failures.push(`wrangler exited ${run.status}`);
  if (/is built into node/.test(log))
    failures.push("wrangler warned that a module is built into node");
  // Count what was scanned: a bundle in another file name or folder must not pass unseen.
  const files = readdirSync(out).filter((n) => /\.m?js$/.test(n));
  if (!files.includes(ENTRY)) failures.push(`${ENTRY} is not in the output; scanned 0 entry files`);
  let held = HOLDS === undefined;
  for (const f of files) {
    const text = readFileSync(join(out, f), "utf8");
    if (HOLDS !== undefined && text.includes(HOLDS)) held = true;
    // from "node:x", import "node:x", import("node:x"), require("node:x")
    if (/(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)["']node:/.test(text))
      failures.push(`${f} imports a node: module`);
  }
  if (!held) failures.push(`no bundle file holds the text ${JSON.stringify(HOLDS)}`);
  if (failures.length > 0) {
    console.error(log);
    console.error(`bundle-no-node: FAIL: ${failures.join("; ")}`);
    process.exit(1);
  }
  console.log(
    `bundle-no-node: PASS, ${files.length} bundle file(s) scanned, the Worker bundles with no_nodejs_compat and imports no node: module${HOLDS === undefined ? "" : ", and the bundle holds the text of the module under check"}`,
  );
} finally {
  rmSync(out, { recursive: true, force: true });
}

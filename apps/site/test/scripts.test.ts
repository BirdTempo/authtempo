import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { SITE } from "../scripts/lib/paths.ts";

// Astro telemetry reads its switch from the environment only, so each script
// sets it before astro (astro.config.mjs has the reason).
const PREFIX = "ASTRO_TELEMETRY_DISABLED=1 ";
// wrangler sends usage metrics unless the environment turns them off; the
// smoke run and the dry run set the same variable in their spawn.
const WRANGLER_PREFIX = "WRANGLER_SEND_METRICS=false ";
const pkg = JSON.parse(readFileSync(`${SITE}package.json`, "utf8")) as {
  scripts: Record<string, string>;
};

/** Each simple command of each script that runs the tool, with its script name. */
function commandsOf(tool: string): { name: string; part: string }[] {
  const runs = new RegExp(`(^|\\s)${tool}(\\s|$)`);
  return Object.entries(pkg.scripts).flatMap(([name, script]) =>
    script
      .split(/&&|\|\||;|\{|\}/)
      .map((part) => part.trim())
      .filter((part) => runs.test(part))
      .map((part) => ({ name, part })),
  );
}

function expectPrefix(tool: string, prefix: string): void {
  const commands = commandsOf(tool);
  expect(commands.length).toBeGreaterThan(0);
  for (const { name, part } of commands)
    expect({ name, part, prefixed: part.startsWith(prefix) }).toEqual({
      name,
      part,
      prefixed: true,
    });
}

describe("the package scripts (plan 11a)", () => {
  it("turn off Astro telemetry before each astro command", () => {
    expectPrefix("astro", PREFIX);
  });

  it("turn off wrangler metrics before each wrangler command", () => {
    expectPrefix("wrangler", WRANGLER_PREFIX);
  });

  // The test script runs vitest after a failed check, so a unit-test failure
  // never hides behind a check failure, and it fails when either one fails.
  // The pool tests of the Worker run last (plan 2026-12-12-site-analytics,
  // Task 4), also after a failed stage, and a failed pool run fails the script.
  it("runs vitest and the pool tests after a failed check, and fails when one fails", () => {
    // The test pins the order of plan 11e Task 3. build-agent runs right after
    // astro build and before any check, because the checks read its output.
    // write-headers runs next (plan 11b Task 3), because check-csp reads dist/_headers.
    // build-feed runs after it (plan 11b Task 7), because check-feed reads dist/feed.xml.
    // --force: see the test "builds with --force" below.
    const build = `${PREFIX}astro build --force && node scripts/build-agent.ts && node scripts/write-headers.ts && node scripts/build-feed.ts && `;
    const script = pkg.scripts.test ?? "";
    expect(script.startsWith(build)).toBe(true);
    const rest = script.slice(build.length);
    expect(rest).toContain("node scripts/check.ts");
    const pool = "vitest run -c vitest.pool.config.ts";
    expect(rest).toContain(pool);
    expect(rest.replace(pool, "")).toContain("vitest run");
    const run = (check: number, vitest: number, workers: number) => {
      const stubbed = rest
        .replace("node scripts/check.ts", `(echo check; exit ${check})`)
        .replace(pool, `(echo pool; exit ${workers})`)
        .replace("vitest run", `(echo vitest; exit ${vitest})`);
      const r = spawnSync("sh", ["-c", stubbed], { encoding: "utf8" });
      return { out: r.stdout.trim().split("\n"), failed: r.status !== 0 };
    };
    const all = ["check", "vitest", "pool"];
    expect(run(1, 0, 0)).toEqual({ out: all, failed: true });
    expect(run(0, 1, 0)).toEqual({ out: all, failed: true });
    expect(run(0, 0, 1)).toEqual({ out: all, failed: true });
    expect(run(0, 0, 0)).toEqual({ out: all, failed: false });
  });

  // Plan 11b1 ruling 22. Astro keeps the rendered body of each .md page in
  // node_modules/.astro/data-store.json and does not clear it when an
  // integration option changes. On 2026-10-19 the new Expressive Code options
  // left 10 .md pages with a link to a stylesheet that the build no longer
  // writes. turbo --force does not clear that file; astro build --force does.
  // A cache is a speed tool, never evidence. So each script whose build feeds a
  // check uses --force: build, test, and preview:smoke. The mcp index copy and
  // the mcp tests read the dist of build. preview feeds no check, but a stale
  // store gives a reader 10 pages with no code stylesheet, so it uses --force too.
  // dev builds nothing.
  it("builds with --force in each script that runs astro build", () => {
    for (const name of ["build", "test", "preview:smoke", "preview"])
      expect({
        name,
        forced: (pkg.scripts[name] ?? "").startsWith(`${PREFIX}astro build --force && `),
      }).toEqual({
        name,
        forced: true,
      });
  });

  // Plan 11b Task 3. The CSP of dist/_headers holds the hash of each inline
  // script of the build. So each script that builds writes the headers right
  // after build-agent, or wrangler serves dist/_headers.template and no CSP.
  it("writes the headers right after build-agent in each script that builds", () => {
    const chain = `${PREFIX}astro build --force && node scripts/build-agent.ts && node scripts/write-headers.ts`;
    for (const name of ["build", "test", "preview:smoke", "preview"]) {
      const script = pkg.scripts[name] ?? "";
      expect({ name, written: script === chain || script.startsWith(`${chain} && `) }).toEqual({
        name,
        written: true,
      });
    }
  });

  // Plan 11b Task 7. The feed is a file of dist that no Astro page writes. So
  // each script that builds writes it right after the headers, or wrangler
  // serves a site with no /feed.xml and the footer link fails.
  it("writes the feed right after the headers in each script that builds", () => {
    const chain = `${PREFIX}astro build --force && node scripts/build-agent.ts && node scripts/write-headers.ts && node scripts/build-feed.ts`;
    for (const name of ["build", "test", "preview:smoke", "preview"]) {
      const script = pkg.scripts[name] ?? "";
      expect({ name, fed: script === chain || script.startsWith(`${chain} && `) }).toEqual({
        name,
        fed: true,
      });
    }
  });
});

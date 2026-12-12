import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { parseJsonc } from "../scripts/check-worker-config.ts";
import { distMissing, guardHint, guardReports, readConfig } from "../scripts/lib/guard.ts";
import { REPO, SITE } from "../scripts/lib/paths.ts";
import type { CheckReport } from "../scripts/lib/report.ts";

// Ruling 14 of the plan 11b lane: wrangler runs the build command before each
// deploy and dry run. The guard fails a dist without the written headers, so
// `astro build` then `wrangler deploy` cannot ship a site with no CSP.
describe("the deploy guard", () => {
  it("is the build command of wrangler.jsonc", () => {
    const config = readFileSync(`${SITE}wrangler.jsonc`, "utf8");
    const commands = [...config.matchAll(/^\s*"build":\s*\{\s*"command":\s*"([^"]*)"\s*\}/gm)].map(
      (m) => m[1],
    );
    expect(commands).toEqual(["node scripts/guard-deploy.ts"]);
  });

  // Review of Task 7, Low 3: build-feed.ts can fail after write-headers.ts.
  // That dist has the headers and no feed, and the guard must stop its deploy.
  // Plan 2026-12-12-site-analytics, Task 4: the guard also holds the Worker
  // config and the manifest of the counted files (ruling G3).
  it("runs check-csp, check-feed, and the two Worker checks, and fails a dist with no feed", () => {
    const reports = guardReports({
      pages: new Map(),
      headers: null,
      files: new Set(),
      feed: {
        feed: null,
        versions: [{ pkg: "@authtempo/core", version: "0.0.0" }],
        changelogs: [],
        dates: {},
        start: "2026-10-14T00:00:00Z",
      },
      config: parseJsonc(readFileSync(`${SITE}wrangler.jsonc`, "utf8")),
      manifest: null,
      ignore: null,
    });
    expect(reports.map((r) => r.name)).toEqual([
      "check-csp",
      "check-feed",
      "check-worker-config",
      "check-count-manifest",
    ]);
    expect(reports[1]?.failures).toEqual(["dist/feed.xml is missing"]);
    expect(reports[2]?.failures).toEqual([]);
    expect(reports[3]?.failures).toContain("dist/count-manifest.json is missing");
  });

  it("fails a config that runs the Worker for each page", () => {
    const config = parseJsonc(readFileSync(`${SITE}wrangler.jsonc`, "utf8")) as {
      assets: Record<string, unknown>;
    };
    config.assets.run_worker_first = true;
    const reports = guardReports({
      pages: new Map(),
      headers: null,
      files: new Set(),
      feed: { feed: null, versions: [], changelogs: [], dates: {}, start: "2026-10-14T00:00:00Z" },
      config,
      manifest: null,
      ignore: null,
    });
    expect(reports[2]?.failures).toHaveLength(1);
    expect(reports[2]?.failures[0]).toMatch(
      /^assets\.run_worker_first is true, so each request runs the Worker and is billed;/,
    );
  });

  // Review I1: the way back to static files ships. No bundle reads the
  // manifest then, so check-count-manifest holds nothing and says so.
  it("passes the static form, and reads no manifest for it", () => {
    const config = parseJsonc(readFileSync(`${SITE}wrangler.jsonc`, "utf8")) as {
      main?: string;
      vars?: unknown;
      assets: Record<string, unknown>;
    };
    delete config.main;
    delete config.vars;
    delete config.assets.binding;
    delete config.assets.run_worker_first;
    const reports = guardReports({
      pages: new Map(),
      headers: null,
      files: new Set(),
      feed: { feed: null, versions: [], changelogs: [], dates: {}, start: "2026-10-14T00:00:00Z" },
      config,
      manifest: null,
      ignore: null,
    });
    expect(reports[2]).toMatchObject({ failures: [], counts: { static: 1 } });
    expect(reports[3]).toEqual({
      name: "check-count-manifest",
      counts: { static: 1 },
      failures: [],
      exempt: ["the config has no Worker script, so no bundle reads dist/count-manifest.json"],
    });
  });

  // Review M5: a config that is not JSONC gets a FAIL line with the next step, not a stack.
  it("names the file when wrangler.jsonc does not parse", () => {
    expect(readConfig('{ "a": 1, } // ok')).toEqual({ config: { a: 1 }, failure: null });
    const bad = readConfig('{ "a": 1 "b": 2 }');
    expect(bad.config).toBeNull();
    expect(bad.failure).toMatch(
      /^apps\/site\/wrangler\.jsonc is not JSONC \(.+\); fix the file, then deploy again$/,
    );
  });

  // Ruling 16: the hint names the template when the written headers fail.
  it("names the next step: the build, the template, or the feed data", () => {
    const report = (name: string, failures: string[]): CheckReport => ({
      name,
      counts: {},
      failures,
    });
    const ok = report("check-feed", []);
    expect(
      guardHint({
        reports: [report("check-csp", ["dist/_headers is missing"]), ok],
        headers: null,
        feed: "x",
      }),
    ).toBe(
      "run `pnpm --filter @authtempo/site build`; it writes dist/_headers, dist/feed.xml, and dist/count-manifest.json",
    );
    // A manifest of another build asks for the build; a config fault names the config.
    const csp = report("check-csp", []);
    expect(
      guardHint({
        reports: [csp, ok, report("check-count-manifest", ["dist/count-manifest.json is missing"])],
        headers: "h",
        feed: "x",
      }),
    ).toMatch(/^run `pnpm --filter/);
    expect(
      guardHint({
        reports: [csp, ok, report("check-worker-config", ["workers_dev is true; ..."])],
        headers: "h",
        feed: "x",
      }),
    ).toBe("fix apps/site/wrangler.jsonc as check-worker-config names; no build is needed");
    const left = "dist/_headers.template exists; write-headers.ts deletes it after the write";
    expect(
      guardHint({ reports: [report("check-csp", [left]), ok], headers: "h", feed: "x" }),
    ).toMatch(/^run `pnpm --filter/);
    const wrong = "the policy lacks frame-ancestors 'none'";
    expect(
      guardHint({ reports: [report("check-csp", [wrong]), ok], headers: "h", feed: "x" }),
    ).toBe("fix public/_headers.template, then run the build again");
    const feed = report("check-feed", ["the row x of RELEASE_DATES is y"]);
    expect(guardHint({ reports: [report("check-csp", []), feed], headers: "h", feed: "x" })).toBe(
      "fix RELEASE_DATES or the changelog that check-feed names, then run the build again",
    );
    expect(
      guardHint({ reports: [report("check-csp", []), feed], headers: "h", feed: null }),
    ).toMatch(/^run `pnpm --filter/);
  });

  // Final review D of plan 12j, L2: with no dist, the guard stopped with a
  // stack of readdirSync. It now prints one FAIL line that names the build.
  it("prints a FAIL line that names the build when dist is missing", () => {
    expect(distMissing(true)).toBeNull();
    const tmp = realpathSync(mkdtempSync(join(tmpdir(), "authtempo-guard-")));
    try {
      // The guard and each module that it imports, in a tree with no dist.
      // check-count-manifest reads the path rule of worker/count.ts.
      for (const dir of ["scripts", "src/data", "worker"])
        cpSync(`${SITE}${dir}`, join(tmp, "apps/site", dir), { recursive: true });
      // check-worker-config reads wrangler.jsonc with the JSONC parser of the CLI.
      cpSync(`${REPO}packages/cli/src/jsonc.ts`, join(tmp, "packages/cli/src/jsonc.ts"));
      writeFileSync(join(tmp, "pnpm-workspace.yaml"), "packages: []\n");
      const r = spawnSync(process.execPath, [join(tmp, "apps/site/scripts/guard-deploy.ts")], {
        encoding: "utf8",
      });
      expect(r.stderr).toBe(`guard-deploy: FAIL ${distMissing(false)}\n`);
      expect(r.stdout).toBe("");
      expect(r.status).toBe(1);
      expect(distMissing(false)).toMatch(/^apps\/site\/dist does not exist; run `pnpm --filter/);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});

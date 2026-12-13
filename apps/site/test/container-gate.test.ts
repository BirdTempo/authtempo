import { existsSync, readFileSync } from "node:fs";
import { dirname } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { SITE_CHECK_WORKER, siteCheckConfig, wranglerDryRun } from "../scripts/check-deploy.ts";
import { parseJsonc } from "../scripts/check-worker-config.ts";
import { PROBE_LIMIT_MS, probeContainer } from "../scripts/lib/container.ts";
import { walk } from "../scripts/lib/files.ts";
import {
  CONTAINER_FETCH_HINT,
  CONTAINER_HINT,
  containerGate,
  containerGateDecision,
  containerLoadable,
  cspAdmitsTagHost,
  guardHint,
  pageNamesTag,
  SITE_CHECK_ARG,
  SITE_CHECK_HINT,
} from "../scripts/lib/guard.ts";
import { DIST, REPO, SITE } from "../scripts/lib/paths.ts";
import { type CheckReport, summaryLine } from "../scripts/lib/report.ts";
import { MEASUREMENT_ID, TAG_CONTAINER_ID, TAG_SRC } from "../src/data/site-analytics.ts";

// The container gate of the deploy guard (ruling G5 of the final review of
// plan 2026-12-12-site-analytics, finding C1). The page "Analytics on this
// site" states settings of Google Analytics that only the published container
// shows. So the guard reads the container before a deploy and refuses the
// deploy when the probe fails or cannot read it. No test reaches the network:
// each fetch here is a stub that answers with a fixture or a fault.

const fixture = (name: string) => readFileSync(`${SITE}test/fixtures/container/${name}`, "utf8");

/** A stub of fetch: it keeps each URL and gives the answer of `answer`. */
function stubFetch(answer: () => Promise<Response>) {
  const urls: string[] = [];
  const fn = vi.fn(async (input: RequestInfo | URL) => {
    urls.push(String(input));
    return answer();
  }) as unknown as typeof fetch;
  return { fn, urls };
}

const passing = () => stubFetch(async () => new Response(fixture("measurement-allowed.js")));
const failing = () => stubFetch(async () => new Response(fixture("measurement-all.js")));

/** A body that gives `first` and then fails with `error`, as a stall after the headers does. */
function brokenBody(first: string, error: Error): Response {
  return new Response(
    new ReadableStream({
      start(c) {
        c.enqueue(new TextEncoder().encode(first));
        c.error(error);
      },
    }),
  );
}

const report = (name: string, failures: string[] = []): CheckReport => ({
  name,
  counts: {},
  failures,
});
/** The reports of a guard whose four offline checks pass. */
const offline = [report("check-csp"), report("check-feed"), report("check-worker-config")];

describe("probeContainer: one GET of the published container, then probeLines", () => {
  it("passes a container that holds only the allowed settings", async () => {
    const { fn, urls } = passing();
    const r = await probeContainer(fn);
    expect(urls).toEqual([TAG_SRC]);
    expect(r.ok).toBe(true);
    expect(r.failures).toEqual([]);
    expect(r.out.at(-1)).toMatch(/^probe-container: PASS functions=\d+ destinations=G-K7J07TSRRQ$/);
  });

  it("fails a container with a setting that the page says is off", async () => {
    const r = await probeContainer(failing().fn);
    expect(r.ok).toBe(false);
    expect(r.failures.length).toBeGreaterThan(0);
    expect(r.err.at(-1)).toMatch(/^probe-container: FAIL functions=\d+ failures=\d+$/);
  });

  // Second review M-3: the ids alone are no container.
  it("fails a body that holds the ids and no Google tag", async () => {
    const r = await probeContainer(
      stubFetch(async () => new Response(`${TAG_CONTAINER_ID} "${MEASUREMENT_ID}"`)).fn,
    );
    expect(r.ok).toBe(false);
    expect(r.failures).toEqual([
      `the container holds no Google tag (__googtag); a pass needs the tag of ${MEASUREMENT_ID}`,
    ]);
  });

  it("fails when the GET throws, answers an error, or ends at the time limit", async () => {
    const thrown = await probeContainer(
      stubFetch(async () => {
        throw new TypeError("getaddrinfo ENOTFOUND www.googletagmanager.com");
      }).fn,
    );
    expect(thrown.ok).toBe(false);
    expect(thrown.failures).toEqual([
      `the GET of ${TAG_SRC} failed: getaddrinfo ENOTFOUND www.googletagmanager.com`,
    ]);
    const answered = await probeContainer(
      stubFetch(async () => new Response("no", { status: 503 })).fn,
    );
    expect(answered.failures).toEqual([`${TAG_SRC} answered 503`]);
    const late = await probeContainer(
      stubFetch(async () => {
        throw new DOMException("The operation timed out.", "TimeoutError");
      }).fn,
    );
    expect(late.failures).toEqual([`no answer in ${PROBE_LIMIT_MS / 1000} s from ${TAG_SRC}`]);
    expect(PROBE_LIMIT_MS).toBe(30_000);
  });

  // Second review M-1: the body read is under the same limit, and a fault there is a failure.
  it("fails, with no stack, when the body stalls or breaks after the headers", async () => {
    const stalled = await probeContainer(
      stubFetch(async () =>
        brokenBody("(function(){", new DOMException("The operation timed out.", "TimeoutError")),
      ).fn,
    );
    expect(stalled.ok).toBe(false);
    expect(stalled.failures).toEqual([
      `the body of ${TAG_SRC} did not end in ${PROBE_LIMIT_MS / 1000} s`,
    ]);
    expect(stalled.err).toEqual([
      `probe-container: FAIL the body of ${TAG_SRC} did not end in ${PROBE_LIMIT_MS / 1000} s`,
    ]);
    const broken = await probeContainer(
      stubFetch(async () => brokenBody("(function(){", new TypeError("terminated"))).fn,
    );
    expect(broken.failures).toEqual([`the read of the body of ${TAG_SRC} failed: terminated`]);
  });
});

/** A CSP line of dist/_headers with the given script-src. */
const headersWith = (scriptSrc: string) =>
  `/*\n  Content-Security-Policy: default-src 'self'; script-src ${scriptSrc}; object-src 'none'\n`;
/** The headers of a site with no tag host in any script source. */
const NO_HOST = headersWith("'self' 'sha256-abc='");

// Second review I-A: the gate is off only when no container can load. Each
// form of the tag, and each CSP that admits the tag host, runs the gate.
describe("containerLoadable: the gate skips only when no container can load", () => {
  const page = (body: string) => new Map([["index.html", `<html><head>${body}</head></html>`]]);
  const loader = `<script>(function(w,d,s,l,i){w[l]=w[l]||[];w[l].push({'gtm.start':new Date().getTime(),event:'gtm.js'});var f=d.getElementsByTagName(s)[0],j=d.createElement(s),dl=l!='dataLayer'?'&l='+l:'';j.async=true;j.src='https://www.googletagmanager.com/gtm.js?id='+i+dl;f.parentNode.insertBefore(j,f);})(window,document,'script','dataLayer','${TAG_CONTAINER_ID}');</script>`;

  it("sees each form of the tag in a page", () => {
    const forms: Record<string, string> = {
      "double quotes": `<script async src="${TAG_SRC}"></script>`,
      "single quotes": `<script async src='${TAG_SRC}'></script>`,
      "no quotes": `<script async src=${TAG_SRC}></script>`,
      "a query after the id": `<script async src="${TAG_SRC}&l=dataLayer"></script>`,
      "the inline loader of Tag Manager": loader,
      "a URL with no scheme": `<script async src="//www.googletagmanager.com/gtm.js?id=${TAG_CONTAINER_ID}"></script>`,
      "the gtag.js form": `<script async src="https://www.googletagmanager.com/gtag/js?id=${MEASUREMENT_ID}"></script>`,
      "a loader that builds the host from two strings": `<script>var j=document.createElement('script');j.src='https://www.'+'googletagmanager.com/gtm.js?id='+'${TAG_CONTAINER_ID}';document.head.appendChild(j);</script>`,
    };
    for (const [form, html] of Object.entries(forms)) {
      expect({ form, page: pageNamesTag(html) }).toEqual({ form, page: true });
      expect({ form, loadable: containerLoadable(page(html), NO_HOST) }).toEqual({
        form,
        loadable: true,
      });
    }
  });

  it("sees a CSP that admits the tag host, also with no tag in a page", () => {
    const bare = page("<title>x</title>");
    for (const [name, headers] of [
      ["script-src names the host", headersWith("'self' https://www.googletagmanager.com")],
      ["script-src admits each https host", headersWith("'self' https:")],
      ["script-src admits each http host", headersWith("'self' http:")],
      ["script-src admits each host", headersWith("*")],
      // Third review M-2: a script that the policy trusts can load any host.
      ["script-src holds 'strict-dynamic'", headersWith("'self' 'strict-dynamic' 'sha256-abc='")],
      ["script-src holds a nonce", headersWith("'self' 'nonce-r4nd0m'")],
      [
        "script-src-elem names the host",
        `/*\n  Content-Security-Policy: script-src 'self'; script-src-elem 'self' https://www.googletagmanager.com\n`,
      ],
      [
        "no script-src, and default-src names the host",
        `/*\n  Content-Security-Policy: default-src 'self' https://www.googletagmanager.com\n`,
      ],
      ["no dist/_headers", null],
      ["a dist/_headers with no CSP", "/*\n  X-Content-Type-Options: nosniff\n"],
    ] as const) {
      expect({ name, admits: cspAdmitsTagHost(headers) }).toEqual({ name, admits: true });
      expect({ name, loadable: containerLoadable(bare, headers) }).toEqual({
        name,
        loadable: true,
      });
    }
    // Only a page with no tag and a CSP with no tag host gives no container.
    expect(cspAdmitsTagHost(NO_HOST)).toBe(false);
    expect(containerLoadable(bare, NO_HOST)).toBe(false);
  });

  it("sees the tag on each built page, as check-tag counts it", () => {
    const pages = walk(DIST, (p) => p.endsWith(".html") && !p.includes("/pagefind/"));
    expect(pages.length).toBeGreaterThan(150);
    for (const p of pages)
      expect({ p, tag: pageNamesTag(readFileSync(p, "utf8")) }).toEqual({ p, tag: true });
    expect(cspAdmitsTagHost(readFileSync(`${DIST}_headers`, "utf8"))).toBe(true);
  });
});

describe("containerGateDecision: the gate runs at each deploy and at each dry run of a person", () => {
  it("runs at a deploy, at a dry run, and when a person runs the guard", () => {
    for (const command of ["deploy", "versions upload", undefined])
      expect(
        containerGateDecision({ loadable: true, wranglerCommand: command, siteCheck: false }),
      ).toEqual({ run: true });
  });

  it("does not run when no container can load, for wrangler dev, or in the site check", () => {
    expect(
      containerGateDecision({ loadable: false, wranglerCommand: "deploy", siteCheck: false }),
    ).toEqual({
      run: false,
      reason: `no page of dist names ${TAG_CONTAINER_ID} or www.googletagmanager.com, and the CSP of dist/_headers admits no script of www.googletagmanager.com, so no container can load`,
    });
    expect(
      containerGateDecision({ loadable: true, wranglerCommand: "dev", siteCheck: false }),
    ).toEqual({ run: false, reason: "wrangler dev uploads nothing" });
    expect(
      containerGateDecision({ loadable: true, wranglerCommand: "deploy", siteCheck: true }),
    ).toEqual({
      run: false,
      reason: `the dry run of the site check passes ${SITE_CHECK_ARG} through its own config (scripts/check-deploy.ts); a deploy with apps/site/wrangler.jsonc cannot pass it`,
    });
  });

  // Third review I-1: the argument is for the dry run of `wrangler deploy` only.
  // Wrangler 4.148.0 gives the build command WRANGLER_COMMAND and no dry-run
  // marker, so the guard holds the command; the config of the check holds the rest.
  it("refuses the argument outside wrangler deploy", async () => {
    for (const command of ["versions upload", "dev", undefined]) {
      const decision = containerGateDecision({
        loadable: true,
        wranglerCommand: command,
        siteCheck: true,
      });
      expect(decision).toEqual({
        run: false,
        reason: `${SITE_CHECK_ARG} is only for the dry run of the site check under wrangler deploy; WRANGLER_COMMAND is ${command}`,
        refuse: true,
      });
      const gate = await containerGate(decision, passing().fn);
      expect(gate.report.failures).toEqual([
        `${SITE_CHECK_ARG} is only for the dry run of the site check under wrangler deploy; WRANGLER_COMMAND is ${command}`,
      ]);
      expect(guardHint({ reports: [...offline, gate.report], headers: "h", feed: "f" })).toBe(
        SITE_CHECK_HINT,
      );
    }
  });
});

describe("containerGate: the fifth report of the guard", () => {
  it("refuses a failing container, with the probe lines and the hint of the page", async () => {
    const gate = await containerGate({ run: true }, failing().fn);
    expect(gate.report.name).toBe("check-container");
    expect(gate.report.failures.length).toBeGreaterThan(0);
    expect(gate.lines.some((l) => l.startsWith("probe-container: FAIL"))).toBe(true);
    expect(guardHint({ reports: [...offline, gate.report], headers: "h", feed: "f" })).toBe(
      CONTAINER_HINT,
    );
    expect(CONTAINER_HINT).toBe(
      "the page Analytics on this site states these settings; change them in Google Analytics, publish the container, then deploy again",
    );
  });

  it("lets the deploy go on with a passing container", async () => {
    const gate = await containerGate({ run: true }, passing().fn);
    expect(gate.report.failures).toEqual([]);
    expect(gate.lines.at(-1)).toMatch(/^probe-container: PASS /);
  });

  it("refuses when it cannot read the container", async () => {
    const gate = await containerGate(
      { run: true },
      stubFetch(async () => {
        throw new TypeError("fetch failed");
      }).fn,
    );
    expect(gate.report.failures).toEqual([`the GET of ${TAG_SRC} failed: fetch failed`]);
    expect(guardHint({ reports: [...offline, gate.report], headers: "h", feed: "f" })).toBe(
      CONTAINER_FETCH_HINT,
    );
  });

  // Second review M-2: a gate that does not run says SKIP and why, never PASS.
  it("makes no request, and prints SKIP with the reason, when the decision says not to run", async () => {
    const { fn } = passing();
    const gate = await containerGate({ run: false, reason: "wrangler dev uploads nothing" }, fn);
    expect(fn).not.toHaveBeenCalled();
    expect(gate.report).toEqual({
      name: "check-container",
      counts: { run: 0 },
      failures: [],
      skip: "wrangler dev uploads nothing",
    });
    expect(summaryLine(gate.report)).toBe(
      "check-container: SKIP run=0 failures=0: wrangler dev uploads nothing",
    );
  });
});

// Ruling G6: no environment switch. Only the config that the site check writes
// passes the argument; a deploy with the config of the repository cannot.
describe("the argument of the site check", () => {
  const config = parseJsonc(readFileSync(`${SITE}wrangler.jsonc`, "utf8")) as Record<
    string,
    unknown
  >;

  it("is passed by the config of the site check only", () => {
    const check = siteCheckConfig(config) as Record<string, unknown>;
    expect(check.build).toEqual({
      command: `node scripts/guard-deploy.ts ${SITE_CHECK_ARG}`,
      cwd: SITE.replace(/\/$/, ""),
    });
    expect(check.main).toBe(`${SITE}worker/index.ts`);
    expect((check.assets as Record<string, unknown>).directory).toBe(`${SITE}dist`);
    // Each other key is the key of the repository.
    const rest = (c: Record<string, unknown>) => {
      const { build: _b, main: _m, $schema: _s, name: _n, routes: _r, assets, ...other } = c;
      const { directory: _d, ...a } = assets as Record<string, unknown>;
      return { ...other, assets: a };
    };
    expect(rest(check)).toEqual(rest(config));
    expect(config.build).toEqual({ command: "node scripts/guard-deploy.ts" });
  });

  // Third review I-1: a deploy with the config of the check cannot touch the site.
  it("cannot deploy the site: another name, no route, no public address", () => {
    const check = siteCheckConfig(config) as Record<string, unknown>;
    expect(SITE_CHECK_WORKER).toBe("authtempo-site-check-not-a-deploy");
    expect(check.name).toBe(SITE_CHECK_WORKER);
    expect(check.name).not.toBe(config.name);
    expect("routes" in check).toBe(false);
    expect("route" in check).toBe(false);
    expect(check.workers_dev).toBe(false);
    expect(check.preview_urls).toBe(false);
    // Also from a config with the two keys on: the check config turns them off.
    const open = siteCheckConfig({ ...config, workers_dev: true, preview_urls: true, route: "x" });
    expect([open.workers_dev, open.preview_urls, "route" in open]).toEqual([false, false, false]);
  });

  it("leaves no config on disk after the dry run: on a pass, a failure, and a throw", () => {
    const runs: { path: string; existed: boolean; signals: number }[] = [];
    const before = process.listenerCount("SIGINT");
    const runner = (status: number | null, error?: Error) => (args: readonly string[]) => {
      const path = args[args.indexOf("--config") + 1] ?? "";
      runs.push({ path, existed: existsSync(path), signals: process.listenerCount("SIGINT") });
      if (error !== undefined) throw error;
      return { status, stdout: "", stderr: "" };
    };
    expect(wranglerDryRun(runner(0)).status).toBe(0);
    expect(wranglerDryRun(runner(1)).status).toBe(1);
    expect(() => wranglerDryRun(runner(null, new Error("spawn failed")))).toThrow("spawn failed");
    expect(runs).toHaveLength(3);
    for (const run of runs) {
      expect(run.existed).toBe(true);
      expect(run.signals).toBe(before + 1);
      expect(existsSync(run.path)).toBe(false);
      expect(existsSync(dirname(run.path))).toBe(false);
    }
    expect(process.listenerCount("SIGINT")).toBe(before);
  });

  it("is written in one source file", () => {
    expect(SITE_CHECK_ARG).toBe("--site-check");
    const roots = [
      `${SITE}scripts/`,
      `${SITE}src/`,
      `${REPO}scripts/`,
      `${REPO}.github/`,
      `${REPO}docs/release/`,
    ];
    const named = [
      ...roots.flatMap((r) => walk(r, (p) => /\.(ts|mjs|js|ya?ml|json|md)$/.test(p))),
      `${SITE}wrangler.jsonc`,
    ]
      .filter((p) => readFileSync(p, "utf8").includes(SITE_CHECK_ARG))
      .map((p) => p.slice(REPO.length));
    expect(named).toEqual(["apps/site/scripts/lib/guard.ts"]);
  });
});

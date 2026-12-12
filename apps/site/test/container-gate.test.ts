import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { dryRunEnv } from "../scripts/check-deploy.ts";
import { PROBE_LIMIT_MS, probeContainer } from "../scripts/lib/container.ts";
import { walk } from "../scripts/lib/files.ts";
import {
  CONTAINER_FETCH_HINT,
  CONTAINER_HINT,
  containerGate,
  containerGateDecision,
  GUARD_CONTEXT,
  guardHint,
  pagesHoldTag,
  SITE_CHECK_CONTEXT,
} from "../scripts/lib/guard.ts";
import { REPO, SITE } from "../scripts/lib/paths.ts";
import type { CheckReport } from "../scripts/lib/report.ts";
import { TAG_SRC } from "../src/data/site-analytics.ts";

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
});

describe("containerGateDecision: the gate runs at each deploy and at each dry run of a person", () => {
  it("runs at a deploy, at a dry run, and when a person runs the guard", () => {
    for (const command of ["deploy", "versions upload", undefined])
      expect(
        containerGateDecision({ tagged: true, wranglerCommand: command, context: undefined }),
      ).toEqual({ run: true });
  });

  it("does not run when no page holds the tag, for wrangler dev, or in the site check", () => {
    expect(
      containerGateDecision({ tagged: false, wranglerCommand: "deploy", context: undefined }),
    ).toEqual({
      run: false,
      reason: `no page of dist holds the tag ${TAG_SRC}, so no setting of the container reaches a visitor`,
    });
    expect(
      containerGateDecision({ tagged: true, wranglerCommand: "dev", context: undefined }),
    ).toEqual({ run: false, reason: "wrangler dev uploads nothing" });
    expect(
      containerGateDecision({
        tagged: true,
        wranglerCommand: "deploy",
        context: SITE_CHECK_CONTEXT,
      }),
    ).toEqual({
      run: false,
      reason:
        "the dry run of the site check (scripts/check-deploy.ts) stays offline; a deploy and a dry run of a person run this gate",
    });
    // Another value of the variable is no context: the gate runs.
    expect(
      containerGateDecision({ tagged: true, wranglerCommand: "deploy", context: "skip" }),
    ).toEqual({ run: true });
  });

  it("decides by the tag in the built pages", () => {
    const tagged = new Map([["index.html", `<head><script async src="${TAG_SRC}"></script>`]]);
    const bare = new Map([["index.html", "<head></head>"]]);
    expect(pagesHoldTag(tagged)).toBe(true);
    expect(pagesHoldTag(bare)).toBe(false);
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

  it("makes no request when the decision says not to run", async () => {
    const { fn } = passing();
    const gate = await containerGate({ run: false, reason: "wrangler dev uploads nothing" }, fn);
    expect(fn).not.toHaveBeenCalled();
    expect(gate.report).toEqual({
      name: "check-container",
      counts: { run: 0 },
      failures: [],
      exempt: ["wrangler dev uploads nothing"],
    });
  });
});

describe("the context of the site check", () => {
  it("is set by the dry run of check-deploy and by no other file", () => {
    expect(dryRunEnv({ PATH: "/bin" })[GUARD_CONTEXT]).toBe(SITE_CHECK_CONTEXT);
    // The variable name is written in one source file: scripts/lib/guard.ts.
    const roots = [`${SITE}scripts/`, `${SITE}src/`, `${REPO}scripts/`, `${REPO}.github/`];
    const named = roots
      .flatMap((root) => walk(root, (p) => /\.(ts|mjs|js|ya?ml|json|md)$/.test(p)))
      .filter((p) => readFileSync(p, "utf8").includes(GUARD_CONTEXT))
      .map((p) => p.slice(REPO.length));
    expect(named).toEqual(["apps/site/scripts/lib/guard.ts"]);
  });
});

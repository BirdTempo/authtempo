import { describe, expect, it } from "vitest";
import { checkLimitConstants, coreConstants } from "../scripts/check-limit-constants.ts";
import { coreSources } from "../scripts/lib/limit-windows.ts";
import { distPageOrEmpty } from "../scripts/lib/load.ts";

const keyTable = (rows: [string, string, string, string][]) =>
  `<table><thead><tr><th>Key</th><th>Window</th><th>Maximum</th><th>Flow</th></tr></thead><tbody>${rows
    .map(
      ([k, w, m, f]) =>
        `<tr><td><code>${k}</code></td><td>${w}</td><td>${m}</td><td>${f}</td></tr>`,
    )
    .join("")}</tbody></table>`;
const countTable = (rows: [string, string][]) =>
  `<table><thead><tr><th>Count</th><th>Maximum</th><th>The answer</th></tr></thead><tbody>${rows
    .map(([c, m]) => `<tr><td>${c}</td><td>${m}</td><td>none</td></tr>`)
    .join("")}</tbody></table>`;

const SOURCES = [
  {
    path: "engine/a.ts",
    text: [
      "export const RECEIPT_TRIES = 11;",
      "const PAGE_ROWS = 1_000;",
      "export const DENY_WINDOW = { seconds: 15 * 60, max: 60 };",
    ].join("\n"),
  },
];

describe("checkLimitConstants", () => {
  it("reads whole numbers, digit groups, products, and windows from the source", () => {
    expect(Object.fromEntries(coreConstants(SOURCES))).toEqual({
      RECEIPT_TRIES: [11],
      PAGE_ROWS: [1000],
      DENY_WINDOW: [{ seconds: 900, max: 60 }],
    });
  });

  it("passes when each row states the value of the constant that it names", () => {
    const html =
      keyTable([
        ["deny:grant:&lt;id&gt;", "15 minutes", "60", "A flow. <code>DENY_WINDOW</code>"],
      ]) +
      countTable([
        ["Tries of one write", "11. A try sends 3. <code>RECEIPT_TRIES</code>"],
        ["Rows of one page", "1000 rows. <code>PAGE_ROWS</code>"],
      ]);
    const r = checkLimitConstants(html, coreConstants(SOURCES));
    expect(r.failures).toEqual([]);
    expect(r.counts).toEqual({ rows: 3, constants: 3 });
  });

  it("fails a row whose number, window, or constant does not match the code", () => {
    const html =
      keyTable([["deny:grant:&lt;id&gt;", "1 minute", "60", "<code>DENY_WINDOW</code>"]]) +
      countTable([
        ["Tries of one write", "10. <code>RECEIPT_TRIES</code>"],
        ["Rows of one page", "1000. <code>NO_SUCH_CONSTANT</code>"],
      ]);
    expect(checkLimitConstants(html, coreConstants(SOURCES)).failures).toEqual([
      'row "deny:grant:<id>": the Window "1 minute" is not the 900 s of DENY_WINDOW',
      'row "Tries of one write": the Maximum 10 is not the 11 of RECEIPT_TRIES',
      'row "Rows of one page": NO_SUCH_CONSTANT is no constant of core',
    ]);
  });

  it("fails a page that names no constant, so a check that reads nothing does not pass", () => {
    expect(checkLimitConstants(countTable([["A count", "5"]]), new Map()).failures).toEqual([
      "read 0 constants",
    ]);
  });

  it("holds each named constant of the built limits page, the agent rows of plan 14b too", () => {
    const html = distPageOrEmpty("/docs/reference/limits/");
    const r = checkLimitConstants(html, coreConstants(coreSources()));
    expect(r.failures).toEqual([]);
    const named = new Set(
      [...html.matchAll(/<code[^>]*>([A-Z][A-Z0-9_]+)<\/code>/g)].map((m) => m[1]),
    );
    for (const name of [
      "RESERVE_TRIES",
      "BUDGET_TRIES",
      "RECEIPT_TRIES",
      "TRIP_RECEIPT_TRIES",
      "USE_TRY_QUERIES",
      "AGENT_RECEIPT_PAGE_MAX",
      "AGENT_CANARIES_MAX",
      "AGENT_RECEIPT_SWEEP_MAX",
      "GONE_RECEIPT_PAGE",
      "AGENT_TRIP_NOTICES",
      "AGENT_DENY_RECEIPTS",
      // Ruling C48: the tool trips of one grant on their own family.
      "AGENT_TOOL_TRIPS",
      // Plan 14c: the approval of one action. The page states each value, and the check holds
      // each one to the code. AGENT_APPROVAL_TTL_MINUTES is a { min, max, default } object, so
      // the page names it in the table of the lives, which this check does not read.
      "AGENT_APPROVAL_ASKS",
      "AGENT_APPROVAL_NOTICES",
      "AGENT_APPROVALS_PENDING_MAX",
      "AGENT_APPROVALS_VIEW_MAX",
      "AGENT_APPROVAL_NOTIFY_MS",
      "AGENT_APPROVAL_INTERVAL_SECONDS",
      "AGENT_APPROVAL_RENOTIFY_SECONDS",
      "AGENT_APPROVAL_TTL_MINUTES",
      "WAIT_RECEIPT_TRIES",
      // Plan 14d: the skew of `freshAt` at an allow (a count row that the check holds to the
      // code), and the window of a fresh session (in the table of the lives).
      "AGENT_APPROVAL_FRESH_SKEW_SECONDS",
      "AGENT_APPROVAL_PRESENCE_MINUTES",
      // Plan 14c Task 9: the owed signal of a trip, its resend, and the sweep step.
      "AGENT_TRIP_SIGNALS_MAX",
      "AGENT_TRIP_SIGNAL_CALLS",
      "AGENT_TRIP_RESEND_CALLS",
      "AGENT_TRIP_RESEND_SECONDS",
      "AGENT_TRIP_STEP_MS",
      "RESEND_RECEIPT_TRIES",
    ])
      expect([name, named.has(name)]).toEqual([name, true]);
  });
});

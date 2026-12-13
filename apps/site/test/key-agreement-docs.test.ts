import { existsSync, readFileSync } from "node:fs";
import { EVENTS } from "@authtempo/core/observe";
import { describe, expect, it } from "vitest";
import {
  compareVersions,
  MORE_HOPS,
  TRANSPORT_EXPECTED,
} from "../../../scripts/node-versions-plan.mjs";
import { DOCS, REPO, SITE_CONTENT } from "../scripts/lib/paths.ts";

// The docs of the key agreement report (plan q2 Task 5). The CI job
// node-versions pins what the report says on each Node in TRANSPORT_EXPECTED.
// That list is the one source of the Node tables: this test holds the two
// tables of the runtimes page to it, and each other page links them.

const read = (path: string) => readFileSync(path, "utf8");

/**
 * The text of a changeset, before and after `pnpm changeset version`. Before,
 * it is the changeset file with no front matter. The version step deletes
 * that file and writes its text into the changelog as one bullet:
 * `- <commit>: <first line>`, then each later line with two spaces before it
 * (`@changesets/cli/changelog`, the `changelog` of `.changeset/config.json`).
 * So after it, the text is the bullet that holds `firstSentence`, with the
 * bullet mark, the commit, and the indent taken off. The test then holds the
 * same text on the release branch, with no version number in it. No bullet
 * with the sentence throws, so a lost text fails each row and skips none.
 */
function changesetText(changeset: string, changelog: string, firstSentence: string): string {
  if (existsSync(changeset))
    return read(changeset)
      .replace(/^---\n[\s\S]*?\n---\n/, "")
      .trim();
  const lines = read(changelog).split("\n");
  const start = lines.findIndex((l) => /^- /.test(l) && l.includes(firstSentence));
  if (start === -1)
    throw new Error(`${changeset} is gone, and no bullet of ${changelog} holds "${firstSentence}"`);
  const end = lines.findIndex((l, i) => i > start && /^(?:- |#)/.test(l));
  const bullet = lines.slice(start, end === -1 ? undefined : end);
  return [
    (bullet[0] ?? "").replace(/^- (?:[0-9a-f]{7,40}: )?/, ""),
    ...bullet.slice(1).map((l) => l.replace(/^ {2}/, "")),
  ]
    .join("\n")
    .trim();
}
const RUNTIMES = read(`${DOCS}docs/reference/runtimes.md`);
const CONCEPTS = read(`${DOCS}docs/concepts/post-quantum.md`);
const OBSERVABILITY = read(`${DOCS}docs/operations/observability.mdx`);
const API = read(`${DOCS}docs/reference/api.md`);
const README = read(`${REPO}packages/core/README.md`);
const SITE_PAGE = read(`${SITE_CONTENT}post-quantum.md`);
const CHANGESET = changesetText(
  `${REPO}.changeset/core-transport-report.md`,
  `${REPO}packages/core/CHANGELOG.md`,
  "Add the key agreement report, for Node only.",
);
/** The row of `outbound.key_agreement` on the events page. */
const EVENTS_ROW =
  read(`${DOCS}docs/reference/events.md`)
    .split("\n")
    .find((l) => l.startsWith("| `outbound.key_agreement` |")) ?? "";
const PAGES = { CONCEPTS, RUNTIMES, OBSERVABILITY, API, README, SITE_PAGE, CHANGESET, EVENTS_ROW };

const TABLE_LINK = "/docs/reference/runtimes/#the-key-agreement-report";

/** The text under a heading of `level` hashes, up to the next heading of that level or higher. */
function sectionOf(markdown: string, heading: string, level = 2): string {
  const lines = markdown.split("\n");
  const start = lines.indexOf(`${"#".repeat(level)} ${heading}`);
  if (start === -1) throw new Error(`no heading "${heading}"`);
  const end = lines.findIndex((l, i) => i > start && new RegExp(`^#{1,${level}} `).test(l));
  return lines.slice(start + 1, end === -1 ? undefined : end).join("\n");
}

/** Each table of `text`: its header cells and the cells of each body row. */
function tablesOf(text: string): { head: string[]; rows: string[][] }[] {
  const cells = (l: string) =>
    l
      .slice(1, -1)
      .split("|")
      .map((c) => c.trim());
  const tables: string[][][] = [];
  let open = false;
  for (const line of text.split("\n")) {
    if (!line.startsWith("|")) {
      open = false;
      continue;
    }
    if (!open) tables.push([]);
    open = true;
    tables.at(-1)?.push(cells(line));
  }
  return tables.map((t) => ({ head: t[0] ?? [], rows: t.slice(2) }));
}

/** The code spans of a cell, in their order. */
const codesOf = (cell: string) => [...cell.matchAll(/`([^`]+)`/g)].map((m) => m[1] ?? "");

/** The values of an enum field of an event of core. */
function valuesOf(event: string, field: string): readonly string[] {
  const spec = (
    EVENTS as Record<string, { fields: Record<string, { values?: readonly string[] }> }>
  )[event];
  const values = spec?.fields[field]?.values;
  if (values === undefined) throw new Error(`${event}.${field} has no closed list`);
  return values;
}

/** True for a row that the CI job measured on an official build; else a local measure. */
const onCi = (reason: string) => reason.includes("Measured on CI");
/** The cell "Measured" of a row: the date, the place, and the build. */
const measuredCell = (date: string | undefined, reason: string) =>
  onCi(reason)
    ? `${date}, CI job \`node-versions\`, official build`
    : `${date}, local, Homebrew build`;

/** The head of each hop column of the second table, by the name of the hop in MORE_HOPS. */
const HOP_HEADS: Record<string, string> = {
  net: "`net.connect`",
  http: "`http.request`",
  https: "`https.request` with an agent",
  driver: "A driver: plain, then `tls.connect`",
  http2: "HTTP/2",
};

/** Text that no page of the report may hold: each claims more than CI measured. */
const REFUSED = [
  /\ball(?: \w+)? connections\b/i,
  /\bevery(?: \w+)? connection\b/i,
  /\beach client socket\b/i,
  /\bdriver sockets are not seen\b/i,
  /\bonly `?fetch`? hops are reported\b/i,
  /socket_channel_silent/,
  // Final review I1: a headline promise with no qualifier ("that the runtime shows", "that it can name").
  /\beach (?:new )?outbound hop\b(?! that)/i,
  /\b(?:each|every) outbound connection\b(?! that)/i,
  // Final review M5 (1) and (3): no server offered the group on OpenSSL 3.0; no one measured Bun or Deno.
  /a server that offers `X25519MLKEM768`/i,
  /\bshow no TLS session\b/i,
  // The last docs round: official builds replace the local measure, a Node 22
  // with OpenSSL 3.5 is measured, and the reports of a thread share one subscriber.
  /\blocal,? Homebrew builds?\b/i,
  /\bno Node 22 with OpenSSL 3\.5\b/i,
  /\bofficial (?:binary|build) was not tested\b/i,
  /\beach report subscribes\b/i,
];

/** The rows of the CI job: official builds that bundle their OpenSSL. The public tables show these only. */
const JOB = TRANSPORT_EXPECTED.filter((r) => r.opensslLink === "bundled");
/** The rows of a build that links a shared OpenSSL, such as Homebrew: kept out of the public tables. */
const SHARED_ROWS = TRANSPORT_EXPECTED.filter((r) => r.opensslLink !== "bundled");
const byVersion = (nodes: readonly string[]) => [...nodes].sort(compareVersions);
/** The date of the hops of a row: "Hops measured on CI <date>", else the date of the row. */
const hopDate = (reason: string) =>
  /Hops measured on CI (\d{4}-\d{2}-\d{2})/.exec(reason)?.[1] ??
  /\d{4}-\d{2}-\d{2}/.exec(reason)?.[0];

/** The rules of the review of Task 3 and 4 (I1, M4, M6) and of ruling J30, as each page states them. */
const BEFORE_FIRST =
  "Call `reportKeyAgreement` before the first outbound connection of the thread.";
const OPEN_AT_CALL = "is not reported while it stays open";
const NO_NOTICE = "The report cannot tell, so no notice comes.";
const OUTSIDE_NET =
  "A socket that a native addon or a child process opens gives no event and no notice.";
const EACH_START = "one time at each start of a report";
const UPGRADE =
  "A database driver that connects in plain and then upgrades to TLS, as the Postgres wire protocol does, is judged by its plain socket only.";

const REPORT_SECTION = sectionOf(CONCEPTS, "The report of a running process");
const LIMITS = sectionOf(CONCEPTS, "The limits of the report", 3);
const RUNTIMES_SECTION = sectionOf(RUNTIMES, "The key agreement report");
const [BY_NODE, BY_KIND] = tablesOf(RUNTIMES_SECTION);

describe("the docs of the key agreement report", () => {
  it("has one row in each runtimes table for each official build that the job pins, in its order", () => {
    const nodes = JOB.map((r) => r.node);
    expect(nodes).toHaveLength(8);
    expect(BY_NODE?.rows.map((cells) => cells[0])).toEqual(nodes);
    expect(BY_KIND?.rows.map((cells) => cells[0])).toEqual(nodes);
  });

  it("leaves the rows of a shared OpenSSL out of the tables, and says that such a build can differ", () => {
    expect(SHARED_ROWS.length).toBeGreaterThan(0);
    for (const r of SHARED_ROWS) expect(r.reason.includes("Measured on CI")).toBe(false);
    expect(RUNTIMES_SECTION).toContain(
      "A build that links another OpenSSL, such as a Homebrew build, can differ.",
    );
  });

  it.each(JOB.map((r) => [r.node, r] as const))(
    "states the pinned values of Node %s",
    (node, r) => {
      const cells = BY_NODE?.rows.find((c) => c[0] === node) ?? [];
      const [, openssl, measured, hybrid, classical, source, direct, start] = cells;
      expect(openssl).toBe(r.openssl);
      expect(measured).toBe(measuredCell(/\d{4}-\d{2}-\d{2}/.exec(r.reason)?.[0], r.reason));
      expect(codesOf(hybrid ?? "")).toEqual(r.hybrid.split(" "));
      expect(codesOf(classical ?? "")).toEqual(r.classical.split(" "));
      expect(codesOf(source ?? "")).toEqual([r.fetchSource]);
      expect(direct).toBe(r.socketEvents === 0 ? "no event" : "one event");
      const notices = [...r.limited, ...(r.offer === null ? [] : [r.offer])];
      expect(notices.length === 0 ? [start] : codesOf(start ?? "")).toEqual(
        notices.length === 0 ? ["none"] : notices,
      );
    },
  );

  it("has one column for each socket kind that the job measures, in its order", () => {
    expect(Object.keys(HOP_HEADS)).toEqual([...MORE_HOPS]);
    expect(BY_KIND?.head).toEqual(["Node", "Measured", ...MORE_HOPS.map((h) => HOP_HEADS[h])]);
  });

  it.each(JOB.map((r) => [r.node, r] as const))(
    "states the pinned answer of each socket kind on Node %s",
    (node, r) => {
      const cells = BY_KIND?.rows.find((c) => c[0] === node) ?? [];
      const date = hopDate(r.reason);
      expect(date).toBeDefined();
      expect(cells[1]).toBe(measuredCell(date, r.reason));
      MORE_HOPS.forEach((name, i) => {
        const hop = r.hops[name];
        if (hop === undefined || hop === "measure")
          throw new Error(`${node}: ${name} is not pinned`);
        const cell = cells[i + 2] ?? "";
        if (hop.events === 0) expect(cell).toBe("no event");
        else expect(codesOf(cell)).toEqual(hop.answer?.split(" "));
      });
    },
  );

  it("keeps the Node tables in one page: the API reference and the README link them", () => {
    const api = sectionOf(API, "The transport report entry");
    expect(api).toContain(`(${TABLE_LINK})`);
    expect(api).not.toMatch(/^\| Node \|/m);
    expect(README).toContain(`(https://authtempo.com${TABLE_LINK})`);
  });

  it("names in the README the Node versions of the table, and no other", () => {
    const part =
      README.split("### `@authtempo/core/transport-report`")[1]?.split("\n### ")[0] ?? "";
    const named = new Set(part.match(/\b2\d\.\d+\.\d+\b/g));
    expect(byVersion([...named])).toEqual(byVersion(JOB.map((r) => r.node)));
  });

  it("opens the report docs with where `yes` is possible, from the table", () => {
    const yes = byVersion(JOB.filter((r) => r.hybrid === "yes").map((r) => r.node));
    const unnamed = byVersion(
      JOB.filter((r) => r.hybrid === "unknown group_not_named").map((r) => r.node),
    );
    const node22 = byVersion(JOB.filter((r) => r.node.startsWith("22.")).map((r) => r.node));
    expect(yes).toEqual(["24.21.0", "26.10.0"]);
    expect(JOB.filter((r) => r.node.startsWith("22.")).some((r) => r.hybrid === "yes")).toBe(false);
    const last = (list: string[]) => list[list.length - 1];
    const below = unnamed.filter((n) => compareVersions(n, yes[0] ?? "") < 0);
    const paragraph = [
      `On the measured official builds, a hop can be \`yes\` only on Node ${yes.join(" and ")}.`,
      `The first Node version that names the group is after ${last(below)} and at or before ${yes[0]}.`,
      "No version between them was measured.",
      `Node 22, up to the newest measured version ${last(node22)}, never says \`yes\`.`,
      "The report never says `yes` without the group name from the runtime.",
    ];
    for (const text of [REPORT_SECTION, sectionOf(OBSERVABILITY, "The key agreement report")])
      for (const sentence of paragraph) expect(text).toContain(sentence);
  });

  it("names the export of the limit codes in the API reference", () => {
    expect(sectionOf(API, "The transport report entry")).toContain(
      "| `REPORT_LIMIT_CODES`, `ReportLimitCode` | The code of `outbound.report_limited`. |",
    );
  });

  it("tells a dev server to stop the old report in its dispose hook", () => {
    const rule =
      "In a dev server that makes a new `Auth` at each reload, call the stop function of the old report in its dispose hook.";
    for (const text of [OBSERVABILITY, API]) expect(text).toContain(rule);
  });

  it("names each answer and each code of the three events of the report", () => {
    const codes = [
      ...valuesOf("outbound.key_agreement", "postQuantum"),
      ...valuesOf("outbound.key_agreement", "code"),
      ...valuesOf("outbound.offer_classical", "code"),
      ...valuesOf("outbound.report_limited", "code"),
    ];
    expect(codes).toContain("tls_sockets_unseen");
    for (const code of codes) expect(REPORT_SECTION).toContain(`\`${code}\``);
  });

  it("links the rows of the three events on the events page", () => {
    expect(REPORT_SECTION).toContain("(/docs/reference/events/#the-outbound-hops)");
    expect(REPORT_SECTION).toContain("(/docs/reference/events/#the-fault-events)");
    expect(REPORT_SECTION).toContain(`(${TABLE_LINK})`);
  });

  it.each(Object.entries(PAGES))("holds no claim past the measure in %s", (_name, text) => {
    expect(REFUSED.filter((re) => re.test(text)).map(String)).toEqual([]);
  });

  it("states the start rule (I1) on each page that tells how to call the report", () => {
    for (const text of [API, README, OBSERVABILITY, LIMITS]) {
      expect(text).toContain(BEFORE_FIRST);
      expect(text).toContain(OPEN_AT_CALL);
    }
    for (const text of [API, README, LIMITS]) expect(text).toContain(NO_NOTICE);
    expect(OBSERVABILITY).toContain("so no notice comes");
  });

  it("states the sockets outside node:net (M6) and the notice at each start (M4)", () => {
    for (const text of [API, README, LIMITS]) expect(text).toContain(OUTSIDE_NET);
    for (const text of [REPORT_SECTION, OBSERVABILITY]) expect(text).toContain(EACH_START);
  });

  it("states the driver upgrade (J30) as the limit of the database hop, with its answer", () => {
    for (const text of [LIMITS, README, sectionOf(SITE_PAGE, "What stays classical.")])
      expect(text).toContain(UPGRADE);
    expect(LIMITS).toContain("This is the main limit of the hop to the database.");
    expect(LIMITS).toContain("`unknown`, with `socket_unseen`, on each Node");
  });

  it("names the coverage on Node 22 in the changeset, by version and by socket kind (final review I1)", () => {
    expect(CHANGESET).toContain(
      "On Node 22.0.0, 22.13.0, 23.4.0, and 24.0.0 (OpenSSL 3.0), the report sees `fetch` hops and plain sockets.",
    );
    expect(CHANGESET).toContain("It sees no socket that `tls.connect` makes");
    expect(CHANGESET).toContain(
      "On Node 22.24.0 and 24.7.0 (OpenSSL 3.5) it sees each measured kind of socket. It gets no group name there, so a hybrid hop is `unknown`.",
    );
    expect(CHANGESET).toContain(
      "On Node 24.21.0 and 26.10.0 (OpenSSL 3.5.8) a hybrid hop is `yes`.",
    );
    expect(CHANGESET).toContain(
      "On each version, a plain socket and a driver that upgrades its socket to TLS are `unknown`.",
    );
  });

  it("warns that a host name reaches the sink as written, and how to drop it (final review M4)", () => {
    const warning =
      "A host name can name a customer, a tenant, an internal service, or a token in a subdomain.";
    for (const text of [REPORT_SECTION, EVENTS_ROW]) {
      expect(text).toContain(warning);
      expect(text).toContain("Treat the sink of these events as you treat your access logs");
    }
    expect(REPORT_SECTION).toContain("the host name or the address as the app gave it");
    expect(OBSERVABILITY).toContain("Core has no option that drops or hashes the `host` field.");
    expect(OBSERVABILITY).toContain(
      'import hostFilter from "../../../../../samples/operations/observe-host-filter.ts?raw";',
    );
  });

  it("states the smaller points of the final review (M5)", () => {
    expect(RUNTIMES_SECTION).toContain("cannot offer the group and keeps its defaults");
    expect(REPORT_SECTION).toContain(
      "If the host is a proxy, the event of the far end gives the TLS of the request.",
    );
    const late = byVersion(JOB.filter((r) => r.fetchSource === "socket").map((r) => r.node));
    expect(REPORT_SECTION).toContain(
      `On Node ${late.join(" and ")} an \`http:\` \`fetch\` is \`unknown\``,
    );
    expect(REPORT_SECTION).toContain(
      "No one measured the report on these runtimes, so the call throws.",
    );
    expect(REPORT_SECTION).toContain(
      "With `outbound.offer_classical` at the start, the cause is this process",
    );
    expect(EVENTS_ROW).toContain("a new key of host, port, source, group, and code");
  });

  it("states the status of the report on the page /post-quantum/, with no promise", () => {
    const text = sectionOf(SITE_PAGE, "What stays classical.");
    expect(text).toContain(
      "On Node, the key agreement report of core reads the group of each new outbound connection that the runtime shows.",
    );
    expect(SITE_PAGE).not.toMatch(/\b(?:soon|later slice|next release|will add|planned)\b/i);
  });

  it("states the Node coverage and the three event names in the changeset of core", () => {
    expect(CHANGESET).toContain(
      "Breaking: `EventName` gains `outbound.key_agreement`, `outbound.offer_classical`, and `outbound.report_limited`; a switch over it needs three branches.",
    );
    expect(CHANGESET).toContain(BEFORE_FIRST.replace("`reportKeyAgreement`", "it").slice(0, -1));
    expect(CHANGESET).toContain(`https://authtempo.com${TABLE_LINK}`);
  });
});

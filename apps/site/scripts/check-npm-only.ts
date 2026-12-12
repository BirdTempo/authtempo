// check-npm-only (plan 2026-12-12-tutorials-from-init, Task 0). A reader has
// only the npm packages. No docs page may tell a reader to use a clone, a
// workspace, a turbo task, or a file of the repo. The check reads the whole
// source of a page: prose, fences, the `title` of a `Code` element, and the
// description. It skips a `?raw` import line and each entry of `sources:`,
// which name a file of the repo for the maintainer and not for the reader.
// NPM_ONLY_ALLOW lists the texts that are true for a reader. NPM_ONLY_PENDING
// lists the pages that a later task fixes. Both lists fail when they go stale.
import type { NpmOnlyRuleId } from "../src/data/npm-only.ts";
import type { Page } from "./lib/markdown.ts";
import { type CheckReport, requireCounts } from "./lib/report.ts";

export interface NpmOnlyInput {
  pages: readonly Page[];
  rules: readonly { id: NpmOnlyRuleId; pattern: RegExp; says: string }[];
  allow: readonly { page: string; rule: NpmOnlyRuleId; text: string | null; reason: string }[];
  pending: readonly { page: string; task: 1 | 2 | 3 }[];
}

interface Hit {
  line: number;
  rule: NpmOnlyRuleId;
  match: string;
  says: string;
  text: string;
}

/** An import of a file as text: the page shows the file, and the path is the include. */
const RAW_IMPORT = /^import\s+\w+\s+from\s+"[^"]+\?raw";?$/;

/** The hits of each rule on a page, one for each rule and line. */
function hitsOf(source: string, rules: NpmOnlyInput["rules"]): Hit[] {
  const out: Hit[] = [];
  const lines = source.split("\n");
  const frontEnd = lines[0] === "---" ? lines.indexOf("---", 1) : -1;
  let inSources = false;
  lines.forEach((text, i) => {
    if (i <= frontEnd) {
      if (text === "sources:") {
        inSources = true;
        return;
      }
      if (inSources && /^\s+- /.test(text)) return;
      inSources = false;
    }
    if (RAW_IMPORT.test(text.trim())) return;
    for (const r of rules) {
      const m = r.pattern.exec(text);
      if (m) out.push({ line: i + 1, rule: r.id, match: m[0], says: r.says, text });
    }
  });
  return out;
}

export function checkNpmOnly(input: NpmOnlyInput): CheckReport {
  const { pages, rules, allow, pending } = input;
  const r: CheckReport = {
    name: "check-npm-only",
    counts: { pages: pages.length, hits: 0, allowed: 0, pending: pending.length },
    failures: [],
  };
  const byPath = new Map(pages.map((p) => [p.path, p]));
  const hits = new Map(pages.map((p) => [p.path, hitsOf(p.source, rules)]));
  const pendingPages = new Set(pending.map((p) => p.page));
  const stale = new Map<string, number>();

  // `hits` counts the lines that hold a hit, and `allowed` the lines with no hit left. A
  // line with two rules is one hit and gives one failure for each rule that no entry allows.
  for (const p of pages) {
    const lines = new Map<number, { open: number }>();
    for (const h of hits.get(p.path) ?? []) {
      const line = lines.get(h.line) ?? { open: 0 };
      lines.set(h.line, line);
      const covered = allow.some(
        (a) =>
          a.rule === h.rule &&
          (a.page === p.path || a.page === "*") &&
          (a.text === null || h.text.includes(a.text)),
      );
      if (covered) continue;
      line.open += 1;
      stale.set(p.path, (stale.get(p.path) ?? 0) + 1);
      if (!pendingPages.has(p.path))
        r.failures.push(`${p.path}:${h.line}: holds "${h.match}"; ${h.says}`);
    }
    for (const line of lines.values()) {
      r.counts.hits = (r.counts.hits ?? 0) + 1;
      if (line.open === 0) r.counts.allowed = (r.counts.allowed ?? 0) + 1;
    }
  }

  for (const a of allow) {
    const who = `NPM_ONLY_ALLOW names ${a.page}`;
    const rule = rules.find((x) => x.id === a.rule);
    if (a.reason.trim() === "") r.failures.push(`${who} and the rule ${a.rule} with no reason`);
    const targets =
      a.page === "*" ? [...pages] : [byPath.get(a.page)].filter((p) => p !== undefined);
    if (a.page !== "*" && targets.length === 0) {
      r.failures.push(`${who}, which is not a page`);
      continue;
    }
    if (a.text !== null) {
      const text = a.text;
      if (!targets.some((p) => p.source.includes(text))) {
        r.failures.push(
          a.page === "*"
            ? `${who}, and no page holds the text: ${text}`
            : `${who}, which lacks the text: ${text}`,
        );
        continue;
      }
      if (rule && !rule.pattern.test(text))
        r.failures.push(`${who} with the text "${text}", which holds no hit of the rule ${a.rule}`);
    } else if (!targets.some((p) => (hits.get(p.path) ?? []).some((h) => h.rule === a.rule))) {
      r.failures.push(`${who} and the rule ${a.rule}, which has no hit on the page`);
    }
  }

  const seen = new Set<string>();
  for (const p of pending) {
    if (seen.has(p.page)) r.failures.push(`NPM_ONLY_PENDING lists ${p.page} twice`);
    seen.add(p.page);
    if (!byPath.has(p.page))
      r.failures.push(`NPM_ONLY_PENDING names ${p.page}, which is not a page`);
    else if ((stale.get(p.page) ?? 0) === 0)
      r.failures.push(
        `NPM_ONLY_PENDING names ${p.page}, which has no stale line; remove it (task ${p.task})`,
      );
  }
  return requireCounts(r, ["pages"]);
}

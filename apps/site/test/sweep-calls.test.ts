import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { walk } from "../scripts/lib/files.ts";
import { DOCS, REPO } from "../scripts/lib/paths.ts";

// The calls that a step of the sweep needs before it starts, on each docs page (review I1 and M2
// of plan 14c Task 13). The same count stood on five pages with no check, and it drifted: one
// page said 6, another 7, and the code said 8. This test reads each count of the forms below on
// each page, finds the constant of engine/sweep.ts that the count states, and holds the two
// equal. A count that the test cannot bind to a constant fails too: name the constant in the
// sentence, or the step key in the block.

const SWEEP = readFileSync(`${REPO}packages/core/src/engine/sweep.ts`, "utf8");

/** The value of `const NAME = <digits>;` in engine/sweep.ts. */
function constant(name: string): number {
  const m = new RegExp(`const ${name} = ([0-9_]+);`).exec(SWEEP);
  if (!m) throw new Error(`no constant ${name} in engine/sweep.ts`);
  return Number((m[1] ?? "").replaceAll("_", ""));
}

/** The calls of a step by its key of the sweep answer. */
const STEP_CALLS: Readonly<Record<string, string>> = {
  agentTripSignals: "AGENT_TRIP_SIGNAL_CALLS",
  goneUserGrants: "GONE_USER_CALLS",
  goneUserReceipts: "GONE_RECEIPT_CALLS",
  agentGrants: "AGENT_SWEEP_CALLS",
  agentReceipts: "AGENT_RECEIPT_SWEEP_CALLS",
};

/** The calls that the gone receipts leave for the two later agent steps. */
const RESERVE = "AGENT_SWEEP_CALLS + AGENT_RECEIPT_SWEEP_CALLS";
const callsOf = (name: string): number =>
  name === RESERVE
    ? constant("AGENT_SWEEP_CALLS") + constant("AGENT_RECEIPT_SWEEP_CALLS")
    : constant(name);

/**
 * The forms of a call count. A form with `fixed` states those constants, one for each group.
 * Each other form states the calls of the step of its sentence or its block.
 */
const FORMS: readonly { re: RegExp; fixed?: readonly string[] }[] = [
  { re: /fewer than (\d+) free calls/g },
  { re: /while (\d+) calls are free/g },
  { re: /while its (\d+) calls fit/g },
  { re: /costs at most (\d+) calls/g },
  { re: /leaves (\d+) calls for/g, fixed: [RESERVE] },
  { re: /less those (\d+)/g, fixed: [RESERVE] },
  { re: /\(F - (\d+)\) \/ (\d+)/g, fixed: ["GONE_RECEIPT_CALLS", "GONE_RECEIPT_MORE_CALLS"] },
];

/** One call count of a page: where it stands, what it says, and the constant that it states. */
interface Count {
  line: number;
  text: string;
  stated: number;
  constant: string | null;
}

/** The sentence of `block` around the index `at`. */
function sentenceAt(block: string, at: number): string {
  const start = block.lastIndexOf(". ", at) + 1;
  const end = block.indexOf(". ", at);
  return block.slice(start, end < 0 ? undefined : end);
}

/**
 * The constant of a count that is no fixed form, in this order: a constant of engine/sweep.ts
 * that the sentence names; the step key of the first cell of a table row; the one step key that
 * the block names; the words "rows of a deleted user", the step of the gone users. Else null.
 */
function bind(block: string, sentence: string): string | null {
  for (const m of sentence.matchAll(/`([A-Z][A-Z0-9_]*_CALLS)`/g))
    if (new RegExp(`const ${m[1]} = `).test(SWEEP)) return m[1] ?? null;
  const cell = /^\| `([a-zA-Z]+)` \|/.exec(block)?.[1];
  if (cell !== undefined && cell in STEP_CALLS) return STEP_CALLS[cell] ?? null;
  const keys = new Set(
    [...block.matchAll(/`([a-zA-Z]+)`/g)].map((m) => m[1] ?? "").filter((k) => k in STEP_CALLS),
  );
  if (keys.size === 1) return STEP_CALLS[[...keys][0] ?? ""] ?? null;
  if (block.includes("rows of a deleted user")) return "GONE_USER_CALLS";
  return null;
}

/** Each call count of `text`, a page source with one block on each line. */
function countsOf(text: string): Count[] {
  const out: Count[] = [];
  for (const [i, block] of text.split("\n").entries())
    for (const form of FORMS)
      for (const m of block.matchAll(form.re)) {
        const groups = m.slice(1).map(Number);
        const names = form.fixed ?? [bind(block, sentenceAt(block, m.index ?? 0))];
        for (const [k, stated] of groups.entries())
          out.push({ line: i + 1, text: m[0], stated, constant: names[k] ?? null });
      }
  return out;
}

/** The counts of `text` that differ from their constant, or that bind to none, as text. */
function wrongOf(page: string, text: string): string[] {
  return countsOf(text).flatMap((c) => {
    if (c.constant === null)
      return [`${page}:${c.line}: "${c.text}" names no constant and no step of the sweep`];
    const want = callsOf(c.constant);
    return c.stated === want
      ? []
      : [`${page}:${c.line}: "${c.text}" states ${c.stated}, not the ${want} of ${c.constant}`];
  });
}

const page = (file: string) => readFileSync(`${DOCS}docs/${file}`, "utf8");

/** The pages that state the counts today. Each one must keep at least one count. */
const NAMED = [
  "reference/routes.md",
  "reference/limits.md",
  "operations/delete-an-account.mdx",
  "guides/sweep.mdx",
  "guides/agent-grants.mdx",
];

describe("the sweep call counts of the docs (review M2 of plan 14c Task 13)", () => {
  it("binds each form to its constant, and fails a count with no constant", () => {
    const text = [
      "- It starts only while 8 calls are free (`GONE_USER_CALLS`).",
      "| `agentReceipts` | It starts only while its 2 calls fit. |",
      "A sweep with fewer than 8 free calls does not run the step.",
      "It leaves 7 calls for them. One sweep reads 1 + (F - 7) / 5 pages.",
    ].join("\n");
    expect(countsOf(text)).toEqual([
      { line: 1, text: "while 8 calls are free", stated: 8, constant: "GONE_USER_CALLS" },
      { line: 2, text: "while its 2 calls fit", stated: 2, constant: "AGENT_RECEIPT_SWEEP_CALLS" },
      { line: 3, text: "fewer than 8 free calls", stated: 8, constant: null },
      { line: 4, text: "leaves 7 calls for", stated: 7, constant: RESERVE },
      { line: 4, text: "(F - 7) / 5", stated: 7, constant: "GONE_RECEIPT_CALLS" },
      { line: 4, text: "(F - 7) / 5", stated: 5, constant: "GONE_RECEIPT_MORE_CALLS" },
    ]);
    expect(wrongOf("x.md", text)).toEqual([
      'x.md:3: "fewer than 8 free calls" names no constant and no step of the sweep',
    ]);
  });

  it.each(NAMED)("%s states each call count as engine/sweep.ts holds it", (file) => {
    const text = page(file);
    expect(countsOf(text).length, file).toBeGreaterThan(0);
    expect(wrongOf(file, text)).toEqual([]);
  });

  it("each other docs page states each call count as engine/sweep.ts holds it", () => {
    const files = walk(`${DOCS}docs/`, (p) => /\.mdx?$/.test(p))
      .map((p) => p.slice(`${DOCS}docs/`.length))
      .filter((f) => !NAMED.includes(f));
    expect(files.length).toBeGreaterThan(100);
    expect(files.flatMap((f) => wrongOf(f, page(f)))).toEqual([]);
  });
});

import { describe, expect, it } from "vitest";

/**
 * The two node:fs calls of the scan. Core's typecheck has no Node types,
 * because core runs on Workers; vitest runs in Node. A specifier in a
 * constant keeps the import out of the typecheck (ip-key-sites.test.ts).
 */
interface SourceFs {
  readdirSync(dir: URL, options: { recursive: true }): string[];
  readFileSync(file: URL, encoding: "utf8"): string;
}
const FS_MODULE = "node:fs";

/**
 * The state of an approval changes only by the writers of contract section
 * 3.1: `decideApproval` (`pending` to `approved` or `denied`, Task 5) and
 * `consumeApproval` (`approved` to `used`, Task 4). Each other update of
 * `agentApproval` (the lease of the notice of Task 3) writes no `state`.
 * The key is the file and the name of the function around the call.
 */
const STATE_WRITERS = ["agent-approval.ts:decideApproval", "agent-approval-ask.ts:consumeApproval"];

/**
 * An update of the approval model: `.update`, also with a type argument such
 * as `update<"agentApproval">(`, with the model name as the first argument.
 * The pattern spans lines and spaces, so a split call still matches.
 */
const CALL = /\.update\s*(<[^>]*>)?\s*\(\s*["'`]agentApproval["'`]/g;

/** The arguments of the call whose "(" is at `open`, as text, at depth one. */
function argsOf(text: string, open: number): string[] {
  const args: string[] = [];
  let depth = 0;
  let quote: string | null = null;
  let start = open + 1;
  for (let i = open; i < text.length; i++) {
    const ch = text.charAt(i);
    if (quote !== null) {
      if (ch === "\\") i++;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === "`") quote = ch;
    else if ("([{".includes(ch)) depth++;
    else if (")]}".includes(ch)) {
      depth--;
      if (depth === 0) {
        args.push(text.slice(start, i));
        return args;
      }
    } else if (ch === "," && depth === 1) {
      args.push(text.slice(start, i));
      start = i + 1;
    }
  }
  throw new Error("a call with no end");
}

/**
 * True when the data of the update can write `state`: a data argument that
 * is not an object literal (the scan cannot see its keys), a spread, or a
 * key `state`. A where term `{ field: "state", ... }` is no write.
 */
function writesState(data: string | undefined): boolean {
  const literal = (data ?? "").trim();
  if (!literal.startsWith("{")) return true;
  return literal.includes("...") || /(^|[{,\s])state\s*[:,}]/.test(literal);
}

/** The name of the last `function` before `at`, or "(none)". */
function functionAt(text: string, at: number): string {
  const names = [...text.slice(0, at).matchAll(/\bfunction\s*\*?\s*([A-Za-z_$][\w$]*)/g)];
  return names.at(-1)?.[1] ?? "(none)";
}

/** Each update of `agentApproval` in `text` that can write `state`, as `<file>:<function>`. */
function stateWrites(file: string, text: string): string[] {
  const out: string[] = [];
  for (const m of text.matchAll(CALL)) {
    const open = (m.index ?? 0) + m[0].indexOf("(");
    if (writesState(argsOf(text, open)[2])) out.push(`${file}:${functionAt(text, m.index ?? 0)}`);
  }
  return out;
}

describe("the writers of the approval state (plan 14c Task 5, contract section 3.1)", () => {
  it("the scan: a where term on state is no write; a state key, a spread, and a variable are", () => {
    const where =
      '[{ field: "id", op: "eq", value: id }, { field: "state", op: "eq", value: "pending" }]';
    const lease = `function lease() { return s.update("agentApproval", ${where}, { notifyDueAt: due }); }`;
    expect(stateWrites("a.ts", lease)).toEqual([]);
    const cases = [
      `function f() { s.update("agentApproval", ${where}, { state: "used", updatedAt: now }); }`,
      `function f() { s.update(\n  "agentApproval",\n  ${where},\n  { updatedAt: now, state },\n); }`,
      `function f() { tx.update<"agentApproval">("agentApproval", ${where}, data); }`,
      `function f() { s.update("agentApproval", ${where}, { ...next }); }`,
    ];
    for (const text of cases) expect(stateWrites("a.ts", text)).toEqual(["a.ts:f"]);
  });

  it("no file of the engine writes the state of an approval outside decideApproval and consumeApproval", async () => {
    const { readdirSync, readFileSync }: SourceFs = await import(/* @vite-ignore */ FS_MODULE);
    const engine = new URL("../src/engine/", import.meta.url);
    const files = readdirSync(engine, { recursive: true }).filter((file) => file.endsWith(".ts"));
    // The scan must read the writer: a list with no file finds no hit.
    expect(files).toContain("agent-approval.ts");
    const writes = files.flatMap((file) =>
      stateWrites(file, readFileSync(new URL(file, engine), "utf8")),
    );
    // The scan reads real text: it finds the decide.
    expect(writes).toContain("agent-approval.ts:decideApproval");
    expect(writes.filter((w) => !STATE_WRITERS.includes(w))).toEqual([]);
  });
});

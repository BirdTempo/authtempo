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
 * The key is the file under `src/` and the name of the top-level declaration around the
 * call. The value is the exact count of state writes in it: one each, so a
 * second write in the same function fails, and so does a write in a later
 * declaration of the file.
 */
const STATE_WRITERS: Readonly<Record<string, number>> = {
  "engine/agent-approval.ts:decideApproval": 1,
};

/**
 * The writers that a later task adds, in the form of the `later` lists of
 * Task 0. Task 4 moves `consumeApproval` to `STATE_WRITERS` with the count 1
 * and removes it here. Until then a state write in it fails the walk.
 */
const LATER: readonly string[] = ["engine/agent-approval-ask.ts:consumeApproval"];

/** The folders of `src/` that the walk reads: the engine and the routes. */
const FOLDERS = ["engine/", "http/"];

/**
 * An update call: `.update`, also with a type argument such as
 * `update<"agentApproval">(`. The pattern spans lines and spaces, so a
 * split call still matches.
 */
const CALL = /\.update\s*(<[^>]*>)?\s*\(/g;

/** A model name as a string literal: the first argument that the walk can read. */
const LITERAL = /^["'`]([A-Za-z]+)["'`]$/;

/**
 * The update calls whose first argument is not a string literal, each with
 * the reason that it cannot name `agentApproval`. The key is the file and
 * the text of the first argument. A new call of this kind fails the walk
 * until it names its model, or gets a row here with its reason.
 */
const UNREAD_MODELS: Readonly<Record<string, string>> = {
  "engine/token-use.ts: model":
    'spendUse: the parameter type is "apiToken" | "organizationToken", so the typecheck holds the model.',
  "engine/sso/expiry.ts: EXPIRY_MODEL[kind]":
    "a const map of three SSO models (ssoConnection, scimToken, ssoSetupLink), with `as const`.",
  "http/routes/operator.ts: {":
    "`api.users.update({ ... })`: a call of the users api with one object, not a storage call.",
};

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
 * key `state`, also a quoted one. A where term `{ field: "state", ... }` is
 * in the second argument, so it is no write.
 */
function writesState(data: string | undefined): boolean {
  const literal = (data ?? "").trim();
  if (!literal.startsWith("{")) return true;
  return literal.includes("...") || /(^|[{,\s])(state\s*[:,}]|["'`]state["'`]\s*:)/.test(literal);
}

/**
 * A line that starts a top-level declaration: Biome puts it at column 0, and
 * puts each line inside a body after an indent.
 */
const TOP =
  /^(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:function\*?|const|let|var|class)\s+([A-Za-z_$][\w$]*)/gm;

/** The name of the last top-level declaration that starts before `at`, or "(top level)". */
function declarationAt(text: string, at: number): string {
  const names = [...text.slice(0, at).matchAll(TOP)];
  return names.at(-1)?.[1] ?? "(top level)";
}

/** The update calls of `text`: the place of each, and its first and third arguments. */
function updatesOf(text: string): { at: number; model: string; data: string | undefined }[] {
  return [...text.matchAll(CALL)].map((m) => {
    const at = m.index ?? 0;
    const args = argsOf(text, at + m[0].length - 1);
    return { at, model: (args[0] ?? "").trim(), data: args[2] };
  });
}

/**
 * Each update call of `text` whose model is not a string literal, as `<file>: <first argument>`.
 * An object argument shows as its first line only.
 */
function unreadModels(file: string, text: string): string[] {
  return updatesOf(text)
    .filter((u) => !LITERAL.test(u.model))
    .map((u) => `${file}: ${u.model.split("\n")[0]?.trim()}`);
}

/** Each update of `agentApproval` in `text` that can write `state`, as `<file>:<declaration>`. */
function stateWrites(file: string, text: string): string[] {
  return updatesOf(text)
    .filter((u) => LITERAL.exec(u.model)?.[1] === "agentApproval" && writesState(u.data))
    .map((u) => `${file}:${declarationAt(text, u.at)}`);
}

/** The count of each entry of `list`. */
function countsOf(list: readonly string[]): Record<string, number> {
  const out: Record<string, number> = {};
  for (const key of list) out[key] = (out[key] ?? 0) + 1;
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
      `function f() { s.update("agentApproval", ${where}, { "state": "approved" }); }`,
    ];
    for (const text of cases) expect(stateWrites("a.ts", text)).toEqual(["a.ts:f"]);
  });

  it("the scan: a write in a later declaration counts for that declaration, and a model in a variable is unread", () => {
    const write = `s.update("agentApproval", [], { state: "approved" })`;
    const text = [
      "export async function decideApproval() {",
      `  await ${write};`,
      `  const inner = () => ${write};`,
      "}",
      "",
      `export const forged = (s) => ${write};`,
    ].join("\n");
    expect(countsOf(stateWrites("a.ts", text))).toEqual({
      "a.ts:decideApproval": 2,
      "a.ts:forged": 1,
    });
    const variable = `const M = "agentApproval";\nfunction f() { s.update(M, [], { state: "approved" }); }`;
    expect(unreadModels("a.ts", variable)).toEqual(["a.ts: M"]);
    expect(unreadModels("a.ts", `function f() { s.update("agentApproval", [], {}); }`)).toEqual([]);
  });

  it("no file of the engine or the routes writes the state of an approval outside the named writers, each one time", async () => {
    const { readdirSync, readFileSync }: SourceFs = await import(/* @vite-ignore */ FS_MODULE);
    const src = new URL("../src/", import.meta.url);
    const files = FOLDERS.flatMap((folder) =>
      readdirSync(new URL(folder, src), { recursive: true })
        .filter((file) => file.endsWith(".ts"))
        .map((file) => `${folder}${file}`),
    );
    // The scan must read the writer: a list with no file finds no hit.
    expect(files).toContain("engine/agent-approval.ts");
    const text = (file: string) => readFileSync(new URL(file, src), "utf8");
    // A model name that the scan cannot read hides a write: each update names its model, or
    // has a row with its reason. Each row must still match a call.
    expect(files.flatMap((file) => unreadModels(file, text(file))).sort()).toEqual(
      Object.keys(UNREAD_MODELS).sort(),
    );
    const writes = files.flatMap((file) => stateWrites(file, text(file)));
    // The scan reads real text: it finds the decide, and the count of each writer is exact.
    expect(countsOf(writes)).toEqual(STATE_WRITERS);
    for (const key of LATER) expect(Object.keys(STATE_WRITERS)).not.toContain(key);
  });
});

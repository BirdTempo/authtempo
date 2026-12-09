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
 * A write call that changes a row of the receipt model: `update`, with the
 * model name as the first argument, also with a type argument such as
 * `update<"agentReceipt">(` (ruling C30). The storage port has no other call
 * that changes a row in place. The pattern spans lines and spaces, so a
 * split call still matches.
 */
const CHANGE = /\.update\s*(<[^>]*>)?\s*\(\s*["'`]agentReceipt["'`]/g;

describe("the receipts are append-only (plan 14b Task 4, contract 3.2, spec 6.9 item 5)", () => {
  it("no file of the engine updates a receipt row", async () => {
    const { readdirSync, readFileSync }: SourceFs = await import(/* @vite-ignore */ FS_MODULE);
    const engine = new URL("../src/engine/", import.meta.url);
    const files = readdirSync(engine, { recursive: true }).filter((file) => file.endsWith(".ts"));
    // The scan must read the writer: a list with no file finds no hit.
    expect(files).toContain("agent-receipts.ts");
    const text = (file: string) => readFileSync(new URL(file, engine), "utf8");
    // The writer names the model in its insert, so the scan reads real text.
    expect(text("agent-receipts.ts")).toMatch(/\.create\(\s*"agentReceipt"/);
    // `match` of a global pattern starts at 0 for each file; `test` would keep `lastIndex`.
    const hits = files.filter((file) => text(file).match(CHANGE) !== null);
    expect(hits).toEqual([]);
  });
});

import { describe, expect, it } from "vitest";

/**
 * The two node:fs calls of the walk. Core's typecheck has no Node types,
 * because core runs on Workers; vitest runs in Node. A specifier in a
 * constant keeps the import out of the typecheck.
 */
interface WalkFs {
  readdirSync(
    dir: URL,
    options: { withFileTypes: true },
  ): { name: string; isDirectory(): boolean }[];
  readFileSync(file: URL, encoding: "utf8"): string;
}
const FS_MODULE = "node:fs";
const fs: WalkFs = await import(/* @vite-ignore */ FS_MODULE);

const SRC = new URL("../src/", import.meta.url);
/** The one file of `src` that loads a Node.js module (plan q2 ruling J10). */
const NODE_FILE = "transport-report.ts";

/** Each `.ts` file under `src`, by its path from `src`. */
function sources(): Map<string, string> {
  const files = new Map<string, string>();
  const visit = (dir: string) => {
    for (const entry of fs.readdirSync(new URL(dir, SRC), { withFileTypes: true })) {
      const path = `${dir}${entry.name}`;
      if (entry.isDirectory()) visit(`${path}/`);
      else if (entry.name.endsWith(".ts"))
        files.set(path, fs.readFileSync(new URL(path, SRC), "utf8"));
    }
  };
  visit("");
  return files;
}

/** A `node:` module name in quotes, a template, or a comment line of code. */
const NODE_TEXT = /["'`]node:/;
/** Each specifier of an `import`, `export … from`, or `import(` with a literal. */
const SPECIFIER = /(?:\bfrom\s*|\bimport\s*\(\s*|^\s*import\s+)["']([^"']+)["']/gm;

describe("Node stays in one file of core (plan q2 Task 3 row 18, ruling J10)", () => {
  const files = sources();

  it("walks the whole source tree", () => {
    // A walk that reads no file finds no Node text: the entry, the judge, and the router must be in it.
    expect(files.has(NODE_FILE)).toBe(true);
    expect(files.has("transport/judge.ts")).toBe(true);
    expect(files.has("http/router.ts")).toBe(true);
    expect(files.size).toBeGreaterThan(100);
  });

  it("only transport-report.ts holds a node: text", () => {
    const named = [...files].filter(([, text]) => NODE_TEXT.test(text)).map(([path]) => path);
    expect(named).toEqual([NODE_FILE]);
  });

  it("imports no node: module by a literal specifier, also in transport-report.ts", () => {
    const literal = [...files].flatMap(([path, text]) =>
      [...text.matchAll(SPECIFIER)]
        .map((m) => m[1] ?? "")
        .filter((s) => s.startsWith("node:"))
        .map((s) => `${path}: ${s}`),
    );
    expect(literal).toEqual([]);
  });

  it("no file of src imports transport-report", () => {
    const importers = [...files]
      .filter(([path]) => path !== NODE_FILE)
      .filter(([, text]) =>
        [...text.matchAll(SPECIFIER)].some((m) => /transport-report(\.js)?$/.test(m[1] ?? "")),
      )
      .map(([path]) => path);
    expect(importers).toEqual([]);
  });
});

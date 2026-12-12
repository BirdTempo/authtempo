import { spawnSync } from "node:child_process";
import {
  chmodSync,
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";

// release/smoke/smoke.mjs in the apps phase: an app that runs no kit holds
// no kit tool. The phase read node_modules/<tool> at the top level only, so a
// tool that a dependency brings into the hidden hoist of pnpm passed
// (rr-task3b N1 of plan 12j).
const SMOKE = fileURLToPath(new URL("../../../release/smoke/", import.meta.url));
const made: string[] = [];
afterEach(() => {
  for (const dir of made.splice(0)) rmSync(dir, { recursive: true, force: true });
});

/** Each output line of smoke.mjs in the apps phase, in a copy of the smoke app after `edit`. */
function appsRun(edit: (app: string) => void): string[] {
  const temp = mkdtempSync(join(tmpdir(), "authtempo-smoke-test-"));
  made.push(temp);
  const app = join(temp, "smoke-apps");
  cpSync(SMOKE, app, { recursive: true });
  mkdirSync(join(app, "node_modules/.pnpm"), { recursive: true });
  edit(app);
  const config = join(temp, "config.json");
  writeFileSync(config, JSON.stringify({ fixed: [[]] }));
  const r = spawnSync(process.execPath, ["smoke.mjs", config, "apps"], {
    cwd: app,
    encoding: "utf8",
  });
  return r.stdout.split("\n");
}

/** The failure lines of smoke.mjs in the apps phase, in a copy of the smoke app after `edit`. */
const appsPhase = (edit: (app: string) => void): string[] =>
  appsRun(edit).filter((l) => l.startsWith("  "));

const has = (lines: string[], text: string) => lines.some((l) => l.includes(text));

describe("the apps phase of the smoke", () => {
  it("fails a kit tool at the top level, in the hidden hoist, or in the store folder", () => {
    const tool = (path: string) => (app: string) => mkdirSync(join(app, path), { recursive: true });
    expect(
      has(
        appsPhase(() => {}),
        "vitest is installed",
      ),
    ).toBe(false);
    expect(
      has(
        appsPhase(tool("node_modules/vitest")),
        "vitest is installed in node_modules, so the apps phase proves nothing",
      ),
    ).toBe(true);
    expect(
      has(
        appsPhase(tool("node_modules/.pnpm/node_modules/vitest")),
        "vitest is installed in the hidden hoist of pnpm, so the apps phase proves nothing",
      ),
    ).toBe(true);
    expect(
      has(
        appsPhase(tool("node_modules/.pnpm/vitest@5.0.3/node_modules/vitest")),
        "vitest is installed in the store folder of pnpm, so the apps phase proves nothing",
      ),
    ).toBe(true);
  });
});

// The packed MCP server, started as an editor starts it (task 8 of the agent
// docs plan). The tarballs of 0.1.0 to 0.9.0 held no docs index, and their
// binary stopped at its start. The apps phase now starts the binary of the
// install, and asks it for initialize and one docs.search on stdio.

/** The stop line of the binary of 0.9.0, with no docs index. */
const STOP_090 =
  "authtempo-mcp: the docs index /app/node_modules/@authtempo/mcp/dist/agent/index.json is missing: run pnpm turbo run index --filter=@authtempo/mcp";

/**
 * An edit that installs a fake @authtempo/mcp at 0.1.0 with `body` as the
 * code of its binary, in the place where pnpm links a binary of a dependency.
 */
const withMcp = (body: string) => (app: string) => {
  const manifest = JSON.parse(readFileSync(join(app, "package.json"), "utf8")) as Record<
    string,
    unknown
  >;
  manifest.dependencies = { "@authtempo/mcp": "0.1.0" };
  writeFileSync(join(app, "package.json"), JSON.stringify(manifest));
  const pkg = join(app, "node_modules/@authtempo/mcp");
  mkdirSync(pkg, { recursive: true });
  writeFileSync(
    join(pkg, "package.json"),
    JSON.stringify({ name: "@authtempo/mcp", version: "0.1.0", exports: {} }),
  );
  mkdirSync(join(app, "node_modules/.bin"), { recursive: true });
  const bin = join(app, "node_modules/.bin/authtempo-mcp");
  writeFileSync(bin, `#!/usr/bin/env node\n${body}\n`);
  chmodSync(bin, 0o755);
};

/**
 * The code of a fake server on stdio. It answers initialize with `version`,
 * and docs.search with `results`. It writes its arguments to args.json beside
 * itself, so a test reads the root that the smoke gave.
 */
const server = (version: string, results: unknown[]) => `
import("node:fs").then(({ writeFileSync }) =>
  writeFileSync(process.argv[1] + ".args.json", JSON.stringify(process.argv.slice(2))),
);
let rest = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", (d) => {
  const lines = (rest + d).split("\\n");
  rest = lines.pop();
  for (const line of lines) {
    if (line.trim() === "") continue;
    const m = JSON.parse(line);
    if (m.id === undefined) continue;
    const result =
      m.method === "initialize"
        ? { protocolVersion: "2025-06-18", capabilities: {}, serverInfo: { name: "authtempo", version: ${JSON.stringify(version)} } }
        : { content: [], structuredContent: { version: "0.1", results: ${JSON.stringify(results)} } };
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: m.id, result }) + "\\n");
  }
});`;

const HIT = { path: "/docs/guides/magic-link/", title: "Magic link", heading: "Send the link" };
const mcpLines = (lines: string[]) =>
  lines.filter((l) => l.startsWith("  authtempo-mcp") || l.startsWith("  docs.search"));

describe("the packed MCP server in the apps phase", () => {
  it("fails a binary that stops before it answers, as the binary of 0.9.0 did", () => {
    const body = `process.stderr.write(${JSON.stringify(`${STOP_090}\n`)}); process.exit(2);`;
    expect(mcpLines(appsPhase(withMcp(body)))).toEqual([
      `  authtempo-mcp exited 2 before it answered initialize: ${STOP_090}`,
    ]);
  });

  it("fails a docs.search with no result, and a server of another version", () => {
    expect(mcpLines(appsPhase(withMcp(server("0.1.0", []))))).toEqual([
      '  docs.search "magic link" answered no result from the packed docs index',
    ]);
    // Fix round 1 of task 8, M3: a hit outside the docs is no answer from the docs index.
    const blog = { path: "/blog/x/", title: "X", heading: "X" };
    expect(mcpLines(appsPhase(withMcp(server("0.1.0", [HIT, blog]))))).toEqual([
      `  docs.search "magic link" answered a hit with no docs path: ${JSON.stringify(blog)}`,
    ]);
    expect(mcpLines(appsPhase(withMcp(server("0.0.0", [HIT]))))).toEqual([
      "  authtempo-mcp: initialize names the server version 0.0.0, not the packed version 0.1.0",
    ]);
  });

  it("passes a server that answers both, and counts the two answers", () => {
    let app = "";
    const lines = appsRun((dir) => {
      app = dir;
      withMcp(server("0.1.0", [HIT]))(dir);
    });
    expect(mcpLines(lines.filter((l) => l.startsWith("  ")))).toEqual([]);
    expect(lines[0]).toMatch(/ mcp=2 /);
    // The root is a new folder outside the app, as a scratch app of a person.
    const args = JSON.parse(
      readFileSync(join(app, "node_modules/.bin/authtempo-mcp.args.json"), "utf8"),
    ) as string[];
    expect(args[0]).toBe("--root");
    expect(args).toHaveLength(2);
    expect((args[1] ?? "").startsWith(app)).toBe(false);
  });
});

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { SITE_CONTENT } from "../scripts/lib/paths.ts";
import { PROMPTS_PAGE, START_PAGE } from "../src/data/prompts.ts";

// Plan "agent docs and quickstarts" Task 6. The guide "Set up an agent" works
// for a reader with the npm packages only: no clone of the repo and no build.
// @authtempo/cli and @authtempo/mcp are on npm (0.9.0), so a step that built
// the server in a clone was stale text.

const source = readFileSync(`${SITE_CONTENT}../docs/docs/guides/agents.mdx`, "utf8");
const lines = source.split("\n");

/** The lines of the `## <heading>` part, up to the next `## ` heading. */
function part(heading: string): string {
  const at = lines.indexOf(`## ${heading}`);
  if (at < 0) return "";
  const end = lines.findIndex((l, i) => i > at && l.startsWith("## "));
  return lines.slice(at + 1, end < 0 ? lines.length : end).join("\n");
}

describe("the guide guides/agents.mdx", () => {
  it("needs no clone and no build", () => {
    expect(source).not.toMatch(/\bclone\b/i);
    expect(source).not.toContain("pnpm turbo run index");
    expect(source).not.toContain("apps/site/dist");
    expect(source).not.toContain("built in this repo");
    expect(source).toContain("npx -y @authtempo/cli mcp --claude-code");
  });

  it("gives step 1 for an app with no CLI and for an app with the CLI", () => {
    const steps = part("Steps");
    expect(steps).toMatch(/^1\. .*folder of your app/m);
    expect(steps).toContain("npx -y @authtempo/cli mcp --claude-code");
    expect(steps).toContain("pnpm exec authtempo mcp --claude-code");
    expect(steps).not.toContain("pnpm turbo");
  });

  it("states Node 22.13 and five editors, with no repo in the list", () => {
    const before = part("Before you start");
    expect(before).toContain("Node 22.13 or newer");
    expect(before).not.toContain("22.18");
    expect(before).not.toMatch(/\bpnpm 12/);
    expect(before).toContain("One of five editors");
  });

  it("finds the skill pack in node_modules after one install", () => {
    const pack = part("The skill pack");
    expect(pack).toContain("pnpm add -D @authtempo/mcp");
    expect(pack).toContain("node_modules/@authtempo/mcp/skills/");
    expect(pack).not.toContain("packages/mcp/skills");
  });

  it("links the start page and the prompts page", () => {
    expect(source).toContain(`](${START_PAGE})`);
    expect(source).toContain(`](${PROMPTS_PAGE})`);
  });

  it("has a row for a session that does not show the tools", () => {
    const fails = part("If it fails");
    expect(fails).toMatch(/does not show the (authtempo )?tools/);
    expect(fails).toContain("Another `authtempo` entry");
    expect(fails).not.toContain("build @authtempo/mcp first");
  });

  // Fix round 1, C1: the npm package 0.9.0 holds no docs index, so the local server stops.
  it("explains the missing docs index of version 0.9.0 and the way out", () => {
    const row = part("If it fails")
      .split("\n")
      .find((l) => l.includes("docs index"));
    expect(row).toContain("0.9.0 and older");
    expect(row).toContain("--remote");
    expect(row).toContain("a newer version");
    expect(source).toContain("packages/mcp/src/index-reader.ts");
    expect(source).toContain("packages/mcp/package.json");
  });

  it("limits the DATABASE_URL step to the local server", () => {
    expect(part("Steps")).toMatch(/^2\. For the local server, set `DATABASE_URL`/m);
  });

  it("lists no source that the page no longer needs", () => {
    expect(source).not.toContain("packages/mcp/turbo.json");
    expect(source).toContain("packages/cli/src/editors.ts");
  });
});

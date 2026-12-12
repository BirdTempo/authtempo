import { describe, expect, it } from "vitest";
import { pageUrl } from "../scripts/check-frontmatter.ts";
import { docsPages } from "../scripts/lib/load.ts";
import { promptText } from "../scripts/lib/prompts.ts";
import { EXISTING_APP_GUIDE, PROMPTS, START_PAGE } from "../src/data/prompts.ts";

// Plan "agent docs and quickstarts" Task 7, the copy review. Each test holds
// one fix of the review, so a later edit cannot bring the fault back. One
// fact reads the same on each page, so a test reads two pages for it.

const NPM_RULE = "- Install each package from npm by its name. Never use a `workspace:*` version.";

function row(id: string) {
  const r = PROMPTS.find((p) => p.id === id);
  if (!r) throw new Error(`no prompt ${id}`);
  return r;
}

function source(url: string): string {
  const page = docsPages().find((p) => pageUrl(p.path) === url);
  if (!page) throw new Error(`no page ${url}`);
  return page.source;
}

describe("the copy review of the agent prompts", () => {
  // A migration installs `@authtempo/cli` and `@authtempo/legacy-hashes`, so it holds the npm rule too.
  it("puts the npm rule in each migrate prompt", () => {
    for (const r of PROMPTS.filter((p) => p.kind === "migrate"))
      expect(promptText(r).split("\n"), r.id).toContain(NPM_RULE);
  });

  // `migrate.plan` and `migrate.run` are tools of the local server. The remote server and a session with no server have no such tool.
  it("gives a migrate prompt a shell path when the tool is not there", () => {
    const text = promptText(row("migrate-clerk"));
    expect(text).toContain(
      "With the local server, call `migrate.plan` before each call of `migrate.run`.",
    );
    expect(text).toContain("With no such tool, run `authtempo import` with `--dry-run` first.");
  });

  // The app may not have the CLI. The prompt of the check must still run.
  it("gives the check prompt a command for an app with no CLI", () => {
    const text = promptText(row("check-deployment"));
    expect(text).toContain("Run `authtempo check <base url>`");
    expect(text).toContain("With no CLI in the app, run `npx -y @authtempo/cli check <base url>`.");
  });

  // The page of the post-quantum guide explains and has no step. The one step that changes a key is in the key rotation guide.
  it("sends the post-quantum prompt to the page that has the steps", () => {
    const text = promptText(row("post-quantum"));
    expect(text).toContain("https://authtempo.com/docs/operations/key-rotation/index.md");
    expect(text).toContain("The guide explains the checks and has no steps.");
  });

  // The guide of the MCP server starts from "an auth app on a Cloudflare Worker". A prompt promises only what the page holds.
  it("tells the agent that the MCP server guide assumes a Worker", () => {
    const text = promptText(row("mcp-server"));
    expect(text).toContain(
      "The guide assumes authtempo on a Cloudflare Worker. If the app runs on Node or Bun, tell me before you go on.",
    );
  });
});

describe("the copy review of the pages", () => {
  // `git check-ignore` of step 4 needs a repository, and the prompt stops without one.
  it("lists the git repository in Before you start of the existing-app guide", () => {
    const text = source(EXISTING_APP_GUIDE);
    const part = text.slice(text.indexOf("## Before you start"), text.indexOf("## Steps"));
    expect(part).toContain("- A git repository.");
  });

  // `authtempo init --stack node` writes a `.ts` entry, which Node runs from 22.18.
  it("states Node 22.18 for the node stack on the page of the prompt", () => {
    const text = source(START_PAGE);
    const part = text.slice(text.indexOf("## Before you start"), text.indexOf("## Steps"));
    expect(part).toContain("Node 22.13 or newer");
    expect(part).toContain("The `node` stack runs a `.ts` file, so it needs Node 22.18 or newer.");
  });
});

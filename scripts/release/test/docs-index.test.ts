import { describe, expect, it } from "vitest";
import {
  DOCS_INDEX_FILE,
  DOCS_INDEX_PACKAGE,
  docsIndexFailures,
  SKILLS_FILE,
} from "../src/lib/docs-index.ts";

// The docs index of the packed @authtempo/mcp (task 8 of the agent docs plan).
// The tarballs of 0.1.0 to 0.9.0 held no dist/agent/index.json, so the local
// server that `authtempo mcp --<editor>` writes stopped at its start.

/** One page of the agent index, in the form of the format of @authtempo/mcp. */
const page = (path: string) => ({
  path,
  title: "Docs",
  description: "The docs.",
  type: "reference",
  group: "",
  sources: [],
  markdown: "# Docs",
  links: [],
});

/** The text of an agent index with `paths` as its pages. */
const indexText = (paths: string[]) =>
  JSON.stringify({
    header: {
      format: 1,
      commit: "abc",
      builtFrom: "apps/site",
      pages: paths.length,
      sections: 0,
      versions: ["0.9"],
      terms: {},
      bindings: [],
    },
    pages: paths.map(page),
    sections: [],
  });

const SKILLS = JSON.stringify([{ name: "check-deployment", markdown: "# Check" }]);
const FILES = ["package.json", DOCS_INDEX_FILE, SKILLS_FILE, "skills/check-deployment/SKILL.md"];
const run = (change: Partial<Parameters<typeof docsIndexFailures>[0]> = {}) =>
  docsIndexFailures({
    files: FILES,
    index: indexText(["/docs/", "/docs/start/"]),
    skills: SKILLS,
    ...change,
  });

describe("the docs index of the packed MCP server", () => {
  it("names the package and the two files that the copy of the index writes", () => {
    expect(DOCS_INDEX_PACKAGE).toBe("@authtempo/mcp");
    expect(DOCS_INDEX_FILE).toBe("dist/agent/index.json");
    expect(SKILLS_FILE).toBe("dist/agent/skills.json");
  });

  it("passes an index that the parser of the format reads, with its skill pack", () => {
    expect(run()).toEqual({ failures: [], pages: 2, skills: 1 });
  });

  it("fails a tarball with no index or no skill pack", () => {
    expect(run({ index: null }).failures).toEqual([
      "the tarball lacks dist/agent/index.json, so the local MCP server from npm cannot start",
    ]);
    expect(run({ skills: null }).failures).toEqual([
      "the tarball lacks dist/agent/skills.json, the skill pack of the docs index",
    ]);
  });

  it("fails an index that the parser of the format refuses", () => {
    expect(run({ index: "{" }).failures).toEqual([
      "dist/agent/index.json: the agent index is not JSON: Expected property name or '}' in JSON at position 1 (line 1 column 2)",
    ]);
    const cut = JSON.parse(indexText(["/docs/"])) as { header: { pages: number } };
    cut.header.pages = 2;
    expect(run({ index: JSON.stringify(cut) }).failures).toEqual([
      "dist/agent/index.json: the agent index is not valid: header.pages: header.pages differs from the number of pages",
    ]);
  });

  it("fails an index with no page", () => {
    const r = run({ index: indexText([]) });
    expect(r.failures).toHaveLength(1);
    expect(r.failures[0]).toMatch(
      /^dist\/agent\/index\.json: the agent index is not valid: pages: /,
    );
    expect(r.pages).toBe(0);
  });

  it("fails a skill pack that is no list of skills, or that differs from the packed skills", () => {
    expect(run({ skills: "{}" }).failures).toEqual([
      "dist/agent/skills.json is not a JSON list of { name, markdown }",
    ]);
    expect(run({ skills: "[" }).failures).toEqual([
      "dist/agent/skills.json is not a JSON list of { name, markdown }",
    ]);
    expect(run({ skills: "[]" }).failures).toEqual(["dist/agent/skills.json holds no skill"]);
    const other = JSON.stringify([{ name: "other", markdown: "# Other" }]);
    expect(run({ skills: other }).failures).toEqual([
      "dist/agent/skills.json holds the skills other, and the tarball holds check-deployment under skills/",
    ]);
    expect(run({ files: FILES.filter((f) => !f.startsWith("skills/")) }).failures).toEqual([
      "dist/agent/skills.json holds the skills check-deployment, and the tarball holds none under skills/",
    ]);
  });
});

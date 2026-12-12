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

/** A full commit, as git archive writes it into the release copy. */
const COMMIT = "5a02a1e19d6f3b0c7e8a9b1c2d3e4f5a6b7c8d9e";

/** The text of an agent index with `paths` as its pages. */
const indexText = (paths: string[], commit = COMMIT) =>
  JSON.stringify({
    header: {
      format: 1,
      commit,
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
/** The packed texts by path; a test changes one of them, or the file list. */
const run = (
  change: {
    files?: string[];
    index?: string | null;
    skills?: string | null;
    skill?: string | null;
  } = {},
) => {
  const texts: Record<string, string | null> = {
    [DOCS_INDEX_FILE]:
      "index" in change ? (change.index ?? null) : indexText(["/docs/", "/docs/start/"]),
    [SKILLS_FILE]: "skills" in change ? (change.skills ?? null) : SKILLS,
    "skills/check-deployment/SKILL.md": "skill" in change ? (change.skill ?? null) : "# Check",
  };
  const files = change.files ?? FILES;
  return docsIndexFailures({
    files,
    read: (path) => (files.includes(path) ? (texts[path] ?? null) : null),
  });
};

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

  // Fix round 1 of task 8, M1: the release copy has no .git, so the index
  // named the commit "unknown". git archive now fills it.
  it("fails an index that names no full commit", () => {
    for (const commit of ["unknown", "5a02a1e19", COMMIT.toUpperCase()])
      expect(run({ index: indexText(["/docs/"], commit) }).failures, commit).toEqual([
        `dist/agent/index.json names the commit ${commit}, not the 40 hex digits of the commit of the release`,
      ]);
  });

  // Fix round 1 of task 8, M2: the names alone passed a pack with old text.
  it("fails a skill pack whose text differs from the packed skill", () => {
    expect(run({ skill: "# Check, an older text" }).failures).toEqual([
      "dist/agent/skills.json holds another text of the skill check-deployment than skills/check-deployment/SKILL.md",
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

// The docs index of the packed MCP server (task 8 of the agent docs plan,
// 2026-12-12). The local server that `authtempo mcp --<editor>` writes into an
// editor config is `npx -y @authtempo/mcp@<version>`. Its binary reads
// dist/agent/index.json and stops at its start without it. The tarballs of
// 0.1.0 to 0.9.0 held no index, because the release build ran no index task.
// check-pack holds each release tarball to this rule, and verify-published
// holds the published tarball to it. The index is read with the parser of the
// format itself, the one that the binary runs, so a file that the binary
// refuses never passes here.
import { parseAgentIndex } from "../../../../packages/mcp/src/index-format.ts";

/** The released package that ships the docs index. */
export const DOCS_INDEX_PACKAGE = "@authtempo/mcp";

/** The agent index that the binary reads by default (packages/mcp/src/bin/authtempo-mcp.ts). */
export const DOCS_INDEX_FILE = "dist/agent/index.json";

/** The skill pack that copy-index.mjs writes beside the index. */
export const SKILLS_FILE = "dist/agent/skills.json";

/** The packed folder of the skills, one folder with a SKILL.md for each skill. */
const SKILL_FILE = /^skills\/([^/]+)\/SKILL\.md$/;

/** The commit of a release index: git archive fills it into the release copy (fix round 1 of task 8, M1). */
const FULL_COMMIT = /^[0-9a-f]{40}$/;

/** The packed text of SKILL.md of a skill. */
export const skillFile = (name: string): string => `skills/${name}/SKILL.md`;

export interface DocsIndexInput {
  /** Each file path of the tarball, under package/. */
  files: readonly string[];
  /** The packed text of a file of the tarball, or null when the tarball lacks it. */
  read: (path: string) => string | null;
}

/** The files whose text docsIndexFailures reads from a tarball with `files`. */
export const docsIndexReads = (files: readonly string[]): string[] =>
  files.filter((f) => f === DOCS_INDEX_FILE || f === SKILLS_FILE || SKILL_FILE.test(f));

/**
 * The failures of the docs index and the skill pack of one packed
 * @authtempo/mcp, with the page count of the index and the skill count of the
 * pack. The parser of the format refuses an index with no page. The index
 * names the full commit of the release. The skill pack holds the text of each
 * packed skills/<name>/SKILL.md, and no other skill, so a stale pack fails.
 */
export function docsIndexFailures(input: DocsIndexInput): {
  failures: string[];
  pages: number;
  skills: number;
} {
  const failures: string[] = [];
  let pages = 0;
  let skills = 0;
  const index = input.read(DOCS_INDEX_FILE);
  if (index === null)
    failures.push(
      `the tarball lacks ${DOCS_INDEX_FILE}, so the local MCP server from npm cannot start`,
    );
  else
    try {
      const parsed = parseAgentIndex(index);
      pages = parsed.pages.length;
      // The version tool answers this commit. "unknown" names no source.
      if (!FULL_COMMIT.test(parsed.header.commit))
        failures.push(
          `${DOCS_INDEX_FILE} names the commit ${parsed.header.commit}, not the 40 hex digits of the commit of the release`,
        );
    } catch (error) {
      failures.push(
        `${DOCS_INDEX_FILE}: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  const pack = input.read(SKILLS_FILE);
  if (pack === null)
    failures.push(`the tarball lacks ${SKILLS_FILE}, the skill pack of the docs index`);
  else {
    let value: unknown;
    try {
      value = JSON.parse(pack);
    } catch {
      value = null;
    }
    // The form that the remote Worker reads (parseSkills of packages/mcp/src/worker.ts).
    const list =
      Array.isArray(value) &&
      value.every(
        (s) =>
          typeof s === "object" &&
          s !== null &&
          typeof (s as { name?: unknown }).name === "string" &&
          typeof (s as { markdown?: unknown }).markdown === "string",
      )
        ? (value as { name: string; markdown: string }[])
        : null;
    if (list === null) failures.push(`${SKILLS_FILE} is not a JSON list of { name, markdown }`);
    else if (list.length === 0) failures.push(`${SKILLS_FILE} holds no skill`);
    else {
      skills = list.length;
      const named = list.map((s) => s.name).sort();
      const packed = input.files
        .map((f) => SKILL_FILE.exec(f)?.[1])
        .filter((n): n is string => n !== undefined)
        .sort();
      if (named.join("\n") !== packed.join("\n"))
        failures.push(
          `${SKILLS_FILE} holds the skills ${named.join(", ")}, and the tarball holds ${packed.join(", ") || "none"} under skills/`,
        );
      // copy-index.mjs writes each markdown from the same SKILL.md (readSkills of index-reader.ts).
      else
        for (const s of list)
          if (input.read(skillFile(s.name)) !== s.markdown)
            failures.push(
              `${SKILLS_FILE} holds another text of the skill ${s.name} than ${skillFile(s.name)}`,
            );
    }
  }
  return { failures, pages, skills };
}

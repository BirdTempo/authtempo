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

export interface DocsIndexInput {
  /** Each file path of the tarball, under package/. */
  files: readonly string[];
  /** The packed text of DOCS_INDEX_FILE, or null when the tarball lacks it. */
  index: string | null;
  /** The packed text of SKILLS_FILE, or null when the tarball lacks it. */
  skills: string | null;
}

/**
 * The failures of the docs index and the skill pack of one packed
 * @authtempo/mcp, with the page count of the index and the skill count of the
 * pack. The parser of the format refuses an index with no page. The names of
 * the skill pack must equal the skill folders of the tarball, so a stale pack fails.
 */
export function docsIndexFailures(input: DocsIndexInput): {
  failures: string[];
  pages: number;
  skills: number;
} {
  const failures: string[] = [];
  let pages = 0;
  let skills = 0;
  if (input.index === null)
    failures.push(
      `the tarball lacks ${DOCS_INDEX_FILE}, so the local MCP server from npm cannot start`,
    );
  else
    try {
      pages = parseAgentIndex(input.index).pages.length;
    } catch (error) {
      failures.push(
        `${DOCS_INDEX_FILE}: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  if (input.skills === null)
    failures.push(`the tarball lacks ${SKILLS_FILE}, the skill pack of the docs index`);
  else {
    let value: unknown;
    try {
      value = JSON.parse(input.skills);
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
        ? (value as { name: string }[])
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
    }
  }
  return { failures, pages, skills };
}

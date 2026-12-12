// The commit that the docs index names (fix round 1 of task 8 of the agent
// docs plan, M1). The version tool of the MCP server answers it.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";

/** The tracked file that git archive fills, from the repository root (export-subst in .gitattributes). */
export const COMMIT_FILE = "apps/site/src/data/commit.txt";

/** The text of COMMIT_FILE in a checkout. test/commit.test.ts holds it and the attribute. */
export const COMMIT_TEMPLATE = "$Format:%H$";

const FULL_COMMIT = /^[0-9a-f]{40}$/;

const readText = (path: string): string | null => {
  try {
    return readFileSync(path, "utf8");
  } catch {
    return null;
  }
};

/**
 * The commit of the tree at `repo`. The release copy is a git archive with no
 * .git, and git writes the commit into COMMIT_FILE there. The file comes
 * first: a release copy in a folder of another repository would get the
 * commit of that repository from git. In a checkout the file holds
 * COMMIT_TEMPLATE, so git gives the commit. With neither, "unknown", which
 * check-pack fails in a release tarball of @authtempo/mcp.
 */
export function commitOf(repo: string, read: (path: string) => string | null = readText): string {
  const archived = (read(join(repo, COMMIT_FILE)) ?? "").trim();
  if (FULL_COMMIT.test(archived)) return archived;
  try {
    return execFileSync("git", ["rev-parse", "HEAD"], {
      cwd: repo,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
  } catch {
    return "unknown";
  }
}

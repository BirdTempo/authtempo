import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { COMMIT_FILE, COMMIT_TEMPLATE, commitOf } from "../scripts/lib/commit.ts";
import { REPO } from "../scripts/lib/paths.ts";

// The commit of the docs index (fix round 1 of task 8 of the agent docs plan,
// M1, and A-M2 of the final review). The release copy is a git archive with
// no .git, and git writes the commit into COMMIT_FILE there. A 40-hex text in
// the tracked file would name a wrong commit in each build, and a lost
// attribute would leave "unknown" in the packed index.
const git = (...args: string[]) =>
  execFileSync("git", args, { cwd: REPO, encoding: "utf8" }).trim();

describe("the commit of the docs index", () => {
  it("tracks the template of git archive in the file, with export-subst", () => {
    expect(COMMIT_FILE).toBe("apps/site/src/data/commit.txt");
    expect(COMMIT_TEMPLATE).toBe("$Format:%H$");
    expect(readFileSync(join(REPO, COMMIT_FILE), "utf8")).toBe(`${COMMIT_TEMPLATE}\n`);
    expect(git("check-attr", "export-subst", COMMIT_FILE)).toBe(
      `${COMMIT_FILE}: export-subst: set`,
    );
  });

  it("gives the git HEAD in a checkout", () => {
    expect(commitOf(REPO)).toBe(git("rev-parse", "HEAD"));
  });

  it("gives the commit that git archive wrote, and unknown with neither", () => {
    const sha = "1c30b1ddc58b65396c1f2931a59a2f83d3406d42";
    expect(commitOf("/no/such/tree/", () => `${sha}\n`)).toBe(sha);
    expect(commitOf("/no/such/tree/", () => `${COMMIT_TEMPLATE}\n`)).toBe("unknown");
  });
});

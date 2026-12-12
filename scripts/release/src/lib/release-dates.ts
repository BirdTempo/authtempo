// The rows of RELEASE_DATES: step 4 of "At each release" in
// docs/release/RUNBOOK.md. The site build fails on a changelog version with no
// row (apps/site/scripts/build-feed.ts). The rehearsal writes the rows of the
// planned publish. The dry run writes the rows of its next minor in its copy,
// because its build runs the index task of @authtempo/mcp, which builds the
// site (task 8 of the agent docs plan, 2026-12-12).
import { entryKey } from "../../../../apps/site/scripts/lib/feed.ts";

/** The file of RELEASE_DATES, by the path from the root. */
export const DATES_FILE = "apps/site/src/data/releases.ts";

/** The literal of RELEASE_DATES in its file: the head, the rows, and the end. */
const DATES = /(export const RELEASE_DATES: Readonly<Record<string, string>> = \{)([^}]*)(\};)/;

/** The key of RELEASE_DATES of each name at `version`, in the form of the feed. */
export const releaseKeys = (names: readonly string[], version: string): string[] =>
  names.map((name) => entryKey(name, version));

/** The source of releases.ts with one row of `time` for each key, after the rows it holds. */
export function withReleaseDates(source: string, keys: readonly string[], time: string): string {
  const m = DATES.exec(source);
  if (m === null)
    throw new Error(
      `${DATES_FILE} has no RELEASE_DATES literal of the form that the rehearsal reads`,
    );
  const rows = (m[2] ?? "")
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l !== "");
  for (const key of keys) {
    if (rows.some((l) => l.startsWith(`${JSON.stringify(key)}:`)))
      throw new Error(`RELEASE_DATES already holds ${key}`);
    rows.push(`${JSON.stringify(key)}: ${JSON.stringify(time)},`);
  }
  const body = `${m[1]}\n${rows.map((l) => `  ${l}`).join("\n")}\n${m[3]}`;
  return source.replace(DATES, () => body);
}

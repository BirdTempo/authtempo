// The manifest of the counted files (ruling G3 of the review of Task 3, plan
// 2026-12-12-site-analytics). The Worker counts a read only when the answer is
// 200 and the path is a row of dist/count-manifest.json. So an invented path
// never reaches a count, also when an asset rule answers it with 200. The
// path rule of worker/count.ts accepts each path of a pattern, such as a token
// in a folder name; the manifest accepts only the files of the build.
//
// This check holds the manifest to dist both ways: each agent file of dist
// has a row, and each row is an agent file of dist. The rule of an agent file
// is fileKind of worker/count.ts, the rule of the count. build-agent.ts writes
// the rows from the lists of the files that it writes, so the two sources meet
// only here. The deploy guard runs this check, because the bundle of the
// Worker reads the manifest of the dist that the deploy uploads.
import { fileKind } from "../worker/count.ts";
import { type CheckReport, requireCounts } from "./lib/report.ts";

/** The file of dist that holds the counted paths. */
export const MANIFEST_FILE = "count-manifest.json";
/**
 * The ignore file of the assets: wrangler 4.148.0 and miniflare 5.20261006.1
 * read `.assetsignore` in the assets folder (createAssetsIgnoreFunction, read
 * 2026-12-12). It keeps the manifest out of the upload: the bundle holds the
 * list, and no reader needs the file.
 */
export const ASSETS_IGNORE = ".assetsignore";

/**
 * The manifest check. `manifest` is the parsed dist/count-manifest.json, or
 * null when the file is missing. `files` is each file of dist, relative to
 * dist. `ignore` is the text of dist/.assetsignore, or null.
 */
export function checkCountManifest(input: {
  manifest: unknown;
  files: ReadonlySet<string>;
  ignore: string | null;
}): CheckReport {
  const agent = [...input.files].map((f) => `/${f}`).filter((p) => fileKind(p) !== null);
  const r: CheckReport = {
    name: "check-count-manifest",
    counts: { rows: 0, files: agent.length },
    failures: [],
  };
  // The bundle reads the manifest; the assets must not serve it.
  const ignored = (input.ignore ?? "").split("\n").map((l) => l.trim());
  if (!ignored.includes(MANIFEST_FILE))
    r.failures.push(
      `dist/${ASSETS_IGNORE} does not list ${MANIFEST_FILE}, so the upload makes it public`,
    );
  if (input.manifest === null) {
    r.failures.push(`dist/${MANIFEST_FILE} is missing`);
    return r;
  }
  if (!Array.isArray(input.manifest) || input.manifest.some((p) => typeof p !== "string")) {
    r.failures.push(`dist/${MANIFEST_FILE} is not a list of paths`);
    return r;
  }
  const rows = input.manifest as string[];
  r.counts.rows = rows.length;
  const times = new Map<string, number>();
  for (const row of rows) times.set(row, (times.get(row) ?? 0) + 1);
  for (const [row, n] of times) {
    if (n > 1) r.failures.push(`the manifest lists ${row} ${n} times`);
    if (fileKind(row) === null) r.failures.push(`the manifest lists ${row}; it is no agent file`);
    if (!input.files.has(row.slice(1)))
      r.failures.push(`the manifest lists ${row}; dist has no such file`);
  }
  for (const path of agent)
    if (!times.has(path))
      r.failures.push(`dist${path} is an agent file; the manifest has no row for it`);
  return requireCounts(r, ["rows", "files"]);
}

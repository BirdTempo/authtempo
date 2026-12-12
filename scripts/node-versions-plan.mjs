// The rules of scripts/node-versions.mjs with no side effect, so a test can
// import them (scripts/release/test/node-versions.test.ts). This file runs on
// Node 22.0.0, the lowest promise of a released package. So it is plain
// JavaScript: Node strips types by default only from 22.18.0.

// The versions that the promise covers. The engines ">=22" and ">=22.13" cover
// each newer line too: 23, 24, 25, 26, and later. The job runs the floors, the
// first version of the lines 23 and 24 with node:sqlite, and 24.7.0.
//
// The text ">=22.13" also covers Node 23.0.0 to 23.3.0, and SQLite does not
// work there: node:sqlite needs the flag --experimental-sqlite until 23.4.0. On
// 2026-12-04, this script failed on 23.0.0, 23.1.0, 23.2.0, and 23.3.0 for that
// cause only: each entry loads, and the memory flows pass. No step runs them.
// The owner kept engines as it is on 2026-12-06: Node 23 gets no more fixes, and
// only the SQLite entry fails there. The docs name 22.13 to 22.x and 23.4 or
// newer for node:sqlite instead.

/** The first Node with ML-DSA-44 in Web Crypto. Core names it in its ConfigError. */
export const ML_DSA_FLOOR = "24.7.0";

/**
 * What a run on each Node must count, from the newest row that is not above
 * the running version. The numbers are written by hand on purpose: a check
 * that does not run in silence gives another number, and the run fails. A new
 * released package or a new export changes `packages`, `entries`, and `checks`
 * here in the same commit, and node-versions.test.ts names the new numbers.
 *
 * `checks` is `entries` plus the checks of the flows. Counted 2026-12-04.
 * Plan q2 Task 3 (2026-12-12) adds the entry `@authtempo/core/transport-report`
 * on each row: one more entry, and so one more check. Core promises `>=22`,
 * and the entry loads on each Node: it loads its Node modules only on Node.
 *
 * A flow is one algorithm on one adapter: 6 checks.
 *
 * - 22.0.0: no node:sqlite and no CLI, because their floor is 22.13. So 3
 *   flows on the memory adapter and 1 ML-DSA refusal: 54 + 18 + 1.
 * - 22.13.0: 3 flows and 1 refusal on each of 2 adapters, and 4 CLI checks:
 *   80 + 36 + 2 + 4.
 * - 24.7.0: ML-DSA-44 is a fourth algorithm, and core refuses nothing:
 *   80 + 48 + 4.
 */
export const REQUIRED_CHECKS = [
  { from: "22.0.0", packages: 22, entries: 54, checks: 73 },
  { from: "22.13.0", packages: 27, entries: 80, checks: 122 },
  { from: "24.7.0", packages: 27, entries: 80, checks: 132 },
];

/** -1, 0, or 1 for two versions of the form x.y.z. */
export function compareVersions(a, b) {
  const pa = a.split(".").map(Number);
  const pb = b.split(".").map(Number);
  for (let k = 0; k < 3; k++) {
    const d = (pa[k] ?? 0) - (pb[k] ?? 0);
    if (d !== 0) return Math.sign(d);
  }
  return 0;
}

/** "22.13.0" from ">=22.13". Another form stops the run: its floor is not known. */
export function floorOf(range) {
  const m = /^>=(\d+)(?:\.(\d+))?(?:\.(\d+))?$/.exec(range ?? "");
  if (m === null) throw new Error(`the engines range ${range} is not ">=<version>"`);
  return `${m[1]}.${m[2] ?? 0}.${m[3] ?? 0}`;
}

/**
 * The packages that promise `version`, each of their entries, the packages
 * that do not promise it, and the row that the run must reach.
 */
export function planOf(version, manifests) {
  const promised = [];
  const notPromised = [];
  const entries = [];
  for (const { name, engines, exports } of manifests) {
    if (compareVersions(floorOf(engines?.node), version) > 0) {
      notPromised.push(`${name} ${engines.node}`);
      continue;
    }
    const subpaths = Object.keys(exports ?? {});
    if (subpaths.length === 0) throw new Error(`${name} has no exports map`);
    promised.push(name);
    for (const subpath of subpaths) entries.push(name + subpath.slice(1));
  }
  const required = REQUIRED_CHECKS.filter((r) => compareVersions(r.from, version) <= 0).sort(
    (a, b) => compareVersions(b.from, a.from),
  )[0];
  return { promised, notPromised, entries, required };
}

/** The summary line, the failures, and the exit code of a run. */
export function verdictOf(run, required) {
  const failures = [...run.failures];
  if (required === undefined) failures.push(`no row of REQUIRED_CHECKS covers Node ${run.version}`);
  else {
    if (run.packages !== required.packages)
      failures.push(`the run read ${run.packages} packages, not ${required.packages}`);
    if (run.entries !== required.entries)
      failures.push(`the run loaded ${run.entries} entries, not ${required.entries}`);
    if (run.checks !== required.checks)
      failures.push(`the run made ${run.checks} checks, not ${required.checks}`);
  }
  const word = failures.length === 0 ? "PASS" : "FAIL";
  return {
    code: failures.length === 0 ? 0 : 1,
    line: `node-versions: ${word} node=${run.version} packages=${run.packages} entries=${run.entries} checks=${run.checks} failures=${failures.length}`,
    failures,
  };
}

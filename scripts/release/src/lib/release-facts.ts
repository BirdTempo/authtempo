// The facts of the release that more than one file reads (plan 12j). Each
// consumer imports the value from here, so a change happens in one place.

/** The release workflow under .github/workflows/. Read by check-workflows and the runbook test. */
export const WORKFLOW_FILE = "release.yml";

/** The workflow of each pull request and each push to main. Read by check-workflows and the runbook test. */
export const CI_FILE = "ci.yml";

/**
 * The weekly workflow that runs the fact checks of the compare pages 30 days
 * ahead (ruling S8 of the site update, 2026-12-12). Read by check-workflows.
 */
export const FACTS_FILE = "facts-age.yml";

/**
 * The run by hand of the job check of release.yml with no publish: the
 * install, the warm step, the build, and the dry run of the tarballs on a
 * runner, before a tag (fix round 1 of Task 6 of the tutorials plan, ruling
 * T3). Read by check-workflows and the runbook test.
 */
export const DRY_RUN_FILE = "release-dry-run.yml";

/** The GitHub environment of the publish job, with the owner as the required reviewer. Read by check-workflows and the runbook test. */
export const ENVIRONMENT = "release";

/**
 * The version of the first release (spec 33 item 1.2). A patch at 0.0.0
 * gives 0.0.1, so three checks refuse a release at 0.0.x (rulings 28, 30,
 * and 31 of plan 12j). The version pull request fails check-packages. The
 * tag v0.0.x fails check-tag. A released package at 0.0.x in the release copy
 * fails check-pack. The site check check-policy-pages holds the versioning
 * page to this value.
 */
export const FIRST_RELEASE = "0.1.0";

/** The prefix of the release tag `v<version>`. Read by check-tag, check-workflows, check-records, and the runbook test. */
export const TAG_PREFIX = "v";

/**
 * The base of check-records on main before the first release tag (ruling 67
 * of plan 12j, Major 2). A push to main and a tag of a main commit have a
 * merge base equal to HEAD, so a compare with it reads no change. Then
 * check-records compares with the newest release tag before HEAD, or with
 * this commit while no tag exists. It is the merge commit of plan 12j on
 * main (2026-10-31), so the advisory record of the lane counts too. Before
 * that merge it was the base of the 12j lane. A test holds
 * it to an ancestor of HEAD.
 */
export const RECORDS_BASE = "b674db1626c8313c920db600d2b8d5a65a4c798d";

/**
 * The scope of each released name. Read by dry-run and publish. npm and pnpm
 * send a scoped name to the scope registry of an npmrc, not to --registry. The
 * review of Task 6 (M1) read that `npm login --scope=@authtempo` writes such a line.
 */
export const SCOPE = "@authtempo";

/** The public registry, where the publish job publishes. Read by publish and verify-published. */
export const PUBLIC_REGISTRY = "https://registry.npmjs.org/";

/** The lowest npm that publishes by trusted publishing. Read by publish, check-workflows, and the runbook test. */
export const NPM_FLOOR = "11.5.1";

/**
 * The lowest Node that builds and tests in the workflows, and the lowest one of
 * a contributor. Read by check-workflows and by the tests of the runbook and
 * CONTRIBUTING.md. The release check of both workflows runs the tests of
 * ML-DSA-44, which Node has from 24.7.0 (2026-12-04). It was 22.18.0 before,
 * where Node strips types by default. npm trusted publishing needs 22.14.0.
 * The floor of a user of a package is in its engines field, not here.
 */
export const NODE_FLOOR = "24.7.0";

/**
 * The Node versions of the job node-versions of ci.yml, in the order of its
 * steps. They are each floor of the engines of a released package, the newest
 * Node 22 with OpenSSL 3.5 (22.24.0, the Node 22 that most apps run; final
 * review M7 of plan q2, nodejs.org/dist/index.json read 2026-12-13), the first
 * Node 23 with node:sqlite and no flag, the start of the Node 24 line, and the
 * first Node with ML-DSA-44. Node adds an API to an old line and to a new line
 * at different times, so a pass on 22.13.0 does not prove 24.0.0.
 * node-versions.test.ts holds the list to the manifests, and
 * scripts/node-versions-plan.mjs says which versions the promise covers. Read
 * by check-workflows, which gives each step its exact version.
 */
export const PACKAGE_NODES = [
  "22.0.0",
  "22.13.0",
  "22.24.0",
  "23.4.0",
  "24.0.0",
  "24.7.0",
] as const;

/**
 * The Node versions of the job node-versions that run the transport part only
 * (`node scripts/node-versions.mjs <version> --transport`), after the steps of
 * PACKAGE_NODES (ruling J32 of plan q2, 2026-12-13). They are the versions that
 * only a local Homebrew build had measured: the official build of each is
 * measured here, so one version has both measures. They are no floor and no
 * edge of a promise, so they are not in PACKAGE_NODES: that list holds the
 * versions where each entry and each flow must run, and a docs page reads it.
 * Newer patches exist (24.24.0 and 26.15.0, nodejs.org/dist/index.json read
 * 2026-12-13); these stay, so the two builds of one version can be compared.
 */
export const TRANSPORT_NODES = ["24.21.0", "26.10.0"] as const;

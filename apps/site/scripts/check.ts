// The site checks of plan 11a, on the real tree. `pnpm test` runs it after
// `astro build`, so every check that reads dist reads a build that is newer
// than the change. Each check prints one summary line. The run fails when one
// check fails, and the last line counts the checks that passed.
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { ALL_CHECK_CODES } from "@authtempo/cli";
import { COMMANDS } from "@authtempo/cli/program";
import { COMPAT_MIGRATION_NAMES } from "@authtempo/compat-better-auth";
import {
  ERRORS,
  GUIDES,
  LIMITS_FROM_SETTINGS,
  OAUTH_ERRORS,
  SCHEMA_VERSION,
} from "@authtempo/core";
import { STORAGE_ERROR_CODES } from "@authtempo/core/errors";
import { EVENTS, LIMIT_FAMILIES } from "@authtempo/core/observe";
import { openApiDocument, openApiJson, openApiReferenceOptions } from "@authtempo/core/openapi";
import { FIELD_KINDS } from "@authtempo/core/redact";
import { ROUTES } from "@authtempo/core/routes";
import { CONFLICT_REASONS, PROVIDER_FILES } from "@authtempo/import";
import { readChangelogFiles } from "../src/data/changelogs.ts";
import { COMPARE_ROWS, otherNames } from "../src/data/compare.ts";
import { CLERK_ROWS } from "../src/data/compare-clerk.ts";
import { matrixClaims } from "../src/data/compare-matrix.ts";
import { FEATURES, PACKAGE_EXEMPT, PACKAGE_FEATURES } from "../src/data/features.ts";
import { ICON_NAMES } from "../src/data/icons.ts";
import { expectedJsonLd } from "../src/data/json-ld.ts";
import {
  INIT_COMMAND,
  NPM_ONLY_ALLOW,
  NPM_ONLY_PENDING,
  NPM_ONLY_RULES,
} from "../src/data/npm-only.ts";
import { PROMPTS } from "../src/data/prompts.ts";
import { FEED_START, RELEASE_DATES } from "../src/data/releases.ts";
import { REPO_ROOT } from "../src/data/repo.ts";
import { SITE } from "../src/data/site.ts";
import { TAG_SRC, tagSetupText } from "../src/data/site-analytics.ts";
import {
  CHANGELOG_EMPTY,
  INIT_INSTALL_PAGES,
  PRE_RELEASE_EXEMPT,
  PRE_RELEASE_PATTERN,
  PRE_RELEASE_SENTENCES,
  REGISTRY_INSTALL,
  RESOURCES_EMPTY,
  UNPUBLISHED_PAGES,
} from "../src/data/unpublished.ts";
import { checkAgentIndex, sampleIncludes } from "./check-agent-index.ts";
import { checkAgentLinks } from "./check-agent-links.ts";
import { checkChangelog } from "./check-changelog.ts";
import { checkClaims, FACT_PAGES } from "./check-claims.ts";
import { checkCli } from "./check-cli.ts";
import { checkCompare } from "./check-compare.ts";
import { checkConfig } from "./check-config.ts";
import { checkContrast } from "./check-contrast.ts";
import { checkCsp } from "./check-csp.ts";
import { checkDependenciesPage, type DependencyRow } from "./check-dependencies-page.ts";
import { checkDeploy, wranglerDryRun } from "./check-deploy.ts";
import { checkDeprecationsPage, type RegisterEntry } from "./check-deprecations-page.ts";
import { checkDescriptions } from "./check-descriptions.ts";
import { checkErrorLinks, errorLinks } from "./check-error-links.ts";
import { checkErrors } from "./check-errors.ts";
import { checkEvents } from "./check-events.ts";
import { checkExports, readExports } from "./check-exports.ts";
import { checkExternal } from "./check-external.ts";
import { CLERK_PRODUCT } from "./check-facts.ts";
import { checkFaq, docsUrls, FAQ_PAGE, migrationGuides } from "./check-faq.ts";
import { checkFeatures } from "./check-features.ts";
import { checkFeed } from "./check-feed.ts";
import { checkFences } from "./check-fences.ts";
import { checkFonts } from "./check-fonts.ts";
import { checkFrontmatter, pageUrl } from "./check-frontmatter.ts";
import { checkGuidePages } from "./check-guide-pages.ts";
import { checkIcons } from "./check-icons.ts";
import { INIT_PAGES, INIT_PENDING } from "./check-init-pages.ts";
import { checkJsonLd } from "./check-json-ld.ts";
import { checkLimitConstants, coreConstants } from "./check-limit-constants.ts";
import { checkLimits, DYNAMIC_LIMITS } from "./check-limits.ts";
import { checkLinks } from "./check-links.ts";
import { checkLlms } from "./check-llms.ts";
import { checkMcp } from "./check-mcp.ts";
import { checkMigrate } from "./check-migrate.ts";
import { checkMotion } from "./check-motion.ts";
import { checkNpmOnly } from "./check-npm-only.ts";
import { checkOpenApi } from "./check-openapi.ts";
import {
  checkObserveTiming,
  checkPerformance,
  OBSERVE_TIMING_DATA,
  type ObserveTimingData,
  PERFORMANCE_DATA,
  PERFORMANCE_PAGE,
  type PerformanceData,
} from "./check-performance.ts";
import { checkPolicyPages, readPolicyPagesInput } from "./check-policy-pages.ts";
import { checkPreRelease } from "./check-pre-release.ts";
import { checkPromptPages } from "./check-prompt-pages.ts";
import { checkPrompts } from "./check-prompts.ts";
import { checkResources } from "./check-resources.ts";
import { checkRoutes } from "./check-routes.ts";
import { checkSchema } from "./check-schema.ts";
import { checkScript } from "./check-script.ts";
import { checkSecurityPolicy, readPolicyInput } from "./check-security-policy.ts";
import { checkSentences } from "./check-sentences.ts";
import { checkSitePages, MINIMUM_ENTRIES } from "./check-site-pages.ts";
import { checkSize, sizesOf } from "./check-size.ts";
import { checkTag, tagFiles } from "./check-tag.ts";
import { checkTerms } from "./check-terms.ts";
import { checkTokens } from "./check-tokens.ts";
import { checkUnpublished } from "./check-unpublished.ts";
import { checkWeight } from "./check-weight.ts";
import { sidebarGroups, sidebarOrder } from "./lib/agent.ts";
import { helpRuns } from "./lib/cli-help.ts";
import { configKeyPaths } from "./lib/config-keys.ts";
import { EXPORT_ENTRIES } from "./lib/entries.ts";
import { factChecks } from "./lib/fact-checks.ts";
import { readChangelogs, readVersions } from "./lib/feed.ts";
import { loadCliBuild, runInitPages } from "./lib/init-input.ts";
import { coreSources, limitWindows } from "./lib/limit-windows.ts";
import {
  distBytes,
  distFiles,
  distPageOrEmpty,
  distPages,
  distRead,
  distSvgs,
  distTexts,
  docsPages,
  fontDir,
  packageFolders,
  readFontManifest,
  readRepoFile,
  readSiteFile,
  rootPages,
  sampleFiles,
  sitePages,
  siteSources,
} from "./lib/load.ts";
import { wireLists } from "./lib/mcp-wire.ts";
import { DIST, DOCS, REPO } from "./lib/paths.ts";
import { promptTexts } from "./lib/prompts.ts";
import { prosePages } from "./lib/prose.ts";
import { type CheckReport, summaryLine } from "./lib/report.ts";
import { rootPathOf } from "./lib/site-twins.ts";
import { trackedFiles } from "./lib/tracked.ts";

/** A file of dist, or "" when the build did not write it. The check then fails on what it lacks. */
function distText(file: string): string {
  return existsSync(`${DIST}${file}`) ? readFileSync(`${DIST}${file}`, "utf8") : "";
}

/** The site's OpenAPI document in dist (plan 11g). */
const OPENAPI_FILE = "docs/reference/openapi.json";

/** The parsed document of dist, or null when the build did not write it or it is not JSON. */
function openApiFile(): unknown {
  try {
    return JSON.parse(distText(OPENAPI_FILE)) as unknown;
  } catch {
    return null;
  }
}

/** dist/_headers as write-headers.ts wrote it, or null when the build lacks it (plan 11b Task 3). */
function distHeaders(): string | null {
  return existsSync(`${DIST}_headers`) ? readFileSync(`${DIST}_headers`, "utf8") : null;
}

/** A JSON file of the repository, or null when it is missing or not JSON. */
function repoJson(path: string): unknown {
  try {
    const text = readRepoFile(path);
    return text === null ? null : (JSON.parse(text) as unknown);
  } catch {
    return null;
  }
}

/**
 * The release facts that the checks of plan 12j Task 13 read: the version of
 * core (the group version), the released names (fixed[0] of the Changesets
 * config), the repository url, and each example folder whose package
 * release/unreleased.json names. A missing file gives an empty value, and
 * each check then fails on what it lacks.
 */
function releaseFacts(): {
  version: string;
  released: string[];
  repoUrl: string;
  examples: string[];
} {
  const core = repoJson("packages/core/package.json") as { version?: string } | null;
  const config = repoJson(".changeset/config.json") as { fixed?: string[][] } | null;
  const repo = repoJson("release/repository.json") as { url?: string } | null;
  const unreleased = Object.keys((repoJson("release/unreleased.json") ?? {}) as object);
  const examples = existsSync(`${REPO}examples`)
    ? readdirSync(`${REPO}examples`)
        .filter((folder) => {
          const pkg = repoJson(`examples/${folder}/package.json`) as { name?: string } | null;
          return pkg?.name !== undefined && unreleased.includes(pkg.name);
        })
        .sort()
    : [];
  return {
    version: core?.version ?? "",
    released: config?.fixed?.[0] ?? [],
    repoUrl: repo?.url ?? "",
    examples,
  };
}

/** The built CLI, or null. check-init-pages then gives one named failure, and the run goes on. */
const cliBuild = await loadCliBuild();

/** The built MCP server. The site's Turbo test builds it first, through the dev dependency. */
const MCP_BIN = `${REPO}packages/mcp/dist/bin/authtempo-mcp.js`;

// check-mcp reads the server on the wire (plan 11e deviation 15). The reads
// are async, so they run once here, before the checks. A failed read is an
// error of the answer, and check-mcp fails on it.
const mcpWire = await wireLists(MCP_BIN, `${DIST}agent/index.json`);

export const CHECKS: { name: string; run: () => CheckReport }[] = [
  {
    // The SVG files join the pages, so each <use href> of an icon must name a symbol of the sprite (plan 11b1).
    name: "check-links",
    run: () => checkLinks(new Map([...distPages(), ...distSvgs()]), distFiles()),
  },
  {
    // A source must be a file that git tracks, so no page cites a private note.
    // A copy with no git gives no list, and the rule is then off (the other checks run on).
    name: "check-frontmatter",
    run: () => {
      const tracked = trackedFiles(REPO);
      return checkFrontmatter(docsPages(), readRepoFile, "files" in tracked ? tracked.files : null);
    },
  },
  // Each root page has the layout and its entry of the collection `site` (plan 11b).
  // The row names MINIMUM_ENTRIES, so it is the one tie to ruling 9 of the plan 11b lane.
  {
    name: "check-site-pages",
    run: () => checkSitePages(sitePages(), rootPages(), MINIMUM_ENTRIES),
  },
  // The help texts of the CLI keep the same terms and sentence limits as the pages (plan 11c).
  // The home prose keeps the docs rules (brand spec 2; plan 11b1), and so do the
  // entries of the collection `site` (plan 11b). prosePages() is the one list.
  { name: "check-terms", run: () => checkTerms(prosePages()) },
  { name: "check-sentences", run: () => checkSentences(prosePages()) },
  {
    name: "check-fences",
    run: () => checkFences(docsPages(), sampleFiles(), existsSync, (p) => readFileSync(p, "utf8")),
  },
  // The agent files of plan 11e. llms.txt, llms-full.txt, and the .md twins list every page.
  // The agent index holds the tree, its anchors, its samples, and the bodies of the twins.
  {
    name: "check-llms",
    run: () => {
      const home = distPageOrEmpty("/docs/");
      return checkLlms(
        distFiles(),
        distText("llms.txt"),
        distText("llms-full.txt"),
        docsPages(),
        home === "" ? [] : sidebarOrder(home),
        home === "" ? {} : sidebarGroups(home),
        // Task 4 of the site update: each root page has its twin and its line under ## Site.
        [...rootPages().keys()].map(rootPathOf),
        // Task 1 of the agent quickstarts: the group files, so each Tools line holds to its file.
        new Map(
          [...distFiles()]
            .filter((f) => /^llms-[a-z0-9-]+\.txt$/.test(f) && f !== "llms-full.txt")
            .map((f) => [f, distText(f)] as const),
        ),
      );
    },
  },
  // Task 1 of the agent quickstarts: each page with a Markdown copy links it.
  {
    name: "check-agent-links",
    run: () => checkAgentLinks({ pages: distPages(), files: distFiles() }),
  },
  // Brand spec 13: each root and docs page has one description under 160 characters (site update Task 4).
  { name: "check-descriptions", run: () => checkDescriptions(distPages()) },
  {
    name: "check-agent-index",
    run: () =>
      checkAgentIndex(
        distText("agent/index.json"),
        docsPages(),
        distPages(),
        sampleIncludes(docsPages(), (path) => readFileSync(resolve(DOCS, path), "utf8")),
        (file) => (existsSync(`${DIST}${file}`) ? readFileSync(`${DIST}${file}`, "utf8") : null),
      ),
  },
  // The FAQ answers the questions of the migration guides, and each guide has an
  // entry that links it, so a new guide fails here until the FAQ covers it (plan 11d2).
  // Each answer about agents and post-quantum links a docs page that exists (site update Task 6).
  {
    name: "check-faq",
    run: () =>
      checkFaq(
        docsPages().find((p) => p.path === FAQ_PAGE)?.source ?? "",
        migrationGuides(docsPages()),
        docsUrls(docsPages()),
      ),
  },
  {
    // The Routes cell of each code holds to ROUTES (12i follow-up (1), plan 12n).
    name: "check-errors",
    run: () =>
      checkErrors(
        distPageOrEmpty("/docs/reference/errors/"),
        ERRORS,
        OAUTH_ERRORS,
        STORAGE_ERROR_CODES,
        ROUTES,
      ),
  },
  {
    name: "check-error-links",
    run: () => checkErrorLinks(errorLinks(), distPageOrEmpty),
  },
  {
    // The Input cells read the built document; check-openapi holds its bytes to the generator (plan 11g).
    name: "check-routes",
    run: () => checkRoutes(distPageOrEmpty("/docs/reference/routes/"), ROUTES, openApiFile()),
  },
  {
    name: "check-openapi",
    run: () =>
      checkOpenApi(
        existsSync(`${DIST}${OPENAPI_FILE}`) ? distText(OPENAPI_FILE) : null,
        openApiJson(openApiDocument(openApiReferenceOptions())),
        distPageOrEmpty("/docs/reference/openapi/"),
        ROUTES.length,
      ),
  },
  // Plan 12h Task 13: the events page and the default lines against EVENTS,
  // and the limits page against LIMIT_FAMILIES, one source each.
  {
    name: "check-events",
    run: () =>
      checkEvents(
        distPageOrEmpty("/docs/operations/observability/"),
        distPageOrEmpty("/docs/reference/events/"),
        EVENTS,
        Object.keys(FIELD_KINDS),
      ),
  },
  // Plan 13a Task 15: one page for each IdP guide of GUIDES, the date and each
  // unconfirmed mark on the built page, and no price on a new page. Plan 13b adds
  // its two new pages to `extra`, so the price rule reads them too.
  {
    name: "check-guide-pages",
    run: () =>
      checkGuidePages({
        guides: GUIDES,
        sources: new Map(docsPages().map((p) => [p.path, p.source])),
        built: distPageOrEmpty,
        extra: [
          "/docs/guides/sso-setup-link/",
          "/docs/reference/sso-setup/",
          "/docs/guides/organization-audit/",
          "/docs/reference/cli/audit-export/",
        ],
      }),
  },
  // Agent quickstarts Task 3: the prompt block of each host page and the index
  // page equal the text of the one builder.
  {
    name: "check-prompt-pages",
    run: () => checkPromptPages({ rows: PROMPTS, texts: promptTexts(), pages: docsPages() }),
  },
  {
    name: "check-limits",
    run: () =>
      checkLimits(
        distPageOrEmpty("/docs/reference/limits/"),
        LIMIT_FAMILIES,
        limitWindows(coreSources(), DYNAMIC_LIMITS),
        Object.keys(LIMITS_FROM_SETTINGS),
      ),
  },
  // Plan 14b Task 12, review I2: each row of the limits page that names a constant states its value.
  {
    name: "check-limit-constants",
    run: () =>
      checkLimitConstants(distPageOrEmpty("/docs/reference/limits/"), coreConstants(coreSources())),
  },
  {
    name: "check-config",
    run: () => checkConfig(distPageOrEmpty("/docs/reference/config/"), configKeyPaths()),
  },
  // One export check per SDK entry (plan 11d): each export is a row of the entry's own
  // exports tables, and each row of those tables is an export of the entry.
  ...EXPORT_ENTRIES.map((e) => ({
    name: `check-exports-${e.label}`,
    run: () =>
      checkExports(
        distPageOrEmpty(e.page),
        readExports(readRepoFile(e.source) ?? "", e.source),
        e.label,
        e.headings,
      ),
  })),
  {
    name: "check-cli",
    run: () =>
      checkCli(
        distFiles(),
        distPageOrEmpty("/docs/reference/cli/check/"),
        helpRuns(),
        ALL_CHECK_CODES,
        (url) => docsPages().find((p) => pageUrl(p.path) === url)?.source ?? null,
      ),
  },
  {
    // Hold the guides to the shape of spec 23 item 9, the importer's readers, and the conflict anchors (plan 11f).
    name: "check-migrate",
    run: () =>
      checkMigrate(
        docsPages(),
        Object.keys(PROVIDER_FILES),
        distPageOrEmpty("/docs/reference/cli/import/"),
        CONFLICT_REASONS,
      ),
  },
  {
    // The MCP reference page against what the built server answers, both ways
    // (plan 11e Task 17): tools, inputs, hints, prompts, template, and limits.
    name: "check-mcp",
    run: () =>
      checkMcp(
        docsPages().find((p) => pageUrl(p.path) === "/docs/reference/mcp/")?.source ?? "",
        mcpWire,
      ),
  },
  {
    // Each name of each prompt for a coding agent against the code, and each
    // file of dist/prompts/ against the builder (Task 2 of the agent quickstarts).
    name: "check-prompts",
    run: () =>
      checkPrompts({
        rows: PROMPTS,
        texts: promptTexts(),
        files: distFiles(),
        read: (file) =>
          existsSync(`${DIST}${file}`) ? readFileSync(`${DIST}${file}`, "utf8") : null,
        helps: helpRuns(),
        wire: mcpWire,
        routes: ROUTES,
        keys: configKeyPaths(),
        errors: Object.keys(ERRORS),
        // The released set, not each folder: a prompt installs from npm (review M5 of Task 2).
        packages: releaseFacts().released,
        products: otherNames(),
      }),
  },
  {
    // One source for the version of core and the compat migrations, on the schema page and the Better Auth guide (plan 12c).
    name: "check-schema",
    run: () =>
      checkSchema(
        distPageOrEmpty("/docs/reference/schema/"),
        SCHEMA_VERSION,
        COMPAT_MIGRATION_NAMES,
        distPageOrEmpty("/docs/migrate/better-auth/"),
      ),
  },
  {
    // Brand spec 4 and 14. The favicon reads no token; its colors must be the ink and the accent.
    name: "check-tokens",
    run: () =>
      checkTokens({
        css: readSiteFile("src/styles/tokens.css") ?? "",
        sources: siteSources(),
        favicon: readSiteFile("public/favicon.svg"),
      }),
  },
  {
    // Brand spec 4 and 14: each pair at build time, by the WCAG 2.1 formula.
    name: "check-contrast",
    run: () => checkContrast(readSiteFile("src/styles/tokens.css") ?? ""),
  },
  {
    // Brand spec 5: five self-hosted subsets, their licenses, and no font host in the build.
    name: "check-fonts",
    run: () => {
      const fonts = fontDir();
      return checkFonts({
        manifest: readFontManifest(),
        fontDir: fonts.files,
        fontFolders: fonts.folders,
        tokensCss: readSiteFile("src/styles/tokens.css") ?? "",
        built: distTexts(),
        distFiles: distFiles(),
      });
    },
  },
  {
    // Brand spec 7 and 14: motion in tokens.css only, at rest under reduced motion, on every page.
    name: "check-motion",
    run: () =>
      checkMotion({
        tokensCss: readSiteFile("src/styles/tokens.css") ?? "",
        sources: siteSources(),
        pages: distPages(),
        read: distRead,
      }),
  },
  {
    // Brand spec 8: one grid for every icon.
    name: "check-icons",
    run: () => checkIcons(readSiteFile("public/icons.svg") ?? "", ICON_NAMES),
  },
  {
    // Brand spec 12, and 19 as amended 2026-12-12: two hashed inline scripts on
    // the root pages, the toggle and the tag setup, and one script file, the tag.
    // Site update Task 5: at most one JSON-LD data script beside them.
    name: "check-script",
    run: () =>
      checkScript({
        toggle: readSiteFile("src/scripts/theme-toggle.js") ?? "",
        setup: tagSetupText(),
        tagSrc: TAG_SRC,
        rootPages: rootPages(),
      }),
  },
  // Plan 2026-12-12-site-analytics Task 2: each page holds the setup, then the
  // tag, in the head, and no agent file holds the tag.
  {
    name: "check-tag",
    run: () =>
      checkTag({
        pages: distPages(),
        files: tagFiles(distFiles(), distText),
        setup: tagSetupText(),
        tagSrc: TAG_SRC,
      }),
  },
  // Plan 11b Task 3 and plan 2026-12-12-site-analytics Task 1: no page loads a file of
  // another origin but the one tag container script, and _headers sets no cookie.
  {
    name: "check-external",
    run: () =>
      checkExternal(
        distPages(),
        distHeaders(),
        new Map([...distTexts()].filter(([path]) => path.endsWith(".css"))),
      ),
  },
  // The CSP that write-headers.ts wrote, held to the inline scripts of this build.
  { name: "check-csp", run: () => checkCsp(distPages(), distHeaders(), distFiles()) },
  { name: "check-weight", run: () => checkWeight(rootPages(), distBytes) },
  // Site update Task 5: the JSON-LD of the home and of /docs/faq/ equals the
  // site data, and holds no price. robots.txt allows each crawler, names each
  // AI crawler with a dated source, and names a sitemap of each page.
  {
    name: "check-json-ld",
    run: () => {
      const faq = docsPages().find((p) => p.path === FAQ_PAGE)?.source ?? "";
      return checkJsonLd({
        pages: distPages(),
        expected: expectedJsonLd(faq),
        faq,
        files: distFiles(),
      });
    },
  },
  // check-robots runs through factChecks below: its read days age like the facts (final review M4).
  // Plan 11b Task 4: each route feature and each package folder has its section on /features/.
  {
    name: "check-features",
    run: () =>
      checkFeatures({
        folders: packageFolders(),
        built: distPageOrEmpty("/features/"),
        files: distFiles(),
        read: (file) => distText(file) || null,
        features: FEATURES,
        routes: ROUTES,
        packages: PACKAGE_FEATURES,
        exempt: PACKAGE_EXEMPT,
      }),
  },
  // Plan 11b Task 6: each fact of /compare/ has a source, and a read date at most FACT_MAX_DAYS old.
  // `today` is the build time, so a fact grows old with no change of the tree.
  // Spec 24 item 4 on each root page but the fact pages (final review m1 of plan
  // 11b). The demo pages are not in the build: the demo prose test runs the same rule.
  {
    name: "check-claims",
    run: () =>
      checkClaims({
        pages: new Map([...rootPages()].filter(([path]) => !FACT_PAGES.includes(path))),
        names: otherNames(),
      }),
  },
  // Ruling 55 of plan 12e. An authtempo cell of /compare/ can deny a route, a
  // config key, a command, or a file. It fails while the code holds that fact.
  {
    name: "check-compare",
    run: () =>
      checkCompare({
        // The authtempo cells of both pages. A failure names a row of /compare/clerk/ by its page id.
        rows: [...COMPARE_ROWS, ...CLERK_ROWS.map((x) => ({ ...x, prefix: CLERK_PRODUCT.prefix }))],
        routes: ROUTES,
        keys: configKeyPaths(),
        commands: Object.keys(COMMANDS),
        tracked: trackedFiles(REPO),
        // The authtempo cells of the matrix: each one names where the code holds it (site update of 2026-12-11).
        claims: matrixClaims(),
      }),
  },
  // check-facts, check-facts-clerk, check-matrix, and check-robots (lib/fact-checks.ts).
  // `today` is the build time, so a fact grows old with no change of the tree. The
  // weekly workflow facts-age.yml runs the same four with the day 30 days ahead.
  ...factChecks(() => new Date()),
  // Plan 11b Task 7: the feed of dist is valid Atom, with one entry per version
  // heading and one row of RELEASE_DATES each. The root comes from repo.ts (ruling 24).
  {
    name: "check-feed",
    run: () =>
      checkFeed({
        feed: existsSync(`${DIST}feed.xml`) ? distText("feed.xml") : null,
        versions: readVersions(REPO_ROOT),
        changelogs: readChangelogs(REPO_ROOT),
        dates: RELEASE_DATES,
        start: FEED_START,
      }),
  },
  // Plan 12j Task 12: SECURITY.md against release/support.json, release/repository.json,
  // and owner decision 4. A file that the check could not read is a failure.
  {
    name: "check-security-policy",
    run: () => {
      const input = readPolicyInput(readRepoFile);
      const r = checkSecurityPolicy({
        text: input.text ?? "",
        rows: input.rows,
        repository: input.repository,
        origin: SITE.origin,
      });
      r.failures.unshift(...input.failures);
      return r;
    },
  },
  // Plan 12j Task 13a: each fact of the versioning page and the security
  // policy page against its source. A file that the check could not read is a failure.
  {
    name: "check-policy-pages",
    run: () => {
      const read = readPolicyPagesInput(readRepoFile);
      const r = checkPolicyPages(read.input);
      r.failures.unshift(...read.failures);
      return r;
    },
  },
  // Plan 12j Task 13: the notes before the first release, the changelog page,
  // the deprecation register, the dependency list, and the Resources page.
  {
    name: "check-unpublished",
    run: () =>
      checkUnpublished({
        version: releaseFacts().version,
        pages: docsPages(),
        listed: UNPUBLISHED_PAGES,
        install: REGISTRY_INSTALL,
        // A tutorial that INIT_PENDING still lists keeps the registry install until its task
        // rewrites it. The task removes the stack, and the page then needs the init command.
        initPages: INIT_INSTALL_PAGES.filter(
          (page) => !INIT_PENDING.some((stack) => INIT_PAGES[stack] === page),
        ),
        initText: INIT_COMMAND,
      }),
  },
  // Task 0 of the tutorials from init: no docs page needs a clone, a workspace, or a file of the repo.
  {
    name: "check-npm-only",
    run: () =>
      checkNpmOnly({
        pages: docsPages(),
        rules: NPM_ONLY_RULES,
        allow: NPM_ONLY_ALLOW,
        pending: NPM_ONLY_PENDING,
      }),
  },
  // Each tutorial that is not pending shows the files and the steps of `init` (dist/templates.json of the built CLI).
  {
    name: "check-init-pages",
    run: () => runInitPages(docsPages(), INIT_PENDING, cliBuild),
  },
  // Review M2 and L7 of plan 12j Task 13b: each text that holds only before
  // the first release, against the version of core, both ways.
  {
    name: "check-pre-release",
    run: () =>
      checkPreRelease({
        version: releaseFacts().version,
        listed: PRE_RELEASE_SENTENCES,
        read: readRepoFile,
        pages: docsPages(),
        pattern: PRE_RELEASE_PATTERN,
        exempt: PRE_RELEASE_EXEMPT,
      }),
  },
  {
    name: "check-changelog",
    run: () =>
      checkChangelog({
        changelogs: readChangelogFiles(REPO_ROOT),
        page: distPageOrEmpty("/docs/changelog/"),
        repoUrl: releaseFacts().repoUrl,
        empty: CHANGELOG_EMPTY,
      }),
  },
  {
    name: "check-deprecations-page",
    run: () =>
      checkDeprecationsPage({
        register: (repoJson("release/deprecations.json") ?? []) as RegisterEntry[],
        source: readRepoFile("apps/site/src/content/docs/docs/reference/deprecations.md") ?? "",
        built: distPageOrEmpty("/docs/reference/deprecations/"),
      }),
  },
  {
    name: "check-dependencies-page",
    run: () =>
      checkDependenciesPage({
        rows: (repoJson("release/dependencies.json") ?? []) as DependencyRow[],
        released: releaseFacts().released,
        source: readRepoFile("apps/site/src/content/docs/docs/reference/dependencies.md") ?? "",
      }),
  },
  {
    name: "check-resources",
    run: () => {
      const facts = releaseFacts();
      return checkResources({
        ...facts,
        source: readRepoFile("apps/site/src/content/docs/docs/resources.md") ?? "",
        empty: RESOURCES_EMPTY,
      });
    },
  },
  { name: "check-size", run: () => checkSize(sizesOf(DIST)) },
  { name: "check-deploy", run: () => checkDeploy(wranglerDryRun) },
  // The record of the performance run and the block of its page (plan 12h Task 15).
  // The load rule reads the cores of the machine that ran it, from the record.
  {
    name: "check-performance",
    run: () => {
      const data = JSON.parse(readSiteFile(PERFORMANCE_DATA) ?? "{}") as PerformanceData;
      const page = docsPages().find((p) => p.path === PERFORMANCE_PAGE)?.source ?? "";
      return checkPerformance(page, data, data.machine?.cores ?? 0);
    },
  },
  // The record of the observer timing run (ruling 3 q3 of plan 12h) and its block.
  {
    name: "check-observe-timing",
    run: () => {
      const timing = JSON.parse(readSiteFile(OBSERVE_TIMING_DATA) ?? "{}") as ObserveTimingData;
      const page = docsPages().find((p) => p.path === PERFORMANCE_PAGE)?.source ?? "";
      return checkObserveTiming(page, timing);
    },
  },
];

const reports = CHECKS.map((c) => c.run());
for (const r of reports) console.log(summaryLine(r));
for (const r of reports) for (const e of r.exempt ?? []) console.log(`  exempt ${r.name}: ${e}`);
const failed = reports.filter((r) => r.failures.length > 0);
for (const r of failed) for (const f of r.failures) console.error(`${r.name}: ${f}`);
console.log(`site checks: ${reports.length - failed.length} of ${reports.length} passed`);
if (failed.length > 0) process.exit(1);

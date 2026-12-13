// Each script of package.json that runs astro starts with
// ASTRO_TELEMETRY_DISABLED=1. Astro telemetry sends an event to
// telemetry.astro.build on each run, and the build makes no network call
// beyond the registry. Astro reads the switch from the environment only
// (@astrojs/telemetry 3.3.3, read 2026-10-14). test/scripts.test.ts holds it.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import starlight from "@astrojs/starlight";
import { defineConfig } from "astro/config";
import { FRAMEWORK_PAGES } from "./frameworks.mjs";
import { searchIndex } from "./scripts/lib/search-index.ts";
import { parseTokens } from "./scripts/lib/tokens.ts";
import { findRoot } from "./src/data/repo.ts";
import { SITE } from "./src/data/site.ts";
import { TAG_HEAD } from "./src/data/tag-head.ts";

// One source for the paper color: the theme-color metas of the docs read tokens.css (brand spec 13).
const tokens = parseTokens(
  readFileSync(new URL("./src/styles/tokens.css", import.meta.url), "utf8"),
);

/** The repository root of this checkout, from this file's own folder. */
const REPO_ROOT = findRoot(fileURLToPath(new URL(".", import.meta.url)));

/**
 * The sidebar. Each content task of plan 11a adds its group. A group with
 * `autogenerate` lists the pages of one folder of src/content/docs.
 */
const sidebar = [
  { label: "Home", slug: "docs" },
  { label: "FAQ", slug: "docs/faq" },
  // Starlight 0.39 and later: a group has `items`, and `autogenerate` is an item.
  { label: "Getting started", items: [{ autogenerate: { directory: "docs/start" } }] },
  // Plan 11d2 Task 16 (Better Auth docs audit): the framework is the reader's
  // first choice. Each page here has sidebar.hidden, so it has one place.
  {
    label: "Frameworks",
    items: FRAMEWORK_PAGES.map(({ label, slug }) => ({ label, slug })),
  },
  { label: "How-to guides", items: [{ autogenerate: { directory: "docs/guides" } }] },
  { label: "Migration", items: [{ autogenerate: { directory: "docs/migrate" } }] },
  { label: "Operations", items: [{ autogenerate: { directory: "docs/operations" } }] },
  { label: "Reference", items: [{ autogenerate: { directory: "docs/reference" } }] },
  { label: "Concepts", items: [{ autogenerate: { directory: "docs/concepts" } }] },
  {
    label: "Versions",
    items: [
      { label: "Versioning policy", slug: "docs/versioning" },
      { label: "Changelog", slug: "docs/changelog" },
      // Plan 12j Task 13 (owner decision 6 of 2026-10-14): after the changelog.
      { label: "Resources", slug: "docs/resources" },
      // Plan 2026-12-12-site-analytics Task 5: what the site measures.
      { label: "Analytics on this site", slug: "docs/site-analytics" },
    ],
  },
];

export default defineConfig({
  // The domain that the owner named (decision 1a of 2026-10-14). This plan
  // deploys to a preview only. The owner publishes the site on this domain.
  site: SITE.origin,
  // Every page builds to <path>/index.html. The Worker's assets answer such a
  // file at <path>/ and send <path> there (html_handling auto-trailing-slash,
  // Cloudflare docs read 2026-10-14). Every link in a page ends with /.
  trailingSlash: "always",
  build: { format: "directory" },
  // Starlight 0.42.6 turns Astro's prefetch on when this key is absent, and
  // Astro then puts its prefetch module script on every page (read 2026-10-19).
  // A root page holds the theme toggle, the tag setup, and the tag, and
  // check-script fails on any other script (brand spec 12, decision 1; brand
  // spec 19, amended 2026-12-12). The docs pages lose hover prefetch.
  prefetch: false,
  vite: {
    // The pages import sample files of examples/ with ?raw. The dev server
    // serves files under its root only, unless this list allows them.
    server: { fs: { allow: ["../.."] } },
    // The repository root for src/data/repo.ts (ruling 24 of the plan 11b
    // lane). This file is the real source, never a chunk, so a walk from it
    // reaches this checkout. A walk from a chunk can reach another checkout.
    define: { __AUTHTEMPO_REPO_ROOT__: JSON.stringify(REPO_ROOT) },
  },
  integrations: [
    starlight({
      title: "authtempo",
      sidebar,
      // Starlight reads the brand tokens (brand spec 11). The root pages import the same file in Site.astro.
      customCss: ["./src/styles/tokens.css", "./src/styles/docs.css"],
      // Brand spec 11. Each override keeps Starlight's behavior and reads its
      // props from Astro.locals.starlightRoute (Starlight 0.42.6).
      components: {
        SiteTitle: "./src/components/docs/SiteTitle.astro",
        // The default page title and one link to the Markdown copy of the page.
        PageTitle: "./src/components/docs/PageTitle.astro",
        ThemeSelect: "./src/components/docs/ThemeSelect.astro",
        Sidebar: "./src/components/docs/Sidebar.astro",
      },
      // One dark theme in both schemes: brand spec 4 gives a code block the
      // same ink in light and dark. The background is the code token, and the
      // frame has no border and no shadow. The frames plugin takes its editor
      // background from codeBackground. It takes the terminal, the title bar,
      // and the tab colors from the theme, so each one is set here. Each color
      // below is a token of brand spec 4; the frame test holds each built value.
      expressiveCode: {
        themes: ["starlight-dark"],
        useStarlightDarkModeSwitch: false,
        useStarlightUiThemeColors: false,
        // A step of a prompt block is one long line (the text of a prompt has
        // one line for each step). Wrap a `text` fence, so the reader sees the
        // whole step with no side scroll. The copy button copies the unwrapped
        // text. Read in Expressive Code 0.44.2 (`defaultProps.overridesByLang`),
        // 2026-12-12.
        defaultProps: { overridesByLang: { text: { wrap: true } } },
        styleOverrides: {
          codeBackground: "var(--at-code)",
          // Brand spec 4: the code text is the code ink token. The theme keeps the syntax colors.
          codeForeground: "var(--at-code-ink)",
          codeFontFamily: "var(--at-font-mono)",
          borderWidth: "0px",
          // A non-text pair: check-contrast holds the mute and the ink on the code color.
          scrollbarThumbColor: "var(--at-mute)",
          scrollbarThumbHoverColor: "var(--at-code-ink)",
          // The focus ring of brand spec 14 on a code block that has focus.
          focusBorder: "var(--at-accent)",
          // No built rule reads the selection colors while useThemedSelectionColors
          // is off (the default of Expressive Code 0.44.2, read 2026-10-19). The
          // frame test holds that. They are tokens all the same.
          codeSelectionBackground: "var(--at-accent)",
          uiSelectionBackground: "var(--at-code-ink)",
          uiSelectionForeground: "var(--at-code)",
          frames: {
            frameBoxShadowCssValue: "none",
            terminalBackground: "var(--at-code)",
            terminalTitlebarBackground: "var(--at-code)",
            terminalTitlebarBorderBottomColor: "var(--at-line)",
            editorTabBarBackground: "var(--at-code)",
            editorTabBarBorderBottomColor: "var(--at-line)",
            editorActiveTabBackground: "var(--at-code)",
            // The text of the tab, the terminal title, and its dots: the code ink on the code color.
            editorActiveTabForeground: "var(--at-code-ink)",
            terminalTitlebarForeground: "var(--at-code-ink)",
            terminalTitlebarDotsForeground: "var(--at-code-ink)",
            // The "Copied!" tooltip turns the code pair round: the code color on the code ink.
            tooltipSuccessBackground: "var(--at-code-ink)",
            tooltipSuccessForeground: "var(--at-code)",
          },
        },
      },
      // Site update Task 5: the route data gives /docs/faq/ its FAQPage JSON-LD,
      // built from the FAQ entry at build time.
      routeMiddleware: "./src/route-data.ts",
      // Brand spec 13 on every docs page. Starlight already links /favicon.svg.
      head: [
        { tag: "link", attrs: { rel: "apple-touch-icon", href: "/apple-touch-icon.png" } },
        { tag: "link", attrs: { rel: "manifest", href: "/site.webmanifest" } },
        {
          tag: "meta",
          attrs: {
            name: "theme-color",
            media: "(prefers-color-scheme: light)",
            content: tokens.light.get("--at-paper"),
          },
        },
        {
          tag: "meta",
          attrs: {
            name: "theme-color",
            media: "(prefers-color-scheme: dark)",
            content: tokens.darkAttr.get("--at-paper"),
          },
        },
        { tag: "meta", attrs: { property: "og:image", content: `${SITE.origin}/og.png` } },
        // Brand spec 19, amended 2026-12-12: the setup script, then the tag of
        // the Google Tag Manager container, from the one source. Starlight 0.42.6
        // sorts the head by rank (dist/utils/head.js, sortHead, read 2026-12-12):
        // each script has rank 80, and Array.prototype.sort is stable, so the two
        // keep this order. check-tag holds the order on each built page.
        ...TAG_HEAD,
      ],
    }),
    // After starlight(): the hook of Starlight writes the search index, and
    // this hook checks it. Pagefind can lose its last write, and this hook
    // then writes the index again (scripts/lib/search-index.ts, plan 12q).
    searchIndex(),
  ],
});

/** One inline script that a built page may hold, by the CSP hash of its text. */
export interface InlineScript {
  /** The CSP source form: `sha256-` and the base64 of the SHA-256 of the text. */
  hash: string;
  /** The script by its name or its source file. */
  name: string;
  /** Why the site holds it. */
  reason: string;
}

/**
 * Each inline code script of the build, pinned by value (fix round 1 of plan
 * 2026-12-12-site-analytics Task 2, review finding M2). write-headers puts the
 * hash of each inline script of the build into `script-src`, so the CSP alone
 * allows any new inline script. check-tag closes that gap: each page fails
 * with its name when it holds an inline script whose hash is not here, and
 * this list fails when it names a hash that no page holds. JSON-LD and other
 * data scripts are not code and are not here.
 *
 * The Starlight scripts come from Starlight 0.42.6 and Astro 7.3.8, read in
 * dist of 2026-12-13. An upgrade of Starlight or of Astro can change their
 * bytes. check-tag then fails with the new hash and its first page, and the
 * list fails with the old hash. Read the new script text, then change the
 * `hash` line of its entry here: one line for each changed script.
 */
export const INLINE_SCRIPTS: readonly InlineScript[] = [
  {
    hash: "sha256-ZS+mzic4RwXCXb8GnmzBDhzIdYtTySnQfoC4CZ7XtxE=",
    name: "the theme toggle, src/scripts/theme-toggle.js",
    reason: "brand spec 12: it sets the theme of a root page before the first paint",
  },
  {
    hash: "sha256-XaqY2SrxfSzqDTqfRIp2j2jivHwQHXElBhTKXhunQpQ=",
    name: "the tag setup, tagSetupText() of src/data/site-analytics.ts",
    reason: "brand spec 19, amended 2026-12-12: the consent defaults before gtm.js runs",
  },
  {
    hash: "sha256-VWo5Wp4aqSj6nSgMpeAp9cKieaoIfwFUAunAVugI5gA=",
    name: "Starlight ThemeProvider.astro, window.StarlightThemeProvider",
    reason: "Starlight sets the theme of a docs page before the first paint",
  },
  {
    hash: "sha256-GkZBRnvSuhtx/cvzvukVkX2JJZW+DdPlVr7BX8Tefqo=",
    name: "Starlight ThemeSelect.astro, StarlightThemeProvider.updatePickers()",
    reason: "Starlight shows the stored theme in the picker with no flash",
  },
  {
    hash: "sha256-nVO98WGdJA5yup1/MAdukGqUlS6Psuf7JJFF5ikWqbQ=",
    name: "Starlight ThemeSelect.astro, the module of starlight-theme-select",
    reason: "the theme picker of a docs page; Astro inlines the small module",
  },
  {
    hash: "sha256-hP48sUywTAXyg22qvpdOC/cYIA8MfPdKEbPC/mvGk4M=",
    name: "Starlight LanguageSelect.astro, the module of starlight-lang-select",
    reason: "the language picker element of a docs page; Astro inlines the small module",
  },
  {
    hash: "sha256-f/zAUE74ucc3JYp4r4QQvkJofoQdkOIhHYK+jeZ6eko=",
    name: "Starlight Search.astro, the opener of the search dialog",
    reason: "it shows the search button and its key shortcut before the module loads",
  },
  {
    hash: "sha256-wX2yOADeV+NMngflD5uYi3vl50SHC4sfM1EmylVjlX4=",
    name: "Starlight SidebarPersister.astro, the load of the sidebar state",
    reason: "it opens the sidebar groups of the last visit before the tree shows",
  },
  {
    hash: "sha256-7eCV4jtsr4t4knb3c4FCRPeu7GGZeOUGE3XvWix0XOQ=",
    name: "Starlight SidebarPersister.astro, the restore of the sidebar scroll",
    reason: "it puts the sidebar back at the scroll place of the last visit",
  },
  {
    hash: "sha256-VgrgcKBvIM3XpiLJ6fEv1Vy6YHBwlKLkYtFdfBMouTo=",
    name: "Starlight SidebarPersistState.js, the module of sl-sidebar-state-persist",
    reason: "it stores the sidebar state when the reader leaves the page",
  },
  {
    hash: "sha256-ucPfdYc9FPIvbmnn9ECv3eLKYLt8/heMPFQ+hNTn6jY=",
    name: "Starlight PageFrame.astro, the module of sl-sidebar-pane",
    reason: "it makes the sidebar pane inert while the mobile menu is closed",
  },
];

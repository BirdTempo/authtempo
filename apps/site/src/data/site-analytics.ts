/**
 * The one source of the site analytics (plan 2026-12-12-site-analytics, Task 0):
 * the ids, the hosts, the consent mode, the count patterns, and the client
 * classes. No other file holds a copy. The file imports nothing, so the Worker
 * bundle and the browser setup text can both use it.
 *
 * The library sends no telemetry. This file is about the site only.
 */

/** The Google Tag Manager container of authtempo.com. The owner gave it on 2026-12-12. */
export const TAG_CONTAINER_ID = "GTM-KW2ZCGC3";
/** The Google Analytics 4 stream of the container and of the server count. */
export const MEASUREMENT_ID = "G-K7J07TSRRQ";
/** The one script host of the CSP. */
export const TAG_HOST = "https://www.googletagmanager.com";
/** The one external script of each page: the static form of P1. */
export const TAG_SRC = `${TAG_HOST}/gtm.js?id=${TAG_CONTAINER_ID}`;

/**
 * The hosts of the CSP for Google Analytics 4 with no Ads feature (fact P3:
 * developers.google.com/tag-platform/security/guides/csp, last updated
 * 2026-12-08, read 2026-12-12). `connect` holds `*.analytics.google.com` in
 * place of the wider `*.google.com` of the guide, because that host also
 * serves user content (plan decision 3, Question 3).
 */
export const CSP_HOSTS: {
  script: readonly string[];
  img: readonly string[];
  connect: readonly string[];
} = {
  script: [TAG_HOST],
  img: [TAG_HOST, "https://*.google-analytics.com"],
  connect: [TAG_HOST, "https://*.google-analytics.com", "https://*.analytics.google.com"],
};

/**
 * `by-region`: no analytics cookie in DENIED_REGIONS, cookies in each other
 * region. `granted` and `denied` apply in each region. The site does not
 * honour Global Privacy Control (owner ruling Q5 of 2026-12-12): no mode reads it.
 */
export type StorageMode = "by-region" | "granted" | "denied";
/** The one constant of the owner (ruling Q1, 2026-12-12). Change only this line for a new mode. */
export const ANALYTICS_STORAGE: StorageMode = "by-region";

/**
 * The regions where `analytics_storage` is `denied` by default: the EEA, the
 * UK, Switzerland, and the places with a data protection law of the same model
 * (ruling G2: the default errs to no cookie). Each code is ISO 3166-1 alpha-2,
 * the form that P5 names (so Greece is GR, not EL, and the UK is GB, not UK).
 * Sources, each read 2026-12-12 (U9):
 * - The 27 EU countries: european-union.europa.eu/principles-countries-history/
 *   eu-countries_en (two pages; dateModified 2025-07-14).
 * - The EEA is the EU and Norway, Iceland, and Liechtenstein: European
 *   Parliament fact sheet 169, "The European Economic Area (EEA), Switzerland
 *   and the North" (05-2026).
 * - The EU places with their own ISO 3166-1 code. Six outermost regions of
 *   Article 349 TFEU: ec.europa.eu/regional_policy/policy/themes/outermost-regions_en
 *   and European Parliament fact sheet 100 (05-2026). Åland is part of Finland
 *   in the EU, outside the tax union only (Protocol 2): regeringen.ax/
 *   aland-omvarlden/aland-eu (modified 2026-01-16).
 * - SJ, Svalbard and Jan Mayen: the GDPR and the Norwegian Personal Data Act
 *   apply there (regulation 2018-06-15 no. 876, § 1, on lovdata.no; last changed 2022-01-01).
 * - GI, Gibraltar: the Gibraltar GDPR and the Data Protection Act 2004 (gra.gi/data-protection).
 * - JE, Jersey: the Data Protection (Jersey) Law 2018 (jerseylaw.je/laws/current/l_3_2018,
 *   version in force from 2026-10-02).
 * - GG, Guernsey: the Data Protection (Bailiwick of Guernsey) Law, 2017 (odpa.gg).
 * - IM, the Isle of Man: the Data Protection Law 2018 of its Information
 *   Commissioner (inforights.im).
 * - The code of each name: CLDR 48.0 of Node 26.10.0 (`Intl.DisplayNames`).
 * Not in the list, with the reason of each:
 * - The Azores, Madeira, and the Canary Islands have no ISO 3166-1 code of
 *   their own. PT and ES cover their subdivision codes (P5: the region code
 *   covers its subdivisions).
 * - BL, Saint Barthélemy: an overseas country and territory since 2012, not in
 *   the EU (fact sheet 100; the OCT list of
 *   international-partnerships.ec.europa.eu, dateModified 2026-11-30).
 * - PM, Saint Pierre and Miquelon: an overseas country and territory, not in
 *   the EU (the same OCT list).
 * - GL, Greenland: an overseas country and territory, not in the EU (the same OCT list).
 * - FO, the Faroe Islands: not in the EU or the EEA; the EU relation is three
 *   bilateral agreements (eeas.europa.eu/faroe-islands_en).
 */
export const DENIED_REGIONS: readonly string[] = [
  // The 27 member states of the EU.
  "AT",
  "BE",
  "BG",
  "HR",
  "CY",
  "CZ",
  "DK",
  "EE",
  "FI",
  "FR",
  "DE",
  "GR",
  "HU",
  "IE",
  "IT",
  "LV",
  "LT",
  "LU",
  "MT",
  "NL",
  "PL",
  "PT",
  "RO",
  "SK",
  "SI",
  "ES",
  "SE",
  // The EU places with their own ISO 3166-1 code: six outermost regions, then Åland.
  "GF",
  "GP",
  "MQ",
  "YT",
  "RE",
  "MF",
  "AX",
  // The three EFTA states of the EEA.
  "IS",
  "LI",
  "NO",
  // Svalbard and Jan Mayen: Norwegian data protection law applies.
  "SJ",
  // The United Kingdom.
  "GB",
  // Gibraltar, Jersey, Guernsey, and the Isle of Man: a data protection law of their own.
  "GI",
  "JE",
  "GG",
  "IM",
  // Switzerland.
  "CH",
];

/** The limit of lines of the setup text. check-script holds the page to it. */
export const TAG_SETUP_MAX_LINES = 40;

const AD_DENIED =
  "'ad_storage': 'denied', 'ad_user_data': 'denied', 'ad_personalization': 'denied'";

/** One `consent default` call with all four types (P5). */
function consentCall(storage: "granted" | "denied", region?: readonly string[]): string {
  const where =
    region === undefined ? "" : `, 'region': [${region.map((c) => `'${c}'`).join(", ")}]`;
  return `gtag('consent', 'default', {${AD_DENIED}, 'analytics_storage': '${storage}'${where}});`;
}

/**
 * The text of the inline setup script of each page. Its bytes are a pure
 * function of `mode`: no date, no id, no URL, and no comment, so the CSP hash
 * is the same in each build. It defines `dataLayer` and `gtag` as P1 gives them
 * (developers.google.com/tag-platform/security/guides/csp, last updated
 * 2026-12-08, read 2026-12-12). The consent defaults come before the `js`
 * call, and the region call comes before the call with no region, as in the
 * example of P5 (developers.google.com/tag-platform/security/guides/consent,
 * last updated 2026-10-13, read 2026-12-12). The ad types are denied in each
 * mode. The calls go into `dataLayer` before `gtm.js` loads; Task 6 reads the
 * cookies of the live container as the evidence. The text reads no
 * Global Privacy Control (ruling Q5). The text sets no `url_passthrough` (it
 * would add Google ids to the internal links) and no `ads_data_redaction` (it
 * acts on Ads tags only, and the property has no Ads link).
 */
export function tagSetupText(mode: StorageMode = ANALYTICS_STORAGE): string {
  const head = [
    "window.dataLayer = window.dataLayer || [];",
    "function gtag(){dataLayer.push(arguments);}",
  ];
  const consent =
    mode === "by-region"
      ? [consentCall("denied", DENIED_REGIONS), consentCall("granted")]
      : [consentCall(mode)];
  return [...head, ...consent, "gtag('js', new Date());"].join("\n");
}

/**
 * The paths where the Worker runs first (`run_worker_first`, fact P9:
 * developers.cloudflare.com/workers/static-assets/binding/, read 2026-12-12).
 * Each `*` matches at any depth. Each other request is a free asset request.
 */
export const COUNT_PATTERNS: readonly string[] = [
  "/llms*.txt",
  "/index.md",
  "/*/index.md",
  "/prompts/*",
  "/robots.txt",
  "/agent/index.json",
];

/** The event name of one read of an agent file. It keeps the count apart from the page data. */
export const COUNT_EVENT = "agent_fetch";
/** The kind of agent file that one count names. */
export type FileKind =
  | "llms"
  | "llms_full"
  | "llms_group"
  | "markdown"
  | "prompt"
  | "robots"
  | "agent_index";

/**
 * The `agent` names of AI_CRAWLERS of src/data/crawlers.ts, in that order. The
 * file keeps no import, so the test holds this copy to that list.
 */
export const CRAWLER_CLASSES: readonly string[] = [
  "GPTBot",
  "OAI-SearchBot",
  "ChatGPT-User",
  "ClaudeBot",
  "Claude-User",
  "Claude-SearchBot",
  "PerplexityBot",
  "Perplexity-User",
  "Google-Extended",
  "Applebot",
  "Applebot-Extended",
  "CCBot",
  "MistralAI-User",
  "MistralAI-Index",
  "MistralAI-Training",
  "DuckAssistBot",
];

/**
 * The client classes of the count. The list is append-only: the position of a
 * name is its id, and a moved name joins the count of another client.
 */
export const CLIENT_CLASSES: readonly string[] = [...CRAWLER_CLASSES, "browser", "other"];

/** The day of the list. It is part of each id, so a new list can start new ids. */
const CLIENT_ID_DAY = "20261212";

/**
 * The fixed `client_id` of one class: the day, a dot, and the position from 1.
 * A name outside the list gets the id of `other`, so no free text reaches the id.
 */
export function clientId(c: string): string {
  const at = CLIENT_CLASSES.indexOf(c);
  return `${CLIENT_ID_DAY}.${(at < 0 ? CLIENT_CLASSES.indexOf("other") : at) + 1}`;
}

/** The day of the owner decision on the enhanced measurement events. */
export const ENHANCED_MEASUREMENT_DECIDED = "2026-12-13";

/**
 * Where the owner turns off the collection of user-provided data: the one text
 * that the probe failure line and the runbook name (second review M-5).
 * Verified 2026-12-13, source: the owner's screen of Google Analytics, which
 * shows this path with the setting off. On the same day the container file
 * still held `__ogt_1p_data_v2` with `vtp_isEnabled` true. So another Google
 * setting also turns the collection on; the container file does not name it.
 */
export const USER_DATA_PLACE =
  "Google Analytics, Admin, Property settings, Data collection and modification, Data collection, User-provided data collection";

/**
 * The events that Google Analytics 4 collects on its own on a web stream, with
 * no setting of enhanced measurement. Source: "Automatically collected
 * events", https://support.google.com/analytics/answer/9234069, read
 * 2026-12-13. Of the table, only the events marked "(app, web)" or "(web)"
 * that the page does not list under enhanced measurement apply to a web page
 * tag with no ads and no app: these three. The other events of the table are
 * app events or events of enhanced measurement.
 */
export const AUTOMATIC_EVENTS: readonly { name: string; means: string }[] = [
  { name: "first_visit", means: "the first time a visitor uses the site" },
  { name: "session_start", means: "the start of a visit" },
  { name: "user_engagement", means: "the page is in focus for at least one second" },
];

/** One setting of the enhanced measurement of Google Analytics 4. */
export interface MeasurementSetting {
  /** The function of the container file that runs the setting. */
  fn: string;
  /** The name of the setting in Google Analytics: Admin, Data streams, the web stream, Enhanced measurement. */
  setting: string;
  /** The events that the setting sends. */
  events: readonly string[];
  /** On or off, by the owner decision of ENHANCED_MEASUREMENT_DECIDED. */
  on: boolean;
  reason: string;
}

/**
 * The seven settings of enhanced measurement, each on or off by the owner
 * decision of 2026-12-13. The property records these events on its own, with
 * no code of the site. probe-container fails each function of the container
 * that is off here, and the page "Analytics on this site" can render this
 * list. The names and the events: support.google.com/analytics/answer/9216061,
 * "Enhanced measurement events", read 2026-12-13. The functions: the live
 * container file of 2026-12-13, which has one `__ccd_em_*` entry for each
 * setting and no on or off flag in the entry. That an entry leaves the file
 * when its setting is off is not verified; Task 6 runs the probe after the
 * owner changes the settings. The deploy guard runs the same probe and refuses
 * a deploy on a failure (ruling G5). If an entry stays after its setting is
 * off, change the probe rule (scripts/lib/container.ts, probeContainer says
 * how), not the gate (final review M7, dated 2026-12-13).
 */
export const ENHANCED_MEASUREMENT: readonly MeasurementSetting[] = [
  {
    fn: "__ccd_em_page_view",
    setting: "Page views",
    events: ["page_view"],
    on: true,
    reason: "the owner keeps it on: the count of page views is the purpose of the tag",
  },
  {
    fn: "__ccd_em_outbound_click",
    setting: "Outbound clicks",
    events: ["click"],
    on: true,
    reason: "the owner keeps it on: it shows which links to other sites readers follow",
  },
  {
    fn: "__ccd_em_download",
    setting: "File downloads",
    events: ["file_download"],
    on: true,
    reason: "the owner keeps it on: it shows which files readers download",
  },
  {
    fn: "__ccd_em_scroll",
    setting: "Scrolls",
    events: ["scroll"],
    on: false,
    reason: "the owner turns it off: the site has no use for the scroll depth",
  },
  {
    fn: "__ccd_em_site_search",
    setting: "Site search",
    events: ["view_search_results"],
    on: false,
    reason: "the owner turns it off: the site does not record what readers search for",
  },
  {
    fn: "__ccd_em_form",
    setting: "Form interactions",
    events: ["form_start", "form_submit"],
    on: false,
    reason: "the owner turns it off: the site does not record form use",
  },
  {
    fn: "__ccd_em_video",
    setting: "Video engagement",
    events: ["video_start", "video_progress", "video_complete"],
    on: false,
    reason: "the owner turns it off: the site has no video (plan owner step 2)",
  },
];

/** The docs page that states what the site measures. */
export const ANALYTICS_PAGE = "/docs/site-analytics/";

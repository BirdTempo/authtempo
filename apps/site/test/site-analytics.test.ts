import { runInNewContext } from "node:vm";
import { describe, expect, it } from "vitest";
import { SCRIPT_FORBIDDEN } from "../scripts/check-script.ts";
import { AI_CRAWLERS } from "../src/data/crawlers.ts";
import {
  ANALYTICS_PAGE,
  ANALYTICS_STORAGE,
  CLIENT_CLASSES,
  COUNT_EVENT,
  COUNT_PATTERNS,
  CRAWLER_CLASSES,
  CSP_HOSTS,
  clientId,
  DENIED_REGIONS,
  MEASUREMENT_ID,
  type StorageMode,
  TAG_CONTAINER_ID,
  TAG_HOST,
  TAG_SETUP_MAX_LINES,
  TAG_SRC,
  tagSetupText,
} from "../src/data/site-analytics.ts";

type Call = [string, ...unknown[]];
type Consent = Record<string, unknown>;

const MODES: readonly StorageMode[] = ["by-region", "granted", "denied"];
const AD_DENIED = { ad_storage: "denied", ad_user_data: "denied", ad_personalization: "denied" };

/**
 * Runs the setup text in a new context, as a browser runs the inline script.
 * The stub `dataLayer` is the array of the page, and `gpc` is the value of
 * `navigator.globalPrivacyControl`. The site does not honour Global Privacy
 * Control (ruling Q5), so `gpc` must change nothing. The calls go through
 * JSON, so the test compares plain values and the date of the `js` call is a
 * string.
 */
function run(mode: StorageMode, gpc?: boolean): Call[] {
  const dataLayer: unknown[] = [];
  const context: Record<string, unknown> = {
    dataLayer,
    navigator: gpc === undefined ? {} : { globalPrivacyControl: gpc },
  };
  context.window = context;
  runInNewContext(tagSetupText(mode), context);
  return JSON.parse(JSON.stringify(dataLayer.map((a) => Array.from(a as ArrayLike<unknown>))));
}

const consents = (calls: Call[]): Consent[] =>
  calls.filter((c) => c[0] === "consent").map((c) => c[2] as Consent);

describe("site analytics", () => {
  it("1. denies the ad types always", () => {
    for (const mode of MODES)
      for (const gpc of [undefined, false, true]) {
        const calls = run(mode, gpc).filter((c) => c[0] === "consent");
        expect(calls.length).toBeGreaterThan(0);
        for (const call of calls) {
          expect(call[1]).toBe("default");
          expect(call[2]).toMatchObject(AD_DENIED);
          expect(Object.keys(call[2] as Consent)).toContain("analytics_storage");
        }
      }
  });

  it("2. denies storage by region", () => {
    // Google's example of P5 puts the region call before the call with no
    // region. The more specific region wins, so the order is a safe margin.
    for (const gpc of [undefined, false, true])
      expect(run("by-region", gpc)).toEqual([
        [
          "consent",
          "default",
          { ...AD_DENIED, analytics_storage: "denied", region: [...DENIED_REGIONS] },
        ],
        ["consent", "default", { ...AD_DENIED, analytics_storage: "granted" }],
        ["js", expect.any(String)],
      ]);
  });

  it("3. one constant changes it", () => {
    for (const mode of ["granted", "denied"] as const)
      expect(run(mode)).toEqual([
        ["consent", "default", { ...AD_DENIED, analytics_storage: mode }],
        ["js", expect.any(String)],
      ]);
    expect(ANALYTICS_STORAGE).toBe("by-region");
    expect(tagSetupText()).toBe(tagSetupText(ANALYTICS_STORAGE));
  });

  it("4. does not read Global Privacy Control (ruling Q5)", () => {
    for (const mode of MODES) {
      expect(tagSetupText(mode)).not.toMatch(/globalPrivacyControl|navigator|gpc/);
      expect(consents(run(mode, true))).toEqual(consents(run(mode)));
    }
    expect(consents(run("granted", true))).toEqual([
      { ...AD_DENIED, analytics_storage: "granted" },
    ]);
  });

  it("5. orders the calls", () => {
    for (const mode of MODES) {
      const names = run(mode).map((c) => c[0]);
      expect(names.filter((n) => n === "js")).toHaveLength(1);
      expect(names.at(-1)).toBe("js");
      expect(names.slice(0, -1).every((n) => n === "consent")).toBe(true);
    }
  });

  it("6. sends and loads nothing", () => {
    for (const mode of MODES) {
      const text = tagSetupText(mode);
      for (const re of SCRIPT_FORBIDDEN) expect(text).not.toMatch(re);
      expect(text.trimEnd().split("\n").length).toBeLessThanOrEqual(TAG_SETUP_MAX_LINES);
      for (const word of ["GTM-", "G-K7", "http", "/*", "${"]) expect(text).not.toContain(word);
      // No value that changes between builds: the text is a pure function of the mode.
      expect(tagSetupText(mode)).toBe(text);
    }
    expect(TAG_SETUP_MAX_LINES).toBe(40);
  });

  it("7. holds the regions", () => {
    expect(DENIED_REGIONS).toHaveLength(44);
    expect(new Set(DENIED_REGIONS).size).toBe(44);
    for (const code of DENIED_REGIONS) expect(code).toMatch(/^[A-Z]{2}$/);
    // The EU places with their own ISO 3166-1 code (fix round 1), then GB and CH.
    for (const code of ["GF", "GP", "MQ", "YT", "RE", "MF", "AX", "GB", "CH"])
      expect(DENIED_REGIONS).toContain(code);
    // Places with a data protection law of their own or of Norway (ruling G2).
    for (const code of ["SJ", "GI", "JE", "GG", "IM"]) expect(DENIED_REGIONS).toContain(code);
    // Not in the EU or the EEA: three overseas countries and territories, and the Faroe Islands.
    for (const code of ["BL", "PM", "GL", "FO", "UK", "US"])
      expect(DENIED_REGIONS).not.toContain(code);
  });

  it("8. keeps the ids of the classes", () => {
    expect(CLIENT_CLASSES).toHaveLength(18);
    expect(new Set(CLIENT_CLASSES).size).toBe(18);
    expect(CRAWLER_CLASSES).toEqual(AI_CRAWLERS.map((c) => c.agent));
    expect(CLIENT_CLASSES).toEqual([...CRAWLER_CLASSES, "browser", "other"]);
    expect(clientId("GPTBot")).toBe("20261212.1");
    expect(clientId("ClaudeBot")).toBe("20261212.4");
    expect(clientId("other")).toBe("20261212.18");
    expect(clientId("not-a-class")).toBe("20261212.18");
  });

  it("9. names one container", () => {
    expect(TAG_SRC).toBe("https://www.googletagmanager.com/gtm.js?id=GTM-KW2ZCGC3");
    expect(TAG_CONTAINER_ID).toBe("GTM-KW2ZCGC3");
    expect(MEASUREMENT_ID).toBe("G-K7J07TSRRQ");
    expect(TAG_HOST).toBe("https://www.googletagmanager.com");
  });

  it("10. holds the values that later tasks consume", () => {
    expect(CSP_HOSTS).toEqual({
      script: ["https://www.googletagmanager.com"],
      img: ["https://www.googletagmanager.com", "https://*.google-analytics.com"],
      connect: [
        "https://www.googletagmanager.com",
        "https://*.google-analytics.com",
        "https://*.analytics.google.com",
      ],
    });
    expect(COUNT_PATTERNS).toEqual([
      "/llms*.txt",
      "/index.md",
      "/*/index.md",
      "/prompts/*",
      "/robots.txt",
      "/agent/index.json",
    ]);
    expect(COUNT_EVENT).toBe("agent_fetch");
    expect(ANALYTICS_PAGE).toBe("/docs/site-analytics/");
  });
});

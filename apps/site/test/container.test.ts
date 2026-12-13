import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { containerReport, probeLines } from "../scripts/lib/container.ts";
import { SITE } from "../scripts/lib/paths.ts";
import {
  ENHANCED_MEASUREMENT,
  ENHANCED_MEASUREMENT_DECIDED,
  MEASUREMENT_ID,
  TAG_CONTAINER_ID,
  USER_DATA_PLACE,
} from "../src/data/site-analytics.ts";

// Plan 2026-12-12-site-analytics Task 2 rows 10 and 11. The fixtures are short
// texts with the id strings and the function entries, not copies of the live
// file. No test fetches the live container: probe-container runs by hand, and
// the deploy guard runs it at a deploy (test/container-gate.test.ts uses stubs).
const fixture = (name: string) => readFileSync(`${SITE}test/fixtures/container/${name}`, "utf8");
const EXPECT = {
  container: TAG_CONTAINER_ID,
  destination: MEASUREMENT_ID,
  measurement: ENHANCED_MEASUREMENT,
};
const GOOD = fixture("google-tag.js");

describe("ENHANCED_MEASUREMENT, the owner decision of 2026-12-13", () => {
  it("names the seven settings and keeps three on, each with a reason", () => {
    expect(ENHANCED_MEASUREMENT).toHaveLength(7);
    expect(ENHANCED_MEASUREMENT_DECIDED).toBe("2026-12-13");
    expect(ENHANCED_MEASUREMENT.filter((e) => e.on).map((e) => e.fn)).toEqual([
      "__ccd_em_page_view",
      "__ccd_em_outbound_click",
      "__ccd_em_download",
    ]);
    expect(ENHANCED_MEASUREMENT.filter((e) => !e.on).map((e) => e.setting)).toEqual([
      "Scrolls",
      "Site search",
      "Form interactions",
      "Video engagement",
    ]);
    for (const e of ENHANCED_MEASUREMENT) {
      expect(e.fn).toMatch(/^__ccd_em_[a-z_]+$/);
      expect(e.events.length, e.fn).toBeGreaterThan(0);
      expect(e.reason.split(" ").length, e.fn).toBeGreaterThan(4);
    }
  });
});

describe("containerReport", () => {
  it("reads a good container: one Google tag and one destination (row 10)", () => {
    const r = containerReport(GOOD, EXPECT);
    expect(r.failures).toEqual([]);
    expect(r.destinations).toEqual(["G-K7J07TSRRQ"]);
    expect(r.functions).toEqual(["__dest_ga", "__e", "__gct", "__u"]);
    expect(r.userData).toBeNull();
    expect(r.measurement).toEqual([]);
  });

  // The live container of 2026-12-13T02:54:58Z runs its Google tag as
  // `{"function":"__gct","vtp_trackingId":"G-K7J07TSRRQ",...}`, beside
  // `__dest_ga`. It holds no `__googtag`: an earlier fixture invented that name.
  it("needs the Google tag of the live shape, __gct with the Measurement ID", () => {
    for (const name of [
      "google-tag.js",
      "measurement-allowed.js",
      "measurement-all.js",
      "user-data.js",
      "custom-html.js",
    ]) {
      expect(fixture(name), name).toContain(
        '{"function":"__gct","vtp_trackingId":"G-K7J07TSRRQ","vtp_sessionDuration":0,"tag_id":4}',
      );
      expect(fixture(name), name).not.toContain("__googtag");
    }
    const noTag = GOOD.replace('{"function":"__gct",', '{"function":"__x",');
    expect(containerReport(noTag, EXPECT).failures).toEqual([
      "the container holds no Google tag (__gct) for G-K7J07TSRRQ",
    ]);
  });

  it("passes the live shape with the three allowed events and no user-provided data", () => {
    const r = containerReport(fixture("measurement-allowed.js"), EXPECT);
    expect(r.failures).toEqual([]);
    expect(r.userData).toBeNull();
  });

  it("refuses a container whose Google tag names another id", () => {
    const other = fixture("measurement-allowed.js").replace(
      '"vtp_trackingId":"G-K7J07TSRRQ"',
      '"vtp_trackingId":"G-AAAAAAAAAA"',
    );
    expect(containerReport(other, EXPECT).failures).toEqual([
      "the container names the destinations G-AAAAAAAAAA, G-K7J07TSRRQ; it names only G-K7J07TSRRQ",
      "the container holds no Google tag (__gct) for G-K7J07TSRRQ",
    ]);
  });

  // Fix round 1, M5: the automatic collection of user-provided data.
  const USER_DATA = fixture("user-data.js");
  // Second review M-5: one source for the path of the setting, the data file.
  const TURN_OFF = `turn off ${USER_DATA_PLACE}. If that setting is off, read the Google tag settings of the web stream: the container file does not name the setting that turns it on`;

  it("names one path of the setting, from the data file", () => {
    // Read on the owner's screen on 2026-12-13.
    expect(USER_DATA_PLACE).toBe(
      "Google Analytics, Admin, Property settings, Data collection and modification, Data collection, User-provided data collection",
    );
    expect(readFileSync(`${SITE}scripts/lib/container.ts`, "utf8")).not.toContain(
      "Data collection,",
    );
  });

  it("refuses the automatic collection of user-provided data, with the setting to turn off", () => {
    const r = containerReport(USER_DATA, EXPECT);
    expect(r.userData).toEqual({ enabled: true, auto: ["email", "phone", "address"] });
    expect(r.failures).toEqual([
      `the container collects user-provided data, with automatic detection of email, phone, address; ${TURN_OFF}`,
    ]);
  });

  it("refuses the collection with no automatic detection", () => {
    const manual = USER_DATA.replace('"vtp_isAutoEnabled":true', '"vtp_isAutoEnabled":false');
    const r = containerReport(manual, EXPECT);
    expect(r.userData).toEqual({ enabled: true, auto: [] });
    expect(r.failures).toEqual([
      `the container collects user-provided data, with no automatic detection; ${TURN_OFF}`,
    ]);
  });

  it("passes the function when the collection is off", () => {
    const off = USER_DATA.replace('"vtp_isEnabled":true', '"vtp_isEnabled":false');
    const r = containerReport(off, EXPECT);
    expect(r.userData).toEqual({ enabled: false, auto: [] });
    expect(r.failures).toEqual([]);
  });

  // Fix round 2: the owner decision of 2026-12-13 on enhanced measurement.
  const ALLOWED = fixture("measurement-allowed.js");
  const PLACE = "Google Analytics, Admin, Data streams, the web stream, Enhanced measurement";

  it("passes the three allowed enhanced measurement events", () => {
    const r = containerReport(ALLOWED, EXPECT);
    expect(r.failures).toEqual([]);
    expect(r.measurement).toEqual([
      "__ccd_em_download",
      "__ccd_em_outbound_click",
      "__ccd_em_page_view",
    ]);
    expect(r.measurementMissing).toEqual([]);
  });

  it("refuses each enhanced measurement event that the owner turned off, with its place", () => {
    const r = containerReport(fixture("measurement-all.js"), EXPECT);
    expect(r.measurement).toHaveLength(7);
    expect(r.failures).toEqual([
      `the property measures "Form interactions" (__ccd_em_form) on its own, and ENHANCED_MEASUREMENT has it off; turn it off: ${PLACE}`,
      `the property measures "Scrolls" (__ccd_em_scroll) on its own, and ENHANCED_MEASUREMENT has it off; turn it off: ${PLACE}`,
      `the property measures "Site search" (__ccd_em_site_search) on its own, and ENHANCED_MEASUREMENT has it off; turn it off: ${PLACE}`,
      `the property measures "Video engagement" (__ccd_em_video) on its own, and ENHANCED_MEASUREMENT has it off; turn it off: ${PLACE}`,
    ]);
  });

  it("refuses an enhanced measurement event that the list does not name", () => {
    const text = ALLOWED.replace(
      '{"function":"__e"}',
      '{"function":"__e"},{"function":"__ccd_em_new"}',
    );
    expect(containerReport(text, EXPECT).failures).toEqual([
      `the property measures __ccd_em_new on its own, and ENHANCED_MEASUREMENT does not name it; turn it off: ${PLACE}`,
    ]);
  });

  it("prints a pass that names the three allowed events", () => {
    const lines = probeLines(containerReport(ALLOWED, EXPECT), ENHANCED_MEASUREMENT);
    expect(lines).toEqual({
      ok: true,
      out: [
        "probe-container: functions __ccd_em_download __ccd_em_outbound_click __ccd_em_page_view __dest_ga __e __gct",
        "probe-container: enhanced measurement on: Page views (__ccd_em_page_view), Outbound clicks (__ccd_em_outbound_click), File downloads (__ccd_em_download)",
        "probe-container: PASS functions=6 destinations=G-K7J07TSRRQ",
      ],
      err: [],
    });
  });

  it("prints a FAIL line for each event that is off, and no pass", () => {
    const r = containerReport(fixture("measurement-all.js"), EXPECT);
    const lines = probeLines(r, ENHANCED_MEASUREMENT);
    expect(lines.ok).toBe(false);
    expect(lines.err).toEqual([
      ...r.failures.map((f) => `probe-container: ${f}`),
      "probe-container: FAIL functions=10 failures=4",
    ]);
    expect(lines.out.filter((l) => l.includes("PASS"))).toEqual([]);
  });

  it("prints a WARN, not a FAIL, for an allowed event that is absent", () => {
    const text = ALLOWED.replace('"function":"__ccd_em_download"', '"function":"__x"');
    const lines = probeLines(containerReport(text, EXPECT), ENHANCED_MEASUREMENT);
    expect(lines.ok).toBe(true);
    expect(lines.out).toContain(
      `probe-container: WARN the container lacks the allowed enhanced measurement event "File downloads" (__ccd_em_download); the owner keeps it on: ${PLACE}`,
    );
    expect(lines.out).toContain(
      "probe-container: enhanced measurement on: Page views (__ccd_em_page_view), Outbound clicks (__ccd_em_outbound_click)",
    );
  });

  it("names an allowed event that is absent, with no failure", () => {
    const text = ALLOWED.replace('"function":"__ccd_em_download"', '"function":"__x"');
    const r = containerReport(text, EXPECT);
    expect(r.failures).toEqual([]);
    expect(r.measurementMissing).toEqual(["__ccd_em_download"]);
  });

  it("refuses a Custom HTML tag (row 11)", () => {
    const r = containerReport(fixture("custom-html.js"), EXPECT);
    expect(r.failures).toEqual(["the container holds a Custom HTML tag (__html)"]);
  });

  it("refuses a Custom JavaScript variable and a custom template", () => {
    const text = GOOD.replace(
      '{"function":"__e"}',
      '{"function":"__e"},{"function":"__jsm"},{"function":"__cvt_123_456"}',
    );
    // In the sorted order of the function names.
    expect(containerReport(text, EXPECT).failures).toEqual([
      "the container holds a custom template (__cvt_123_456)",
      "the container holds a Custom JavaScript variable (__jsm)",
    ]);
  });

  it("refuses a text that lacks the container id", () => {
    expect(
      containerReport(GOOD.replaceAll(TAG_CONTAINER_ID, "GTM-OTHER01"), EXPECT).failures,
    ).toEqual(["the container text lacks GTM-KW2ZCGC3"]);
  });

  it("refuses a second destination and a missing one", () => {
    const two = GOOD.replace(
      '"tag_id":4}',
      '"tag_id":4},{"function":"__gct","vtp_trackingId":"G-AAAAAAAAAA","tag_id":5}',
    );
    expect(containerReport(two, EXPECT).failures).toEqual([
      "the container names the destinations G-AAAAAAAAAA, G-K7J07TSRRQ; it names only G-K7J07TSRRQ",
    ]);
    expect(containerReport(GOOD.replaceAll(MEASUREMENT_ID, ""), EXPECT).failures).toEqual([
      "the container names the destinations (none); it names only G-K7J07TSRRQ",
      "the container holds no Google tag (__gct) for G-K7J07TSRRQ",
    ]);
  });
});

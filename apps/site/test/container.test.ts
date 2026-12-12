import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { containerReport } from "../scripts/lib/container.ts";
import { SITE } from "../scripts/lib/paths.ts";
import { MEASUREMENT_ID, TAG_CONTAINER_ID } from "../src/data/site-analytics.ts";

// Plan 2026-12-12-site-analytics Task 2 rows 10 and 11. The fixtures are short
// texts with the id strings and the function entries, not copies of the live
// file. No test fetches the live container: probe-container runs by hand.
const fixture = (name: string) => readFileSync(`${SITE}test/fixtures/container/${name}`, "utf8");
const EXPECT = { container: TAG_CONTAINER_ID, destination: MEASUREMENT_ID };
const GOOD = fixture("google-tag.js");

describe("containerReport", () => {
  it("reads a good container: one Google tag and one destination (row 10)", () => {
    const r = containerReport(GOOD, EXPECT);
    expect(r.failures).toEqual([]);
    expect(r.destinations).toEqual(["G-K7J07TSRRQ"]);
    expect(r.functions).toEqual(["__e", "__googtag", "__u"]);
    expect(r.userData).toBeNull();
    expect(r.measurement).toEqual([]);
  });

  // Fix round 1, M5: the automatic collection of user-provided data.
  const USER_DATA = fixture("user-data.js");
  const TURN_OFF =
    'turn off Google Analytics, Admin, Data collection, "User-provided data collection"';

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

  it("lists the enhanced measurement functions", () => {
    expect(containerReport(USER_DATA, EXPECT).measurement).toEqual([
      "__ccd_em_form",
      "__ccd_em_video",
    ]);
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
      '"tag_id":1}',
      '"tag_id":1},{"function":"__googtag","vtp_tagId":"G-AAAAAAAAAA"}',
    );
    expect(containerReport(two, EXPECT).failures).toEqual([
      "the container names the destinations G-AAAAAAAAAA, G-K7J07TSRRQ; it names only G-K7J07TSRRQ",
    ]);
    expect(containerReport(GOOD.replaceAll(MEASUREMENT_ID, ""), EXPECT).failures).toEqual([
      "the container names the destinations (none); it names only G-K7J07TSRRQ",
    ]);
  });
});

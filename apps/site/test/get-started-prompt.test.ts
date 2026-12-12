import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { SITE } from "../scripts/lib/paths.ts";
import { promptText } from "../scripts/lib/prompts.ts";
import { GET_STARTED_RULES, GET_STARTED_STEPS, PROMPTS } from "../src/data/prompts.ts";

// Plan "agent docs and quickstarts" Task 0. The getting-started prompt is the
// file prompts/get-started.txt. An agent runs it on the machine of a reader,
// so each step must hold the names that the plan gives it.

const text = readFileSync(`${SITE}prompts/get-started.txt`, "utf8");
const lines = text.split("\n");

/** The numbered steps, by their number. */
const steps = lines.filter((l) => /^\d+\. /.test(l));

/** The rule lines: each "- " line between "Rules:" and "Steps:". */
const rules = lines
  .slice(lines.indexOf("Rules:") + 1, lines.indexOf("Steps:"))
  .filter((l) => l.startsWith("- "));

describe("prompts/get-started.txt", () => {
  it("has exactly 8 steps, numbered 1 to 8, and each step holds its names", () => {
    expect(steps.map((s) => Number(/^(\d+)\./.exec(s)?.[1]))).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
    expect(GET_STARTED_STEPS.map((s) => s.step)).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
    for (const { step, must } of GET_STARTED_STEPS)
      for (const m of must) expect(steps[step - 1], `step ${step}: ${m}`).toContain(m);
  });

  it("holds each rule of GET_STARTED_RULES", () => {
    expect(rules.length).toBeGreaterThan(0);
    for (const r of GET_STARTED_RULES)
      expect(
        rules.some((l) => l.includes(r)),
        r,
      ).toBe(true);
  });

  it("gives the path with no tools in step 1", () => {
    expect(steps[0]).toContain("ask me to approve the server and to start a new session");
    expect(steps[0]).toContain("https://authtempo.com/llms.txt");
  });

  it("stops at another auth product", () => {
    expect(
      rules.filter((l) => l.includes("stop and show me https://authtempo.com/docs/migrate/")),
    ).toHaveLength(1);
  });

  it("is the text of the start row, with no final line feed", () => {
    const start = PROMPTS.find((r) => r.kind === "start");
    expect(start?.id).toBe("get-started");
    if (start) expect(promptText(start)).toBe(text.replace(/\n$/, ""));
  });
});

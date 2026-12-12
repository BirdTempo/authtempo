import { readFileSync } from "node:fs";
import * as core from "@authtempo/core/operator-secret";
import { describe, expect, it } from "vitest";
import * as checks from "../src/checks.js";
import * as cli from "../src/index.js";
import * as loopback from "../src/loopback.js";

// Ruling J2 of plan q2: core is the one source of the group, the protocol, and
// the local rule. The CLI exports the names of core again and holds no copy, so
// the hop report of core and the checks of the CLI cannot judge two ways.
describe("the four names of core (plan q2 Task 0, ruling J2)", () => {
  it("exports the group and the protocol of core", () => {
    expect(cli.POST_QUANTUM_GROUP).toBe(core.POST_QUANTUM_GROUP);
    expect(cli.POST_QUANTUM_PROTOCOL).toBe(core.POST_QUANTUM_PROTOCOL);
    expect(checks.POST_QUANTUM_GROUP).toBe(core.POST_QUANTUM_GROUP);
    expect(checks.POST_QUANTUM_PROTOCOL).toBe(core.POST_QUANTUM_PROTOCOL);
    // A string copy has the same value, so the source must hold no assignment of either name.
    for (const file of ["checks.ts", "loopback.ts", "index.ts"])
      expect(readFileSync(new URL(`../src/${file}`, import.meta.url), "utf8"), file).not.toMatch(
        /\b(POST_QUANTUM_GROUP|POST_QUANTUM_PROTOCOL|LOCAL_RULE_TEXT)\s*=/,
      );
  });

  it("exports the local rule of core, the same function", () => {
    expect(loopback.isLoopbackHost).toBe(core.isLoopbackHost);
    expect(loopback.LOCAL_RULE_TEXT).toBe(core.LOCAL_RULE_TEXT);
  });
});

import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  compareVersions,
  floorOf,
  ML_DSA_FLOOR,
  planOf,
  REQUIRED_CHECKS,
  verdictOf,
} from "../../node-versions-plan.mjs";
import { NODE_FLOOR, PACKAGE_NODES } from "../src/lib/release-facts.ts";
import { releasedNames } from "../src/lib/released.ts";
import { readWorkspace } from "../src/lib/workspace.ts";

/** The first version of each later Node line that has node:sqlite with no flag. */
const LINE_STARTS: readonly string[] = ["23.4.0", "24.0.0"];

// The test of the old Node versions (job node-versions of ci.yml). The counts
// are numbers on purpose: a check that does not run must change a number. This
// test holds each number to the real manifests, so a new entry fails here first.
const ROOT = fileURLToPath(new URL("../../../", import.meta.url));
const RELEASED = releasedNames(ROOT);
const MANIFESTS = readWorkspace(ROOT)
  .filter((p) => RELEASED.includes(p.name))
  .map((p) => p.manifest as { name: string; engines?: { node?: string }; exports?: object });

describe("scripts/node-versions.mjs", () => {
  it("compares versions by number, and reads the floor of an engines range", () => {
    expect(compareVersions("22.13.0", "22.9.0")).toBe(1);
    expect(compareVersions("22.0.0", "22.0.0")).toBe(0);
    expect(compareVersions("22.18.0", "24.0.0")).toBe(-1);
    expect(floorOf(">=22")).toBe("22.0.0");
    expect(floorOf(">=22.13")).toBe("22.13.0");
    expect(floorOf(">=22.13.1")).toBe("22.13.1");
    // Another form has a floor that this reader does not know, so it stops.
    for (const range of ["^22", "22", ">=22 <25", undefined])
      expect(() => floorOf(range)).toThrow(`the engines range ${range} is not ">=<version>"`);
  });

  it("runs each floor of a released package, and the ML-DSA floor", () => {
    // Each floor is in the list: a floor that no step runs has no proof.
    const floors = new Set(MANIFESTS.map((m) => floorOf(m.engines?.node)));
    // LINE_STARTS are the later lines. A floor of 22.13 does not prove them:
    // node:sqlite got numbered values in 22.20.0, and only in 24.7.0 of the 24 line.
    expect([...floors, ...LINE_STARTS, ML_DSA_FLOOR].sort()).toEqual([...PACKAGE_NODES]);
    // The contributor floor is the ML-DSA floor: the tests need ML-DSA-44.
    expect(NODE_FLOOR).toBe(ML_DSA_FLOOR);
  });

  it("holds the required counts to the manifests", () => {
    expect(MANIFESTS).toHaveLength(RELEASED.length);
    for (const version of PACKAGE_NODES) {
      const { promised, entries, required } = planOf(version, MANIFESTS);
      expect(required, version).toBeDefined();
      expect({ packages: promised.length, entries: entries.length }, version).toEqual({
        packages: required?.packages,
        entries: required?.entries,
      });
    }
    // One row for each version of the job where the counts change, and no other
    // row. LINE_STARTS have the counts of 22.13.0.
    expect(REQUIRED_CHECKS.map((r) => r.from)).toEqual(
      PACKAGE_NODES.filter((v) => !LINE_STARTS.includes(v)),
    );
  });

  it("plans only the packages that promise the version, and names the others", () => {
    const manifests = [
      { name: "@x/a", engines: { node: ">=22" }, exports: { ".": "./a.js", "./b": "./b.js" } },
      { name: "@x/c", engines: { node: ">=22.13" }, exports: { ".": "./c.js" } },
    ];
    expect(planOf("22.12.0", manifests)).toMatchObject({
      promised: ["@x/a"],
      notPromised: ["@x/c >=22.13"],
      entries: ["@x/a", "@x/a/b"],
    });
    expect(planOf("22.13.0", manifests)).toMatchObject({
      promised: ["@x/a", "@x/c"],
      notPromised: [],
      entries: ["@x/a", "@x/a/b", "@x/c"],
    });
    // A package with no exports map has no entry to load.
    expect(() =>
      planOf("24.7.0", [{ name: "@x/d", engines: { node: ">=22" }, exports: undefined }]),
    ).toThrow("@x/d has no exports map");
  });

  it("takes the row of the newest version that is not above the running one", () => {
    const from = (v: string) => planOf(v, []).required?.from;
    expect(from("21.7.3")).toBeUndefined();
    expect(from("22.0.0")).toBe("22.0.0");
    expect(from("22.12.9")).toBe("22.0.0");
    expect(from("22.18.0")).toBe("22.13.0");
    expect(from("24.6.0")).toBe("22.13.0");
    expect(from("24.7.0")).toBe("24.7.0");
    expect(from("26.10.0")).toBe("24.7.0");
  });

  it("passes only the required counts with no failure", () => {
    const required = { from: "22.0.0", packages: 2, entries: 3, checks: 10 };
    const run = { version: "22.0.0", packages: 2, entries: 3, checks: 10, failures: [] };
    expect(verdictOf(run, required)).toEqual({
      code: 0,
      line: "node-versions: PASS node=22.0.0 packages=2 entries=3 checks=10 failures=0",
      failures: [],
    });
    const fails = (change: object, ...failures: string[]) =>
      expect(verdictOf({ ...run, ...change }, required)).toMatchObject({ code: 1, failures });
    fails({ checks: 9 }, "the run made 9 checks, not 10");
    fails({ checks: 11 }, "the run made 11 checks, not 10");
    fails({ entries: 2 }, "the run loaded 2 entries, not 3");
    fails({ packages: 1 }, "the run read 1 packages, not 2");
    fails({ failures: ["x"] }, "x");
    expect(verdictOf({ ...run, version: "20.0.0" }, undefined)).toMatchObject({
      code: 1,
      line: "node-versions: FAIL node=20.0.0 packages=2 entries=3 checks=10 failures=1",
      failures: ["no row of REQUIRED_CHECKS covers Node 20.0.0"],
    });
  });

  it("stops when the running Node is not the version of the argument", () => {
    // setup-node with no effect leaves the old Node on the path. The step must then fail.
    const run = (...args: string[]) => {
      const r = spawnSync(process.execPath, [`${ROOT}scripts/node-versions.mjs`, ...args], {
        encoding: "utf8",
        timeout: 60_000,
      });
      return { status: r.status, err: r.stderr.trim() };
    };
    expect(run("22.0.1")).toEqual({
      status: 2,
      err: `node-versions: FAIL this is Node ${process.versions.node}, not 22.0.1`,
    });
    expect(run()).toEqual({
      status: 2,
      err: "node-versions: FAIL usage: node scripts/node-versions.mjs <version>",
    });
  });

  // Review I1: a built entry that ends the process gave exit 0 and no verdict.
  // Each case runs the real script over a small workspace with one package.
  const runWith = (entry: string) => {
    const dir = mkdtempSync(join(tmpdir(), "authtempo-node-versions-test-"));
    try {
      for (const folder of ["scripts", ".changeset", "packages/x"])
        mkdirSync(join(dir, folder), { recursive: true });
      for (const file of ["node-versions.mjs", "node-versions-plan.mjs"])
        copyFileSync(`${ROOT}scripts/${file}`, join(dir, "scripts", file));
      writeFileSync(join(dir, ".changeset/config.json"), '{ "fixed": [["@authtempo/x"]] }');
      const manifest = {
        name: "@authtempo/x",
        type: "module",
        engines: { node: ">=22" },
        exports: { ".": "./index.js" },
      };
      writeFileSync(join(dir, "packages/x/package.json"), JSON.stringify(manifest));
      writeFileSync(join(dir, "packages/x/index.js"), entry);
      const r = spawnSync(
        process.execPath,
        [join(dir, "scripts/node-versions.mjs"), process.versions.node],
        { encoding: "utf8", timeout: 60_000 },
      );
      return { status: r.status, out: r.stdout, err: r.stderr };
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };
  const NO_VERDICT = `node-versions: FAIL node=${process.versions.node} the process ended with no verdict`;

  it.each([
    ["at its load", "process.exit(0);"],
    ["after its load", "setImmediate(() => process.exit(0)); await new Promise(() => {});"],
    ["with no event left", "await new Promise(() => {});"],
  ])("fails when an entry ends the process %s", (_when, entry) => {
    const r = runWith(entry);
    expect(r.status).toBe(1);
    expect(r.err).toContain(NO_VERDICT);
    expect(r.out).not.toContain("node-versions: ");
  });

  it("keeps the exit code of a FAIL when an entry sets another one at the exit", () => {
    const r = runWith("process.on('exit', () => { process.exitCode = 0; });");
    expect(r.out).toContain(`node-versions: FAIL node=${process.versions.node} packages=1 `);
    expect(r.out).toContain("the run loaded 1 entries, not 79");
    expect(r.err).not.toContain("no verdict");
    expect(r.status).toBe(1);
  });

  it("quotes the refusal of core", () => {
    // The script compares the text of the ConfigError with its own copy. A copy
    // that core no longer throws fails on each Node without ML-DSA-44.
    const script = readFileSync(`${ROOT}scripts/node-versions.mjs`, "utf8");
    const text =
      "needs ML-DSA-44 in the Web Crypto of the runtime: Node 24.7 or newer, or the Workers flag webcrypto_modern_algorithms";
    expect(script).toContain(`"jwtMint.alg ML-DSA-44 ${text}"`);
    expect(readFileSync(`${ROOT}packages/core/src/config.ts`, "utf8")).toContain(
      // biome-ignore lint/suspicious/noTemplateCurlyInString: the template of core, as text.
      `${text.replaceAll("ML-DSA-44", "${alg}")}`,
    );
  });
});

import { describe, expect, it } from "vitest";
import { rawBodyReads } from "../../../scripts/body-reads.mjs";
import turboText from "../../../turbo.json?raw";

/**
 * Every read of a request body in core goes through a capped reader (ruling
 * 46 Minor 1 of the 12j lane). The scan of scripts/body-reads.mjs reads the
 * source with the TypeScript compiler API and its type checker, and lists
 * each raw read of a Request. A raw read outside the allowed list fails.
 */

/** The specifier in a constant keeps the compiler API out of core's typecheck. */
const TS_MODULE = "typescript-api";
const pathOf = (relative: string) =>
  decodeURIComponent(new URL(relative, import.meta.url).pathname);
const TSCONFIG = pathOf("../tsconfig.json");

/** Each raw read that core may make, with the reason. Each entry must match one read. */
const ALLOWED: readonly { file: string; read: string; why: string }[] = [
  {
    file: "src/http/body-cap.ts",
    read: "request.body",
    why: "freshBody: the stream of readBodyBytes for every route, the SAML form, and SCIM",
  },
  {
    file: "src/engine/social.ts",
    read: "own.arrayBuffer",
    why: "the body of an outgoing request that an app hook builds, not a client's request",
  },
];

/**
 * The packages beside core and the shim whose sources take a request (ruling
 * 68 Low 2 of the 12j lane): the ten bindings, verify, handoff, and mcp. Each
 * raw read that one may make, with the reason. Each entry must match its count.
 */
const OTHER_PACKAGES = [
  "hono",
  "express",
  "fastify",
  "next",
  "astro",
  "sveltekit",
  "react-router",
  "solid",
  "tanstack-start",
  "vue",
  "verify",
  "handoff",
  "mcp",
] as const;
const OTHER_ALLOWED: readonly {
  pkg: (typeof OTHER_PACKAGES)[number];
  file: string;
  read: string;
  count: number;
  why: string;
}[] = [
  {
    pkg: "express",
    file: "src/index.ts",
    read: "req.body",
    count: 1,
    why: "the value of an Express parser that ran first: Express names its own type Request, and core caps the text it gets",
  },
  {
    pkg: "mcp",
    file: "src/worker.ts",
    read: "request.body",
    count: 2,
    why: "readCapped: the one read of the MCP worker, with its own cap of LIMITS.bodyBytes",
  },
  {
    pkg: "verify",
    file: "src/mcp.ts",
    read: "request.body",
    count: 1,
    why: "the agent gate of requireMcpAuth: it reads the body of an agent token one time, and bodyBytes caps it at AGENT_BODY_MAX_BYTES (plan 14a)",
  },
];

const compilerApi = async (): Promise<unknown> =>
  ((await import(/* @vite-ignore */ TS_MODULE)) as { default: unknown }).default;

describe("the raw body reads of core (ruling 46 of the 12j lane)", () => {
  it("reads a request body only in the allowed reader files", { timeout: 60_000 }, async () => {
    const { files, reads } = rawBodyReads(await compilerApi(), TSCONFIG);
    console.log(`body-reads: files=${files} reads=${reads.length}\n${reads.join("\n")}`);
    expect(files).toBeGreaterThan(250);
    const allowed = (r: string) =>
      ALLOWED.some((a) => r.startsWith(`${a.file}:`) && r.endsWith(` ${a.read}`));
    expect(reads.filter((r) => !allowed(r))).toEqual([]);
    // Each entry matches one read, so an entry that no longer reads fails too.
    for (const a of ALLOWED)
      expect(
        reads.filter((r) => r.startsWith(`${a.file}:`) && r.endsWith(` ${a.read}`)),
      ).toHaveLength(1);
  });

  it("finds each form of a raw read of a Request, and no read of a Response", {
    timeout: 60_000,
  }, async () => {
    const fixture = pathOf("./fixtures/raw-body-reads.ts");
    const { reads } = rawBodyReads(await compilerApi(), TSCONFIG, [fixture]);
    expect(reads.map((r) => r.replace(/^.*?:\d+ /, ""))).toEqual([
      "request.json",
      "request.text",
      "request.formData",
      "request.arrayBuffer",
      "request.blob",
      "request.clone().json",
      "request.body",
      "{ body } = request",
      "maybe.text",
      // Ruling 51 Low 2: an element access with a literal name, an intersection,
      // an access that is not a call, a nested pattern, an assignment pattern,
      // and a parameter pattern.
      "request.json",
      "tagged.text",
      "request.arrayBuffer",
      "{ body } of Request",
      "{ body } = request",
      "{ body } of Request",
      // Ruling 59 Low 3: a type parameter, a class that extends Request, a
      // computed name, an element access by a literal type, and Reflect.get.
      "generic.json",
      "sub.text",
      "{ body } = generic",
      "generic.arrayBuffer",
      "sub.body",
      // The note of rr-12j-bodycap4: an alias of Reflect.get. The read of a Response passes.
      "request.body",
      "request.text",
      // Follow-up 5 of plan 12j: Reflect.get.call and Reflect.get.apply. The read of a Response passes.
      "request.body",
      "request.text",
    ]);
  });
});

describe("the raw body reads of the bindings, verify, handoff, and mcp (ruling 68 Low 2 of the 12j lane)", () => {
  it("reads a request body only in the allowed reader of each package", {
    timeout: 300_000,
  }, async () => {
    const ts = await compilerApi();
    const lines: string[] = [];
    for (const pkg of OTHER_PACKAGES) {
      const { files, reads } = rawBodyReads(ts, pathOf(`../../${pkg}/tsconfig.json`));
      lines.push(`body-reads: ${pkg} files=${files} reads=${reads.length}`);
      // Each package has source files: a tsconfig that the scan cannot read fails here.
      expect([pkg, files > 0]).toEqual([pkg, true]);
      const mine = OTHER_ALLOWED.filter((a) => a.pkg === pkg);
      const allowed = (r: string) =>
        mine.some((a) => r.startsWith(`${a.file}:`) && r.endsWith(` ${a.read}`));
      expect([pkg, reads.filter((r) => !allowed(r))]).toEqual([pkg, []]);
      for (const a of mine)
        expect([
          pkg,
          reads.filter((r) => r.startsWith(`${a.file}:`) && r.endsWith(` ${a.read}`)).length,
        ]).toEqual([pkg, a.count]);
    }
    console.log(lines.join("\n"));
  });

  it("names the sources of each scanned package and the scan as inputs of core's test in turbo.json (ruling 73)", () => {
    // Turbo reads turbo.json as JSONC. The file holds comments on whole lines only.
    const text = turboText.replace(/^\s*\/\/.*$/gm, "");
    type Task = { dependsOn?: string[]; cache?: boolean; inputs?: string[] };
    const tasks = (JSON.parse(text) as { tasks: Record<string, Task> }).tasks;
    const core = tasks["@authtempo/core#test"];
    expect(core?.inputs).toEqual([
      "$TURBO_DEFAULT$",
      "$TURBO_ROOT$/scripts/body-reads.mjs",
      ...OTHER_PACKAGES.flatMap((pkg) => [
        `$TURBO_ROOT$/packages/${pkg}/src/**`,
        `$TURBO_ROOT$/packages/${pkg}/tsconfig.json`,
      ]),
    ]);
    // The task keeps the rule of every test: it waits for its own build, with no cache.
    expect([core?.dependsOn, core?.cache]).toEqual([tasks.test?.dependsOn, tasks.test?.cache]);
  });
});

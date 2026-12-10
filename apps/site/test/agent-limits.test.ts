import { readFileSync } from "node:fs";
import { USE_ANSWER_MAX_BYTES } from "@authtempo/verify";
import { AGENT_BODY_MAX_BYTES } from "@authtempo/verify/mcp";
import { describe, expect, it } from "vitest";
import { DOCS, REPO, SITE } from "../scripts/lib/paths.ts";

// The numbers and the field list of agent grants on the pages (review I1 of
// plan 14a Task 16). Core exports none of these constants from a runtime
// entry, so the test reads each one by its name in the source, as
// sso-scim-limits.test.ts does. The verify package exports its two caps, so
// the test imports them. A number changed on one side only fails here.

const CORE = `${REPO}packages/core/src/`;
const source = (file: string) => readFileSync(`${CORE}${file}`, "utf8");
const page = (file: string) => readFileSync(`${DOCS}docs/${file}`, "utf8");
const sample = (file: string) => readFileSync(`${SITE}samples/guides/${file}`, "utf8");

/** The value of `const NAME = <digits>;` in `file`, with `_` as a digit group mark. */
function constant(file: string, name: string): number {
  const m = new RegExp(`const ${name} = ([0-9_]+);`).exec(source(file));
  if (!m) throw new Error(`no constant ${name} in ${file}`);
  return Number((m[1] ?? "").replaceAll("_", ""));
}

/** The bounds of `const NAME = { min: A, max: B, default: C } as const;` in `file`. */
function boundsOf(file: string, name: string): { min: number; max: number; default: number } {
  const m = new RegExp(
    `const ${name} = \\{ min: (\\d+), max: (\\d+), default: (\\d+) \\} as const;`,
  ).exec(source(file));
  if (!m) throw new Error(`no bounds ${name} in ${file}`);
  return { min: Number(m[1]), max: Number(m[2]), default: Number(m[3]) };
}

/** The first group of `re` in `text`, as a number. */
function captured(text: string, re: RegExp, what: string): number {
  const m = re.exec(text);
  if (!m) throw new Error(`no match of ${re} for ${what}`);
  return Number(m[1]);
}

/** The window of `const NAME = { seconds: S, max: M };` in `file`. */
function windowOf(file: string, name: string): { seconds: number; max: number } {
  const m = new RegExp(`const ${name} = \\{ seconds: (\\d+), max: (\\d+) \\};`).exec(source(file));
  if (!m) throw new Error(`no window ${name} in ${file}`);
  return { seconds: Number(m[1]), max: Number(m[2]) };
}

/** The default and the top of an `agents` key, from `int("<key>", default, top)` of config.ts. */
function agentsKey(key: string): { value: number; top: number } {
  const m = new RegExp(`int\\("${key}", (\\d+), (\\w+)\\)`).exec(source("config.ts"));
  if (!m) throw new Error(`no agents key ${key} in config.ts`);
  const top = /^\d+$/.test(m[2] ?? "") ? Number(m[2]) : constant("schema.ts", m[2] ?? "");
  return { value: Number(m[1]), top };
}

/** The number that `re` captures in `file`, at each match. A unit of KiB or MiB counts in bytes. */
function stated(file: string, re: RegExp): number[] {
  const found = [...page(file).matchAll(new RegExp(re, "g"))].map((m) => {
    const n = Number(m[1] ?? "");
    if (m[2] === "MiB") return n * 1_048_576;
    return m[2] === "KiB" ? n * 1024 : n;
  });
  if (found.length === 0) throw new Error(`no match of ${re} in ${file}`);
  return found;
}

/** The strings of the list `NAME = [ ... ]` in `file`. */
function listOf(file: string, name: string): string[] {
  const m = new RegExp(`const ${name} = \\[([^\\]]*)\\]`).exec(source(file));
  if (!m) throw new Error(`no list ${name} in ${file}`);
  return [...(m[1] ?? "").matchAll(/"([a-z_]+)"/g)].map((x) => x[1] ?? "");
}

/**
 * The count of the fields of `NAME = z.object({ ... })` in `file`: each key at the first level
 * of the object, at two spaces of indent.
 */
function fieldsOf(file: string, name: string): number {
  const m = new RegExp(`const ${name} = z\\.object\\(\\{\\n([\\s\\S]*?)\\n\\}\\);`).exec(
    source(file),
  );
  if (!m) throw new Error(`no object ${name} in ${file}`);
  return [...(m[1] ?? "").matchAll(/^ {2}[a-z_]+:/gm)].length;
}

/** The text of the `## <heading>` part of a page, up to the next `## ` heading. */
function part(file: string, heading: string): string {
  const text = page(file);
  const start = text.indexOf(`\n## ${heading}\n`);
  if (start < 0) throw new Error(`${file} has no part ${heading}`);
  const end = text.indexOf("\n## ", start + 1);
  return text.slice(start, end < 0 ? undefined : end);
}

const GUIDE = "guides/agent-grants.mdx";
const LIMITS = "reference/limits.md";
const DELEGATE = "engine/agent-delegate.ts";
const depth = agentsKey("maxDepth");
const ttl = agentsKey("accessTtlMinutes");
const life = agentsKey("maxLifeHours");
const presence = boundsOf("schema.ts", "AGENT_APPROVAL_PRESENCE_MINUTES");
const passkeyAge = boundsOf("schema.ts", "AGENT_APPROVAL_PASSKEY_AGE_MINUTES");

// Each fact: its value in the code, and each sentence of a page that states it.
const facts: [string, () => number, [string, RegExp][]][] = [
  [
    "the delegations of one grant",
    () => constant("schema.ts", "AGENT_CHILDREN_MAX"),
    [[LIMITS, /\| Delegations that one agent grant makes in its life \| (\d+)\./]],
  ],
  [
    "the live roots of one user and one client",
    () => constant("schema.ts", "AGENT_ROOTS_MAX"),
    [[LIMITS, /\| Live root agent grants of one user for one client \| (\d+)\./]],
  ],
  [
    "the tries of one reserve",
    () => constant("engine/agent-budget.ts", "RESERVE_TRIES"),
    [[LIMITS, /\| Tries of one reserve of units at a delegation \| (\d+)\./]],
  ],
  [
    "the queries that each end of a user grant keeps for the agent trees",
    () => {
      const m = /inTx: (\d+),\s*after: (\d+),/.exec(source("engine/oauth-family.ts"));
      if (!m) throw new Error("no treeEndCalls in oauth-family.ts");
      return Number(m[1]) + Number(m[2]);
    },
    [
      ["reference/config.md", /Each end of a user grant keeps (\d+) D1 queries/],
      ["reference/routes.md", /Each round keeps (\d+) queries for the end of the agent grants/],
    ],
  ],
  [
    "the fields of the token route",
    () => fieldsOf("http/contract/oauth.ts", "tokenBody"),
    [[LIMITS, /The OAuth token route has the most fields, (\d+), and/]],
  ],
  [
    "the tries of one spend",
    () => constant("engine/agent-budget.ts", "BUDGET_TRIES"),
    [
      [LIMITS, /\| Tries of one spend of units at the use check \| (\d+)\./],
      ["reference/routes.md", /for a spend that lost each of its (\d+) tries/],
    ],
  ],
  [
    "the days that the sweep keeps a grant row",
    () => constant("schema.ts", "AGENT_GRANT_KEEP_DAYS"),
    [
      [LIMITS, /The sweep deletes the row (\d+) days after its expiry/],
      [GUIDE, /The sweep deletes a grant row (\d+) days after its expiry/],
      ["guides/sweep.mdx", /Agent grants whose expiry is more than (\d+) days ago/],
      ["guides/sweep.mdx", /longer than (\d+) days after its end/],
    ],
  ],
  [
    "the grant rows of one sweep",
    () => constant("engine/sweep.ts", "AGENT_SWEEP_MAX"),
    [
      [GUIDE, /One sweep deletes at most (\d+) grant rows/],
      [GUIDE, /The step read a full page of (\d+) rows/],
      ["guides/sweep.mdx", /At most (\d+) in one sweep, oldest first/],
      ["guides/sweep.mdx", /it read a full page of (\d+)/],
    ],
  ],
  [
    "the nodes of one tree view",
    () => constant("schema.ts", "AGENT_TREE_LIST_MAX"),
    [
      [GUIDE, /The answer holds at most (\d+) nodes in all/],
      ["reference/routes.md", /The answer holds at most (\d+) nodes in all/],
      ["reference/routes.md", /the newest (\d+) grant rows of the consents/],
      ["reference/api.md", /It holds at most (\d+) nodes in all/],
    ],
  ],
  [
    "the longest purpose",
    () => constant("schema.ts", "AGENT_PURPOSE_MAX"),
    [[GUIDE, /\| `purpose` \| 1 to (\d+) characters/]],
  ],
  [
    "the longest agent name",
    () => constant("schema.ts", "AGENT_NAME_MAX"),
    [[GUIDE, /\| `agent_name` \| 1 to (\d+) characters/]],
  ],
  [
    "the shortest life of a grant",
    () => constant(DELEGATE, "LIFE_MIN_S"),
    [[GUIDE, /Whole seconds, at least (\d+)\./]],
  ],
  [
    "the top of the units",
    () => constant("engine/token-use.ts", "COUNT_MAX"),
    [
      [GUIDE, /`units` is 1 to (\d+), and/],
      [GUIDE, /`units` is a whole number from 0 to (\d+), 1 by default/],
      ["reference/verify-mcp.md", /`units` is a whole number from 1 to (\d+), 1 by default/],
    ],
  ],
  [
    "the top of per_minute",
    () => constant(DELEGATE, "PER_MINUTE_MAX"),
    [[GUIDE, /`per_minute` is 1 to (\d+)\./]],
  ],
  [
    "the window of per_minute",
    () => constant("engine/agent-use.ts", "AGENT_RATE_SECONDS"),
    [[GUIDE, /in the window of (\d+) seconds/]],
  ],
  [
    "the body cap of the guard",
    () => AGENT_BODY_MAX_BYTES,
    [
      [GUIDE, /of at most (\d+) (MiB) \(`AGENT_BODY_MAX_BYTES`\)/],
      ["guides/mcp-server.mdx", /The body read has a cap of (\d+) (MiB)/],
      ["reference/verify-mcp.md", /reads for an agent token: (\d+) (MiB)/],
    ],
  ],
  [
    "the answer cap of the use check",
    () => USE_ANSWER_MAX_BYTES,
    [["reference/verify.md", /of an agent grant that the verifier reads: (\d+) (KiB)/]],
  ],
  [
    "the default depth",
    () => depth.value,
    [["reference/config.md", /\| `agents\.maxDepth` \| number \| (\d+) \|/]],
  ],
  [
    "the top of the depth",
    () => depth.top,
    [
      [
        "reference/config.md",
        /\| `agents\.maxDepth` \| number \| \d+ \| An integer from 1 to (\d+)\./,
      ],
    ],
  ],
  [
    "the default access token life",
    () => ttl.value,
    [["reference/config.md", /\| `agents\.accessTtlMinutes` \| number \| (\d+) \|/]],
  ],
  [
    "the top of the access token life",
    () => ttl.top,
    [
      [
        "reference/config.md",
        /\| `agents\.accessTtlMinutes` \| number \| \d+ \| An integer from 1 to (\d+)\./,
      ],
    ],
  ],
  [
    "the default grant life",
    () => life.value,
    [
      ["reference/config.md", /\| `agents\.maxLifeHours` \| number \| (\d+) \|/],
      [LIMITS, /`agents\.maxLifeHours`, (\d+) hours by default/],
    ],
  ],
  [
    "the top of the grant life",
    () => life.top,
    [
      [
        "reference/config.md",
        /\| `agents\.maxLifeHours` \| number \| \d+ \| An integer from 1 to (\d+)\./,
      ],
    ],
  ],
  // Plan 14d: the window of a fresh session at an allow, and the skew of its `freshAt` (ruling P17).
  [
    "the default window of a fresh session at an allow",
    () => presence.default,
    [
      ["reference/config.md", /\| `agents\.approval\.presenceMinutes` \| number \| (\d+) \|/],
      [LIMITS, /`agents\.approval\.presenceMinutes`, (\d+) minutes by default/],
      [GUIDE, /`presenceMinutes` \(1 to \d+, default (\d+)\)/],
    ],
  ],
  [
    "the top of the window of a fresh session at an allow",
    () => presence.max,
    [
      [
        "reference/config.md",
        /\| `agents\.approval\.presenceMinutes` \| number \| \d+ \| An integer from 1 to (\d+)\./,
      ],
      [LIMITS, /`agents\.approval\.presenceMinutes`, \d+ minutes by default, 1 to (\d+)\./],
      [GUIDE, /`presenceMinutes` \(1 to (\d+), default \d+\)/],
    ],
  ],
  [
    "the seconds that freshAt can stand after now at an allow",
    () => constant("schema.ts", "AGENT_APPROVAL_FRESH_SKEW_SECONDS"),
    [
      [LIMITS, /\| Seconds that `freshAt` can stand after now at an allow \| (\d+)\./],
      [GUIDE, /A `freshAt` more than (\d+) seconds after now/],
    ],
  ],
  // The extension of plan 14d: the age that a passkey needs before it confirms an allow (rule A).
  // The low bound is 0, which the positive value check of this table cannot hold. So each
  // pattern holds "0 to" as text, and a page with another low bound has no match.
  [
    "the default age of a passkey at an allow",
    () => passkeyAge.default,
    [
      ["reference/config.md", /\| `agents\.approval\.passkeyAgeMinutes` \| number \| (\d+) \|/],
      [LIMITS, /`agents\.approval\.passkeyAgeMinutes`, (\d+) minutes by default, 0 to \d+\./],
      [GUIDE, /`passkeyAgeMinutes` \(0 to \d+, default (\d+)\)/],
    ],
  ],
  [
    "the top of the age of a passkey at an allow",
    () => passkeyAge.max,
    [
      [
        "reference/config.md",
        /\| `agents\.approval\.passkeyAgeMinutes` \| number \| \d+ \| An integer from 0 to (\d+)\./,
      ],
      [LIMITS, /`agents\.approval\.passkeyAgeMinutes`, \d+ minutes by default, 0 to (\d+)\./],
      [GUIDE, /`passkeyAgeMinutes` \(0 to (\d+), default \d+\)/],
    ],
  ],
];

describe("the agent grant numbers of the pages (review I1 of plan 14a Task 16)", () => {
  for (const [name, code, pages] of facts)
    it(`state ${name} as the code holds it`, () => {
      const value = code();
      expect(Number.isFinite(value) && value > 0, name).toBe(true);
      for (const [file, re] of pages)
        for (const n of stated(file, re))
          expect({ file, re: String(re), n }).toEqual({ file, re: String(re), n: value });
    });

  it("state the window and the count of the two limits of the use route", () => {
    for (const [key, name] of [
      ["agents-use:ip:<ip>", "AGENT_USE_PER_IP"],
      ["agents-use:client:<clientId>", "AGENT_USE_PER_CLIENT"],
    ] as const) {
      const w = windowOf("engine/agent-use.ts", name);
      const row = new RegExp(`^\\| \`${key}\` \\| (\\d+) minute \\| (\\d+) \\|`, "m").exec(
        page(LIMITS),
      );
      expect({
        key,
        page: row ? { seconds: Number(row[1]) * 60, max: Number(row[2]) } : null,
      }).toEqual({
        key,
        page: w,
      });
    }
  });

  it("keep the keys of the sample config at their defaults, as its comment says", () => {
    const text = sample("agent-grants.ts");
    expect(text).toContain("Each key here is its default but\n    // `maxDepth`");
    expect(captured(text, /accessTtlMinutes: (\d+)/, "sample ttl")).toBe(ttl.value);
    expect(captured(text, /maxLifeHours: (\d+)/, "sample life")).toBe(life.value);
  });

  it("tell the budgets of the sample test as the test sets them", () => {
    const test = sample("agent-grants.test.ts");
    const root = captured(test, /budget: \{ units: (\d+), per_minute/, "root units");
    const child = captured(test, /budget: \{ units: (\d+) \}/, "child units");
    const tool = captured(
      sample("agent-grants.ts"),
      /summarize: \{ effect: "read", units: (\d+) \}/,
      "tool",
    );
    const text = page(GUIDE);
    expect(captured(text, /It makes a root with (\d+) units/, "guide root")).toBe(root);
    expect(captured(text, /and a child with (\d+) units/, "guide child")).toBe(child);
    expect(captured(text, /a tool of (\d+) units then gets/, "guide tool")).toBe(tool);
  });

  it("hold the field table of the delegation to the fields of core", () => {
    const table = [...part(GUIDE, "The delegation request").matchAll(/^\| `([a-z_]+)` \|/gm)].map(
      (m) => m[1] ?? "",
    );
    expect(table.sort()).toEqual(["grant_type", ...listOf(DELEGATE, "READ_FIELDS")].sort());
    const absent = /The fields (.+?) must be absent\./.exec(page(GUIDE))?.[1] ?? "";
    expect([...absent.matchAll(/`([a-z_]+)`/g)].map((m) => m[1]).sort()).toEqual(
      listOf(DELEGATE, "ABSENT_FIELDS").sort(),
    );
  });

  it("leave each number of the limits to the limits page", () => {
    expect(part(GUIDE, "The limits")).not.toMatch(/\d/);
    expect(part(GUIDE, "The limits")).toContain("](/docs/reference/limits/)");
  });
});

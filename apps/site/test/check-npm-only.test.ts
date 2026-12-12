import { describe, expect, it } from "vitest";
import { checkNpmOnly } from "../scripts/check-npm-only.ts";
import { docsPages } from "../scripts/lib/load.ts";
import type { Page } from "../scripts/lib/markdown.ts";
import { summaryLine } from "../scripts/lib/report.ts";
import {
  INIT_COMMAND,
  initCommand,
  LOCAL_POSTGRES_RUN,
  LOCAL_POSTGRES_URL,
  NPM_ONLY_ALLOW,
  NPM_ONLY_PENDING,
  NPM_ONLY_RULES,
  type NpmOnlyRuleId,
  TEST_URL_NAME,
} from "../src/data/npm-only.ts";

/** A page whose body line `line` (from 1, in the whole source) holds `text`. */
function pageAt(path: string, line: number, text: string, before: string[] = []): Page {
  const head = ["---", "title: x", "---", ...before];
  while (head.length < line - 1) head.push("Filler.");
  return { path, source: [...head, text, ""].join("\n") };
}

const run = (
  pages: Page[],
  extra: Partial<Parameters<typeof checkNpmOnly>[0]> = {},
): ReturnType<typeof checkNpmOnly> =>
  checkNpmOnly({ pages, rules: NPM_ONLY_RULES, allow: [], pending: [], ...extra });

const rule = (id: NpmOnlyRuleId) => {
  const found = NPM_ONLY_RULES.find((r) => r.id === id);
  if (!found) throw new Error(`no rule ${id}`);
  return found;
};

describe("the shared names", () => {
  it("holds the exact text that five tasks consume", () => {
    expect(INIT_COMMAND).toBe("npx -y @authtempo/cli init my-app --stack ");
    expect(initCommand("node")).toBe("npx -y @authtempo/cli init my-app --stack node");
    expect(LOCAL_POSTGRES_URL).toBe("postgres://tempo:tempo@127.0.0.1:5439/tempo_auth");
    expect(LOCAL_POSTGRES_RUN).toBe(
      "docker run -d --name my-app-postgres -e POSTGRES_USER=tempo -e POSTGRES_PASSWORD=tempo -e POSTGRES_DB=tempo_auth -p 127.0.0.1:5439:5432 postgres:17.12-alpine",
    );
    expect(TEST_URL_NAME).toBe("TEMPO_AUTH_PG_URL");
  });

  it("makes the docker command from the URL", () => {
    expect(LOCAL_POSTGRES_RUN).toContain("-p 127.0.0.1:5439:5432");
    expect(LOCAL_POSTGRES_URL).toContain("127.0.0.1:5439");
  });
});

describe("NPM_ONLY_RULES", () => {
  const hits: [NpmOnlyRuleId, string][] = [
    ["workspace", "Use workspace:* here."],
    ["filter", "Run pnpm --filter my-app add x."],
    ["filter", "Run pnpm -F my-app add x."],
    ["turbo", "Run pnpm turbo run test."],
    ["examples", "Copy examples/node."],
    ["clone", "Make a clone of it."],
    ["clone", "It clones the repo's folder."],
    ["clone", "It was cloned."],
    ["repo", "Run it in this repo."],
    ["repo", "Read the authtempo repo."],
    ["repo", "The root of the repo."],
    ["repo", "Work in the repo."],
    ["repo", "Use the pnpm workspace of the app."],
    // Fix round 1, finding 1: spaced and near forms.
    ["filter", "Run pnpm  --filter my-app add x."],
    ["filter", "Run pnpm\t-F my-app add x."],
    ["filter", "Run pnpm run --filter my-app build."],
    ["filter", "Run pnpm exec --filter my-app build."],
    ["turbo", "Run pnpm   turbo   run   test."],
    ["turbo", "Run turbo   run build."],
    ["turbo", "Run npx turbo test."],
    ["turbo", "Run pnpm turbo test."],
    ["turbo", "Run pnpm exec turbo build."],
    ["turbo", "Run bunx turbo build."],
    ["repo", "Check out the repository, then open the folder."],
    ["repo", "Check out the authtempo repo."],
    ["repo", "Run it in  the   repo."],
    ["repo", "This  repo holds it."],
    ["repo", "Read it in the repository."],
    ["clone", "Git clone the folder."],
  ];
  it.each(hits)("rule %s matches: %s", (id, text) => {
    expect(rule(id).pattern.test(text)).toBe(true);
  });

  const misses: [NpmOnlyRuleId, string][] = [
    ["workspace", "Use a workspace."],
    ["filter", "Run pnpm add x."],
    ["turbo", "Turbo runs tasks."],
    ["examples", "See the samples."],
    ["clone", "A cloner and a clonemaker."],
    ["repo", "A repository holds it."],
    // Fix round 1: honest text must not fail.
    ["repo", "The folder must be a git repository."],
    ["repo", "Each folder up to the repo root."],
    ["repo", "Check out the branch."],
    ["workspace", "the workspace of your editor"],
    ["turbo", "a turbo-charged build"],
    ["turbo", "Turbo is a build tool."],
    ["filter", "Run pnpm exec authtempo secret --version 1 --out secret.txt."],
    ["clone", "A structured clone of a value."],
    ["clone", "A structured  clone of a value."],
    ["clone", "The call structuredClone(value) copies it."],
  ];
  it.each(misses)("rule %s does not match: %s", (id, text) => {
    expect(rule(id).pattern.test(text)).toBe(false);
  });

  it("pays no regard to case", () => {
    expect(rule("clone").pattern.test("Clone the folder.")).toBe(true);
    expect(rule("repo").pattern.test("This Repo holds it.")).toBe(true);
  });

  it("has the six ids of the type, each once, with a reason to read", () => {
    expect(NPM_ONLY_RULES.map((r) => r.id)).toEqual([
      "workspace",
      "filter",
      "turbo",
      "examples",
      "clone",
      "repo",
    ]);
    for (const r of NPM_ONLY_RULES) expect(r.says).not.toBe("");
  });
});

describe("checkNpmOnly", () => {
  it("case 1: refuses a hit", () => {
    const r = run([pageAt("docs/a.md", 9, "pnpm --filter my-app add x")]);
    expect(r.failures).toEqual(['docs/a.md:9: holds "pnpm --filter"; a reader has no workspace']);
    expect(summaryLine(r)).toBe(
      "check-npm-only: FAIL pages=1 hits=1 allowed=0 pending=0 failures=1",
    );
  });

  it("case 2: reads a title and a fence", () => {
    const source = [
      "---",
      "title: x",
      "---",
      '<Code code={a} lang="ts" title="examples/my-app/src/index.ts" />',
      "```sh",
      "pnpm turbo run test",
      "```",
      "",
    ].join("\n");
    const r = run([{ path: "docs/a.md", source }]);
    expect(r.failures).toHaveLength(2);
    expect(r.failures[0]).toContain('docs/a.md:4: holds "examples/"');
    expect(r.failures[1]).toContain('docs/a.md:6: holds "pnpm turbo"');
  });

  it("reads the description of the frontmatter", () => {
    const source = "---\ntitle: x\ndescription: Make a clone of it.\n---\nText.\n";
    expect(run([{ path: "docs/a.md", source }]).failures).toEqual([
      'docs/a.md:3: holds "clone"; a reader has no clone',
    ]);
  });

  it("skips a ?raw import line", () => {
    const line = 'import app from "../../../../../../../examples/node/src/app.ts?raw";';
    const r = run([pageAt("docs/a.mdx", 4, line)]);
    expect(r.failures).toEqual([]);
    expect(r.counts.hits).toBe(0);
  });

  it("skips each entry of sources:", () => {
    const source = [
      "---",
      "title: x",
      "sources:",
      "  - examples/node/src/app.ts",
      '  - packages/cli/README.md "the clone note"',
      "sidebar:",
      "  order: 2",
      "---",
      "Text.",
      "",
    ].join("\n");
    expect(run([{ path: "docs/a.md", source }]).failures).toEqual([]);
  });

  it("reads a line after sources: that is no entry", () => {
    const source = "---\ntitle: x\nsources:\n  - a.md\ndescription: A clone.\n---\nText.\n";
    expect(run([{ path: "docs/a.md", source }]).failures).toEqual([
      'docs/a.md:5: holds "clone"; a reader has no clone',
    ]);
  });

  it("counts one hit for a line, and gives one failure for each rule on it", () => {
    const r = run([pageAt("docs/a.md", 4, "Run pnpm turbo run test in examples/x.")]);
    expect(r.failures).toHaveLength(2);
    expect(r.counts.hits).toBe(1);
  });

  describe("the allow list", () => {
    const page = pageAt("docs/a.md", 4, "Run pnpm --filter my-app add x, and a clone.");

    it("lets an allowed text pass, and counts the line when no hit is left on it", () => {
      const allow = [
        { page: "docs/a.md", rule: "filter" as const, text: "pnpm --filter", reason: "r" },
      ];
      const r = run([page], { allow });
      expect(r.failures).toEqual(['docs/a.md:4: holds "clone"; a reader has no clone']);
      expect(r.counts.allowed).toBe(0);
      const only = run([pageAt("docs/a.md", 4, "Run pnpm --filter my-app add x.")], { allow });
      expect(only.failures).toEqual([]);
      expect(only.counts).toMatchObject({ hits: 1, allowed: 1 });
    });

    it("lets a null text allow each hit of the rule on the page", () => {
      const allow = [{ page: "docs/a.md", rule: "clone" as const, text: null, reason: "r" }];
      const r = run([page], { allow });
      expect(r.failures).toEqual(['docs/a.md:4: holds "pnpm --filter"; a reader has no workspace']);
    });

    it("keeps an allow entry of another rule from covering a hit", () => {
      const allow = [{ page: "docs/a.md", rule: "turbo" as const, text: null, reason: "r" }];
      expect(run([page], { allow }).failures.length).toBe(3);
    });

    it("keeps an allow entry of another page from covering a hit", () => {
      const allow = [{ page: "docs/b.md", rule: "clone" as const, text: null, reason: "r" }];
      expect(run([page, pageAt("docs/b.md", 4, "A clone.")], { allow }).failures).toHaveLength(2);
    });

    it("allows by text on one line only", () => {
      const two = {
        path: "docs/a.md",
        source: "---\ntitle: x\n---\nA clone here.\nA clone there.\n",
      };
      const allow = [
        { page: "docs/a.md", rule: "clone" as const, text: "clone here", reason: "r" },
      ];
      expect(run([two], { allow }).failures).toEqual([
        'docs/a.md:5: holds "clone"; a reader has no clone',
      ]);
    });

    it("lets the page * cover each page that holds the text", () => {
      const a = pageAt("docs/a.md", 4, "Never use a `workspace:*` version.");
      const b = pageAt("docs/b.md", 4, "Never use a `workspace:*` version.");
      const allow = [
        {
          page: "*",
          rule: "workspace" as const,
          text: "Never use a `workspace:*` version",
          reason: "r",
        },
      ];
      const r = run([a, b], { allow });
      expect(r.failures).toEqual([]);
      expect(r.counts.allowed).toBe(2);
    });

    it("case 3: refuses a dead allow entry", () => {
      const allow = [
        { page: "docs/a.md", rule: "filter" as const, text: "no such text", reason: "r" },
      ];
      expect(run([page], { allow }).failures).toContain(
        "NPM_ONLY_ALLOW names docs/a.md, which lacks the text: no such text",
      );
    });

    it("gives one failure for a dead allow entry on a clean page", () => {
      const clean = pageAt("docs/a.md", 4, "Clean text.");
      const allow = [
        { page: "docs/a.md", rule: "filter" as const, text: "no such text", reason: "r" },
      ];
      expect(run([clean], { allow }).failures).toEqual([
        "NPM_ONLY_ALLOW names docs/a.md, which lacks the text: no such text",
      ]);
    });

    it("refuses a text that holds no hit of its rule", () => {
      const allow = [
        { page: "docs/a.md", rule: "clone" as const, text: "my-app add x", reason: "r" },
      ];
      expect(run([page], { allow }).failures).toContain(
        'NPM_ONLY_ALLOW names docs/a.md with the text "my-app add x", which holds no hit of the rule clone',
      );
    });

    it("refuses a null entry with no hit of its rule", () => {
      const allow = [{ page: "docs/a.md", rule: "turbo" as const, text: null, reason: "r" }];
      expect(run([page], { allow }).failures).toContain(
        "NPM_ONLY_ALLOW names docs/a.md and the rule turbo, which has no hit on the page",
      );
    });

    it("refuses an entry with an empty reason", () => {
      const allow = [{ page: "docs/a.md", rule: "clone" as const, text: null, reason: " " }];
      expect(run([page], { allow }).failures).toContain(
        "NPM_ONLY_ALLOW names docs/a.md and the rule clone with no reason",
      );
    });

    it("refuses an entry for a page that does not exist", () => {
      const allow = [{ page: "docs/zzz.md", rule: "clone" as const, text: null, reason: "r" }];
      expect(run([page], { allow }).failures).toContain(
        "NPM_ONLY_ALLOW names docs/zzz.md, which is not a page",
      );
    });

    it("refuses an entry for * that no page holds", () => {
      const allow = [{ page: "*", rule: "clone" as const, text: "nothing like it", reason: "r" }];
      expect(run([page], { allow }).failures).toContain(
        "NPM_ONLY_ALLOW names *, and no page holds the text: nothing like it",
      );
    });
  });

  describe("the pending list", () => {
    const page = pageAt("docs/a.md", 4, "A clone and pnpm --filter x.");

    it("lets a pending page hold a hit, and counts it", () => {
      const r = run([page], { pending: [{ page: "docs/a.md", task: 3 }] });
      expect(r.failures).toEqual([]);
      expect(r.counts.pending).toBe(1);
      expect(r.counts.hits).toBe(1);
    });

    it("fails a pending page with no hit", () => {
      const clean = pageAt("docs/a.md", 4, "Clean.");
      expect(run([clean], { pending: [{ page: "docs/a.md", task: 2 }] }).failures).toEqual([
        "NPM_ONLY_PENDING names docs/a.md, which has no stale line; remove it (task 2)",
      ]);
    });

    it("fails a pending page whose hits are all allowed", () => {
      const allow = [{ page: "docs/a.md", rule: "clone" as const, text: null, reason: "r" }];
      const only = pageAt("docs/a.md", 4, "A clone.");
      expect(
        run([only], { allow, pending: [{ page: "docs/a.md", task: 1 }] }).failures,
      ).toHaveLength(1);
    });

    it("fails a pending page that is not a page", () => {
      expect(run([page], { pending: [{ page: "docs/q.md", task: 1 }] }).failures).toContain(
        "NPM_ONLY_PENDING names docs/q.md, which is not a page",
      );
    });

    it("fails a page listed twice", () => {
      const pending = [
        { page: "docs/a.md", task: 1 as const },
        { page: "docs/a.md", task: 2 as const },
      ];
      expect(run([page], { pending }).failures).toContain("NPM_ONLY_PENDING lists docs/a.md twice");
    });

    it("still fails a hit on a page that is not pending", () => {
      const other = pageAt("docs/b.md", 4, "A clone.");
      expect(run([page, other], { pending: [{ page: "docs/a.md", task: 3 }] }).failures).toEqual([
        'docs/b.md:4: holds "clone"; a reader has no clone',
      ]);
    });
  });

  it("fails when it reads no page", () => {
    expect(run([]).failures).toContain("read 0 pages");
  });

  describe("the real tree", () => {
    it("case 4: passes with the two lists", () => {
      const r = checkNpmOnly({
        pages: docsPages(),
        rules: NPM_ONLY_RULES,
        allow: NPM_ONLY_ALLOW,
        pending: NPM_ONLY_PENDING,
      });
      expect(r.failures).toEqual([]);
      // 152 at the base. Task 3 fixed 37 lines: 5 index, 5 add, 11 wrangler, 8 titles, 8 single lines.
      // Task 1 fixed 17 (11 on start/workers-d1.mdx, 6 on start/mcp-server.mdx), and Task 2
      // fixed 32 on the three Postgres tutorials. Each hit left is an allowed one. Task 7, after
      // the rebase on main: the 26 prompts of the second wave add 26 prompt rule lines "Never use
      // a `workspace:*` version" (28 to 54 on the docs pages), which the entry of page * allows.
      expect(r.counts.hits).toBe(92);
      expect(r.counts.allowed).toBe(92);
      expect(r.counts.pending).toBe(0);
    });

    // Task 7 of the tutorials plan, step 1: the list stays empty. A new hit gets a fix or
    // an allow entry with a reason, never a pending entry.
    it("holds NPM_ONLY_PENDING empty", () => {
      expect(NPM_ONLY_PENDING, "a pending entry is a page that still needs a clone").toEqual([]);
    });

    /** The real tree with one added line on a page, and the real lists. */
    const withLine = (path: string, line: string, pending = NPM_ONLY_PENDING) =>
      checkNpmOnly({
        pages: docsPages().map((p) =>
          p.path === path ? { ...p, source: `${p.source}\n${line}\n` } : p,
        ),
        rules: NPM_ONLY_RULES,
        allow: NPM_ONLY_ALLOW,
        pending,
      }).failures;

    // Fix round 1, finding 2: a null allow entry hid each new line of its rule on the page.
    it.each([
      ["docs/reference/cli/index.md", "Run `pnpm --filter my-app add x` after a git clone."],
      ["docs/reference/cli/index.md", "Copy examples/node of this repo."],
      ["docs/reference/cli/index.md", "Make a git clone of it."],
      ["docs/reference/cli/mcp.md", "Work in this repo."],
      ["docs/operations/performance.md", "Run `pnpm --filter my-app test` after it."],
      ["docs/reference/cli/mcp.md", "Run `pnpm turbo run test` in this repo."],
      ["docs/reference/cli/init.md", "Copy `examples/other` of the repo."],
      ["docs/operations/performance.md", "Run `pnpm --filter my-app test` with examples/node."],
      ["docs/resources.md", "Run `pnpm --filter my-app add x` after a git clone."],
      ["docs/resources.md", "Copy examples/node into your app."],
    ])("fails a new stale line on %s: %s", (path, line) => {
      // The page leaves the pending list, so its old stale lines fail in both runs. The new
      // failures are the ones that the added line causes.
      const rest = NPM_ONLY_PENDING.filter((p) => p.page !== path);
      const before = withLine(path, "Clean line.", rest);
      const added = withLine(path, line, rest).filter((x) => !before.includes(x));
      expect(added.length).toBeGreaterThan(0);
      expect(added.every((x) => x.startsWith(`${path}:`))).toBe(true);
    });

    it("passes cli/index.md as Task 3 wrote it, and fails the old false sentence", () => {
      const run = (pages: ReturnType<typeof docsPages>) =>
        checkNpmOnly({
          pages,
          rules: NPM_ONLY_RULES,
          allow: NPM_ONLY_ALLOW,
          pending: NPM_ONLY_PENDING,
        }).failures;
      expect(run(docsPages())).toEqual([]);
      const now = "The root of the repo has no `authtempo` binary.";
      const old =
        "The root of the repo has no `authtempo` binary, and an app that `authtempo init` writes does not depend on `@authtempo/cli`.";
      const pages = docsPages().map((p) =>
        p.path === "docs/reference/cli/index.md" ? { ...p, source: p.source.replace(now, old) } : p,
      );
      expect(pages.some((p) => p.source.includes(old))).toBe(true);
      const f = run(pages);
      // The old line fails, and the entry for the new line has no text to match any more.
      expect(f).toHaveLength(2);
      expect(f[0]).toMatch(/^docs\/reference\/cli\/index\.md:\d+: holds "of the repo"/);
      expect(f[1]).toBe(
        `NPM_ONLY_ALLOW names docs/reference/cli/index.md, which lacks the text: ${now}`,
      );
    });

    it("gives each start page to the task that owns it", () => {
      const owner = (page: string) => NPM_ONLY_PENDING.find((p) => p.page === page)?.task;
      // Tasks 1 and 2 have no page left: they cleared the five start tutorials.
      for (const p of ["workers-d1", "mcp-server", "workers-hyperdrive", "node", "bun"])
        expect(owner(`docs/start/${p}.mdx`)).toBeUndefined();
      // Task 3 has no page left: it cleared start/index.md and each page outside start/.
      expect(owner("docs/start/index.md")).toBeUndefined();
      expect(NPM_ONLY_PENDING.filter((x) => !x.page.startsWith("docs/start/"))).toEqual([]);
    });

    it("lists a reason for each allow entry, and the prompt rule on page *", () => {
      for (const a of NPM_ONLY_ALLOW) expect(a.reason.trim()).not.toBe("");
      expect(NPM_ONLY_ALLOW.some((a) => a.page === "*" && a.rule === "workspace")).toBe(true);
    });
  });
});

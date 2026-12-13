import { readFileSync } from "node:fs";
import { STACK_INFO, STACKS, type Stack } from "@authtempo/cli/stacks";
import { describe, expect, it } from "vitest";
import { nextSteps } from "../../../packages/cli/dist/templates.js";
import {
  checkInitPages,
  INIT_PAGES,
  INIT_PENDING,
  type InitPagesInput,
} from "../scripts/check-init-pages.ts";
import {
  loadCliBuild,
  realInitPagesInput,
  runInitPages,
  staleFiles,
} from "../scripts/lib/init-input.ts";
import { docsPages } from "../scripts/lib/load.ts";
import type { Page } from "../scripts/lib/markdown.ts";
import { REPO } from "../scripts/lib/paths.ts";
import { summaryLine } from "../scripts/lib/report.ts";
import { initCommand } from "../src/data/npm-only.ts";

type Templates = InitPagesInput["templates"];

// The templates of the built CLI. The site test builds the CLI first (a dev dependency).
const REAL = JSON.parse(
  readFileSync(`${REPO}packages/cli/dist/templates.json`, "utf8"),
) as Templates;

const UP = "../../../../../../../";
const pagePath = (stack: Stack) => `docs/start/${STACK_INFO[stack].page}.mdx`;

/** The first plain source file of a stack: not rewritten by init. */
const sourceFile = (templates: Templates, stack: Stack) =>
  templates[stack].find((f) => /^src\/[^/]+\.ts$/.test(f.path))?.path ?? "";

interface Shape {
  /** Lines to put in place of the include lines. */
  includes?: string[];
  codeTitle?: string;
  steps?: string[];
  firstFence?: string;
  rows?: (paths: string[]) => string[];
  tail?: string;
  /** Text of the section before Steps. */
  before?: string;
  /** Text at the end of the section Steps. */
  stepsExtra?: string;
}

/** A page of a stack that passes each rule of the check. A change goes through `shape`. */
function goodPage(stack: Stack, templates: Templates, shape: Shape = {}): Page {
  const example = STACK_INFO[stack].example;
  const file = sourceFile(templates, stack);
  const paths = templates[stack].map((f) => f.path);
  const rows = (shape.rows ?? ((p: string[]) => p))(paths).map((p) => `| \`${p}\` | A file. |`);
  const source = [
    "---",
    "title: T",
    "---",
    "",
    'import { Code } from "@astrojs/starlight/components";',
    ...(shape.includes ?? [`import code from "${UP}examples/${example}/${file}?raw";`]),
    "",
    "## Before you start",
    "",
    shape.before ?? "Text.",
    "",
    "## Steps",
    "",
    "```sh",
    shape.firstFence ?? initCommand(stack),
    "```",
    "",
    `<Code code={code} lang="ts" title="${shape.codeTitle ?? file}" />`,
    "",
    "```sh",
    ...(shape.steps ?? nextSteps(stack, true)),
    "```",
    "",
    ...(shape.stepsExtra === undefined ? [] : [shape.stepsExtra, ""]),
    "## Files",
    "",
    "| File | What it holds |",
    "| --- | --- |",
    ...rows,
    "",
    shape.tail ?? "End.",
    "",
  ].join("\n");
  return { path: pagePath(stack), source };
}

/** The text that `read` gives for an include: the template text, so the include equals what init writes. */
function readerOf(templates: Templates) {
  return (abs: string): string => {
    for (const stack of STACKS)
      for (const f of templates[stack])
        if (abs === `${REPO}examples/${STACK_INFO[stack].example}/${f.path}`) return f.text;
    return "";
  };
}

function input(
  over: Partial<InitPagesInput> = {},
  shapes: Partial<Record<Stack, Shape>> = {},
  templates: Templates = REAL,
): InitPagesInput {
  return {
    pages: STACKS.map((s) => goodPage(s, REAL, shapes[s])),
    templates,
    info: STACK_INFO,
    next: (s) => nextSteps(s, true),
    read: readerOf(REAL),
    pending: [],
    ...over,
  };
}

const failures = (i: InitPagesInput) => checkInitPages(i).failures;

describe("INIT_PAGES and INIT_PENDING", () => {
  it("names the page of each stack from STACK_INFO", () => {
    expect(INIT_PAGES).toEqual({
      "workers-d1": "docs/start/workers-d1.mdx",
      "workers-postgres": "docs/start/workers-hyperdrive.mdx",
      node: "docs/start/node.mdx",
      bun: "docs/start/bun.mdx",
      "mcp-server": "docs/start/mcp-server.mdx",
    });
  });

  // Task 7 of the tutorials plan, step 1: the list stays empty.
  it("holds no stack: Tasks 1 and 2 wrote the five pages from init", () => {
    expect(INIT_PENDING, "a pending entry is a page that still needs a clone").toEqual([]);
  });
});

describe("checkInitPages", () => {
  it("passes a good page for each stack, and counts what it read", () => {
    const r = checkInitPages(input());
    expect(r.failures).toEqual([]);
    const files = STACKS.reduce((n, s) => n + REAL[s].length, 0);
    const steps = STACKS.reduce((n, s) => n + nextSteps(s, true).length, 0);
    expect(r.counts).toEqual({ pages: 5, includes: 5, files, steps, pending: 0 });
  });

  it("fails when it reads no page", () => {
    expect(failures(input({ pages: [] }))).toContain("read 0 pages");
  });

  it("fails a stack whose page is missing", () => {
    const pages = STACKS.filter((s) => s !== "bun").map((s) => goodPage(s, REAL));
    expect(failures(input({ pages }))).toContain("docs/start/bun.mdx: is not a page");
  });

  describe("I1: the first sh fence of Steps", () => {
    it("fails another command", () => {
      const f = failures(input({}, { node: { firstFence: "authtempo init my-app --stack node" } }));
      expect(f).toEqual([
        `docs/start/node.mdx: the first sh fence of Steps is not ${initCommand("node")}`,
      ]);
    });

    it("fails the command of another stack", () => {
      const f = failures(input({}, { bun: { firstFence: initCommand("node") } }));
      expect(f).toEqual([
        `docs/start/bun.mdx: the first sh fence of Steps is not ${initCommand("bun")}`,
      ]);
    });

    it("fails a page with no Steps section", () => {
      const page = goodPage("node", REAL);
      const broken = { ...page, source: page.source.replace("## Steps", "## Run it") };
      const pages = STACKS.map((s) => (s === "node" ? broken : goodPage(s, REAL)));
      expect(failures(input({ pages }))).toContain(
        "docs/start/node.mdx: has no sh fence under ## Steps",
      );
    });

    it("reads a fence of Steps only, not one of an earlier section", () => {
      const page = goodPage("node", REAL);
      const early = page.source.replace(
        "Text.\n",
        `Text.\n\n\`\`\`sh\n${initCommand("node")}\n\`\`\`\n`,
      );
      const bad = early.replace(`\`\`\`sh\n${initCommand("node")}\n\`\`\`\n\n<Code`, "<Code");
      const pages = STACKS.map((s) =>
        s === "node" ? { ...page, source: bad } : goodPage(s, REAL),
      );
      expect(failures(input({ pages })).join("\n")).toContain("the first sh fence of Steps is not");
    });
  });

  describe("I2 and I3: the includes", () => {
    it("case 5: refuses another example", () => {
      const f = failures(
        input(
          {},
          {
            "workers-d1": {
              includes: [`import code from "${UP}examples/worker/src/app.ts?raw";`],
              codeTitle: "src/index.ts",
            },
          },
        ),
      );
      expect(f).toEqual([
        "docs/start/workers-d1.mdx: includes examples/worker/src/app.ts, which init --stack workers-d1 does not write",
      ]);
    });

    it("refuses a file of its example that init does not write", () => {
      const f = failures(
        input(
          {},
          {
            node: {
              includes: [`import code from "${UP}examples/node/src/no-such-file.ts?raw";`],
              codeTitle: "src/app.ts",
            },
          },
        ),
      );
      expect(f).toEqual([
        "docs/start/node.mdx: includes examples/node/src/no-such-file.ts, which init --stack node does not write",
      ]);
    });

    it("case 6: refuses a rewritten file", () => {
      const f = failures(
        input(
          {},
          {
            node: {
              includes: [
                `import code from "${UP}examples/node/src/app.ts?raw";`,
                `import pkg from "${UP}examples/node/package.json?raw";`,
              ],
              codeTitle: "src/app.ts",
            },
          },
        ),
      );
      expect(f).toEqual([
        "docs/start/node.mdx: init rewrites package.json; describe it in the file table",
      ]);
    });

    it("refuses a tsconfig file the same way", () => {
      const f = failures(
        input(
          {},
          {
            node: {
              includes: [
                `import code from "${UP}examples/node/src/app.ts?raw";`,
                `import ts from "${UP}examples/node/tsconfig.json?raw";`,
              ],
              codeTitle: "src/app.ts",
            },
          },
        ),
      );
      expect(f).toEqual([
        "docs/start/node.mdx: init rewrites tsconfig.json; describe it in the file table",
      ]);
    });

    it("case 7: refuses a changed text", () => {
      const file = sourceFile(REAL, "workers-d1");
      const changed: Templates = {
        ...REAL,
        "workers-d1": REAL["workers-d1"].map((f) =>
          f.path === file ? { ...f, text: `${f.text}x` } : f,
        ),
      };
      expect(failures(input({ templates: changed }))).toEqual([
        `docs/start/workers-d1.mdx: ${file} differs from the text that init writes`,
      ]);
    });
  });

  describe("I4: the title of a Code element", () => {
    it("refuses the title of a path in the repo", () => {
      const file = sourceFile(REAL, "node");
      const f = failures(input({}, { node: { codeTitle: `examples/my-app/${file}` } }));
      expect(f).toHaveLength(2);
      expect(f[0]).toContain(`the title "examples/my-app/${file}" is not ${file}`);
    });

    it("refuses the path of another file of the scaffold", () => {
      const other = REAL.node.find(
        (x) => x.path !== sourceFile(REAL, "node") && x.path.endsWith(".ts"),
      );
      const f = failures(input({}, { node: { codeTitle: other?.path ?? "" } }));
      expect(f.join("\n")).toContain(`is not ${sourceFile(REAL, "node")}`);
      expect(f).toHaveLength(1);
    });

    it("refuses a fence with a title, a copy of a file in a fence", () => {
      const tail = '```ts title="src/index.ts"\nexport {};\n```';
      const f = failures(input({}, { node: { tail } }));
      expect(f).toHaveLength(1);
      expect(f[0]).toMatch(
        /^docs\/start\/node\.mdx:\d+: a fence with a title; show a file of init with an include$/,
      );
    });

    it("lets a fence with no title pass", () => {
      expect(failures(input({}, { node: { tail: "```text\nplain\n```" } }))).toEqual([]);
    });

    // Fix round 1 of Task 1 (review I2): a tutorial shows the call to a mail provider, which
    // init does not write, as a sample of the site with a title that says "Example: ".
    const sample = `import mail from "${UP}apps/site/samples/start/mail-provider.ts?raw";`;
    const withSample = (title: string) => ({
      includes: [`import code from "${UP}examples/node/${sourceFile(REAL, "node")}?raw";`, sample],
      stepsExtra: `<Code code={mail} lang="ts" title="${title}" />`,
    });

    it("lets a sample of the site pass with a title that starts with Example: ", () => {
      const r = checkInitPages(
        input({}, { node: withSample("Example: a call to a mail provider") }),
      );
      expect(r.failures).toEqual([]);
    });

    it("refuses a sample whose title is a path of the scaffold", () => {
      const f = failures(input({}, { node: withSample("src/app.ts") }));
      expect(f).toHaveLength(1);
      expect(f[0]).toMatch(
        /^docs\/start\/node\.mdx:\d+: the title "src\/app\.ts" of a sample does not start with "Example: "$/,
      );
    });

    it("refuses the Example: title on a file of init", () => {
      const f = failures(input({}, { node: { codeTitle: "Example: the app" } }));
      expect(f.join("\n")).toContain('the title "Example: the app" is not a file that init writes');
    });

    it("refuses a sample outside apps/site/samples/", () => {
      const other = `import mail from "${UP}apps/site/src/data/npm-only.ts?raw";`;
      const shape = {
        ...withSample("Example: x"),
        includes: [withSample("x").includes[0] ?? "", other],
      };
      expect(failures(input({}, { node: shape })).join("\n")).toContain(
        "includes apps/site/src/data/npm-only.ts, which init --stack node does not write",
      );
    });

    it("refuses a Code element with no title", () => {
      const page = goodPage("bun", REAL);
      const broken = { ...page, source: page.source.replace(/ title="[^"]*"/, "") };
      const pages = STACKS.map((s) => (s === "bun" ? broken : goodPage(s, REAL)));
      expect(failures(input({ pages }))).toEqual([expect.stringContaining("docs/start/bun.mdx:")]);
      expect(failures(input({ pages }))[0]).toContain("the Code element has no title");
    });
  });

  describe("I5: the steps of init", () => {
    it("case 8: holds the steps in order", () => {
      const steps = nextSteps("workers-d1", true);
      // The list ends with migrate, dev. The page puts migrate after dev.
      const swapped = [...steps.slice(0, -2), steps.at(-1), steps.at(-2)] as string[];
      expect(failures(input({}, { "workers-d1": { steps: swapped } }))).toEqual([
        "docs/start/workers-d1.mdx: the step pnpm dev is not after pnpm exec authtempo migrate --target d1",
      ]);
    });

    it("fails a step that the page lacks", () => {
      const steps = nextSteps("bun", true).slice(0, -1);
      expect(failures(input({}, { bun: { steps } }))).toEqual([
        `docs/start/bun.mdx: lacks the step ${nextSteps("bun", true).at(-1)}`,
      ]);
    });

    it("takes a step as a code span under Steps", () => {
      const steps = nextSteps("node", true);
      const spans = steps.map((s) => `Run \`${s}\`.`).join("\n\n");
      const page = goodPage("node", REAL, { steps: [], stepsExtra: spans });
      const pages = STACKS.map((s) => (s === "node" ? page : goodPage(s, REAL)));
      expect(failures(input({ pages }))).toEqual([]);
    });

    it("takes no step from a code span outside Steps", () => {
      const steps = nextSteps("node", true);
      const spans = steps.map((s) => `Run \`${s}\`.`).join("\n\n");
      const page = goodPage("node", REAL, { steps: [], tail: spans });
      const pages = STACKS.map((s) => (s === "node" ? page : goodPage(s, REAL)));
      expect(failures(input({ pages })).length).toBe(steps.length);
    });

    it("takes no step from a warning before Steps", () => {
      const steps = nextSteps("node", true);
      const last = steps.at(-1) ?? "";
      const page = goodPage("node", REAL, {
        steps: steps.slice(0, -1),
        before: `Do not run \`${last}\` yet.`,
      });
      const pages = STACKS.map((s) => (s === "node" ? page : goodPage(s, REAL)));
      expect(failures(input({ pages }))).toEqual([`docs/start/node.mdx: lacks the step ${last}`]);
    });

    it("takes no step from plain text", () => {
      const steps = nextSteps("node", true);
      const page = goodPage("node", REAL, { steps: [], tail: steps.join("\n\n") });
      const pages = STACKS.map((s) => (s === "node" ? page : goodPage(s, REAL)));
      expect(failures(input({ pages })).length).toBe(steps.length);
    });
  });

  describe("I6: the file table", () => {
    it("case 9: holds the file table", () => {
      // 12 from Task 5 of the tutorials plan: init adds pnpm-workspace.yaml (was 11).
      expect(REAL.node).toHaveLength(12);
      const f = failures(
        input({}, { node: { rows: (p) => p.filter((x) => x !== "tsconfig.base.json") } }),
      );
      expect(f).toEqual(["docs/start/node.mdx: the file table lacks tsconfig.base.json"]);
    });

    it("refuses a path that init does not write", () => {
      const f = failures(input({}, { node: { rows: (p) => [...p, "src/ghost.ts"] } }));
      expect(f).toEqual([
        "docs/start/node.mdx: the file table lists src/ghost.ts, which init does not write",
      ]);
    });

    it("refuses a path listed twice", () => {
      const f = failures(input({}, { node: { rows: (p) => [...p, p[0] ?? ""] } }));
      expect(f).toEqual([`docs/start/node.mdx: the file table lists ${REAL.node[0]?.path} twice`]);
    });

    it("refuses a page with no file table", () => {
      const page = goodPage("bun", REAL);
      const broken = { ...page, source: page.source.replace("| File |", "| Name |") };
      const pages = STACKS.map((s) => (s === "bun" ? broken : goodPage(s, REAL)));
      expect(failures(input({ pages }))).toEqual([
        "docs/start/bun.mdx: has no file table (a table whose first header is File)",
      ]);
    });

    it("refuses a page with two file tables", () => {
      const page = goodPage("bun", REAL);
      const two = {
        ...page,
        source: `${page.source}\n| File | Text |\n| --- | --- |\n| \`a\` | b |\n`,
      };
      const pages = STACKS.map((s) => (s === "bun" ? two : goodPage(s, REAL)));
      expect(failures(input({ pages }))).toEqual([
        "docs/start/bun.mdx: has 2 file tables; keep one",
      ]);
    });
  });

  describe("I7: the templates equal a fresh render of the examples", () => {
    it("fails a file that differs from the fresh render", () => {
      const f = failures(input({ stale: (s) => (s === "node" ? ["src/app.ts"] : []) }));
      expect(f).toEqual([
        "node: dist/templates.json differs from a fresh render at src/app.ts; build the CLI again",
      ]);
    });

    it("passes when no file differs (the equal case)", () => {
      expect(failures(input({ stale: () => [] }))).toEqual([]);
    });

    it("compares content: equal lists give no path", () => {
      expect(
        staleFiles(
          REAL.node,
          REAL.node.map((f) => ({ ...f })),
        ),
      ).toEqual([]);
    });

    it("names a path whose text differs, one that is new, and one that is gone", () => {
      const fresh = [
        { path: "a.ts", text: "1" },
        { path: "b.ts", text: "2" },
      ];
      const built = [
        { path: "a.ts", text: "1x" },
        { path: "c.ts", text: "3" },
      ];
      expect(staleFiles(built, fresh)).toEqual(["a.ts", "b.ts", "c.ts"]);
    });

    it("takes the fresh render from the built CLI, so a changed example shows", () => {
      const changed: Templates = {
        ...REAL,
        node: REAL.node.map((f, i) => (i === 0 ? { ...f, text: `${f.text}x` } : f)),
      };
      const build = { nextSteps, renderAll: () => changed };
      const real = realInitPagesInput(docsPages(), INIT_PENDING, build);
      expect(real.stale?.("node")).toEqual([REAL.node[0]?.path]);
      expect(real.stale?.("bun")).toEqual([]);
    });

    it("names one failure, not a crash, when the CLI is not built", () => {
      const r = runInitPages(docsPages(), INIT_PENDING, null);
      expect(r.failures).toEqual([
        "packages/cli/dist is absent; build the CLI first: pnpm turbo run build --filter=@authtempo/cli",
      ]);
      expect(r.name).toBe("check-init-pages");
    });
  });

  describe("the pending list", () => {
    it("lets a pending stack fail its rules", () => {
      const pages = STACKS.map((s) =>
        goodPage(s, REAL, s === "node" ? { firstFence: "bad" } : undefined),
      );
      const r = checkInitPages(input({ pages, pending: ["node"] }));
      expect(r.failures).toEqual([]);
      expect(r.counts.pending).toBe(1);
    });

    it("fails a pending stack that passes each rule", () => {
      expect(failures(input({ pending: ["bun"] }))).toEqual([
        "docs/start/bun.mdx: passes each rule; remove bun from INIT_PENDING",
      ]);
    });

    it("fails a pending stack with no page", () => {
      const pages = STACKS.filter((s) => s !== "bun").map((s) => goodPage(s, REAL));
      expect(failures(input({ pages, pending: ["bun"] }))).toEqual([
        "docs/start/bun.mdx: is not a page",
      ]);
    });

    it("leaves a pending stack out of the counts of includes, files, and steps", () => {
      const pages = STACKS.map((s) => goodPage(s, REAL, { firstFence: "bad" }));
      const r = checkInitPages(input({ pages, pending: [...STACKS] }));
      expect(r.failures).toEqual([]);
      expect(r.counts).toEqual({ pages: 5, includes: 0, files: 0, steps: 0, pending: 5 });
    });
  });

  describe("the real tree", () => {
    it("case 10: passes with the real pending list", () => {
      const r = checkInitPages({
        pages: docsPages(),
        templates: REAL,
        info: STACK_INFO,
        next: (s) => nextSteps(s, true),
        read: (abs) => readFileSync(abs, "utf8"),
        pending: INIT_PENDING,
      });
      expect(r.failures).toEqual([]);
      expect(summaryLine(r)).toBe(
        // Read from a run on 2026-12-13: Task 1 gave 6 includes, 34 files, 12 steps (workers-d1,
        // mcp-server); Task 2 gave 10, 41, 23 (workers-postgres, node, bun). Fix round 1 of
        // Task 1 added the sample of the mail provider to the two D1 pages: 2 includes more.
        // The mail transport guide round put the same sample on the three Postgres pages: 3 more.
        "check-init-pages: PASS pages=5 includes=21 files=75 steps=35 pending=0 failures=0",
      );
    });

    it("reads the same input as the runner, and the build equals a fresh render", async () => {
      const build = await loadCliBuild();
      expect(build).not.toBeNull();
      if (build === null) return;
      const real = realInitPagesInput(docsPages(), INIT_PENDING, build);
      expect(checkInitPages(real).failures).toEqual([]);
      for (const s of STACKS) expect(real.stale?.(s)).toEqual([]);
      expect(runInitPages(docsPages(), INIT_PENDING, build).failures).toEqual([]);
    });
  });
});

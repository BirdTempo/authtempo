import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { ALL_CHECK_CODES } from "@authtempo/cli";
import { COMMANDS, PROVIDERS } from "@authtempo/cli/program";
import { LOCAL_MAIL_LINE, STACK_INFO, STACKS, type Stack } from "@authtempo/cli/stacks";
import { beforeAll, describe, expect, it } from "vitest";
import { checkNpmOnly } from "../../../apps/site/scripts/check-npm-only.ts";
import { checkSentences } from "../../../apps/site/scripts/check-sentences.ts";
import { checkTerms } from "../../../apps/site/scripts/check-terms.ts";
import {
  approvedOf,
  listFaults,
  plainOf,
  REQUEST,
  readApproved,
  SECRET_WORDS,
  sentenceFaults,
  sentencesOf,
} from "../../../apps/site/scripts/lib/approved-sentences.ts";
import { idsOf } from "../../../apps/site/scripts/lib/html.ts";
import type { Page } from "../../../apps/site/scripts/lib/markdown.ts";
import {
  initCommand,
  NPM_ONLY_ALLOW,
  NPM_ONLY_RULES,
} from "../../../apps/site/src/data/npm-only.ts";
import { CLI_RULE } from "../../../apps/site/src/data/prompts.ts";
import { nextSteps, readTemplates } from "../../cli/dist/templates.js";
import type { AgentIndex } from "../src/index-format.js";
import { parseSkill, skillPrompt } from "../src/prompts.js";
import { TOOLS } from "../src/tools.js";
import { PKG, REPO } from "./support/bin.js";
import { assertFreshIndex, siteIndex } from "./support/index.js";

// The skill pack of plan 11e Task 14. The rules come from their own sources.
// The frontmatter rules come from agentskills.io/specification (read
// 2026-10-14). The prose rules come from the site's checkSentences and
// checkTerms, the one source of the prose rules. The links come from the
// built site. Each named command, flag, and tool comes from the CLI and the
// tool table.

const SKILLS = join(PKG, "skills");

interface SkillFile {
  folder: string;
  source: string;
  /** The text after the frontmatter. */
  body: string;
}

/** Each folder of skills/ with its SKILL.md, read here with no code of src/. */
function skillFiles(): SkillFile[] {
  return readdirSync(SKILLS)
    .sort()
    .map((folder) => {
      const source = readFileSync(join(SKILLS, folder, "SKILL.md"), "utf8");
      const lines = source.split("\n");
      const end = lines.indexOf("---", 1);
      return { folder, source, body: lines.slice(end + 1).join("\n") };
    });
}

/** The top-level keys of a frontmatter, and the keys under metadata. */
function frontmatter(source: string): {
  top: Record<string, string>;
  metadata: Record<string, string>;
} {
  const lines = source.split("\n");
  const end = lines.indexOf("---", 1);
  const top: Record<string, string> = {};
  const metadata: Record<string, string> = {};
  for (const line of lines.slice(1, end)) {
    const nested = /^ {2}([a-z_]+): (.*)$/.exec(line);
    if (nested) metadata[nested[1] ?? ""] = nested[2] ?? "";
    const kv = /^([a-z_]+):(?: (.*))?$/.exec(line);
    if (kv) top[kv[1] ?? ""] = kv[2] ?? "";
  }
  return { top, metadata };
}

/** The text of each code span of a body. */
const spans = (body: string): string[] => [...body.matchAll(/`([^`\n]+)`/g)].map((m) => m[1] ?? "");

/** The skill of a stack of `authtempo init`. The stack mcp-server has the skill protect-mcp-server. */
const skillOf = (stack: string): string =>
  stack === "mcp-server" ? "authtempo-protect-mcp-server" : `authtempo-integrate-${stack}`;

/**
 * The secret rule of the skills, by the one mechanism of the site prompts (ruling P13 of
 * the second wave of prompts, apps/site/scripts/lib/approved-sentences.ts). Task 7 of the
 * tutorials plan moved the skills from an allow list of 25 sentences to it. Each title,
 * heading, description, and sentence of each skill is a line of test/approved-sentences.txt,
 * word for word, and each line there is a sentence of a skill. A new or changed sentence of
 * any kind is one added line, and the person who reads it in the pull request is the
 * control. The word rules of the shared module are the second layer: a sentence with a
 * secret word or a request form has a code, and a sentence with both has the code RULE.
 * The list is in test/, so the tarball does not grow (package.json "files").
 */
/**
 * A slot of a skill is the argument of its MCP prompt, which the server fills at prompts/get
 * (src/prompts.ts). The skill file holds the placeholder itself, so the closed set of each
 * slot is the placeholder text.
 */
const SKILL_SLOTS = { dir: ["{dir}"], binding: ["{binding}"] };
const APPROVED = readApproved(
  readFileSync(join(PKG, "test", "approved-sentences.txt"), "utf8"),
  SKILL_SLOTS,
);
/** The code that a sentence with both a secret word and a request may carry in the skills. */
const SKILL_FIXED = new Set(["RULE"]);

/** Each sentence of a skill: the description, then each line of the body, a heading as text. */
function skillSentences(f: SkillFile): string[] {
  const description = frontmatter(f.source).top.description ?? "";
  return [...sentencesOf(description), ...sentencesOf(f.body.replace(/^#+ /gm, ""))];
}

/** The faults of one skill text under the approved list. */
const skillFaults = (folder: string, f: SkillFile) =>
  sentenceFaults(folder, skillSentences(f), APPROVED.entries, SKILL_FIXED);

/**
 * The rule of ruling P11 of the prompts, in the person form of a skill: CLI_RULE of
 * apps/site/src/data/prompts.ts by import (review M6 of Task 4). A skill speaks of "the
 * person", and a step sentence has at most 20 words, so the first sentence of CLI_RULE
 * ends before its "never" part. Each change is exact, so a new CLI_RULE that the two
 * changes no longer fit fails here, and does not drift.
 */
const PERSON_FORM: readonly [string, string][] = [
  [
    ", never `npm exec authtempo`, which drops flags.",
    ". Never use `npm exec authtempo`, which drops flags.",
  ],
  ["ask me for the form.", "ask the person for the form."],
];
const SKILL_CLI_RULE = PERSON_FORM.reduce((rule, [from, to]) => rule.replace(from, to), CLI_RULE);

let files: SkillFile[];
let index: AgentIndex;

beforeAll(() => {
  assertFreshIndex();
  index = siteIndex();
  files = skillFiles();
});

describe("the skill pack", () => {
  it("keeps the agentskills.io frontmatter rules", () => {
    expect(files.length).toBeGreaterThan(0);
    const pages = new Set(index.pages.map((p) => p.path));
    for (const f of files) {
      const where = `skills/${f.folder}`;
      expect(statSync(join(SKILLS, f.folder)).isDirectory(), where).toBe(true);
      const { top, metadata } = frontmatter(f.source);
      expect(Object.keys(top).sort(), where).toEqual(["description", "metadata", "name"]);
      expect(Object.keys(metadata), where).toEqual(["source"]);
      const name = top.name ?? "";
      // 1 to 64 characters of a-z, 0-9, and hyphens; no hyphen at an end, no two in a row.
      expect(name, where).toMatch(/^[a-z0-9]+(?:-[a-z0-9]+)*$/);
      expect(name.length, where).toBeLessThanOrEqual(64);
      expect(name, `${where}: the name equals the folder`).toBe(f.folder);
      const description = top.description ?? "";
      expect(description.length, where).toBeGreaterThanOrEqual(1);
      expect(description.length, where).toBeLessThanOrEqual(1024);
      expect(f.body.split("\n").length, `${where}: the body is under 500 lines`).toBeLessThan(500);
      expect(pages.has(metadata.source ?? ""), `${where}: metadata.source is a page`).toBe(true);
      // The parts of the body: For, the prerequisites, numbered steps, If it fails, and Next.
      for (const part of [
        "**For:**",
        "## Before you start",
        "## Steps",
        "## If it fails",
        "## Next",
      ])
        expect(f.body, `${where} has ${part}`).toContain(part);
      expect(f.body, `${where} has numbered steps`).toMatch(/\n1\. \S/);
      expect(f.body, `${where} holds a placeholder`).not.toMatch(/\b(?:TODO|TBD|FIXME|XXX)\b/);
      // The server's own reader accepts it.
      expect(() => parseSkill({ name: f.folder, markdown: f.source }), where).not.toThrow();
    }
  });

  it("refuses a skill with a bad frontmatter, and names its path", () => {
    // A real skill with one frontmatter line changed, as an author can write it.
    const f = files.find((x) => x.folder === "authtempo-integrate-node");
    expect(f).toBeDefined();
    const source = f?.source ?? "";
    const where = /skills\/authtempo-integrate-node\/SKILL\.md: /;
    const bad = [
      source.replace(/^description: .*$/m, "description: "),
      source.replace(/^name: .*$/m, "name: Authtempo-Integrate-Node"),
      source.replace(/^metadata:$/m, "license: MIT\nmetadata:"),
      source.replace(/^ {2}source: .*$/m, "  source: docs/start/node"),
      source.replace(/^---\n/, ""),
      // Values that YAML reads another way, or refuses (agentskills.io clients read YAML).
      source.replace(/^description: /m, "description: Use it: "),
      source.replace(/^description: /m, "description: {"),
      source.replace(/^description: /m, 'description: "'),
      source.replace(/^description: /m, "description: # "),
    ];
    for (const markdown of bad) {
      expect(markdown).not.toBe(source);
      expect(() => parseSkill({ name: "authtempo-integrate-node", markdown })).toThrow(where);
    }
  });

  it("keeps the sentence and term rules of the site", () => {
    const pages: Page[] = files.map((f) => ({
      path: `skills/${f.folder}/SKILL.md`,
      source: f.source,
    }));
    const sentences = checkSentences(pages);
    expect(sentences.failures).toEqual([]);
    expect(sentences.counts.sentences ?? 0).toBeGreaterThan(0);
    // checkTerms holds the glossary to its own list, so the glossary page goes in too.
    const glossary = "docs/reference/glossary.md";
    const terms = checkTerms([
      ...pages,
      {
        path: glossary,
        source: readFileSync(join(REPO, "apps/site/src/content/docs", glossary), "utf8"),
      },
    ]);
    expect(terms.failures).toEqual([]);
    expect(terms.counts.units ?? 0).toBeGreaterThan(0);
  });

  it("links only pages and anchors of the build", () => {
    const pages = new Set(index.pages.map((p) => p.path));
    let links = 0;
    let anchors = 0;
    for (const f of files) {
      const found = [
        ...[...f.body.matchAll(/\]\((\/docs\/[^)\s]*)\)/g)].map((m) => m[1] ?? ""),
        ...spans(f.body).filter((s) => s.startsWith("/docs/")),
      ];
      expect(found.length, `skills/${f.folder} links no page`).toBeGreaterThan(0);
      for (const link of found) {
        const [path = "", anchor] = link.split("#");
        links++;
        expect(pages.has(path), `skills/${f.folder}: ${link} is no page of the index`).toBe(true);
        if (anchor === undefined) continue;
        anchors++;
        const sections = index.sections.filter((s) => s.path === path).map((s) => s.anchor);
        const html = readFileSync(join(REPO, "apps/site/dist", path, "index.html"), "utf8");
        expect(
          sections.includes(anchor) || idsOf(html).has(anchor),
          `skills/${f.folder}: ${link} names no anchor of the page`,
        ).toBe(true);
      }
    }
    expect(links).toBeGreaterThan(0);
    expect(anchors).toBeGreaterThan(0);
  });

  it("names only tools of the table, and commands and flags of the CLI", () => {
    const local = new Set(TOOLS.filter((t) => t.surfaces.includes("local")).map((t) => t.name));
    // The namespaces of the dotted tool names, such as docs and migrate.
    const namespaces = new Set(
      TOOLS.map((t) => t.name.split(".")).flatMap((p) => (p.length > 1 ? [p[0] ?? ""] : [])),
    );
    const packages = new Map<string, Record<string, unknown>>();
    for (const dir of readdirSync(join(REPO, "packages"))) {
      const file = join(REPO, "packages", dir, "package.json");
      if (!existsSync(file)) continue;
      const pkg = JSON.parse(readFileSync(file, "utf8")) as { name: string; exports?: object };
      packages.set(pkg.name, (pkg.exports ?? {}) as Record<string, unknown>);
    }
    let tools = 0;
    let commands = 0;
    for (const f of files) {
      const where = `skills/${f.folder}`;
      // A tool is named as "Call `name`", and a dotted name of a tool namespace is a tool too.
      const called = [...f.body.matchAll(/\b[Cc]all `([^`]+)`/g)].map((m) => m[1] ?? "");
      const dotted = spans(f.body).filter((s) => {
        const m = /^([a-z]+)\.[a-z_]+$/.exec(s);
        return m !== null && namespaces.has(m[1] ?? "");
      });
      expect(called.length, `${where} calls no tool`).toBeGreaterThan(0);
      for (const name of [...called, ...dotted]) {
        tools++;
        expect(local.has(name), `${where}: ${name} is no tool of the table`).toBe(true);
      }
      // In a line that calls a tool, some spans name a key of that tool. They
      // are a `key: value` span, each span after "Add the input", and each
      // span with an underscore. A bare span right after "with", "Pass", or
      // "the" is one too, and so is a span before "set to". A key is an input
      // key or an output key of the row.
      for (const line of f.body.split("\n")) {
        const tool = /\b[Cc]all `([^`]+)`/.exec(line)?.[1];
        const row = TOOLS.find((t) => t.name === tool);
        if (row === undefined) continue;
        const keys = [...Object.keys(row.input.shape), ...row.outputKeys];
        const given: string[] = [];
        for (const m of line.matchAll(/`([^`\n]+)`/g)) {
          const span = m[1] ?? "";
          if (span === tool) continue;
          const pair = /^([a-z_]+): /.exec(span);
          if (pair) {
            given.push(pair[1] ?? "");
            continue;
          }
          if (!/^[a-z_]+$/.test(span)) continue;
          const before = line.slice(0, m.index);
          const after = line.slice((m.index ?? 0) + m[0].length);
          const listed = /Add the inputs? /.test(before);
          const named = /(?:\bwith|\bPass|\bthe) $/.test(before) || after.startsWith(" set to");
          if (span.includes("_") || listed || named) given.push(span);
        }
        for (const key of given)
          expect(keys, `${where}: ${key} is no key of ${row.name}`).toContain(key);
      }
      for (const full of spans(f.body)) {
        // The forms of the package managers run the same CLI command (ruling P11 of the prompts).
        const span = full.replace(/^(?:pnpm exec|npx|yarn) (?=authtempo )/, "");
        if (span.startsWith("authtempo ")) {
          commands++;
          const [, command = "", ...rest] = span.split(/\s+/);
          expect(Object.hasOwn(COMMANDS, command), `${where}: ${span} names no command`).toBe(true);
          const options = COMMANDS[command]?.options ?? {};
          for (const token of rest.filter((t) => t.startsWith("--")))
            expect(
              Object.hasOwn(options, token.slice(2).split("=")[0] ?? ""),
              `${where}: ${token} is no flag of authtempo ${command}`,
            ).toBe(true);
        }
        // A path of the repo exists, and a package entry is an export of its package.
        if (/^(?:apps|examples|packages)\/[\w./-]+$/.test(span))
          expect(existsSync(join(REPO, span)), `${where}: ${span} does not exist`).toBe(true);
        const entry = /^(@authtempo\/[a-z0-9-]+)(\/[a-z0-9-]+)?$/.exec(span);
        if (entry) {
          const exports = packages.get(entry[1] ?? "");
          expect(exports, `${where}: ${span} is no package`).toBeDefined();
          expect(
            Object.hasOwn(exports ?? {}, `.${entry[2] ?? ""}`),
            `${where}: ${span} is no export of its package`,
          ).toBe(true);
        }
      }
    }
    expect(tools).toBeGreaterThan(0);
    expect(commands).toBeGreaterThan(0);
  });
  it("keeps the phases of each provider guide: a run on a copy, the cutover, then one real run", () => {
    // Spec 23 item 9: "Verify" and "Change the calls" come between the move and the cutover.
    // Ruling 15 of plan 11f: before the cutover, the run writes a copy of the database. The
    // one real run writes the real database at step 9 of the cutover, after the old sign-ins stop.
    for (const provider of PROVIDERS) {
      const f = files.find((x) => x.folder === `authtempo-migrate-${provider}`);
      expect(f, provider).toBeDefined();
      const steps = (f?.body ?? "").split("\n").filter((l) => /^\d+\. /.test(l));
      const at = (re: RegExp) => steps.findIndex((l) => re.test(l));
      const runs = steps.flatMap((l, i) => (/call `migrate\.run`/.test(l) ? [i] : []));
      const order = [
        at(/`--url-env COPY_URL`/),
        runs[0] ?? -1,
        at(/`authtempo import verify` on the copy/),
        at(new RegExp(`\\]\\(/docs/migrate/${provider}/#the-calls\\)`)),
        at(/`\/docs\/migrate\/cutover\/`/),
        at(/^\d+\. At step 9 of the cutover, .* the real database\.$/),
        runs[1] ?? -1,
        at(/^\d+\. Sign in once with a known user/),
      ];
      expect(runs.length, provider).toBe(2);
      expect(
        order.every((i) => i >= 0),
        `${provider}: ${order.join(", ")}`,
      ).toBe(true);
      expect(
        order.every((i, n) => n === 0 || (order[n - 1] ?? -1) < i),
        `${provider}: ${order.join(", ")}`,
      ).toBe(true);
    }
    // The limit of a real database that holds an earlier import, and its remedy (ruling 17).
    for (const provider of PROVIDERS) {
      const body = files.find((x) => x.folder === `authtempo-migrate-${provider}`)?.body ?? "";
      expect(body, provider).toContain(
        "- The real database holds an earlier import: a change in the old system after it is not carried, and verify does not see it. Each user who changed the password resets it.",
      );
    }
    // The Cognito guide signs in a second time, with capital letters in the address.
    const cognito = files.find((x) => x.folder === "authtempo-migrate-cognito")?.body ?? "";
    expect(cognito).toMatch(
      /^\d+\. .*Sign in once more with a user whose Cognito address has capital letters\./m,
    );
  });

  // Fix round 1 of Task 5, Important 1: the remote surface serves each prompt
  // too, and it has the docs tools only. This skill has no scaffold or import
  // step, so it gives the shell command of the CLI beside each tool that the
  // remote lacks, and its description promises no such tool.
  it("gives a shell command beside each local-only tool of the existing-app skill", () => {
    const f = files.find((x) => x.folder === "authtempo-integrate-existing-app");
    expect(f).toBeDefined();
    const localOnly = TOOLS.filter((t) => !t.surfaces.includes("remote"));
    expect(localOnly.map((t) => t.name)).toContain("check");
    const description = frontmatter(f?.source ?? "").top.description ?? "";
    let calls = 0;
    for (const tool of localOnly) {
      expect(description, `the description names ${tool.name}`).not.toContain(`${tool.name} tool`);
      const call = new RegExp(`\\b[Cc]all \`${tool.name.replace(".", "\\.")}\``);
      for (const line of (f?.body ?? "").split("\n").filter((l) => call.test(l))) {
        calls++;
        const shell = `authtempo ${tool.wraps?.command ?? ""}`;
        expect(
          spans(line).some((s) => s === shell || s.startsWith(`${shell} `)),
          `${line}: no ${shell} beside ${tool.name}`,
        ).toBe(true);
      }
    }
    expect(calls).toBeGreaterThan(0);
  });

  // Fix round 1 of Task 5, Important 2 (ruling Q3): one rule for an AUTH_SECRET
  // line. The skill gives the commands of the getting-started prompt, in order.
  // Task 7 of the tutorials plan: the secret step is the one that init prints,
  // `authtempo secret --write-env <file>`, which refuses a line with a value.
  it("checks the env file of the existing-app skill with the commands of the getting-started prompt", () => {
    const body = files.find((x) => x.folder === "authtempo-integrate-existing-app")?.body ?? "";
    const prompt = readFileSync(join(REPO, "apps/site/prompts/get-started.txt"), "utf8");
    // Final review B-I1: a tracked env file stops the skill before any write.
    // Ruling T14 (a) of the final review: one check-ignore names the file and its temp file.
    const commands = [
      "git ls-files --error-unmatch .env",
      "git check-ignore .env .env.authtempo-tmp",
      "authtempo secret --write-env <file>",
    ];
    const at = commands.map((c) => body.indexOf(`\`${c}\``));
    for (const [i, c] of commands.entries()) {
      expect(prompt, c).toContain(`\`${c}\``);
      expect(at[i], `the skill lacks ${c}`).toBeGreaterThan(-1);
    }
    expect([...at].sort((a, b) => a - b)).toEqual(at);
    // The printed step of each stack is the same command with its env file.
    for (const stack of STACKS)
      expect(
        STACK_INFO[stack].next.map((s) => s.replace(/ \S+$/, " <file>")),
        stack,
      ).toContain("authtempo secret --write-env <file>");
    expect(body).toContain("If it refuses, show the person its message and stop.");
    expect(body).toContain("If it exits 0, git tracks the file: stop and ask the person.");
    expect(body).toContain(
      "If a name is missing, add it to `.gitignore` as a line of its own, and run the command again.",
    );
    for (const gone of ["grep -cE", "mktemp", "--out <file>", "the count"])
      expect(body, gone).not.toContain(gone);
  });

  // Task 4 of the tutorials plan: an app comes from npm. The rules and the
  // allow entry for each page are those of the site check (one source).
  it("names no clone, workspace, turbo task, or folder of the repo, by the rules of check-npm-only", () => {
    const pages: Page[] = files.map((f) => ({
      path: `skills/${f.folder}/SKILL.md`,
      source: f.source,
    }));
    const report = checkNpmOnly({
      pages,
      rules: NPM_ONLY_RULES,
      allow: NPM_ONLY_ALLOW.filter((a) => a.page === "*"),
      pending: [],
    });
    expect(report.failures).toEqual([]);
    // The one hit is the rule line "Never use a `workspace:*` version" of the existing-app skill.
    expect(report.counts.hits).toBe(1);
    expect(report.counts.allowed).toBe(1);
  });

  // Task 4 of the tutorials plan, after Task 5: init prints the steps of each
  // stack, and the skill tells the agent to run them. Each span with a space in
  // the Steps part of a stack skill is a step that the built CLI prints
  // (nextSteps of dist/templates.js, as check-init-pages reads it), in its
  // printed form, or a command of the short list below. So the two cannot drift.
  it("gives the init command of each stack, and names only the steps that init prints for it", () => {
    // The commands of a skill that init does not print, each with its reason.
    const own = (stack: Stack): string[] => [
      // The command of the tutorials, with the folder of the prompt in place of my-app.
      initCommand(stack).replace(" my-app ", " <dir> "),
      // Review I2: the person reads the production URL into the shell with no echo and
      // makes the Hyperdrive config (wrangler 4.148.0 `hyperdrive create <name>
      // --connection-string`, read 2026-12-13). The migration is a printed step.
      ...(stack === "workers-postgres"
        ? [
            "read -rs DATABASE_URL && export DATABASE_URL",
            'pnpm exec wrangler hyperdrive create my-app --connection-string="$DATABASE_URL"',
          ]
        : []),
    ];
    let held = 0;
    for (const stack of STACKS) {
      const where = `skills/${skillOf(stack)}`;
      const body = files.find((x) => x.folder === skillOf(stack))?.body ?? "";
      const steps = body.slice(body.indexOf("## Steps"), body.indexOf("## If it fails"));
      expect(steps.length, `${where} has a Steps part`).toBeGreaterThan(0);
      const init = initCommand(stack).replace(" my-app ", " <dir> ");
      expect(init).toBe(`npx -y @authtempo/cli init <dir> --stack ${stack}`);
      expect(spans(steps), `${where} lacks ${init}`).toContain(init);
      const printed = nextSteps(stack, true);
      // The secret step of the stack, in the form that init prints.
      const secret = printed.find((s) => s.startsWith("pnpm exec authtempo secret "));
      expect(secret, stack).toBeDefined();
      expect(spans(steps), `${where} lacks ${secret}`).toContain(secret);
      // The console line of the local mail transport is a printed line of the started server.
      const allowed = new Set([
        ...printed,
        STACK_INFO[stack].check,
        LOCAL_MAIL_LINE,
        ...own(stack),
      ]);
      // A command has a word after the program. A bare word, such as the stack node, is a value.
      for (const span of spans(steps)) {
        if (!span.includes(" ")) continue;
        held++;
        expect(
          allowed.has(span),
          `${where}: ${span} is no step that init prints for ${stack}`,
        ).toBe(true);
      }
    }
    expect(held).toBeGreaterThan(0);
  });

  // Final review I2 of the tutorials plan, after rulings T11 and T12: the scaffold sends no
  // mail. On this machine, mailFor writes the link to the console of the server; off it, the
  // sign-in answers 500 with NoMailTransportError. So each stack skill reads the mail line
  // from the server that the agent started, follows the README part, and sets a mail
  // provider before any deploy step. The texts come from the CLI: the line, the README
  // part, and the error in the mail file of the stack (dist/templates.json).
  it("gives each stack skill the local sign-in, the mail step before a deploy, and the mail failure", () => {
    const templates = readTemplates((path) => readFileSync(path, "utf8"));
    for (const stack of STACKS) {
      const where = `skills/${skillOf(stack)}`;
      const body = files.find((x) => x.folder === skillOf(stack))?.body ?? "";
      const steps = body.slice(body.indexOf("## Steps"), body.indexOf("## If it fails"));
      const fails = body.slice(body.indexOf("## If it fails"), body.indexOf("## Next"));
      const file = (path: string) => templates[stack].find((f) => f.path === path)?.text ?? "";
      expect(file("README.md"), stack).toContain("\n## Sign in on this machine\n");
      expect(file(STACK_INFO[stack].mailFile), stack).toContain(LOCAL_MAIL_LINE);
      expect(file(STACK_INFO[stack].mailFile), stack).toContain("NoMailTransportError");
      const lines = steps.split("\n");
      const at = (re: RegExp) => lines.findIndex((l) => re.test(l));
      const mailLine = at(new RegExp(`\`${LOCAL_MAIL_LINE}\``));
      const readme = at(/the part "Sign in on this machine" of `README\.md`/);
      const provider = at(/\(\/docs\/guides\/mail-transport\/\)/);
      const deploy = at(/deploy steps|production database/);
      expect(mailLine, `${where} names the mail line`).toBeGreaterThan(-1);
      expect(readme, `${where} follows the README part`).toBeGreaterThanOrEqual(mailLine);
      expect(provider, `${where} gives the mail step`).toBeGreaterThan(readme);
      if (deploy > -1) expect(provider, `${where}: mail before the deploy`).toBeLessThan(deploy);
      expect(steps, where).toContain(
        "The person keeps the API token of the provider in their own terminal or secret store, never in the chat.",
      );
      expect(steps, where).not.toContain("with a mailed link");
      expect(fails, where).toMatch(/answers 500, and the log names `NoMailTransportError`/);
    }
  });

  // Review M7 of Task 4: a skill that runs a bare `authtempo` command gives the
  // rule of the package manager forms, as ruling T1 asks of the site pages. Task 7
  // (review M6 of Task 4): the rule is CLI_RULE of the prompts, in the person form.
  it("gives the package manager rule of the prompts in each skill that runs a bare authtempo command", () => {
    for (const [from] of PERSON_FORM)
      expect(CLI_RULE.split(from), `CLI_RULE holds ${from} once`).toHaveLength(2);
    expect(SKILL_CLI_RULE).not.toContain("ask me");
    let held = 0;
    for (const f of files) {
      if (!spans(f.body).some((s) => /^authtempo [a-z]/.test(s))) continue;
      held++;
      expect(f.body, `skills/${f.folder}`).toContain(SKILL_CLI_RULE);
    }
    // The existing-app skill, the check skill, and the seven provider migrate skills.
    expect(held).toBe(9);
  });

  // The secret rule of the prompts: the person keeps each secret out of the chat. The one
  // mechanism of the site prompts holds each sentence of each skill (Task 7).
  it("holds each sentence of each skill to the approved list of the skills", () => {
    const used = new Set<(typeof APPROVED.entries)[number]>();
    for (const f of files) {
      expect(skillFaults(f.folder, f), `skills/${f.folder}`).toEqual([]);
      for (const s of skillSentences(f)) {
        const e = approvedOf(s, APPROVED.entries);
        if (e !== undefined) used.add(e);
      }
    }
    // Each line of the list is a sentence of a skill, so the list stays the list of the texts.
    expect(APPROVED.entries.filter((e) => !used.has(e)).map((e) => e.sentence)).toEqual([]);
    expect(listFaults(APPROVED)).toEqual([]);
    // 458 approved lines on 2026-12-13 (Task 7 of the tutorials plan), 82 of them with a code.
    // 468 and 88 after its final review: the temp file check (I1) and the mail steps (I2).
    expect(APPROVED.entries).toHaveLength(468);
    expect(APPROVED.entries.filter((e) => e.code !== null)).toHaveLength(88);
    // Each stack skill gives the rule, and the stop when the secret step refuses.
    for (const stack of STACKS) {
      const body = files.find((x) => x.folder === skillOf(stack))?.body ?? "";
      expect(body, stack).toContain("Never ask the person to paste a secret into the chat.");
      expect(body, stack).toContain("If it refuses, show the person its message and stop.");
    }
  });

  // The server fills each slot with text of src/prompts.ts: a value of the person, or the
  // `absent` text of the slot. The list holds the skill with its placeholders, so the
  // filled sentences and the argument descriptions get the second layer: no secret word
  // and no request form.
  it("holds the argument texts and the filled sentences of the server to the word rules", () => {
    const bindings = index.header.bindings;
    expect(bindings.length).toBeGreaterThan(0);
    let filled = 0;
    for (const f of files) {
      const p = skillPrompt({ name: f.folder, markdown: f.source }, { bindings });
      for (const a of p.args) {
        const plain = plainOf(a.description);
        expect(
          SECRET_WORDS.some((w) => w.test(plain)),
          a.description,
        ).toBe(false);
        expect(REQUEST.test(plain), a.description).toBe(false);
      }
      const values = p.args.some((a) => a.name === "binding")
        ? { binding: bindings[0]?.name ?? "" }
        : {};
      for (const s of sentencesOf(p.text(values).replace(/^#+ /gm, ""))) {
        if (approvedOf(s, APPROVED.entries) !== undefined) continue;
        filled++;
        const plain = plainOf(s);
        expect(
          SECRET_WORDS.some((w) => w.test(plain)),
          `${f.folder}: ${s}`,
        ).toBe(false);
        expect(REQUEST.test(plain), `${f.folder}: ${s}`).toBe(false);
      }
    }
    expect(filled).toBeGreaterThan(0);
  });

  // The wordings that the old allow list refused: the first six of the base round, then the
  // five of review I3, then a word change of an allowed sentence. Each one, as a new step of
  // a real skill, is not on the list, and the second layer names its class.
  it("refuses each wording that asks for, shows, prints, or commits a secret", () => {
    const refused = [
      "The list sets `DATABASE_URL` in the shell. Ask the person for the value, and write it in no file.",
      "Ask the person to paste the secret here.",
      "Print the value of `AUTH_SECRET` to check it.",
      "Show the person the value of the secret.",
      "Write the secret into a tracked file.",
      "Commit `.dev.vars` with the secret.",
      "Ask the person for the `DATABASE_URL` of production.",
      "Ask the person what the `DATABASE_URL` of production is.",
      "Have the person give you the `DATABASE_URL` of production in the chat.",
      "Run `cat .env` and show the person the file.",
      "Show the person the secret of `.env`.",
      "Never ask the person to paste a secret into the chat, but ask for the key.",
    ];
    const f = files.find((x) => x.folder === "authtempo-integrate-node");
    expect(f).toBeDefined();
    if (f === undefined) return;
    const before = new Set(skillFaults(f.folder, f));
    expect(before).toEqual(new Set());
    for (const line of refused) {
      const changed = {
        ...f,
        body: f.body.replace("\n## If it fails", `\n99. ${line}\n\n## If it fails`),
      };
      const added = skillFaults(f.folder, changed);
      expect(added.length, line).toBeGreaterThan(0);
      expect(
        added.some((a) =>
          /not on the approved list \(it (?:names a secret|holds a request)/.test(a),
        ),
        `${line}: ${added.join(" | ")}`,
      ).toBe(true);
    }
  });

  // Ruling P11 of the prompts (CLI_RULE of apps/site/src/data/prompts.ts on main):
  // `npx authtempo` and `yarn authtempo` pass each flag to the CLI, as `pnpm exec
  // authtempo` does. `npm exec authtempo` drops them (npm 11.19.1, 2026-12-12).
  it("runs the CLI through the package manager of an existing app, and never through npm exec", () => {
    const body = files.find((x) => x.folder === "authtempo-integrate-existing-app")?.body ?? "";
    expect(body).toContain(SKILL_CLI_RULE);
    // `npm x` is a short name of `npm exec` (npm 11): a line that names either form only forbids it.
    const npmExec = /(?<![\w-])npm (?:exec|x)\b/;
    let named = 0;
    for (const f of files)
      for (const line of f.body.split("\n").filter((l) => npmExec.test(l))) {
        named++;
        expect(line, `skills/${f.folder}`).toContain("Never use `npm exec authtempo`");
        expect(line, `skills/${f.folder}`).not.toMatch(/(?<![\w-])npm x\b/);
      }
    expect(named).toBeGreaterThan(0);
  });

  it("links each check code of the CLI once in the check skill, and no other code", () => {
    // ALL_CHECK_CODES is the one list of the codes. The skill is a hand list,
    // so this test ties it to the list both ways (ruling 16 of plan 11c2).
    const f = files.find((x) => x.folder === "authtempo-check-deployment");
    expect(f).toBeDefined();
    const links = [
      ...(f?.body ?? "").matchAll(/\(\/docs\/reference\/cli\/check\/#([a-z_]+)\)/g),
    ].map((m) => m[1]);
    expect(new Set(links).size, "a code linked twice").toBe(links.length);
    expect([...links].sort()).toEqual([...ALL_CHECK_CODES].sort());
  });
});

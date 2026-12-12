import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { ALL_CHECK_CODES } from "@authtempo/cli";
import { COMMANDS, PROVIDERS } from "@authtempo/cli/program";
import { STACK_INFO, STACKS, type Stack } from "@authtempo/cli/stacks";
import { beforeAll, describe, expect, it } from "vitest";
import { checkNpmOnly } from "../../../apps/site/scripts/check-npm-only.ts";
import { checkSentences } from "../../../apps/site/scripts/check-sentences.ts";
import { checkTerms } from "../../../apps/site/scripts/check-terms.ts";
import { idsOf } from "../../../apps/site/scripts/lib/html.ts";
import type { Page } from "../../../apps/site/scripts/lib/markdown.ts";
import {
  initCommand,
  NPM_ONLY_ALLOW,
  NPM_ONLY_RULES,
} from "../../../apps/site/src/data/npm-only.ts";
import { nextSteps } from "../../cli/dist/templates.js";
import type { AgentIndex } from "../src/index-format.js";
import { parseSkill } from "../src/prompts.js";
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
 * The secret rule of the skills (review I3 of Task 4): no skill tells an agent
 * to ask the person for a secret in the chat, to show, print, or copy one, or
 * to write one into a tracked file. A line (a step or an item) with a secret
 * word is held. Each sentence of it with a verb of asking, showing, printing,
 * pasting, copying, giving, or sending must be one of SECRET_SENTENCES, word
 * for word. An entry tells the agent not to do the act, or names the step that
 * keeps the value off the screen. A new sentence of this kind needs a review
 * and an entry. Main holds the site prompts to an approved-sentences list:
 * Task 7 moves the skills under that list after the rebase on main.
 */
const SECRET_WORD =
  /\b(?:secrets?|passwords?|passphrases?|credentials?|connection (?:strings?|URLs?)|keys?|tokens?)\b|\b(?:AUTH_SECRET|DATABASE_URL|AUTHTEMPO_OPERATOR_SECRET)\b|(?<![\w.])\.(?:env|dev\.vars)(?![\w.])/i;
const SECRET_VERB =
  /\b(?:ask(?:s|ed)?|show(?:s|n|ed)?|print(?:s|ed)?|paste[sd]?|cop(?:y|ies|ied)|give[sn]?|gave|tells?|told|sends?|sent|share[sd]?|type[sd]?|enter(?:s|ed)?|repl(?:y|ies|ied)|echo(?:es|ed)?|cat|log(?:s|ged)?|commit(?:s|ted)?|writes?|wrote|written|puts?|stored?|stores)\b/i;

/** The sentences with a secret word and such a verb that the rule allows, each with its reason. */
const SECRET_SENTENCES: Readonly<Record<string, string>> = {
  "Never ask the person to paste a secret into the chat.": "the rule itself",
  "Never print a secret, and never write one into a file that git tracks.": "the rule itself",
  "Never print, log, or commit a secret or a connection string.": "the rule itself",
  "Never ask the person for the `DATABASE_URL` in the chat.":
    "the rule for the production DATABASE_URL",
  "Never put a connection string, a key, or a password in a tool input or in a file.":
    "the rule of the migrate skills",
  "Do not read the secret file with a tool that shows it.": "the rule for the secret file",
  "Do not show the value to the person.": "the rule for the secret file",
  "If it refuses, show the person its message and stop.":
    "the message of the secret step names a path and a reason, never the value",
  "It counts each `AUTH_SECRET` line with a value, and shows no value.":
    "the grep command prints a count, not a value",
  "Copy the value into the env file with a shell command, as the guide does.":
    "the shell copies the value; the agent never reads it",
  "The step `pnpm exec authtempo secret --write-env .dev.vars` writes the secret into `.dev.vars`, which git ignores, and prints no value.":
    "names the secret step of the Worker stacks",
  "The step `pnpm exec authtempo secret --write-env .env` writes the secret into `.env`, which git ignores, and prints no value.":
    "names the secret step of the Node and Bun stacks",
  "Put no real user data in it.": "the rule for the local Postgres, whose password is public",
  "The client must ask for that scope.": "an OAuth client asks for a scope, not for a token value",
  "In the API, set `password.legacyVerify` as the page shows, with the region and the app client.":
    "a config key of the password check, not a password",
  "[One real import](/docs/migrate/cutover/#one-real-import) tells why.":
    "a link of the migrate skills, after a sentence on a reset password",
  // The env file steps of the existing-app skill, held to get-started.txt by a test below.
  "If it exits 0, git tracks the file: stop and ask the person.": "a stop, with no value",
  "Do not write a secret into a tracked file.": "the rule itself",
  "If it prints nothing, add the file to `.gitignore`, and run `git check-ignore` again.":
    "git check-ignore prints a path, not a value",
  "Go on only when it prints the name of the file.": "git check-ignore prints a path, not a value",
  'If the count is 0 and the file exists, remove an empty `AUTH_SECRET` line with `t=$(mktemp); grep -vE \'^[[:space:]]*(export[[:space:]]+)?AUTH_SECRET[[:space:]]*=[[:space:]]*$\' .env > "$t" || true; cat "$t" > .env; rm "$t"`.':
    "the command removes an empty line; cat writes into the file, not to the screen",
  "Give a new path outside the project folder.": "the path of the secret file, not its value",
  "[Configuration](/docs/reference/config/) gives the rule of each key.":
    "a key of the config, not a secret",
  "**What it does:** the `check` tool fetches the public documents of the API, sends no credential, and writes nothing.":
    "the check tool sends no credential",
  "The first command, `read -rs DATABASE_URL && export DATABASE_URL`, reads the URL with no echo and keeps it out of the shell history.":
    "names the command that keeps the production URL off the screen",
  "Ask the person only for the exit codes and the `id` that the second command prints.":
    "the Hyperdrive id and an exit code are no secret",
};

/** Each sentence of a text that asks for a secret or shows one, with its line number. */
function secretRequests(text: string): string[] {
  const out: string[] = [];
  text.split("\n").forEach((line, i) => {
    if (!SECRET_WORD.test(line)) return;
    const item = line.replace(/^\s*(?:[-*]|\d+\.)\s+/, "");
    for (const sentence of item.split(/(?<=[.!?])\s+(?=[A-Z`[])/))
      if (SECRET_VERB.test(sentence) && !Object.hasOwn(SECRET_SENTENCES, sentence))
        out.push(`${i + 1}: ${sentence}`);
  });
  return out;
}

/**
 * The rule of ruling P11 of the prompts (CLI_RULE of apps/site/src/data/prompts.ts on
 * main), cut in two for the step limit of 20 words. Task 7 ties it to CLI_RULE.
 */
const CLI_RULE_SENTENCES = [
  "Run each `authtempo` command through the package manager of the app: `pnpm exec authtempo`, `npx authtempo` on npm, or `yarn authtempo`.",
  "Never use `npm exec authtempo`, which drops flags.",
  "With another package manager, ask the person for the form.",
];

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
  it("checks the env file of the existing-app skill with the commands of the getting-started prompt", () => {
    const body = files.find((x) => x.folder === "authtempo-integrate-existing-app")?.body ?? "";
    const prompt = readFileSync(join(REPO, "apps/site/prompts/get-started.txt"), "utf8");
    // Final review B-I1: a tracked env file stops the skill before any write. B-M4: the count
    // and the removal read each line form that dotenv and Node read.
    const commands = [
      "git ls-files --error-unmatch .env",
      "git check-ignore .env",
      "grep -cE '^[[:space:]]*(export[[:space:]]+)?AUTH_SECRET[[:space:]]*=[[:space:]]*[^[:space:]]' .env",
      `t=$(mktemp); grep -vE '^[[:space:]]*(export[[:space:]]+)?AUTH_SECRET[[:space:]]*=[[:space:]]*$' .env > "$t" || true; cat "$t" > .env; rm "$t"`,
      "authtempo secret --version 1 --out <file>",
    ];
    const at = commands.map((c) => body.indexOf(`\`${c}\``));
    for (const [i, c] of commands.entries()) {
      expect(prompt, c).toContain(`\`${c}\``);
      expect(at[i], `the skill lacks ${c}`).toBeGreaterThan(-1);
    }
    expect([...at].sort((a, b) => a - b)).toEqual(at);
    expect(body).toContain("If the count is above 0, stop and ask the person.");
    expect(body).toContain("If it exits 0, git tracks the file: stop and ask the person.");
    expect(body).toContain("and run `git check-ignore` again");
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
      const allowed = new Set([...printed, STACK_INFO[stack].check, ...own(stack)]);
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

  // Review M7 of Task 4: a skill that runs a bare `authtempo` command gives the
  // rule of the package manager forms, as ruling T1 asks of the site pages.
  it("gives the package manager rule in each skill that runs a bare authtempo command", () => {
    let held = 0;
    for (const f of files) {
      if (!spans(f.body).some((s) => /^authtempo [a-z]/.test(s))) continue;
      held++;
      for (const sentence of CLI_RULE_SENTENCES)
        expect(f.body, `skills/${f.folder}`).toContain(sentence);
    }
    expect(held).toBeGreaterThan(0);
  });

  // The secret rule of the prompts: the person keeps each secret out of the chat.
  it("asks for no secret in the chat, and shows, prints, or commits none", () => {
    // The wordings that the rule refuses: the first six of the base round, then the
    // five of review I3, then a word change of an allowed sentence.
    const refused = [
      "5. The list sets `DATABASE_URL` in the shell. Ask the person for the value, and write it in no file.",
      "Ask the person to paste the secret here.",
      "Print the value of `AUTH_SECRET` to check it.",
      "Show the person the value of the secret.",
      "Write the secret into a tracked file.",
      "Commit `.dev.vars` with the secret.",
      "12. Ask the person for the `DATABASE_URL` of production.",
      "Ask the person what the `DATABASE_URL` of production is.",
      "Have the person give you the `DATABASE_URL` of production in the chat.",
      "Run `cat .env` and show the person the file.",
      "Show the person the secret of `.env`.",
      "- Never ask the person to paste a secret into the chat, but ask for the key.",
    ];
    for (const line of refused) expect(secretRequests(line), line).toHaveLength(1);
    // Each allowed sentence passes, has a reason, and is in a skill: no entry outlives its text.
    for (const [sentence, reason] of Object.entries(SECRET_SENTENCES)) {
      expect(secretRequests(`- ${sentence}`), sentence).toEqual([]);
      // The secret word can be in another sentence of the same step.
      expect(SECRET_VERB.test(sentence), sentence).toBe(true);
      expect(reason.length, sentence).toBeGreaterThan(0);
      expect(
        files.some((f) => f.source.includes(sentence)),
        `no skill holds: ${sentence}`,
      ).toBe(true);
    }
    // The whole file, so the description is held too, and each number is a line of SKILL.md.
    for (const f of files) expect(secretRequests(f.source), `skills/${f.folder}`).toEqual([]);
    // Each stack skill gives the rule, and the stop when the secret step refuses.
    for (const stack of STACKS) {
      const body = files.find((x) => x.folder === skillOf(stack))?.body ?? "";
      expect(body, stack).toContain("Never ask the person to paste a secret into the chat.");
      expect(body, stack).toContain("If it refuses, show the person its message and stop.");
    }
  });

  // Ruling P11 of the prompts (CLI_RULE of apps/site/src/data/prompts.ts on main):
  // `npx authtempo` and `yarn authtempo` pass each flag to the CLI, as `pnpm exec
  // authtempo` does. `npm exec authtempo` drops them (npm 11.19.1, 2026-12-12).
  it("runs the CLI through the package manager of an existing app, and never through npm exec", () => {
    const body = files.find((x) => x.folder === "authtempo-integrate-existing-app")?.body ?? "";
    expect(body).toContain(CLI_RULE_SENTENCES.join(" "));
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

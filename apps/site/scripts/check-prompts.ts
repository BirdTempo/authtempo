// Plan "agent docs and quickstarts" Task 2. A prompt promises a coding agent
// that each name in it exists: "Use only the config keys, routes, functions,
// commands, and flags that the docs name. Do not invent one." This check
// keeps that promise for our own text. It holds each name of each prompt to
// the code: the --help runs of the built CLI, the MCP server on the wire,
// ROUTES, the config keys, ERRORS, the package folders, and the files of the
// build. A name that it cannot place fails: there is no "other" kind.
import { REMOTE_MCP_URL } from "@authtempo/cli";
import { STACKS } from "@authtempo/cli/stacks";
import {
  DOMAIN_RULE,
  FETCHED_PAGE_RULE,
  PROMPT_RULES,
  type PromptRow,
  promptFile,
} from "../src/data/prompts.ts";
import { closedSet } from "./check-cli.ts";
import { type FlagForm, type HelpRun, parseHelp } from "./lib/cli-help.ts";
import type { WireLists } from "./lib/mcp-wire.ts";
import { type CheckReport, requireCounts } from "./lib/report.ts";

/**
 * R9: each code span that is no command, flag, path, route, tool, MCP prompt,
 * config key, error code, or package, with the reason that it may stand in a
 * prompt. A new span fails until it has a kind or a line here. A test fails a
 * line that no prompt holds, so the list stays the list of the texts.
 */
export const PROMPT_LITERALS: Readonly<Record<string, string>> = {
  AUTH_SECRET: "the variable that holds the secret of the config key `secret` in the examples",
  ".dev.vars": "the file of the local variables of Wrangler, which git ignores",
  ".env": "the file of the local variables of an app on Node or Bun",
  "package.json": "the manifest of the project, where the agent finds the stack",
  createAuth: "the function of @authtempo/core that makes the auth; the test holds it to core",
  // Ruling P11: a run with npm 11.19.1 on 2026-12-12 passed no flag through `npm exec <bin>`.
  "npm exec authtempo":
    "the npm form that the CLI rule forbids: npm drops each flag of the command, so it never reaches the CLI",
  "mail.send": "the function of the mail port in the config key `mail`, which sends each mail",
  "@authtempo/*":
    "the scope of each package of authtempo, the only packages that a prompt installs",
  "<dir>": "the placeholder of the folder of the app",
  "<file>":
    "the placeholder of a file: a new secret file that git ignores after --out, the env file that git ignores after --write-env, or the SQLite database file after --file",
  "<stack>": "the placeholder of a value of STACKS, which the prompt lists",
  "<target>": "the placeholder of a value of --target, which the prompt lists",
  "<base url>": "the placeholder of the origin of the app, as the help of authtempo check names it",
  ":provider":
    "the segment of the route of the social sign-in, which the prompt asks the agent to fill",
  key_agreement: "the line of authtempo check for the TLS group; the test holds it to CHECK_IDS",
  alg: "the field of a key in the answer of GET /jwks, which jwtMint.alg sets",
  "workspace:*": "the version form of a workspace, which a prompt forbids for an app",
  DATABASE_URL:
    "the variable of the database that the local MCP server writes to, and the default variable of --url-env of authtempo check",
  // The plan of the second wave, risk 1: on Workers with no waitUntil, the answer time of a
  // phone code request tells whether a number has an account (guides/phone.mdx).
  waitUntil:
    "the function of the host that runs work after the answer; the phone guide passes it to the handler on Workers",
  ".gitignore": "the file that tells git which files to ignore",
  "git check-ignore .dev.vars":
    "the git command that proves that git ignores the secret file on Workers",
  "git check-ignore .env":
    "the git command that proves that git ignores the secret file on Node and Bun",
  "git check-ignore <file>":
    "the git command that proves that git ignores a secret file in the project",
  // Final review B-I1: check-ignore prints nothing for a tracked file, so a tracked env file
  // stops the agent first, and a new .gitignore line gets a second check-ignore.
  "git ls-files --error-unmatch .env":
    "the git command that exits 0 for a tracked env file, which the prompt then stops at",
  "git check-ignore": "the git command of the second check, after a new line in .gitignore",
  // Ruling T14 (a) of the final review of the tutorials plan: the secret step writes
  // `<file>.authtempo-tmp` first, and refuses when git does not ignore it.
  "git check-ignore .dev.vars .dev.vars.authtempo-tmp":
    "the git command that proves that git ignores the secret file on Workers and the temp file of the secret step",
  "git check-ignore .env .env.authtempo-tmp":
    "the git command that proves that git ignores the secret file on Node and Bun and the temp file of the secret step",
  // Final review M5: step 4 runs the printed step of a Postgres stack with no question.
  "docker run":
    "the printed step of authtempo init that starts a throwaway local Postgres in Docker for development",
  // Task 7 of the tutorials plan: the count, the removal, and the copy of the secret by hand
  // left the getting-started prompt. `authtempo secret --write-env <file>` does all three.
};

/**
 * R10: the shapes of a secret. `exempt` marks a shape that a URL or a path
 * span gives too: such a URL or path names a file or a page (R2, R3, R7), so
 * the shape is read in the text without them. The token prefixes are those
 * of the session, API, organization, and SCIM tokens of core
 * (packages/core/src/primitives/credentials.ts).
 */
export const SECRET_PATTERNS: readonly { name: string; pattern: RegExp; exempt: boolean }[] = [
  {
    name: "a run of 32 or more base64 or hex characters",
    pattern: /[A-Za-z0-9+/_-]{32,}/,
    exempt: true,
  },
  {
    // The value starts with a character of a key, after an optional quote. A shell
    // substitution such as $(cat <file>) and a pattern such as '^AUTH_SECRET=.' hold no secret.
    name: "a secret variable with a value",
    pattern:
      /\b[A-Z][A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_KEY)[A-Z0-9_]*\s*=\s*["']?[A-Za-z0-9+/_-]/,
    exempt: false,
  },
  {
    name: "a user and a password in a URL",
    pattern: /[a-z][a-z0-9+.-]*:\/\/[^\s/@:]+:[^\s/@]+@/i,
    exempt: false,
  },
  {
    // Review M7 of Task 2: a password in the query of a connection string.
    name: "a secret in the query of a URL",
    pattern: /[?&](?:password|passwd|secret|token|api[_-]?key)=[^&\s]+/i,
    exempt: false,
  },
  { name: "a PEM header", pattern: /-{5}BEGIN [A-Z ]+-{5}/, exempt: false },
  { name: "a token of core", pattern: /\b(?:ts|tk|to|sk)_[A-Za-z0-9_-]{8,}/, exempt: false },
];

/**
 * M3 of the review of Task 2: the flags that may take each placeholder. An
 * empty list is a placeholder that stands in a position, such as `<dir>` in
 * `init <dir>`. A test holds each placeholder of PROMPT_LITERALS to a line here.
 */
export const PLACEHOLDER_FLAGS: Readonly<Record<string, readonly string[]>> = {
  "<dir>": [],
  "<base url>": [],
  // --file of authtempo check takes the SQLite database file (the sqlite prompt of the second wave).
  // --write-env of authtempo secret takes the env file (Task 7 of the tutorials plan).
  "<file>": ["--out", "--file", "--write-env"],
  "<stack>": ["--stack"],
  "<target>": ["--target"],
};

/**
 * R14 (review I2 of Task 2): a name that stands in plain prose, and not in a
 * code span, escapes R1 to R9. So the prose of each line, with its code spans
 * and its https URLs removed, may hold no command of a package manager or of
 * the shell, no other scheme, no host without a scheme, no dotted name, no
 * route, no flag, and no package. Put such a name in a code span. The
 * re-review of Task 2 (M-c) adds the shell words, the git commands that
 * change a tree or a remote, an HTML comment or tag, and a scheme with no
 * slashes, such as `data:`. The 29 texts gave 0 hits on 2026-12-12, and so
 * did the 55 texts of the second wave on the same day. "git"
 * alone stays out ("a file that git ignores"), and so does "source"
 * ("open-source").
 */
export const PROSE_PATTERNS: readonly RegExp[] = [
  /\b(?:rm|cat|eval|exec|chmod|chown|dd|mv|cp|kill|ssh|scp|sh|bash|zsh)\b/i,
  /\bgit\s+(?:push|pull|commit|reset|clean|checkout|rm|config|clone|add|remote|fetch|merge|rebase|stash|tag)\b/i,
  /<!--|-->|<\/?[a-z][a-z0-9-]*[\s>]/i,
  /\b[a-z][a-z0-9+.-]*:[^\s/]/i,
  /\b(?:npx|pnpm|yarn|bunx|curl|wget|sudo)\b|\bnpm\s+(?:install|i|add|exec|x|run)\b|\|\s*(?:sh|bash|zsh)\b/i,
  /[A-Za-z][A-Za-z0-9+.-]*:\/\/|(?:^|[\s(])\/\/[a-z0-9]|\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\//i,
  /\bauthtempo\s+[a-z][a-z0-9_-]*\s+(?:--?[a-z]|<)/,
  /\b[A-Za-z_][\w-]*\.[A-Za-z_][\w-]*/,
  /\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+\//,
  /(?:^|\s)--?[a-z][a-z-]*/,
  /@[a-z0-9-]+\/[a-z*]/,
];

/**
 * R17 (re-review M-e of Task 2): the most bytes of one prompt. The largest
 * text was 6699 bytes (get-started, 2026-12-12), and is 7261 bytes after
 * ruling P11 of the second wave (the same day). An agent fetches the file
 * whole and reads each line as an order, so a text far above the largest one
 * is an injected or a padded text. A real growth past this limit is a prompt
 * that does too much: split it, or raise the limit here with the new count.
 */
export const PROMPT_MAX_BYTES = 12_000;

/** The input of the check. scripts/check.ts gives the real ones; the tests give fixtures. */
export interface PromptsInput {
  rows: readonly PromptRow[];
  /** The text of each row by its id, from the builder, with no final line feed. */
  texts: ReadonlyMap<string, string>;
  /** The files of dist. */
  files: ReadonlySet<string>;
  /** A file of dist, or null when the build lacks it. */
  read: (file: string) => string | null;
  helps: readonly HelpRun[];
  wire: WireLists;
  routes: readonly { method: string; path: string; feature: string }[];
  keys: readonly string[];
  errors: readonly string[];
  /** The released packages: fixed[0] of .changeset/config.json (review M5 of Task 2). */
  packages: readonly string[];
  /** The names of the compared auth products: otherNames() (review M1 of Task 2). */
  products: readonly string[];
}

/**
 * A command span: the program, then the words and flags of the command. Ruling P11 of the
 * prompts: `npx authtempo` and `yarn authtempo` pass each flag to the CLI of the app, as
 * `pnpm exec authtempo` does (proof runs of 2026-12-12 with npm 11.19.1 and yarn 1 and 4).
 */
const COMMAND =
  /^(?:npx -y @authtempo\/cli|pnpm exec authtempo|npx authtempo|yarn authtempo|authtempo)(?=\s|$)/;
/** One token of a command: a placeholder such as `<base url>`, or one word. */
const TOKEN = /<[^>]*>|\S+/g;
const WORD = /^[a-z][a-z0-9-]*$/;
const ROUTE = /^(GET|POST|PUT|PATCH|DELETE) (\/\S*)$/;
const PACKAGE = /^@authtempo\/([a-z0-9-]+)$/;
const SPAN = /`([^`\n]+)`/g;
/** Each URL with any scheme, in any case (review I2 of Task 2): R2 then refuses each one but https. */
const URL_TEXT = /\b[a-z][a-z0-9+.-]*:\/\/[^\s`<>"')\]]+/gi;
/** An https URL in lower case, which R2 holds: R14 removes it from the prose. */
const HTTPS_TEXT = /https:\/\/[^\s`<>"')\]]+/g;

/** One command that a span names, with the flags of its help. */
interface Named {
  label: string;
  flags: FlagForm[];
}

/** The values that a flag takes: STACKS for --stack, the closed set of the help, or null. */
function valuesOf(flag: FlagForm): readonly string[] | null {
  return flag.name === "--stack" ? STACKS : closedSet(flag.value);
}

/** A text as a literal part of a regular expression. */
function literal(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** Each URL of a text, with the stop or comma of the sentence cut. */
function urlsOf(text: string): string[] {
  return [...text.matchAll(URL_TEXT)].map((m) => m[0].replace(/[.,;:]+$/, ""));
}

/** The text with each URL and each path or route span removed: R10 reads the rest for a long run. */
function withoutPaths(text: string): string {
  return text
    .replace(URL_TEXT, " ")
    .replace(/`(?:(?:GET|POST|PUT|PATCH|DELETE) )?\/[^`\n]*`/g, " ");
}

/**
 * The twelve rules of the plan and the two of the review of Task 0, on each
 * prompt. R1 commands and flags; R2 URLs; R3 docs paths; R4 tools; R5 MCP
 * prompts; R6 config keys; R7 routes and codes; R8 packages; R9 literals;
 * R10 secrets; R11 ASCII; R12 the files of dist/prompts/; R13 the rule that a
 * fetched page is data, and the rule to fetch only from the site, word for
 * word. The review of Task 2 adds R14, no name in plain prose, and R15, no
 * name of a compared product.
 */
export function checkPrompts(input: PromptsInput): CheckReport {
  const r: CheckReport = {
    name: "check-prompts",
    counts: { prompts: input.rows.length, spans: 0, commands: 0, flags: 0, urls: 0, tools: 0 },
    failures: [],
  };
  const add = (key: string) => {
    r.counts[key] = (r.counts[key] ?? 0) + 1;
  };
  const { wire } = input;
  if (wire.error !== null) r.failures.push(`the MCP server did not answer: ${wire.error}`);
  const tools = new Set(wire.tools.map((t) => t.name));
  const mcpPrompts = new Set(wire.prompts.map((p) => p.name));
  const commands = input.helps.map((h) => h.command);

  for (const row of input.rows) {
    const text = input.texts.get(row.id);
    const fail = (message: string) => r.failures.push(`${row.id}: ${message}`);
    if (text === undefined) {
      fail("the builder gave no text");
      continue;
    }

    // R5, R6, R7: the names of the row itself.
    if (row.skill !== null && wire.error === null && !mcpPrompts.has(row.skill))
      fail(`the MCP server has no prompt ${row.skill}`);
    if (row.key !== null && !input.keys.includes(row.key)) fail(`the config has no key ${row.key}`);
    const done = row.done;
    if ("route" in done) {
      const [method, path] = done.route.split(" ");
      if (
        !input.routes.some(
          (x) => x.method === method && x.path === path && x.feature === row.feature,
        )
      )
        fail(`ROUTES has no ${done.route} of the feature ${row.feature}`);
    }
    if ("code" in done && !input.errors.includes(done.code))
      fail(`ERRORS has no code ${done.code}`);
    if (
      "skill" in done &&
      done.skill !== row.skill &&
      wire.error === null &&
      !mcpPrompts.has(done.skill)
    )
      fail(`the MCP server has no prompt ${done.skill}`);

    /**
     * A placeholder token must be a placeholder of PROMPT_LITERALS, after a flag
     * that takes it, or in a position (review M3). `flag` is null for a position.
     */
    const placeholder = (token: string, flag: string | null) => {
      if (!Object.hasOwn(PROMPT_LITERALS, token)) {
        fail(`the placeholder ${token} is not in PROMPT_LITERALS`);
        return;
      }
      const owners = PLACEHOLDER_FLAGS[token] ?? [];
      const own = owners.length === 0 ? "a position" : owners.join(" or ");
      if (flag === null ? owners.length > 0 : !owners.includes(flag))
        fail(`the placeholder ${token} belongs to ${own}, not to ${flag ?? "a position"}`);
    };
    /**
     * R1: the flags and values of `tokens`, against the flags of one or more
     * commands. Each token is a flag of the help, the value of that flag, or a
     * placeholder. Each other word fails, such as `|`, `&&`, or `sh` (review I1).
     */
    const flagsOf = (
      tokens: readonly string[],
      named: readonly Named[],
      bare: boolean,
      label: string,
    ) => {
      for (let i = 0; i < tokens.length; i++) {
        const token = tokens[i] ?? "";
        if (token.startsWith("<")) {
          placeholder(token, null);
          continue;
        }
        if (!token.startsWith("-")) {
          fail(`${label}: the word ${token} is no flag, value, or placeholder`);
          return;
        }
        const owner = named.find((n) => n.flags.some((f) => f.name === token || f.short === token));
        const flag = owner?.flags.find((f) => f.name === token || f.short === token);
        if (!owner || !flag) {
          fail(
            bare
              ? `no command of the step has the flag ${token}`
              : `${named[0]?.label} has no flag ${token}`,
          );
          continue;
        }
        add("flags");
        if (flag.value === null) continue;
        const value = tokens[i + 1];
        if (value === undefined || value.startsWith("-")) {
          fail(`${owner.label} ${flag.name} needs a value`);
          continue;
        }
        i += 1;
        const values = valuesOf(flag);
        if (value.startsWith("<")) placeholder(value, flag.name);
        else if (values !== null) {
          if (!values.includes(value))
            fail(`${owner.label} has no value ${value} for ${flag.name}`);
        }
        // An open value is a placeholder, or a number for <n>: never a literal path (re-review M-b).
        else if (flag.value === "<n>") {
          if (!/^\d+$/.test(value))
            fail(`${owner.label} ${flag.name} needs a number, not ${value}`);
        } else fail(`${owner.label} ${flag.name} needs a placeholder, not ${value}`);
      }
    };
    /** R1: a command span. It gives the command and its flags, or null on a failure. */
    const command = (span: string): Named | null => {
      add("commands");
      const tokens = span.slice(COMMAND.exec(span)?.[0].length ?? 0).match(TOKEN) ?? [];
      const words: string[] = [];
      for (const t of tokens) {
        if (!WORD.test(t)) break;
        words.push(t);
      }
      let k = words.length;
      while (k > 0 && !commands.includes(words.slice(0, k).join(" "))) k -= 1;
      const name = words.slice(0, k).join(" ");
      const label = name === "" ? "authtempo" : `authtempo ${name}`;
      const next = words[k];
      if (
        next !== undefined &&
        commands.some((c) => c !== "" && (name === "" || c.startsWith(`${name} `)))
      ) {
        fail(`${label} has no command ${next}`);
        return null;
      }
      const run = input.helps.find((h) => h.command === name);
      if (!run) {
        fail(`${label} has no help run`);
        return null;
      }
      if (run.error !== null) {
        fail(`${label} --help failed: ${run.error}`);
        return null;
      }
      const named = { label, flags: parseHelp(run.output).flags };
      flagsOf(tokens.slice(k), [named], false, label);
      return named;
    };

    const lines = text.split("\n");
    for (const [i, line] of lines.entries()) {
      const spans = [...line.matchAll(SPAN)].map((m) => m[1] ?? "");
      // The commands of this step first, so a bare flag or value of the step finds its command.
      const step: Named[] = [];
      for (const span of spans)
        if (COMMAND.test(span)) {
          const named = command(span);
          if (named) step.push(named);
        }
      const values = new Set(step.flatMap((n) => n.flags.flatMap((f) => valuesOf(f) ?? [])));
      for (const span of spans) {
        add("spans");
        if (COMMAND.test(span) || Object.hasOwn(PROMPT_LITERALS, span)) continue;
        if (span.startsWith("-")) {
          // A bare flag belongs to a command of its own line, with no fallback (review M2).
          flagsOf(span.match(TOKEN) ?? [], step, true, "the flag span");
          continue;
        }
        if (span.startsWith("/")) {
          // R3: a docs path names a built page.
          if (!span.endsWith("/") || !input.files.has(`${span.slice(1)}index.html`))
            fail(`the path ${span} names no page of the build`);
          continue;
        }
        const route = ROUTE.exec(span);
        if (route) {
          // R7: the route of the row is held with its feature above, so it fails once.
          const isDone = "route" in done && done.route === span;
          if (!isDone && !input.routes.some((x) => x.method === route[1] && x.path === route[2]))
            fail(`ROUTES has no ${span}`);
          continue;
        }
        if (tools.has(span)) {
          add("tools");
          // R4: step 1 of the getting-started prompt works before the install, with the remote
          // server. A feature or check prompt says "the authtempo MCP server", which a reader may
          // run remote (review M4). A migrate prompt names the local tools migrate.plan and migrate.run.
          const remote =
            (row.kind === "start" && line.startsWith("1. ")) ||
            row.kind === "feature" ||
            row.kind === "check";
          if (remote && !wire.remote.tools.includes(span))
            fail(`the remote server has no tool ${span}`);
          continue;
        }
        if (mcpPrompts.has(span) || span === row.skill) continue;
        if (input.keys.includes(span) || span === row.key) continue;
        // R7: the code of the row is held above, so it fails once.
        if (input.errors.includes(span) || ("code" in done && done.code === span)) continue;
        if (values.has(span)) continue;
        const pkg = PACKAGE.exec(span);
        if (pkg) {
          if (!input.packages.includes(span)) fail(`the package ${span} is not released`);
          continue;
        }
        // R6: a dotted name under a key of the config is a key that the config lacks.
        if (span.includes(".") && input.keys.includes(span.split(".")[0] ?? "")) {
          fail(`the config has no key ${span}`);
          continue;
        }
        fail(`the span ${span} has no known kind`);
      }

      // R16 (re-review M-a): a span that a line break cuts is prose, and it hides a command.
      if (((line.match(/`/g) ?? []).length & 1) === 1)
        fail(`line ${i + 1} has an unclosed code span`);

      // R14: no name in plain prose. One failure for each line, with each match in line order
      // and the cure (re-review M-f).
      const prose = line.replace(SPAN, " ").replace(HTTPS_TEXT, " ");
      const found = new Map<number, string>();
      for (const pattern of PROSE_PATTERNS)
        for (const m of prose.matchAll(new RegExp(pattern.source, `${pattern.flags}g`))) {
          const at = m.index + (m[0].length - m[0].trimStart().length);
          if (![...found.keys()].some((k) => k <= at && at < k + (found.get(k)?.length ?? 0)))
            found.set(at, m[0].trim());
        }
      if (found.size > 0) {
        const names = [...found].sort((a, b) => a[0] - b[0]).map(([, t]) => `"${t}"`);
        fail(
          `line ${i + 1} names ${names.join(", ")} outside a code span: put it in a code span, or remove it`,
        );
      }

      // R11: ASCII from 0x20 to 0x7E; the line feed splits the lines.
      for (const ch of line) {
        const code = ch.codePointAt(0) ?? 0;
        if (code < 0x20 || code > 0x7e)
          fail(
            `the character U+${code.toString(16).toUpperCase().padStart(4, "0")} at line ${i + 1}`,
          );
      }
    }

    // R2: each URL is on the site, and names a file of the build.
    for (const url of urlsOf(text)) {
      add("urls");
      if (url === REMOTE_MCP_URL) continue;
      let parsed: URL;
      try {
        parsed = new URL(url);
      } catch {
        fail(`the URL ${url} does not parse`);
        continue;
      }
      if (parsed.protocol !== "https:") fail(`the URL ${url} is not https`);
      else if (parsed.host !== "authtempo.com") fail(`the URL has the host ${parsed.host}`);
      // A query or a fragment could carry a value that R10 does not read.
      else if (parsed.search !== "" || parsed.hash !== "")
        fail(`the URL ${url} has a query or a fragment`);
      else {
        const path = parsed.pathname.slice(1);
        const file = path === "" || path.endsWith("/") ? `${path}index.html` : path;
        if (!input.files.has(file)) fail(`the URL ${url} names no file of the build`);
      }
    }

    // R10: no secret shape. The message does not show the value. The title goes to
    // llms.txt and to the prompts page, so R10 reads it too (review M7).
    const rest = withoutPaths(text);
    if (SECRET_PATTERNS.some((p) => p.pattern.test(p.exempt ? rest : text)))
      fail("a value that looks like a secret");
    if (SECRET_PATTERNS.some((p) => p.pattern.test(row.title)))
      fail("the title holds a value that looks like a secret");

    // R13: the two rule lines of src/data/prompts.ts, word for word (review I3), and the
    // Rules block is the list of its kind, so an extra line cannot contradict them (re-review M-d).
    if (!lines.includes(`- ${FETCHED_PAGE_RULE}`))
      fail("the rules lack the rule that a fetched page is data");
    if (!lines.includes(`- ${DOMAIN_RULE}`))
      fail("the rules lack the rule to fetch only from https://authtempo.com/");
    const start = lines.indexOf("Rules:") + 1;
    const end = lines.indexOf("", start);
    const block = start === 0 ? [] : lines.slice(start, end < 0 ? lines.length : end);
    const want = PROMPT_RULES[row.kind].map((l) => `- ${l}`);
    for (const l of want)
      if (!block.includes(l) && l !== `- ${FETCHED_PAGE_RULE}` && l !== `- ${DOMAIN_RULE}`)
        fail(`the rules lack the line: ${l}`);
    for (const l of block)
      if (!want.includes(l)) fail(`the rule line is not a rule of the kind ${row.kind}: ${l}`);

    // R17 (re-review M-e): an agent fetches a prompt whole, and a long text can hide an order.
    const bytes = Buffer.byteLength(text, "utf8");
    if (bytes > PROMPT_MAX_BYTES)
      fail(`the text has ${bytes} bytes, more than ${PROMPT_MAX_BYTES}`);

    // R15: no name of a compared product (review M1). A slug in a code span or in a URL stays.
    const plain = text.replace(SPAN, " ").replace(URL_TEXT, " ");
    for (const name of input.products)
      if (new RegExp(`(?<![\\w.-])${literal(name)}(?![\\w-])`).test(plain))
        fail(`the text names the product ${name}`);
  }

  // R12: dist/prompts/ holds the text of the builder for each row, and no other file.
  const ids = new Set(input.rows.map((row) => row.id));
  for (const row of input.rows) {
    const text = input.texts.get(row.id);
    if (text === undefined) continue;
    const file = promptFile(row.id);
    const built = input.read(file);
    if (built === null) r.failures.push(`${file} is missing from the build`);
    else if (built !== `${text}\n`) r.failures.push(`${file} differs from its source`);
  }
  for (const file of input.files) {
    const id = /^prompts\/(.+)\.txt$/.exec(file)?.[1];
    if (file.startsWith("prompts/") && (id === undefined || !ids.has(id)))
      r.failures.push(`${file} is a file of the build, and no row names it`);
  }
  return requireCounts(r, ["prompts", "spans", "commands", "flags", "urls", "tools"]);
}

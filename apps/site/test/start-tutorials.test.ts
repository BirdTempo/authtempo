// The start tutorials of plan 2026-12-12-tutorials-from-init (Task 1: workers-d1 and
// mcp-server). Each page starts from `authtempo init`, does the steps that init prints, fills
// the secret before the start, and ends with one sign-in on the reader's machine. The rows run
// the real checks on the real pages, with the real pending lists. Each result claim of a page
// is held to its source: the stack data of the CLI, the README that init writes, the example
// app, core, or verify (fix round 1, review M9). Each row names its own page (review M10).
import { readFileSync } from "node:fs";
import {
  LOCAL_MAIL_LINE,
  SESSION_COOKIE,
  SIGN_IN_EMAIL,
  STACK_INFO,
  type Stack,
} from "@authtempo/cli/stacks";
import { describe, expect, it } from "vitest";
import { nextSteps } from "../../../packages/cli/dist/templates.js";
import { checkInitPages, INIT_PENDING, type InitPagesInput } from "../scripts/check-init-pages.ts";
import { checkNpmOnly } from "../scripts/check-npm-only.ts";
import { loadCliBuild, realInitPagesInput } from "../scripts/lib/init-input.ts";
import { docsPages } from "../scripts/lib/load.ts";
import type { Page } from "../scripts/lib/markdown.ts";
import { tableRows } from "../scripts/lib/md-table.ts";
import { REPO } from "../scripts/lib/paths.ts";
import {
  initCommand,
  NPM_ONLY_ALLOW,
  NPM_ONLY_PENDING,
  NPM_ONLY_RULES,
} from "../src/data/npm-only.ts";

type Templates = InitPagesInput["templates"];

// The templates of the built CLI. The site test builds the CLI first (a dev dependency).
const REAL = JSON.parse(
  readFileSync(`${REPO}packages/cli/dist/templates.json`, "utf8"),
) as Templates;

const repoFile = (path: string) => readFileSync(`${REPO}${path}`, "utf8");

/** The stacks of Task 1, and the count of files that init writes for each one. */
const D1: readonly [Stack, number][] = [
  ["workers-d1", 18],
  ["mcp-server", 16],
];
const STACKS_OF_TASK = D1.map(([s]) => s);

const pathOf = (stack: Stack) => `docs/start/${STACK_INFO[stack].page}.mdx`;

function pageOf(stack: Stack): Page {
  const page = docsPages().find((p) => p.path === pathOf(stack));
  if (!page) throw new Error(`no page ${pathOf(stack)}`);
  return page;
}

/** A file that init writes for the stack, by its path in the scaffold. */
function scaffoldFile(stack: Stack, path: string): string {
  const file = REAL[stack].find((f) => f.path === path);
  if (!file) throw new Error(`init --stack ${stack} writes no ${path}`);
  return file.text;
}

/** The section `## Steps`, up to the next `## ` heading. */
function stepsOf(source: string): string {
  const lines = source.split("\n");
  const at = lines.findIndex((l) => l.trim() === "## Steps");
  if (at < 0) return "";
  const end = lines.findIndex((l, i) => i > at && /^## /.test(l));
  return lines.slice(at + 1, end < 0 ? lines.length : end).join("\n");
}

/** The first place of `text` in a section as a code span or a whole fence line, or -1. */
function placeOf(section: string, text: string): number {
  const span = section.indexOf(`\`${text}\``);
  const line = section.split("\n").findIndex((l) => l.trim() === text);
  const offset =
    line < 0
      ? -1
      : section
          .split("\n")
          .slice(0, line)
          .reduce((n, l) => n + l.length + 1, 0);
  const found = [span, offset].filter((n) => n >= 0);
  return found.length === 0 ? -1 : Math.min(...found);
}

/** The text of step `n` of the section Steps: its line, and each line up to the next step. */
function stepText(section: string, n: number): string {
  const lines = section.split("\n");
  const at = lines.findIndex((l) => l.startsWith(`${n}. `));
  if (at < 0) return "";
  const end = lines.findIndex((l, i) => i > at && /^\d+\. /.test(l));
  return lines.slice(at, end < 0 ? lines.length : end).join("\n");
}

/** The commands of the local sign-in, as the README of the scaffold gives them. */
function signIn(stack: Stack) {
  const { origin, whoami } = STACK_INFO[stack];
  return {
    request: STACK_INFO[stack].signIn,
    verify: `curl -i -X POST ${origin}/auth/magic-link/verify -H 'content-type: application/json' -d '{"token":"<token>"}'`,
    read: `curl -i ${origin}${whoami} -H 'cookie: ${SESSION_COOKIE}=<value>'`,
  };
}

const mailSource = (stack: Stack) =>
  repoFile(`examples/${STACK_INFO[stack].example}/${STACK_INFO[stack].mailFile}`);

describe.each(STACKS_OF_TASK)("the tutorial of %s", (stack) => {
  const page = () => pageOf(stack);
  const steps = () => stepsOf(page().source);
  const mineOnly = (failures: readonly string[]) =>
    failures.filter((f) => f.startsWith(pathOf(stack)));

  it("case 1: passes each rule of check-init-pages", async () => {
    const build = await loadCliBuild();
    expect(build).not.toBeNull();
    if (build === null) return;
    // The real input and the real pending list, as the site run gives them.
    expect(INIT_PENDING).not.toContain(stack);
    const r = checkInitPages(realInitPagesInput(docsPages(), INIT_PENDING, build));
    expect(mineOnly(r.failures)).toEqual([]);
  });

  it("case 1: the first sh fence of Steps is the init command", () => {
    const fence = /```sh\n([^\n]*)\n/.exec(steps())?.[1];
    expect(fence).toBe(initCommand(stack));
    expect(fence).toBe(`npx -y @authtempo/cli init my-app --stack ${stack}`);
  });

  it("case 2: needs no clone", () => {
    const one = checkNpmOnly({ pages: [page()], rules: NPM_ONLY_RULES, allow: [], pending: [] });
    expect(one.failures).toEqual([]);
    expect(one.counts.hits).toBe(0);
    // The real lists: the page is not pending, and it has no failure in the whole run.
    expect(NPM_ONLY_PENDING.map((p) => p.page)).not.toContain(pathOf(stack));
    const real = checkNpmOnly({
      pages: docsPages(),
      rules: NPM_ONLY_RULES,
      allow: NPM_ONLY_ALLOW,
      pending: NPM_ONLY_PENDING,
    });
    expect(mineOnly(real.failures)).toEqual([]);
  });

  it("case 3: fills the secret before the start, with the printed step", () => {
    const secret = nextSteps(stack, true).find((s) => s.startsWith("pnpm exec authtempo secret "));
    expect(secret).toBe("pnpm exec authtempo secret --write-env .dev.vars");
    const at = placeOf(steps(), secret ?? "");
    expect(at).toBeGreaterThanOrEqual(0);
    expect(at).toBeLessThan(placeOf(steps(), "pnpm dev"));
    expect(page().source).not.toMatch(/openssl/i);
    // The page never tells the reader to show or paste the value.
    expect(page().source).not.toMatch(/--out\b|secret\.txt|paste/i);
    expect(page().source).toContain("](/docs/reference/cli/secret/#the-env-file)");
    // The claim about the copy, held to the file that init writes.
    const example = scaffoldFile(stack, ".dev.vars.example").split("\n");
    expect(example).toContain("AUTH_SECRET=");
    expect(example).toContain(`BASE_URL=${STACK_INFO[stack].origin}`);
    expect(steps()).toContain(
      `The copy has an empty \`AUTH_SECRET\` line and \`BASE_URL=${STACK_INFO[stack].origin}\`.`,
    );
  });

  it("case 3: names both cases of git init, with the line that init prints", () => {
    expect(placeOf(steps(), "git init")).toBeGreaterThanOrEqual(0);
    const line = "No git init: the app is inside the git repository at";
    expect(repoFile("packages/cli/src/commands/init.ts")).toContain(`say(\`${line} \${`);
    expect(steps()).toContain(`\`${line} <top folder>.\` after the steps`);
  });

  it("starts on the origin of the stack, and gives the port note of the README in that step", () => {
    const { origin } = STACK_INFO[stack];
    expect(steps()).toContain(`It runs in the foreground on \`${origin}\`.`);
    const note = "run `pnpm dev --port <port>`, set `BASE_URL` of `.dev.vars` to that port";
    expect(scaffoldFile(stack, "README.md")).toContain(note);
    // The note is in the step of the start, before the check (review M2).
    const at = steps().indexOf(note);
    expect(at).toBeGreaterThan(placeOf(steps(), "pnpm dev"));
    expect(at).toBeLessThan(placeOf(steps(), STACK_INFO[stack].check));
  });

  it("sends the printed check after the start, and states its answer", () => {
    expect(placeOf(steps(), STACK_INFO[stack].check)).toBeGreaterThan(placeOf(steps(), "pnpm dev"));
    // Core answers the health route with this body; the release smoke needs 200 there.
    expect(repoFile("packages/core/src/http/health.ts")).toContain('json({ status: "ok" })');
    expect(repoFile("release/smoke/smoke.mjs")).toContain(`answered \${health}, not 200`);
    expect(steps()).toContain('The Worker answers `200` with the body `{"status":"ok"}`.');
  });

  it("I1: signs a person in on this machine, in the order of init and the README", () => {
    const s = steps();
    const cmd = signIn(stack);
    const readme = scaffoldFile(stack, "README.md");
    // One source: the request is the line that init prints; the other two are in the README.
    expect(readme).toContain(`Run \`${cmd.request}\`. It answers 200 with \`{"sent":true}\`.`);
    expect(readme).toContain(`Run \`${cmd.verify}\`. It answers 200 with a \`set-cookie\` line.`);
    expect(readme).toContain(`Run \`${cmd.read}\``);
    expect(readme).toContain(`find the line that starts with \`${LOCAL_MAIL_LINE}\``);
    const order = [
      placeOf(s, STACK_INFO[stack].check),
      placeOf(s, cmd.request),
      placeOf(s, LOCAL_MAIL_LINE),
      placeOf(s, cmd.verify),
      placeOf(s, cmd.read),
    ];
    for (const at of order) expect(at).toBeGreaterThanOrEqual(0);
    expect([...order].sort((a, b) => a - b)).toEqual(order);
    // The answers that the page states.
    expect(s).toContain('The Worker answers `200` with `{"sent":true}`.');
    expect(s).toContain(
      `The Worker answers \`200\` with a \`set-cookie\` line for \`${SESSION_COOKIE}\`.`,
    );
    expect(cmd.request).toContain(`"email":"${SIGN_IN_EMAIL}"`);
  });

  it("I1: warns of the log file and the 15 minutes, and names the mail file", () => {
    const caution =
      /:::caution\n(Warning: `wrangler dev` also writes the mail line[^\n]*)\n:::/.exec(
        page().source,
      )?.[1] ?? "";
    const readme = scaffoldFile(stack, "README.md");
    // The log file and the life of a link, as the README of init says them.
    expect(readme).toContain("a log file in the `logs` folder of its config folder");
    expect(caution).toContain("a log file in the `logs` folder of its config folder");
    expect(readme).toContain("A link works once and for 15 minutes");
    expect(caution).toContain("it works once and for 15 minutes.");
    expect(caution).toContain(`\`mailFor\` of \`${STACK_INFO[stack].mailFile}\``);
    expect(mailSource(stack)).toContain(
      "export function mailFor(baseURL: string, servedLocally: boolean): MailPort",
    );
    // After the sign-in, before the deploy.
    expect(steps().indexOf(caution)).toBeGreaterThan(placeOf(steps(), signIn(stack).read));
  });

  it("I1: states both conditions of the transport, and the route case, as the README does", () => {
    const s = steps();
    const readme = scaffoldFile(stack, "README.md");
    for (const text of [
      "the request comes to a local host",
      "A deployed Worker gets the host that Cloudflare routed",
      "pnpm dev --local-upstream localhost:8787",
    ]) {
      expect(readme, text).toContain(text);
      expect(s, text).toContain(text);
    }
    expect(s).toContain(
      "`mailFor` writes a mail to the terminal only on this machine. Two conditions must hold: `BASE_URL` is local, and the request comes to a local host.",
    );
  });

  it("runs the tests after the copy and the migration, before the start", () => {
    const s = steps();
    const test = placeOf(s, "pnpm test");
    expect(test).toBeGreaterThan(placeOf(s, "pnpm exec authtempo migrate --target d1"));
    expect(test).toBeLessThan(placeOf(s, "pnpm dev"));
  });

  it("I2: says before the deploy what a BASE_URL that is not local does", () => {
    const s = steps();
    const src = mailSource(stack);
    // The fixed line and the error name of the example app.
    expect(src).toContain('"my-app: no mail transport: replace the body of send');
    expect(src).toContain('this.name = "NoMailTransportError";');
    expect(src).toContain("mailFor(env.BASE_URL, servedLocally)");
    const start = s.indexOf("`mailFor` writes a mail to the terminal only");
    expect(start).toBeGreaterThanOrEqual(0);
    const part = s.slice(start);
    expect(part).toContain(
      "With a `BASE_URL` or a host that is not local, a sign-in request answers `500`.",
    );
    expect(part).toContain("a line that starts with `my-app: no mail transport:`");
    expect(part).toContain("`NoMailTransportError`");
    expect(part).toContain("[Deploy](/docs/operations/deploy/)");
    // The part comes before the first deploy command, and the provider step replaces mailFor.
    expect(start).toBeLessThan(s.indexOf("pnpm exec wrangler"));
    expect(s).toContain(
      "Replace `mailFor(env.BASE_URL, servedLocally)` with `providerMail(env.MAIL_API_URL, env.MAIL_API_KEY)`.",
    );
  });

  it("I2: shows the provider call as an example of the site, not as a file of init", () => {
    expect(page().source).toContain(
      'import mail from "../../../../../samples/start/mail-provider.ts?raw";',
    );
    expect(page().source).toContain(
      '<Code code={mail} lang="ts" title="Example: a call to the HTTP API of your mail provider" />',
    );
    expect(repoFile("apps/site/samples/start/mail-provider.ts")).toContain(
      "export function providerMail(apiUrl: string, apiKey: string): MailPort",
    );
  });

  it("case 4: the file table has one row for each file of init", () => {
    const n = D1.find(([s]) => s === stack)?.[1];
    const rows = tableRows(page().source, "File") ?? [];
    expect(rows).toHaveLength(n ?? -1);
    expect(REAL[stack]).toHaveLength(n ?? -1);
    expect(rows.map((r) => (r[0] ?? "").replaceAll("`", "")).sort()).toEqual(
      REAL[stack].map((f) => f.path).sort(),
    );
  });

  it("points each note to the step that it names", () => {
    const s = steps();
    expect(s).toMatch(/^\d+\. This step is not in the list of `init`\./m);
    const part = /Steps (\d+) to (\d+) are the part "Sign in on this machine"/.exec(s);
    expect(stepText(s, Number(part?.[1]))).toContain(signIn(stack).request);
    expect(stepText(s, Number(part?.[2]))).toContain(signIn(stack).read);
    const mailStep = /in place of `mailFor` of `[^`]+`, as step (\d+) tells/.exec(s)?.[1];
    expect(stepText(s, Number(mailStep))).toContain("providerMail(");
  });
});

describe("the claims of one page", () => {
  it("workers-d1: /me answers 401 with no session, and the email with one", () => {
    const s = stepsOf(pageOf("workers-d1").source);
    const src = repoFile("examples/worker-d1/src/index.ts");
    expect(src).toContain('Response.json({ error: "unauthorized" }, { status: 401 })');
    expect(src).toContain("Response.json({ email: s.user.email })");
    expect(s).toContain(
      'A request to `/me` with no session answers `401` with `{"error":"unauthorized"}`.',
    );
    expect(s).toContain(`The Worker answers \`200\` with \`{"email":"${SIGN_IN_EMAIL}"}\`.`);
  });

  it("workers-d1: an empty AUTH_SECRET gives the ConfigError of core", () => {
    const config = repoFile("packages/core/src/config.ts");
    expect(config).toContain("const SECRET_MIN_LENGTH = 32;");
    expect(config).toContain(`must be at least \${SECRET_MIN_LENGTH} characters`);
    expect(stepsOf(pageOf("workers-d1").source)).toContain(
      "each request answers `500` with `ConfigError: secret must be at least 32 characters`.",
    );
  });

  it("workers-d1: the deploy pipe stores the secret under the name that the Worker reads", () => {
    const s = stepsOf(pageOf("workers-d1").source);
    expect(repoFile("examples/worker-d1/src/index.ts")).toMatch(/^\s+AUTH_SECRET: string;$/m);
    expect(scaffoldFile("workers-d1", ".dev.vars.example").split("\n")).toContain("AUTH_SECRET=");
    expect(s).toContain("pnpm exec authtempo secret | pnpm exec wrangler secret put AUTH_SECRET");
    // The caution of a new secret comes before the step that stores it (review M5).
    expect(s.indexOf("Warning: a new `AUTH_SECRET`")).toBeLessThan(
      s.indexOf("pnpm exec authtempo secret | pnpm exec wrangler"),
    );
  });

  it("mcp-server: the MCP route answers 401 with the header of verify and the scope", () => {
    const { origin } = STACK_INFO["mcp-server"];
    const s = stepsOf(pageOf("mcp-server").source);
    const unauthorized = repoFile("packages/verify/src/unauthorized.ts");
    expect(unauthorized).toContain(`/.well-known/oauth-protected-resource\${path}`);
    expect(unauthorized).toContain(`\`resource_metadata="\${metadataOf(input.resource)}"\``);
    expect(repoFile("examples/mcp-server/src/auth.ts")).toContain('"mcp:tools"');
    expect(s).toContain('The Worker answers `401` with the body `{"error":"unauthorized"}`');
    expect(s).toContain(
      `WWW-Authenticate: Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource/mcp", scope="mcp:tools"`,
    );
  });

  it("mcp-server: the session read answers the person", () => {
    const s = stepsOf(pageOf("mcp-server").source);
    expect(STACK_INFO["mcp-server"].whoami).toBe("/auth/session");
    expect(s).toContain(`Its \`user\` holds \`"email":"${SIGN_IN_EMAIL}"\`.`);
  });

  it("mcp-server: the deploy steps that it names are those of workers-d1", () => {
    const s = stepsOf(pageOf("mcp-server").source);
    const d1 = stepsOf(pageOf("workers-d1").source);
    const named = /as in steps ([\d, and]+) of \[Workers on D1\]/.exec(s)?.[1] ?? "";
    const numbers = named.split(/,\s*(?:and\s+)?|\s+and\s+/).map(Number);
    expect(numbers).toEqual([16, 17, 18, 21, 22]);
    const texts = [
      "wrangler d1 create my-app",
      "database_id",
      "migrations apply my-app --remote",
      "wrangler secret put AUTH_SECRET",
      "wrangler deploy",
    ];
    numbers.forEach((n, i) => {
      expect(stepText(d1, n)).toContain(texts[i]);
    });
  });
});

import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  LOCAL_MAIL_LINE,
  SESSION_COOKIE,
  SIGN_IN_EMAIL,
  STACK_INFO,
  type Stack,
} from "@authtempo/cli/stacks";
import { createAuth, createMemoryAdapter } from "@authtempo/core";
import { describe, expect, it } from "vitest";
import { nextSteps, POSTGRES_WARNINGS } from "../../../packages/cli/dist/templates.js";
import { checkInitPages, INIT_PAGES, INIT_PENDING } from "../scripts/check-init-pages.ts";
import { checkNpmOnly } from "../scripts/check-npm-only.ts";
import { loadCliBuild, realInitPagesInput } from "../scripts/lib/init-input.ts";
import { docsPages } from "../scripts/lib/load.ts";
import { tableRows } from "../scripts/lib/md-table.ts";
import { REPO } from "../scripts/lib/paths.ts";
import {
  initCommand,
  LOCAL_POSTGRES_RUN,
  LOCAL_POSTGRES_URL,
  NPM_ONLY_ALLOW,
  NPM_ONLY_PENDING,
  NPM_ONLY_RULES,
  TEST_URL_NAME,
} from "../src/data/npm-only.ts";

// The Postgres tutorials (plan 2026-12-12-tutorials-from-init, Task 2): each
// one starts from `authtempo init`, and its section Steps holds the steps that
// the built CLI prints, in their order. The steps that a page adds have their
// own sections after Steps. Each result that a page claims is held here to
// the code or the file that makes it, so a changed claim fails a row.

/** The stacks of this task. */
const MINE: readonly Stack[] = ["workers-postgres", "node", "bun"];

/** The start command of each stack: the last step that init prints. */
const START: Readonly<Record<string, string>> = {
  "workers-postgres": "pnpm dev",
  node: "node --env-file=.env src/main.ts",
  bun: "pnpm exec bun --env-file=.env src/main.ts",
};

/** The secret step of each stack: it writes AUTH_SECRET into the copy of the example file. */
const SECRET: Readonly<Record<string, string>> = {
  "workers-postgres": "pnpm exec authtempo secret --write-env .dev.vars",
  node: "pnpm exec authtempo secret --write-env .env",
  bun: "pnpm exec authtempo secret --write-env .env",
};

/** The files that init writes, read from the build of 2026-12-13. */
const FILES: Readonly<Record<string, number>> = { "workers-postgres": 17, node: 12, bun: 12 };

const TEMPLATES = JSON.parse(
  readFileSync(`${REPO}packages/cli/dist/templates.json`, "utf8"),
) as Record<Stack, { path: string; text: string }[]>;

const repoFile = (path: string) => readFileSync(`${REPO}${path}`, "utf8");

/**
 * The default magic link mail of core for an app on `origin`, on one line, with the token as
 * `<token>`: the text that the local mail transport of a scaffold writes. A run of the export
 * createAuth with a memory adapter gives it, so no row reads the source of core.
 */
async function defaultMail(origin: string): Promise<string> {
  const sent: string[] = [];
  const auth = createAuth({
    baseURL: origin,
    // A secret of 32 characters, made at run time: no key-like text in the file.
    secret: "0123456789abcdef".repeat(2),
    trustedOrigins: [origin],
    storage: createMemoryAdapter(),
    mail: { send: async (m) => void sent.push(m.text) },
  });
  await auth.handle(
    new Request(`${origin}/auth/magic-link/request`, {
      method: "POST",
      headers: { "content-type": "application/json", origin },
      body: JSON.stringify({ email: SIGN_IN_EMAIL }),
    }),
  );
  return (sent[0] ?? "").replace(/token=[^\s]+/, "token=<token>").replace(/\s*\n+\s*/g, " ");
}

/**
 * The stderr line of `authtempo secret --write-env <copy>` of the built CLI in a new git work
 * tree that ignores the copy and its temp file, with the folder as /path/to/my-app.
 */
function wroteLine(copy: string): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "authtempo-site-wrote-")));
  const home = realpathSync(mkdtempSync(join(tmpdir(), "authtempo-site-home-")));
  try {
    const env = { ...process.env, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1" };
    spawnSync("git", ["init", "-q"], { cwd: dir, env });
    writeFileSync(join(dir, ".gitignore"), `${copy}\n${copy}.authtempo-tmp\n`);
    const r = spawnSync(
      process.execPath,
      [`${REPO}packages/cli/dist/bin/authtempo.js`, "secret", "--write-env", copy],
      { cwd: dir, encoding: "utf8", env: { ...env, HOME: home } },
    );
    if (r.status !== 0) throw new Error(`secret --write-env exited ${r.status}: ${r.stderr}`);
    return (r.stderr.trim().split("\n").at(-1) ?? "").replace(dir, "/path/to/my-app");
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(home, { recursive: true, force: true });
  }
}

/** The text of a file that init writes for a stack. */
const templateText = (stack: Stack, path: string) =>
  TEMPLATES[stack].find((f) => f.path === path)?.text ?? "";

const pageOf = (stack: Stack) => {
  const page = docsPages().find((p) => p.path === INIT_PAGES[stack]);
  if (page === undefined) throw new Error(`${INIT_PAGES[stack]} is not a page`);
  return page;
};

/** The text of a section, from its `## ` heading to the next one. */
function section(source: string, heading: string): string {
  const lines = source.split("\n");
  const at = lines.findIndex((l) => l.trim() === heading);
  if (at < 0) return "";
  const end = lines.findIndex((l, i) => i > at && /^## /.test(l));
  return lines.slice(at + 1, end < 0 ? lines.length : end).join("\n");
}

/** Each line of each fence of a language, trimmed, in order. */
function fenceLines(text: string, lang = "sh"): string[] {
  const out: string[] = [];
  let open: string | null = null;
  for (const line of text.split("\n")) {
    const fence = /^\s*```(\S*)/.exec(line);
    if (fence) open = open === null ? (fence[1] ?? "") : null;
    else if (open === lang && line.trim() !== "") out.push(line.trim());
  }
  return out;
}

/** The index of the first command of `steps` that holds `text`, or -1. */
const firstLineWith = (lines: readonly string[], text: string) =>
  lines.findIndex((l) => l.includes(text));

/** The line of a heading on a page, or -1. */
const headingAt = (source: string, heading: string) =>
  source.split("\n").findIndex((l) => l.trim() === heading);

/** The commands of the part "Sign in on this machine" of the README that init writes. */
function readmeSignIn(stack: Stack): string[] {
  const part = section(templateText(stack, "README.md"), "## Sign in on this machine");
  return [...part.matchAll(/^\d+\. Run `([^`]+)`/gm)].map((m) => m[1] ?? "");
}

describe("the Postgres tutorials", () => {
  // Review M10: each row reads the failures of its own page, so a failure names the right page.
  it.each(MINE)(
    "case 1: %s starts with init, and passes each rule of check-init-pages",
    async (stack) => {
      const build = await loadCliBuild();
      expect(build).not.toBeNull();
      if (build === null) return;
      expect(INIT_PENDING).not.toContain(stack);
      const r = checkInitPages(realInitPagesInput(docsPages(), INIT_PENDING, build));
      const mine = r.failures.filter(
        (f) => f.startsWith(`${INIT_PAGES[stack]}:`) || f.startsWith(`${stack}:`),
      );
      expect(mine).toEqual([]);
      expect(fenceLines(section(pageOf(stack).source, "## Steps"))[0]).toBe(initCommand(stack));
    },
  );

  it("case 1: bun starts with its own init command", () => {
    expect(fenceLines(section(pageOf("bun").source, "## Steps"))[0]).toBe(
      "npx -y @authtempo/cli init my-app --stack bun",
    );
  });

  it("case 2: need no clone", () => {
    const pages = MINE.map(pageOf);
    // No allow entry: each entry names a page outside these three, and the three need none.
    const r = checkNpmOnly({ pages, rules: NPM_ONLY_RULES, allow: [], pending: [] });
    expect(r.failures).toEqual([]);
    expect(r.counts.hits).toBe(0);
    // The real lists: no page of the three is pending, and the whole tree passes.
    const pendingPages = NPM_ONLY_PENDING.map((p) => p.page);
    for (const page of pages) expect(pendingPages).not.toContain(page.path);
    expect(
      checkNpmOnly({
        pages: docsPages(),
        rules: NPM_ONLY_RULES,
        allow: NPM_ONLY_ALLOW,
        pending: NPM_ONLY_PENDING,
      }).failures,
    ).toEqual([]);
    for (const page of pages) {
      expect(page.source).not.toMatch(/docker compose/i);
      expect(page.source).not.toMatch(/root of the repo/i);
    }
  });

  it.each(MINE)(
    "case 3: %s starts the local Postgres before the first step that needs it",
    (stack) => {
      const steps = fenceLines(section(pageOf(stack).source, "## Steps"));
      // One source: the command and the address come from the shared names, which equal the CLI.
      const run = steps.indexOf(LOCAL_POSTGRES_RUN);
      expect(run).toBeGreaterThan(0);
      for (const text of ["DATABASE_URL", TEST_URL_NAME, "pnpm install", START[stack] ?? "?"]) {
        const at = firstLineWith(steps, text);
        if (at >= 0) expect(at, text).toBeGreaterThan(run);
      }
      expect(firstLineWith(steps, START[stack] ?? "?")).toBeGreaterThan(run);
    },
  );

  it.each(MINE)(
    "case 3: %s gives the warnings of init and the removal of the container",
    (stack) => {
      const source = pageOf(stack).source;
      const removal = POSTGRES_WARNINGS.at(-1) ?? "";
      for (const line of POSTGRES_WARNINGS.slice(0, -1)) expect(source).toContain(line);
      const command = removal.slice(removal.indexOf("docker rm"));
      expect(command).toBe("docker rm -f -v my-app-postgres");
      expect(source).toContain(`\`${command}\``);
    },
  );

  it("case 3: gives the local address in the shared form", () => {
    const steps = fenceLines(section(pageOf("workers-postgres").source, "## Steps"));
    expect(steps).toContain(`export DATABASE_URL='${LOCAL_POSTGRES_URL}'`);
    for (const stack of MINE)
      expect(pageOf(stack).source).toContain(`${TEST_URL_NAME}='${LOCAL_POSTGRES_URL}' pnpm test`);
  });

  it.each(MINE)("case 4: %s fills AUTH_SECRET before the start", (stack) => {
    const source = pageOf(stack).source;
    const steps = fenceLines(section(source, "## Steps"));
    const secret = steps.indexOf(SECRET[stack] ?? "?");
    expect(secret).toBeGreaterThan(0);
    expect(steps.indexOf(START[stack] ?? "?")).toBeGreaterThan(secret);
    expect(source).toContain("(/docs/reference/cli/secret/)");
    expect(source).not.toMatch(/openssl/);
  });

  it.each(MINE)("holds in Steps of %s only a step that init prints", (stack) => {
    const allowed = new Set([
      initCommand(stack),
      "cd my-app",
      ...nextSteps(stack, true),
      STACK_INFO[stack].check,
    ]);
    const steps = fenceLines(section(pageOf(stack).source, "## Steps"));
    expect(steps.filter((s) => !allowed.has(s))).toEqual([]);
    // Each printed step is there, so the list above cannot pass on an empty section.
    for (const s of allowed) expect(steps).toContain(s);
  });

  it.each(MINE)("case 5: %s lists each file that init writes, and gives their count", (stack) => {
    const source = pageOf(stack).source;
    const rows = tableRows(source, "File") ?? [];
    expect(rows).toHaveLength(FILES[stack] ?? 0);
    expect(rows.map((r) => (r[0] ?? "").replaceAll("`", "")).sort()).toEqual(
      TEMPLATES[stack].map((f) => f.path).sort(),
    );
    expect(section(source, "## Steps")).toContain(
      `\`init\` writes ${TEMPLATES[stack].length} files`,
    );
  });

  // Review I1: each page ends its local part with one sign-in, from the data of the CLI.
  it.each(MINE)("I1: %s signs a person in on this machine", async (stack) => {
    const info = STACK_INFO[stack];
    const source = pageOf(stack).source;
    const part = section(source, "## Sign in on this machine");
    expect(headingAt(source, "## Sign in on this machine")).toBeGreaterThan(
      headingAt(source, "## Steps"),
    );
    // The commands are those of the README that init writes, in its order.
    const readme = readmeSignIn(stack);
    expect(readme).toHaveLength(3);
    expect(readme[0]).toBe(info.signIn);
    expect(readme[1]).toBe(
      `curl -i -X POST ${info.origin}/auth/magic-link/verify -H 'content-type: application/json' -d '{"token":"<token>"}'`,
    );
    expect(readme[2]).toBe(
      `curl -i ${info.origin}${info.whoami} -H 'cookie: ${SESSION_COOKIE}=<value>'`,
    );
    expect(fenceLines(part)).toEqual(readme);
    // The mail line: the start of the transport, the address, and the link to the origin.
    const mail = fenceLines(part, "text");
    expect(mail).toHaveLength(1);
    expect(mail[0]).toBe(
      `${LOCAL_MAIL_LINE} to ${SIGN_IN_EMAIL}: Open this link to sign in. It is valid for 15 minutes. ${info.origin}/auth/magic-link/verify?token=<token> If you did not ask for it, ignore this message.`,
    );
    // Final review M3: the mail text is the default text of core, read by a run of the export
    // createAuth, not by a text match of the core source. The console line puts it on one line.
    expect(mail[0]).toBe(
      `${LOCAL_MAIL_LINE} to ${SIGN_IN_EMAIL}: ${await defaultMail(info.origin)}`,
    );
    expect(repoFile(`examples/${info.example}/${info.mailFile}`)).toContain(LOCAL_MAIL_LINE);
    // The answers: the request, the cookie of the verify, and the person of the session.
    expect(part).toContain('It answers `HTTP/1.1 200 OK` with the body `{"sent":true}`.');
    expect(templateText(stack, "README.md")).toContain('It answers 200 with `{"sent":true}`.');
    expect(part).toMatch(
      new RegExp(
        `It answers \`HTTP/1\\.1 200 OK\` with a \`set-cookie\` line for \`${SESSION_COOKIE}\``,
        "i",
      ),
    );
    expect(part).toContain(
      `It answers \`HTTP/1.1 200 OK\` with the body \`{"email":"${SIGN_IN_EMAIL}"}\`.`,
    );
    expect(repoFile(`examples/${info.example}/${info.mailFile}`)).toContain(
      "Response.json({ email: s.user.email })",
    );
    // Both conditions of the transport, and the warning, each as the README of init says them.
    const readmeText = templateText(stack, "README.md");
    const shared =
      stack === "workers-postgres"
        ? [
            "the request comes to a local host",
            "A deployed Worker gets the host that Cloudflare routed",
            "pnpm dev --local-upstream localhost:8787",
            "a log file in the `logs` folder of its config folder",
          ]
        : [
            "the server listens on a loopback address (`HOST`, `127.0.0.1` by default)",
            "proxy on the same machine can still reach such a server.",
            "Never run it with a local `BASE_URL` where others can reach it, also not through a proxy.",
          ];
    for (const text of shared) {
      expect(readmeText, text).toContain(text);
      expect(part, text).toContain(text);
    }
    expect(readmeText).toContain("works once and for 15 minutes");
    expect(part).toContain("only on this machine. Two conditions must hold:");
    expect(part).toMatch(/:::caution\nWarning: [^\n]*works once and for 15 minutes\./);
    expect(part).toContain("A deploy needs a mail provider.");
  });

  // Review I2: before the deploy, the page says what a BASE_URL that is not local does.
  it.each(MINE)("I2: %s tells the 500 of a deploy with no mail provider", (stack) => {
    const info = STACK_INFO[stack];
    const source = pageOf(stack).source;
    const heading = "## Before a deploy: the mail provider";
    const part = section(source, heading);
    expect(headingAt(source, heading)).toBeGreaterThan(-1);
    expect(headingAt(source, heading)).toBeLessThan(headingAt(source, "## Deploy"));
    const code = repoFile(`examples/${info.example}/${info.mailFile}`);
    const fixed = /"(my-app: no mail transport: [^"]+)"/.exec(code)?.[1] ?? "?";
    expect(fixed).toContain(info.mailFile);
    expect(fenceLines(part, "text")[0]).toBe(fixed);
    expect(code).toContain('this.name = "NoMailTransportError";');
    expect(part).toContain('answers `500` with the body `{"error":"internal"}`');
    // The step names the call of the scaffold that it replaces.
    const call =
      stack === "workers-postgres"
        ? "mailFor(env.BASE_URL, servedLocally)"
        : "mailFor(baseURL, servedLocally)";
    expect(
      repoFile(
        stack === "workers-postgres"
          ? "examples/worker-postgres/src/index.ts"
          : "examples/node/src/main.ts",
      ),
    ).toContain(call);
    expect(part).toContain(`replace \`${call}\``);
    if (stack === "workers-postgres") {
      expect(part).toContain("`errorName: 'NoMailTransportError'`");
    } else {
      expect(fenceLines(part, "text")[1]).toBe(
        "authtempo: unhandled error POST /magic-link/request NoMailTransportError",
      );
      expect(repoFile("packages/core/src/observe/events.ts")).toContain(
        '"authtempo: unhandled error",',
      );
    }
    // The provider call is the one tested example of the site, and the guide tells the rest.
    expect(source).toMatch(/^import mail from "[./]+samples\/start\/mail-provider\.ts\?raw";$/m);
    expect(part).toContain(
      '<Code code={mail} lang="ts" title="Example: a call to the HTTP API of your mail provider" />',
    );
    expect(fenceLines(part, "http")).toEqual([]);
    expect(part).toContain("(/docs/guides/mail-transport/)");
  });

  it.each(MINE)("M9: %s holds each result of the local run to its source", (stack) => {
    const info = STACK_INFO[stack];
    const source = pageOf(stack).source;
    const steps = section(source, "## Steps");
    expect(steps).toContain('It answers `HTTP/1.1 200 OK` with the body `{"status":"ok"}`.');
    expect(repoFile("packages/core/src/http/health.ts")).toContain('json({ status: "ok" })');
    const copy = info.secrets.replace(/\.example$/, "");
    expect(fenceLines(steps, "text")).toContain(
      `wrote AUTH_SECRET into /path/to/my-app/${copy} with mode 0600`,
    );
    // Final review M3: the line of a run of the built CLI, not a text match of its source.
    expect(fenceLines(steps, "text")).toContain(wroteLine(copy));
    expect(templateText(stack, info.secrets)).toContain(`BASE_URL=${info.origin}`);
    if (stack === "workers-postgres") {
      expect(fenceLines(steps, "text")).toContain(`[wrangler:info] Ready on ${info.origin}`);
      return;
    }
    const main = repoFile("examples/node/src/main.ts");
    // An example app has no export of its log line, so a pattern holds it.
    expect(main).toMatch(/console\.log\(`main: listening for \$\{baseURL\}`\);/);
    // The second start line, as main.ts prints it on a local origin and a loopback bind.
    const on = /"(main: LOCAL DEV MAIL is on: [^"]+)"/.exec(main)?.[1] ?? "?";
    const start = fenceLines(steps, "text");
    expect(start.slice(start.indexOf(`main: listening for ${info.origin}`))).toEqual([
      `main: listening for ${info.origin}`,
      on,
    ]);
    // The e2e lines: the count of checks is the pin of the CLI test that runs the scaffold.
    const pin = /checks=(\d+) failures=0/.exec(repoFile("packages/cli/test/init-scaffold.test.ts"));
    const checks = pin?.[1] ?? "?";
    const lines = fenceLines(section(source, "## Read the code and run the test"), "text");
    expect(lines).toEqual([
      `node-e2e: PASS version=26.10.0 checks=${checks} failures=0`,
      `bun-e2e: PASS version=1.4.3 checks=${checks} failures=0`,
    ]);
  });

  // Review I3: no command of a page holds the password of a database, but the local public one.
  it.each(MINE)("I3: %s puts no database password into a command", (stack) => {
    const text = pageOf(stack).source.replaceAll(LOCAL_POSTGRES_URL, "");
    expect(text).not.toMatch(/postgres(?:ql)?:\/\/[^\s"'`/@:]+:[^\s"'`@]+@/);
  });

  it("I3: the Hyperdrive deploy reads the URL with no echo, and stores the secret by a pipe", () => {
    const deploy = fenceLines(section(pageOf("workers-postgres").source, "## Deploy"));
    expect(deploy).toEqual([
      "read -rs DATABASE_URL && export DATABASE_URL",
      'pnpm exec wrangler hyperdrive create my-app --connection-string="$DATABASE_URL"',
      "pnpm exec authtempo migrate --target postgres",
      "pnpm exec authtempo secret | pnpm exec wrangler secret put AUTH_SECRET",
    ]);
  });
});

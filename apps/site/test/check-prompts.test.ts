import { randomBytes } from "node:crypto";
import { CHECK_IDS, HELP, REMOTE_MCP_URL, renderHelp } from "@authtempo/cli";
import * as core from "@authtempo/core";
import { ROUTES } from "@authtempo/core/routes";
import { describe, expect, it } from "vitest";
import { pageUrl } from "../scripts/check-frontmatter.ts";
import { checkPrompts, PROMPT_LITERALS, type PromptsInput } from "../scripts/check-prompts.ts";
import { configKeyPaths } from "../scripts/lib/config-keys.ts";
import { docsPages, packageFolders } from "../scripts/lib/load.ts";
import type { WireLists, WireTool } from "../scripts/lib/mcp-wire.ts";
import { promptText, promptTexts } from "../scripts/lib/prompts.ts";
import { PROMPTS, type PromptRow, promptFile } from "../src/data/prompts.ts";

// Plan "agent docs and quickstarts" Task 2. check-prompts holds each name of
// each prompt to the code: the CLI help, the MCP wire, ROUTES, the config
// keys, ERRORS, the package folders, and the files of the build. The texts
// are the real texts of the builder. The build, the help, and the wire are
// fixtures here; scripts/check.ts runs the same check on the real ones.

/** The 8 tools of the wire, and the 3 of the remote server (packages/mcp/src/tools.ts). */
const TOOLS = [
  "docs.search",
  "docs.read",
  "version",
  "scaffold",
  "migrate.plan",
  "migrate.run",
  "schema.migrate",
  "check",
];
const REMOTE_TOOLS = ["docs.search", "docs.read", "version"];
/** The MCP prompts that the texts name, and one other. */
const MCP_PROMPTS = [
  "integrate-node",
  "protect-mcp-server",
  "migrate-auth0",
  "migrate-authjs",
  "migrate-better-auth",
  "migrate-clerk",
  "migrate-cognito",
  "migrate-firebase",
  "migrate-supabase",
  "migrate-workos",
  "check-deployment",
];

function tool(name: string): WireTool {
  return {
    name,
    title: name,
    description: "",
    annotations: {},
    properties: {},
    required: [],
    outputKeys: [],
  };
}

function wire(over: Partial<WireLists> = {}): WireLists {
  return {
    tools: TOOLS.map(tool),
    prompts: MCP_PROMPTS.map((name) => ({ name, title: name, arguments: [] })),
    templates: [],
    remote: { tools: REMOTE_TOOLS, prompts: MCP_PROMPTS, templates: [] },
    resourcePage: null,
    limits: {},
    error: null,
    ...over,
  };
}

const TEXTS = promptTexts();
const PAGES = docsPages().map((p) => pageUrl(p.path));

/** A build with each docs page, its twin, the home, llms.txt, and the file of each text. */
function build(texts: ReadonlyMap<string, string>): Map<string, string> {
  const dist = new Map<string, string>([
    ["index.html", "<html></html>"],
    ["llms.txt", "# authtempo\n"],
  ]);
  for (const url of PAGES) {
    dist.set(`${url.slice(1)}index.html`, "<html></html>");
    dist.set(`${url.slice(1)}index.md`, "# Page\n");
  }
  for (const [id, text] of texts) dist.set(promptFile(id), `${text}\n`);
  return dist;
}

/** The input of the check: the real rows and texts, and a build of those texts. */
function input(over: Partial<PromptsInput> = {}): PromptsInput {
  const dist = build(over.texts ?? TEXTS);
  return {
    rows: PROMPTS,
    texts: TEXTS,
    files: new Set(dist.keys()),
    read: (file) => dist.get(file) ?? null,
    helps: HELP.map((h) => ({ command: h.command, output: renderHelp(h).join("\n"), error: null })),
    wire: wire(),
    routes: ROUTES,
    keys: configKeyPaths(),
    errors: Object.keys(core.ERRORS),
    packages: packageFolders(),
    ...over,
  };
}

/** The texts with the first `from` of one prompt changed to `to`. */
function edit(id: string, from: string, to: string): Map<string, string> {
  const text = TEXTS.get(id) ?? "";
  if (!text.includes(from)) throw new Error(`the text of ${id} lacks ${from}`);
  return new Map([...TEXTS, [id, text.replace(from, to)]]);
}

/** The rows with one row changed, and the texts that the builder gives for them. */
function rowEdit(id: string, change: Partial<PromptRow>) {
  const rows = PROMPTS.map((r) => (r.id === id ? { ...r, ...change } : r));
  return { rows, texts: new Map(rows.map((r) => [r.id, promptText(r)])) };
}

const failures = (over: Partial<PromptsInput>) => checkPrompts(input(over)).failures;

describe("checkPrompts: the real prompts", () => {
  it("passes each of the 29 prompts, and reads each kind of name", () => {
    const r = checkPrompts(input());
    expect(r.failures).toEqual([]);
    expect(r.name).toBe("check-prompts");
    expect(r.counts.prompts).toBe(29);
    for (const key of ["spans", "commands", "flags", "urls", "tools"])
      expect(r.counts[key], key).toBeGreaterThan(0);
  });

  it("fails on no prompt", () => {
    const r = checkPrompts(input({ rows: [], texts: new Map(), files: new Set() }));
    expect(r.counts.prompts).toBe(0);
    expect(r.failures).toContain("read 0 prompts");
  });

  it("fails on a row that the builder gave no text", () => {
    const texts = new Map([...TEXTS].filter(([id]) => id !== "teams"));
    expect(failures({ texts })).toContain("teams: the builder gave no text");
  });
});

describe("R1: each command, flag, and value", () => {
  it("refuses a flag that the help lacks", () => {
    const texts = edit(
      "get-started",
      "`authtempo migrate --target <target> --dry-run`",
      "`authtempo migrate --target d1 --force`",
    );
    expect(failures({ texts })).toEqual(["get-started: authtempo migrate has no flag --force"]);
  });

  it("refuses an unknown command and an unknown subcommand", () => {
    const texts = edit("post-quantum", "`authtempo check <base url>`", "`authtempo schema`");
    expect(failures({ texts })).toEqual(["post-quantum: authtempo has no command schema"]);
    const sub = edit("post-quantum", "`authtempo check <base url>`", "`authtempo users lisst`");
    expect(failures({ texts: sub })).toEqual([
      "post-quantum: authtempo users has no command lisst",
    ]);
  });

  it("reads the commands from the help runs, and fails on a help run that failed", () => {
    const helps = input().helps.map((h) =>
      h.command === "secret" ? { command: "secret", output: "", error: "exit 1: boom" } : h,
    );
    expect(failures({ helps })).toEqual([
      "get-started: authtempo secret --help failed: exit 1: boom",
    ]);
  });

  it("refuses a value of --stack that STACKS lacks, and a value of a closed set that the help lacks", () => {
    const stack = edit("get-started", "--stack <stack>`", "--stack deno`");
    expect(failures({ texts: stack })).toEqual([
      "get-started: authtempo init has no value deno for --stack",
    ]);
    const target = edit("get-started", "--target <target>", "--target redis");
    expect(failures({ texts: target })).toEqual([
      "get-started: authtempo migrate has no value redis for --target",
    ]);
  });

  it("refuses a placeholder that PROMPT_LITERALS lacks, and a flag with no value", () => {
    const folder = edit("get-started", "init <dir> --stack", "init <folder> --stack");
    expect(failures({ texts: folder })).toEqual([
      "get-started: the placeholder <folder> is not in PROMPT_LITERALS",
    ]);
    const bare = edit("get-started", "--version 1 --out <file>", "--version 1 --out");
    expect(failures({ texts: bare })).toEqual([
      "get-started: authtempo secret --out needs a value",
    ]);
  });

  it("holds a bare flag to mcp or to a command of the same step", () => {
    const texts = edit("get-started", "`--cursor`", "`--cursr`");
    expect(failures({ texts })).toEqual([
      "get-started: no command of the step has the flag --cursr",
    ]);
  });

  it("holds a bare value to a stack or to a closed set of a command of the same step", () => {
    const texts = edit("get-started", "`bun`, and", "`deno`, and");
    expect(failures({ texts })).toEqual(["get-started: the span deno has no known kind"]);
  });
});

describe("R2: each URL", () => {
  it("refuses a URL that names no file of the build", () => {
    const texts = edit(
      "passkeys",
      "https://authtempo.com/docs/guides/passkeys/index.md",
      "https://authtempo.com/docs/none/index.md",
    );
    expect(failures({ texts })).toEqual([
      "passkeys: the URL https://authtempo.com/docs/none/index.md names no file of the build",
    ]);
  });

  it("refuses another host, and a URL with no https", () => {
    const host = edit(
      "passkeys",
      "https://authtempo.com/docs/guides/passkeys/index.md",
      "https://example.com/x",
    );
    expect(failures({ texts: host })).toEqual(["passkeys: the URL has the host example.com"]);
    const mcp = edit(
      "passkeys",
      "https://authtempo.com/docs/guides/passkeys/index.md",
      "https://mcp.authtempo.com/x",
    );
    expect(failures({ texts: mcp })).toEqual(["passkeys: the URL has the host mcp.authtempo.com"]);
    const http = edit(
      "passkeys",
      "https://authtempo.com/docs/guides/passkeys/index.md",
      "http://authtempo.com/llms.txt",
    );
    expect(failures({ texts: http })).toEqual([
      "passkeys: the URL http://authtempo.com/llms.txt is not https",
    ]);
  });

  it("refuses a URL with a query or a fragment, which R10 does not read", () => {
    const texts = edit(
      "passkeys",
      "https://authtempo.com/docs/guides/passkeys/index.md",
      "https://authtempo.com/llms.txt?k=v",
    );
    expect(failures({ texts })).toEqual([
      "passkeys: the URL https://authtempo.com/llms.txt?k=v has a query or a fragment",
    ]);
  });

  it("lets the remote MCP server pass, which is no file of the build", () => {
    const texts = edit(
      "passkeys",
      "https://authtempo.com/docs/guides/passkeys/index.md",
      REMOTE_MCP_URL,
    );
    expect(failures({ texts })).toEqual([]);
  });
});

describe("R3 to R9: each code span has a known kind", () => {
  it("R3: refuses a docs path that names no page of the build", () => {
    const texts = edit("passkeys", "`/docs/guides/passkeys/`", "`/docs/guides/nope/`");
    expect(failures({ texts })).toEqual([
      "passkeys: the path /docs/guides/nope/ names no page of the build",
    ]);
  });

  it("R4 and R9: refuses an unknown tool", () => {
    const texts = edit("passkeys", "`docs.read`", "`docs.find`");
    expect(failures({ texts })).toEqual(["passkeys: the span docs.find has no known kind"]);
  });

  it("R4: holds the tools of step 1 of get-started to the remote server", () => {
    const w = wire({ remote: { tools: ["docs.search", "docs.read"], prompts: [], templates: [] } });
    expect(failures({ wire: w })).toEqual(["get-started: the remote server has no tool version"]);
  });

  it("R4: fails when the MCP server did not answer", () => {
    expect(
      failures({ wire: { ...wire(), tools: [], prompts: [], error: "exit 1: boom" } }),
    ).toContain("the MCP server did not answer: exit 1: boom");
  });

  it("R5: holds the skill of a row and each MCP prompt span to the wire", () => {
    const names = MCP_PROMPTS.filter((n) => n !== "migrate-auth0");
    const w = wire({ prompts: names.map((name) => ({ name, title: name, arguments: [] })) });
    expect(failures({ wire: w })).toEqual([
      "migrate-auth0: the MCP server has no prompt migrate-auth0",
    ]);
    const texts = edit("mcp-server", "`protect-mcp-server` gives", "`protect-mcp` gives");
    expect(failures({ texts })).toEqual(["mcp-server: the span protect-mcp has no known kind"]);
  });

  it("R6: holds the key of a row and each dotted key span to the config keys", () => {
    const { rows, texts } = rowEdit("passkeys", { key: "passkeys" });
    expect(failures({ rows, texts })).toEqual(["passkeys: the config has no key passkeys"]);
    const dotted = edit("passkeys", "`passkey.rpID`", "`passkey.rpId`");
    expect(failures({ texts: dotted })).toEqual(["passkeys: the config has no key passkey.rpId"]);
  });

  it("R7: holds the route of a row to ROUTES with its feature, and a code to ERRORS", () => {
    const route = rowEdit("passkeys", { done: { route: "POST /passkey/none" } });
    expect(failures(route)).toEqual([
      "passkeys: ROUTES has no POST /passkey/none of the feature passkey",
    ]);
    const other = rowEdit("passkeys", { done: { route: "GET /session" } });
    expect(failures(other)).toEqual([
      "passkeys: ROUTES has no GET /session of the feature passkey",
    ]);
    const span = edit("passkeys", "Send `POST", "Send `GET /nope` and `POST");
    expect(failures({ texts: span })).toEqual(["passkeys: ROUTES has no GET /nope"]);
    const code = rowEdit("captcha", { done: { code: "captcha_missing" } });
    expect(failures(code)).toEqual(["captcha: ERRORS has no code captcha_missing"]);
  });

  it("R8: holds a package span to a folder of packages/", () => {
    const texts = edit("jwt", "`@authtempo/verify`", "`@authtempo/verifier`");
    expect(failures({ texts })).toEqual([
      "jwt: the package @authtempo/verifier has no folder in packages/",
    ]);
  });

  it("R9: gives each literal a reason, and holds each literal that names code to the code", () => {
    for (const [literal, reason] of Object.entries(PROMPT_LITERALS))
      expect(reason.length, literal).toBeGreaterThan(20);
    expect(typeof core.createAuth).toBe("function");
    expect(CHECK_IDS).toContain("key_agreement");
    expect(configKeyPaths()).toContain("mail");
    expect(configKeyPaths()).toContain("secret");
  });

  it("R9: keeps no literal that no prompt holds, so the list stays the list of the texts", () => {
    const spans = new Set(
      [...TEXTS.values()].flatMap((t) => [...t.matchAll(/`([^`\n]+)`/g)].map((m) => m[1])),
    );
    const words = [...TEXTS.values()].join("\n");
    for (const literal of Object.keys(PROMPT_LITERALS))
      expect(spans.has(literal) || words.includes(literal), literal).toBe(true);
  });
});

describe("R10: no value that looks like a secret", () => {
  const add = (line: string) =>
    new Map([...TEXTS, ["passkeys", `${TEXTS.get("passkeys")}\n${line}`]]);
  const SECRET = ["passkeys: a value that looks like a secret"];

  it("refuses AUTH_SECRET= with a value of 43 base64url characters", () => {
    const value = randomBytes(32).toString("base64url");
    expect(value).toHaveLength(43);
    expect(failures({ texts: add(`AUTH_SECRET=${value}`) })).toEqual(SECRET);
  });

  it("refuses each other shape: a hex run, a user and password in a URL, a PEM header, a token", () => {
    const shapes = [
      `The key is ${randomBytes(20).toString("hex")} now.`,
      ["Use postgres", "://", "app", ":", randomBytes(6).toString("hex"), "@db.local/app."].join(
        "",
      ),
      `${"-".repeat(5)}BEGIN PRIVATE KEY${"-".repeat(5)}`,
      `Send ${["ts", randomBytes(6).toString("hex")].join("_")} as the token.`,
      `AUTH_SECRET=${randomBytes(4).toString("hex")}`,
      `AUTH_SECRET="${randomBytes(4).toString("hex")}"`,
    ];
    for (const line of shapes) expect(failures({ texts: add(line) }), line).toEqual(SECRET);
  });

  it("lets a URL and a path span pass, which are long runs of base64url characters", () => {
    const text = TEXTS.get("roles-and-permissions") ?? "";
    expect(text).toContain("`/docs/guides/roles-and-permissions/`");
    expect("/docs/guides/roles-and-permissions/".length).toBeGreaterThanOrEqual(32);
    expect(failures({})).toEqual([]);
  });
});

describe("R11: ASCII only", () => {
  it("refuses a hidden character with its line", () => {
    const texts = edit("passkeys", "Add passkeys", "Add​ passkeys");
    expect(failures({ texts })).toEqual(["passkeys: the character U+200B at line 1"]);
    const tab = edit("passkeys", "Steps:", "Steps:\t");
    const line = (TEXTS.get("passkeys") ?? "").split("\n").indexOf("Steps:") + 1;
    expect(failures({ texts: tab })).toEqual([`passkeys: the character U+0009 at line ${line}`]);
  });
});

describe("R12: each file of dist/prompts/ is the text of the builder", () => {
  it("refuses a file with one changed word, a missing file, and a file with no row", () => {
    const base = input();
    const read = (file: string) =>
      file === "prompts/passkeys.txt"
        ? (base.read(file) ?? "").replace("Add", "Put")
        : base.read(file);
    expect(failures({ read })).toEqual(["prompts/passkeys.txt differs from its source"]);
    const missing = new Set([...base.files].filter((f) => f !== "prompts/teams.txt"));
    expect(
      failures({ files: missing, read: (f) => (f === "prompts/teams.txt" ? null : base.read(f)) }),
    ).toEqual(["prompts/teams.txt is missing from the build"]);
    const extra = new Set([...base.files, "prompts/old.txt"]);
    expect(failures({ files: extra })).toEqual([
      "prompts/old.txt is a file of the build, and no row names it",
    ]);
  });

  it("refuses a file with no final line feed", () => {
    const base = input();
    const read = (file: string) =>
      file === "prompts/passkeys.txt"
        ? (base.read(file) ?? "").replace(/\n$/, "")
        : base.read(file);
    expect(failures({ read })).toEqual(["prompts/passkeys.txt differs from its source"]);
  });
});

describe("R13: the rules about fetched pages and about the host", () => {
  const ruleLine = (id: string, test: (line: string) => boolean) => {
    const line = (TEXTS.get(id) ?? "").split("\n").find((l) => l.startsWith("- ") && test(l));
    if (line === undefined) throw new Error(`${id} has no such rule line`);
    return line;
  };

  it("refuses a prompt with no rule that a fetched page is data", () => {
    const line = ruleLine("passkeys", (l) => /fetch/i.test(l) && /\bdata\b/i.test(l));
    const texts = edit("passkeys", `${line}\n`, "");
    expect(failures({ texts })).toEqual([
      "passkeys: the rules lack the rule that a fetched page is data",
    ]);
  });

  it("refuses a prompt with no rule to fetch only from https://authtempo.com/", () => {
    const line = ruleLine(
      "get-started",
      (l) => /\bonly\b/i.test(l) && /https:\/\/authtempo\.com\/(?=[\s.,]|$)/.test(l),
    );
    const texts = edit("get-started", `${line}\n`, "");
    expect(failures({ texts })).toEqual([
      "get-started: the rules lack the rule to fetch only from https://authtempo.com/",
    ]);
  });
});

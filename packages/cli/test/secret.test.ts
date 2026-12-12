// `authtempo secret` (plan 11c2 Task 2): a new app secret or operator secret
// from 32 random bytes. The memory io tests inject the random source; the
// real io tests prove the file mode and the refusal of a path that exists.
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createAuth, createMemoryAdapter } from "@authtempo/core";
import { isOperatorSecret } from "@authtempo/core/operator-secret";
import { afterAll, describe, expect, it } from "vitest";
import { secretCommand } from "../src/commands/secret.js";
import { type Io, nodeIo } from "../src/io.js";
import { SECRET_JSON_KEYS } from "../src/json.js";
import { main } from "../src/main.js";
import { guarded } from "../src/output.js";
import { fakeIo } from "./support/fake-io.js";

/** 43 characters of the base64url alphabet with no padding: 32 bytes. */
const VALUE = /^[A-Za-z0-9_-]{43}$/;
/** The base64url text of the counter bytes 0 to 31 of the fake io: 28 distinct characters, so 206 bits. */
const COUNTER_VALUE = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

const zeros = (n: number) => new Uint8Array(n);
const counter = (n: number) => Uint8Array.from({ length: n }, (_, i) => i & 0xff);

const made: string[] = [];
afterAll(() => {
  for (const dir of made) rmSync(dir, { recursive: true, force: true });
});
/** A new empty folder for a run of the real io. */
const fresh = () => {
  const dir = mkdtempSync(join(tmpdir(), "authtempo-secret-"));
  made.push(dir);
  return dir;
};

/** The real io with its files and its random source, with the lines kept in memory and `cwd` in a new folder. */
function realIo(): Io & { stdout: string[]; stderr: string[] } {
  const stdout: string[] = [];
  const stderr: string[] = [];
  return {
    ...nodeIo(),
    cwd: fresh(),
    stdout,
    stderr,
    out: (line) => {
      stdout.push(line);
    },
    err: (line) => {
      stderr.push(line);
    },
  };
}

/** The one JSON document of a `--json` run. */
function docOf(stdout: readonly string[]): Record<string, unknown> {
  expect(stdout).toHaveLength(1);
  return JSON.parse(stdout[0] ?? "") as Record<string, unknown>;
}

describe("authtempo secret (plan 11c2)", () => {
  it("prints 43 base64url characters that decode to 32 bytes, as the one stdout line", async () => {
    const io = fakeIo({ random: (n) => globalThis.crypto.getRandomValues(new Uint8Array(n)) });
    expect(await main(["secret"], io)).toBe(0);
    expect(io.stdout).toHaveLength(1);
    const line = io.stdout[0] ?? "";
    expect(line).toMatch(VALUE);
    expect(Buffer.from(line, "base64url").length).toBe(32);
    for (const l of io.stderr) expect(l).not.toContain(line);
    expect(io.stderr).toContain("Store this value now. authtempo keeps no copy of it.");
  });

  it("scrubs the value from each line after its one print", async () => {
    const io = fakeIo();
    const ctx = guarded(io);
    expect(await secretCommand.run([], ctx)).toBe(0);
    const value = io.stdout[0] ?? "";
    expect(value).toMatch(VALUE);
    ctx.out(value);
    ctx.err(value);
    expect(io.stdout[1]).toBe("***");
    expect(io.stderr.at(-1)).toBe("***");
  });

  it("draws again under 120 bits, and stops after three weak draws", async () => {
    let draws = 0;
    const weak = fakeIo({
      random: (n) => {
        draws++;
        return zeros(n);
      },
    });
    expect(await main(["secret"], weak)).toBe(2);
    expect(draws).toBe(3);
    expect(weak.stdout).toEqual([]);
    expect(weak.stderr).toContain(
      "stopped: the random source gave 3 values under 120 bits; nothing was printed",
    );

    let n = 0;
    const once = fakeIo({ random: (size) => (n++ === 0 ? zeros(size) : counter(size)) });
    expect(await main(["secret"], once)).toBe(0);
    expect(once.stdout).toEqual([COUNTER_VALUE]);
    expect(n).toBe(2);
  });

  it("writes a new 0600 file with the value and one newline, and prints no value", async () => {
    const io = fakeIo();
    expect(await main(["secret", "--version", "2", "--out", "s.txt"], io)).toBe(0);
    const text = io.files.get("/work/s.txt") ?? "";
    expect(text).toHaveLength(44);
    expect(text.endsWith("\n")).toBe(true);
    expect(text.slice(0, 43)).toMatch(VALUE);
    expect(io.stdout).toEqual([]);
    expect(io.stderr).toContain("writing /work/s.txt");
    for (const l of [...io.stdout, ...io.stderr]) expect(l).not.toContain(text.slice(0, 43));

    const json = fakeIo();
    expect(await main(["secret", "--version", "2", "--out", "s.txt", "--json"], json)).toBe(0);
    const doc = docOf(json.stdout);
    expect(doc).toMatchObject({
      kind: "app",
      value: null,
      version: 2,
      bytes: 32,
      out: "/work/s.txt",
      secretHash: null,
      exit: 0,
      stopped: null,
    });
    expect(doc.estimateBits).toBe(206);
    const written = json.files.get("/work/s.txt")?.slice(0, 43) ?? "";
    expect(written).toMatch(VALUE);
    for (const l of [...json.stdout, ...json.stderr]) expect(l).not.toContain(written);
  });

  it("writes mode 0600 with the real io", async () => {
    const io = realIo();
    expect(await main(["secret", "--version", "3", "--out", "s.txt"], io)).toBe(0);
    const path = join(io.cwd, "s.txt");
    expect(statSync(path).mode & 0o777).toBe(0o600);
    const text = readFileSync(path, "utf8");
    expect(text).toHaveLength(44);
    expect(text.slice(0, 43)).toMatch(VALUE);
    expect(io.stdout).toEqual([]);
  });

  it("refuses a path that exists, and a link to a missing file, and changes no byte", async () => {
    const io = realIo();
    const taken = join(io.cwd, "taken.txt");
    const link = join(io.cwd, "link.txt");
    const missing = join(io.cwd, "missing.txt");
    io.writeNew(taken, "old");
    symlinkSync(missing, link);

    expect(await main(["secret", "--version", "2", "--out", "taken.txt"], io)).toBe(2);
    expect(readFileSync(taken, "utf8")).toBe("old");
    expect(io.stderr.at(-1)).toBe(
      `stopped: ${taken} exists: the command refuses a path that exists, because a replaced secret locks out each second-factor user`,
    );
    expect(io.stdout).toEqual([]);

    expect(await main(["secret", "--operator", "--out", "link.txt"], io)).toBe(2);
    expect(existsSync(missing)).toBe(false);
    expect(io.stderr.at(-1)).toContain(`stopped: ${link} exists`);
    expect(io.stdout).toEqual([]);
  });

  it("needs --version or --operator for --out, and refuses --operator with --version", async () => {
    const cases: [string[], string][] = [
      [
        ["--out", "s.txt"],
        "--out needs --version or --operator, so the result names what the file holds",
      ],
      [
        ["--operator", "--version", "2"],
        "--operator makes an operator secret: do not give --version",
      ],
      [["nonsense"], "secret has the subcommands status and rewrap, or no positional"],
    ];
    for (const [args, line] of cases) {
      let draws = 0;
      const io = fakeIo({
        random: (n) => {
          draws++;
          return counter(n);
        },
      });
      expect(await main(["secret", ...args], io), args.join(" ")).toBe(2);
      expect(io.stderr[0], args.join(" ")).toBe(line);
      expect(io.stdout).toEqual([]);
      expect(draws, args.join(" ")).toBe(0);
    }
  });

  it("refuses a version outside 1 to 999999", async () => {
    for (const bad of ["0", "1000000", "1.5", "x"]) {
      const io = fakeIo();
      expect(await main(["secret", "--version", bad], io), bad).toBe(2);
      expect(io.stderr[0], bad).toBe("--version is a whole number from 1 to 999999");
      expect(io.stdout).toEqual([]);
    }
    const ok = fakeIo();
    expect(await main(["secret", "--version", "999999"], ok)).toBe(0);
    expect(ok.stdout).toEqual([COUNTER_VALUE]);
    expect(ok.stderr).toContain(
      "Next: add { version: 999999, value } to secrets after the current version, and deploy. Make it the current version in a second deploy.",
    );
  });

  it("makes an operator secret that the operator route of core accepts", async () => {
    const io = fakeIo({ random: (n) => globalThis.crypto.getRandomValues(new Uint8Array(n)) });
    expect(await main(["secret", "--operator", "--json"], io)).toBe(0);
    const doc = docOf(io.stdout);
    const value = doc.value;
    const secretHash = doc.secretHash;
    if (typeof value !== "string" || typeof secretHash !== "string")
      throw new Error("the document has no value or no secretHash");
    expect(isOperatorSecret(value)).toBe(true);
    expect(doc).toMatchObject({ kind: "operator", version: null, bytes: 32, out: null });
    expect(io.stderr).toContain(
      "Next: add an entry to operator.secrets with a name, this hash as secretHash, and the scopes of its job, such as users. Give the secret to authtempo in AUTHTEMPO_OPERATOR_SECRET.",
    );
    const auth = createAuth({
      baseURL: "https://api.example.com",
      secret: "0123456789abcdef0123456789abcdef",
      trustedOrigins: ["https://app.example.com"],
      storage: createMemoryAdapter(),
      mail: { send: async () => {} },
      // The entry that the next line names: a name, the hash, and the scopes of its job.
      operator: { secrets: [{ name: "keys", secretHash, scopes: ["keys"] }] },
    });
    const res = await auth.handle(
      new Request("https://api.example.com/auth/operator/keys/rotate", {
        method: "POST",
        headers: { "cf-connecting-ip": "203.0.113.7", authorization: `Operator ${value}` },
      }),
    );
    expect(res.status).toBe(200);
    expect(typeof ((await res.json()) as { kid?: unknown }).kid).toBe("string");

    const plain = fakeIo();
    expect(await main(["secret", "--operator"], plain)).toBe(0);
    expect(plain.stdout).toHaveLength(2);
    expect(plain.stdout[0]).toBe(COUNTER_VALUE);
    expect(plain.stdout[1]).toMatch(/^secretHash: [0-9a-f]{64}$/);
  });

  it("holds SecretJson to its key list, with --env-file too", async () => {
    const env = fakeIo({
      files: { "/work/.dev.vars": "AUTH_SECRET=\n" },
      run: async () => ({ status: 128, stdout: "", stderr: "" }),
    });
    expect(await main(["secret", "--env-file", ".dev.vars", "--json"], env)).toBe(0);
    expect(Object.keys(docOf(env.stdout)).sort()).toEqual(Object.keys(SECRET_JSON_KEYS).sort());

    const io = fakeIo();
    expect(await main(["secret", "--version", "1", "--json"], io)).toBe(0);
    const doc = docOf(io.stdout);
    expect(Object.keys(doc).sort()).toEqual(Object.keys(SECRET_JSON_KEYS).sort());
    expect(doc).toEqual({
      kind: "app",
      value: COUNTER_VALUE,
      version: 1,
      bytes: 32,
      estimateBits: 206,
      out: null,
      secretHash: null,
      exit: 0,
      stopped: null,
    });
  });
});

// `authtempo secret --env-file <path>` (tutorials plan, ruling Q3): the
// secret step that `init` prints. The value goes into the AUTH_SECRET line of
// an env file and never to the screen. Each rule has a row. The git rows run
// the real git in a new work tree, so the check of git is proved, not faked.
describe("authtempo secret --env-file (ruling Q3 of the tutorials plan)", () => {
  /** Runs git in `cwd`, and throws on a failure. */
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync("git", args, { cwd, encoding: "utf8" });
    if (r.status !== 0) throw new Error(`git ${args.join(" ")}: ${r.stderr}`);
  };
  /** The real io in a new git work tree whose .gitignore lists .dev.vars and .env. */
  const inRepo = () => {
    const io = realIo();
    git(io.cwd, "init", "-q");
    writeFileSync(join(io.cwd, ".gitignore"), ".dev.vars\n.env\n");
    return io;
  };
  /** The value of the one AUTH_SECRET line of a text, or the empty text. */
  const valueIn = (text: string) => /^AUTH_SECRET=([A-Za-z0-9_-]{43})$/m.exec(text)?.[1] ?? "";
  /** The value has the form of the generator, and no output line holds it. */
  const notShown = (io: { stdout: string[]; stderr: string[] }, value: string) => {
    expect(value).toMatch(VALUE);
    for (const l of [...io.stdout, ...io.stderr]) expect(l).not.toContain(value);
  };

  it("fills an empty AUTH_SECRET line, keeps each other line, and narrows the mode to 0600", async () => {
    const io = inRepo();
    const path = join(io.cwd, ".dev.vars");
    writeFileSync(path, "# The secrets of wrangler dev.\nAUTH_SECRET=\nOTHER=1\n");
    chmodSync(path, 0o644);
    expect(await main(["secret", "--env-file", ".dev.vars"], io)).toBe(0);
    const text = readFileSync(path, "utf8");
    const value = valueIn(text);
    expect(text).toBe(`# The secrets of wrangler dev.\nAUTH_SECRET=${value}\nOTHER=1\n`);
    expect(statSync(path).mode & 0o777).toBe(0o600);
    expect(io.stdout).toEqual([]);
    expect(io.stderr).toContain(`writing AUTH_SECRET into ${path} with mode 0600`);
    notShown(io, value);
  });

  it("fills a placeholder of two quotes, and keeps the export word", async () => {
    const io = inRepo();
    const path = join(io.cwd, ".env");
    writeFileSync(path, 'export AUTH_SECRET=""\n');
    expect(await main(["secret", "--env-file", ".env"], io)).toBe(0);
    const text = readFileSync(path, "utf8");
    const value = /^export AUTH_SECRET=([A-Za-z0-9_-]{43})\n$/.exec(text)?.[1] ?? "";
    notShown(io, value);
  });

  it("writes a new file with the one line and mode 0600 when the file does not exist", async () => {
    const io = inRepo();
    const path = join(io.cwd, ".env");
    expect(await main(["secret", "--env-file", ".env"], io)).toBe(0);
    const text = readFileSync(path, "utf8");
    const value = valueIn(text);
    expect(text).toBe(`AUTH_SECRET=${value}\n`);
    expect(statSync(path).mode & 0o777).toBe(0o600);
    notShown(io, value);
  });

  it("adds the line on a line of its own to a file with no final newline", async () => {
    const io = inRepo();
    const path = join(io.cwd, ".env");
    writeFileSync(path, "DATABASE_URL=postgres://localhost/x");
    expect(await main(["secret", "--env-file", ".env"], io)).toBe(0);
    const text = readFileSync(path, "utf8");
    const value = valueIn(text);
    expect(text).toBe(`DATABASE_URL=postgres://localhost/x\nAUTH_SECRET=${value}\n`);
    notShown(io, value);
  });

  it("refuses a line that has a value, and changes no byte", async () => {
    const io = inRepo();
    const path = join(io.cwd, ".dev.vars");
    writeFileSync(path, "AUTH_SECRET=an-old-value\n");
    expect(await main(["secret", "--env-file", ".dev.vars"], io)).toBe(2);
    expect(readFileSync(path, "utf8")).toBe("AUTH_SECRET=an-old-value\n");
    expect(io.stderr.at(-1)).toBe(
      `stopped: ${path} gives AUTH_SECRET a value: the command replaces no secret, because a replaced secret locks out each second-factor user`,
    );
    expect(io.stdout).toEqual([]);
  });

  it("refuses two AUTH_SECRET lines, and a link", async () => {
    const io = inRepo();
    const path = join(io.cwd, ".env");
    writeFileSync(path, "AUTH_SECRET=\nAUTH_SECRET=\n");
    expect(await main(["secret", "--env-file", ".env"], io)).toBe(2);
    expect(io.stderr.at(-1)).toBe(`stopped: ${path} has 2 AUTH_SECRET lines: keep one`);
    expect(readFileSync(path, "utf8")).toBe("AUTH_SECRET=\nAUTH_SECRET=\n");

    const target = join(io.cwd, "target.env");
    const link = join(io.cwd, ".dev.vars");
    writeFileSync(target, "AUTH_SECRET=\n");
    symlinkSync(target, link);
    expect(await main(["secret", "--env-file", ".dev.vars"], io)).toBe(2);
    expect(io.stderr.at(-1)).toBe(`stopped: ${link} is a link: the command follows no link`);
    expect(readFileSync(target, "utf8")).toBe("AUTH_SECRET=\n");
  });

  it("refuses a file that git tracks", async () => {
    const io = inRepo();
    const path = join(io.cwd, ".dev.vars");
    writeFileSync(path, "AUTH_SECRET=\n");
    git(io.cwd, "add", "-f", ".dev.vars");
    expect(await main(["secret", "--env-file", ".dev.vars"], io)).toBe(2);
    expect(io.stderr.at(-1)).toBe(
      `stopped: git tracks ${path}, so a commit takes the secret: run git rm --cached on it, and list it in .gitignore`,
    );
    expect(readFileSync(path, "utf8")).toBe("AUTH_SECRET=\n");
  });

  it("refuses a file that git does not ignore", async () => {
    const io = inRepo();
    const path = join(io.cwd, "app.env");
    writeFileSync(path, "AUTH_SECRET=\n");
    expect(await main(["secret", "--env-file", "app.env"], io)).toBe(2);
    expect(io.stderr.at(-1)).toBe(
      `stopped: git does not ignore ${path}, so a commit could take the secret: list it in .gitignore first`,
    );
    expect(readFileSync(path, "utf8")).toBe("AUTH_SECRET=\n");
  });

  it("writes outside a git work tree, and says that no git check ran", async () => {
    const io = realIo();
    const path = join(io.cwd, ".dev.vars");
    writeFileSync(path, "AUTH_SECRET=\n");
    expect(await main(["secret", "--env-file", ".dev.vars"], io)).toBe(0);
    expect(io.stderr).toContain(`note: no git work tree holds ${io.cwd}, so no git check ran`);
    notShown(io, valueIn(readFileSync(path, "utf8")));
  });

  it("prints one JSON document with the path of the file and no value", async () => {
    const io = inRepo();
    const path = join(io.cwd, ".dev.vars");
    writeFileSync(path, "AUTH_SECRET=\n");
    expect(await main(["secret", "--env-file", ".dev.vars", "--json"], io)).toBe(0);
    expect(docOf(io.stdout)).toEqual({
      kind: "app",
      value: null,
      version: null,
      bytes: 32,
      estimateBits: expect.any(Number),
      out: path,
      secretHash: null,
      exit: 0,
      stopped: null,
    });
    notShown(io, valueIn(readFileSync(path, "utf8")));
  });

  it("refuses --out, --version, or --operator beside it, an example file, and a missing folder, before any draw", async () => {
    const both =
      "--env-file writes AUTH_SECRET, the app secret of a new app: do not give --out, --version, or --operator";
    const cases: [string[], string][] = [
      [["--env-file", ".env", "--out", "s.txt"], both],
      [["--env-file", ".env", "--version", "1"], both],
      [["--env-file", ".env", "--operator"], both],
      [
        ["--env-file", ".dev.vars.example"],
        "--env-file names /work/.dev.vars.example, an example file that a repository keeps: give its copy, such as .dev.vars or .env",
      ],
      [
        ["--env-file", "no-such-folder/.env"],
        "stopped: the folder /work/no-such-folder does not exist",
      ],
    ];
    for (const [args, line] of cases) {
      let draws = 0;
      const io = fakeIo({
        run: async () => ({ status: 128, stdout: "", stderr: "" }),
        random: (n) => {
          draws++;
          return counter(n);
        },
      });
      expect(await main(["secret", ...args], io), args.join(" ")).toBe(2);
      expect(io.stderr[0], args.join(" ")).toBe(line);
      expect(io.stdout).toEqual([]);
      expect(draws, args.join(" ")).toBe(0);
    }
  });
});

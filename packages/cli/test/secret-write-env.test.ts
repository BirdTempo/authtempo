// `authtempo secret --write-env <path>` (ruling Q3 of the tutorials plan, and
// fix round 1 of its Task 5): the secret step that `init` prints. The value
// goes into the AUTH_SECRET line of an env file and never to the screen. The
// command writes only when git proves that the file is safe: a git work tree
// holds it, git does not track it, and git ignores it and the temp file.
//
// Each row runs the BUILT bin as a child process with a real git, because
// Node reads some flags of the argv before the CLI runs (it stopped the old
// name --env-file with exit 9), and an in-process call of main() cannot show
// that. Each git runs with no global and no system config, so a setting of
// this machine, such as safe.directory, changes no row.
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { shellPath } from "../src/commands/init.js";
import { main } from "../src/main.js";
import { assertFreshBuild, BIN, linesOf, REPO, runBin } from "./support/bin.js";
import { fakeIo } from "./support/fake-io.js";

/** 43 characters of the base64url alphabet with no padding: 32 bytes. */
const VALUE = /^[A-Za-z0-9_-]{43}$/;
/** The env of git in each row: no config of this machine. */
const GIT_ENV = { GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1" };
/** The ignore lines of a scaffold of `init`: each copy and each temp file, not the examples. */
const SCAFFOLD_IGNORE = ".dev.vars*\n!.dev.vars.example\n.env*\n!.env.example\n";

const made: string[] = [];
afterAll(() => {
  for (const dir of made) rmSync(dir, { recursive: true, force: true });
});
/**
 * An empty HOME for the bin. The CLI keeps GIT_CONFIG_GLOBAL (ruling T7),
 * and each row sets it to /dev/null, but it removes GIT_CONFIG_NOSYSTEM: an
 * empty HOME also keeps $HOME/.gitconfig of this machine out of each row.
 */
let home = "";
beforeAll(() => {
  assertFreshBuild();
  home = fresh();
});

/** A new empty folder, by its real path (macOS links /var to /private/var). */
const fresh = () => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "authtempo-write-env-")));
  made.push(dir);
  return dir;
};
/**
 * The kind of the disk of the temp folder, read once from the disk itself:
 * it reads another case of a name as the same file (APFS of macOS, NTFS), and
 * another Unicode form of a name as the same file (APFS). ext4 of the Linux
 * CI does neither. A row that depends on it asserts the true answer of each kind.
 */
const DISK = (() => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "authtempo-write-env-disk-")));
  try {
    writeFileSync(join(dir, "probe-a"), "");
    writeFileSync(join(dir, "café"), "");
    return {
      foldsCase: existsSync(join(dir, "PROBE-A")),
      foldsUnicode: existsSync(join(dir, "café")),
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
})();
/** Runs git in `cwd`, and throws on a failure. */
const git = (cwd: string, ...args: string[]) => {
  const r = spawnSync("git", args, { cwd, encoding: "utf8", env: { ...process.env, ...GIT_ENV } });
  if (r.status !== 0) throw new Error(`git ${args.join(" ")}: ${r.stderr}`);
};
/** A new git work tree with the ignore lines of a scaffold, or with `ignore`. */
const repo = (ignore = SCAFFOLD_IGNORE) => {
  const dir = fresh();
  git(dir, "init", "-q");
  writeFileSync(join(dir, ".gitignore"), ignore);
  return dir;
};
/** `authtempo secret <args>` of the built bin in `dir`. */
const secret = (dir: string, args: string[], env: Record<string, string> = {}) =>
  runBin(["secret", ...args], {
    cwd: dir,
    env: { ...GIT_ENV, HOME: home, XDG_CONFIG_HOME: join(home, ".config"), ...env },
  });
/** The env of a commit in a row: a name and an email of no person. */
const COMMIT_ENV = {
  GIT_AUTHOR_NAME: "row",
  GIT_AUTHOR_EMAIL: "row@example.invalid",
  GIT_COMMITTER_NAME: "row",
  GIT_COMMITTER_EMAIL: "row@example.invalid",
};
/** Runs git with the commit env, and answers its stdout. */
const gitOut = (cwd: string, ...args: string[]) => {
  const r = spawnSync("git", args, {
    cwd,
    encoding: "utf8",
    env: { ...process.env, ...GIT_ENV, ...COMMIT_ENV },
  });
  if (r.status !== 0) throw new Error(`git ${args.join(" ")}: ${r.stderr}`);
  return r.stdout;
};
/** The text of a path in the HEAD commit of a repository, or null when the commit has no such path. */
const atHead = (cwd: string, path: string) => {
  const r = spawnSync("git", ["show", `HEAD:${path}`], {
    cwd,
    encoding: "utf8",
    env: { ...process.env, ...GIT_ENV },
  });
  return r.status === 0 ? r.stdout : null;
};
/** The value of the one AUTH_SECRET line of a text, or the empty text. */
const valueIn = (text: string) =>
  /^\s*(?:export\s+)?AUTH_SECRET(?:\s*=\s*|:\s*)([A-Za-z0-9_-]{43})$/m.exec(text)?.[1] ?? "";
/** The value has the form of the generator, and no output line holds it. */
const notShown = (r: { stdout: string; stderr: string }, value: string) => {
  expect(value).toMatch(VALUE);
  expect(`${r.stdout}${r.stderr}`).not.toContain(value);
};
/** The last stderr line of a run. */
const last = (r: { stderr: string }) => linesOf(r.stderr).at(-1);
/** The names in a folder: no temp file stays after a run. */
const names = (dir: string) => readdirSync(dir).sort();

describe("authtempo secret --write-env: the writes", () => {
  it("fills an empty line, keeps each other line, narrows the mode to 0600, and leaves no temp file", () => {
    const dir = repo();
    const path = join(dir, ".dev.vars");
    writeFileSync(path, "# The secrets of wrangler dev.\nAUTH_SECRET=\nOTHER=1\n");
    chmodSync(path, 0o644);
    const r = secret(dir, ["--write-env", ".dev.vars"]);
    expect(r.status, r.stderr).toBe(0);
    const text = readFileSync(path, "utf8");
    const value = valueIn(text);
    expect(text).toBe(`# The secrets of wrangler dev.\nAUTH_SECRET=${value}\nOTHER=1\n`);
    expect(statSync(path).mode & 0o777).toBe(0o600);
    expect(r.stdout).toBe("");
    expect(linesOf(r.stderr)).toContain(`wrote AUTH_SECRET into ${path} with mode 0600`);
    expect(names(dir)).toEqual([".dev.vars", ".git", ".gitignore"]);
    notShown(r, value);
  });

  it("makes a missing file with the one line and mode 0600 (Node does not stop the flag)", () => {
    const dir = repo();
    const path = join(dir, ".env");
    const r = secret(dir, ["--write-env", ".env"]);
    expect(r.status, r.stderr).toBe(0);
    const text = readFileSync(path, "utf8");
    expect(text).toBe(`AUTH_SECRET=${valueIn(text)}\n`);
    expect(statSync(path).mode & 0o777).toBe(0o600);
    notShown(r, valueIn(text));
  });

  it("fills each empty form, and writes it as NAME=value, which dotenv, Node, and Bun each read", () => {
    // Fix round 3, R3-M5: Node 24 and 26 read no colon form (measured 2026-12-13), so
    // the written line is always the = form, with its export word and its indent.
    const forms: [string, RegExp][] = [
      ['export AUTH_SECRET=""', /^export AUTH_SECRET=[A-Za-z0-9_-]{43}\n$/],
      ["AUTH_SECRET = ''", /^AUTH_SECRET=[A-Za-z0-9_-]{43}\n$/],
      ["\tAUTH_SECRET=``", /^\tAUTH_SECRET=[A-Za-z0-9_-]{43}\n$/],
      ["AUTH_SECRET:", /^AUTH_SECRET=[A-Za-z0-9_-]{43}\n$/],
      ["AUTH_SECRET :", /^AUTH_SECRET=[A-Za-z0-9_-]{43}\n$/],
      ["AUTH_SECRET=   ", /^AUTH_SECRET=[A-Za-z0-9_-]{43}\n$/],
    ];
    for (const [line, after] of forms) {
      const dir = repo();
      writeFileSync(join(dir, ".env"), `${line}\n`);
      const r = secret(dir, ["--write-env", ".env"]);
      expect(r.status, `${line}: ${r.stderr}`).toBe(0);
      const text = readFileSync(join(dir, ".env"), "utf8");
      expect(text, line).toMatch(after);
      notShown(r, valueIn(text));
    }
  });

  it("adds the line on a line of its own to a file with no final newline", () => {
    const dir = repo();
    writeFileSync(join(dir, ".env"), "DATABASE_URL=postgres://localhost/x");
    const r = secret(dir, ["--write-env", ".env"]);
    expect(r.status, r.stderr).toBe(0);
    const text = readFileSync(join(dir, ".env"), "utf8");
    expect(text).toBe(`DATABASE_URL=postgres://localhost/x\nAUTH_SECRET=${valueIn(text)}\n`);
  });

  it("prints one JSON document with the path of the file and no value", () => {
    const dir = repo();
    writeFileSync(join(dir, ".dev.vars"), "AUTH_SECRET=\n");
    const r = secret(dir, ["--write-env", ".dev.vars", "--json"]);
    expect(r.status, r.stderr).toBe(0);
    expect(JSON.parse(r.stdout)).toEqual({
      kind: "app",
      value: null,
      version: null,
      bytes: 32,
      estimateBits: expect.any(Number),
      out: join(dir, ".dev.vars"),
      secretHash: null,
      exit: 0,
      stopped: null,
    });
    notShown(r, valueIn(readFileSync(join(dir, ".dev.vars"), "utf8")));
  });

  it("runs through pnpm exec in an app, as the printed step does", () => {
    const dir = repo();
    writeFileSync(join(dir, "package.json"), '{ "name": "my-app", "private": true }\n');
    // The shim that an install links: the bin of the CLI with the arguments as given.
    mkdirSync(join(dir, "node_modules/.bin"), { recursive: true });
    const shim = join(dir, "node_modules/.bin/authtempo");
    writeFileSync(shim, `#!/bin/sh\nexec "${process.execPath}" "${BIN}" "$@"\n`);
    chmodSync(shim, 0o755);
    const r = spawnSync("pnpm", ["exec", "authtempo", "secret", "--write-env", ".env"], {
      cwd: dir,
      encoding: "utf8",
      env: { ...process.env, ...GIT_ENV },
    });
    expect(r.status, r.stderr).toBe(0);
    const text = readFileSync(join(dir, ".env"), "utf8");
    notShown(r, valueIn(text));
  });
});

describe("authtempo secret --write-env: each refusal writes nothing and exits 2", () => {
  /** A run that must refuse: exit 2, the stop line, no stdout, and the file as it was. */
  const refuses = (dir: string, file: string, args: string[], line: string, env = {}) => {
    const path = join(dir, file);
    const before = existsSync(path) ? readFileSync(path, "utf8") : null;
    const listed = names(dir);
    const r = secret(dir, args, env);
    expect(r.status, r.stderr).toBe(2);
    expect(last(r)).toBe(`stopped: ${line}`);
    expect(r.stdout).toBe("");
    expect(existsSync(path) ? readFileSync(path, "utf8") : null).toBe(before);
    expect(names(dir)).toEqual(listed);
  };

  it("refuses a folder that no git work tree holds", () => {
    const dir = fresh();
    writeFileSync(join(dir, ".dev.vars"), "AUTH_SECRET=\n");
    refuses(
      dir,
      ".dev.vars",
      ["--write-env", ".dev.vars"],
      `no git work tree holds ${dir}, so git cannot prove that it ignores .dev.vars: run git init in the folder of the app first, or use --out <path> --version 1 and copy the value`,
    );
  });

  it("refuses when git cannot answer, here for a .git file that names a folder with no repository", () => {
    // On every platform: the state needs no other owner. GIT_TEST_ASSUME_DIFFERENT_OWNER made
    // "dubious ownership" with git 2.54.0 of macOS, but git 2.56.1 of the Linux CI ignored it
    // (2026-12-13). The first line of git differs by version, so the row asks git itself.
    const dir = fresh();
    mkdirSync(join(dir, "not-a-repository"));
    writeFileSync(join(dir, ".git"), "gitdir: not-a-repository\n");
    writeFileSync(join(dir, ".dev.vars"), "AUTH_SECRET=\n");
    const said = spawnSync("git", ["rev-parse", "--show-toplevel"], {
      cwd: dir,
      encoding: "utf8",
      env: { ...process.env, ...GIT_ENV, LC_ALL: "C" },
    });
    expect(said.status).not.toBe(0);
    const first = said.stderr.split("\n").find((l) => l.trim() !== "") ?? "";
    refuses(
      dir,
      ".dev.vars",
      ["--write-env", ".dev.vars"],
      `git could not answer for ${dir}: ${first}`,
    );
  });

  it("refuses when git is not installed", () => {
    const dir = repo();
    writeFileSync(join(dir, ".env"), "AUTH_SECRET=\n");
    // A PATH with no git: the bin runs by the absolute path of node.
    const empty = fresh();
    refuses(
      dir,
      ".env",
      ["--write-env", ".env"],
      "git is not installed, so the command cannot prove that git ignores .env: use --out <path> --version 1, and copy the value",
      { PATH: empty },
    );
  });

  it("refuses a file that git tracks", () => {
    const dir = repo();
    writeFileSync(join(dir, ".dev.vars"), "AUTH_SECRET=\n");
    git(dir, "add", "-f", ".dev.vars");
    refuses(
      dir,
      ".dev.vars",
      ["--write-env", ".dev.vars"],
      `git tracks ${join(dir, ".dev.vars")}, so a commit takes the secret: run git rm --cached on it, and list it in .gitignore`,
    );
  });

  it("refuses a file that git does not ignore", () => {
    const dir = repo();
    writeFileSync(join(dir, "app.env"), "AUTH_SECRET=\n");
    refuses(
      dir,
      "app.env",
      ["--write-env", "app.env"],
      `git does not ignore ${join(dir, "app.env")}, so a commit could take the secret: list it in .gitignore first`,
    );
  });

  // Ruling T14 (b) of the final review: the refusal names the exact line and the file, so a
  // reader who adds that one line and runs the command again gets the secret.
  it("refuses when git does not ignore the temp file, so a killed run leaves no secret that git takes", () => {
    const dir = repo(".dev.vars\n");
    writeFileSync(join(dir, ".dev.vars"), "AUTH_SECRET=\n");
    refuses(
      dir,
      ".dev.vars",
      ["--write-env", ".dev.vars"],
      `git does not ignore ${join(dir, ".dev.vars.authtempo-tmp")}, the file that the command writes first: add the line .dev.vars.authtempo-tmp to ${join(dir, ".gitignore")}`,
    );
    writeFileSync(join(dir, ".gitignore"), ".dev.vars\n.dev.vars.authtempo-tmp\n");
    const r = secret(dir, ["--write-env", ".dev.vars"]);
    expect(r.status, r.stderr).toBe(0);
    notShown(r, valueIn(readFileSync(join(dir, ".dev.vars"), "utf8")));
  });

  it("names the line of an env file in a subfolder, relative to the .gitignore of the repository", () => {
    const dir = repo("web/.env\n");
    mkdirSync(join(dir, "web"));
    const first = secret(join(dir, "web"), ["--write-env", ".env"]);
    expect(first.status).toBe(2);
    expect(last(first)).toBe(
      `stopped: git does not ignore ${join(dir, "web", ".env.authtempo-tmp")}, the file that the command writes first: add the line web/.env.authtempo-tmp to ${join(dir, ".gitignore")}`,
    );
    writeFileSync(join(dir, ".gitignore"), "web/.env\nweb/.env.authtempo-tmp\n");
    const r = secret(join(dir, "web"), ["--write-env", ".env"]);
    expect(r.status, r.stderr).toBe(0);
    notShown(r, valueIn(readFileSync(join(dir, "web", ".env"), "utf8")));
  });

  it("refuses a second run while the temp file of a run exists", () => {
    const dir = repo();
    writeFileSync(join(dir, ".dev.vars"), "AUTH_SECRET=\n");
    writeFileSync(join(dir, ".dev.vars.authtempo-tmp"), "");
    const tmp = join(dir, ".dev.vars.authtempo-tmp");
    refuses(
      dir,
      ".dev.vars",
      ["--write-env", ".dev.vars"],
      `${tmp} exists: another run writes ${join(dir, ".dev.vars")} now, or a run stopped before its end. Remove ${tmp} when no run is active`,
    );
    expect(readFileSync(tmp, "utf8")).toBe("");
  });

  it("refuses a name in another case than the name on the disk, on each kind of disk", () => {
    const dir = repo();
    writeFileSync(join(dir, ".dev.vars"), "AUTH_SECRET=\n");
    git(dir, "add", "-f", ".dev.vars");
    refuses(
      dir,
      ".dev.vars",
      ["--write-env", ".DEV.VARS"],
      DISK.foldsCase
        ? // A disk that ignores case: .DEV.VARS opens .dev.vars.
          `${join(dir, ".DEV.VARS")} is .dev.vars on the disk: give the name as the folder lists it`
        : // A disk that tells case apart: .DEV.VARS is a new file, and git tracks its twin.
          `git tracks ${join(dir, ".dev.vars")}, and a disk that ignores case or Unicode form reads it as ${join(dir, ".DEV.VARS")}: run git rm --cached .dev.vars, then run the command again`,
    );
    expect(existsSync(join(dir, ".DEV.VARS"))).toBe(DISK.foldsCase);
  });

  it("refuses each form of a line with a value, and names no value", () => {
    for (const line of [
      "AUTH_SECRET=an-old-value",
      "AUTH_SECRET: an-old-value",
      'export AUTH_SECRET="an-old-value"',
      "AUTH_SECRET = an-old-value",
    ]) {
      const dir = repo();
      writeFileSync(join(dir, ".dev.vars"), `${line}\n`);
      refuses(
        dir,
        ".dev.vars",
        ["--write-env", ".dev.vars"],
        `${join(dir, ".dev.vars")} gives AUTH_SECRET a value: the command replaces no secret, because a replaced secret locks out each second-factor user`,
      );
    }
  });

  it("refuses a comment on the line, a quoted value over more lines, two lines, and a link", () => {
    const cases: [string, string][] = [
      [
        "AUTH_SECRET= # fill me\n",
        "has a comment on the AUTH_SECRET line: move the comment to a line of its own",
      ],
      [
        'OTHER="line1\nAUTH_SECRET=\nline3"\n',
        "has a quoted value over more than one line at line 1: the command reads one line for each key, so it changes no byte",
      ],
      ["AUTH_SECRET=\nAUTH_SECRET=\n", "has 2 AUTH_SECRET lines: keep one"],
    ];
    for (const [text, says] of cases) {
      const dir = repo();
      writeFileSync(join(dir, ".env"), text);
      refuses(dir, ".env", ["--write-env", ".env"], `${join(dir, ".env")} ${says}`);
    }
    const dir = repo();
    const target = join(dir, "target.txt");
    writeFileSync(target, "AUTH_SECRET=\n");
    symlinkSync(target, join(dir, ".dev.vars"));
    refuses(
      dir,
      ".dev.vars",
      ["--write-env", ".dev.vars"],
      `${join(dir, ".dev.vars")} is a link: the command follows no link`,
    );
    expect(readFileSync(target, "utf8")).toBe("AUTH_SECRET=\n");
  });

  it("refuses --out, --version, or --operator beside it, an example file, and a missing folder, before any draw", async () => {
    const both =
      "--write-env writes AUTH_SECRET, the app secret of a new app: do not give --out, --version, or --operator";
    const cases: [string[], string][] = [
      [["--write-env", ".env", "--out", "s.txt"], both],
      [["--write-env", ".env", "--version", "1"], both],
      [["--write-env", ".env", "--operator"], both],
      [
        ["--write-env", ".dev.vars.example"],
        "--write-env names /work/.dev.vars.example, an example file that a repository keeps: give its copy, such as .dev.vars or .env",
      ],
      [
        ["--write-env", "no-such-folder/.env"],
        "stopped: the folder /work/no-such-folder does not exist",
      ],
    ];
    for (const [args, line] of cases) {
      let draws = 0;
      const io = fakeIo({
        run: async () => ({ status: 0, stdout: "true\n", stderr: "" }),
        random: (n) => {
          draws++;
          return new Uint8Array(n);
        },
      });
      expect(await main(["secret", ...args], io), args.join(" ")).toBe(2);
      expect(io.stderr[0], args.join(" ")).toBe(line);
      expect(io.stdout).toEqual([]);
      expect(draws, args.join(" ")).toBe(0);
    }
  });
});

// Fix round 2 of Task 5 (task-5-review-2.md). Each row runs the built bin
// with a real git, as above.
describe("authtempo secret --write-env: fix round 2", () => {
  /** A run that must refuse: exit 2, the stop line, and the file as it was. */
  const refusal = (dir: string, file: string, args: string[], line: string, env = {}) => {
    const path = join(dir, file);
    const before = existsSync(path) ? readFileSync(path, "utf8") : null;
    const r = secret(dir, args, env);
    expect(r.status, r.stderr).toBe(2);
    expect(last(r)).toBe(`stopped: ${line}`);
    expect(existsSync(path) ? readFileSync(path, "utf8") : null).toBe(before);
  };
  /** The command of the review in a repository: it stages each change and commits it. */
  const addAndCommit = (cwd: string) =>
    spawnSync("sh", ["-c", "git add -A && git commit -qm next"], {
      cwd,
      encoding: "utf8",
      env: { ...process.env, ...GIT_ENV, ...COMMIT_ENV },
    });
  /**
   * An outer repository with a folder web that is a repository of its own.
   * `tracked` names the files of web that the outer repository tracks, with -f.
   */
  const nested = (o: { tracked: string[]; webIgnore?: string; webExclude?: string }) => {
    const outer = fresh();
    const web = join(outer, "web");
    git(outer, "init", "-q");
    mkdirSync(web);
    writeFileSync(join(web, ".env"), "AUTH_SECRET=\nVITE_X=1\n");
    writeFileSync(join(web, "a.txt"), "a\n");
    if (o.webIgnore !== undefined) writeFileSync(join(web, ".gitignore"), o.webIgnore);
    for (const path of o.tracked) gitOut(outer, "add", "-f", path);
    gitOut(outer, "commit", "-qm", "first");
    git(web, "init", "-q");
    if (o.webExclude !== undefined) writeFileSync(join(web, ".git/info/exclude"), o.webExclude);
    return { outer, web };
  };

  it("R2-I1: refuses a file that an outer repository tracks, so the outer commit takes no value", () => {
    const { outer, web } = nested({
      tracked: ["web/.env", "web/.gitignore"],
      webIgnore: ".env*\n",
    });
    refusal(
      web,
      ".env",
      ["--write-env", ".env"],
      `git of ${outer} tracks ${join(web, ".env")}, so a commit there takes the secret: run git rm --cached on it there`,
    );
    addAndCommit(outer);
    expect(valueIn(atHead(outer, "web/.env") ?? "")).toBe("");
  });

  it("R2-I1: refuses a file that an outer repository does not ignore, so the outer commit takes no value", () => {
    // The outer repository tracks a.txt of web, so its git add -A also reads the new files of web.
    const { outer, web } = nested({ tracked: ["web/a.txt"], webExclude: ".env*\n" });
    refusal(
      web,
      ".env",
      ["--write-env", ".env"],
      `git of ${outer} would add ${join(web, ".env")}, so a commit there could take the secret: list it in the .gitignore of that repository`,
    );
    addAndCommit(outer);
    expect(valueIn(atHead(outer, "web/.env") ?? "")).toBe("");
  });

  it("R2-I1: writes when each outer repository ignores the file, and the outer commit then takes no value", () => {
    const { outer, web } = nested({
      tracked: ["web/a.txt", "web/.gitignore"],
      webIgnore: ".env*\n",
    });
    const r = secret(web, ["--write-env", ".env"]);
    expect(r.status, r.stderr).toBe(0);
    notShown(r, valueIn(readFileSync(join(web, ".env"), "utf8")));
    addAndCommit(outer);
    expect(atHead(outer, "web/.env")).toBeNull();
  });

  it("R2-M1: refuses the Bun form AUTH_SECRET : value", () => {
    const dir = repo();
    writeFileSync(join(dir, ".env"), "AUTH_SECRET : an-old-value\n");
    refusal(
      dir,
      ".env",
      ["--write-env", ".env"],
      `${join(dir, ".env")} gives AUTH_SECRET a value: the command replaces no secret, because a replaced secret locks out each second-factor user`,
    );
  });

  it("R2-M2: asks check-ignore with the case setting of the repository, as git add reads it", () => {
    const dir = repo(".env*\n!.ENV\n");
    git(dir, "config", "core.ignorecase", "true");
    writeFileSync(join(dir, ".env"), "AUTH_SECRET=\n");
    refusal(
      dir,
      ".env",
      ["--write-env", ".env"],
      `git does not ignore ${join(dir, ".env")}, so a commit could take the secret: list it in .gitignore first`,
    );
  });

  it("R2-M3: refuses a name in another Unicode form than the name on the disk, on each kind of disk", () => {
    const nfc = "café.env";
    const nfd = "café.env";
    const dir = repo("*.env*\n");
    git(dir, "config", "core.precomposeunicode", "false");
    writeFileSync(join(dir, nfc), "AUTH_SECRET=\n");
    git(dir, "add", "-f", nfc);
    refusal(
      dir,
      nfc,
      ["--write-env", nfd],
      DISK.foldsUnicode
        ? // A disk that ignores the Unicode form (APFS): the NFD name opens the NFC file.
          `${join(dir, nfd)} is ${nfc} on the disk: give the name as the folder lists it`
        : // A disk that keeps both forms apart: the NFD name is a new file, and git tracks its twin.
          `git tracks ${join(dir, nfc)}, and a disk that ignores case or Unicode form reads it as ${join(dir, nfd)}: run git rm --cached '${nfc}', then run the command again`,
    );
  });

  it("R2-M2 and R2-M3: refuses a name that a tracked path equals under case folding, with no file on the disk", () => {
    const dir = repo();
    writeFileSync(join(dir, ".ENV"), "AUTH_SECRET=\n");
    git(dir, "add", "-f", ".ENV");
    rmSync(join(dir, ".ENV"));
    refusal(
      dir,
      ".env",
      ["--write-env", ".env"],
      `git tracks ${join(dir, ".ENV")}, and a disk that ignores case or Unicode form reads it as ${join(dir, ".env")}: run git rm --cached .ENV, then run the command again`,
    );
  });

  // R2-M4: the git keys of the caller's env would point the proof at another
  // repository or index. With each one, the tracked .env must still refuse.
  const pointers: [string, (dir: string, other: string) => Record<string, string>][] = [
    ["GIT_DIR", (_dir, other) => ({ GIT_DIR: join(other, ".git") })],
    [
      "GIT_DIR and GIT_WORK_TREE",
      (_dir, other) => ({ GIT_DIR: join(other, ".git"), GIT_WORK_TREE: other }),
    ],
    ["GIT_INDEX_FILE", (dir) => ({ GIT_INDEX_FILE: join(dir, ".git", "no-such-index") })],
  ];
  for (const [name, env] of pointers)
    it(`R2-M4: removes ${name} of the caller's env, so the proof reads the repository of the folder`, () => {
      const dir = repo();
      writeFileSync(join(dir, ".env"), "AUTH_SECRET=\n");
      git(dir, "add", "-f", ".env");
      refusal(
        dir,
        ".env",
        ["--write-env", ".env"],
        `git tracks ${join(dir, ".env")}, so a commit takes the secret: run git rm --cached on it, and list it in .gitignore`,
        env(dir, repo()),
      );
    });

  it("T7: reads the user's global config, so its excludes file is part of the proof", () => {
    // git 2.54.0, read 2026-12-13: `git add -A` with this global config does not take
    // a file that only its excludes file ignores. So accepting the file is right.
    const dir = repo("");
    const excludes = join(fresh(), "excludes");
    writeFileSync(excludes, ".env*\n");
    const global = join(fresh(), "gitconfig");
    writeFileSync(global, `[core]\n\texcludesFile = ${excludes}\n`);
    writeFileSync(join(dir, ".env"), "AUTH_SECRET=\n");
    const r = secret(dir, ["--write-env", ".env"], { GIT_CONFIG_GLOBAL: global });
    expect(r.status, r.stderr).toBe(0);
    notShown(r, valueIn(readFileSync(join(dir, ".env"), "utf8")));
    const commit = spawnSync("sh", ["-c", "git add -A && git commit -qm next"], {
      cwd: dir,
      encoding: "utf8",
      env: { ...process.env, ...COMMIT_ENV, GIT_CONFIG_GLOBAL: global, GIT_CONFIG_NOSYSTEM: "1" },
    });
    expect(commit.status, commit.stderr).toBe(0);
    expect(atHead(dir, ".env")).toBeNull();
  });

  it("R2-M4: removes GIT_CONFIG_COUNT and its keys, so the proof reads no config of the env", () => {
    // A config key of the env would make a file look ignored that a plain git add takes.
    const plain = repo("");
    const excludes = join(fresh(), "excludes");
    writeFileSync(excludes, ".env*\n");
    writeFileSync(join(plain, ".env"), "AUTH_SECRET=\n");
    refusal(
      plain,
      ".env",
      ["--write-env", ".env"],
      `git does not ignore ${join(plain, ".env")}, so a commit could take the secret: list it in .gitignore first`,
      {
        GIT_CONFIG_COUNT: "1",
        GIT_CONFIG_KEY_0: "core.excludesFile",
        GIT_CONFIG_VALUE_0: excludes,
      },
    );
  });

  it("R2-M4: removes GIT_CEILING_DIRECTORIES, which would hide the repository of the folder", () => {
    const deep = repo();
    mkdirSync(join(deep, "sub"));
    writeFileSync(join(deep, "sub", ".env"), "AUTH_SECRET=\n");
    const r = secret(join(deep, "sub"), ["--write-env", ".env"], { GIT_CEILING_DIRECTORIES: deep });
    expect(r.status, r.stderr).toBe(0);
  });

  it("R2-M5: runs no fsmonitor command of the repository", () => {
    const dir = repo();
    const marker = join(fresh(), "fsmonitor-ran");
    const hook = join(fresh(), "fsmonitor.sh");
    writeFileSync(hook, `#!/bin/sh\ntouch "${marker}"\n`);
    chmodSync(hook, 0o755);
    git(dir, "config", "core.fsmonitor", hook);
    writeFileSync(join(dir, ".env"), "AUTH_SECRET=\n");
    const r = secret(dir, ["--write-env", ".env"]);
    expect(r.status, r.stderr).toBe(0);
    expect(existsSync(marker)).toBe(false);
  });

  it("R2-M8: refuses a file that starts with a byte order mark", () => {
    const dir = repo();
    // The mark by its code point, so no editor or formatter hides it.
    writeFileSync(join(dir, ".env"), `${String.fromCodePoint(0xfeff)}AUTH_SECRET=\nA=1\n`);
    refusal(
      dir,
      ".env",
      ["--write-env", ".env"],
      `${join(dir, ".env")} starts with a byte order mark, and Node does not read its first line: remove the mark, and run the command again`,
    );
  });
});

// Fix round 3 of Task 5 (task-5-review-3.md, ruling T8): the proof asks git
// the outcome question (`git add --dry-run`) with the path as the disk holds it.
describe("authtempo secret --write-env: fix round 3", () => {
  const refusal = (dir: string, file: string, args: string[], line: string) => {
    const path = join(dir, file);
    const before = existsSync(path) ? readFileSync(path, "utf8") : null;
    const r = secret(dir, args);
    expect(r.status, r.stderr).toBe(2);
    expect(last(r)).toBe(`stopped: ${line}`);
    expect(existsSync(path) ? readFileSync(path, "utf8") : null).toBe(before);
  };
  const addAndCommit = (cwd: string) =>
    spawnSync("sh", ["-c", "git add -A && git commit -qm next"], {
      cwd,
      encoding: "utf8",
      env: { ...process.env, ...GIT_ENV, ...COMMIT_ENV },
    });
  /** The review state of R2-I1: the outer tracks web/.env, web ignores .env*, then git init in web. */
  const tracksWeb = () => {
    const outer = fresh();
    const web = join(outer, "web");
    git(outer, "init", "-q");
    mkdirSync(web);
    writeFileSync(join(web, ".env"), "AUTH_SECRET=\nVITE_X=1\n");
    writeFileSync(join(web, ".gitignore"), ".env*\n");
    gitOut(outer, "add", "-A");
    gitOut(outer, "add", "-f", "web/.env");
    gitOut(outer, "commit", "-qm", "first");
    git(web, "init", "-q");
    return { outer, web };
  };

  it("R3-I1 input 1: refuses WEB/.env for a folder web on each kind of disk, so the outer commit takes no value", () => {
    const { outer, web } = tracksWeb();
    refusal(
      outer,
      "web/.env",
      ["--write-env", "WEB/.env"],
      DISK.foldsCase
        ? // A disk that ignores case (APFS of macOS): WEB is the folder web.
          `git of ${outer} tracks ${join(web, ".env")}, so a commit there takes the secret: run git rm --cached on it there`
        : // A disk that tells case apart (ext4 of the Linux CI): there is no folder WEB.
          `the folder ${join(outer, "WEB")} does not exist`,
    );
    addAndCommit(outer);
    expect(valueIn(atHead(outer, "web/.env") ?? "")).toBe("");
  });

  it("R3-I1 input 2: refuses .ENV on each kind of disk when the outer tracks web/.env and the file is gone, so the outer commit takes no value", () => {
    const { outer, web } = tracksWeb();
    rmSync(join(web, ".env"));
    refusal(
      web,
      ".ENV",
      ["--write-env", ".ENV"],
      DISK.foldsCase
        ? // A disk that ignores case: .ENV is the tracked web/.env of the outer repository.
          `git of ${outer} tracks ${join(web, ".env")}, and a disk that ignores case or Unicode form reads it as ${join(web, ".ENV")}: in ${outer}, run git rm --cached web/.env, then run the command again`
        : // A disk that tells case apart: .ENV is another file, and .env* of web does not match it.
          `git does not ignore ${join(web, ".ENV")}, so a commit could take the secret: list it in .gitignore first`,
    );
    expect(existsSync(join(web, ".ENV"))).toBe(false);
    addAndCommit(outer);
    expect(valueIn(atHead(outer, "web/.env") ?? "")).toBe("");
    expect(atHead(outer, "web/.ENV")).toBeNull();
  });

  // R3-M1: a .git file that names no repository is no repository at its level, and the
  // walk goes on above it. The walk reads the file, not the message of git (which differs
  // between git 2.54.0 of macOS and git 2.56.1 of the Linux CI). One row for each form.
  const brokenGitFiles: [string, (top: string) => string][] = [
    ["a .git file whose gitdir is missing", (top) => `gitdir: ${join(top, "no-such-gitdir")}\n`],
    ["an empty .git file", () => ""],
    ["a .git file with no gitdir: line", () => "not a gitdir line\n"],
  ];
  for (const [form, text] of brokenGitFiles)
    it(`R3-M1: walks past ${form}, to the repository above`, () => {
      const top = fresh();
      const mid = join(top, "J2");
      const web = join(mid, "web");
      git(top, "init", "-q");
      mkdirSync(web, { recursive: true });
      writeFileSync(join(web, ".env"), "AUTH_SECRET=\n");
      writeFileSync(join(web, "a.txt"), "a\n");
      gitOut(top, "add", "-f", "J2/web/.env", "J2/web/a.txt");
      gitOut(top, "commit", "-qm", "first");
      writeFileSync(join(mid, ".git"), text(top));
      git(web, "init", "-q");
      writeFileSync(join(web, ".gitignore"), ".env*\n");
      refusal(
        web,
        ".env",
        ["--write-env", ".env"],
        `git of ${top} tracks ${join(web, ".env")}, so a commit there takes the secret: run git rm --cached on it there`,
      );
      addAndCommit(top);
      expect(valueIn(atHead(top, "J2/web/.env") ?? "")).toBe("");
    });

  it("R3-M2: writes when the outer tracks nothing in the inner repository, and the outer commit takes no value", () => {
    const outer = fresh();
    const web = join(outer, "web");
    git(outer, "init", "-q");
    writeFileSync(join(outer, "r.txt"), "r\n");
    gitOut(outer, "add", "-A");
    gitOut(outer, "commit", "-qm", "first");
    mkdirSync(web);
    git(web, "init", "-q");
    writeFileSync(join(web, ".git/info/exclude"), ".env*\n");
    writeFileSync(join(web, "x.txt"), "x\n");
    gitOut(web, "add", "-A");
    gitOut(web, "commit", "-qm", "web");
    const r = secret(web, ["--write-env", ".env"]);
    expect(r.status, r.stderr).toBe(0);
    notShown(r, valueIn(readFileSync(join(web, ".env"), "utf8")));
    addAndCommit(outer);
    expect(atHead(outer, "web/.env")).toBeNull();
  });

  it("R3-M5: fills an empty colon slot in the = form, which node --env-file reads", () => {
    const dir = repo();
    writeFileSync(join(dir, ".env"), "AUTH_SECRET :\nA=1\n");
    const r = secret(dir, ["--write-env", ".env"]);
    expect(r.status, r.stderr).toBe(0);
    const read = spawnSync(
      process.execPath,
      [
        "--env-file=.env",
        "-e",
        "process.stdout.write(String((process.env.AUTH_SECRET ?? '').length))",
      ],
      { cwd: dir, encoding: "utf8" },
    );
    expect(read.stdout).toBe("43");
  });

  it("R3-M6: walks past a bare repository above the project", () => {
    const top = fresh();
    const bare = join(top, "I.git");
    git(top, "init", "-q", "--bare", "I.git");
    const proj = join(bare, "proj");
    mkdirSync(proj);
    git(proj, "init", "-q");
    writeFileSync(join(proj, ".gitignore"), ".env*\n");
    const r = secret(proj, ["--write-env", ".env"]);
    expect(r.status, r.stderr).toBe(0);
  });

  it("T8: refuses when an outer repository would add the temp file, which holds the value before the rename", () => {
    const outer = fresh();
    const web = join(outer, "web");
    git(outer, "init", "-q");
    mkdirSync(web);
    writeFileSync(join(web, "a.txt"), "a\n");
    writeFileSync(join(outer, ".gitignore"), "web/.env\n");
    gitOut(outer, "add", "-A");
    gitOut(outer, "commit", "-qm", "first");
    git(web, "init", "-q");
    writeFileSync(join(web, ".git/info/exclude"), ".env*\n");
    writeFileSync(join(web, ".env"), "AUTH_SECRET=\n");
    refusal(
      web,
      ".env",
      ["--write-env", ".env"],
      `git of ${outer} would add ${join(web, ".env.authtempo-tmp")}, the file that the command writes first: list it in the .gitignore of that repository`,
    );
    expect(existsSync(join(web, ".env.authtempo-tmp"))).toBe(false);
  });

  it("T8: refuses a new file when an outer repository ignores only its temp file, so the outer commit takes no value", () => {
    const outer = fresh();
    const web = join(outer, "web");
    git(outer, "init", "-q");
    mkdirSync(web);
    writeFileSync(join(web, "a.txt"), "a\n");
    writeFileSync(join(outer, ".gitignore"), "*.authtempo-tmp\n");
    gitOut(outer, "add", "-A");
    gitOut(outer, "commit", "-qm", "first");
    git(web, "init", "-q");
    // The outer repository reads web/.gitignore too, but not web/.git/info/exclude.
    writeFileSync(join(web, ".git/info/exclude"), ".env*\n");
    refusal(
      web,
      ".env",
      ["--write-env", ".env"],
      `git of ${outer} ignores ${join(web, ".env")} and its temp file ${join(web, ".env.authtempo-tmp")} in two ways: list both in the .gitignore of that repository`,
    );
    addAndCommit(outer);
    expect(atHead(outer, "web/.env")).toBeNull();
  });
});

// Fix round 4 of Task 5 (task-5-review-4.md, ruling T9): the twin check reads
// the whole index, and git status of each repository is the net behind the proof.
describe("authtempo secret --write-env: fix round 4", () => {
  const refusal = (dir: string, file: string, args: string[], line: string) => {
    const path = join(dir, file);
    const before = existsSync(path) ? readFileSync(path, "utf8") : null;
    const r = secret(dir, args);
    expect(r.status, r.stderr).toBe(2);
    expect(last(r)).toBe(`stopped: ${line}`);
    expect(existsSync(path) ? readFileSync(path, "utf8") : null).toBe(before);
    expect(existsSync(`${path}.authtempo-tmp`)).toBe(false);
  };
  /** Each AUTH_SECRET value in a blob of the HEAD commit: by object id, so no path form matters. */
  const valuesAtHead = (cwd: string) => {
    const env = { ...process.env, ...GIT_ENV };
    const tree = spawnSync("git", ["ls-tree", "-r", "-z", "HEAD"], { cwd, encoding: "utf8", env });
    return tree.stdout
      .split("\0")
      .filter((e) => / blob /.test(e))
      .map((e) => e.split(" ")[2]?.split("\t")[0] ?? "")
      .map(
        (oid) => spawnSync("git", ["cat-file", "-p", oid], { cwd, encoding: "utf8", env }).stdout,
      )
      .map(valueIn)
      .filter((v) => v !== "");
  };
  /** The two commits of a reader: `git add -A && git commit`, then `git commit -a`. Neither holds a value. */
  const commitsHoldNoValue = (cwd: string) => {
    for (const command of ["git add -A && git commit -qm next", "git commit -qam again"]) {
      spawnSync("sh", ["-c", command], {
        cwd,
        encoding: "utf8",
        env: { ...process.env, ...GIT_ENV, ...COMMIT_ENV },
      });
      expect(valuesAtHead(cwd), command).toEqual([]);
    }
  };
  const NFC = "café";
  const NFD = "café";
  /** Renames a folder through a third name, so a disk that ignores case or Unicode form renames it too. */
  const rename = (from: string, to: string) => {
    renameSync(from, `${from}-moving`);
    renameSync(`${from}-moving`, to);
  };
  const twin = (of: string, top: string, tracked: string, file: string, outer: boolean) =>
    `${of} tracks ${join(top, tracked)}, and a disk that ignores case or Unicode form reads it as ${file}: ${outer ? `in ${top}, ` : ""}run git rm --cached ${shellPath(tracked)}, then run the command again`;

  it("R4-I1 input 1: refuses web/.env when the one repository tracks WEB/.env, after mv WEB web", () => {
    const top = fresh();
    git(top, "init", "-q");
    mkdirSync(join(top, "WEB"));
    writeFileSync(join(top, "WEB/.env"), "AUTH_SECRET=\nVITE_X=1\n");
    writeFileSync(join(top, ".gitignore"), ".env*\n");
    gitOut(top, "add", ".gitignore");
    gitOut(top, "add", "-f", "WEB/.env");
    gitOut(top, "commit", "-qm", "first");
    rename(join(top, "WEB"), join(top, "web"));
    const file = join(realpathSync.native(join(top, "web")), ".env");
    refusal(
      top,
      "web/.env",
      ["--write-env", "web/.env"],
      twin("git", top, "WEB/.env", file, false),
    );
    commitsHoldNoValue(top);
  });

  it("R4-I1 input 2: refuses .env in web when the outer tracks WEB/.env, after mv WEB web", () => {
    const outer = fresh();
    git(outer, "init", "-q");
    mkdirSync(join(outer, "WEB"));
    writeFileSync(join(outer, "WEB/.env"), "AUTH_SECRET=\nVITE_X=1\n");
    gitOut(outer, "add", "-f", "WEB/.env");
    gitOut(outer, "commit", "-qm", "first");
    rename(join(outer, "WEB"), join(outer, "web"));
    const web = join(outer, "web");
    git(web, "init", "-q");
    writeFileSync(join(web, ".gitignore"), ".env*\n");
    const file = join(realpathSync.native(web), ".env");
    refusal(
      web,
      ".env",
      ["--write-env", ".env"],
      twin(`git of ${outer}`, outer, "WEB/.env", file, true),
    );
    commitsHoldNoValue(outer);
  });

  it("R4-I1 input 3: refuses .env when the outer index holds the folder in NFD and the disk in NFC", () => {
    const outer = fresh();
    git(outer, "init", "-q");
    mkdirSync(join(outer, NFD));
    writeFileSync(join(outer, NFD, ".env"), "AUTH_SECRET=\nVITE_X=1\n");
    gitOut(outer, "-c", "core.precomposeunicode=false", "add", "-f", `${NFD}/.env`);
    gitOut(outer, "-c", "core.precomposeunicode=false", "commit", "-qm", "first");
    rename(join(outer, NFD), join(outer, NFC));
    const web = join(outer, NFC);
    git(web, "init", "-q");
    writeFileSync(join(web, ".gitignore"), ".env*\n");
    const file = join(realpathSync.native(web), ".env");
    refusal(
      web,
      ".env",
      ["--write-env", ".env"],
      twin(`git of ${outer}`, outer, `${NFD}/.env`, file, true),
    );
    commitsHoldNoValue(outer);
  });

  it("R4-I1 input 4: refuses .env in an NFD folder when the outer tracks NFC/.ENV and the file is gone", () => {
    const outer = fresh();
    git(outer, "init", "-q");
    mkdirSync(join(outer, NFC));
    writeFileSync(join(outer, NFC, ".ENV"), "AUTH_SECRET=\nVITE_X=1\n");
    gitOut(outer, "add", "-f", `${NFC}/.ENV`);
    gitOut(outer, "commit", "-qm", "first");
    rmSync(join(outer, NFC, ".ENV"));
    rename(join(outer, NFC), join(outer, NFD));
    const web = join(outer, NFD);
    git(web, "init", "-q");
    writeFileSync(join(web, ".gitignore"), ".env*\n");
    const file = join(realpathSync.native(web), ".env");
    refusal(
      web,
      ".env",
      ["--write-env", ".env"],
      twin(`git of ${outer}`, outer, `${NFC}/.ENV`, file, true),
    );
    commitsHoldNoValue(outer);
  });

  // R4-M1: git stops its own search at a mount point, but git add -A of a
  // repository above it takes the files on the mounted disk. A disk image
  // needs hdiutil of macOS, so the row runs on macOS only (not on the Linux CI).
  it.skipIf(process.platform !== "darwin")(
    "R4-M1: walks past a mount point to the repository above it",
    () => {
      const outer = fresh();
      git(outer, "init", "-q");
      const mnt = join(outer, "mnt");
      mkdirSync(mnt);
      const image = join(fresh(), "disk.dmg");
      const made = spawnSync("hdiutil", [
        "create",
        "-quiet",
        "-size",
        "8m",
        "-fs",
        "APFS",
        "-volname",
        "t5r4",
        image,
      ]);
      expect(made.status, String(made.stderr)).toBe(0);
      const attach = spawnSync("hdiutil", [
        "attach",
        "-quiet",
        "-nobrowse",
        "-mountpoint",
        mnt,
        image,
      ]);
      expect(attach.status, String(attach.stderr)).toBe(0);
      try {
        const web = join(mnt, "web");
        mkdirSync(web);
        writeFileSync(join(web, "a.txt"), "a\n");
        gitOut(outer, "add", "-f", "mnt/web/a.txt");
        gitOut(outer, "commit", "-qm", "first");
        git(web, "init", "-q");
        writeFileSync(join(web, ".git/info/exclude"), ".env*\n");
        refusal(
          web,
          ".env",
          ["--write-env", ".env"],
          `git of ${outer} would add ${join(web, ".env.authtempo-tmp")}, the file that the command writes first: list it in the .gitignore of that repository`,
        );
        commitsHoldNoValue(outer);
        // No repository on the mounted disk: the repository above it holds the folder, and
        // its .gitignore proves the file. With no GIT_DISCOVERY_ACROSS_FILESYSTEM, git finds
        // no work tree there, and the command refuses with no cause.
        const app = join(mnt, "app");
        mkdirSync(app);
        writeFileSync(join(outer, ".gitignore"), ".env*\n");
        const r = secret(app, ["--write-env", ".env"]);
        expect(r.status, r.stderr).toBe(0);
        commitsHoldNoValue(outer);
      } finally {
        spawnSync("hdiutil", ["detach", "-quiet", "-force", mnt]);
      }
    },
  );

  it("R4-M2: writes while another git command holds the index lock", () => {
    const dir = repo();
    writeFileSync(join(dir, ".git/index.lock"), "");
    const r = secret(dir, ["--write-env", ".env"]);
    expect(r.status, r.stderr).toBe(0);
    expect(valueIn(readFileSync(join(dir, ".env"), "utf8"))).toMatch(VALUE);
  });

  it("R4-M2: writes no index, so it takes no index lock from a git command of the user", () => {
    const dir = repo();
    writeFileSync(join(dir, "a.txt"), "a\n");
    gitOut(dir, "add", "-A");
    gitOut(dir, "commit", "-qm", "first");
    // A new mtime with the same text: a git status that may write refreshes the index for it.
    const later = new Date(Date.now() + 5000);
    utimesSync(join(dir, "a.txt"), later, later);
    const index = readFileSync(join(dir, ".git/index"));
    const r = secret(dir, ["--write-env", ".env"]);
    expect(r.status, r.stderr).toBe(0);
    expect(readFileSync(join(dir, ".git/index")).equals(index)).toBe(true);
  });

  it("R4-M2: writes in a repository whose .git folder has no write bit", () => {
    const dir = repo();
    chmodSync(join(dir, ".git"), 0o555);
    try {
      const r = secret(dir, ["--write-env", ".env"]);
      expect(r.status, r.stderr).toBe(0);
    } finally {
      chmodSync(join(dir, ".git"), 0o755);
    }
  });

  it("R4-M4: refuses a folder in a submodule that is not checked out", () => {
    const dir = repo();
    gitOut(dir, "add", ".gitignore");
    gitOut(dir, "commit", "-qm", "first");
    const head = gitOut(dir, "rev-parse", "HEAD").trim();
    gitOut(dir, "update-index", "--add", "--cacheinfo", `160000,${head},s0`);
    gitOut(dir, "commit", "-qm", "gitlink");
    mkdirSync(join(dir, "s0"));
    refusal(
      dir,
      "s0/.env",
      ["--write-env", "s0/.env"],
      `${join(dir, "s0")} is in the submodule s0 of ${dir}, which is not checked out: run git submodule update --init first`,
    );
  });

  it("R4-M4: writes in a checked-out submodule that ignores the file, and the outer commit takes the gitlink only", () => {
    // The outer repository holds web as a gitlink (mode 160000), found from its index, not
    // from the text "is in submodule" of git. Its commit takes the gitlink, never a file of web.
    const outer = fresh();
    git(outer, "init", "-q");
    const web = join(outer, "web");
    mkdirSync(web);
    git(web, "init", "-q");
    writeFileSync(join(web, ".gitignore"), ".env*\n");
    gitOut(web, "add", ".gitignore");
    gitOut(web, "commit", "-qm", "web");
    const head = gitOut(web, "rev-parse", "HEAD").trim();
    gitOut(outer, "update-index", "--add", "--cacheinfo", `160000,${head},web`);
    gitOut(outer, "commit", "-qm", "gitlink");
    const r = secret(web, ["--write-env", ".env"]);
    expect(r.status, r.stderr).toBe(0);
    commitsHoldNoValue(outer);
    expect(atHead(outer, "web/.env")).toBeNull();
  });
});

/**
 * Ruling T14 (c) of the final review: step 4 of the guide for an existing app, run as
 * written. The app has a .gitignore with neither line. The test reads the two sh fences of
 * the step: the checks, then the secret step. It adds each name of the check-ignore line to
 * .gitignore as its own line, as the step tells, runs each check, and then runs the secret
 * step with the built bin in place of `pnpm exec authtempo`. A commit of the whole tree then
 * takes no value.
 */
describe("authtempo secret --write-env: step 4 of the guide for an existing app", () => {
  const GUIDE = join(REPO, "apps/site/src/content/docs/docs/guides/existing-app.mdx");
  /** The lines of each sh fence of step 4 of the guide. */
  const fences = () => {
    const text = readFileSync(GUIDE, "utf8");
    const step = text.slice(text.indexOf("\n4. "), text.indexOf("\n5. "));
    return [...step.matchAll(/^```sh\n([\s\S]*?)^```$/gm)].map((m) =>
      (m[1] ?? "").split("\n").filter((l) => l !== ""),
    );
  };

  it("reaches a value in .env that a commit of the whole tree does not take", () => {
    const [checks = [], write = []] = fences();
    const ignore = checks.find((l) => l.startsWith("git check-ignore "));
    expect(ignore, "the checks hold a git check-ignore line").toBeDefined();
    const names = (ignore ?? "").split(" ").slice(2);
    const dir = repo("node_modules\n");
    writeFileSync(join(dir, "package.json"), '{ "name": "app", "private": true }\n');
    gitOut(dir, "add", "-A");
    gitOut(dir, "commit", "-q", "-m", "app");
    // The step: add each missing name to .gitignore as its own line.
    writeFileSync(join(dir, ".gitignore"), `node_modules\n${names.join("\n")}\n`);
    // The first check must print an error: git does not track .env.
    const tracked = spawnSync("git", ["ls-files", "--error-unmatch", ".env"], {
      cwd: dir,
      encoding: "utf8",
      env: { ...process.env, ...GIT_ENV },
    });
    expect(checks[0]).toBe("git ls-files --error-unmatch .env");
    expect(tracked.status).toBe(1);
    // The second check must print each name, one on each line.
    expect(linesOf(gitOut(dir, ...(ignore ?? "").split(" ").slice(1)))).toEqual(names);
    expect(write).toEqual(["pnpm exec authtempo secret --write-env .env"]);
    const r = secret(dir, (write[0] ?? "").split(" ").slice(4));
    expect(r.status, r.stderr).toBe(0);
    const value = valueIn(readFileSync(join(dir, ".env"), "utf8"));
    notShown(r, value);
    gitOut(dir, "add", "-A");
    gitOut(dir, "commit", "-q", "-m", "after the secret step");
    expect(atHead(dir, ".env")).toBeNull();
    expect(gitOut(dir, "log", "-p", "--all")).not.toContain(value);
  });
});

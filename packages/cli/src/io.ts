import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import {
  chmodSync,
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { dirname } from "node:path";
import { createInterface } from "node:readline/promises";
import type { DatabaseKeyAgreement, KeyAgreement } from "./checks.js";
import { type ProbeTarget, probeKeyAgreement } from "./key-agreement.js";
import { type DatabaseProbeTarget, probeDatabaseKeyAgreement } from "./starttls.js";

/** The answer of a child process. */
export interface RunResult {
  status: number;
  stdout: string;
  stderr: string;
}

/**
 * Every effect of the CLI goes through this port (spec 19): the output
 * lines, the files, the environment, the network, the child processes, and
 * the prompt. A test passes a fake; `nodeIo` is the real one. Paths are
 * absolute: a command resolves a flag's path against `cwd`.
 */
export interface Io {
  out(line: string): void;
  err(line: string): void;
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly cwd: string;
  readonly stdinIsTTY: boolean;
  readFile(path: string): string;
  readStdin(): string;
  exists(path: string): boolean;
  /**
   * The path with each link resolved, and each name as the disk holds it
   * (realpathSync.native: on a disk that ignores case, WEB becomes web). The
   * path must exist.
   */
  realpath(path: string): string;
  /** The mode bits of a file (mode & 0o777). The path must exist. */
  fileMode(path: string): number;
  listDir(path: string): string[];
  /** Makes the folders on the way, and refuses a file that exists. */
  writeNew(path: string, text: string): void;
  writePrivate(path: string, text: string): void;
  /** The one write over a file that exists: authtempo mcp and authtempo upgrade call it. Mode 0644, or the old mode when it is narrower. */
  replaceFile(path: string, text: string): void;
  /**
   * A new file with mode 0600 (plan 11c2): `authtempo secret --out` writes
   * only through it. It refuses any path that exists, a link too, and makes
   * no folder on the way, so `--out` never replaces a secret file.
   */
  writeNewPrivate(path: string, text: string): void;
  /**
   * `authtempo secret --write-env` only (Task 5 of the tutorials plan). It
   * creates `tmp` with O_EXCL and mode 0600 first: the lock. A second run
   * then stops with EEXIST, also when a killed run left `tmp`. Then it reads
   * `path` (null when missing), waits for `make(old)` (the git proof runs
   * there, with `tmp` on the disk), writes its text into `tmp`, and renames
   * `tmp` over `path`. A throw of `make` or of the write removes `tmp`.
   * Then it waits for `verify` (ruling T9: git status after the write). A
   * throw of `verify` puts `path` back to its old bytes, or removes it when
   * it was missing, and throws again. When that fails too, it throws an
   * error with the code ROLLBACK.
   * Optional: an io with no such write (the MCP server) cannot run the flag.
   */
  replaceLocked?(
    path: string,
    tmp: string,
    make: (old: string | null) => Promise<string>,
    verify?: () => Promise<void>,
  ): Promise<void>;
  /** `n` bytes of the Web Crypto source (plan 11c2): the value of `authtempo secret`. */
  randomBytes(n: number): Uint8Array;
  /** The Node version, the platform, and the architecture of the process (plan 11c2): the runtime part of `authtempo info`. */
  readonly runtime: { readonly node: string; readonly platform: string; readonly arch: string };
  fetch(url: string, init: RequestInit): Promise<Response>;
  /** One TLS handshake with a host, for the `key_agreement` check of `authtempo check`. */
  keyAgreement(target: ProbeTarget): Promise<KeyAgreement>;
  /**
   * One preamble and one TLS handshake with a Postgres or a MySQL host, for
   * the outbound check of `authtempo check` (plan q1). It sends no credential.
   */
  databaseKeyAgreement(target: DatabaseProbeTarget): Promise<DatabaseKeyAgreement>;
  /**
   * A child process. `unsetEnv` names keys of the process env that the child
   * does not get; a key that ends in * is a prefix (the git calls of
   * src/git.ts).
   */
  run(
    command: string,
    args: readonly string[],
    options: {
      cwd: string;
      env?: Readonly<Record<string, string>>;
      unsetEnv?: readonly string[];
    },
  ): Promise<RunResult>;
  confirm(question: string): Promise<boolean>;
  /**
   * One line that a person types after the question (plan 12f2 Task 6):
   * the user id that `users delete` asks for. The question goes to stderr.
   */
  prompt(question: string): Promise<string>;
}

/**
 * Writes a file that only its owner can read (mode 0600). The text goes to a
 * new file in the same directory and is renamed over the target, so a target
 * that exists with a wider mode never holds the new text: writeFileSync's mode
 * applies only to a file it creates (moved from the import CLI, review M-2).
 */
export function writePrivate(path: string, text: string): void {
  const tmp = `${path}.${randomBytes(6).toString("hex")}.tmp`;
  try {
    writeFileSync(tmp, text, { mode: 0o600, flag: "wx" });
    renameSync(tmp, path);
  } catch (e) {
    rmSync(tmp, { force: true });
    throw e;
  }
}

/**
 * Replaces a file that exists. An editor config is shared by the people and
 * the tools of the project, so it must stay readable: mode 0644. A file that
 * its owner made narrower keeps its own mode (plan 11e ruling 5, amended).
 * An example is a 0600 .mcp.json with a token of another server. The write
 * has the pattern of writePrivate. The text goes to a new file in the same
 * directory and is renamed over the target, so a reader never sees half a file.
 */
export function replaceFile(path: string, text: string): void {
  const old = statSync(path).mode & 0o777;
  const mode = (old & ~0o644) === 0 ? old : 0o644;
  const tmp = `${path}.${randomBytes(6).toString("hex")}.tmp`;
  try {
    writeFileSync(tmp, text, { mode, flag: "wx" });
    // The umask can take bits from the mode of a new file, so the mode is set again.
    chmodSync(tmp, mode);
    renameSync(tmp, path);
  } catch (e) {
    rmSync(tmp, { force: true });
    throw e;
  }
}

/** The real io: the process's streams, files, environment, fetch, and child processes. */
export function nodeIo(): Io {
  return {
    out: (line) => {
      process.stdout.write(`${line}\n`);
    },
    err: (line) => {
      process.stderr.write(`${line}\n`);
    },
    env: process.env,
    cwd: process.cwd(),
    stdinIsTTY: process.stdin.isTTY === true,
    readFile: (path) => readFileSync(path, "utf8"),
    readStdin: () => readFileSync(0, "utf8"),
    exists: (path) => existsSync(path),
    realpath: (path) => realpathSync.native(path),
    fileMode: (path) => statSync(path).mode & 0o777,
    listDir: (path) => readdirSync(path),
    writeNew(path, text) {
      mkdirSync(dirname(path), { recursive: true });
      writeFileSync(path, text, { flag: "wx" });
    },
    writePrivate,
    replaceFile,
    // `wx` is O_CREAT and O_EXCL: it refuses any path that exists. It refuses
    // a link too, and a link to a missing file. So `secret --out` never
    // replaces a secret file. The umask can only narrow the mode.
    // `writePrivate` renames over its target, so `--out` must not use it.
    // `--write-env` uses replaceLocked: it renames over a file whose
    // AUTH_SECRET line it read as empty under the lock.
    writeNewPrivate: (path, text) => {
      writeFileSync(path, text, { flag: "wx", mode: 0o600 });
    },
    async replaceLocked(path, tmp, make, verify) {
      // The lock: O_EXCL, mode 0600. The temp file is in the folder of the
      // file, so the rename stays on one device and is atomic.
      const fd = openSync(tmp, "wx", 0o600);
      let renamed = false;
      // The old bytes, so a rollback gives back the same bytes, also with no valid UTF-8.
      const old = existsSync(path) ? readFileSync(path) : null;
      try {
        writeFileSync(fd, await make(old === null ? null : old.toString("utf8")));
        closeSync(fd);
        renameSync(tmp, path);
        renamed = true;
      } finally {
        if (!renamed) {
          try {
            closeSync(fd);
          } catch {}
          rmSync(tmp, { force: true });
        }
      }
      if (verify === undefined) return;
      try {
        await verify();
      } catch (e) {
        try {
          if (old === null) rmSync(path, { force: true });
          else writeFileSync(path, old);
        } catch {
          throw Object.assign(new Error(`cannot put ${path} back`), { code: "ROLLBACK" });
        }
        throw e;
      }
    },
    // The Web Crypto source, with no seed and no fallback.
    randomBytes: (n) => globalThis.crypto.getRandomValues(new Uint8Array(n)),
    runtime: { node: process.version, platform: process.platform, arch: process.arch },
    fetch: (url, init) => fetch(url, init),
    keyAgreement: (target) => probeKeyAgreement(target),
    databaseKeyAgreement: (target) => probeDatabaseKeyAgreement(target),
    run: (command, args, options) =>
      new Promise((done, fail) => {
        const env: Record<string, string | undefined> = { ...process.env, ...options.env };
        const unset = options.unsetEnv ?? [];
        for (const key of Object.keys(env))
          if (unset.some((u) => (u.endsWith("*") ? key.startsWith(u.slice(0, -1)) : key === u)))
            delete env[key];
        // stdin is closed: a child that asks a question reads the end of input.
        const child = spawn(command, [...args], {
          cwd: options.cwd,
          env,
          stdio: ["ignore", "pipe", "pipe"],
        });
        let stdout = "";
        let stderr = "";
        child.stdout.setEncoding("utf8").on("data", (d: string) => {
          stdout += d;
        });
        child.stderr.setEncoding("utf8").on("data", (d: string) => {
          stderr += d;
        });
        child.on("error", fail);
        child.on("close", (status) => done({ status: status ?? -1, stdout, stderr }));
      }),
    async confirm(question) {
      // The question goes to stderr, so stdout keeps the result only.
      const rl = createInterface({ input: process.stdin, output: process.stderr });
      try {
        return /^y(es)?$/i.test((await rl.question(`${question} [y/N] `)).trim());
      } finally {
        rl.close();
      }
    },
    async prompt(question) {
      const rl = createInterface({ input: process.stdin, output: process.stderr });
      try {
        return await rl.question(`${question} `);
      } finally {
        rl.close();
      }
    },
  };
}

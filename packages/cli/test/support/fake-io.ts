import type { DatabaseKeyAgreement, KeyAgreement } from "../../src/checks.js";
import type { Io, RunResult } from "../../src/io.js";
import type { ProbeTarget } from "../../src/key-agreement.js";
import type { DatabaseProbeTarget } from "../../src/starttls.js";
import { HYBRID } from "./deployment.js";

export interface FakeIo extends Io {
  readonly stdout: string[];
  readonly stderr: string[];
  readonly files: Map<string, string>;
  /** Each path that readFile read, in order. */
  readonly reads: string[];
  readonly requests: { url: string; method: string; headers: Headers }[];
  /** Each target of a TLS probe, in order. A database target has its `protocol`. */
  readonly probes: (ProbeTarget | DatabaseProbeTarget)[];
}

/**
 * A memory io for the command tests (plan 11c). Paths are absolute keys of
 * `files`; `cwd` is /work. A fetch with no `fetch` option fails as a host
 * that gives no answer.
 */
export function fakeIo(
  o: {
    env?: Record<string, string>;
    files?: Record<string, string>;
    stdin?: string;
    stdinIsTTY?: boolean;
    cwd?: string;
    /** The mode of a file by its path; a file with no entry has mode 0600. */
    modes?: Record<string, number>;
    answer?: boolean;
    /** The line that `prompt` answers. The default is the empty line. */
    typed?: string;
    fetch?: (url: string, init: RequestInit) => Promise<Response>;
    /**
     * The answer of the TLS probe. The default is HYBRID of deployment.ts:
     * the hybrid group with TLS 1.3.
     */
    keyAgreement?: (target: ProbeTarget) => Promise<KeyAgreement>;
    /** The answer of the database probe (plan q1). The default is HYBRID too. */
    databaseKeyAgreement?: (target: DatabaseProbeTarget) => Promise<DatabaseKeyAgreement>;
    run?: (command: string, args: readonly string[], cwd: string) => Promise<RunResult>;
    /** The random bytes of `randomBytes`. The default fills each byte from a counter, so a test can predict it. */
    random?: (n: number) => Uint8Array;
  } = {},
): FakeIo {
  const stdout: string[] = [];
  const stderr: string[] = [];
  const reads: string[] = [];
  const requests: FakeIo["requests"] = [];
  const probes: (ProbeTarget | DatabaseProbeTarget)[] = [];
  const files = new Map(Object.entries(o.files ?? {}));
  return {
    stdout,
    stderr,
    files,
    reads,
    requests,
    probes,
    out: (line) => {
      stdout.push(line);
    },
    err: (line) => {
      stderr.push(line);
    },
    env: o.env ?? {},
    cwd: o.cwd ?? "/work",
    stdinIsTTY: o.stdinIsTTY ?? false,
    readFile(path) {
      reads.push(path);
      const text = files.get(path);
      if (text === undefined) throw new Error(`ENOENT: ${path}`);
      return text;
    },
    readStdin: () => o.stdin ?? "",
    exists: (path) => files.has(path) || [...files.keys()].some((k) => k.startsWith(`${path}/`)),
    // The memory files hold no link.
    realpath: (path) => path,
    fileMode: (path) => o.modes?.[path] ?? 0o600,
    listDir(path) {
      const prefix = `${path}/`;
      const names = [...files.keys()]
        .filter((k) => k.startsWith(prefix))
        .map((k) => k.slice(prefix.length).split("/")[0] ?? "");
      return [...new Set(names)].sort();
    },
    writeNew(path, text) {
      if (files.has(path)) throw new Error(`EEXIST: ${path}`);
      files.set(path, text);
    },
    writePrivate(path, text) {
      files.set(path, text);
    },
    replaceFile(path, text) {
      if (!files.has(path)) throw new Error(`ENOENT: ${path}`);
      files.set(path, text);
    },
    writeNewPrivate(path, text) {
      if (files.has(path)) throw new Error(`EEXIST: ${path}`);
      files.set(path, text);
    },
    async replaceLocked(path, tmp, make, verify) {
      if (files.has(tmp)) throw Object.assign(new Error(`EEXIST: ${tmp}`), { code: "EEXIST" });
      const old = files.get(path) ?? null;
      files.set(tmp, "");
      try {
        files.set(path, await make(old));
      } finally {
        files.delete(tmp);
      }
      try {
        await verify?.();
      } catch (e) {
        if (old === null) files.delete(path);
        else files.set(path, old);
        throw e;
      }
    },
    randomBytes: o.random ?? ((n) => Uint8Array.from({ length: n }, (_, i) => i & 0xff)),
    runtime: { node: "v26.10.0", platform: "linux", arch: "x64" },
    async fetch(url, init) {
      requests.push({ url, method: init.method ?? "GET", headers: new Headers(init.headers) });
      if (!o.fetch) throw new TypeError("fetch failed");
      return o.fetch(url, init);
    },
    async keyAgreement(target) {
      probes.push(target);
      if (o.keyAgreement) return o.keyAgreement(target);
      return HYBRID;
    },
    async databaseKeyAgreement(target) {
      probes.push(target);
      if (o.databaseKeyAgreement) return o.databaseKeyAgreement(target);
      return HYBRID;
    },
    async run(command, args, options) {
      if (!o.run) throw new Error(`no child process in this test: ${command}`);
      return o.run(command, args, options.cwd);
    },
    async confirm() {
      return o.answer ?? false;
    },
    async prompt() {
      return o.typed ?? "";
    },
  };
}

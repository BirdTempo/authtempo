import { createHash } from "node:crypto";
import { basename, dirname, join, relative, resolve } from "node:path";
import { parseArgs } from "node:util";
import { isOperatorSecret } from "@authtempo/core/operator-secret";
import {
  ENTROPY_WARN_BITS,
  entropyBits,
  REWRAP_CALL_BUDGET,
  REWRAP_CALL_BUDGET_MAX,
  REWRAP_LIMIT,
  SECRET_VERSION_MAX,
} from "@authtempo/core/secrets";
import { COMMON_OPTIONS, parseOrUsage } from "../args.js";
import type { Command } from "../command.js";
import { Stop, UsageError } from "../errors.js";
import { firstLine, runGit } from "../git.js";
import { SECRET_HELP, SECRET_REWRAP_HELP, SECRET_STATUS_HELP } from "../help/secret.js";
import type { SecretJson, SecretRewrapJson, SecretStatusJson } from "../json.js";
import { baseOf, basePathOf, timeoutOf } from "../net.js";
import { type OperatorValues, operatorCall, readOperatorSecret } from "../operator-client.js";
import { secretHashLine } from "../operator-tools.js";
import { type Ctx, printJson } from "../output.js";
import { CALLS_PER_HOUR, DEFAULT_MAX_CALLS, MAX_CALLS_MAX } from "../rewrap-limits.js";
import { DEFAULT_TOKEN_ENV } from "../secrets.js";
import { shellPath } from "./init.js";

const OPTIONS = {
  ...COMMON_OPTIONS,
  version: { type: "string" },
  out: { type: "string" },
  operator: { type: "boolean" },
  "write-env": { type: "string" },
} as const;

/** The flags of a call of an operator route: the same four as `keys rotate`. */
const OPERATOR_OPTIONS = {
  ...COMMON_OPTIONS,
  "base-path": { type: "string" },
  "token-env": { type: "string" },
  "token-file": { type: "string" },
  timeout: { type: "string" },
} as const;

const STATUS_OPTIONS = OPERATOR_OPTIONS;

const REWRAP_OPTIONS = {
  ...OPERATOR_OPTIONS,
  limit: { type: "string" },
  "max-calls": { type: "string" },
  "call-budget": { type: "string" },
  yes: { type: "boolean" },
  "no-input": { type: "boolean" },
} as const;

/** The bytes of one value: 32, as `openssl rand -base64 32` of the runbook gives. */
export const SECRET_BYTES = 32;

/**
 * The chance of one draw under 120 bits is about 10^-36: 43 symbols from 6
 * or fewer of 64. The loop guards against a broken source, and a test proves
 * it with an injected source.
 */
export const MAX_DRAWS = 3;

// The two call limits live in rewrap-limits.ts, so the help reads them too.
export { DEFAULT_MAX_CALLS } from "../rewrap-limits.js";

/** A version is digits only; the range check comes after. */
const WHOLE_NUMBER = /^\d+$/;

const SUBCOMMANDS_USAGE = "secret has the subcommands status and rewrap, or no positional";

/**
 * One value of SECRET_BYTES bytes as base64url with no padding: 43 characters
 * of A-Z, a-z, 0-9, - and _. A draw under ENTROPY_WARN_BITS, by core's own
 * estimate (one source), is drawn again, at most MAX_DRAWS draws in all.
 */
function draw(ctx: Ctx): { value: string; bits: number } {
  for (let n = 0; n < MAX_DRAWS; n++) {
    const value = Buffer.from(ctx.randomBytes(SECRET_BYTES)).toString("base64url");
    const bits = Math.floor(entropyBits(value));
    if (bits >= ENTROPY_WARN_BITS) return { value, bits };
  }
  throw new Stop(
    `the random source gave ${MAX_DRAWS} values under ${ENTROPY_WARN_BITS} bits; nothing was printed`,
  );
}

/** The version of `--version`, or a usage error. */
function versionOf(flag: string | undefined): number | null {
  if (flag === undefined) return null;
  const version = WHOLE_NUMBER.test(flag) ? Number(flag) : Number.NaN;
  if (!(version >= 1 && version <= SECRET_VERSION_MAX))
    throw new UsageError(`--version is a whole number from 1 to ${SECRET_VERSION_MAX}`);
  return version;
}

/** A whole number flag from `min` to `max`, or its default, or a usage error. */
function countOf(
  flag: string,
  value: string | undefined,
  max: number,
  fallback: number,
  min = 1,
): number {
  if (value === undefined) return fallback;
  const n = WHOLE_NUMBER.test(value) ? Number(value) : Number.NaN;
  if (!(n >= min && n <= max))
    throw new UsageError(`--${flag} is a whole number from ${min} to ${max}`);
  return n;
}

/**
 * The target of an operator call: the base URL, the base path, and the time
 * limit. The base is https, or http on this machine only, because the
 * request carries a secret. Each is a usage error before any read of the
 * secret.
 */
function readTarget(
  target: string | undefined,
  values: OperatorValues,
): { base: string; basePath: string; ms: number } {
  return {
    base: baseOf(target),
    basePath: basePathOf(values["base-path"]),
    ms: timeoutOf(values.timeout),
  };
}

type VersionCount = SecretStatusJson["versions"][number];

/** The nine keys of one entry of the status answer, each with its type. */
const COUNT_KEYS = {
  version: "number",
  configured: "boolean",
  current: "boolean",
  totpSecrets: "number",
  backupCodes: "number",
  signingKeys: "number",
  emailCodes: "number",
  ssoClientSecrets: "number",
  stateData: "number",
} as const;

/** The entries of a status answer, or null when the body is not a list of version counts. */
function versionCounts(body: unknown): VersionCount[] | null {
  const versions = (body as { versions?: unknown } | null)?.versions;
  if (typeof body !== "object" || body === null || !Array.isArray(versions)) return null;
  const out: VersionCount[] = [];
  for (const entry of versions as unknown[]) {
    if (typeof entry !== "object" || entry === null) return null;
    const e = entry as Record<string, unknown>;
    for (const [key, type] of Object.entries(COUNT_KEYS)) {
      const v = e[key];
      if (typeof v !== type) return null;
      if (type === "number" && !Number.isSafeInteger(v)) return null;
    }
    out.push({
      version: e.version as number,
      configured: e.configured as boolean,
      current: e.current as boolean,
      totpSecrets: e.totpSecrets as number,
      backupCodes: e.backupCodes as number,
      signingKeys: e.signingKeys as number,
      emailCodes: e.emailCodes as number,
      ssoClientSecrets: e.ssoClientSecrets as number,
      stateData: e.stateData as number,
    });
  }
  return out;
}

/** True when a version has a row of any of the six counts. */
const hasRows = (v: VersionCount) =>
  v.totpSecrets + v.backupCodes + v.signingKeys + v.emailCodes + v.ssoClientSecrets + v.stateData >
  0;

/**
 * `authtempo secret status <base url>` (plan 11c2, spec 19 item 17): the
 * counts of `GET <basePath>/operator/secrets/status`, one line per version.
 * Exit 1 when a version that the config does not hold has rows. Its rows
 * cannot open until the version is back (spec 22 item 9).
 */
async function runStatus(argv: string[], ctx: Ctx): Promise<number> {
  const { values, positionals } = parseOrUsage(
    () => parseArgs({ args: argv, options: STATUS_OPTIONS, allowPositionals: true, strict: true }),
    Object.keys(STATUS_OPTIONS),
  );
  const [target, ...extra] = positionals;
  if (extra.length > 0) throw new UsageError(`unexpected argument ${extra[0]}`);
  const t = readTarget(target, values);
  const secret = readOperatorSecret(ctx, values);
  const path = "/operator/secrets/status";
  ctx.err(`reading ${t.base}${t.basePath}${path}`);
  const body = await operatorCall(ctx, {
    ...t,
    path,
    method: "GET",
    secret,
    perHour: CALLS_PER_HOUR,
    scope: "secrets",
  });
  const versions = versionCounts(body);
  if (versions === null)
    throw new Stop(`GET ${t.base}${t.basePath}${path} answered 200 with no list of version counts`);
  const json = values.json === true;
  if (!json)
    for (const v of versions)
      ctx.out(
        `version ${v.version}: ${v.current ? "current" : "old"}, ${v.configured ? "configured" : "not configured"}, totpSecrets ${v.totpSecrets}, backupCodes ${v.backupCodes}, signingKeys ${v.signingKeys}, emailCodes ${v.emailCodes}, ssoClientSecrets ${v.ssoClientSecrets}, stateData ${v.stateData}`,
      );
  const orphans = versions.filter((v) => !v.configured && hasRows(v));
  for (const v of orphans)
    ctx.err(
      `warning: version ${v.version} is not in the config but has rows; add it back before you remove it (spec 22 item 9)`,
    );
  const exit = orphans.length > 0 ? 1 : 0;
  if (json) printJson(ctx, { versions, exit, stopped: null } satisfies SecretStatusJson);
  return exit;
}

/** One answer of the rewrap route, as `api.secrets.rewrap` answers it (spec 22 item 6). */
interface RewrapAnswer {
  resealed: number;
  failed: number;
  skipped: number;
  more: boolean;
  next: string | null;
}

/** The answer of a rewrap call, or null when the body is not one. */
function rewrapAnswer(body: unknown): RewrapAnswer | null {
  if (typeof body !== "object" || body === null) return null;
  const b = body as Record<string, unknown>;
  const count = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v);
  if (!count(b.resealed) || !count(b.failed) || !count(b.skipped)) return null;
  if (typeof b.more !== "boolean") return null;
  if (b.next !== null && typeof b.next !== "string") return null;
  return { resealed: b.resealed, failed: b.failed, skipped: b.skipped, more: b.more, next: b.next };
}

/**
 * `authtempo secret rewrap <base url>` (plan 11c2, spec 19 item 17): the
 * loop over `POST <basePath>/operator/secrets/rewrap`. Each call reads up to
 * `--limit` rows after the cursor of the call before. The loop sends each
 * `next` back as `after` (spec 22 item 6, ruling 6 of this plan). So a row
 * that fails or is skipped at the head of a pass blocks no row behind it.
 * The loop ends when `more` is false, when `next` is null, or when the
 * calls reach `--max-calls`. A null `next` means the pass read every row
 * that was left. A call that reseals 0 rows does not end the loop. A page
 * of skipped setups is not the end (spec 19 item 17 predates the cursor).
 * It exits 1 when a row did not open or rows remain. A stop in the middle
 * keeps the sums of the calls before it in the stop document.
 * `--call-budget` goes in each body as `callBudget`: the storage calls of
 * one call (ruling 88 of plan 12d). With no flag the body has no key, and
 * the route keeps its default of 50.
 */
async function runRewrap(argv: string[], ctx: Ctx): Promise<number> {
  const { values, positionals } = parseOrUsage(
    () => parseArgs({ args: argv, options: REWRAP_OPTIONS, allowPositionals: true, strict: true }),
    Object.keys(REWRAP_OPTIONS),
  );
  const [target, ...extra] = positionals;
  if (extra.length > 0) throw new UsageError(`unexpected argument ${extra[0]}`);
  const t = readTarget(target, values);
  const limit = countOf("limit", values.limit, REWRAP_LIMIT.max, REWRAP_LIMIT.default);
  const maxCalls = countOf("max-calls", values["max-calls"], MAX_CALLS_MAX, DEFAULT_MAX_CALLS);
  // The bounds of the route (one source). No flag sends no key: a deployment from before the
  // key refuses a body that holds it.
  const callBudget =
    values["call-budget"] === undefined
      ? null
      : countOf(
          "call-budget",
          values["call-budget"],
          REWRAP_CALL_BUDGET_MAX,
          REWRAP_CALL_BUDGET,
          REWRAP_CALL_BUDGET,
        );
  const yes = values.yes === true;
  const json = values.json === true;
  // Before any read of the secret and any request: a run that cannot ask must say yes.
  if (!yes && (!ctx.stdinIsTTY || values["no-input"] === true))
    throw new UsageError(
      "secret rewrap asks for a confirmation: give --yes when no person can answer",
    );
  // The secret reads stdin to its end, so the question would read an ended stream.
  if (!yes && values["token-file"] === "-")
    throw new UsageError(
      "--token-file - reads the secret from stdin, so the command cannot ask: give --yes",
    );
  const secret = readOperatorSecret(ctx, values);
  const path = "/operator/secrets/rewrap";
  ctx.err(`resealing the old rows of ${t.base} under the current secret, ${limit} rows a call`);
  if (!yes && !(await ctx.confirm("Reseal the old rows under the current secret?")))
    throw new Stop("no reseal: the answer was not yes");
  ctx.err(`posting ${t.base}${t.basePath}${path}`);
  const sums = { calls: 0, resealed: 0, failed: 0, skipped: 0, more: false };
  let after: string | null = null;
  /** Why the loop ended: no row left, the end of the pass, or the limit of calls. */
  let ended: "done" | "pass" | "max" = "max";
  try {
    while (sums.calls < maxCalls) {
      const body = await operatorCall(ctx, {
        ...t,
        path,
        method: "POST",
        body: {
          limit,
          ...(after === null ? {} : { after }),
          ...(callBudget === null ? {} : { callBudget }),
        },
        secret,
        perHour: CALLS_PER_HOUR,
        scope: "secrets",
      });
      const answer = rewrapAnswer(body);
      if (answer === null)
        throw new Stop(`POST ${t.base}${t.basePath}${path} answered 200 with no rewrap answer`);
      sums.calls++;
      sums.resealed += answer.resealed;
      sums.failed += answer.failed;
      sums.skipped += answer.skipped;
      sums.more = answer.more;
      ctx.err(
        `call ${sums.calls}: resealed ${answer.resealed}, failed ${answer.failed}, skipped ${answer.skipped}, more ${answer.more}`,
      );
      if (!answer.more) {
        ended = "done";
        break;
      }
      if (answer.next === null) {
        ended = "pass";
        break;
      }
      after = answer.next;
    }
  } catch (e) {
    // A stop after a call that ran: the sums of the calls before it are the result.
    if (!(e instanceof Stop) || sums.calls === 0) throw e;
    ctx.err(`stopped: ${e.message}`);
    if (json) printJson(ctx, { ...sums, exit: 2, stopped: e.message } satisfies SecretRewrapJson);
    return 2;
  }
  if (!json)
    ctx.out(
      `calls ${sums.calls}, resealed ${sums.resealed}, failed ${sums.failed}, skipped ${sums.skipped}, more ${sums.more}`,
    );
  if (sums.failed > 0)
    ctx.err(
      `warning: ${sums.failed} ${sums.failed === 1 ? "row" : "rows"} did not open or did not write; read the log of the deployment, then run it again`,
    );
  if (sums.more) {
    if (ended === "max")
      ctx.err(`warning: the run reached --max-calls ${maxCalls} with rows left; run it again`);
    else if (sums.skipped > 0)
      ctx.err(
        `warning: rows remain after the pass: ${sums.skipped} live ${sums.skipped === 1 ? "setup was" : "setups were"} skipped; wait 15 minutes, then run it again`,
      );
    else ctx.err("warning: rows remain after the pass; run it again");
  }
  const exit = sums.failed > 0 || sums.more ? 1 : 0;
  if (json) printJson(ctx, { ...sums, exit, stopped: null } satisfies SecretRewrapJson);
  return exit;
}

/**
 * The name part of an AUTH_SECRET line, in each form that a runtime of the
 * scaffolds reads (read 2026-12-12): an optional export word, the name, then
 * `=` with spaces around it, or `:` and a space. wrangler 4.148.0 reads
 * .dev.vars with dotenv 16.3.1 (wrangler-dist/cli.js:169801), which takes the
 * colon form. Bun 1.4.3 takes it too, also with spaces before the colon
 * (`AUTH_SECRET : value`, fix round 2, R2-M1). Node 24 and 26 (`--env-file`)
 * do not, but a broad match only refuses more.
 */
const SECRET_NAME = /^\s*(?:export\s+)?AUTH_SECRET\s*(?:=|:(?=\s|$))/;

/** The name part of any key line, as SECRET_NAME reads it, and the first character of its value. */
const KEY_LINE = /^\s*(?:export\s+)?[\w.-]+\s*(?:=|:(?=\s|$))\s*(.?)(.*)$/;

/** A name as a disk that ignores case or Unicode form reads it (R2-M2, R2-M3). */
const folded = (name: string) => name.normalize("NFC").toLowerCase();

/** The quote characters that dotenv, Node, and Bun take around a value. A value in one can span lines. */
const QUOTES = new Set(['"', "'", "`"]);

/** The suffix of the temp file of a write, in the folder of the file. */
export const TEMP_SUFFIX = ".authtempo-tmp";

/** A line with no carriage return at its end, so a file with CRLF lines reads the same. */
const bare = (line: string) => (line.endsWith("\r") ? line.slice(0, -1) : line);

/**
 * One git command in a folder, through runGit: the C locale, so the text of
 * a refusal does not depend on the language of the reader; no git key of the
 * caller's env; no fsmonitor command. A missing git stops the command: with
 * no git, nothing proves that git ignores the file.
 */
async function gitIn(ctx: Ctx, dir: string, base: string, args: string[]) {
  try {
    return await runGit(ctx, dir, args);
  } catch (e) {
    if ((e as { code?: unknown }).code === "ENOENT")
      throw new Stop(
        `git is not installed, so the command cannot prove that git ignores ${base}: use --out <path> --version 1, and copy the value`,
      );
    throw new Stop(
      `git could not answer for ${dir}: ${e instanceof Error ? e.message : String(e)}`,
    );
  }
}

/** `git ls-files --error-unmatch` of one path: exact bytes and case, no pattern. */
const TRACKED = [
  "--literal-pathspecs",
  "-c",
  "core.ignorecase=false",
  "ls-files",
  "--error-unmatch",
];

/**
 * `git check-ignore -q` of one path, with the case setting of the repository,
 * as `git add` reads it (R2-M2): a forced core.ignorecase=false could say
 * "ignored" where `git add` re-includes the file. check-ignore also matches
 * its argument against the index (a glob name such as [t]racked.env can
 * match a tracked file); each such answer is "not ignored", so a refusal.
 */
const IGNORED = ["check-ignore", "-q"];

/** A stop for an answer of git that the proof cannot read. */
const couldNot = (where: string, r: { status: number; stderr: string }) =>
  new Stop(`git could not answer for ${where}: ${firstLine(r)}`);

/**
 * True when `folder` holds a `.git` entry of a work tree: a `.git` folder, or a
 * `.git` file whose `gitdir:` line names a path that exists (a submodule or a
 * linked worktree). An empty `.git` file, one with no `gitdir:` line, or one
 * that names a missing path is no repository at this level, and the walk goes
 * on above it (fix round 3, R3-M1).
 *
 * The walk reads the file system, not the message of git: the messages of a
 * broken `.git` file differ by version. git 2.54.0 (Apple Git-157, this
 * machine, 2026-12-13) answers "not a git repository: (null)" or "invalid
 * gitfile format: <path>"; git 2.56.1 (GitHub Actions ubuntu-24.04, image
 * 20261129.29.1, the CI of 2026-12-13) answers "gitfile does not point to a
 * valid repository: <path>". A bare repository has no `.git` entry and no
 * work tree to commit from, so the walk passes it (R3-M6). The walk passes a
 * mount point too (R4-M1).
 */
function holdsRepository(ctx: Ctx, folder: string): boolean {
  const entry = join(folder, ".git");
  if (!ctx.exists(entry)) return false;
  let text: string;
  try {
    text = ctx.readFile(entry);
  } catch {
    // A folder (EISDIR), or a file that the command cannot read: git decides, and its
    // failure is a refusal.
    return true;
  }
  const target = /^gitdir:[ \t]*(.+?)[ \t]*$/m.exec(text)?.[1];
  return target !== undefined && ctx.exists(resolve(folder, target));
}

/** One repository of the walk: the top folder as git names it, its real path, and whether it is the nearest. */
interface Repo {
  readonly top: string;
  readonly real: string;
  readonly nearest: boolean;
}

/** The options of each git status of the proof: one path for each entry, each untracked file, each submodule. */
const STATUS = [
  "status",
  "--porcelain=v1",
  "-z",
  "--untracked-files=all",
  "--no-renames",
  "--ignore-submodules=none",
];

/** The entries of `git status` of a repository, or of one path in it: "XY path" each. */
async function statusOf(ctx: Ctx, top: string, base: string, path?: string) {
  const args = path === undefined ? STATUS : ["--literal-pathspecs", ...STATUS, "--", path];
  const r = await gitIn(ctx, top, base, args);
  return { r, entries: r.status === 0 ? r.stdout.split("\0").filter((e) => e !== "") : [] };
}

/**
 * True when `git add -A` of a repository would take one path: `git status`
 * of the path lists it. Ruling T8 of Task 5: the proof asks git the outcome
 * question. Round 3 asked `git add --dry-run`; it takes the index lock, so it
 * failed while another git command ran, and in a repository with no write
 * bit (R4-M2). Measured 2026-12-13 with git 2.54.0 in the states of the T8
 * table (the report of Task 5): `status` of the path lists an entry where
 * the dry run adds, and no entry where it adds nothing or the path is
 * ignored. With the path as the disk holds it only: another case or Unicode
 * form answers nothing. A tracked file that has not changed yet also answers
 * nothing, so the tracked proof stays beside it.
 */
async function wouldAdd(ctx: Ctx, top: string, base: string, path: string): Promise<boolean> {
  const { r, entries } = await statusOf(ctx, top, base, path);
  if (r.status !== 0) throw couldNot(top, r);
  return entries.length > 0;
}

/**
 * The .gitignore line of a path relative to the top folder of a repository: the
 * separators of git, and a first `#` or `!` escaped, which git would read as a
 * comment or a negation.
 */
export function ignoreLine(rel: string): string {
  return rel
    .split(/[\\/]/)
    .join("/")
    .replace(/^([#!])/, "\\$1");
}

/**
 * The proof in one repository whose top folder is `top`, for the canonical
 * path `file` (each name as the disk holds it) and its temp file, which is on
 * the disk now. `nearest` is the repository that holds the folder of the file.
 * Answers false when the path is in a submodule of the repository: the
 * repository then commits the gitlink only.
 *
 * 1. Tracked: `ls-files --error-unmatch` of the exact path, and the twin
 *    check: a tracked path that a disk which ignores case or Unicode form
 *    reads as the same file. The twin check reads the whole index and folds
 *    the full path, because a folder name can differ too (R4-I1: a
 *    `mv WEB web` leaves WEB/.env in the index, and `git add -A` finds it by
 *    lstat). Cost, measured 2026-12-13: `ls-files -z` of 100 000 paths took
 *    0.01 s, and the fold of the list in Node 11.5 ms.
 * 2. The nearest repository must ignore the file and the temp file
 *    (check-ignore), as fix round 1 asks: the second proof.
 * 3. The outcome: `git status` of the file when it exists, and of the temp
 *    file (wouldAdd). When the file does not exist, check-ignore must answer
 *    the same for the file and for the temp file, so the answer for the temp
 *    file stands for the file.
 */
async function proveIn(
  ctx: Ctx,
  repo: Repo,
  file: string,
  tmp: string,
  exists: boolean,
): Promise<boolean> {
  const { top, nearest } = repo;
  const base = basename(file);
  // Relative to the real path of the top folder: each name in the form of the disk, as `file` has it.
  const rel = relative(repo.real, file);
  const relTmp = relative(repo.real, tmp);
  const of = nearest ? "git" : `git of ${top}`;
  const there = nearest ? "" : " there";
  // The index with the mode of each entry, as git holds it: with -z, no quoted path; with
  // precompose off, no conversion of the bytes. "<mode> <object> <stage>\t<path>".
  const listed = await gitIn(ctx, top, base, [
    "-c",
    "core.quotePath=false",
    "-c",
    "core.precomposeunicode=false",
    "ls-files",
    "-s",
    "-z",
  ]);
  if (listed.status !== 0) throw couldNot(top, listed);
  const index = listed.stdout
    .split("\0")
    .filter((e) => e !== "")
    .map((e) => ({ mode: e.slice(0, e.indexOf(" ")), path: e.slice(e.indexOf("\t") + 1) }));
  // R4-M4: a gitlink (mode 160000) at or above the path. Read from the index, not from the
  // text "is in submodule" of git, which can change with a git version (fix of 2026-12-13
  // for the Linux CI). In the nearest repository it is a submodule with no work tree of its
  // own yet (a checked-out one would be the nearest), so no repository proves the file: a
  // stop. In an outer one, the gitlink's own repository is in the walk.
  const gitlink = index.find(
    (e) =>
      e.mode === "160000" &&
      (folded(rel) === folded(e.path) || folded(rel).startsWith(`${folded(e.path)}/`)),
  );
  if (gitlink !== undefined) {
    if (!nearest) return false;
    throw new Stop(
      `${dirname(file)} is in the submodule ${gitlink.path} of ${top}, which is not checked out: run git submodule update --init first`,
    );
  }
  const tracked = await gitIn(ctx, top, base, [...TRACKED, "--", rel]);
  if (tracked.status === 0)
    throw new Stop(
      nearest
        ? `git tracks ${file}, so a commit takes the secret: run git rm --cached on it, and list it in .gitignore`
        : `git of ${top} tracks ${file}, so a commit there takes the secret: run git rm --cached on it there`,
    );
  if (tracked.status !== 1) throw couldNot(top, tracked);
  const twin = index.map((e) => e.path).find((n) => n !== rel && folded(n) === folded(rel));
  if (twin !== undefined)
    throw new Stop(
      `${of} tracks ${join(top, twin)}, and a disk that ignores case or Unicode form reads it as ${file}: ${nearest ? "" : `in ${top}, `}run git rm --cached ${shellPath(twin)}, then run the command again`,
    );
  const ignoredBy = async (path: string) => {
    const r = await gitIn(ctx, top, base, [...IGNORED, "--", path]);
    if (r.status === 0 || r.status === 1) return r.status === 0;
    throw couldNot(top, r);
  };
  if (nearest) {
    if ((await ignoredBy(rel)) === false)
      throw new Stop(
        `git does not ignore ${file}, so a commit could take the secret: list it in .gitignore first`,
      );
    // A run that a kill stops between the write and the rename leaves the temp file with the value.
    // Ruling T14 (b) of the final review: the refusal gives the exact line and the .gitignore
    // of the top folder, so one added line lets the run go on. A pattern with a slash is
    // relative to the folder of its .gitignore; a first # or ! would change its meaning.
    if ((await ignoredBy(relTmp)) === false)
      throw new Stop(
        `git does not ignore ${tmp}, the file that the command writes first: add the line ${ignoreLine(relTmp)} to ${join(top, ".gitignore")}`,
      );
  }
  if (exists && (await wouldAdd(ctx, top, base, rel)))
    throw new Stop(
      `${of} would add ${file}, so a commit${there} could take the secret: list it in the .gitignore of that repository`,
    );
  if (await wouldAdd(ctx, top, base, relTmp))
    throw new Stop(
      `${of} would add ${tmp}, the file that the command writes first: list it in the .gitignore of that repository`,
    );
  if (!exists) {
    const [forFile, forTemp] = [await ignoredBy(rel), await ignoredBy(relTmp)];
    if (forFile !== forTemp)
      throw new Stop(
        `${of} ignores ${file} and its temp file ${tmp} in two ways: list both in the .gitignore of that repository`,
      );
  }
  return true;
}

/**
 * The repositories of the git proof of `--write-env` (fix round 1 of Task 5,
 * ruling T4; round 2, ruling T6): the nearest one, which holds the folder of
 * the file, and each one above it. The walk finds each one on the file system
 * (holdsRepository), and asks git only in a folder with a `.git` entry. There
 * each failure of git, such as "dubious ownership", is "git could not answer".
 * `file` is canonical: each name as the disk holds it.
 *
 * The walk (round 2): git 2.54.0, read 2026-12-13 in scratch repositories:
 * an outer repository that tracks web/.env commits the new value after a
 * `git init` in web; an outer repository that tracks another file of web
 * also adds a new web/.env that it does not ignore; an outer repository that
 * tracks nothing in web adds a gitlink only.
 */
async function reposOf(ctx: Ctx, file: string): Promise<Repo[]> {
  const dir = dirname(file);
  const base = basename(file);
  /** The top folder of the repository whose `.git` entry is in `folder`, as git names it. */
  const topAt = async (folder: string) => {
    const r = await gitIn(ctx, folder, base, ["rev-parse", "--show-toplevel"]);
    if (r.status !== 0) throw couldNot(folder, r);
    const top = r.stdout.trim();
    if (ctx.realpath(top) !== ctx.realpath(folder))
      throw new Stop(`git could not answer for ${folder}: it names ${top}, not this folder`);
    return top;
  };
  let at = dir;
  while (!holdsRepository(ctx, at)) {
    if (at === dirname(at))
      throw new Stop(
        `no git work tree holds ${dir}, so git cannot prove that it ignores ${base}: run git init in the folder of the app first, or use --out <path> --version 1 and copy the value`,
      );
    at = dirname(at);
  }
  // A folder inside the .git folder of a repository is in no work tree.
  if (relative(at, dir).split(/[\\/]/)[0] === ".git")
    throw new Stop(`${dir} is not in a git work tree: give a file in the folder of the app`);
  const top = await topAt(at);
  const repos: Repo[] = [{ top, real: ctx.realpath(top), nearest: true }];
  for (let up = dirname(at); ; up = dirname(up)) {
    if (holdsRepository(ctx, up)) {
      const outer = await topAt(up);
      repos.push({ top: outer, real: ctx.realpath(outer), nearest: false });
    }
    if (up === dirname(up)) return repos;
  }
}

/**
 * The status lists of each repository before the temp file (ruling T9). A
 * failure stops the command before the lock, so nothing is written.
 */
async function statusBefore(ctx: Ctx, repos: Repo[], base: string): Promise<Set<string>[]> {
  const lists: Set<string>[] = [];
  for (const repo of repos) {
    const { r, entries } = await statusOf(ctx, repo.top, base);
    if (r.status !== 0)
      throw new Stop(
        `git status could not run in ${repo.top}: ${firstLine(r)}. Nothing was written: run the command again when no other git command runs there`,
      );
    lists.push(new Set(entries));
  }
  return lists;
}

/**
 * The net of ruling T9, after the value is in the file: git status of each
 * repository again. An entry that was not in the list before is a change
 * that `git add -A` or `git commit -a` there would take. An entry for the
 * file or the temp file under case folding and NFC also counts, when it was
 * in the list before too (a tracked twin that had a change already: the
 * measure of round 4 found that state). A throw makes replaceLocked put the
 * file back. The proof before the write stays the gate: a kill in the time
 * between the rename and the end of this check leaves the value in the file.
 */
async function statusAfter(
  ctx: Ctx,
  repos: Repo[],
  before: Set<string>[],
  file: string,
  tmp: string,
): Promise<void> {
  const base = basename(file);
  for (const [i, repo] of repos.entries()) {
    const { r, entries } = await statusOf(ctx, repo.top, base);
    if (r.status !== 0)
      throw new Stop(
        `git status could not run in ${repo.top} after the write: ${firstLine(r)}. The command put ${file} back as it was: run the command again`,
      );
    const forms = [relative(repo.real, file), relative(repo.real, tmp)].map(folded);
    const seen = entries.find(
      (e) => !before[i]?.has(e) || forms.includes(folded(e.slice(3).replace(/\/$/, ""))),
    );
    if (seen !== undefined)
      throw new Stop(
        `${repo.nearest ? "git" : `git of ${repo.top}`} sees a change after the write: ${seen.slice(0, 2).trim()} ${seen.slice(3)}. The command put ${file} back as it was: list the file in the .gitignore of that repository, or run the command again if another program changed that path`,
      );
  }
}

/**
 * The index of the empty AUTH_SECRET line of a text, or null for a text with
 * no such line. A stop for a quoted value over more lines (a line in it would
 * read as a key), for two lines, for a comment on the line, and for a line
 * with a value: the command replaces no secret.
 */
function emptySlot(file: string, text: string): number | null {
  // Node --env-file reads no key on a first line that starts with U+FEFF (R2-M8).
  // The mark by its code point, so no editor or formatter hides it.
  if (text.startsWith(String.fromCodePoint(0xfeff)))
    throw new Stop(
      `${file} starts with a byte order mark, and Node does not read its first line: remove the mark, and run the command again`,
    );
  const lines = text.split("\n").map(bare);
  for (const [i, line] of lines.entries()) {
    const m = KEY_LINE.exec(line);
    const quote = m?.[1] ?? "";
    // The value is closed on its line when the rest holds the same quote with no backslash before it.
    if (QUOTES.has(quote) && !new RegExp(`(?<!\\\\)\\${quote}`).test(m?.[2] ?? ""))
      throw new Stop(
        `${file} has a quoted value over more than one line at line ${i + 1}: the command reads one line for each key, so it changes no byte`,
      );
  }
  const at = lines.flatMap((l, i) => (SECRET_NAME.test(l) ? [i] : []));
  if (at.length > 1) throw new Stop(`${file} has ${at.length} AUTH_SECRET lines: keep one`);
  const slot = at[0];
  if (slot === undefined) return null;
  const line = lines[slot] ?? "";
  const rest = line.slice(SECRET_NAME.exec(line)?.[0].length ?? 0).trim();
  // A quoted value ends at its closing quote; an unquoted value at a #, as dotenv reads it.
  const quoted = /^(["'`])(.*?)\1\s*(#.*)?$/.exec(rest);
  const value = quoted !== null ? (quoted[2] ?? "") : rest.split("#")[0]?.trim();
  const comment = quoted !== null ? quoted[3] !== undefined : rest.includes("#");
  if (value !== "")
    throw new Stop(
      `${file} gives AUTH_SECRET a value: the command replaces no secret, because a replaced secret locks out each second-factor user`,
    );
  if (comment)
    throw new Stop(
      `${file} has a comment on the AUTH_SECRET line: move the comment to a line of its own`,
    );
  return slot;
}

/** The text of the env file with the value: in the empty line, on a new last line, or as a new file. */
function withSecret(text: string | null, slot: number | null, value: string): string {
  if (text === null) return `AUTH_SECRET=${value}\n`;
  if (slot === null)
    return `${text}${text === "" || text.endsWith("\n") ? "" : "\n"}AUTH_SECRET=${value}\n`;
  const lines = text.split("\n");
  const line = lines[slot] ?? "";
  // The line becomes <indent><export word>AUTH_SECRET=<value>: dotenv 16.3.1 of wrangler,
  // Node 24 and 26, and Bun 1.4.3 each read that form; Node reads no colon form (R3-M5,
  // measured 2026-12-13). A CRLF line keeps its CR.
  const lead = /^(\s*(?:export\s+)?)AUTH_SECRET/.exec(bare(line))?.[1] ?? "";
  lines[slot] = `${lead}AUTH_SECRET=${value}${line.endsWith("\r") ? "\r" : ""}`;
  return lines.join("\n");
}

/**
 * `--write-env <path>`, in this order:
 * 1. The canonical path.
 * 2. The repositories of the walk, and git status of each (ruling T9).
 * 3. The lock: the temp file.
 * 4. The git proof of each repository, with the temp file on the disk (the
 *    gate), then the draw and the write.
 * 5. git status of each repository again (the net); a new change puts the
 *    file back.
 * Each check of steps 1 to 4 runs before the draw, so a refusal draws no
 * value, and the lock goes with no byte written. Answers the value and its
 * estimate.
 *
 * The canonical path (ruling T8 of Task 5): the folder by its real path, with
 * each name as the disk holds it, and the base name as the folder lists it.
 * So WEB/.env on a disk that ignores case is web/.env, and each git call gets
 * that one path. A name that exists in another case or Unicode form stops.
 */
async function writeEnv(ctx: Ctx, file: string): Promise<{ value: string; bits: number }> {
  const typedDir = dirname(file);
  const base = basename(file);
  if (!ctx.exists(typedDir)) throw new Stop(`the folder ${typedDir} does not exist`);
  const dir = ctx.realpath(typedDir);
  const canon = join(dir, base);
  const exists = ctx.exists(canon);
  if (exists) {
    // On a file system that ignores case or Unicode form, .DEV.VARS opens .dev.vars, and
    // café.env (NFD) opens café.env (NFC): git would check another name (R2-M3).
    const names = ctx.listDir(dir);
    const onDisk = names.includes(base) ? base : names.find((n) => folded(n) === folded(base));
    if (onDisk !== undefined && onDisk !== base)
      throw new Stop(`${file} is ${onDisk} on the disk: give the name as the folder lists it`);
    if (ctx.realpath(canon) !== canon)
      throw new Stop(`${file} is a link: the command follows no link`);
  }
  const tmp = `${canon}${TEMP_SUFFIX}`;
  const replace = ctx.replaceLocked;
  if (replace === undefined) throw new Stop("this io cannot write an env file");
  const repos = await reposOf(ctx, canon);
  const before = await statusBefore(ctx, repos, base);
  // The proof and the draw run inside the write: after the lock, with the temp file on the disk.
  const got: { drawn?: { value: string; bits: number } } = {};
  try {
    await replace(
      canon,
      tmp,
      async (old) => {
        for (const repo of repos) await proveIn(ctx, repo, canon, tmp, exists);
        const slot = old === null ? null : emptySlot(canon, old);
        const drawn = draw(ctx);
        got.drawn = drawn;
        return withSecret(old, slot, drawn.value);
      },
      () => statusAfter(ctx, repos, before, canon, tmp),
    );
  } catch (e) {
    if (e instanceof Stop) throw e;
    const code = (e as { code?: unknown }).code;
    if (code === "EEXIST")
      throw new Stop(
        `${tmp} exists: another run writes ${canon} now, or a run stopped before its end. Remove ${tmp} when no run is active`,
      );
    if (code === "ROLLBACK")
      throw new Stop(
        `git sees a change after the write, and the command could not put ${canon} back: remove the AUTH_SECRET value from it by hand, and run git status`,
      );
    throw new Stop(`cannot write ${canon}`);
  }
  if (got.drawn === undefined) throw new Stop(`cannot write ${canon}`);
  ctx.err(`wrote AUTH_SECRET into ${canon} with mode 0600`);
  return got.drawn;
}

/**
 * `authtempo secret` (plan 11c2): a new app secret or operator secret from
 * 32 bytes of the Web Crypto source. The value goes to stdout once, or to a
 * new file with mode 0600, never both and never to stderr. After that one
 * write the value joins the scrub list, so no later line can carry it.
 *
 * `--write-env` (ruling Q3 of the tutorials plan) is the secret step that
 * `init` prints. It writes the value into the AUTH_SECRET line of an env
 * file, so the value never reaches the screen or the clipboard. The name is
 * not `--env-file`: Node reads that flag also after the script name, and
 * stops with exit 9 on a missing file before the CLI runs. Each check runs
 * before the draw (writeEnv). The file then has mode 0600, and the line was
 * empty, so no secret is replaced.
 */
async function runGenerator(argv: string[], ctx: Ctx): Promise<number> {
  const { values, positionals } = parseOrUsage(
    () => parseArgs({ args: argv, options: OPTIONS, allowPositionals: true, strict: true }),
    Object.keys(OPTIONS),
  );
  if (positionals.length > 0) throw new UsageError(SUBCOMMANDS_USAGE);
  const json = values.json === true;
  const operator = values.operator === true;
  const envFlag = values["write-env"];
  if (
    envFlag !== undefined &&
    (values.out !== undefined || values.version !== undefined || operator)
  )
    throw new UsageError(
      "--write-env writes AUTH_SECRET, the app secret of a new app: do not give --out, --version, or --operator",
    );
  const envFile = envFlag === undefined ? null : resolve(ctx.cwd, envFlag);
  if (envFile?.endsWith(".example"))
    throw new UsageError(
      `--write-env names ${envFile}, an example file that a repository keeps: give its copy, such as .dev.vars or .env`,
    );
  const version = versionOf(values.version);
  if (operator && version !== null)
    throw new UsageError("--operator makes an operator secret: do not give --version");
  if (values.out !== undefined && !operator && version === null)
    throw new UsageError(
      "--out needs --version or --operator, so the result names what the file holds",
    );
  const { value, bits } = envFile !== null ? await writeEnv(ctx, envFile) : draw(ctx);
  // Core's own rule of the operator secret (one source): the route refuses any other form.
  if (operator && !isOperatorSecret(value))
    throw new Stop("the value does not have the form of an operator secret; nothing was printed");
  // The hash of the UTF-8 text, as the operator route of core computes it from the presented secret.
  const secretHash = operator ? createHash("sha256").update(value, "utf8").digest("hex") : null;
  let out: string | null = null;
  if (values.out !== undefined) {
    out = resolve(ctx.cwd, values.out);
    ctx.err(`writing ${out}`);
    try {
      ctx.writeNewPrivate(out, `${value}\n`);
    } catch (e) {
      if ((e as { code?: unknown }).code === "EEXIST")
        throw new Stop(
          `${out} exists: the command refuses a path that exists, because a replaced secret locks out each second-factor user`,
        );
      throw new Stop(`cannot write ${out}`);
    }
  }
  if (envFile !== null) out = envFile;
  const doc: SecretJson = {
    kind: operator ? "operator" : "app",
    value: out === null ? value : null,
    version,
    bytes: SECRET_BYTES,
    estimateBits: bits,
    out,
    secretHash,
    exit: 0,
    stopped: null,
  };
  if (json) printJson(ctx, doc);
  else if (out === null) ctx.out(value);
  if (!json && secretHash !== null) ctx.out(secretHashLine(secretHash));
  ctx.addSecret(value);
  if (out === null) ctx.err("Store this value now. authtempo keeps no copy of it.");
  if (version !== null)
    ctx.err(
      `Next: add { version: ${version}, value } to secrets after the current version, and deploy. Make it the current version in a second deploy.`,
    );
  if (operator)
    ctx.err(
      `Next: add an entry to operator.secrets with a name, this hash as secretHash, and the scopes of its job, such as users. Give the secret to authtempo in ${DEFAULT_TOKEN_ENV}.`,
    );
  return 0;
}

/**
 * `authtempo secret` and its subcommands (plan 11c2). The first word
 * chooses: `status` and `rewrap` run their own parser; a flag or nothing
 * runs the generator; any other positional is a usage error. `helpOf` in
 * main.ts reads the same first word for the help and the stop document.
 */
export const secretCommand: Command = {
  help: SECRET_HELP,
  options: OPTIONS,
  subcommands: {
    status: { help: SECRET_STATUS_HELP, options: STATUS_OPTIONS },
    rewrap: { help: SECRET_REWRAP_HELP, options: REWRAP_OPTIONS },
  },
  async run(argv, ctx) {
    const [first, ...rest] = argv;
    if (first === "status") return runStatus(rest, ctx);
    if (first === "rewrap") return runRewrap(rest, ctx);
    return runGenerator(argv, ctx);
  },
};

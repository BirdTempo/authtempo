import { createHash } from "node:crypto";
import { basename, dirname, join, resolve } from "node:path";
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
import { SECRET_HELP, SECRET_REWRAP_HELP, SECRET_STATUS_HELP } from "../help/secret.js";
import type { SecretJson, SecretRewrapJson, SecretStatusJson } from "../json.js";
import { baseOf, basePathOf, timeoutOf } from "../net.js";
import { type OperatorValues, operatorCall, readOperatorSecret } from "../operator-client.js";
import { secretHashLine } from "../operator-tools.js";
import { type Ctx, printJson } from "../output.js";
import { CALLS_PER_HOUR, DEFAULT_MAX_CALLS, MAX_CALLS_MAX } from "../rewrap-limits.js";
import { DEFAULT_TOKEN_ENV } from "../secrets.js";

const OPTIONS = {
  ...COMMON_OPTIONS,
  version: { type: "string" },
  out: { type: "string" },
  operator: { type: "boolean" },
  "env-file": { type: "string" },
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
 * The AUTH_SECRET line of an env file: an optional export word, the name, and
 * the value. The examples, `node --env-file`, Bun, and wrangler dev read this
 * name (examples/worker-d1/src/index.ts, examples/node/src/main.ts).
 */
const SECRET_LINE = /^\s*(?:export\s+)?AUTH_SECRET\s*=(.*)$/;

/** The values of an env line that dotenv, `node --env-file`, and wrangler read as empty. */
const EMPTY_VALUES: ReadonlySet<string> = new Set(["", '""', "''"]);

/** A line with no carriage return at its end, so a file with CRLF lines reads the same. */
const bare = (line: string) => (line.endsWith("\r") ? line.slice(0, -1) : line);

/**
 * The git checks of `--env-file`. In a git work tree, the file must be
 * untracked and ignored, so no commit takes the secret. Outside a work tree,
 * or with no git, no commit can take it now: the command says that no check
 * ran, and writes. The scaffold of `init` lists .dev.vars and .env in its
 * .gitignore, so a later `git init` keeps both out.
 */
async function checkGit(ctx: Ctx, file: string): Promise<void> {
  const dir = dirname(file);
  const name = basename(file);
  let inside: Awaited<ReturnType<Ctx["run"]>> | null = null;
  try {
    inside = await ctx.run("git", ["rev-parse", "--is-inside-work-tree"], { cwd: dir });
  } catch {
    // No git binary: spawn fails with ENOENT.
  }
  if (inside === null || inside.status !== 0 || inside.stdout.trim() !== "true") {
    ctx.err(`note: no git work tree holds ${dir}, so no git check ran`);
    return;
  }
  const tracked = await ctx.run("git", ["ls-files", "--error-unmatch", "--", name], { cwd: dir });
  if (tracked.status === 0)
    throw new Stop(
      `git tracks ${file}, so a commit takes the secret: run git rm --cached on it, and list it in .gitignore`,
    );
  if (tracked.status !== 1) throw new Stop(`git ls-files exited ${tracked.status} for ${file}`);
  const ignored = await ctx.run("git", ["check-ignore", "-q", "--", name], { cwd: dir });
  if (ignored.status === 1)
    throw new Stop(
      `git does not ignore ${file}, so a commit could take the secret: list it in .gitignore first`,
    );
  if (ignored.status !== 0) throw new Stop(`git check-ignore exited ${ignored.status} for ${file}`);
}

/**
 * The text of the env file, and the index of its empty AUTH_SECRET line, or
 * null for a file with no such line. The text is null for a file that does
 * not exist. A stop for a link, for two lines, and for a line with a value:
 * the command replaces no secret.
 */
function readEnvFile(ctx: Ctx, file: string): { text: string | null; slot: number | null } {
  if (!ctx.exists(file)) return { text: null, slot: null };
  if (ctx.realpath(file) !== join(ctx.realpath(dirname(file)), basename(file)))
    throw new Stop(`${file} is a link: the command follows no link`);
  const text = ctx.readFile(file);
  const lines = text.split("\n").map(bare);
  const at = lines.flatMap((l, i) => (SECRET_LINE.test(l) ? [i] : []));
  if (at.length > 1) throw new Stop(`${file} has ${at.length} AUTH_SECRET lines: keep one`);
  const slot = at[0];
  if (slot === undefined) return { text, slot: null };
  const value = SECRET_LINE.exec(lines[slot] ?? "")?.[1]?.trim() ?? "";
  if (!EMPTY_VALUES.has(value))
    throw new Stop(
      `${file} gives AUTH_SECRET a value: the command replaces no secret, because a replaced secret locks out each second-factor user`,
    );
  return { text, slot };
}

/** The text of the env file with the value: in the empty line, on a new last line, or as a new file. */
function withSecret(text: string | null, slot: number | null, value: string): string {
  if (text === null) return `AUTH_SECRET=${value}\n`;
  if (slot === null)
    return `${text}${text === "" || text.endsWith("\n") ? "" : "\n"}AUTH_SECRET=${value}\n`;
  const lines = text.split("\n");
  const line = lines[slot] ?? "";
  // The name part stays as it is, with an export word; a CRLF line keeps its CR.
  lines[slot] = `${line.slice(0, line.indexOf("=") + 1)}${value}${line.endsWith("\r") ? "\r" : ""}`;
  return lines.join("\n");
}

/**
 * `authtempo secret` (plan 11c2): a new app secret or operator secret from
 * 32 bytes of the Web Crypto source. The value goes to stdout once, or to a
 * new file with mode 0600, never both and never to stderr. After that one
 * write the value joins the scrub list, so no later line can carry it.
 *
 * `--env-file` (ruling Q3 of the tutorials plan) is the secret step that
 * `init` prints. It writes the value into the AUTH_SECRET line of an env
 * file, so the value never reaches the screen or the clipboard. Each check
 * runs before the draw: the git checks, a link, two lines, and a line with a
 * value. The file then has mode 0600: writePrivate renames a new file over
 * it. The line was empty, so no secret is replaced.
 */
async function runGenerator(argv: string[], ctx: Ctx): Promise<number> {
  const { values, positionals } = parseOrUsage(
    () => parseArgs({ args: argv, options: OPTIONS, allowPositionals: true, strict: true }),
    Object.keys(OPTIONS),
  );
  if (positionals.length > 0) throw new UsageError(SUBCOMMANDS_USAGE);
  const json = values.json === true;
  const operator = values.operator === true;
  const envFlag = values["env-file"];
  if (
    envFlag !== undefined &&
    (values.out !== undefined || values.version !== undefined || operator)
  )
    throw new UsageError(
      "--env-file writes AUTH_SECRET, the app secret of a new app: do not give --out, --version, or --operator",
    );
  const envFile = envFlag === undefined ? null : resolve(ctx.cwd, envFlag);
  if (envFile?.endsWith(".example"))
    throw new UsageError(
      `--env-file names ${envFile}, an example file that a repository keeps: give its copy, such as .dev.vars or .env`,
    );
  const version = versionOf(values.version);
  if (operator && version !== null)
    throw new UsageError("--operator makes an operator secret: do not give --version");
  if (values.out !== undefined && !operator && version === null)
    throw new UsageError(
      "--out needs --version or --operator, so the result names what the file holds",
    );
  let env: { text: string | null; slot: number | null } | null = null;
  if (envFile !== null) {
    if (!ctx.exists(dirname(envFile)))
      throw new Stop(`the folder ${dirname(envFile)} does not exist`);
    await checkGit(ctx, envFile);
    env = readEnvFile(ctx, envFile);
  }
  const { value, bits } = draw(ctx);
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
  if (envFile !== null && env !== null) {
    out = envFile;
    ctx.err(`writing AUTH_SECRET into ${envFile} with mode 0600`);
    try {
      const text = withSecret(env.text, env.slot, value);
      // A new file: O_EXCL, so a file or a link that appeared since the read stops the write.
      if (env.text === null) ctx.writeNewPrivate(envFile, text);
      else ctx.writePrivate(envFile, text);
    } catch {
      throw new Stop(`cannot write ${envFile}`);
    }
  }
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

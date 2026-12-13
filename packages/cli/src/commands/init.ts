import { join, resolve } from "node:path";
import { parseArgs } from "node:util";
import { COMMON_OPTIONS, oneOf, parseOrUsage } from "../args.js";
import type { Command } from "../command.js";
import { Stop, UsageError } from "../errors.js";
import { noRepository, runGit } from "../git.js";
import { INIT_HELP } from "../help/init.js";
import type { InitJson } from "../json.js";
import { type Ctx, printJson, sayer } from "../output.js";
import { LOCAL_MAIL_LINE, LOCAL_POSTGRES_RUN } from "../stacks.js";
import {
  nextSteps,
  POSTGRES_WARNINGS,
  readTemplates,
  STACK_INFO,
  STACKS,
  UNPUBLISHED,
  UNPUBLISHED_NOTE,
} from "../templates.js";

const OPTIONS = { ...COMMON_OPTIONS, stack: { type: "string" } } as const;

/**
 * Where the folder of the app is: inside a git work tree (with its top
 * folder), in a work tree that ignores the app (R3-M4: a home folder with a
 * .gitignore of *), outside each one, or unknown when git is missing or
 * answers with another error. The git calls have the clean env of src/git.ts.
 * The question is about package.json, a file that each stack writes, not
 * about the folder: the allow-list form (`*`, then a negated rule for each
 * folder) ignores each file but no folder (R4-M5). git 2.54.0 answers "ignored" also for a file under an
 * ignored folder (read 2026-12-13).
 */
async function workTreeOf(
  ctx: Ctx,
  dir: string,
): Promise<
  | { kind: "inside"; top: string }
  | { kind: "ignored"; top: string }
  | { kind: "outside" }
  | { kind: "unknown" }
> {
  try {
    const r = await runGit(ctx, dir, ["rev-parse", "--show-toplevel"]);
    if (r.status === 0 && r.stdout.trim() !== "") {
      const top = r.stdout.trim();
      const ignored = await runGit(ctx, dir, ["check-ignore", "-q", "--", "package.json"]);
      if (ignored.status === 0) return { kind: "ignored", top };
      if (ignored.status === 1) return { kind: "inside", top };
      return { kind: "unknown" };
    }
    if (noRepository(r)) return { kind: "outside" };
  } catch {
    // No git, or an io with no child process (the MCP server).
  }
  return { kind: "unknown" };
}

/** A path as a shell reads it: in single quotes when it holds a space or a character of the shell. */
export function shellPath(path: string): string {
  return /^[A-Za-z0-9_./,:@%+=-]+$/.test(path) ? path : `'${path.replaceAll("'", "'\\''")}'`;
}

/**
 * `authtempo init [dir] --stack <stack>` (spec 19, owner decision 3): it
 * writes the files of the stack and prints the install command and the
 * next steps. It runs no install, needs no network, and writes no secret.
 * A folder that holds any of its files stops the run before the first write.
 * The stack list and the steps come from src/templates.ts, the one source
 * that the build renders from; the files come from dist/templates.json.
 */
export const initCommand: Command = {
  help: INIT_HELP,
  options: OPTIONS,
  async run(argv, ctx) {
    const { values, positionals } = parseOrUsage(
      () => parseArgs({ args: argv, options: OPTIONS, allowPositionals: true, strict: true }),
      Object.keys(OPTIONS),
    );
    if (positionals.length > 1)
      throw new UsageError(`init takes one folder; got ${positionals.length}`);
    const stack = oneOf("stack", values.stack, STACKS);
    if (stack === undefined)
      throw new UsageError(
        "name a stack: --stack workers-d1, workers-postgres, node, bun, or mcp-server",
      );
    const given = positionals[0] ?? ".";
    const dir = resolve(ctx.cwd, given);
    // dist/templates.json: the build renders it from the 11a examples (scripts/copy-templates.mjs).
    const files = readTemplates((path) => ctx.readFile(path))[stack];
    const taken = files.filter((f) => ctx.exists(join(dir, f.path)));
    if (taken.length > 0) {
      for (const f of taken) ctx.err(`exists: ${join(dir, f.path)}`);
      throw new Stop(
        `init writes no file over a file; the folder ${dir} holds ${taken.length} of its files`,
      );
    }
    const json = values.json === true;
    const say = sayer(ctx, json);
    ctx.err(`writing ${files.length} files to ${dir}`);
    for (const f of files) {
      ctx.writeNew(join(dir, f.path), f.text);
      say(`wrote ${f.path}`);
    }
    // Ruling T6 of Task 5: a git init inside a work tree of the reader makes
    // a nested repository, which the outer repository then reads badly. So
    // init asks git where the new folder is, and prints git init only outside
    // each work tree.
    const where = await workTreeOf(ctx, dir);
    const steps = nextSteps(stack, !UNPUBLISHED).filter(
      (s) => s !== "git init" || where.kind !== "inside",
    );
    const next = [...(given === "." ? [] : [`cd ${shellPath(given)}`]), ...steps];
    say("");
    say("Next:");
    for (const step of next) say(`  ${step}`);
    if (where.kind === "inside")
      say(`No git init: the app is inside the git repository at ${where.top}.`);
    if (where.kind === "ignored")
      say(
        `Run git init: the git repository at ${where.top} ignores package.json of this app, so it does not keep the app.`,
      );
    if (where.kind === "unknown")
      say(
        "Skip git init when the folder is inside a git repository of your own: git could not answer here.",
      );
    // The start runs in the foreground, so the check runs in a second terminal.
    say("Check, in a second terminal:");
    say(`  ${STACK_INFO[stack].check}`);
    // Ruling T11 of the tutorials plan: the first sign-in on the local origin. The
    // mail transport of the scaffold writes the link to the first terminal.
    say("Sign in, in the second terminal:");
    say(`  ${STACK_INFO[stack].signIn}`);
    say(
      `The first terminal then prints a line that starts with "${LOCAL_MAIL_LINE}" and holds the link. README.md, part "Sign in on this machine", gives the steps after it.`,
    );
    if (STACK_INFO[stack].before.includes(LOCAL_POSTGRES_RUN))
      for (const line of POSTGRES_WARNINGS) say(line);
    say(`Docs: https://authtempo.com/docs/start/${STACK_INFO[stack].page}/`);
    // On stderr, so stdout and the --json document stay the same at publication.
    if (UNPUBLISHED) ctx.err(UNPUBLISHED_NOTE);
    if (json)
      printJson(ctx, {
        stack,
        dir,
        files: files.map((f) => f.path),
        next,
        exit: 0,
        stopped: null,
      } satisfies InitJson);
    return 0;
  },
};

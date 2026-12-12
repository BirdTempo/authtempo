// check-init-pages (plan 2026-12-12-tutorials-from-init, Task 0). A tutorial
// starts from `authtempo init` and shows the files that `init` writes. This
// check holds each start page to dist/templates.json of the built CLI, the one
// source of those files. A stack in INIT_PENDING has a page that a later task
// fixes. Its rules may fail. A pending stack that passes each rule fails, so
// the list only shrinks.
import { dirname, join } from "node:path";
// The source of stacks.ts, not the package entry: the file imports nothing, so the release
// scripts, which build no CLI, can import this check (the entry builds the same file).
import { STACK_INFO, STACKS, type Stack } from "../../../packages/cli/src/stacks.ts";
import { initCommand } from "../src/data/npm-only.ts";
import type { Page } from "./lib/markdown.ts";
import { tableRows } from "./lib/md-table.ts";
import { DOCS, REPO } from "./lib/paths.ts";
import { type CheckReport, requireCounts } from "./lib/report.ts";

/** The page of each stack, by its path under src/content/docs/. */
export const INIT_PAGES: Readonly<Record<Stack, string>> = Object.fromEntries(
  STACKS.map((s) => [s, `docs/start/${STACK_INFO[s].page}.mdx`]),
) as Record<Stack, string>;

/**
 * The stacks whose page a later task fixes. Each task removes its stacks.
 * Empty: Tasks 1 and 2 wrote the five pages from init. Task 7 of the plan holds it empty.
 */
export const INIT_PENDING: readonly Stack[] = [];

export interface InitPagesInput {
  pages: readonly Page[];
  /** dist/templates.json of the built CLI. */
  templates: Readonly<Record<Stack, readonly { path: string; text: string }[]>>;
  info: typeof STACK_INFO;
  /** `nextSteps(stack, true)` of the CLI. */
  next: (stack: Stack) => string[];
  read: (absPath: string) => string;
  pending: readonly Stack[];
  /**
   * I7. The paths of a stack whose text in `templates` differs from a fresh render of the
   * examples (a path that only one side holds too). Content decides, not the age of a file.
   * Absent: no check of the build (the real run always gives it).
   */
  stale?: (stack: Stack) => readonly string[];
}

/**
 * A sample of the site: code that a tutorial shows and that init does not write, such as
 * the call to a mail provider before a deploy (fix round 1 of Task 1, review I2). check-fences
 * lets a page show code only by an include, and tsc and vitest of the site check the samples.
 * The Code element of a sample has a title that starts with SAMPLE_TITLE, so a reader never
 * takes it for a file of the scaffold.
 */
const SAMPLES = `${REPO}apps/site/samples/`;
const SAMPLE_TITLE = "Example: ";

/** init rewrites these two kinds of file, so an include of one is not the text that init writes. */
const rewritten = (rel: string) => rel === "package.json" || /^tsconfig[^/]*\.json$/.test(rel);

const lineOf = (source: string, index: number) => source.slice(0, index).split("\n").length;

/** The text of the first sh fence under `## Steps`, or null. */
function firstStepsFence(source: string): string | null {
  const lines = source.split("\n");
  const at = lines.findIndex((l) => l.trim() === "## Steps");
  if (at < 0) return null;
  for (let i = at + 1; i < lines.length; i++) {
    const line = lines[i] ?? "";
    if (/^## /.test(line)) return null;
    const open = /^\s*```(\S*)/.exec(line);
    if (!open) continue;
    const body: string[] = [];
    let j = i + 1;
    while (j < lines.length && !/^\s*```/.test(lines[j] ?? "")) body.push(lines[j++] ?? "");
    if (open[1] === "sh") return body.join("\n").trim();
    i = j;
  }
  return null;
}

/** The text of the section `## Steps`, up to the next `## ` heading. Empty with no such section. */
function stepsSection(source: string): string {
  const lines = source.split("\n");
  const at = lines.findIndex((l) => l.trim() === "## Steps");
  if (at < 0) return "";
  const end = lines.findIndex((l, i) => i > at && /^## /.test(l));
  return lines.slice(at + 1, end < 0 ? lines.length : end).join("\n");
}

/** Each place where the section shows `step`: a code span, or a whole line of a fence. */
function stepPositions(source: string, step: string): number[] {
  const out: number[] = [];
  const span = `\`${step}\``;
  for (let at = source.indexOf(span); at >= 0; at = source.indexOf(span, at + 1)) out.push(at);
  let offset = 0;
  let fence = false;
  for (const line of source.split("\n")) {
    if (/^\s*(```|~~~)/.test(line)) fence = !fence;
    else if (fence && line.trim() === step) out.push(offset);
    offset += line.length + 1;
  }
  return out.sort((a, b) => a - b);
}

interface PageRead {
  failures: string[];
  includes: number;
  files: number;
  steps: number;
}

function readPage(stack: Stack, page: Page, input: InitPagesInput): PageRead {
  const { templates, info, next, read } = input;
  const out: PageRead = { failures: [], includes: 0, files: 0, steps: 0 };
  const say = (text: string) => out.failures.push(`${page.path}: ${text}`);
  const files = templates[stack];
  const paths = new Set(files.map((f) => f.path));
  const command = initCommand(stack);

  // I1
  const first = firstStepsFence(page.source);
  if (first === null) say("has no sh fence under ## Steps");
  else if (first !== command) say(`the first sh fence of Steps is not ${command}`);

  // I2 and I3
  const exampleDir = `${REPO}examples/${info[stack].example}/`;
  const included = new Map<string, string>();
  const samples = new Set<string>();
  for (const m of page.source.matchAll(/^import\s+(\w+)\s+from\s+"([^"]+)\?raw";?$/gm)) {
    out.includes += 1;
    const abs = join(dirname(`${DOCS}${page.path}`), m[2] ?? "");
    if (abs.startsWith(SAMPLES)) {
      samples.add(m[1] ?? "");
      continue;
    }
    const rel = abs.slice(exampleDir.length);
    const here = abs.startsWith(exampleDir);
    if (here && rewritten(rel)) {
      say(`init rewrites ${rel}; describe it in the file table`);
      continue;
    }
    if (!here || !paths.has(rel)) {
      say(`includes ${abs.slice(REPO.length)}, which init --stack ${stack} does not write`);
      continue;
    }
    included.set(m[1] ?? "", rel);
    if (read(abs) !== files.find((f) => f.path === rel)?.text)
      say(`${rel} differs from the text that init writes`);
  }

  // I4
  for (const m of page.source.matchAll(/<Code\b[\s\S]*?\/>/g)) {
    const where = `${page.path}:${lineOf(page.source, m.index)}`;
    const title = /title="([^"]*)"/.exec(m[0])?.[1];
    if (title === undefined) {
      out.failures.push(`${where}: the Code element has no title`);
      continue;
    }
    const name = /code=\{(\w+)\}/.exec(m[0])?.[1] ?? "";
    if (samples.has(name)) {
      if (!title.startsWith(SAMPLE_TITLE))
        out.failures.push(
          `${where}: the title "${title}" of a sample does not start with "${SAMPLE_TITLE}"`,
        );
      continue;
    }
    const rel = included.get(name);
    if (rel !== undefined && title !== rel)
      out.failures.push(
        `${where}: the title "${title}" is not ${rel}, the path of its file in the scaffold`,
      );
    if (!paths.has(title))
      out.failures.push(`${where}: the title "${title}" is not a file that init writes`);
  }

  // I4, the fence form: a fence with a `title=` meta is a copy of a file. An include shows it.
  let fenceOpen = false;
  page.source.split("\n").forEach((line, i) => {
    const fence = /^\s*(?:```|~~~)(.*)$/.exec(line);
    if (!fence) return;
    fenceOpen = !fenceOpen;
    if (fenceOpen && /\btitle\s*=/.test(fence[1] ?? ""))
      out.failures.push(
        `${page.path}:${i + 1}: a fence with a title; show a file of init with an include`,
      );
  });

  // I5
  const steps = next(stack);
  out.steps = steps.length;
  // Only the section Steps counts: a warning or a note elsewhere is no step.
  const section = stepsSection(page.source);
  let at = -1;
  steps.forEach((step, i) => {
    const spots = stepPositions(section, step);
    const after = spots.find((p) => p > at);
    if (after !== undefined) at = after;
    else if (spots.length === 0 || i === 0) say(`lacks the step ${step}`);
    else say(`the step ${step} is not after ${steps[i - 1]}`);
  });

  // I6
  const tables = page.source.match(/^\|\s*File\s*\|.*\n\|\s*---/gm)?.length ?? 0;
  const rows = tableRows(page.source, "File");
  if (rows === null) say("has no file table (a table whose first header is File)");
  else if (tables > 1) say(`has ${tables} file tables; keep one`);
  else {
    const cells = rows.map((r) => (r[0] ?? "").replaceAll("`", ""));
    const seen = new Set<string>();
    for (const c of cells) {
      if (seen.has(c)) say(`the file table lists ${c} twice`);
      else if (!paths.has(c)) say(`the file table lists ${c}, which init does not write`);
      seen.add(c);
    }
    for (const p of paths) if (!seen.has(p)) say(`the file table lacks ${p}`);
    out.files = files.length;
  }
  return out;
}

export function checkInitPages(input: InitPagesInput): CheckReport {
  const r: CheckReport = {
    name: "check-init-pages",
    counts: { pages: 0, includes: 0, files: 0, steps: 0, pending: input.pending.length },
    failures: [],
  };
  const add = (key: string, n: number) => {
    r.counts[key] = (r.counts[key] ?? 0) + n;
  };
  for (const stack of STACKS) {
    const path = INIT_PAGES[stack];
    const page = input.pages.find((p) => p.path === path);
    if (!page) {
      r.failures.push(`${path}: is not a page`);
      continue;
    }
    add("pages", 1);
    const read = readPage(stack, page, input);
    if (input.pending.includes(stack)) {
      if (read.failures.length === 0)
        r.failures.push(`${path}: passes each rule; remove ${stack} from INIT_PENDING`);
      continue;
    }
    r.failures.push(...read.failures);
    add("includes", read.includes);
    add("files", read.files);
    add("steps", read.steps);
  }
  // I7
  for (const stack of STACKS)
    for (const file of input.stale?.(stack) ?? [])
      r.failures.push(
        `${stack}: dist/templates.json differs from a fresh render at ${file}; build the CLI again`,
      );
  return requireCounts(r, ["pages"]);
}

import { existsSync, readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { STACK_INFO, type Stack } from "@authtempo/cli/stacks";
import { checkInitPages, type InitPagesInput } from "../check-init-pages.ts";
import type { Page } from "./markdown.ts";
import { REPO } from "./paths.ts";
import type { CheckReport } from "./report.ts";

/** dist/templates.json of the built CLI. */
const TEMPLATES = `${REPO}packages/cli/dist/templates.json`;
const CLI_BUILD = `${REPO}packages/cli/dist/templates.js`;

type Templates = InitPagesInput["templates"];

/**
 * What the check takes from the built CLI. No entry of the package exports it, so the check
 * loads the built file by its path. The site test builds the CLI first (a dev dependency).
 */
export interface CliBuild {
  nextSteps: (stack: Stack, published: boolean) => string[];
  renderAll: (repo: string, version: string) => Templates;
}

/** The built CLI, or null when it is not built. A missing build is one failure, not a crash. */
export async function loadCliBuild(): Promise<CliBuild | null> {
  if (!existsSync(CLI_BUILD) || !existsSync(TEMPLATES)) return null;
  try {
    return (await import(pathToFileURL(CLI_BUILD).href)) as CliBuild;
  } catch {
    return null;
  }
}

/**
 * I7. The paths whose text differs between the built templates and a fresh render, a path that
 * only one side holds included. Content decides, not the age of a file: a checkout or a touch
 * changes no content, and a change of the render code shows even when no example changed.
 */
export function staleFiles(
  built: readonly { path: string; text: string }[],
  fresh: readonly { path: string; text: string }[],
): string[] {
  const a = new Map(built.map((f) => [f.path, f.text]));
  const b = new Map(fresh.map((f) => [f.path, f.text]));
  const paths = new Set([...a.keys(), ...b.keys()]);
  return [...paths].filter((p) => a.get(p) !== b.get(p)).sort();
}

/** The input of check-init-pages on the real tree, with the pending list as the caller gives it. */
export function realInitPagesInput(
  pages: readonly Page[],
  pending: readonly Stack[],
  build: CliBuild,
): InitPagesInput {
  const version = (
    JSON.parse(readFileSync(`${REPO}packages/cli/package.json`, "utf8")) as { version: string }
  ).version;
  const templates = JSON.parse(readFileSync(TEMPLATES, "utf8")) as Templates;
  let fresh: Templates | null = null;
  return {
    pages,
    templates,
    info: STACK_INFO,
    next: (stack) => build.nextSteps(stack, true),
    read: (abs) => readFileSync(abs, "utf8"),
    pending,
    stale: (stack) => {
      fresh ??= build.renderAll(REPO, version);
      return staleFiles(templates[stack], fresh[stack]);
    },
  };
}

/** The report of check-init-pages on the real tree. No build of the CLI gives one named failure. */
export function runInitPages(
  pages: readonly Page[],
  pending: readonly Stack[],
  build: CliBuild | null,
): CheckReport {
  if (build === null)
    return {
      name: "check-init-pages",
      counts: { pages: 0 },
      failures: [
        "packages/cli/dist is absent; build the CLI first: pnpm turbo run build --filter=@authtempo/cli",
      ],
    };
  return checkInitPages(realInitPagesInput(pages, pending, build));
}

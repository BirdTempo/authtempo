import { readFileSync, statSync } from "node:fs";
import { STACK_INFO, type Stack } from "@authtempo/cli/stacks";
// The built CLI holds nextSteps and exampleFiles, and no entry of the package exports them.
// The site test builds the CLI first (a dev dependency), as for the built help in cli-help.ts.
import { exampleFiles, nextSteps } from "../../../../packages/cli/dist/templates.js";
import type { InitPagesInput } from "../check-init-pages.ts";
import type { Page } from "./markdown.ts";
import { REPO } from "./paths.ts";

/** dist/templates.json of the built CLI. */
const TEMPLATES = `${REPO}packages/cli/dist/templates.json`;

/** The input of check-init-pages on the real tree, with the pending list as the caller gives it. */
export function realInitPagesInput(
  pages: readonly Page[],
  pending: readonly Stack[],
): InitPagesInput {
  const built = statSync(TEMPLATES).mtimeMs;
  return {
    pages,
    templates: JSON.parse(readFileSync(TEMPLATES, "utf8")) as InitPagesInput["templates"],
    info: STACK_INFO,
    next: (stack) => nextSteps(stack, true),
    read: (abs) => readFileSync(abs, "utf8"),
    pending,
    // I7: a file of the example that changed after the build of the templates.
    newer: (stack) => {
      const dir = `${REPO}examples/${STACK_INFO[stack].example}/`;
      return exampleFiles(dir).filter((f) => statSync(`${dir}${f}`).mtimeMs > built);
    },
  };
}

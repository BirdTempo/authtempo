import type { Stack } from "../../../../packages/cli/src/stacks.ts";
import { INIT_COMMAND } from "../../src/data/npm-only.ts";
import { INIT_INSTALL_PAGES } from "../../src/data/unpublished.ts";
import { INIT_PAGES, INIT_PENDING } from "../check-init-pages.ts";

/**
 * The `initPages` and `initText` inputs of check-unpublished, for each caller (check.ts and the
 * release test of the first-release rewrite). A tutorial that INIT_PENDING still lists keeps
 * the registry install until its task rewrites it. The task removes the stack from
 * INIT_PENDING, and the page then needs the init command.
 */
export function initInstallInputs(pending: readonly Stack[] = INIT_PENDING): {
  initPages: readonly string[];
  initText: string;
} {
  return {
    initPages: INIT_INSTALL_PAGES.filter(
      (page) => !pending.some((stack) => INIT_PAGES[stack] === page),
    ),
    initText: INIT_COMMAND,
  };
}

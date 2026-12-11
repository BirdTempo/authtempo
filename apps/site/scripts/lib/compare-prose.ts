import {
  COMPARE_PAGE,
  COMPARE_ROWS,
  type CompareRow,
  HOSTED_MODELS,
  type HostedModel,
} from "../../src/data/compare.ts";
import { CLERK_PAGE, CLERK_ROWS, type ClerkRow } from "../../src/data/compare-clerk.ts";
import {
  MATRIX_PAGE,
  MATRIX_PROVIDERS,
  MATRIX_ROWS,
  MATRIX_SOURCES,
  type MatrixRow,
  NO_EVIDENCE_ROWS,
  OTHERS_MORE_ROWS,
} from "../../src/data/compare-matrix.ts";
import type { Page } from "./markdown.ts";

/** The path that a failure of check-terms or check-sentences names for this prose. */
export const COMPARE_PROSE_PATH = "site/compare (src/data/compare.ts)";

/**
 * The prose of /compare/ that is not in its entry: the labels, each cell of
 * each row, and the model names, one paragraph each. check-terms and
 * check-sentences read this page. A test passes its own rows.
 */
export function compareProsePage(
  rows: readonly CompareRow[] = COMPARE_ROWS,
  models: readonly HostedModel[] = HOSTED_MODELS,
): Page {
  const paragraphs = [
    ...Object.values(COMPARE_PAGE),
    ...rows.flatMap((x) => [x.topic, x.authtempo, x.betterAuth]),
    ...models.flatMap((m) => [m.name, m.users, m.signIn]),
  ];
  return {
    path: COMPARE_PROSE_PATH,
    source: `---\ntitle: ${COMPARE_PAGE.topic}\ndescription: ${COMPARE_PAGE.read}\n---\n\n${paragraphs.join("\n\n")}\n`,
  };
}

/** The path that a failure of check-terms or check-sentences names for the prose of /compare/clerk/. */
export const CLERK_PROSE_PATH = "site/compare-clerk (src/data/compare-clerk.ts)";

/**
 * The prose of /compare/clerk/ that is not in its entry: the label of the
 * Clerk column and each cell of each row, one paragraph each. check-terms
 * and check-sentences read this page. A test passes its own rows.
 */
export function clerkProsePage(rows: readonly ClerkRow[] = CLERK_ROWS): Page {
  const paragraphs = [
    ...Object.values(CLERK_PAGE),
    ...rows.flatMap((x) => [x.topic, x.authtempo, x.clerk]),
  ];
  return {
    path: CLERK_PROSE_PATH,
    source: `---\ntitle: ${CLERK_PAGE.clerk}\ndescription: ${CLERK_PAGE.clerk}\n---\n\n${paragraphs.join("\n\n")}\n`,
  };
}

/** The path that a failure of check-terms or check-sentences names for the prose of the matrix. */
export const MATRIX_PROSE_PATH =
  "site/compare-agents-and-post-quantum (src/data/compare-matrix.ts)";

/**
 * The prose of /compare/agents-and-post-quantum/ that is not in its entry:
 * the labels and the probe note, each capability, each cell text, each row
 * of no evidence and of "where others do more", and the text of each source,
 * one paragraph each. check-terms and check-sentences read this page. A test
 * passes its own rows.
 */
export function matrixProsePage(rows: readonly MatrixRow[] = MATRIX_ROWS): Page {
  const paragraphs = [
    ...Object.values(MATRIX_PAGE),
    ...rows.flatMap((x) => [
      x.capability,
      x.authtempo.text,
      ...MATRIX_PROVIDERS.flatMap((p) => {
        const c = x.cells[p];
        return c === null ? [] : [c.text];
      }),
    ]),
    ...NO_EVIDENCE_ROWS.flatMap((n) => [n.capability, n.authtempo.text]),
    ...OTHERS_MORE_ROWS.flatMap((m) => [m.topic, m.others, m.authtempo]),
    ...MATRIX_SOURCES.map((s) => s.text),
  ];
  return {
    path: MATRIX_PROSE_PATH,
    source: `---\ntitle: ${MATRIX_PAGE.sources}\ndescription: ${MATRIX_PAGE.sources}\n---\n\n${[...new Set(paragraphs)].join("\n\n")}\n`,
  };
}

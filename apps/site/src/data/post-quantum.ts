import { POST_QUANTUM_GROUP } from "@authtempo/cli";
import { COSE_ALGORITHMS } from "@authtempo/core";

/**
 * The values from code that /post-quantum/ states (site update of 2026-12-11,
 * Task 2). The entry post-quantum.md writes each one as a code span with its
 * token, such as `{POST_QUANTUM_GROUP}`. The page puts the value in at build
 * time. So a change of the group of the CLI or of the COSE id changes the
 * page, and the entry holds no copy that can drift from the code.
 */
export const POST_QUANTUM_VALUES: Readonly<Record<string, string>> = {
  POST_QUANTUM_GROUP,
  COSE_ML_DSA_44: String(COSE_ALGORITHMS.ML_DSA_44),
};

/** A token in a code span, such as `{POST_QUANTUM_GROUP}`. */
const TOKEN = /`\{([A-Z0-9_]+)\}`/g;

/** A token that no code span holds, in the text that is left after the fill. */
const LOOSE_TOKEN = /\{[A-Z0-9_]+\}/;

/**
 * The markdown with each token replaced by its value, in its code span. An
 * unknown token throws, and so does a value that the markdown does not state.
 * A token outside a code span throws too, because it gets no value and the
 * page would show it as text. So a renamed token or a lost sentence stops the build.
 */
export function fillValues(
  markdown: string,
  values: Readonly<Record<string, string>> = POST_QUANTUM_VALUES,
  where = "src/content/site/post-quantum.md",
): string {
  const used = new Set<string>();
  const filled = markdown.replace(TOKEN, (_token, name: string) => {
    const value = values[name];
    if (value === undefined) throw new Error(`${where}: no value for the token {${name}}`);
    used.add(name);
    return `\`${value}\``;
  });
  for (const name of Object.keys(values))
    if (!used.has(name)) throw new Error(`${where} states no {${name}}`);
  const loose = LOOSE_TOKEN.exec(filled);
  if (loose !== null) throw new Error(`${where}: a token outside a code span: ${loose[0]}`);
  return filled;
}

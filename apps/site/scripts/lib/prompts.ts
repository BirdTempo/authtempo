import { readFileSync } from "node:fs";
import {
  PROMPTS,
  type PromptDone,
  type PromptKind,
  type PromptRow,
} from "../../src/data/prompts.ts";
import { SITE } from "../../src/data/site.ts";
import { SITE as SITE_DIR } from "./paths.ts";

// Plan "agent docs and quickstarts" Task 0. The text of each prompt, from its
// row in src/data/prompts.ts and the template file of its kind. The
// generators of the pages and of the .txt files call this one function, so a
// page and a file cannot hold two texts of one prompt.

/** The template file of each kind, from apps/site/. The start kind has no slot. */
const TEMPLATE: Readonly<Record<PromptKind, string>> = {
  start: "prompts/get-started.txt",
  feature: "prompts/feature.template.txt",
  migrate: "prompts/migrate.template.txt",
  check: "prompts/check.template.txt",
};

/** One slot of a template, such as {guide_url}. */
const SLOT = /\{([a-z_]+)\}/g;

/** A file of apps/site/ by its path from there. */
function readSite(file: string): string {
  return readFileSync(`${SITE_DIR}${file}`, "utf8");
}

/**
 * The text of the done check. A route path with a `:name` segment needs a
 * value of the config: the social start route exists for each provider of the
 * config only, so another name also answers 404.
 */
function doneText(done: PromptDone): string {
  if ("route" in done) {
    const params = [...done.route.matchAll(/:([a-zA-Z]+)/g)].map(
      (m) => ` Put a name that the config holds in place of \`:${m[1]}\`.`,
    );
    return `Start the app. Send \`${done.route}\` under the base path of the auth routes.${params.join("")} A status 404 shows that the feature is off. Another status shows that the route is on.`;
  }
  if ("command" in done) return `Run \`${done.command}\`. Exit code 0 shows that no check failed.`;
  if ("code" in done)
    return `Follow the test of the guide. The refused request answers the code \`${done.code}\`.`;
  return "Do the last check of the guide.";
}

/** The value of each slot that the builder knows, or null when the row has none. */
function slots(row: PromptRow): Readonly<Record<string, string | null>> {
  return {
    name: row.name,
    // The Markdown copy of the host page: <path>index.md (scripts/lib/agent-files.ts).
    guide_url: `${SITE.origin}${row.host}index.md`,
    guide_path: row.host,
    key: row.key,
    ask: row.ask,
    done: doneText(row.done),
    person: row.person,
    skill: row.skill,
  };
}

/**
 * The text of one prompt, with no final line feed. The start row gives
 * prompts/get-started.txt as it is. Each other row fills the template of its
 * kind. It throws on a slot that the template names and the builder lacks, on
 * a slot with no value in the row, and on a slot that stays in the text.
 * `read` reads a file of apps/site/; a test gives another template through it.
 */
export function promptText(row: PromptRow, read: (file: string) => string = readSite): string {
  const template = read(TEMPLATE[row.kind]).replace(/\n$/, "");
  if (row.kind === "start") return template;
  const values = slots(row);
  for (const [, name = ""] of template.matchAll(SLOT)) {
    if (!Object.hasOwn(values, name))
      throw new Error(`the template names the slot ${name}, which the builder lacks`);
    if (values[name] === null || values[name] === "")
      throw new Error(`the row ${row.id} has no value for the slot ${name}`);
  }
  const text = template.replace(SLOT, (_m, name: string) => values[name] ?? "");
  const kept = /\{([a-z_]+)\}/.exec(text);
  if (kept) throw new Error(`the text of ${row.id} keeps the slot ${kept[1]}`);
  return text;
}

/** Each prompt by its id, in the order of PROMPTS. */
export function promptTexts(): ReadonlyMap<string, string> {
  return new Map(PROMPTS.map((r) => [r.id, promptText(r)]));
}

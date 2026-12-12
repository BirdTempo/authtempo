/**
 * The href of the Markdown copy (the twin) of a page. `path` is the URL path
 * of the page with both slashes, such as `/docs/start/`. The build writes the
 * twin at this path (scripts/lib/agent-files.ts), so this is the one source of
 * the rule. The file imports no Node module, so a template can import it.
 */
export function twinHref(path: string): string {
  return `${path}index.md`;
}

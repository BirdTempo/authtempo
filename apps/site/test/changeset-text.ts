import { existsSync, readFileSync } from "node:fs";

/**
 * The text of a changeset, before and after `pnpm changeset version`. Before,
 * it is the changeset file with no front matter. The version step deletes
 * that file and writes its text into the changelog as one bullet:
 * `- <commit>: <first line>`, then each later line with two spaces before it
 * (`@changesets/cli/changelog`, the `changelog` of `.changeset/config.json`).
 * So after it, the text is the bullet that holds `firstSentence`, with the
 * bullet mark, the commit, and the indent taken off. A test then holds the
 * same text on the release branch and after the release, with no version
 * number in it. No bullet with the sentence throws, so a lost text fails each
 * row and skips none. A row that skipped when its changeset was gone held
 * nothing after the version step (the follow-ups of 0.11.0).
 */
export function changesetText(changeset: string, changelog: string, firstSentence: string): string {
  if (existsSync(changeset))
    return readFileSync(changeset, "utf8")
      .replace(/^---\n[\s\S]*?\n---\n/, "")
      .trim();
  const lines = readFileSync(changelog, "utf8").split("\n");
  const start = lines.findIndex((l) => /^- /.test(l) && l.includes(firstSentence));
  if (start === -1)
    throw new Error(`${changeset} is gone, and no bullet of ${changelog} holds "${firstSentence}"`);
  const end = lines.findIndex((l, i) => i > start && /^(?:- |#)/.test(l));
  const bullet = lines.slice(start, end === -1 ? undefined : end);
  return [
    (bullet[0] ?? "").replace(/^- (?:[0-9a-f]{7,40}: )?/, ""),
    ...bullet.slice(1).map((l) => l.replace(/^ {2}/, "")),
  ]
    .join("\n")
    .trim();
}

import { describe, expect, it } from "vitest";
import {
  AGENT_PQ_MIN,
  checkFaq,
  docsUrls,
  FAQ_PAGE,
  FAQ_PARTS,
  migrationGuides,
} from "../scripts/check-faq.ts";
import { docsPages } from "../scripts/lib/load.ts";

const guides = ["/docs/migrate/a/", "/docs/migrate/b/"];

/** The docs pages of the fixture: the two migration guides and one page of each other kind. */
const docs = [
  ...guides,
  "/docs/guides/agent-grants/",
  "/docs/concepts/post-quantum/",
  "/docs/reference/cli/check/",
  "/docs/operations/key-rotation/",
];

/** The four pages that a second-part answer may link last, in turn. */
const agentPqTargets = docs.slice(guides.length);

/**
 * A page of `n` first-part entries and `m` second-part entries. Each first-part
 * answer links guide a or guide b in turn; each second-part answer links a
 * guide, a concept, a reference, or an operations page in turn.
 */
function page(n: number, m = AGENT_PQ_MIN): string {
  const first = Array.from({ length: n }, (_, i) => {
    const guide = guides[i % guides.length] ?? "";
    return `### Question ${i}?\n\nAn answer. See [the guide](${guide}#how-it-behaves).\n`;
  });
  const second = Array.from({ length: m }, (_, i) => {
    const target = agentPqTargets[i % agentPqTargets.length] ?? "";
    return `### Agent question ${i}?\n\nAn answer. See [the page](${target}#a-section).\n`;
  });
  return [
    "---\ntitle: FAQ\n---\n",
    `## ${FAQ_PARTS[0]}\n`,
    ...first,
    `## ${FAQ_PARTS[1]}\n`,
    ...second,
    "## Next\n\n- [A](/docs/migrate/a/)\n",
  ].join("\n");
}

describe("checkFaq", () => {
  // Task 0 of the site update names the two parts; Tasks 5 and 6 read the second one.
  it("names the two parts of the FAQ, and reads the entries of the first part", () => {
    expect(FAQ_PARTS).toEqual(["Questions", "Questions about agents and post-quantum"]);
    const renamed = page(8, 0).replace("## Questions\n", "## Other questions\n");
    expect(checkFaq(renamed, guides, docs).counts.entries).toBe(0);
    expect(checkFaq(page(8, 0), guides, docs).counts.entries).toBe(8);
  });

  it("passes on the real page and the real guides, and counts both parts", () => {
    const pages = docsPages();
    const faq = pages.find((p) => p.path === FAQ_PAGE)?.source ?? "";
    const real = migrationGuides(pages);
    const r = checkFaq(faq, real, docsUrls(pages));
    expect(r.failures).toEqual([]);
    expect(r.counts.guides).toBe(9);
    expect(r.counts.migration).toBeGreaterThanOrEqual(8);
    expect(r.counts.agent_pq).toBe(14);
    expect(r.counts.entries).toBe((r.counts.migration ?? 0) + 14);
  });

  it("gives the URL of each docs page", () => {
    const urls = docsUrls([
      { path: "docs/guides/agent-grants.mdx", source: "" },
      { path: "docs/reference/cli/index.md", source: "" },
    ]);
    expect(urls).toEqual(["/docs/guides/agent-grants/", "/docs/reference/cli/"]);
  });

  it("passes the fixture page with both parts", () => {
    const r = checkFaq(page(8), guides, docs);
    expect(r.failures).toEqual([]);
    expect(r.counts).toEqual({ entries: 20, migration: 8, agent_pq: 12, guides: 2 });
  });

  it("fails on a guide that no answer links", () => {
    const r = checkFaq(page(8), [...guides, "/docs/migrate/c/"], docs);
    expect(r.failures).toEqual(["no answer links the guide /docs/migrate/c/"]);
  });

  it("fails on an answer with no link", () => {
    const source = page(8).replace("See [the guide](/docs/migrate/a/#how-it-behaves).", "");
    const r = checkFaq(source, guides, docs);
    expect(r.failures).toEqual(['the answer of "Question 0?" has no link']);
  });

  it("fails on an answer whose link leaves the migration guides", () => {
    const source = page(8).replace(
      "See [the guide](/docs/migrate/a/#how-it-behaves).",
      "See [the guide](/docs/migrate/a/#how-it-behaves). Then read [Errors](/docs/reference/errors/).",
    );
    const r = checkFaq(source, guides, docs);
    expect(r.failures).toEqual([
      'the last sentence of the answer of "Question 0?" links no migration guide',
    ]);
  });

  // Case 4 of plan Task 6: the first part keeps the migration rule.
  it("keeps the migration rule: a first-part answer that links a guide last fails", () => {
    const source = page(8).replace(
      "See [the guide](/docs/migrate/a/#how-it-behaves).",
      "See [the guide](/docs/migrate/a/#how-it-behaves). Then read [Grants](/docs/guides/agent-grants/).",
    );
    const r = checkFaq(source, guides, docs);
    expect(r.failures).toEqual([
      'the last sentence of the answer of "Question 0?" links no migration guide',
    ]);
  });

  it("fails at fewer than 8 entries, and on a question with no question mark", () => {
    expect(checkFaq(page(7), guides, docs).failures).toEqual([
      '7 entries under "Questions"; the part needs at least 8',
    ]);
    const r = checkFaq(page(8).replace("### Question 1?", "### Question 1"), guides, docs);
    expect(r.failures).toEqual(['the question "Question 1" does not end with ?']);
  });

  // Case 2 of plan Task 6: the last sentence of a second-part answer links its page.
  it("fails on a second-part answer whose last sentence has no link", () => {
    const source = page(8).replace(
      "### Agent question 0?\n\nAn answer. See [the page](/docs/guides/agent-grants/#a-section).",
      "### Agent question 0?\n\nSee [the page](/docs/guides/agent-grants/#a-section). An answer.",
    );
    const r = checkFaq(source, guides, docs);
    expect(r.failures).toEqual([
      'the last sentence of the answer of "Agent question 0?" links no guide, concept, reference, or operations page',
    ]);
  });

  it("fails on a second-part answer with no link", () => {
    const source = page(8).replace(
      "### Agent question 1?\n\nAn answer. See [the page](/docs/concepts/post-quantum/#a-section).",
      "### Agent question 1?\n\nAn answer.",
    );
    const r = checkFaq(source, guides, docs);
    expect(r.failures).toEqual(['the answer of "Agent question 1?" has no link']);
  });

  it("fails on a second-part answer that links a migration guide last", () => {
    const source = page(8).replace(
      "### Agent question 0?\n\nAn answer. See [the page](/docs/guides/agent-grants/#a-section).",
      "### Agent question 0?\n\nAn answer. See [the guide](/docs/migrate/a/#how-it-behaves).",
    );
    const r = checkFaq(source, guides, docs);
    expect(r.failures).toEqual([
      'the last sentence of the answer of "Agent question 0?" links no guide, concept, reference, or operations page',
    ]);
  });

  // Case 3 of plan Task 6: the last link must name a docs page that exists.
  it("fails on a second-part answer whose last link names no docs page", () => {
    const source = page(8).replace(
      "### Agent question 0?\n\nAn answer. See [the page](/docs/guides/agent-grants/#a-section).",
      "### Agent question 0?\n\nAn answer. See [the page](/docs/guides/none/).",
    );
    const r = checkFaq(source, guides, docs);
    expect(r.failures).toEqual([
      'the last sentence of the answer of "Agent question 0?" links /docs/guides/none/, which is no docs page',
    ]);
  });

  it("fails on a second-part question with no question mark", () => {
    const r = checkFaq(
      page(8).replace("### Agent question 2?", "### Agent question 2"),
      guides,
      docs,
    );
    expect(r.failures).toEqual(['the question "Agent question 2" does not end with ?']);
  });

  // Review fix round 1 of Task 6: copy facts that a reader can take too far.
  // Each row reads one answer of the real page, and names the guide fact it holds.
  describe("the copy facts of the second part", () => {
    const faq = docsPages().find((p) => p.path === FAQ_PAGE)?.source ?? "";
    /** The answer of one question: the answers of this part are one line each. */
    const answerOf = (question: string): string =>
      faq.split(`### ${question}\n\n`)[1]?.split("\n")[0] ?? "";

    // agent-grants "The proof of presence and the passkeys": "fresh" proves a
    // recent sign-in, not a person; the passkey prompt shows the site, not the approval.
    it("states the limits of the proof of presence", () => {
      const a = answerOf("Can I prove that a person approved an agent action?");
      expect(a).toMatch(/^Not fully\b/);
      expect(a).toContain('`agents.approval.presence: "none"`');
      expect(a).toContain("not a person");
      expect(a).toContain("not the action");
    });

    // concepts/post-quantum "What stays open": most passkey authenticators are classical.
    it("names the authenticator of an ML-DSA-44 passkey, with no plain yes", () => {
      const passkeys = answerOf("Do passkeys work with ML-DSA-44?");
      expect(passkeys).not.toMatch(/^Yes\b/);
      expect(passkeys).toContain("authenticator");
      expect(answerOf("What stays classical in an authtempo deployment?")).toContain(
        "most passkey authenticators",
      );
    });

    // agent-grants "Receipts": a deny rate_limited or invalid_token gets no receipt;
    // "The signed head": an empty page has head null.
    it("claims no receipt for each deny, and no head for an empty page", () => {
      const a = answerOf("How do I see what an agent did with its grant?");
      expect(a).not.toMatch(/\beach deny\b/i);
      expect(a).not.toMatch(/\beach page\b/i);
      expect(a).toContain("most denies");
      expect(a).toContain("A page with rows has a signed head");
    });
  });

  // Case 5 of plan Task 6: the second part holds at least 12 entries.
  it("fails at fewer than 12 entries in the second part", () => {
    expect(AGENT_PQ_MIN).toBe(12);
    expect(checkFaq(page(8, 11), guides, docs).failures).toEqual([
      '11 entries under "Questions about agents and post-quantum"; the part needs at least 12',
    ]);
    expect(checkFaq(page(8, 12), guides, docs).failures).toEqual([]);
  });
});

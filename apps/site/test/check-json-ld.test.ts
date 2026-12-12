import { describe, expect, it } from "vitest";
import { FAQ_PAGE } from "../scripts/check-faq.ts";
import { checkJsonLd } from "../scripts/check-json-ld.ts";
import { distFiles, distPages, docsPages } from "../scripts/lib/load.ts";
import { HOME } from "../src/data/home.ts";
import {
  expectedJsonLd,
  faqEntries,
  faqJsonLd,
  jsonLdText,
  organizationJsonLd,
  softwareJsonLd,
} from "../src/data/json-ld.ts";
import { readRepoText, rootLicense } from "../src/data/repo.ts";
import { REPO_URL, SITE } from "../src/data/site.ts";

/** Three entries under the two parts of FAQ_PARTS, and one entry under each other H2. */
const FAQ = [
  "---",
  "title: FAQ",
  "---",
  "",
  "## Before you start",
  "",
  "### Not an entry?",
  "",
  "Text.",
  "",
  "## Questions",
  "",
  "### Do my users reset their passwords?",
  "",
  "No. [How it behaves](/docs/migrate/cutover/#how-it-behaves) states the rule of `hash`.",
  "",
  "### Can I go back?",
  "",
  "Yes, with the",
  "compatibility package.",
  "",
  "## Questions about agents and post-quantum",
  "",
  "### Does authtempo sign tokens with ML-DSA?",
  "",
  "Yes: **ML-DSA-44** signs each JWT of core.",
  "",
  "## Next",
  "",
  "### Not an entry either?",
  "",
  "Text.",
  "",
].join("\n");

type Block = Record<string, unknown>;

const script = (blocks: readonly object[]) =>
  `<script type="application/ld+json">${jsonLdText(blocks)}</script>`;
const page = (...scripts: string[]) =>
  `<html><head><script>toggle()</script>${scripts.join("")}</head><body></body></html>`;

/** The input of a build whose pages hold `home` and `faq`, with the data that gives the same blocks. */
function input(home: readonly Block[], faq: readonly Block[], source = FAQ) {
  return {
    pages: new Map([
      ["index.html", page(script(home))],
      ["docs/faq/index.html", page(script(faq))],
      ["features/index.html", page()],
    ]),
    expected: new Map<string, readonly object[]>([
      ["index.html", home],
      ["docs/faq/index.html", faq],
    ]),
    faq: source,
    files: new Set(["index.html", "favicon-192.png"]),
  };
}

const HOME_BLOCKS: readonly Block[] = [softwareJsonLd(), organizationJsonLd()];
const FAQ_BLOCKS: readonly Block[] = [faqJsonLd(FAQ)];
const withSoftware = (extra: Block): Block[] => [
  { ...softwareJsonLd(), ...extra },
  organizationJsonLd(),
];
const NO_PRICE = "JSON-LD of the site holds no price, rating, or review";

describe("the JSON-LD blocks", () => {
  it("builds SoftwareApplication from the site data", () => {
    const core = JSON.parse(readRepoText("packages/core/package.json") ?? "{}") as {
      version: string;
    };
    expect(softwareJsonLd()).toEqual({
      "@context": "https://schema.org",
      "@type": "SoftwareApplication",
      name: HOME.title,
      description: HOME.description,
      url: SITE.origin,
      applicationCategory: "DeveloperApplication",
      softwareVersion: core.version,
      license: `https://spdx.org/licenses/${rootLicense()}.html`,
      isAccessibleForFree: true,
      publisher: { "@id": `${SITE.origin}/#organization` },
    });
  });

  it("builds Organization from the site data, with its own logo and no sameAs while REPO_URL is null", () => {
    expect(REPO_URL).toBeNull();
    expect(organizationJsonLd()).toEqual({
      "@context": "https://schema.org",
      "@type": "Organization",
      "@id": `${SITE.origin}/#organization`,
      name: HOME.title,
      url: SITE.origin,
      logo: `${SITE.origin}/favicon-192.png`,
    });
  });

  it("builds FAQPage from each entry under FAQ_PARTS, as plain text", () => {
    expect(faqJsonLd(FAQ)).toEqual({
      "@context": "https://schema.org",
      "@type": "FAQPage",
      mainEntity: [
        {
          "@type": "Question",
          name: "Do my users reset their passwords?",
          acceptedAnswer: {
            "@type": "Answer",
            text: "No. How it behaves states the rule of hash.",
          },
        },
        {
          "@type": "Question",
          name: "Can I go back?",
          acceptedAnswer: { "@type": "Answer", text: "Yes, with the compatibility package." },
        },
        {
          "@type": "Question",
          name: "Does authtempo sign tokens with ML-DSA?",
          acceptedAnswer: { "@type": "Answer", text: "Yes: ML-DSA-44 signs each JWT of core." },
        },
      ],
    });
  });

  it("turns a second-part answer with links and code spans into plain text", () => {
    const source = [
      "## Questions about agents and post-quantum",
      "",
      "### Do passkeys work with ML-DSA-44?",
      "",
      "Yes: put `-48` in `passkey.algorithms`, and read [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693)",
      "(the exchange). [Passkeys](/docs/reference/config/#passkeys) gives the rule.",
      "",
    ].join("\n");
    expect(faqJsonLd(source).mainEntity).toEqual([
      {
        "@type": "Question",
        name: "Do passkeys work with ML-DSA-44?",
        acceptedAnswer: {
          "@type": "Answer",
          text: "Yes: put -48 in passkey.algorithms, and read RFC 8693 (the exchange). Passkeys gives the rule.",
        },
      },
    ]);
  });

  it("cleans a question name as it cleans an answer", () => {
    const source =
      "## Questions\n\n### Does `getAccessToken` of **Better Auth** still work?\n\nNo.\n";
    expect(faqEntries(source)).toEqual([
      { question: "Does getAccessToken of Better Auth still work?", answer: "No." },
    ]);
  });

  it.each([
    [
      "a list",
      "Two rules:\n\n- one *rule* here,\n* two `x`\n1. three [a](/b/).",
      "Two rules: one rule here, two x three a.",
    ],
    [
      "a table",
      "The table:\n\n| Key | Value |\n| --- | :---: |\n| a | `b` |",
      "The table: Key, Value a, b",
    ],
    [
      "italic marks",
      "An *italic* and _other_ word, snake_case_name stays.",
      "An italic and other word, snake_case_name stays.",
    ],
    ["HTML", 'A <code>tag</code> and <a href="/x/">link</a>.<br/>End.', "A tag and link. End."],
  ])("turns %s into plain text", (_, markdown, text) => {
    expect(faqEntries(`## Questions\n\n### Q?\n\n${markdown}\n`)[0]?.answer).toBe(text);
  });

  it("gives the same FAQPage for the source and for its body", () => {
    expect(faqJsonLd(FAQ.split("---\n").slice(2).join("---\n"))).toEqual(faqJsonLd(FAQ));
  });

  it("writes no < in the script text, so the text cannot close the script", () => {
    const text = jsonLdText([{ name: "</script><script>x()</script>" }]);
    expect(text).not.toContain("<");
    expect(JSON.parse(text)).toEqual({ name: "</script><script>x()</script>" });
    expect(JSON.parse(jsonLdText([{ a: 1 }, { b: 2 }]))).toEqual([{ a: 1 }, { b: 2 }]);
  });
});

describe("checkJsonLd", () => {
  it("passes the blocks of the data", () => {
    const r = checkJsonLd(input(HOME_BLOCKS, FAQ_BLOCKS));
    expect(r.failures).toEqual([]);
    expect(r.counts).toEqual({ pages: 2, blocks: 3, questions: 3 });
  });

  it.each(["offers", "price", "priceCurrency", "aggregateRating", "review"])(
    "refuses the key %s",
    (key) => {
      const r = checkJsonLd(input(withSoftware({ [key]: { "@type": "Thing" } }), FAQ_BLOCKS));
      expect(r.failures).toEqual([
        `index.html SoftwareApplication holds the key ${key}; ${NO_PRICE}`,
      ]);
    },
  );

  it("refuses a price key at any depth", () => {
    const r = checkJsonLd(
      input(withSoftware({ publisher: { "@id": "x", offers: { price: "0" } } }), FAQ_BLOCKS),
    );
    expect(r.failures).toEqual([
      `index.html SoftwareApplication holds the key offers; ${NO_PRICE}`,
      `index.html SoftwareApplication holds the key price; ${NO_PRICE}`,
    ]);
  });

  it.each([
    ["free, $0", "$0"],
    ["one €", "€"],
    ["See the Pricing page", "Pricing"],
  ])("refuses the price text %s", (description, found) => {
    const r = checkJsonLd(input(withSoftware({ description }), FAQ_BLOCKS));
    expect(r.failures).toEqual([
      `index.html SoftwareApplication holds the price text "${found}"; ${NO_PRICE}`,
    ]);
  });

  it("refuses a price text in an answer", () => {
    const faq = FAQ.replace("Yes, with the", "Yes, for 5 USD, with the");
    const r = checkJsonLd(input(HOME_BLOCKS, [faqJsonLd(faq)], faq));
    expect(r.failures).toEqual([
      `docs/faq/index.html FAQPage holds the price text "5 USD"; ${NO_PRICE}`,
    ]);
  });

  it.each([
    ["name", "Does `x` work?", "`"],
    ["name", "Does **x** work?", "**"],
    ["answer", "See [the guide](/docs/x/).", "]("],
    ["answer", "Yes, `x` does.", "`"],
    ["answer", "Yes, **x** does.", "**"],
    ["answer", "- one item", "- "],
    ["answer", "A <em>word</em>.", "<em>"],
    ["answer", 'A <a href="/x/">link</a>.', '<a href="/x/">'],
    ["answer", "A word</span>.", "</span>"],
  ])("refuses markup in a %s: %s", (field, value, mark) => {
    const faq = faqJsonLd(FAQ) as { mainEntity: Record<string, unknown>[] };
    const first = faq.mainEntity[0] ?? {};
    const changed =
      field === "name"
        ? { ...first, name: value }
        : { ...first, acceptedAnswer: { "@type": "Answer", text: value } };
    const block = { ...faq, mainEntity: [changed, ...faq.mainEntity.slice(1)] };
    const name = field === "name" ? value : String(first.name);
    expect(checkJsonLd(input(HOME_BLOCKS, [block])).failures).toEqual([
      `docs/faq/index.html FAQPage question "${name}" holds the markup "${mark}" in its ${field}; JSON-LD text is plain`,
    ]);
  });

  it("keeps the text of a code span, such as a placeholder <base url>, and passes it", () => {
    const faq =
      "## Questions\n\n### How do I run it?\n\nRun `authtempo check <base url> --outbound` with `<token>`.\n";
    const text = faqEntries(faq)[0]?.answer;
    expect(text).toBe("Run authtempo check <base url> --outbound with <token>.");
    const r = checkJsonLd(input(HOME_BLOCKS, [faqJsonLd(faq)], faq));
    expect(r.failures).toEqual([]);
  });

  it("counts the questions against the entries under FAQ_PARTS", () => {
    const short = FAQ.replace(
      "### Can I go back?\n\nYes, with the\ncompatibility package.\n\n",
      "",
    );
    const r = checkJsonLd(input(HOME_BLOCKS, [faqJsonLd(short)]));
    expect(r.failures).toEqual([
      "docs/faq/index.html FAQPage has 2 questions; faq.md has 3 entries under Questions, Questions about agents and post-quantum",
    ]);
  });

  it("refuses a block that differs from the site data", () => {
    const r = checkJsonLd({
      ...input(withSoftware({ softwareVersion: "0.0.1" }), FAQ_BLOCKS),
      expected: new Map<string, readonly object[]>([
        ["index.html", HOME_BLOCKS],
        ["docs/faq/index.html", FAQ_BLOCKS],
      ]),
    });
    expect(r.failures).toEqual(["index.html JSON-LD differs from the site data at build time"]);
  });

  it("refuses a script that does not parse", () => {
    const x = input(HOME_BLOCKS, FAQ_BLOCKS);
    x.pages.set("index.html", page('<script type="application/ld+json">{"a":</script>'));
    const r = checkJsonLd(x);
    expect(r.failures).toHaveLength(1);
    expect(r.failures[0]).toMatch(/^index\.html has a JSON-LD script that does not parse: /);
  });

  it("refuses another context, an unknown type, and a lost key", () => {
    const { softwareVersion: _, ...lost } = softwareJsonLd() as Block;
    const r = checkJsonLd(
      input(
        [
          lost,
          { ...organizationJsonLd(), "@context": "http://schema.org" },
          { "@context": "https://schema.org", "@type": "Product" },
        ],
        FAQ_BLOCKS,
      ),
    );
    expect(r.failures).toEqual([
      "index.html SoftwareApplication lacks softwareVersion",
      "index.html Organization has the @context http://schema.org; it is https://schema.org",
      "index.html has the @type Product; a block is SoftwareApplication, Organization, or FAQPage",
    ]);
  });

  it("refuses a logo that is not a file of the site", () => {
    const org = { ...organizationJsonLd(), logo: "https://other.example/logo.png" };
    const r = checkJsonLd(input([softwareJsonLd(), org], FAQ_BLOCKS));
    expect(r.failures).toEqual([
      "index.html Organization has the logo https://other.example/logo.png, which is not a file of the site",
    ]);
  });

  it("refuses JSON-LD on another page, a page with none, and a second script", () => {
    const x = input(HOME_BLOCKS, FAQ_BLOCKS);
    x.pages.set("features/index.html", page(script(HOME_BLOCKS)));
    x.pages.set("docs/faq/index.html", page());
    x.pages.set("index.html", page(script(HOME_BLOCKS), script(HOME_BLOCKS)));
    expect(checkJsonLd(x).failures).toEqual([
      "index.html has 2 JSON-LD scripts; a page has one",
      "docs/faq/index.html has no JSON-LD script",
      "features/index.html holds JSON-LD; only index.html, docs/faq/index.html do",
      "read 0 pages",
      "read 0 blocks",
      "read 0 questions",
    ]);
  });

  it("fails on zero pages", () => {
    expect(
      checkJsonLd({ pages: new Map(), expected: new Map(), faq: "", files: new Set() }).failures,
    ).toEqual(["read 0 pages", "read 0 blocks", "read 0 questions"]);
  });
});

describe("the JSON-LD of the build", () => {
  const faqSource = docsPages().find((p) => p.path === FAQ_PAGE)?.source ?? "";
  const pages = distPages();

  it("holds two blocks on the home and one on /docs/faq/, each as the data gives it", () => {
    const r = checkJsonLd({
      pages,
      expected: expectedJsonLd(faqSource),
      faq: faqSource,
      files: distFiles(),
    });
    expect(r.failures).toEqual([]);
    expect(r.counts.pages).toBe(2);
    expect(r.counts.blocks).toBe(3);
    const entries = faqSource.split("\n").filter((l) => l.startsWith("### ")).length;
    expect(r.counts.questions).toBe(entries);
  });
});

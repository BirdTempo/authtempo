import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  ABSENCE,
  ALLOWED_PHRASES,
  checkClaims,
  FACT_PAGES,
  SUPERLATIVES,
} from "../scripts/check-claims.ts";
import { SITE } from "../scripts/lib/paths.ts";
import { otherNames } from "../src/data/compare.ts";
import { MATRIX_NAMES, MATRIX_PROVIDERS } from "../src/data/compare-matrix.ts";

/** One root page with `body` in its main element. */
const page = (body: string) =>
  new Map([
    ["pricing/index.html", `<header>Auth0 $5</header><main id="main" class="x">${body}</main>`],
  ]);
const run = (body: string) => checkClaims({ pages: page(body), names: otherNames() }).failures;

/** One root page with a head, as the layout Site.astro writes it, and `body` in its main element. */
const doc = (title: string, description: string, body: string) =>
  new Map([
    [
      "agents/index.html",
      `<html><head><title>${title}</title><meta name="description" content="${description}" /></head><body><main id="main">${body}</main></body></html>`,
    ],
  ]);
const runDoc = (title: string, description: string, body: string) =>
  checkClaims({ pages: doc(title, description, body), names: otherNames() }).failures;

/** The root pages that the runner gives the check: each one but the fact pages, as check.ts filters them. */
const asRunner = (pages: Map<string, string>) =>
  new Map([...pages].filter(([path]) => !FACT_PAGES.includes(path)));

// Spec 24 item 4 (final review m1 of plan 11b): no customer, quote, logo of
// another company, or price of another company outside /compare/.
describe("check-claims", () => {
  it("reads the name of each other product of the compare data and the matrix, in full and in short", () => {
    expect(otherNames()).toEqual([
      "Better Auth",
      "Supabase Auth",
      "Supabase",
      "Clerk",
      "Auth0",
      "Firebase Auth",
      "Firebase",
      "Amazon Cognito",
      "Cognito",
      "WorkOS",
      "Auth.js",
      "Okta",
      "Stytch",
      "Descope",
      "Firebase Authentication",
      "Microsoft Entra External ID",
      "Entra",
      "FusionAuth",
      "Keycloak",
      "Ory",
      "Logto",
      "Kinde",
      "Frontegg",
    ]);
  });

  it("holds each name of the 17 matrix providers in the list", () => {
    expect(MATRIX_PROVIDERS.length).toBe(17);
    for (const p of MATRIX_PROVIDERS) expect(otherNames()).toContain(MATRIX_NAMES[p]);
  });

  // The fact pages name other products by design. Each other root page stays under this rule.
  it("leaves out the four fact pages only, and the runner filters by that list", () => {
    expect(FACT_PAGES).toEqual([
      "compare/index.html",
      "compare/clerk/index.html",
      "compare/agents/index.html",
      "compare/post-quantum/index.html",
    ]);
    const runner = readFileSync(`${SITE}scripts/check.ts`, "utf8");
    expect(runner).toContain("rootPages()].filter(([path]) => !FACT_PAGES.includes(path))");
  });

  // Case 5 of Task 0: a matrix name fails a root page, and the matrix page passes.
  it("fails a matrix name on /agents/, and the matrix page passes", () => {
    const pages = new Map([
      ["agents/index.html", '<main id="main"><p>Descope has agent features.</p></main>'],
      [
        "compare/agents/index.html",
        '<main id="main"><h2>The only matrix</h2><p>Descope and Okta. No other row.</p></main>',
      ],
    ]);
    expect(checkClaims({ pages: asRunner(pages), names: otherNames() }).failures).toEqual([
      "agents/index.html names Descope",
    ]);
  });

  // Case 3 of Task 0, and rule 6: a superlative in a heading, the title, or the description.
  it("fails a superlative in an h2, and one heading gives one failure", () => {
    expect(run("<h2>The only agent check</h2>")).toEqual([
      'pricing/index.html has a superlative in an h2: "only"',
    ]);
  });

  it("fails each superlative word in an h1 to h3, the title, and the description", () => {
    expect(SUPERLATIVES).toEqual([
      "first",
      "only",
      "unique",
      "unlike",
      "best",
      "fastest",
      "strongest",
      "safest",
      "most",
      "leading",
      "unmatched",
    ]);
    for (const word of SUPERLATIVES) {
      expect(run(`<h1>A ${word} grant</h1>`)).toEqual([
        `pricing/index.html has a superlative in an h1: "${word}"`,
      ]);
      expect(run(`<h3 class="x">The ${word.toUpperCase()} check</h3>`)).toEqual([
        `pricing/index.html has a superlative in an h3: "${word.toUpperCase()}"`,
      ]);
    }
    expect(runDoc("The best auth · authtempo", "A plain line.", "<p>x</p>")).toEqual([
      'agents/index.html has a superlative in the title: "best"',
    ]);
    expect(runDoc("Agents · authtempo", "The most narrow grant.", "<p>x</p>")).toEqual([
      'agents/index.html has a superlative in the description: "most"',
    ]);
  });

  it("reads whole words only, and no heading below h3", () => {
    expect(run("<h2>Firstly, almost a uniquely leadingx grant</h2>")).toEqual([]);
    expect(run("<h4>The only detail</h4>")).toEqual([
      'pricing/index.html makes an absence claim: "The only"',
    ]);
    expect(run("<h4>An only child</h4>")).toEqual([]);
  });

  // Case 6 of Task 0: rule 6 reads the headings only, so a body "only" passes.
  it("keeps a body only", () => {
    expect(run("<p>Only the user decides.</p>")).toEqual([]);
  });

  // Case 4 of Task 0, and rule 7: an absence claim in the main text.
  it("fails an absence claim in the main text", () => {
    expect(run("<p>no other provider has it</p>")).toEqual([
      'pricing/index.html makes an absence claim: "no other"',
    ]);
  });

  it("fails each absence phrase, in any case, also in a heading with no superlative", () => {
    expect(ABSENCE).toEqual([
      "the only",
      "no other",
      "nobody else",
      "no one else",
      "unlike other",
      "unlike any",
    ]);
    for (const phrase of ABSENCE)
      expect(run(`<p>It is ${phrase.toUpperCase()} way.</p>`)).toEqual([
        `pricing/index.html makes an absence claim: "${phrase.toUpperCase()}"`,
      ]);
    expect(run("<h2>No other provider checks</h2>")).toEqual([
      'pricing/index.html makes an absence claim: "No other"',
    ]);
    expect(run("<p>Bathe only once. No otherwise rule.</p>")).toEqual([]);
  });

  it("passes a page with no claim, and reads the main element only", () => {
    expect(run("<p>authtempo charges nothing. Workers Paid runs the hash.</p>")).toEqual([]);
  });

  it("fails a price of another company", () => {
    expect(run("<p>It costs $<span>35</span> a month.</p>")).toEqual([
      'pricing/index.html names a price: "$ 35"',
    ]);
    expect(run("<p>It costs 25 USD.</p>")).toEqual(['pricing/index.html names a price: "25 USD"']);
  });

  it("fails a quote and an image, as a logo", () => {
    for (const tag of ["blockquote", "q", "img", "picture", "figure"])
      expect(run(`<p>x</p><${tag} src="a">y</${tag}>`)).toEqual([
        `pricing/index.html has a ${tag} element`,
      ]);
  });

  it("fails a customer claim", () => {
    expect(run("<p>Trusted by Acme Corp.</p>")).toEqual([
      'pricing/index.html makes a customer claim: "Trusted by"',
    ]);
    expect(run("<p>Our customers say so.</p>")).toEqual([
      'pricing/index.html makes a customer claim: "customers"',
    ]);
  });

  it("fails a name of another product, also in short, as a whole word only", () => {
    expect(run("<p>Move from Auth0 or from Cognito.</p>")).toEqual([
      "pricing/index.html names Auth0",
      "pricing/index.html names Cognito",
    ]);
    expect(run("<p>The clerkship and Auth0x pass.</p>")).toEqual([]);
  });

  it("passes an allowed phrase of the compatibility package, and nothing more", () => {
    expect(ALLOWED_PHRASES.length).toBe(5);
    expect(
      run("<h2>Better Auth compatibility</h2><p>Run an app written for Better Auth.</p>"),
    ).toEqual([]);
    expect(run("<p>Better Auth compatibility. Better Auth is slow.</p>")).toEqual([
      "pricing/index.html names Better Auth",
    ]);
  });

  // The SCIM line of features.ts (home, /features/) and of the demo facts (/demo/) names two directories.
  it("passes the two allowed phrases of the SCIM directories, and nothing more", () => {
    expect(
      run("<p>A directory such as Entra ID or Okta reads the SCIM server of an organization.</p>"),
    ).toEqual([]);
    expect(run("<p>SCIM needs a directory, such as Entra ID or Okta, and a domain.</p>")).toEqual(
      [],
    );
    expect(run("<p>A directory such as Entra ID or Okta. Okta is slow.</p>")).toEqual([
      "pricing/index.html names Okta",
    ]);
  });

  it("fails a page with no main element, and a run with no page", () => {
    const none = checkClaims({ pages: new Map([["a/index.html", "<p>$5</p>"]]), names: ["X"] });
    expect(none.failures).toEqual(["a/index.html has no main element"]);
    expect(checkClaims({ pages: new Map(), names: ["X"] }).failures).toEqual(["read 0 pages"]);
  });
});

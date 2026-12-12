import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it, vi } from "vitest";
import { parseFrontmatter } from "../scripts/lib/markdown.ts";
import { DIST, SITE_CONTENT } from "../scripts/lib/paths.ts";

// The page /post-quantum/ of the site update of 2026-12-11 (Task 2). `pnpm test`
// runs `astro build` before vitest, so dist is newer than the change.
const ENTRY = readFileSync(`${SITE_CONTENT}post-quantum.md`, "utf8");
const BODY = parseFrontmatter(ENTRY)?.body ?? "";

/** The text of an HTML fragment: no tags, the five named entities read, the spaces joined. */
const textOf = (html: string) =>
  html
    .replace(/<[^>]+>/g, "")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ")
    .trim();

const html = readFileSync(`${DIST}post-quantum/index.html`, "utf8");
const main = /<main\b[^>]*>([\s\S]*?)<\/main>/.exec(html)?.[1] ?? "";

/** Each section of the page that has an h2: its heading text, its text, and its link targets. */
const sections = [...main.matchAll(/<section\b[^>]*>([\s\S]*?)<\/section>/g)]
  .map((m) => m[1] ?? "")
  .filter((s) => s.includes("<h2"))
  .map((s) => ({
    heading: textOf(/<h2\b[^>]*>([\s\S]*?)<\/h2>/.exec(s)?.[1] ?? ""),
    text: textOf(s),
    hrefs: [...s.matchAll(/<a\b[^>]*\shref="([^"]*)"/g)].map((a) => a[1] ?? ""),
  }));

const section = (heading: string) => {
  const s = sections.find((x) => x.heading === heading);
  if (s === undefined) throw new Error(`/post-quantum/ has no section "${heading}"`);
  return s;
};

/** The section titles of the plan, in the order of the claims P1, P2 and P3, P4, P5, P6 and P7, P8. */
const GUIDES: readonly [string, readonly string[]][] = [
  [
    "Recorded traffic is the risk today.",
    ["/docs/concepts/post-quantum/#the-attack-that-starts-today"],
  ],
  [
    "ML-DSA-44 for tokens and passkeys.",
    ["/docs/operations/key-rotation/#switch-to-ml-dsa-44", "/docs/reference/config/#passkeys"],
  ],
  ["Check the key agreement of your host.", ["/docs/reference/cli/check/#key_agreement"]],
  ["Check each outbound host by name.", ["/docs/reference/cli/check/#outbound_key_agreement"]],
  [
    "What stays classical.",
    [
      "/docs/concepts/post-quantum/#the-three-kinds",
      "/docs/concepts/post-quantum/#what-stays-open",
    ],
  ],
  ["One handshake, one machine, one time.", ["/docs/reference/cli/check/#the-limit-of-one-probe"]],
];

describe("the page /post-quantum/", () => {
  afterEach(() => {
    vi.doUnmock("@authtempo/cli");
    vi.doUnmock("@authtempo/core");
    vi.resetModules();
  });

  it("states the group of the CLI and the COSE id of ML-DSA-44, and the entry holds no copy", () => {
    expect(main).toContain("<code>X25519MLKEM768</code>");
    expect(main).toContain("<code>-48</code>");
    expect(BODY).not.toContain("X25519MLKEM768");
    expect(BODY).not.toContain("-48");
  });

  it("takes each value from its import, so a changed import changes the page", async () => {
    vi.doMock("@authtempo/cli", () => ({ POST_QUANTUM_GROUP: "GROUP_OF_THE_TEST" }));
    vi.doMock("@authtempo/core", async (original) => {
      const core = await original<typeof import("@authtempo/core")>();
      return { ...core, COSE_ALGORITHMS: { ...core.COSE_ALGORITHMS, ML_DSA_44: -4242 } };
    });
    vi.resetModules();
    const { fillValues } = await import("../src/data/post-quantum.ts");
    const filled = fillValues(BODY);
    expect(filled).toContain("`GROUP_OF_THE_TEST`");
    expect(filled).toContain("`-4242`");
    expect(filled).not.toContain("X25519MLKEM768");
    expect(filled).not.toContain("`-48`");
  });

  it("refuses an unknown token and a value that the entry does not state", async () => {
    const { fillValues } = await import("../src/data/post-quantum.ts");
    expect(() => fillValues("`{POST_QUANTUM_GROUP}` and `{COSE_ML_DSA_44}` and `{NONE}`")).toThrow(
      "no value for the token {NONE}",
    );
    expect(() => fillValues("`{POST_QUANTUM_GROUP}`")).toThrow("states no {COSE_ML_DSA_44}");
  });

  it("has the six sections of the plan, in order", () => {
    expect(sections.map((s) => s.heading)).toEqual(GUIDES.map(([heading]) => heading));
  });

  it("states both threats: recorded traffic opened later, and a forgery from the day of a quantum computer", () => {
    const { text } = section("Recorded traffic is the risk today.");
    expect(text).toContain("An attacker can record the TLS traffic of today and keep it.");
    expect(text).toContain(
      "A later quantum computer opens each recorded session that used a classical key agreement.",
    );
    expect(text).toContain(
      "An attacker can forge a classical signature from the day that a quantum computer exists, and not before.",
    );
  });

  it("names each part that stays classical", () => {
    const { text } = section("What stays classical.");
    expect(text).toContain("the certificate of the host");
    expect(text).toContain("the ID tokens of social and SSO providers");
    expect(text).toContain("SAML signatures");
    expect(text).toContain("ML-DSA-44 does not work with oauth");
    expect(text).toContain("No API of Workers shows the group of a fetch");
  });

  it("states the limit of one probe", () => {
    expect(section("One handshake, one machine, one time.").text).toContain(
      "Each check reads one handshake from one machine at one time.",
    );
  });

  it.each(GUIDES)("links the guide of the section %s", (heading, hrefs) => {
    for (const href of hrefs) expect(section(heading).hrefs).toContain(href);
  });

  it("says that the outbound hosts need --outbound, in the lede and in the outbound section", () => {
    const lede = textOf(/<p\b[^>]*>([\s\S]*?)<\/p>/.exec(main)?.[1] ?? "");
    expect(lede).toContain("--outbound adds each outbound host that it can name");
    expect(section("Check each outbound host by name.").text).toContain(
      "authtempo check --outbound makes the same handshake with each outbound host that it can name",
    );
  });

  // Fix round 1, Important 1: a passkey is post-quantum when its authenticator makes an ML-DSA-44 key.
  it("says that a user needs an authenticator that makes an ML-DSA-44 key", () => {
    expect(section("ML-DSA-44 for tokens and passkeys.").text).toContain(
      "So a user needs an authenticator that makes an ML-DSA-44 key.",
    );
  });

  // Fix round 1, Important 2: the route lists some kinds of host; the others need --outbound-host.
  it("names the hosts that the route lists, the hosts to give by hand, and the CIMD hosts", () => {
    const { text, hrefs } = section("Check each outbound host by name.");
    expect(text).toContain(
      "The route lists the hosts that the config and the rows name: social providers, OIDC connections of SSO, client key sets, and back-channel sign-out.",
    );
    expect(text).toContain(
      "Give each other host with --outbound-host, such as the hosts of mail, SMS, the captcha, the breach check, and OTLP.",
    );
    expect(text).toContain("No list names the hosts of CIMD agents");
    expect(hrefs).toContain("/docs/reference/cli/check/#the-hosts-that-you-give");
  });

  // Ruling S5: the description has the limit of the lede, and stays under 160 characters.
  it("limits the outbound hosts in the description to the hosts that the checks can name", () => {
    const description = /<meta name="description" content="([^"]*)"/.exec(html)?.[1] ?? "";
    expect(description).toMatch(/ of each outbound host that they can name\.$/);
    expect(description.length).toBeLessThan(160);
  });

  it("refuses a token outside a code span", async () => {
    const { fillValues } = await import("../src/data/post-quantum.ts");
    expect(() =>
      fillValues("`{POST_QUANTUM_GROUP}` and `{COSE_ML_DSA_44}` and {POST_QUANTUM_GROUP}"),
    ).toThrow("a token outside a code span: {POST_QUANTUM_GROUP}");
  });
});

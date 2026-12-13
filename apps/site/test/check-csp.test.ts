import { describe, expect, it } from "vitest";
import { checkCsp, DIRECTIVES, inlineScripts } from "../scripts/check-csp.ts";
import { scriptHash } from "../scripts/check-script.ts";
import { CSP_HOSTS } from "../src/data/site-analytics.ts";

const TOGGLE = "document.documentElement.dataset.theme = 'dark';";
const PROVIDER = "window.provider = 1;";
const COMMENT = "# style-src counts in this build: style elements 1, style attributes 1.";
const STYLED = '<style>a{color:red}</style><p style="margin:0"></p>';

interface Policy {
  hashes?: readonly string[];
  style?: string;
  comment?: string | null;
  replace?: [string, string];
}

/** The tag host, and the img-src and connect-src values of plan 2026-12-12-site-analytics Task 1, as literal text. */
const TAG = "https://www.googletagmanager.com";
const IMG = "img-src 'self' data: https://www.googletagmanager.com https://*.google-analytics.com";
const CONNECT =
  "connect-src 'self' https://www.googletagmanager.com https://*.google-analytics.com https://*.analytics.google.com";
const ONLY =
  "it has only default-src, frame-ancestors, form-action, base-uri, object-src, img-src, connect-src, script-src, style-src";

/** A _headers file in the form of public/_headers.template, after write-headers. */
function headers(p: Policy = {}): string {
  const hashes = (p.hashes ?? [scriptHash(TOGGLE), scriptHash(PROVIDER)]).map((h) => `'${h}'`);
  let csp = `default-src 'self'; script-src 'self' 'wasm-unsafe-eval' ${TAG} ${hashes.join(" ")}; style-src ${p.style ?? "'self' 'unsafe-inline'"}; ${IMG}; ${CONNECT}; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'`;
  if (p.replace) csp = csp.replace(p.replace[0], p.replace[1]);
  const comment = p.comment === undefined ? COMMENT : p.comment;
  return [
    ...(comment === null ? [] : [comment]),
    "/*",
    `  Content-Security-Policy: ${csp}`,
    "  Referrer-Policy: no-referrer",
    "  X-Content-Type-Options: nosniff",
    "  Permissions-Policy: camera=(), microphone=(), geolocation=()",
    "",
    "/docs/reference/openapi.json",
    "  Access-Control-Allow-Origin: *",
    "",
  ].join("\n");
}

/** The files of a dist with the written _headers and no template. */
const FILES: ReadonlySet<string> = new Set(["_headers", "index.html", "docs/index.html"]);
const check = (pages: ReadonlyMap<string, string>, text: string | null, files = FILES) =>
  checkCsp(pages, text, files);

const PAGES = new Map([
  ["index.html", `<html><head><script>${TOGGLE}</script></head><body>${STYLED}</body></html>`],
  [
    "docs/index.html",
    `<html><head><script>${PROVIDER}</script><script type="module">${TOGGLE}</script><script type="module" src="/_astro/a.js"></script></head><body></body></html>`,
  ],
]);

describe("inlineScripts", () => {
  it("returns the text of each inline script, and skips a file and a JSON script", () => {
    expect(
      inlineScripts(
        `<script>a()</script><script type="module">b()</script><script src="/c.js"></script><script type="application/json">{}</script><script type="application/ld+json">{}</script>`,
      ),
    ).toEqual(["a()", "b()"]);
  });
});

describe("checkCsp", () => {
  // One source for the hosts: the literal text of the plan equals the data file.
  it("holds 9 directives, and the hosts of src/data/site-analytics.ts", () => {
    expect(DIRECTIVES).toHaveLength(9);
    expect(CSP_HOSTS.script).toEqual([TAG]);
    expect(`img-src 'self' data: ${CSP_HOSTS.img.join(" ")}`).toBe(IMG);
    expect(`connect-src 'self' ${CSP_HOSTS.connect.join(" ")}`).toBe(CONNECT);
  });

  it("passes when each inline script has its hash", () => {
    const r = check(PAGES, headers());
    expect(r.failures).toEqual([]);
    expect(r.counts).toEqual({ pages: 2, inline_scripts: 2, hashes: 2 });
  });

  it("fails an inline script with no hash", () => {
    const r = check(PAGES, headers({ hashes: [scriptHash(PROVIDER)] }));
    expect(r.failures).toEqual([
      `index.html has an inline script with no hash: ${scriptHash(TOGGLE)}`,
    ]);
  });

  it("fails a hash that names no script", () => {
    const stale = scriptHash("window.old = 1;");
    const r = check(PAGES, headers({ hashes: [scriptHash(TOGGLE), scriptHash(PROVIDER), stale] }));
    expect(r.failures).toEqual([
      `script-src holds ${stale}, which names no inline script of the build`,
    ]);
  });

  it("ignores a JSON script", () => {
    const pages = new Map(PAGES);
    pages.set("feed/index.html", '<script type="application/ld+json">{"a":1}</script>');
    expect(check(pages, headers()).failures).toEqual([]);
  });

  it("fails a policy without frame-ancestors 'none'", () => {
    const r = check(PAGES, headers({ replace: ["; frame-ancestors 'none'", ""] }));
    expect(r.failures).toEqual(["the policy lacks frame-ancestors 'none'"]);
  });

  it("fails each other directive that is missing or wider", () => {
    const r = check(
      PAGES,
      headers({ replace: ["default-src 'self'; ", "default-src *; "] }).replace(
        "object-src 'none'",
        "object-src 'self'",
      ),
    );
    expect(r.failures).toEqual([
      "the policy has default-src *, not default-src 'self'",
      "the policy has object-src 'self', not object-src 'none'",
    ]);
  });

  it("fails an img-src other than the site, data:, and the two tag hosts", () => {
    expect(check(PAGES, headers({ replace: [IMG, `${IMG} https:`] })).failures).toEqual([
      `the policy has ${IMG} https:, not ${IMG}`,
    ]);
    expect(check(PAGES, headers({ replace: [IMG, "img-src 'self' data:"] })).failures).toEqual([
      `the policy has img-src 'self' data:, not ${IMG}`,
    ]);
    expect(check(PAGES, headers({ replace: [`${IMG}; `, ""] })).failures).toEqual([
      `the policy lacks ${IMG}`,
    ]);
  });

  // Plan 2026-12-12-site-analytics Task 1 row 4, and ruling Q3: connect-src starts narrow.
  it("fails a connect-src other than the site and the three tag hosts", () => {
    const wide = "connect-src 'self' https://*.google.com";
    expect(check(PAGES, headers({ replace: [CONNECT, wide] })).failures).toEqual([
      `the policy has ${wide}, not ${CONNECT}`,
    ]);
    const less =
      "connect-src 'self' https://www.googletagmanager.com https://*.google-analytics.com";
    expect(check(PAGES, headers({ replace: [CONNECT, less] })).failures).toEqual([
      `the policy has ${less}, not ${CONNECT}`,
    ]);
    expect(check(PAGES, headers({ replace: [`${CONNECT}; `, ""] })).failures).toEqual([
      `the policy lacks ${CONNECT}`,
    ]);
  });

  // Task 1 row 3: a host added by hand to script-src fails.
  it("fails a script host that is not the tag host", () => {
    const r = check(PAGES, headers({ replace: [TAG, `${TAG} https://example.com`] }));
    expect(r.failures).toEqual([
      "script-src holds https://example.com; it allows only 'self', 'wasm-unsafe-eval', https://www.googletagmanager.com, and hashes",
    ]);
  });

  // A host removed from script-src fails too, so the list holds both ways.
  it("fails a script-src without the tag host", () => {
    const r = check(PAGES, headers({ replace: [`${TAG} `, ""] }));
    expect(r.failures).toEqual([
      "script-src lacks https://www.googletagmanager.com; it holds each host of CSP_HOSTS.script",
    ]);
  });

  // A Custom HTML tag of the container runs only with one of these sources (U3).
  // Each one, and each wider host form, must fail, so the container keeps Google tags only.
  it("fails each script source that lets an inline or a wide script run", () => {
    for (const source of [
      "'unsafe-inline'",
      "'unsafe-eval'",
      "'strict-dynamic'",
      "'nonce-r4nd0m'",
      "'unsafe-hashes'",
      "'report-sample'",
      "*",
      "https:",
      "data:",
      "blob:",
      "https://*.googletagmanager.com",
      "https://www.googletagmanager.com/",
      "www.googletagmanager.com",
    ]) {
      const r = check(PAGES, headers({ replace: [TAG, `${TAG} ${source}`] }));
      expect(r.failures).toEqual([
        `script-src holds ${source}; it allows only 'self', 'wasm-unsafe-eval', https://www.googletagmanager.com, and hashes`,
      ]);
    }
  });

  it("fails a script source that is not 'self', 'wasm-unsafe-eval', the tag host, or a hash", () => {
    const r = check(
      PAGES,
      headers({ replace: ["'wasm-unsafe-eval'", "'wasm-unsafe-eval' 'unsafe-inline'"] }),
    );
    expect(r.failures).toEqual([
      "script-src holds 'unsafe-inline'; it allows only 'self', 'wasm-unsafe-eval', https://www.googletagmanager.com, and hashes",
    ]);
  });

  it("fails 'unsafe-inline' in style-src without the count comment", () => {
    const r = check(PAGES, headers({ comment: null }));
    expect(r.failures).toEqual([
      "style-src holds 'unsafe-inline' and _headers lacks the line # style-src counts in this build: style elements <n>, style attributes <m>.",
    ]);
  });

  it("fails 'unsafe-inline' in style-src when the build has no inline style", () => {
    const pages = new Map(PAGES);
    pages.set("index.html", `<html><head><script>${TOGGLE}</script></head><body></body></html>`);
    const r = check(pages, headers());
    expect(r.failures).toEqual([
      "style-src holds 'unsafe-inline', but the build has no style element and no style attribute",
    ]);
  });

  it("passes style-src 'self' on a build with no inline style", () => {
    const pages = new Map(PAGES);
    pages.set("index.html", `<html><head><script>${TOGGLE}</script></head><body></body></html>`);
    expect(check(pages, headers({ style: "'self'", comment: null })).failures).toEqual([]);
  });

  it("fails style-src 'self' on a build with an inline style", () => {
    const r = check(PAGES, headers({ style: "'self'", comment: null }));
    expect(r.failures).toEqual([
      "style-src is 'self', but the build has style elements 1, style attributes 1",
    ]);
  });

  it("fails a second Content-Security-Policy line", () => {
    const r = check(PAGES, `${headers()}/x/\n  Content-Security-Policy: default-src *\n`);
    expect(r.failures).toEqual([
      "the rule for /x/ sets Content-Security-Policy; only the rule for /* sets it",
      "_headers has 2 Content-Security-Policy lines (/*, /x/); it has one, in the rule for /*",
    ]);
  });

  it("fails a line over 2,000 characters", () => {
    const long = Array.from({ length: 40 }, (_, i) => scriptHash(`window.x${i} = 1;`));
    const pages = new Map([
      ["index.html", long.map((_, i) => `<script>window.x${i} = 1;</script>`).join("")],
    ]);
    const r = check(pages, headers({ hashes: long, style: "'self'", comment: null }));
    expect(r.failures).toHaveLength(1);
    expect(r.failures[0]).toMatch(
      /^_headers line 2 has \d{4} characters; the platform limit is 2000$/,
    );
  });

  it("fails a directive that occurs twice, since a browser keeps the first copy", () => {
    const r = check(
      PAGES,
      headers({
        replace: ["default-src 'self'; ", "default-src 'self'; script-src * 'unsafe-inline'; "],
      }),
    );
    expect(r.failures).toEqual([
      "the policy has script-src more than once; a browser keeps the first copy",
      "script-src does not start with 'self' 'wasm-unsafe-eval'",
      "script-src lacks https://www.googletagmanager.com; it holds each host of CSP_HOSTS.script",
      `index.html has an inline script with no hash: ${scriptHash(TOGGLE)}`,
      `docs/index.html has an inline script with no hash: ${scriptHash(PROVIDER)}`,
    ]);
  });

  it("fails a directive outside the list of the policy", () => {
    for (const added of [
      "script-src-elem * 'unsafe-inline'",
      "script-src-attr 'unsafe-inline'",
      "report-uri https://collector.example/r",
      // Task 1 row 5, and ruling Q4: no noscript iframe, so no frame-src.
      "frame-src https://www.googletagmanager.com",
    ]) {
      const name = added.split(" ")[0];
      expect(
        check(
          PAGES,
          headers({ replace: ["default-src 'self'; ", `default-src 'self'; ${added}; `] }),
        ).failures,
      ).toEqual([`the policy has ${name}; ${ONLY}`]);
    }
  });

  it("fails a Content-Security-Policy-Report-Only line", () => {
    const text = headers().replace(
      "  Referrer-Policy",
      "  Content-Security-Policy-Report-Only: default-src *\n  Referrer-Policy",
    );
    expect(check(PAGES, text).failures).toEqual([
      "the rule for /* sets Content-Security-Policy-Report-Only; the site sets no report-only policy",
      "the rule for /* sets Content-Security-Policy-Report-Only, which is not a header of the site rule",
    ]);
  });

  it("fails a policy that is not in the rule for /*", () => {
    const text = headers().replace("/*\n", "/docs/*\n");
    expect(check(PAGES, text).failures).toEqual([
      "the rule for /docs/* sets Content-Security-Policy; only the rule for /* sets it",
      "the rule for /docs/* sets Referrer-Policy; only the rule for /* sets it",
      "the rule for /docs/* sets X-Content-Type-Options; only the rule for /* sets it",
      "the rule for /docs/* sets Permissions-Policy; only the rule for /* sets it",
      "_headers has 0 rules for /*; it has one",
      "_headers has 1 Content-Security-Policy lines (/docs/*); it has one, in the rule for /*",
    ]);
  });

  it("fails a second rule for /*", () => {
    const text = `${headers()}/*\n  X-Frame-Options: DENY\n`;
    expect(check(PAGES, text).failures).toEqual([
      "_headers has 2 rules for /*; it has one",
      "the rule for /* sets X-Frame-Options, which is not a header of the site rule",
    ]);
  });

  it("fails each other header of the rule for /* that is missing or changed", () => {
    expect(
      check(PAGES, headers().replace("  Referrer-Policy: no-referrer\n", "")).failures,
    ).toEqual(["the rule for /* lacks Referrer-Policy: no-referrer"]);
    expect(
      check(PAGES, headers().replace("  X-Content-Type-Options: nosniff\n", "")).failures,
    ).toEqual(["the rule for /* lacks X-Content-Type-Options: nosniff"]);
    expect(check(PAGES, headers().replace("camera=(), ", "")).failures).toEqual([
      "the rule for /* has Permissions-Policy: microphone=(), geolocation=(), not Permissions-Policy: camera=(), microphone=(), geolocation=()",
    ]);
    expect(check(PAGES, headers().replace("no-referrer", "origin")).failures).toEqual([
      "the rule for /* has Referrer-Policy: origin, not Referrer-Policy: no-referrer",
    ]);
  });

  it("fails a header of the rule for /* that is set twice", () => {
    const text = headers().replace(
      "  X-Content-Type-Options: nosniff\n",
      "  X-Content-Type-Options: nosniff\n  X-Content-Type-Options: nosniff\n",
    );
    expect(check(PAGES, text).failures).toEqual([
      "the rule for /* sets X-Content-Type-Options 2 times",
    ]);
  });

  it("fails a style count comment that differs from the build", () => {
    const text = headers({
      comment: "# style-src counts in this build: style elements 0, style attributes 0.",
    });
    expect(check(PAGES, text).failures).toEqual([
      "the style-src comment states style elements 0, style attributes 0; the build has style elements 1, style attributes 1",
    ]);
  });

  it("fails a dist that still holds _headers.template", () => {
    expect(check(PAGES, headers(), new Set([...FILES, "_headers.template"])).failures).toEqual([
      "dist/_headers.template exists; write-headers.ts deletes it after the write",
    ]);
  });

  // Ruling 15 of the plan 11b lane: the four probes of the re-review of 95ef3bd.
  it("fails a detach line of the CSP under /docs/*", () => {
    const text = `${headers()}/docs/*\n  ! Content-Security-Policy\n`;
    expect(check(PAGES, text).failures).toEqual([
      "_headers line 11 under /docs/* is not Name: value: ! Content-Security-Policy; the site detaches no header",
    ]);
  });

  it("fails a detach line of the CSP under the openapi rule", () => {
    const text = headers().replace(
      "  Access-Control-Allow-Origin: *\n",
      "  Access-Control-Allow-Origin: *\n  ! Content-Security-Policy\n",
    );
    expect(check(PAGES, text).failures).toEqual([
      "_headers line 10 under /docs/reference/openapi.json is not Name: value: ! Content-Security-Policy; the site detaches no header",
    ]);
  });

  it("fails a site header in a rule other than /*", () => {
    const text = `${headers()}/docs/*\n  Referrer-Policy: unsafe-url\n`;
    expect(check(PAGES, text).failures).toEqual([
      "the rule for /docs/* sets Referrer-Policy; only the rule for /* sets it",
    ]);
  });

  it("fails a detach line of X-Content-Type-Options", () => {
    const text = `${headers()}/docs/*\n  ! X-Content-Type-Options\n`;
    expect(check(PAGES, text).failures).toEqual([
      "_headers line 11 under /docs/* is not Name: value: ! X-Content-Type-Options; the site detaches no header",
    ]);
  });

  it("fails a second CSP in a rule other than /*", () => {
    const text = `${headers()}/docs/*\n  Content-Security-Policy: default-src *\n`;
    expect(check(PAGES, text).failures).toEqual([
      "the rule for /docs/* sets Content-Security-Policy; only the rule for /* sets it",
      "_headers has 2 Content-Security-Policy lines (/*, /docs/*); it has one, in the rule for /*",
    ]);
  });

  it("fails when _headers is missing", () => {
    expect(check(PAGES, null).failures).toEqual(["dist/_headers is missing"]);
  });

  it("fails on zero inline scripts", () => {
    const r = check(
      new Map([["index.html", "<html></html>"]]),
      headers({ hashes: [], style: "'self'", comment: null }),
    );
    expect(r.failures).toEqual(["read 0 inline_scripts"]);
  });
});

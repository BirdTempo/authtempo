import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { checkCsp, HEADERS_LINE_MAX } from "../scripts/check-csp.ts";
import { scriptHash } from "../scripts/check-script.ts";
import { fillHeaders } from "../scripts/lib/headers.ts";
import { distFiles, distPages } from "../scripts/lib/load.ts";
import { DIST, SITE } from "../scripts/lib/paths.ts";
import { CSP_HOSTS } from "../src/data/site-analytics.ts";

/** The 9 directives of the policy, in the order of the template (plan 2026-12-12-site-analytics Task 1). */
const NINE = [
  "default-src",
  "script-src",
  "style-src",
  "img-src",
  "connect-src",
  "object-src",
  "base-uri",
  "form-action",
  "frame-ancestors",
];

const TEMPLATE = "/*\n  Content-Security-Policy: script-src 'self' {{SCRIPT_HASHES}}\n";
const PAGES = new Map([
  ["index.html", "<script>a()</script><script>b()</script>"],
  ["docs/index.html", '<script type="module">a()</script><script src="/x.js"></script>'],
]);

describe("fillHeaders", () => {
  it("writes the hash of each distinct inline script once, in sorted order", () => {
    const hashes = [scriptHash("a()"), scriptHash("b()")].sort().map((h) => `'${h}'`);
    expect(fillHeaders(TEMPLATE, PAGES)).toBe(
      `/*\n  Content-Security-Policy: script-src 'self' ${hashes.join(" ")}\n`,
    );
  });

  it("writes the style counts of the build in place of the style marks", () => {
    const template = `# style elements {{STYLE_ELEMENTS}}, style attributes {{STYLE_ATTRIBUTES}}.\n${TEMPLATE}`;
    const pages = new Map([
      ["index.html", '<script>a()</script><style>a{}</style><p style="x"></p><p style="y"></p>'],
    ]);
    expect(fillHeaders(template, pages).split("\n")[0]).toBe(
      "# style elements 1, style attributes 2.",
    );
  });

  it("fails a style mark that occurs twice", () => {
    expect(() => fillHeaders(`{{STYLE_ELEMENTS}} {{STYLE_ELEMENTS}}\n${TEMPLATE}`, PAGES)).toThrow(
      "the template holds {{STYLE_ELEMENTS}} 2 times; it holds it once at most",
    );
  });

  it("fails a template without the placeholder", () => {
    expect(() => fillHeaders("/*\n  X-Content-Type-Options: nosniff\n", PAGES)).toThrow(
      "the template holds {{SCRIPT_HASHES}} 0 times; it holds it once",
    );
  });

  it("fails a build with no inline script", () => {
    expect(() => fillHeaders(TEMPLATE, new Map([["index.html", "<p></p>"]]))).toThrow(
      "the build has no inline script; the writer read nothing",
    );
  });

  it("finds each mark once in the site template", () => {
    const template = readFileSync(`${SITE}public/_headers.template`, "utf8");
    expect(template.split("{{SCRIPT_HASHES}}")).toHaveLength(2);
    expect(template.split("{{STYLE_ELEMENTS}}")).toHaveLength(2);
    expect(template.split("{{STYLE_ATTRIBUTES}}")).toHaveLength(2);
  });
});

/** The directives of the one CSP line of a _headers text, by name, in order. */
function policyOf(text: string): Map<string, string[]> {
  const lines = text.split("\n").filter((l) => /^\s+Content-Security-Policy:/.test(l));
  expect(lines).toHaveLength(1);
  const value = (lines[0] ?? "").replace(/^\s+Content-Security-Policy:\s*/, "");
  return new Map(
    value.split(";").map((part) => {
      const [name = "", ...sources] = part.trim().split(/\s+/);
      return [name, sources];
    }),
  );
}

/** The sources of a script-src that are not a keyword, a hash, or the hash mark: the hosts. */
const hostsOf = (sources: readonly string[]) =>
  sources.filter((s) => !s.startsWith("'") && s !== "{{SCRIPT_HASHES}}");

/** The source of each host: the Google CSP guide, the table for Google Analytics with no Ads feature (P3). */
const GUIDE = "developers.google.com/tag-platform/security/guides/csp";

// Plan 2026-12-12-site-analytics Task 1: one source for the hosts, src/data/site-analytics.ts.
describe("the site template", () => {
  const template = readFileSync(`${SITE}public/_headers.template`, "utf8");

  it("holds the hosts of CSP_HOSTS, and no other host", () => {
    const policy = policyOf(template);
    expect([...policy.keys()]).toEqual(NINE);
    expect(policy.get("script-src")).toEqual([
      "'self'",
      "'wasm-unsafe-eval'",
      ...CSP_HOSTS.script,
      "{{SCRIPT_HASHES}}",
    ]);
    expect(policy.get("img-src")).toEqual(["'self'", "data:", ...CSP_HOSTS.img]);
    expect(policy.get("connect-src")).toEqual(["'self'", ...CSP_HOSTS.connect]);
    for (const [name, sources] of policy)
      if (!["script-src", "img-src", "connect-src"].includes(name))
        expect(hostsOf(sources), name).toEqual([]);
  });

  it("names each host with its reason, its source, and the date of the source", () => {
    const pairs = [
      ...CSP_HOSTS.script.map((h) => ["script-src", h]),
      ...CSP_HOSTS.img.map((h) => ["img-src", h]),
      ...CSP_HOSTS.connect.map((h) => ["connect-src", h]),
    ];
    expect(pairs).toHaveLength(6);
    for (const [name, host] of pairs) {
      const lines = template.split("\n").filter((l) => l.startsWith(`# ${name} ${host}: `));
      expect(lines, `${name} ${host}`).toHaveLength(1);
      const line = lines[0] ?? "";
      // A reason of at least a few words after the colon.
      expect(line.slice(`# ${name} ${host}: `.length).split(" ").length).toBeGreaterThan(4);
    }
    const source = template.split("\n").filter((l) => l.includes(GUIDE));
    expect(source.join("\n")).toMatch(/last updated 2026-12-08, read 2026-12-12/);
    // Decisions 2 and 3 of the plan: why frame-src and *.google.com are absent.
    expect(template).toMatch(/^# No frame-src: .+/m);
    expect(template).toMatch(/^# No https:\/\/\*\.google\.com: .+/m);
  });
});

// Task 1 rows 1 and 2. `pnpm test` builds and runs write-headers before vitest.
describe("dist/_headers", () => {
  const text = readFileSync(`${DIST}_headers`, "utf8");

  it("writes the hosts: 9 directives, the exact img-src and connect-src, and a line under the limit", () => {
    const policy = policyOf(text);
    expect([...policy.keys()]).toEqual(NINE);
    expect(policy.get("img-src")?.join(" ")).toBe(
      "'self' data: https://www.googletagmanager.com https://*.google-analytics.com",
    );
    expect(policy.get("connect-src")?.join(" ")).toBe(
      "'self' https://www.googletagmanager.com https://*.google-analytics.com https://*.analytics.google.com",
    );
    const line = text.split("\n").find((l) => /^\s+Content-Security-Policy:/.test(l)) ?? "";
    expect(line.length).toBeLessThanOrEqual(HEADERS_LINE_MAX);
    expect(checkCsp(distPages(), text, distFiles()).failures).toEqual([]);
  });

  it("keeps script-src strict: no inline, eval, strict-dynamic, or nonce, and one host", () => {
    const script = policyOf(text).get("script-src") ?? [];
    for (const word of ["'unsafe-inline'", "'unsafe-eval'", "'strict-dynamic'", "'unsafe-hashes'"])
      expect(script).not.toContain(word);
    expect(script.filter((s) => s.startsWith("'nonce-"))).toEqual([]);
    expect(hostsOf(script)).toEqual(["https://www.googletagmanager.com"]);
    expect(script.slice(0, 3)).toEqual([
      "'self'",
      "'wasm-unsafe-eval'",
      "https://www.googletagmanager.com",
    ]);
    for (const s of script.slice(3)) expect(s).toMatch(/^'sha256-[A-Za-z0-9+/]+={0,2}'$/);
  });
});

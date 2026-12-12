import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import {
  buildAgentIndex,
  type ReadFile,
  sidebarGroups,
  sidebarOrder,
} from "../scripts/lib/agent.ts";
import { buildAgentFiles, groupFile, SITE_ORDER, twinFile } from "../scripts/lib/agent-files.ts";
import { walk } from "../scripts/lib/files.ts";
import type { Page } from "../scripts/lib/markdown.ts";
import { DIST } from "../scripts/lib/paths.ts";
import { siteTwin } from "../scripts/lib/site-twins.ts";
import { twinHref } from "../src/data/twins.ts";

const site = SITE_ORDER.map((path) =>
  siteTwin(
    `<html><head><meta name="description" content="About ${path}."></head><body><main><h1>${path === "/" ? "Home" : `Page ${path.slice(1, -1)}`}</h1><h2>Part</h2><p>Text of ${path}.</p></main></body></html>`,
    path,
  ),
);

const ROOT = fileURLToPath(new URL("./fixtures/agent/", import.meta.url));
const pages: Page[] = [
  ...walk(`${ROOT}docs/`, (p) => /\.mdx?$/.test(p)).map((p) => ({
    path: p.slice(ROOT.length),
    source: readFileSync(p, "utf8"),
  })),
  {
    path: "docs/guides/agents.mdx",
    source:
      "---\ntitle: Set up an agent\ndescription: Install the MCP server in your editor.\ntype: how-to\n---\n\nText.\n",
  },
];
const readFile: ReadFile = (path) =>
  path === "docs/guides/agents.mdx"
    ? (pages.find((p) => p.path === path)?.source ?? "")
    : readFileSync(resolve(ROOT, path), "utf8");
const html = readFileSync(`${ROOT}index.html`, "utf8");
const order = [...sidebarOrder(html), "/docs/guides/agents/"];
const groups = { ...sidebarGroups(html), "/docs/guides/agents/": "How-to guides" };

const temps: string[] = [];
afterEach(() => {
  for (const t of temps.splice(0)) rmSync(t, { recursive: true, force: true });
});

function fresh() {
  const dist = `${mkdtempSync(join(tmpdir(), "agent-files-"))}/`;
  temps.push(dist);
  const index = buildAgentIndex(pages, order, {
    commit: "0123abc",
    readFile,
    terms: {},
    bindings: [],
    groups,
  });
  buildAgentFiles(index, dist, site);
  const text = (file: string) => readFileSync(`${dist}${file}`, "utf8");
  return { dist, text, llms: text("llms.txt"), full: text("llms-full.txt") };
}

const sources = (text: string) => [...text.matchAll(/^Source: (\S+)$/gm)].map((m) => m[1]);

describe("twinHref", () => {
  it("is the one source of twinFile", () => {
    for (const path of ["/", "/docs/start/", "/agents/"])
      expect(twinFile(path)).toBe(twinHref(path).slice(1));
  });
});

describe("groupFile", () => {
  it("gives llms-<slug>.txt", () => {
    expect(groupFile("Site")).toBe("llms-site.txt");
    expect(groupFile("Getting started")).toBe("llms-getting-started.txt");
    expect(groupFile("How-to guides")).toBe("llms-how-to-guides.txt");
    expect(groupFile("Optional")).toBe("llms-optional.txt");
  });
});

describe("the group files of a fixture build", () => {
  it("writes one file for each H2 list but Tools", () => {
    const b = fresh();
    const files = walk(b.dist, (p) => /\/llms-[a-z-]+\.txt$/.test(p))
      .map((p) => p.slice(b.dist.length))
      .sort();
    expect(files).toEqual(
      [
        "llms-full.txt",
        "llms-how-to-guides.txt",
        "llms-optional.txt",
        "llms-overview.txt",
        "llms-reference.txt",
        "llms-site.txt",
      ].sort(),
    );
  });

  it("starts each file with the H1 and the summary of llms.txt", () => {
    const b = fresh();
    const head = b.llms.split("\n").slice(0, 3).join("\n");
    for (const f of ["site", "overview", "how-to-guides", "reference", "optional"])
      expect(b.text(`llms-${f}.txt`).split("\n").slice(0, 3).join("\n")).toBe(head);
  });

  // Case 7: the Source lines of the group files are the Source lines of llms-full.txt, each one time.
  it("holds each page of llms-full.txt in one group file", () => {
    const b = fresh();
    const all = ["site", "overview", "how-to-guides", "reference", "optional"].flatMap((f) =>
      sources(b.text(`llms-${f}.txt`)),
    );
    expect(all.length).toBeGreaterThan(0);
    expect([...all].sort()).toEqual([...sources(b.full)].sort());
  });

  it("puts the agents guide in the file of its sidebar group", () => {
    const b = fresh();
    const url = "https://authtempo.com/docs/guides/agents/index.md";
    expect(sources(b.text("llms-how-to-guides.txt"))).toContain(url);
    expect(sources(b.text("llms-reference.txt"))).not.toContain(url);
  });

  // Case 8: each Tools line states the pages and the KB of its file.
  it("states the pages and the size in the Tools lines, after the OpenAPI line", () => {
    const b = fresh();
    const lines = b.llms.split("\n");
    const open = lines.findIndex((l) => l.startsWith("- [OpenAPI document]"));
    const heads: [string, string][] = [
      ["Site", "site"],
      ["Overview", "overview"],
      ["How-to guides", "how-to-guides"],
      ["Reference", "reference"],
      ["Optional", "optional"],
    ];
    heads.forEach(([heading, slug], i) => {
      const text = b.text(`llms-${slug}.txt`);
      const n = sources(text).length;
      const k = Math.ceil(Buffer.byteLength(text) / 1024);
      expect(lines[open + 1 + i]).toBe(
        `- [${heading} in one file](https://authtempo.com/llms-${slug}.txt): ${n} pages, ${k} KB.`,
      );
    });
  });
});

// The real build, written by `pnpm test` before vitest.
describe("the group files of the real build", () => {
  it("writes the nine files, each page one time", () => {
    const names = [
      "site",
      "overview",
      "getting-started",
      "frameworks",
      "how-to-guides",
      "migration",
      "operations",
      "reference",
      "optional",
    ];
    for (const n of names) expect(existsSync(`${DIST}llms-${n}.txt`)).toBe(true);
    const files = walk(DIST, (p) => /\/llms-[a-z-]+\.txt$/.test(p)).filter(
      (p) => !p.endsWith("/llms-full.txt"),
    );
    expect(files).toHaveLength(9);
    const all = names.flatMap((n) => sources(readFileSync(`${DIST}llms-${n}.txt`, "utf8")));
    const full = sources(readFileSync(`${DIST}llms-full.txt`, "utf8"));
    expect(all.length).toBe(full.length);
    expect(new Set(all).size).toBe(all.length);
    expect([...all].sort()).toEqual([...full].sort());
  });
});

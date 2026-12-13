import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { checkCountManifest } from "../scripts/check-count-manifest.ts";
import {
  checkWorkerConfig,
  isStaticForm,
  matchesPattern,
  parseJsonc,
} from "../scripts/check-worker-config.ts";
import { walk } from "../scripts/lib/files.ts";
import { DIST, SITE } from "../scripts/lib/paths.ts";
import { COUNT_PATTERNS, MEASUREMENT_ID } from "../src/data/site-analytics.ts";
import { fileKind } from "../worker/count.ts";

// The config of the site Worker and the list of the counted files (plan
// 2026-12-12-site-analytics, Task 4, and ruling G3 of the review of Task 3).

/** The config of wrangler.jsonc, read the way that guard-deploy.ts reads it. */
const CONFIG = parseJsonc(readFileSync(`${SITE}wrangler.jsonc`, "utf8")) as Record<string, unknown>;

/** A copy of the config with one change. */
function changed(edit: (c: Record<string, unknown>) => void): Record<string, unknown> {
  const c = structuredClone(CONFIG);
  edit(c);
  return c;
}

const assets = (c: Record<string, unknown>) => c.assets as Record<string, unknown>;
const vars = (c: Record<string, unknown>) => c.vars as Record<string, unknown>;
const check = (c: unknown) => checkWorkerConfig(c, COUNT_PATTERNS, MEASUREMENT_ID);

describe("checkWorkerConfig", () => {
  it("row 10: holds wrangler.jsonc to the data file", () => {
    const r = check(CONFIG);
    expect(r.failures).toEqual([]);
    expect(r.counts).toEqual({ patterns: 6 });
    expect(r.name).toBe("check-worker-config");
  });

  it("row 11: refuses a secret in vars", () => {
    const r = check(
      changed((c) => {
        // The value is built at run time, so no file holds a key-like text.
        vars(c).GA_API_SECRET = ["test", "secret", "not", "real"].join("-");
      }),
    );
    expect(r.failures).toEqual([
      "vars holds GA_API_SECRET; a secret is set with wrangler secret put",
    ]);
  });

  it("row 12: refuses a Worker for each page", () => {
    const r = check(
      changed((c) => {
        assets(c).run_worker_first = true;
      }),
    );
    expect(r.failures).toHaveLength(1);
    for (const p of COUNT_PATTERNS) expect(r.failures[0]).toContain(p);
    expect(r.failures[0]).toMatch(
      /^assets\.run_worker_first is true, so each request runs the Worker and is billed; it must list only the 6 count patterns: /,
    );
  });

  it("refuses a pattern that the data file lacks", () => {
    const r = check(
      changed((c) => {
        assets(c).run_worker_first = [...COUNT_PATTERNS, "/*"];
      }),
    );
    expect(r.failures).toHaveLength(1);
    expect(r.failures[0]).toMatch(/^assets\.run_worker_first is \[.*"\/\*"\]; it must be the 6/);
  });

  it("refuses a wrong ASSETS binding", () => {
    const r = check(
      changed((c) => {
        assets(c).binding = "FILES";
      }),
    );
    expect(r.failures).toEqual([
      "assets.binding is FILES; the Worker reads each file through the binding ASSETS",
    ]);
  });

  // Review I1: the documented way back to static files must pass the guard.
  it("passes the static form, with no Worker script", () => {
    const r = check(
      changed((c) => {
        delete c.main;
        delete assets(c).binding;
        delete assets(c).run_worker_first;
        delete c.vars;
      }),
    );
    expect(r.failures).toEqual([]);
    expect(r.counts).toEqual({ static: 1 });
    expect(isStaticForm(CONFIG)).toBe(false);
  });

  it("refuses a config that is half of each form, and names the keys", () => {
    const half = changed((c) => {
      delete c.main;
      delete assets(c).run_worker_first;
    });
    expect(check(half).failures).toEqual([
      "the config is half of each form: it has assets.binding, vars and lacks main, assets.run_worker_first; keep all four keys for the count, or remove all four to serve static files",
    ]);
    expect(isStaticForm(half)).toBe(false);
  });

  // Review M1: each way to turn a log or a tail on.
  it("refuses each way to log a request, in both forms", () => {
    const reason = "a log line could keep a path with a time, the IP, and the user-agent";
    const cases: [(c: Record<string, unknown>) => void, string][] = [
      [
        (c) => {
          c.observability = { enabled: false, logs: { enabled: true } };
        },
        `observability.logs.enabled is true; ${reason}`,
      ],
      [
        (c) => {
          c.observability = { enabled: false, logs: { invocation_logs: true } };
        },
        `observability.logs.invocation_logs is true; ${reason}`,
      ],
      [
        (c) => {
          c.observability = { enabled: false, traces: { enabled: true } };
        },
        `observability.traces.enabled is true; ${reason}`,
      ],
      [
        (c) => {
          c.tail_consumers = [{ service: "x" }];
        },
        `tail_consumers is set; a tail Worker gets each request and its logs: ${reason}`,
      ],
      [
        (c) => {
          c.streaming_tail_consumers = [{ service: "x" }];
        },
        `streaming_tail_consumers is set; a tail Worker gets each request and its logs: ${reason}`,
      ],
      [
        (c) => {
          c.logpush = true;
        },
        `logpush is true; Logpush sends a record of each request to a store: ${reason}`,
      ],
      [
        (c) => {
          c.observability = { enabled: true };
        },
        `observability.enabled is true; it must be false: ${reason}`,
      ],
    ];
    const toStatic = (c: Record<string, unknown>) => {
      delete c.main;
      delete assets(c).binding;
      delete assets(c).run_worker_first;
      delete c.vars;
    };
    for (const [edit, failure] of cases) {
      expect(check(changed(edit)).failures).toEqual([failure]);
      expect(
        check(
          changed((c) => {
            toStatic(c);
            edit(c);
          }),
        ).failures,
      ).toEqual([failure]);
    }
    // An empty list of tail consumers turns nothing on.
    expect(
      check(
        changed((c) => {
          c.tail_consumers = [];
        }),
      ).failures,
    ).toEqual([]);
  });

  // Review M2: the other places of a config that can hold a secret or a setting.
  it("refuses a named environment and a define block", () => {
    const value = ["AbCdEf", "0123456789", "XyZ"].join("_");
    const r = check(
      changed((c) => {
        c.env = { production: { vars: { GA_API_SECRET: value } } };
        c.define = { API_SECRET: JSON.stringify(value) };
      }),
    );
    expect(r.failures).toEqual([
      "env is set; the site has one environment, and the rules of this check read the top level only",
      "define is set; a define value goes into the bundle, where no rule of vars reads it",
    ]);
    expect(r.failures.join("\n")).not.toContain(value);
    expect(
      check(
        changed((c) => {
          c.define = {};
        }),
      ).failures,
    ).toEqual([]);
  });

  it("refuses a public workers.dev URL and preview URLs, also by default", () => {
    for (const key of ["workers_dev", "preview_urls"]) {
      const on = check(
        changed((c) => {
          c[key] = true;
        }),
      );
      expect(on.failures).toEqual([
        `${key} is true; it must be false, or a deploy publishes a second address`,
      ]);
      // Wrangler turns workers_dev on when the key is absent.
      const absent = check(
        changed((c) => {
          delete c[key];
        }),
      );
      expect(absent.failures).toEqual([
        `${key} is undefined; it must be false, or a deploy publishes a second address`,
      ]);
    }
  });

  it("refuses a secret-like value or another key in vars, and never prints the value", () => {
    const value = ["AbCdEf", "0123456789", "XyZ"].join("_");
    const r = check(
      changed((c) => {
        vars(c).GA_MEASUREMENT_ID = value;
        vars(c).GA_TOKEN = value;
        vars(c).REGION = "eu";
      }),
    );
    expect(r.failures).toEqual([
      "vars.GA_MEASUREMENT_ID is not the MEASUREMENT_ID of src/data/site-analytics.ts",
      "vars holds GA_TOKEN; a secret is set with wrangler secret put",
      "vars holds REGION; it holds only GA_MEASUREMENT_ID",
    ]);
    expect(r.failures.join("\n")).not.toContain(value);
    const empty = check(
      changed((c) => {
        c.vars = {};
      }),
    );
    expect(empty.failures).toEqual([
      "vars.GA_MEASUREMENT_ID is not the MEASUREMENT_ID of src/data/site-analytics.ts",
    ]);
  });

  it("refuses logs, another entry, and the Node.js compatibility", () => {
    const r = check(
      changed((c) => {
        c.observability = { enabled: true };
        c.main = "src/worker.ts";
        c.compatibility_flags = ["no_nodejs_compat"];
      }),
    );
    expect(r.failures).toEqual([
      "observability.enabled is true; it must be false: a log line could keep a path with a time, the IP, and the user-agent",
      'main is "src/worker.ts"; it must be "worker/index.ts"',
      "compatibility_flags lacks no_nodejs_compat_v2; the Worker uses Web APIs only, and the flag keeps the Node.js APIs out of its runtime",
    ]);
  });
});

describe("parseJsonc (the parser of packages/cli, review M5)", () => {
  it("drops comments and trailing commas as wrangler does, and keeps them in a string", () => {
    expect(parseJsonc('{"a": "//x", // c\n/* b */"b": "/*y*/"}')).toEqual({
      a: "//x",
      b: "/*y*/",
    });
    expect(parseJsonc('{"a": "q\\"//"} // end')).toEqual({ a: 'q"//' });
    expect(parseJsonc('{"a": [1, 2,], "b": ",}",\n}')).toEqual({ a: [1, 2], b: ",}" });
  });
});

describe("matchesPattern (fact P9: each * matches at any depth)", () => {
  it("reads a pattern as the router does", () => {
    expect(matchesPattern("/*/index.md", "/docs/start/index.md")).toBe(true);
    expect(matchesPattern("/*/index.md", "/index.md")).toBe(false);
    expect(matchesPattern("/llms*.txt", "/llms-full.txt")).toBe(true);
    expect(matchesPattern("/prompts/*", "/prompts/a.txt")).toBe(true);
    expect(matchesPattern("/robots.txt", "/robotsxtxt")).toBe(false);
    expect(matchesPattern("/robots.txt", "/robots.txt/")).toBe(false);
  });
});

/** Each file of dist, as a URL path. The build writes dist before the tests (package.json). */
const distPaths = existsSync(DIST)
  ? walk(DIST, () => true).map((p) => `/${p.slice(DIST.length)}`)
  : [];

describe("row 13: the patterns cover each agent file and no page", () => {
  const counted = (path: string) => COUNT_PATTERNS.some((p) => matchesPattern(p, path));

  it("matches each .md, .txt, and agent index file at the root, under docs/, and under prompts/", () => {
    const agent = distPaths.filter(
      (p) =>
        /\.(md|txt)$/.test(p) &&
        (!p.slice(1).includes("/") || p.startsWith("/docs/") || p.startsWith("/prompts/")),
    );
    agent.push("/agent/index.json");
    expect(agent.length).toBeGreaterThan(200);
    for (const p of agent)
      expect({ p, counted: counted(p), kind: fileKind(p) !== null }).toEqual({
        p,
        counted: true,
        kind: true,
      });
  });

  it("matches no HTML page, by its file or by its folder URL", () => {
    const pages = distPaths.filter((p) => p.endsWith(".html"));
    expect(pages.length).toBeGreaterThan(150);
    const urls = [...pages, ...pages.map((p) => p.replace(/index\.html$/, "")), "/"];
    for (const u of urls) expect({ u, counted: counted(u) }).toEqual({ u, counted: false });
  });
});

describe("checkCountManifest (ruling G3)", () => {
  const files = new Set(["llms.txt", "docs/start/index.md", "docs/start/index.html", "robots.txt"]);
  const rows = ["/docs/start/index.md", "/llms.txt", "/robots.txt"];
  const ignore = "count-manifest.json\n";

  it("passes a manifest that lists each agent file of dist", () => {
    const r = checkCountManifest({ manifest: rows, files, ignore });
    expect(r.failures).toEqual([]);
    expect(r.counts).toEqual({ rows: 3, files: 3 });
  });

  it("fails an agent file with no row", () => {
    const r = checkCountManifest({ manifest: rows.slice(1), files, ignore });
    expect(r.failures).toEqual([
      "dist/docs/start/index.md is an agent file; the manifest has no row for it",
    ]);
  });

  it("fails a row with no file, and a row that is no agent file", () => {
    const r = checkCountManifest({
      manifest: [...rows, "/llms-abc123.txt", "/docs/start/"],
      files,
      ignore,
    });
    expect(r.failures).toEqual([
      "the manifest lists /llms-abc123.txt; dist has no such file",
      "the manifest lists /docs/start/; it is no agent file",
      "the manifest lists /docs/start/; dist has no such file",
    ]);
  });

  it("fails a missing manifest, a manifest of another form, and a twice-listed row", () => {
    expect(checkCountManifest({ manifest: null, files, ignore }).failures).toContain(
      "dist/count-manifest.json is missing",
    );
    expect(checkCountManifest({ manifest: { rows }, files, ignore }).failures).toContain(
      "dist/count-manifest.json is not a list of paths",
    );
    expect(
      checkCountManifest({ manifest: [...rows, "/llms.txt"], files, ignore }).failures,
    ).toEqual(["the manifest lists /llms.txt 2 times"]);
  });

  it("fails a manifest that the assets would publish", () => {
    for (const bad of [null, "", "other.json\n"])
      expect(checkCountManifest({ manifest: rows, files, ignore: bad }).failures).toEqual([
        "dist/.assetsignore does not list count-manifest.json, so the upload makes it public",
      ]);
  });

  it("passes the manifest of the build, which lists no invented path", () => {
    const manifest = JSON.parse(readFileSync(`${DIST}count-manifest.json`, "utf8")) as string[];
    const r = checkCountManifest({
      manifest,
      files: new Set(distPaths.map((p) => p.slice(1))),
      ignore: readFileSync(`${DIST}.assetsignore`, "utf8"),
    });
    expect(r.failures).toEqual([]);
    expect(r.counts.rows).toBeGreaterThan(200);
    for (const p of ["/llms.txt", "/robots.txt", "/agent/index.json", "/docs/start/index.md"])
      expect(manifest).toContain(p);
    expect(manifest).not.toContain("/docs/reset/abc123tokenvalue/index.md");
  });
});

/**
 * Each module specifier in a text: of a static import or export with `from`,
 * of a bare import (`import "x"`), and of a dynamic import (`import("x")`).
 */
const SPECIFIER =
  /^\s*(?:import|export)\b[^"';]*?\bfrom\s*["']([^"']+)["']|^\s*import\s*["']([^"']+)["']|\bimport\s*\(\s*["']([^"']+)["']/gm;

/**
 * Each import of each file under worker/ and of the files that they import,
 * as a path under apps/site, or as the bare specifier when it is not relative.
 */
function workerImports(): { file: string; target: string }[] {
  const out: { file: string; target: string }[] = [];
  const queue = walk(`${SITE}worker/`, (p) => p.endsWith(".ts") && !p.endsWith(".d.ts"));
  const seen = new Set(queue);
  for (let at = 0; at < queue.length; at++) {
    const file = queue[at] ?? "";
    const text = readFileSync(file, "utf8");
    for (const m of text.matchAll(SPECIFIER)) {
      const spec = m[1] ?? m[2] ?? m[3] ?? "";
      const relative = spec.startsWith("./") || spec.startsWith("../");
      const abs = relative ? resolve(dirname(file), spec) : spec;
      out.push({ file: file.slice(SITE.length), target: relative ? abs.slice(SITE.length) : spec });
      if (relative && !seen.has(abs)) {
        seen.add(abs);
        queue.push(abs);
      }
    }
  }
  return out;
}

describe("the bundle of the Worker", () => {
  // No node: import and no package of the library: the Worker uses Web APIs and the data file only.
  it("imports only its own files, the data file, and the manifest of the build", () => {
    const imports = workerImports();
    expect(imports.length).toBeGreaterThan(5);
    for (const { file, target } of imports)
      expect({
        file,
        target,
        allowed:
          target.startsWith("worker/") ||
          target === "src/data/site-analytics.ts" ||
          target === "#count-manifest",
      }).toEqual({ file, target, allowed: true });
    expect(imports.filter((i) => i.file === "src/data/site-analytics.ts")).toEqual([]);
    expect(imports.some((i) => i.target === "#count-manifest")).toBe(true);
  });

  it("finds each form of import", () => {
    const text =
      'import a from "./a.ts";\nimport "node:x";\nexport { b } from "../b.ts";\nawait import("node:y");';
    expect([...text.matchAll(SPECIFIER)].map((m) => m[1] ?? m[2] ?? m[3])).toEqual([
      "./a.ts",
      "node:x",
      "../b.ts",
      "node:y",
    ]);
  });
});

import { existsSync, readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

// The Workers pool of the site Worker (plan 2026-12-12-site-analytics, Task 4),
// the pattern of packages/mcp/vitest.pool.config.ts (@cloudflare/vitest-plugin
// 1.4.0). The tests run on workerd with the settings of wrangler.jsonc: the
// assets of dist, the binding ASSETS, run_worker_first, and the vars.

const here = (path: string) => fileURLToPath(new URL(path, import.meta.url));

/**
 * The assets are the built dist, and the Worker imports dist/count-manifest.json.
 * A run with no build stops here with the command, not with a 404 in each test.
 */
for (const file of ["./dist/_headers", "./dist/count-manifest.json", "./dist/llms.txt"])
  if (!existsSync(here(file)))
    throw new Error(`${file} is missing: run pnpm --filter @authtempo/site build`);

const read = (path: string) => readFileSync(here(`./dist${path}`), "utf8");
/** The first prompt file and the first file under _astro/, by name. */
const PROMPT_PATH = `/prompts/${readdirSync(here("./dist/prompts")).sort()[0]}`;
const ASTRO_PATH = `/_astro/${readdirSync(here("./dist/_astro")).sort()[0]}`;

/** The text of the files that the tests compare with an answer, by URL path. */
const DIST_FILES = Object.fromEntries(
  ["/llms.txt", "/robots.txt", "/404.html", "/_headers"].map((p) => [p, read(p)]),
);

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: "./wrangler.jsonc" },
      miniflare: {
        // The test value of the secret (plan Global Constraints): no real secret is in a file.
        bindings: { DIST_FILES, PROMPT_PATH, ASTRO_PATH, GA_API_SECRET: "test-secret-not-real" },
        // A test replaces the global fetch with a stub. A fetch that passes the
        // stub stops here, so no test reaches the network.
        outboundService: () => {
          throw new Error("the site Worker made an outbound fetch past the test stub");
        },
      },
    }),
  ],
  test: { include: ["test/pool/**/*.test.ts"] },
});

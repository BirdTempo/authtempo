import { fileURLToPath } from "node:url";
import { cloudflareTest, readD1Migrations } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

// The same pool and options as the Worker example of authtempo (checked against
// @cloudflare/vitest-plugin 1.3.7 on 2026-10-09, pinned 1.4.0).
export default defineConfig(async () => {
  const migrations = await readD1Migrations(
    fileURLToPath(new URL("./node_modules/@authtempo/adapter-d1/migrations", import.meta.url)),
  );
  return {
    plugins: [
      cloudflareTest({
        wrangler: { configPath: "./wrangler.jsonc" },
        // The pool reads the vars of wrangler.jsonc and the reader's .dev.vars, and these
        // bindings go over both (mergeWorkerOptions of the plugin). Each value that a test
        // needs is bound here, so the copy of .dev.vars.example (BASE_URL of wrangler dev,
        // and a real AUTH_SECRET) changes no test result (ruling T11, finding F1).
        miniflare: {
          bindings: {
            AUTH_SECRET: "0123456789abcdef0123456789abcdef",
            BASE_URL: "https://example.test",
            TEST_MIGRATIONS: migrations,
          },
        },
      }),
    ],
    test: { include: ["test/**/*.test.ts"], setupFiles: ["./test/setup.ts"] },
  };
});

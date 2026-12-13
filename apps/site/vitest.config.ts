import { configDefaults, defineConfig } from "vitest/config";

// The tests of the checks, the build layout test, and the sample tests. The
// layout test reads dist, so `pnpm test` builds first (package.json). The pool
// tests of the Worker run on workerd through vitest.pool.config.ts, not here.
export default defineConfig({
  test: {
    include: ["test/**/*.test.ts", "samples/**/*.test.ts"],
    exclude: [...configDefaults.exclude, "test/pool/**"],
  },
});

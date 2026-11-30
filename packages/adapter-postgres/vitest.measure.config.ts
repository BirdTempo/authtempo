import { defineConfig } from "vitest/config";

// The named measures of the Postgres adapter (plan 14a Task 15), as in the D1 adapter (fix wave
// of plan 12i, item 3). A measure is a test whose time grows with the load of the machine. It
// is out of the default test gate. `pnpm measure` in this package runs them, through
// `node scripts/test-servers.mjs run --only postgres -- ...`.
export default defineConfig({
  test: {
    include: ["test/measure/**/*.measure.ts"],
    testTimeout: 600_000,
  },
});

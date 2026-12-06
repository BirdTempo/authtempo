import { SELF } from "cloudflare:test";
import { expect, it } from "vitest";

// Plan 17a Task 5: the pool runs wrangler.jsonc here, with no flag webcrypto_modern_algorithms.
// The twin with the flag is in ml-dsa.e2e.test.ts. proof/ml-dsa-no-flag.mjs asks both again
// in a workerd that wrangler dev starts.
it("has no SubtleCrypto.supports in the Worker without the flag", async () => {
  // The Worker runs in the isolate of the test, so this is its global.
  expect((await SELF.fetch("https://example.test/auth/health")).status).toBe(200);
  expect(typeof (SubtleCrypto as unknown as { supports?: unknown }).supports).toBe("undefined");
});

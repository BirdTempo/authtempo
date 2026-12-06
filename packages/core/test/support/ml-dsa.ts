/**
 * Throws when the runtime has no ML-DSA-44 in Web Crypto. A test that needs it
 * fails here with the cause. It never skips: a skipped test looks like a pass.
 */
export async function requireMlDsa(): Promise<void> {
  try {
    await crypto.subtle.generateKey({ name: "ML-DSA-44" }, false, ["sign", "verify"]);
  } catch (cause) {
    throw new Error("this test needs ML-DSA-44 in Web Crypto: run it on Node 24.7 or newer", {
      cause,
    });
  }
}

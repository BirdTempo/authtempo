import { newSandboxId, visitorKey } from "../src/visitor-key.js";
import { TEST_HASH_KEY } from "./hash-key.js";

/** The visitor key that the Worker stores for `ip` in a pool test. */
export function keyOf(ip: string): Promise<string> {
  return visitorKey(TEST_HASH_KEY, ip);
}

/** An id with a good check part that names no sandbox, as the cookie of a deleted sandbox. */
export function unknownId(): Promise<string> {
  return newSandboxId(TEST_HASH_KEY);
}

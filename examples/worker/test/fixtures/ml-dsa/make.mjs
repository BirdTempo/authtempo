// Makes node-key.json: the ta_jwk row of one ML-DSA-44 key that core made and
// sealed on Node (plan 17a Task 5). It is a TEST KEY. No deployment holds it,
// and its secret is the fixed test secret of vitest.config.ts. Run by hand,
// after a build of core, on Node 24.7 or newer:
//
//   node test/fixtures/ml-dsa/make.mjs
//
// Core itself writes the row through its own first mint, so the fixture is a
// state that the product reaches.
import { writeFileSync } from "node:fs";
import { createAuth, createMemoryAdapter } from "@authtempo/core";

const BASE = "https://example.test";
const storage = createMemoryAdapter();
const auth = createAuth({
  baseURL: BASE,
  // AUTH_SECRET of vitest.config.ts: with another value, the Worker of the test does not open the key.
  secret: "0123456789abcdef0123456789abcdef",
  trustedOrigins: [BASE],
  storage,
  mail: { send: async () => {} },
  jwtMint: { alg: "ML-DSA-44" },
});
const { kid } = await auth.api.jwt.rotate();
const row = await storage.findOne("jwk", [{ field: "id", op: "eq", value: kid }]);
const fixture = {
  about:
    "A TEST KEY of make.mjs, sealed under the test secret of vitest.config.ts. It guards nothing.",
  node: process.version,
  date: new Date().toISOString().slice(0, 10),
  row,
};
writeFileSync(new URL("./node-key.json", import.meta.url), `${JSON.stringify(fixture, null, 2)}\n`);
console.log(`make: wrote the test key ${kid} on Node ${process.version}`);

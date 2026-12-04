import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import type { AuthConfig } from "../src/config.js";
import { createAuth } from "../src/create-auth.js";
import { createMemoryLimiter } from "../src/limiter/memory.js";
import type { StorageAdapter } from "../src/storage/port.js";
import { APP_ORIGIN, BASE_URL, makeAuth } from "./helpers.js";
import { authorizeGet, RESOURCE, SCOPES } from "./oauth-helpers.js";

// A client metadata document with a NUL or a lone surrogate in any key or
// value gets the answer of an invalid document, and no row is written.
// adapter-sqlite holds the same cases on node:sqlite
// (test/oauth-cimd-text.test.ts).

const DOC_URL = "https://client.example.com/doc.json";
const REDIRECT = "https://client.example.com/callback";
const REFUSED_LOG = "authtempo: client metadata document refused";
const WHY = "text that storage refuses";

type Doc = Record<string, unknown>;
let jwk: Doc;

beforeAll(async () => {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const { kty, crv, x } = await crypto.subtle.exportKey("jwk", pair.publicKey);
  jwk = { kty, crv, x };
});

const docOf = (over: Doc = {}, key: Doc = {}): Doc => ({
  client_id: DOC_URL,
  client_name: "Example client",
  redirect_uris: [REDIRECT],
  token_endpoint_auth_method: "private_key_jwt",
  jwks: { keys: [{ ...jwk, kid: "k1", ...key }] },
  ...over,
});

/** Where the bad text is. The stored members come first; the last two are a nested key of an unknown member and a value of one. */
const PLACES: readonly [place: string, doc: (bad: string) => Doc][] = [
  ["a kid of jwks", (bad) => docOf({}, { kid: `k${bad}` })],
  ["client_name", (bad) => docOf({ client_name: `Example${bad}` })],
  ["a redirect URI", (bad) => docOf({ redirect_uris: [REDIRECT, `${REDIRECT}/${bad}`] })],
  ["a nested key in jwks", (bad) => docOf({}, { x_note: { [`a${bad}`]: 1 } })],
  ["a nested value in jwks", (bad) => docOf({}, { x_note: [{ a: [`b${bad}`] }] })],
  ["a nested key of another member", (bad) => docOf({ x_note: [{ [`a${bad}`]: 1 }] })],
  ["a value of another member", (bad) => docOf({ client_uri: `https://a.example/${bad}` })],
];
const BAD = [
  ["a NUL", "\u0000"],
  ["a lone high surrogate", "\uD800"],
  ["a lone low surrogate", "\uDC00"],
] as const;
const CASES = PLACES.flatMap(([place, doc]) =>
  BAD.map(([name, bad]) => ({ place, name, doc: () => doc(bad) })),
);

/** The authorize answer of a new instance over `base` that reads `doc`. */
async function authorize(doc: Doc, base = makeAuth()) {
  const log = vi.spyOn(console, "error").mockImplementation(() => {});
  const input: AuthConfig = {
    baseURL: BASE_URL,
    secret: "0123456789abcdef0123456789abcdef",
    trustedOrigins: [APP_ORIGIN],
    storage: base.storage,
    mail: { send: async () => {} },
    clock: base.clock,
    limiter: createMemoryLimiter(base.clock),
    oauth: {
      resources: [RESOURCE],
      scopes: SCOPES,
      fetch: (async () => Response.json(doc)) as typeof fetch,
    },
  };
  const res = await createAuth(input).handle(
    authorizeGet({ clientId: DOC_URL, challenge: "a".repeat(43), redirectUri: REDIRECT }),
  );
  const lines = log.mock.calls;
  log.mockRestore();
  return { answer: { status: res.status, body: await res.text() }, lines };
}

const rows = (storage: StorageAdapter) => storage.findMany("oauthClient", []);

afterEach(() => {
  vi.restoreAllMocks();
});

describe("the text of a client metadata document", () => {
  it.each(CASES)("refuses $name in $place as an invalid document, with no row", async (c) => {
    const base = makeAuth();
    const create = vi.spyOn(base.storage, "create");
    const bad = await authorize(c.doc(), base);
    const invalid = await authorize(docOf({ client_secret: "s" }));
    expect(invalid.answer).toEqual({ status: 401, body: '{"error":"invalid_client"}' });
    expect(bad.answer).toEqual(invalid.answer);
    expect(bad.lines).toEqual([[REFUSED_LOG, WHY]]);
    expect(create).not.toHaveBeenCalled();
    expect(await rows(base.storage)).toEqual([]);
  });

  it("accepts the same document with good text, also beyond ASCII, and writes the row", async () => {
    for (const over of [{}, { client_name: "Zoë \u{1F600}", x_note: { "\u{1F600}": "ë" } }]) {
      const base = makeAuth();
      const good = await authorize(docOf(over), base);
      expect(good.answer.status).toBe(302);
      expect(good.lines).toEqual([]);
      expect(await rows(base.storage)).toMatchObject([{ id: DOC_URL, kind: "cimd" }]);
    }
  });

  it("keeps the row of a good document when the document turns bad", async () => {
    const base = makeAuth();
    expect((await authorize(docOf(), base)).answer.status).toBe(302);
    const before = await rows(base.storage);
    base.clock.advance(3_600_000);
    const bad = await authorize(docOf({}, { kid: "k\u0000" }), base);
    expect(bad.answer.status).toBe(401);
    expect(await rows(base.storage)).toEqual(before);
  });
});

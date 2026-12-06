import { DatabaseSync } from "node:sqlite";
import { createAuth, type StorageAdapter } from "@authtempo/core";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { applySqliteMigrations, createSqliteAdapter } from "../src/index.js";
import { nodeSqlite } from "../src/node.js";

// A client metadata document with a NUL or a lone surrogate in any key or
// value gets the answer of an invalid document on node:sqlite, and no row is
// written. Core holds the memory test
// (packages/core/test/oauth-cimd-text.test.ts).

const BASE = "https://api.example.com";
const RESOURCE = `${BASE}/mcp`;
const DOC_URL = "https://client.example.com/doc.json";
const REDIRECT = "https://client.example.com/callback";
const open: DatabaseSync[] = [];

type Doc = Record<string, unknown>;
let jwk: Doc;

beforeAll(async () => {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as unknown as CryptoKeyPair;
  const { kty, crv, x } = await crypto.subtle.exportKey("jwk", pair.publicKey);
  jwk = { kty, crv, x };
});

afterEach(() => {
  vi.restoreAllMocks();
  for (const db of open.splice(0)) db.close();
});

const docOf = (over: Doc = {}, key: Doc = {}): Doc => ({
  client_id: DOC_URL,
  client_name: "Example client",
  redirect_uris: [REDIRECT],
  token_endpoint_auth_method: "private_key_jwt",
  jwks: { keys: [{ ...jwk, kid: "k1", ...key }] },
  ...over,
});

const PLACES: readonly [place: string, doc: (bad: string) => Doc][] = [
  ["a kid of jwks", (bad) => docOf({}, { kid: `k${bad}` })],
  ["client_name", (bad) => docOf({ client_name: `Example${bad}` })],
  ["a redirect URI", (bad) => docOf({ redirect_uris: [REDIRECT, `${REDIRECT}/${bad}`] })],
  ["a nested key in jwks", (bad) => docOf({}, { x_note: { [`a${bad}`]: 1 } })],
  ["a nested value in jwks", (bad) => docOf({}, { x_note: [{ a: [`b${bad}`] }] })],
];
const BAD = [
  ["a NUL", "\u0000"],
  ["a lone high surrogate", "\uD800"],
  ["a lone low surrogate", "\uDC00"],
] as const;
const CASES = PLACES.flatMap(([place, doc]) =>
  BAD.map(([name, bad]) => ({ place, name, doc: () => doc(bad) })),
);

async function store(): Promise<StorageAdapter> {
  const db = new DatabaseSync(":memory:");
  open.push(db);
  const driver = nodeSqlite(db);
  await applySqliteMigrations(driver);
  return createSqliteAdapter(driver);
}

/** The authorize answer of a new instance over `storage` that reads `doc`. */
async function authorize(storage: StorageAdapter, doc: Doc) {
  const auth = createAuth({
    baseURL: BASE,
    secret: "0123456789abcdef0123456789abcdef",
    trustedOrigins: [],
    storage,
    mail: { send: async () => {} },
    oauth: {
      resources: [RESOURCE],
      scopes: { "mcp:read": "Read your documents" },
      fetch: (async () => Response.json(doc)) as unknown as typeof fetch,
    },
  });
  const query = new URLSearchParams({
    response_type: "code",
    client_id: DOC_URL,
    redirect_uri: REDIRECT,
    code_challenge: "a".repeat(43),
    code_challenge_method: "S256",
    scope: "mcp:read",
    resource: RESOURCE,
  });
  const res = await auth.handle(new Request(`${BASE}/auth/oauth/authorize?${query}`));
  return { status: res.status, body: await res.text() };
}

const rows = (storage: StorageAdapter) => storage.findMany("oauthClient", []);

describe("the text of a client metadata document on node:sqlite", () => {
  it.each(CASES)("refuses $name in $place as an invalid document, with no row", async (c) => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    const storage = await store();
    const bad = await authorize(storage, c.doc());
    const invalid = await authorize(await store(), docOf({ client_secret: "s" }));
    expect(invalid).toEqual({ status: 401, body: '{"error":"invalid_client"}' });
    expect(bad).toEqual(invalid);
    expect(await rows(storage)).toEqual([]);
  });

  it("accepts the same document with good text and writes the row", async () => {
    const storage = await store();
    expect((await authorize(storage, docOf({ client_name: "Zoë \u{1F600}" }))).status).toBe(302);
    expect(await rows(storage)).toMatchObject([{ id: DOC_URL, kind: "cimd" }]);
  });

  it("keeps the row of a good document when the document turns bad", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    const storage = await store();
    expect((await authorize(storage, docOf())).status).toBe(302);
    const before = await rows(storage);
    expect((await authorize(storage, docOf({}, { kid: "k\u0000" }))).status).toBe(401);
    expect(await rows(storage)).toEqual(before);
  });
});

import { describe, expect, it, vi } from "vitest";
import { ConfigError, resolveConfig } from "../src/config.js";
import { createAuth } from "../src/create-auth.js";
import { routeKeyOf } from "../src/http/route-key.js";
import { coreRoutes } from "../src/http/routes/index.js";
import { openApiDocument } from "../src/openapi/document.js";
import { openApiOptionsFrom } from "../src/openapi/options.js";
import { BASE, base } from "./every-feature.js";
import { noSecretInput, SECRETS } from "./no-secret-config.js";

// A spy on the generator, so a test can count its calls. The route imports this module too.
vi.mock("../src/openapi/document.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../src/openapi/document.js")>();
  return { ...real, openApiDocument: vi.fn(real.openApiDocument) };
});

const METHODS = ["get", "post"] as const;

interface Doc {
  servers: Record<string, unknown>[];
  paths: Record<string, Partial<Record<(typeof METHODS)[number], object>>>;
}

/** The `ROUTES` key of each operation of a document. */
function keysOf(doc: Doc): string[] {
  return Object.entries(doc.paths).flatMap(([path, item]) =>
    METHODS.filter((m) => item[m] !== undefined).map(
      (m) => `${m.toUpperCase()} ${path.replace("{provider}", ":provider")}`,
    ),
  );
}

function openApi(): Request {
  return new Request(`${BASE}/auth/openapi.json`);
}

describe("GET /openapi.json (plan 11g)", () => {
  it("answers 404 when openapi is off", async () => {
    const res = await createAuth(base).handle(openApi());
    expect(res.status).toBe(404);
    expect(await res.json()).toEqual({ error: "not_found" });
  });

  it("serves only the operations of the mounted routes", async () => {
    const input = { ...base, openapi: true };
    const res = await createAuth(input).handle(openApi());
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toBe("application/json; charset=utf-8");
    expect(res.headers.get("cache-control")).toBe("no-store");
    const doc = (await res.json()) as Doc;
    const operations = keysOf(doc).sort();
    const mounted = [
      ...new Set(coreRoutes(resolveConfig(input)).map((r) => routeKeyOf(r.method, r.path))),
    ].sort();
    expect(operations).toEqual(mounted);
    const paths = Object.keys(doc.paths);
    for (const prefix of ["/operator", "/oauth", "/organizations", "/passkey"])
      expect(paths.filter((p) => p.startsWith(prefix))).toEqual([]);
    expect(paths).toContain("/openapi.json");
  });

  // Final review 5, M2: the router mounts the receipt read only while `agents.receipts` is on,
  // and the clear of a taint only while `agents.taint` is on. The document lists what it mounts.
  it.each([
    [{}, true],
    [{ receipts: false, taint: false }, false],
  ] as const)(
    "agents %j: the receipt read and the clear of a taint are in the document: %s",
    async (agents, listed) => {
      const input = {
        ...base,
        openapi: true,
        oauth: {
          resources: ["https://mcp.example.com"],
          scopes: { "mcp:read": "Read your documents" },
          registration: { cimd: false, dynamic: true },
        },
        agents,
      };
      const res = await createAuth(input).handle(openApi());
      const doc = (await res.json()) as Doc;
      const mounted = [
        ...new Set(coreRoutes(resolveConfig(input)).map((r) => routeKeyOf(r.method, r.path))),
      ].sort();
      expect(keysOf(doc).sort()).toEqual(mounted);
      // The document as plain JSON data, the form that the route serves.
      const fromOptions = JSON.parse(
        JSON.stringify(openApiDocument(openApiOptionsFrom(resolveConfig(input)))),
      ) as Doc;
      expect(keysOf(fromOptions).sort()).toEqual(mounted);
      for (const key of ["GET /oauth/grants/receipts", "POST /oauth/grants/clear-taint"]) {
        expect({ key, listed: keysOf(doc).includes(key) }).toEqual({ key, listed });
        expect({ key, listed: keysOf(fromOptions).includes(key) }).toEqual({ key, listed });
      }
      // The use route of the feature `agents` stays in both forms.
      expect(keysOf(doc)).toContain("POST /oauth/agents/use");
    },
  );

  it("names the deployment as the server", async () => {
    const res = await createAuth({ ...base, basePath: "/api/auth", openapi: true }).handle(
      new Request(`${BASE}/api/auth/openapi.json`),
    );
    const doc = (await res.json()) as Doc;
    expect(doc.servers).toEqual([{ url: "https://api.example.com/api/auth" }]);
  });

  it("holds no value of the config that is not one of the six keys", async () => {
    const res = await createAuth({ ...noSecretInput(), openapi: true }).handle(openApi());
    expect(res.status).toBe(200);
    const text = await res.text();
    // The document is of this config: the operator route and a provider route are in it.
    expect(text).toContain('"/operator/keys/rotate"');
    expect(text).toContain('"/social/{provider}/start"');
    for (const [name, value] of Object.entries(SECRETS))
      expect(text.includes(value), `${name} in the document`).toBe(false);
  });

  it("builds the document once", async () => {
    const auth = createAuth({ ...base, openapi: true });
    vi.mocked(openApiDocument).mockClear();
    const one = await (await auth.handle(openApi())).text();
    const two = await (await auth.handle(openApi())).text();
    expect(two).toBe(one);
    expect(vi.mocked(openApiDocument)).toHaveBeenCalledTimes(1);
  });

  it.each(["yes", null])("refuses the value %j, which is not a boolean", (value) => {
    // A JS caller can pass any value; the type allows a boolean only.
    const input = { ...base, openapi: value } as unknown as Parameters<typeof resolveConfig>[0];
    expect(() => resolveConfig(input)).toThrow(ConfigError);
    expect(() => resolveConfig(input)).toThrow("openapi must be true or false");
  });

  it.each([
    "https://ops:hunter2pw@api.example.com",
    "https://ops@api.example.com",
    "https://:hunter2pw@api.example.com",
  ])("refuses the baseURL %s, so no password reaches servers", (baseURL) => {
    const input = { ...base, baseURL, openapi: true };
    expect(() => createAuth(input)).toThrow(ConfigError);
    expect(() => createAuth(input)).toThrow("baseURL must have no user name and no password");
  });
});

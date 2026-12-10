import { describe, expect, it } from "vitest";
import { z } from "zod";
import { resolveConfig } from "../src/config.js";
import { LIFE_MIN_S, PER_MINUTE_MAX, READ_FIELDS } from "../src/engine/agent-delegate.js";
import { COUNT_MAX } from "../src/engine/token-use.js";
import { ERRORS, OAUTH_ERRORS } from "../src/errors.js";
import { DOCS_ORIGIN, routeAnchor } from "../src/http/anchors.js";
import { ROUTE_CONTRACT } from "../src/http/contract/index.js";
import { tokenBody } from "../src/http/contract/oauth.js";
import { answerKinds, type RouteContract } from "../src/http/contract/types.js";
import { routeKeyOf } from "../src/http/route-key.js";
import { ROUTE_FEATURES, ROUTES, type RouteEntry, type RouteKey } from "../src/http/route-list.js";
import { coreRoutes } from "../src/http/routes/index.js";
import { VERSION } from "../src/index.js";
import { FORM_RULES } from "../src/openapi/agents.js";
import {
  FEATURE_INFO,
  featuresOf,
  openApiDocument,
  openApiJson,
  openApiOptionsFrom,
  openApiReferenceOptions,
} from "../src/openapi/index.js";
import { AGENT_NAME_MAX, AGENT_PURPOSE_MAX } from "../src/schema.js";
import { base } from "./every-feature.js";

interface Parameter {
  name: string;
  in: string;
  required: boolean;
  description?: string;
  schema: { pattern?: string };
}

interface Operation {
  tags: string[];
  description?: string;
  parameters?: Parameter[];
  requestBody?: { required: boolean; content: Record<string, { schema: unknown }> };
  operationId: string;
  externalDocs: { url: string };
  "x-authtempo-feature": string;
  "x-authtempo-default": string;
  responses: Record<
    string,
    {
      description: string;
      headers?: Record<string, { required: boolean; description: string }>;
      content?: Record<string, { schema: { properties?: { error?: { enum: string[] } } } }>;
    }
  >;
  security: Record<string, string[]>[];
}

interface Doc {
  openapi: string;
  info: { version: string };
  tags: { name: string; "x-authtempo-feature": string; "x-authtempo-default": string }[];
  paths: Record<string, Record<string, Operation>>;
  components: {
    schemas: Record<string, unknown>;
    securitySchemes: Record<string, Record<string, unknown>>;
  };
}

const reference = () => openApiDocument(openApiReferenceOptions()) as unknown as Doc;

/** Each operation of a document with the `ROUTES` key that it stands for. */
function operations(doc: Doc): { key: string; op: Operation }[] {
  return Object.entries(doc.paths).flatMap(([path, item]) =>
    Object.entries(item).map(([method, op]) => ({
      key: `${method.toUpperCase()} ${path.replace(/\{([A-Za-z]+)\}/g, ":$1")}`,
      op,
    })),
  );
}

const ENTRY = new Map<string, RouteEntry>(ROUTES.map((r) => [`${r.method} ${r.path}`, r]));

function entryOf(key: string): RouteEntry {
  const entry = ENTRY.get(key);
  if (entry === undefined) throw new Error(`no entry ${key}`);
  return entry;
}

describe("openApiDocument (plan 11g)", () => {
  it("has one operation per route and one route per operation", () => {
    const doc = reference();
    const keys = operations(doc).map((o) => o.key);
    expect(new Set(keys).size).toBe(keys.length);
    expect([...keys].sort()).toEqual(ROUTES.map((r) => `${r.method} ${r.path}`).sort());
    // Plan 12k Task 8 adds the five organization token routes.
    // Plan 12h Task 8 adds GET /health and GET /ready, so 144 became 146.
    // Plan 12d Task 2b adds the five domain routes and the operator's override.
    // Plan 12d Task 3 adds the four connection routes.
    // Plan 12d Task 4 adds the discovery, the start, and the callback.
    // Plan 12d Task 9b adds the three SCIM token routes and ten routes of /scim/v2.
    // Plan 12d Task 8 adds the SAML ACS and the SP metadata.
    // Plan 12d Task 10 adds the six routes of the SCIM Users.
    // Plan 12d Task 11 adds the six routes of the SCIM Groups.
    // Plan 12i Task 9 adds GET /.well-known/webauthn.
    // Plan 12i Task 2 adds GET /username/available and POST /user/username.
    // Plan 12i Task 5 adds the five phone routes, and Task 6 the two anonymous routes.
    // Plan 12i Task 11 adds the three multi-session routes.
    // Plan 12i Task 10 adds the nonce and the sign-in of the ID-token route.
    // Plan 12i Task 20 adds POST /password/verify/code.
    // Plan 12i Task 8 adds the two routes of the passkey-first sign-up.
    // Plan 12f2 Task 5 adds POST /operator/users/update and /delete.
    // Plan 12f2 Task 3 adds the GET and the POST of /user/invite/confirm.
    // Plan 12f2 Task 5 adds POST /operator/users/create in its second wave.
    // Plan 13a Task 0 adds the 13 routes of the enterprise setup.
    // Plan 13b Task 0 adds GET /organizations/audit.
    // POST /sessions/revoke-all adds one: the end of every session of the user in one call.
    // Plan 14a Task 9 adds POST /oauth/agents/use.
    // Plan 14b Task 8 adds GET /oauth/grants/receipts.
    // Plan 14b Task 7 adds POST /oauth/grants/clear-taint.
    // Plan 14c Task 6 adds GET and POST /oauth/approve.
    // Plan 14d Task 0 adds POST /oauth/approve/passkey/options (ruling P14: in each config).
    // Plan q1 Task 0 adds GET /operator/outbound.
    expect(keys.length).toBe(231);
    const firstSeen = [...new Set(ROUTES.map((r) => r.path.replace(/:([A-Za-z]+)/g, "{$1}")))];
    expect(Object.keys(doc.paths)).toEqual(firstSeen);
  });

  it("names each operation by its anchor", () => {
    const ops = operations(reference());
    const ids = ops.map((o) => o.op.operationId);
    expect(new Set(ids).size).toBe(ids.length);
    for (const { key, op } of ops) {
      const entry = entryOf(key);
      expect(op.operationId).toBe(routeAnchor(entry.method, entry.path));
      expect(op.externalDocs.url).toBe(`${DOCS_ORIGIN}/docs/reference/routes/#${op.operationId}`);
    }
    expect(routeAnchor("POST", "/operator/keys/rotate")).toBe("post-operator-keys-rotate");
    expect(DOCS_ORIGIN).toBe("https://authtempo.com");
  });

  it("answers each code with the status of its table", () => {
    for (const { key, op } of operations(reference())) {
      const entry = entryOf(key);
      const answered: string[] = [];
      for (const [status, response] of Object.entries(op.responses)) {
        const codes = response.content?.["application/json"]?.schema.properties?.error?.enum;
        if (codes === undefined) continue;
        for (const code of codes) {
          const core = (ERRORS as Record<string, number>)[code];
          const oauth = (OAUTH_ERRORS as Record<string, number>)[code];
          // Ruling 19 of plan 12e: a route of client auth also answers invalid_client as a 400.
          const bare =
            code === "invalid_client" &&
            status === "400" &&
            entry.auth.includes("clientSecretBasic");
          // Ruling 31 of plan 12e: a route of a bound token answers a bad proof as a 401.
          const resource =
            code === "invalid_dpop_proof" &&
            status === "401" &&
            entry.auth.includes("dpopAccessToken");
          expect(
            core === Number(status) || oauth === Number(status) || bare || resource,
            `${key} ${status} ${code}`,
          ).toBe(true);
          answered.push(code);
        }
      }
      // The router codes, typed here: not_found and internal for every route, origin_not_trusted for a POST.
      const router = ["not_found", "internal"];
      if (entry.method === "POST" && entry.crossSiteForm !== true)
        router.push("origin_not_trusted");
      const expected = new Set<string>([...entry.codes, ...entry.oauthCodes, ...router]);
      expect(new Set(answered), key).toEqual(expected);
    }
  });

  it("gives each feature one tag in the order of ROUTE_FEATURES", () => {
    const doc = reference();
    expect(doc.tags.map((t) => t.name)).toEqual([...ROUTE_FEATURES]);
    for (const tag of doc.tags) {
      const info = FEATURE_INFO[tag.name as keyof typeof FEATURE_INFO];
      expect(tag["x-authtempo-feature"]).toBe(tag.name);
      expect(tag["x-authtempo-default"]).toBe(info.default);
    }
    for (const { key, op } of operations(doc)) {
      const feature = entryOf(key).feature;
      expect(op.tags).toEqual([feature]);
      expect(op["x-authtempo-feature"]).toBe(feature);
      expect(op["x-authtempo-default"]).toBe(FEATURE_INFO[feature].default);
    }
  });

  it("holds FEATURE_INFO to the minimal config", () => {
    const served = new Set(
      coreRoutes(resolveConfig(base)).map((r) => entryOf(routeKeyOf(r.method, r.path)).feature),
    );
    const on = Object.entries(FEATURE_INFO)
      .filter(([, info]) => info.default === "on")
      .map(([feature]) => feature);
    expect([...served].sort()).toEqual(on.sort());
  });

  it("marks the rewrap body as not required, and every other body as required", () => {
    // The rewrap reads an empty body as `{}` (plan 11c2), and so does the stop of an
    // impersonation (plan 12f), and so do the two passkey options routes (plan 12i).
    // Their bodies are the ones that are not required.
    const optional = operations(reference())
      .filter(({ op }) => op.requestBody?.required === false)
      .map(({ key }) => key);
    expect(optional.sort()).toEqual([
      "POST /operator/impersonate/stop",
      "POST /operator/secrets/rewrap",
      "POST /passkey/authenticate/options",
      "POST /passkey/register/options",
    ]);
    const bodies = operations(reference()).filter(({ op }) => op.requestBody !== undefined);
    // Plan 12f adds the seven bodies of the operator writes, then the two of
    // the impersonation: 64 became 73. Plan 12d Task 2b adds four domain
    // bodies and the override: 88 became 93. Plan 12d Task 3 adds the three
    // connection writes: 93 became 96. Plan 12d Task 4 adds the discovery: 97.
    // Plan 12d Task 9b adds the two SCIM token writes: 97 became 99. Task 8
    // adds the form of the SAML ACS: 100. Plan 12i Task 9 adds the two passkey
    // options bodies: 102. Plan 12i Task 2 adds the body of POST
    // /user/username: 103. Plan 12i Task 5 adds the five phone bodies: 108.
    // Plan 12i Task 6 adds the two anonymous bodies: 110. Plan 12i Task 11
    // adds the bodies of the multi-session switch and sign-out: 112. Plan 12i
    // Task 10 adds the bodies of the ID-token nonce and sign-in: 114. Plan
    // 12i Task 20 adds the body of the sign-up code: 115. Plan 12i Task 8
    // adds the two bodies of the passkey-first sign-up: 117. Plan 12f2 Task 5
    // adds the bodies of the operator update and delete: 119. Plan 12f2
    // Task 3 adds the body of the invitation confirm: 120. Plan 12f2 Task 5
    // adds the body of the operator create: 121. Plan 13a Task 0 adds the
    // seven bodies of the enterprise setup: 128. Plan 14a Task 9 adds the
    // form of the use route: 129. Plan 14b Task 7 adds the body of the
    // clear of a taint: 130. Plan 14c Task 6 adds the form of the approve
    // page: 131. Plan 14d Task 0 adds the body of the passkey options of the
    // approve step: 132.
    expect(bodies.length).toBe(132);
  });

  it("gives the operator route its own scheme and the default off", () => {
    const doc = reference();
    const op = doc.paths["/operator/keys/rotate"]?.post;
    expect(op?.operationId).toBe("post-operator-keys-rotate");
    expect(op?.tags).toEqual(["operator"]);
    expect(op?.["x-authtempo-default"]).toBe("off");
    expect(op?.security).toEqual([{ operatorSecret: [] }]);
    expect(doc.components.securitySchemes.operatorSecret).toMatchObject({
      type: "apiKey",
      in: "header",
      name: "Authorization",
    });
    const codes = Object.fromEntries(
      Object.entries(op?.responses ?? {}).map(([status, r]) => [
        status,
        r.content?.["application/json"]?.schema.properties?.error?.enum,
      ]),
    );
    expect(codes["401"]).toEqual(["unauthorized"]);
    expect(codes["429"]).toEqual(["rate_limited"]);
    // Plan 12f: a secret with no scope keys answers 403 operator_required, and
    // an impersonation session answers 403 impersonation_session.
    expect(codes["403"]).toEqual([
      "operator_required",
      "impersonation_session",
      "origin_not_trusted",
    ]);
  });

  it("documents the 303 of a form post that the browser follows with a GET", () => {
    const doc = reference();
    const end = doc.paths["/oauth/end-session"];
    expect(Object.keys(end?.post?.responses ?? {})).toContain("303");
    expect(Object.keys(end?.post?.responses ?? {})).not.toContain("302");
    expect(Object.keys(end?.get?.responses ?? {})).toContain("302");
    const link = doc.paths["/social/{provider}/link"]?.post?.responses ?? {};
    expect(Object.keys(link)).toContain("303");
    expect(Object.keys(link)).not.toContain("302");
    expect(link["303"]?.description).toBe(
      "A redirect. A failure is a 302 that carries its code in the `auth_error` query parameter of the location.",
    );
    expect(Object.keys(doc.paths["/social/{provider}/start"]?.get?.responses ?? {})).toContain(
      "302",
    );
  });

  it("writes the page gone of the approve page beside the 404 code of the router (plan 14c Task 6)", () => {
    const paths = reference().paths["/oauth/approve"];
    for (const op of [paths?.get, paths?.post]) {
      const gone = op?.responses["404"];
      expect(Object.keys(gone?.content ?? {}).sort()).toEqual(["application/json", "text/html"]);
      expect(gone?.description).toMatch(
        /^A page of core that refuses the request with no code\. The codes: \[`not_found`\]/,
      );
      expect(op?.responses["200"]?.description).toBe("A page of core.");
    }
    // No other route has a page of a refusal: each other 404 is the JSON code alone.
    const others = Object.entries(reference().paths)
      .filter(([path]) => path !== "/oauth/approve")
      .flatMap(([, item]) => Object.values(item ?? {}))
      .filter((op) => op.responses["404"]?.content?.["text/html"] !== undefined);
    expect(others).toEqual([]);
  });

  it("lists one security requirement per credential form", () => {
    // The schemes of each form, typed here.
    const schemes: Record<string, string[]> = {
      none: [],
      session: ["sessionCookie", "sessionBearer"],
      sessionCookie: ["sessionCookie"],
      apiToken: ["apiToken"],
      organizationToken: ["organizationToken"],
      sessionJwt: ["sessionJwt"],
      accessToken: ["oauth"],
      operator: ["operatorSecret"],
      initialAccessToken: ["initialAccessToken"],
      clientSecretBasic: ["clientSecretBasic"],
      dpopAccessToken: ["oauthDpop"],
      scimToken: ["scimToken"],
      // Plan 13a: the cookie of a setup session.
      setupSession: ["setupCookie"],
    };
    for (const { key, op } of operations(reference())) {
      const auth = entryOf(key).auth;
      if (auth.length === 1 && auth[0] === "none") {
        expect(op.security, key).toEqual([]);
        continue;
      }
      const expected = auth.flatMap((form) =>
        form === "none" ? [{}] : (schemes[form] ?? []).map((name) => ({ [name]: [] })),
      );
      expect(op.security, key).toEqual(expected);
    }
    // Plan 12i Task 11 (ruling 34 L4): the multi-session routes take the cookie only, no bearer.
    for (const [path, method] of [
      ["/multi-session", "get"],
      ["/multi-session/switch", "post"],
      ["/multi-session/sign-out", "post"],
    ] as const)
      expect(reference().paths[path]?.[method]?.security, path).toEqual([{ sessionCookie: [] }]);
    // Plan 12e: the token and revoke routes take no credential, or the client's Basic auth.
    const token = reference().paths["/oauth/token"]?.post;
    expect(token?.security).toEqual([{}, { clientSecretBasic: [] }]);
    expect(reference().paths["/oauth/revoke"]?.post?.security).toEqual([
      {},
      { clientSecretBasic: [] },
    ]);
    expect(reference().paths["/oauth/introspect"]?.post?.security).toEqual([
      {},
      { clientSecretBasic: [] },
    ]);
    expect(reference().paths["/oauth/agents/use"]?.post?.security).toEqual([
      {},
      { clientSecretBasic: [] },
    ]);
    expect(token?.description).toContain("PKCE");
    expect(token?.description).toContain("`client_secret_post`");
    // Ruling 15 of plan 12e: the oauth scheme no longer says that each client is public.
    const oauth = reference().components.securitySchemes.oauth;
    expect(oauth?.description).not.toContain("Each client is public");
    expect(oauth?.description).toContain("`client_secret_basic`");
    expect(reference().components.securitySchemes.clientSecretBasic).toMatchObject({
      type: "http",
      scheme: "basic",
    });
    // Plan 12e Task 9: userinfo takes a bearer, or a bound token under the DPoP scheme of RFC 9449.
    expect(reference().paths["/oauth/userinfo"]?.get?.security).toEqual([
      { oauth: [] },
      { oauthDpop: [] },
    ]);
    // Ruling 31: a bad proof at userinfo is a 401 with the DPoP challenge, never a 400.
    const info = reference().paths["/oauth/userinfo"]?.get?.responses;
    expect(info?.["401"]?.content?.["application/json"]?.schema.properties?.error?.enum).toContain(
      "invalid_dpop_proof",
    );
    expect(info?.["400"]).toBeUndefined();
    expect(reference().components.securitySchemes.oauthDpop).toMatchObject({
      type: "http",
      scheme: "DPoP",
    });
    // Plan 12e: the register route takes no credential, or the initial access token.
    expect(reference().paths["/oauth/register"]?.post?.security).toEqual([
      {},
      { initialAccessToken: [] },
    ]);
  });

  it("writes the same bytes twice", () => {
    const one = openApiJson(openApiDocument(openApiReferenceOptions()));
    const two = openApiJson(openApiDocument(openApiReferenceOptions()));
    expect(one).toBe(two);
    expect(one.endsWith("}\n")).toBe(true);
    expect(one.split("\n")[1]).toBe('  "openapi": "3.1.2",');
  });

  it("builds the document of a config from the mounted routes", () => {
    const config = resolveConfig(base);
    const options = openApiOptionsFrom(config);
    expect(options.features).toEqual(
      // routeKeyOf gives the entry key of a mounted path; the tie test of plan 11g holds it to ROUTES.
      featuresOf(
        coreRoutes(config).map((r) => ({ key: routeKeyOf(r.method, r.path) as RouteKey })),
      ),
    );
    const paths = Object.keys((openApiDocument(options) as unknown as Doc).paths);
    expect(paths.length).toBeGreaterThan(0);
    expect(paths.filter((p) => p.startsWith("/operator") || p.startsWith("/oauth"))).toEqual([]);
  });

  it("holds no example value", () => {
    const keys: string[] = [];
    JSON.parse(openApiJson(openApiDocument(openApiReferenceOptions())), (key, value) => {
      keys.push(key);
      return value;
    });
    expect(keys.length).toBeGreaterThan(1000);
    expect(keys.filter((k) => k === "example" || k === "examples")).toEqual([]);
  });

  it("states the version", () => {
    const doc = reference();
    expect(doc.openapi).toBe("3.1.2");
    expect(doc.info.version).toBe(VERSION);
  });

  it("holds each schema to its contract", () => {
    const doc = reference();
    /**
     * A schema with each reference that `lookup` knows put back in place. A
     * schema that holds itself (the agent tree node, plan 14a Task 11) becomes
     * a cycle of objects, and `toEqual` compares two cycles.
     */
    const placed = (node: unknown, lookup: (ref: string) => unknown): unknown => {
      const done = new Map<string, Record<string, unknown>>();
      const walk = (n: unknown): unknown => {
        if (Array.isArray(n)) return n.map(walk);
        if (n === null || typeof n !== "object") return n;
        const ref = (n as { $ref?: unknown }).$ref;
        const target =
          typeof ref === "string" && Object.keys(n).length === 1 ? lookup(ref) : undefined;
        if (typeof ref !== "string" || target === undefined)
          return Object.fromEntries(Object.entries(n).map(([k, v]) => [k, walk(v)]));
        const seen = done.get(ref);
        if (seen) return seen;
        const out: Record<string, unknown> = {};
        done.set(ref, out);
        return Object.assign(out, walk(target));
      };
      return walk(node);
    };
    /** A schema with each `components.schemas` reference put back in place. */
    const inline = (node: unknown): unknown =>
      placed(node, (ref) => doc.components.schemas[ref.replace("#/components/schemas/", "")]);
    /** The conversion of a contract schema, with no shared shape. A cycle comes back as a cycle. */
    const own = (schema: z.ZodType, io: "input" | "output") => {
      const {
        $schema: _dialect,
        $defs,
        ...json
      } = z.toJSONSchema(schema, {
        target: "draft-2020-12",
        io,
        unrepresentable: "throw",
        reused: "inline",
      }) as Record<string, unknown>;
      const defs = ($defs ?? {}) as Record<string, unknown>;
      return placed(json, (ref) =>
        ref.startsWith("#/$defs/") ? defs[ref.slice("#/$defs/".length)] : undefined,
      ) as Record<string, unknown>;
    };
    /**
     * The schema of `key` with no rule text of the token exchange. Plan 14a Task 14
     * gives each field of `FORM_RULES`, and `issued_token_type`, of `POST /oauth/token`
     * its rule; the rows of that task hold the texts. Each other property and route
     * is compared in full.
     */
    const ruled = new Set([...Object.keys(FORM_RULES), "issued_token_type"]);
    const bare = (key: string, node: unknown): unknown => {
      const { properties } = (node ?? {}) as {
        properties?: Record<string, { description?: string }>;
      };
      if (key !== "POST /oauth/token" || properties === undefined) return node;
      const plain = Object.entries(properties).map(([k, property]) => {
        if (!ruled.has(k)) return [k, property];
        const { description: _rule, ...rest } = property;
        return [k, rest];
      });
      return { ...(node as object), properties: Object.fromEntries(plain) };
    };
    const contracts: Record<string, RouteContract> = ROUTE_CONTRACT;
    let answers = 0;
    let bodies = 0;
    let queries = 0;
    for (const { key, op } of operations(doc)) {
      const contract = contracts[key];
      if (contract === undefined) throw new Error(`no contract ${key}`);
      for (const kind of answerKinds(contract)) {
        if (kind.kind !== "json") continue;
        const schema =
          op.responses[String(kind.status ?? 200)]?.content?.["application/json"]?.schema;
        expect(bare(key, inline(schema)), key).toEqual(own(kind.schema, "output"));
        answers++;
      }
      if (contract.body) {
        const content = op.requestBody?.content ?? {};
        const media = contract.body.media.map((m) =>
          m === "json" ? "application/json" : "application/x-www-form-urlencoded",
        );
        expect(Object.keys(content), key).toEqual(media);
        for (const m of media)
          expect(bare(key, inline(content[m]?.schema)), key).toEqual(
            own(contract.body.schema, "input"),
          );
        bodies++;
      }
      const params = (op.parameters ?? []).filter((p) => p.in === "query");
      if (contract.query) {
        const json = own(contract.query.schema, "input") as {
          properties: Record<string, unknown>;
          required?: string[];
        };
        expect(
          params.map((p) => p.name),
          key,
        ).toEqual(Object.keys(json.properties));
        for (const p of params) {
          expect(inline(p.schema), `${key} ${p.name}`).toEqual(json.properties[p.name]);
          // The authorize query has a second form, request_id alone, so no key of it is required.
          const required = key !== "GET /oauth/authorize" && (json.required ?? []).includes(p.name);
          expect(p.required, `${key} ${p.name}`).toBe(required);
        }
        queries++;
      } else expect(params, key).toEqual([]);
    }
    // Plan 12f adds 11 JSON answers, 7 bodies, and 4 queries of the operator
    // routes, then 2 answers and 2 bodies of the impersonation. Plan 12h
    // adds the 2 answers of GET /health and GET /ready. Plan 12d
    // Task 2b adds 6 answers, 5 bodies, and the query of the domain list.
    // Plan 12d Task 3 adds 4 answers, 3 bodies, and the query of the
    // connection list. Plan 12d Task 4 adds the answer and the body of the
    // discovery, and the queries of the start and the callback. Plan 12d
    // Task 9b adds the 3 JSON answers, 2 bodies, and the query of the SCIM
    // token routes. Task 13 holds the SCIM answers of /scim/v2. Plan 12d
    // Task 8 adds the form of the SAML ACS; its answers are a redirect and
    // the XML of the SP metadata. Plan 12i Task 9 adds the answer of
    // GET /.well-known/webauthn and the 2 passkey options bodies.
    // Plan 12i Task 2 adds the 2 answers of the username routes, the body
    // of the set, and the query of the check. Plan 12i Task 5 adds the 5
    // answers and the 5 bodies of the phone routes. Plan 12i Task 6 adds the
    // 2 answers and the 2 bodies of the anonymous routes. Plan 12i Task 11
    // adds the 3 answers and the 2 bodies of the multi-session routes. Plan
    // 12i Task 10 adds the 2 answers and the 2 bodies of the ID-token route.
    // Plan 12i Task 20 adds the answer and the body of the sign-up code.
    // Plan 12i Task 8 adds the 2 answers and the 2 bodies of the sign-up.
    // Plan 12f2 Task 5 adds 2 answers and 2 bodies of the operator update and delete.
    // Plan 12f2 Task 3 adds the answer, the body, and the query of the invitation confirm.
    // Plan 12f2 Task 5 adds the answer and the body of the operator create.
    // Plan 12l adds the two queries of the SSO connection writes.
    // Plan 13a Task 0 adds the 12 JSON answers, the 7 bodies, and the 5 queries of the
    // enterprise setup (the run of the status page is the fifth). GET /sso/setup answers a page.
    // Plan 13b Task 0 adds the answer and the query of GET /organizations/audit.
    // POST /sessions/revoke-all adds one JSON answer.
    // Plan 14a Task 9 adds the answer and the form of POST /oauth/agents/use.
    // Plan 14b Task 8 adds the answer and the query of GET /oauth/grants/receipts.
    // Plan 14b Task 7 adds the answer and the body of POST /oauth/grants/clear-taint.
    // Plan 14c Task 6 adds the query and the form of the approve page; its answers are pages.
    // Plan 14d Task 0 adds the answer and the body of POST /oauth/approve/passkey/options.
    // Plan q1 Task 0 adds GET /operator/outbound: its answer and its query (cursor, H8).
    expect([answers, bodies, queries]).toEqual([177, 132, 44]);
  });

  it("lists the not_found of the related origins document, which it answers on another host (final fix wave item 29)", () => {
    // `not_found` is a router code: no entry lists it in `codes`, and the
    // document lists it for each entry. The route answers it on a host
    // other than the RP ID (http/well-known.ts).
    const responses = reference().paths["/.well-known/webauthn"]?.get?.responses ?? {};
    expect(Object.keys(responses)).toContain("404");
    expect(JSON.stringify(responses["404"])).toContain("not_found");
  });

  it("takes the request_id form of the authorize query", () => {
    const params = reference().paths["/oauth/authorize"]?.get?.parameters ?? [];
    // The return step after the sign-in sends request_id alone (oauth-authorize.ts, authorizeStep).
    const query = new URLSearchParams({ request_id: "held" });
    const missing = params.filter((p) => p.required && !query.has(p.name)).map((p) => p.name);
    expect(missing).toEqual([]);
    expect(params.find((p) => p.name === "request_id")?.description).toContain("alone");
    expect(params.find((p) => p.name === "client_id")?.description).toBe(
      "Required unless `request_id` comes alone.",
    );
    // Ruling 53 m2: the schema leaves resource optional for oauth.defaultResource; the text keeps the rule.
    expect(params.find((p) => p.name === "resource")?.description).toBe(
      "Required unless `request_id` comes alone, or `oauth.defaultResource` is set.",
    );
  });

  it("writes the bearer challenge where the route writes it", () => {
    const doc = reference();
    const header = (path: string, method: string, status: string) =>
      doc.paths[path]?.[method]?.responses[status]?.headers?.["WWW-Authenticate"];
    expect(header("/oauth/userinfo", "get", "401")?.required).toBe(true);
    expect(header("/oauth/userinfo", "post", "401")?.required).toBe(true);
    expect(header("/oauth/userinfo", "get", "403")?.required).toBe(true);
    // The 403 of the POST also holds origin_not_trusted, which the router answers with no challenge.
    expect(header("/oauth/userinfo", "post", "403")?.required).toBe(false);
    expect(header("/oauth/userinfo", "post", "403")?.description).toContain("`insufficient_scope`");
    // Plan 12e, ruling 17: each invalid_client 401 carries the Basic challenge (RFC 7235 section 3.1).
    // Plan 14a Task 9: the use route takes the client auth of introspection.
    for (const path of [
      "/oauth/token",
      "/oauth/revoke",
      "/oauth/introspect",
      "/oauth/agents/use",
    ]) {
      expect(header(path, "post", "401")?.required, path).toBe(true);
      expect(header(path, "post", "401")?.description, path).toContain("Basic challenge");
      // Ruling 19: with no Authorization header, invalid_client is a 400 with no challenge.
      expect(header(path, "post", "400"), path).toBeUndefined();
      const bad = reference().paths[path]?.post?.responses["400"]?.content?.["application/json"];
      expect(JSON.stringify(bad?.schema), path).toContain('"invalid_client"');
    }
  });

  it("holds each provider path to the name rule", () => {
    const paths = Object.entries(reference().paths).filter(([p]) => p.includes("{provider}"));
    // The start, the link, the callback, and the two of the ID-token route (plan 12i Task 10).
    expect(paths.length).toBe(5);
    for (const [path, item] of paths)
      for (const op of Object.values(item)) {
        const param = op.parameters?.find((p) => p.in === "path");
        expect(param, path).toMatchObject({ name: "provider", required: true });
        expect(param?.schema.pattern, path).toBe("^[a-z][a-z0-9-]{0,31}$");
      }
  });

  it("gives each connection path one parameter of the router's segment rule (plan 12d ruling 10)", () => {
    const paths = Object.entries(reference().paths).filter(([p]) => p.includes("{connectionId}"));
    expect(paths.map(([p]) => p)).toEqual([
      "/sso/{connectionId}/start",
      "/sso/{connectionId}/callback",
      "/sso/{connectionId}/acs",
      "/sso/{connectionId}/metadata",
    ]);
    for (const [path, item] of paths)
      for (const op of Object.values(item))
        expect(
          op.parameters?.filter((p) => p.in === "path"),
          path,
        ).toEqual([
          {
            name: "connectionId",
            in: "path",
            required: true,
            schema: { type: "string", pattern: "^[A-Za-z0-9._:-]{1,128}$" },
          },
        ]);
  });

  it("names the page form of the codes of a form post", () => {
    const reset = reference().paths["/password/reset"]?.post?.responses["400"]?.description;
    expect(reset).toContain(
      "A form post gets `password_policy`, `password_breached` in the `error` query parameter",
    );
    const totp = reference().paths["/totp/challenge"]?.post?.responses["400"]?.description;
    expect(totp).toContain("A form post gets `invalid_code` in the `error` query parameter");
  });
});

describe("the agent grant in the document (plan 14a Task 14)", () => {
  const EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
  const ACCESS = "urn:ietf:params:oauth:token-type:access_token";
  /**
   * Each delegation parameter of the contract table, with the facts of its rule.
   * Each bound comes from the constant that the engine reads.
   */
  const RULES: Record<string, string[]> = {
    subject_token: ["live access token"],
    subject_token_type: [ACCESS],
    requested_token_type: [ACCESS],
    scope: ["scopes of the subject token"],
    resource: ["`aud`"],
    purpose: [`1 to ${AGENT_PURPOSE_MAX} characters`],
    agent_name: [`1 to ${AGENT_NAME_MAX} characters`],
    expires_in: [
      `at least ${LIFE_MIN_S}`,
      "only with `offline_access`, the `refresh_token` grant type, and a live refresh family of the user and the client",
      "rest of the life of the subject token",
    ],
    budget: [`\`units\` from 1 to ${COUNT_MAX}`, `\`per_minute\` from 1 to ${PER_MINUTE_MAX}`],
    target_client_id: ["`dpop_jkt`"],
    dpop_jkt: ["thumbprint"],
  };
  /** The parameters that another grant also reads: they stay while agents is off. */
  const SHARED = ["scope", "resource"];

  it("names the fields that the delegation reads, one list for the engine, the document, and this test", () => {
    expect(Object.keys(FORM_RULES)).toEqual(["grant_type", ...READ_FIELDS]);
    expect(Object.keys(RULES)).toEqual([...READ_FIELDS]);
  });
  interface Property {
    description?: string;
    enum?: string[];
    items?: Property;
  }
  interface Schema {
    properties: Record<string, Property>;
  }
  const docOf = (agents?: false) =>
    openApiDocument(
      openApiOptionsFrom(
        resolveConfig({
          ...base,
          oauth: {
            resources: [`${base.baseURL}/mcp`],
            registration: { cimd: false, dynamic: true },
          },
          ...(agents === false ? { agents } : {}),
        }),
      ),
    ) as unknown as Doc;
  const tokenForm = (doc: Doc) =>
    doc.paths["/oauth/token"]?.post?.requestBody?.content["application/x-www-form-urlencoded"]
      ?.schema as Schema;
  const tokenAnswer = (doc: Doc) =>
    doc.paths["/oauth/token"]?.post?.responses["200"]?.content?.["application/json"]
      ?.schema as unknown as Schema;
  const registerGrants = (doc: Doc) => {
    const op = doc.paths["/oauth/register"]?.post;
    if (op === undefined) throw new Error("no operation POST /oauth/register");
    const schema = op.requestBody?.content["application/json"]?.schema as Schema;
    return schema.properties.grant_types?.items?.enum;
  };
  const useOps = (doc: Doc) =>
    operations(doc).filter((o) => o.key === "POST /oauth/agents/use").length;

  it("lists the grant and each parameter of the contract with its rule while agents is on, and the answer lists issued_token_type", () => {
    for (const doc of [docOf(), reference()]) {
      const form = tokenForm(doc);
      expect(form.properties.grant_type?.enum).toContain(EXCHANGE);
      for (const [name, facts] of Object.entries(RULES))
        for (const fact of facts)
          expect({ name, fact, rule: form.properties[name]?.description?.includes(fact) }).toEqual({
            name,
            fact,
            rule: true,
          });
      expect(tokenAnswer(doc).properties.issued_token_type?.description).toContain(ACCESS);
      expect(registerGrants(doc)).toContain(EXCHANGE);
    }
  });

  it("lists none of them with agents false, and keeps the parameters of the other grants with no rule of the exchange", () => {
    const off = docOf(false);
    const form = tokenForm(off);
    expect(form.properties.grant_type?.enum).not.toContain(EXCHANGE);
    for (const name of Object.keys(RULES))
      expect({ name, listed: Object.hasOwn(form.properties, name) }).toEqual({
        name,
        listed: SHARED.includes(name),
      });
    for (const name of SHARED) expect(form.properties[name]?.description, name).toBeUndefined();
    // Each field of the plain grants stays: the contract keys without the exchange-only names.
    const exchangeOnly = READ_FIELDS.filter((name) => !SHARED.includes(name)) as string[];
    expect(Object.keys(form.properties)).toEqual(
      Object.keys(tokenBody.shape).filter((name) => !exchangeOnly.includes(name)),
    );
    expect(Object.keys(tokenAnswer(off).properties)).not.toContain("issued_token_type");
    expect(registerGrants(off)).not.toContain(EXCHANGE);
    expect(JSON.stringify(off)).not.toContain(EXCHANGE);
  });

  it("has one operation POST /oauth/agents/use while agents is on, then none", () => {
    expect(useOps(docOf())).toBe(1);
    expect(useOps(docOf(false))).toBe(0);
  });

  it("writes each rule in sentences of at most 25 words, as the site sentence check counts them", () => {
    const texts = [
      ...Object.values(tokenForm(reference()).properties).map((p) => p.description),
      tokenAnswer(reference()).properties.issued_token_type?.description,
    ].filter((t): t is string => t !== undefined);
    expect(texts.length).toBe(Object.keys(RULES).length + 2);
    for (const text of texts) {
      expect(text, text).toMatch(/\.$/);
      // The rules of apps/site/scripts/lib/markdown.ts: a code span is one word,
      // a sentence ends at `.`, `!`, or `?` before a space, and a word holds a letter or a digit.
      for (const sentence of text.replace(/`[^`]*`/g, "CODE").split(/(?<=[.!?])\s+/)) {
        const words = sentence.split(/\s+/).filter((w) => /[\p{L}\p{N}]/u.test(w)).length;
        expect({ sentence, long: words > 25 }).toEqual({ sentence, long: false });
      }
    }
  });
});

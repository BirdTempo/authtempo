import { z } from "zod";
import { DOCS_ORIGIN, routeAnchor } from "../http/anchors.js";
import {
  BODY_BUSY_RETRY_SECONDS,
  BODY_CAP_FLOOR,
  BODY_CAPS,
  BODY_DEPTH_MAX,
  BODY_ITEMS_MAX,
  FORM_PAIRS_MAX,
  LARGE_READ_ANON_BUDGET,
  LARGE_READ_BUDGET,
  LARGE_READ_DEADLINE_FLOOR_MS,
  LARGE_READ_IDLE_MS,
  LARGE_READ_MIN_RATE,
  LARGE_READ_SHARE,
  LARGE_READ_USER_BUDGET,
  LARGE_READ_USER_MIN_RATE,
} from "../http/body-cap.js";
import { ROUTE_CONTRACT } from "../http/contract/index.js";
import { RESET_PAGE_ERRORS } from "../http/contract/password.js";
import * as shapes from "../http/contract/shapes.js";
import { CHALLENGE_PAGE_ERROR } from "../http/contract/totp.js";
import type { RouteContract } from "../http/contract/types.js";
import { PARAM_SEGMENT_RE } from "../http/route-key.js";
import { ROUTE_FEATURES, ROUTES, type RouteEntry, type RouteKey } from "../http/route-list.js";
import { SCIM_BODY_MAX, SCIM_ITEMS_MAX } from "../http/routes/scim.js";
import { PROVIDER_NAME_RE } from "../social/provider.js";
import { agentSchema } from "./agents.js";
import type { OpenApiOptions } from "./deployment.js";
import { FEATURE_INFO } from "./features.js";
import { ERROR_SCHEMAS, OPENAPI_VERSION, responsesOf } from "./responses.js";
import { SCHEME_NAMES, securityOf, securitySchemes } from "./schemes.js";

export { OPENAPI_VERSION } from "./responses.js";

/** Each `:<name>` segment of a route path, as `{<name>}` (plan 12d ruling 10). */
function openApiPath(path: string): string {
  return path.replace(/:([A-Za-z]+)/g, "{$1}");
}

/**
 * One path parameter per `:<name>` segment. `provider` takes the name rule
 * of a social provider; every other name takes the rule of the router's
 * parameter segment (plan 12d ruling 10).
 */
function pathParameters(path: string): object[] {
  return [...path.matchAll(/:([A-Za-z]+)/g)].map(([, name]) => ({
    name,
    in: "path",
    required: true,
    schema: {
      type: "string",
      pattern: (name === "provider" ? PROVIDER_NAME_RE : PARAM_SEGMENT_RE).source,
    },
  }));
}

/** The OpenAPI document as plain JSON data. */
export type OpenApiDoc = { readonly openapi: string } & Record<string, unknown>;

/**
 * The shared answer shapes, each one entry of `components.schemas` under its
 * export name. A local registry, so the shapes get no id in zod's global one.
 */
const SHARED = z.registry<{ id: string }>();
for (const [name, value] of Object.entries(shapes))
  if (value instanceof z.ZodType) SHARED.add(value, { id: name });

/** The routes whose body cap is above the floor, as text: "262144 bytes for `POST /x`, and ...". */
function capList(): string {
  const byCap = new Map<number, string[]>();
  for (const [key, cap] of Object.entries(BODY_CAPS) as [string, number][])
    byCap.set(cap, [...(byCap.get(cap) ?? []), `\`${key}\``]);
  const parts = [...byCap].map(([cap, keys]) => `${cap} bytes for ${keys.join(" and ")}`);
  return parts.length === 0 ? "for each route" : `except ${parts.join(", and ")}`;
}

/**
 * The rules of every route, and the CORS preflight rule. `check-routes` of the
 * site holds each item to an item of the rules section of the routes page.
 */
const RULES = [
  "The authtempo API: every route that core can serve under `basePath`. A deployment serves the operations of its features only.",
  "",
  "- A route that a config key turns off answers 404 `not_found`.",
  "- With a `baseURL` list, a request to an origin outside the list answers 421 `host_not_allowed` before any route. In each rule, `baseURL` is the entry of the request's origin.",
  "- With `limits.noClientIp` set to `refuse`, a request with no client IP answers 403 `client_ip_missing` before any route.",
  "- A POST with an `Origin` header that is not `baseURL` and not in `trustedOrigins` answers 403 `origin_not_trusted`. Two routes are exceptions: Apple's form post callback, and the token endpoint, which states its own rule.",
  '- A failure answers `{ "error": "<code>" }` with the status of the code. `hook_refused` also carries `message`, as does the `invalid_body` of an SSO or SCIM manager write. `not_ready` also carries `reason`, and `sso_required` carries `detail`. So does the `conflict` of a sign-up confirm that lost its claim.',
  `- A request body past the cap of its route answers 413 \`body_too_large\`, and no parse runs. The cap is ${BODY_CAP_FLOOR} bytes, ${capList()}. A JSON body nested deeper than ${BODY_DEPTH_MAX} or with more than ${BODY_ITEMS_MAX} items outside its strings answers 400 \`invalid_body\`, and no parse runs. A form body of more than ${FORM_PAIRS_MAX} pairs gets the refusal of a bad form of its route, and no parse runs. The SCIM routes answer their own SCIM 413 past ${SCIM_BODY_MAX} bytes. A SCIM body nested deeper than ${BODY_DEPTH_MAX} or with more than ${SCIM_ITEMS_MAX} items answers SCIM 400 \`invalidSyntax\`, and no parse runs.`,
  `- The body reads of the routes with a cap above ${BODY_CAP_FLOOR} bytes hold at most ${LARGE_READ_BUDGET} bytes at once in one isolate. The reads of signed-in users hold at most ${LARGE_READ_USER_BUDGET} bytes of it, and every other read at most ${LARGE_READ_ANON_BUDGET} bytes. One IP holds at most ${LARGE_READ_SHARE} bytes, and so does the one client with no IP. A user may hold the cap of its read, with one large read at a time. A client is its IP before a session and its user after one. A read past that answers 503 \`body_busy\` with \`Retry-After: ${BODY_BUSY_RETRY_SECONDS}\`, and no parse runs. The SCIM routes answer their own SCIM 503.`,
  `- Such a read that gets no bytes for ${LARGE_READ_IDLE_MS / 1000} s answers 408 \`body_timeout\`. So does a read that runs past the time of its cap at ${LARGE_READ_MIN_RATE} bytes per second, at least ${LARGE_READ_DEADLINE_FLOOR_MS / 1000} s. For a signed-in user the rate is ${LARGE_READ_USER_MIN_RATE} bytes per second. No parse runs. The SCIM routes answer their own SCIM 408.`,
  "- With `hooks.request.before`, each route can answer 403 `hook_refused` with `message`, or 500 `hook_failed`.",
  "- An unhandled error answers 500 `internal` and writes one log line.",
  "- An `OPTIONS` preflight from a trusted origin answers 204 with the CORS headers. A preflight from another origin answers 403, except where a route states its own rule.",
  "- Every answer to a trusted origin carries the CORS headers with credentials.",
].join("\n");

/** The text of an operation that its schemas cannot state. */
const NOTES: Partial<Record<RouteKey, string>> = {
  "GET /oauth/authorize":
    "The query has two forms. The first form is the authorization request, with each key whose description says it is required unless `request_id` comes alone. With no session, the route holds the request and redirects to the sign-in step, `GET /oauth/sign-in`. With `prompt=none` and no session, it redirects to the client with `error=login_required`. After the sign-in, the browser comes back with the second form: `request_id` alone, which names the held request. With a session, the route answers the consent page, or redirects to the client with the code or the `error`.",
  "POST /oauth/authorize":
    "The consent form. `request_id` names the request that core holds; it works once. A `decision` other than `allow` is a deny.",
  "POST /oauth/token":
    "The token endpoint. A public client sends `client_id` and no credential: the code grant proves the client with PKCE (S256), through `code_verifier`. A confidential client sends its secret, as HTTP Basic (`client_secret_basic`) or as `client_secret` in the form (`client_secret_post`). One request has one method. A client with a secret may use either secret method; a public client sends no secret. A confidential client may omit PKCE only when it asks `openid` with a `nonce`. A POST from a foreign origin reaches the route. The route admits it when the origin is the origin of a redirect URI of the public client that the form names. The answer then carries `access-control-allow-origin` with no credentials. Its preflight names the client in `?client_id=`.",
  "POST /totp/challenge":
    "A wrong code redirects back to the second factor page with `error=<code>`. A failure of the sign-in redirects with `auth_error`.",
  "POST /password/reset":
    "A JSON caller gets each failure as JSON with the status of its code. A form post with a refused password redirects back to the reset page with `error=<code>`. Any other failure of a form post redirects with `auth_error`.",
};

/** The codes that a form post gets in `error=` on its own page (`routes/totp.ts`, `routes/password.ts`). */
const PAGE_CODES: Partial<Record<RouteKey, ReadonlySet<string>>> = {
  "POST /totp/challenge": new Set([CHALLENGE_PAGE_ERROR]),
  "POST /password/reset": new Set(RESET_PAGE_ERRORS),
};

/**
 * The key of a query that comes alone in a second form of the query. Each key
 * that the schema requires is then required in the first form only.
 */
const ALONE: Partial<Record<RouteKey, string>> = { "GET /oauth/authorize": "request_id" };

const MEDIA = { json: "application/json", form: "application/x-www-form-urlencoded" } as const;

/**
 * The OpenAPI 3.1 document of a deployment (plan 11g, spec 25). It has one
 * operation per entry of `ROUTES` whose feature is in `options.features`, and
 * whose key is in `options.routes` when that key is set. The
 * operations follow the order of `ROUTES`, grouped by path: a GET and a POST of
 * one path share one path item. The same input gives the same bytes. The
 * keys of `options` are the whole input: no config, so no secret, reaches the
 * document.
 */
export function openApiDocument(options: OpenApiOptions): OpenApiDoc {
  const components: Record<string, object> = {};
  const schemaOf = (schema: z.ZodType, io: "input" | "output"): object => {
    const json = z.toJSONSchema(schema, {
      target: "draft-2020-12",
      io,
      unrepresentable: "throw",
      // A shape that two routes share is a registry entry. Any other reuse stays inline:
      // zod names a reused def per conversion, and the names collide.
      reused: "inline",
      metadata: SHARED,
    }) as Record<string, unknown>;
    const { $schema: _dialect, $defs, ...root } = json;
    for (const [name, def] of Object.entries(($defs ?? {}) as Record<string, object>)) {
      const lifted = toComponents(def);
      const seen = components[name];
      if (seen !== undefined && JSON.stringify(seen) !== JSON.stringify(lifted))
        throw new Error(`authtempo: the shared shape ${name} has two forms`);
      components[name] = lifted;
    }
    return toComponents(root);
  };

  const paths: Record<string, Record<string, object>> = {};
  const used = new Set<string>();
  const agents = options.features.has("agents");
  for (const entry of ROUTES as readonly RouteEntry[]) {
    if (!options.features.has(entry.feature)) continue;
    const key = `${entry.method} ${entry.path}` as RouteKey;
    // A route that a sub-key turns off, as a route of a feature that is off (plan 14b, final
    // review 5 M2): the receipt read with `agents.receipts` false, the clear with `agents.taint`
    // false.
    if (options.routes !== undefined && !options.routes.has(key)) continue;
    const contract: RouteContract = ROUTE_CONTRACT[key];
    // Plan 14a Task 14: the feature `agents` owns the parts of the token exchange.
    const partOf = (schema: z.ZodType, io: "input" | "output"): object =>
      agentSchema(key, io, schemaOf(schema, io), agents);
    const security = securityOf(entry.auth);
    for (const requirement of security) for (const name of Object.keys(requirement)) used.add(name);
    const path = openApiPath(entry.path);
    const operationId = routeAnchor(entry.method, entry.path);
    const parameters = [
      ...pathParameters(entry.path),
      ...(contract.query
        ? queryParameters(partOf(contract.query.schema, "input"), ALONE[key])
        : []),
    ];
    const info = FEATURE_INFO[entry.feature];
    const note = NOTES[key];
    const operation: Record<string, unknown> = {
      tags: [entry.feature],
      summary: key,
      ...(note === undefined ? {} : { description: note }),
      operationId,
      externalDocs: { url: `${DOCS_ORIGIN}/docs/reference/routes/#${operationId}` },
      "x-authtempo-feature": entry.feature,
      "x-authtempo-default": info.default,
      ...(parameters.length > 0 ? { parameters } : {}),
    };
    if (contract.body) {
      const schema = partOf(contract.body.schema, "input");
      operation.requestBody = {
        required: contract.body.optional !== true,
        content: Object.fromEntries(contract.body.media.map((m) => [MEDIA[m], { schema }])),
      };
    }
    operation.responses = responsesOf(entry, contract, partOf, PAGE_CODES[key]);
    operation.security = security;
    paths[path] ??= {};
    const item = paths[path];
    if (item) item[entry.method.toLowerCase()] = operation;
  }

  const schemes = securitySchemes(options);
  return {
    openapi: OPENAPI_VERSION,
    info: { title: "authtempo API", version: options.version, description: RULES },
    servers: [
      options.serverUrl === undefined
        ? {
            url: "{origin}{basePath}",
            variables: {
              origin: { default: "https://api.example.com" },
              basePath: { default: options.basePath },
            },
          }
        : { url: `${options.serverUrl}${options.basePath}` },
    ],
    tags: ROUTE_FEATURES.filter((f) => options.features.has(f)).map((f) => ({
      name: f,
      description: `The routes of the feature \`${f}\`. Config: ${FEATURE_INFO[f].configKey}; default ${FEATURE_INFO[f].default}.`,
      "x-authtempo-feature": f,
      "x-authtempo-default": FEATURE_INFO[f].default,
    })),
    paths,
    components: {
      schemas: {
        ...ERROR_SCHEMAS,
        ...Object.fromEntries(
          Object.keys(components)
            .sort()
            .map((n) => [n, components[n]]),
        ),
      },
      securitySchemes: Object.fromEntries(
        SCHEME_NAMES.filter((n) => used.has(n)).map((n) => [n, schemes[n]]),
      ),
    },
  };
}

/** The document as JSON: a two-space indent and one newline at the end. */
export function openApiJson(doc: OpenApiDoc): string {
  return `${JSON.stringify(doc, null, 2)}\n`;
}

/** A copy of a schema with each `#/$defs/` reference moved to `#/components/schemas/`. */
function toComponents<T>(node: T): T {
  if (Array.isArray(node)) return node.map(toComponents) as T;
  if (node === null || typeof node !== "object") return node;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(node))
    out[k] =
      k === "$ref" && typeof v === "string" && v.startsWith("#/$defs/")
        ? `#/components/schemas/${v.slice("#/$defs/".length)}`
        : toComponents(v);
  return out as T;
}

/**
 * The keys of the authorize query that the schema leaves optional, though a
 * default config requires them: each names the config key that lifts the
 * need. The engine takes an absent `resource` only while
 * `oauth.defaultResource` is set (ruling 52 of plan 12e).
 */
const CONFIG_OPTIONAL: Readonly<Record<string, string>> = { resource: "oauth.defaultResource" };

/**
 * One `in: query` parameter per top-level property of a query schema, with
 * `required` from the schema. With an `alone` key, no key is required: the
 * description of each key says which form requires it.
 */
function queryParameters(schema: object, alone?: string): object[] {
  const { properties, required } = schema as {
    properties?: Record<string, object>;
    required?: string[];
  };
  if (properties === undefined) throw new Error("authtempo: a query schema is not an object");
  return Object.entries(properties).map(([name, property]) => {
    const needed = required?.includes(name) ?? false;
    if (alone === undefined) return { name, in: "query", required: needed, schema: property };
    const description =
      name === alone
        ? `The second form of the query: \`${alone}\` comes alone, with no other key.`
        : needed
          ? `Required unless \`${alone}\` comes alone.`
          : Object.hasOwn(CONFIG_OPTIONAL, name)
            ? `Required unless \`${alone}\` comes alone, or \`${CONFIG_OPTIONAL[name]}\` is set.`
            : undefined;
    return {
      name,
      in: "query",
      ...(description === undefined ? {} : { description }),
      required: false,
      schema: property,
    };
  });
}

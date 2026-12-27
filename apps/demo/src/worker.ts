import { CLIENT_IP_HEADER } from "./auth.js";
import { DEMO_LIMITS } from "./facts.js";
import { IsolateCount } from "./flood.js";
import { Gate } from "./gate.js";
import { PAGE_HEADERS } from "./html.js";
import { type Refusal, refusedPage } from "./pages/refused.js";
import { Sandbox } from "./sandbox.js";
import { isSandboxId, isUsableKey, networkKey, newSandboxId, visitorKey } from "./visitor-key.js";

export { Gate, Sandbox };

const COOKIE = "__Host-demo_sandbox";
/** The answer of /reset clears the sandbox cookie with these attributes. */
const CLEAR_COOKIE = `${COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0`;
/** The folders of the build that the assets binding serves (copy-assets.mjs writes them). */
const ASSET_PREFIXES = ["/assets/", "/fonts/"];
/**
 * Each candidate costs one exists() call. A browser sends one cookie of a
 * __Host- name per host, so two values cover a stale value before the live
 * one (ruling 32). With the gate admit and the create, one request then makes
 * at most four Durable Object calls (final review m7).
 */
const MAX_IDS = 2;

/** The id form, before the check of src/visitor-key.ts. A value of another form is no candidate. */
const ID_FORM = /^[0-9a-f]{32}$/;
/** Each request header that Cloudflare fills with the IP of the visitor (HTTP headers page). */
const IP_HEADERS = [
  "cf-connecting-ip",
  "cf-connecting-ipv6",
  "cf-pseudo-ipv4",
  "true-client-ip",
  "x-forwarded-for",
  "x-real-ip",
];

/**
 * The first limit, before any Durable Object call. It lives in the isolate on
 * purpose: a count in a Durable Object would cost the call that it saves.
 * At most 10,000 keys stay in memory.
 */
const FIRST = new IsolateCount(DEMO_LIMITS.requestsPerIpPerMinute, 10_000);

/**
 * Each value of the sandbox cookie that this Worker signed, in header order,
 * at most MAX_IDS. A browser sends one cookie of a __Host- name per host. A
 * request can still hold more, so each value is a candidate (ruling 32). The
 * slice comes before the check, so a long header costs at most MAX_IDS hashes.
 */
async function cookieIds(request: Request, env: Cloudflare.Env): Promise<string[]> {
  const values: string[] = [];
  for (const part of (request.headers.get("cookie") ?? "").split(";")) {
    const [name, ...rest] = part.trim().split("=");
    const value = rest.join("=");
    if (name === COOKIE && ID_FORM.test(value)) values.push(value);
  }
  const ids: string[] = [];
  for (const value of values.slice(0, MAX_IDS))
    if (await isSandboxId(env.DEMO_HASH_KEY, value)) ids.push(value);
  return ids;
}

/**
 * The request for the sandbox. The Worker deletes any incoming
 * x-demo-client-ip and sets it to the visitor key, which it makes from
 * cf-connecting-ip. Only Cloudflare sets that header, so a visitor cannot
 * choose the key that core's limits count. It also deletes each header of
 * IP_HEADERS, so no IP reaches the store of a sandbox (Task 9 review, Low 1).
 */
function forSandbox(request: Request, visitor: string): Request {
  const forwarded = new Request(request);
  forwarded.headers.delete(CLIENT_IP_HEADER);
  for (const name of IP_HEADERS) forwarded.headers.delete(name);
  forwarded.headers.set(CLIENT_IP_HEADER, visitor);
  return forwarded;
}

/**
 * The request with its body read into memory, or null when the body is
 * above bodyBytes. A content-length above the cap stops the request before
 * any read. A body with no content-length stops at byte bodyBytes + 1, so
 * the Worker never holds more than the cap and one chunk.
 */
async function capped(request: Request): Promise<Request | null> {
  const cap = DEMO_LIMITS.bodyBytes;
  if (Number(request.headers.get("content-length") ?? "0") > cap) return null;
  if (request.body === null) return request;
  const reader = request.body.getReader();
  const parts: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > cap) {
      await reader.cancel();
      return null;
    }
    parts.push(value);
  }
  const body = new Uint8Array(size);
  let at = 0;
  for (const part of parts) {
    body.set(part, at);
    at += part.byteLength;
  }
  return new Request(request, { body });
}

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

/**
 * A refusal of the Worker (final review Low 3 of plan 11b). A page view
 * (Accept with text/html) gets a page with the limit and the wait, so a
 * visitor reads no raw JSON. Each other request gets the JSON body. With a
 * wait, the answer names it in Retry-After (RFC 9110 10.2.3).
 */
function refuse(
  request: Request,
  status: number,
  body: Record<string, string>,
  refusal: Refusal,
  retryAt: number | null,
): Response {
  const now = Date.now();
  const view = (request.headers.get("accept") ?? "").includes("text/html");
  const res = view ? refusedPage(status, refusal, retryAt ?? now) : json(status, body);
  if (retryAt !== null)
    res.headers.set("retry-after", String(Math.max(1, Math.ceil((retryAt - now) / 1000))));
  return res;
}

/**
 * The page headers on one answer of the script. A header that the answer
 * already has stays, so a page of core keeps its own policy.
 */
function withPageHeaders(res: Response): Response {
  const out = new Response(res.body, res);
  for (const [name, value] of Object.entries(PAGE_HEADERS))
    if (!out.headers.has(name)) out.headers.set(name, value);
  return out;
}

/**
 * Start again: deletes each live sandbox that the cookie names, clears the
 * cookie, and goes to the home page. Two guards keep another site from a
 * reset (ruling 36). First, a post with Sec-Fetch-Site cross-site or
 * same-site gets 403. A browser sends that header also under no-referrer.
 * Second, the answer clears the cookie only when the request named one.
 * Chrome sends no Lax cookie on a cross-site post, but it stores a cookie
 * of the answer, so an unconditional clear resets the visitor.
 */
async function reset(request: Request, env: Cloudflare.Env, origin: string): Promise<Response> {
  if (request.method !== "POST") {
    // RFC 9110 15.5.6: a 405 answer names the methods of the resource in Allow.
    const refused = json(405, { error: "method_not_allowed" });
    refused.headers.set("allow", "POST");
    return refused;
  }
  const site = request.headers.get("sec-fetch-site");
  if (site === "cross-site" || site === "same-site")
    return refuse(request, 403, { error: "cross_site" }, "cross_site", null);
  const ids = await cookieIds(request, env);
  const home = { location: `${origin}/` };
  if (ids.length === 0) return new Response(null, { status: 303, headers: home });
  for (const id of ids) {
    const stub = env.SANDBOX.get(env.SANDBOX.idFromName(id));
    if (await stub.exists()) await stub.destroy();
  }
  return new Response(null, { status: 303, headers: { ...home, "set-cookie": CLEAR_COOKIE } });
}

/**
 * The count of all isolates in one Cloudflare location: the rate limit binding
 * FLOOD. It gets the visitor key and no IP. The platform calls this count
 * approximate, so it helps the owned limits and replaces none. When the
 * binding fails, the request passes, and FIRST and the gate still count.
 */
async function overFlood(env: Cloudflare.Env, visitor: string): Promise<boolean> {
  try {
    return !(await env.FLOOD.limit({ key: visitor })).success;
  } catch {
    return false;
  }
}

/**
 * Every answer of the script but the assets, for the visitor with the key
 * `visitor` in the IPv6 network with the key `network`.
 */
async function route(
  request: Request,
  env: Cloudflare.Env,
  visitor: string,
  network: string | null,
): Promise<Response> {
  const url = new URL(request.url);
  if (url.pathname === "/reset") return reset(request, env, url.origin);

  // The first value that names a live sandbox takes the request.
  for (const id of await cookieIds(request, env)) {
    const stub = env.SANDBOX.get(env.SANDBOX.idFromName(id));
    if (await stub.exists()) return stub.handle(forSandbox(request, visitor));
  }
  // Only GET admits. A link preview or a monitor sends HEAD, and each HEAD
  // would spend one sandbox of its address (final review Low 2). It gets 204
  // with no body: a link checker reads 409 as a broken link (re-review R7).
  if (request.method === "HEAD") return new Response(null, { status: 204 });
  // A form post never lands in a new sandbox by surprise.
  if (request.method !== "GET") return json(409, { error: "sandbox_reset" });

  const gate = env.GATE.get(env.GATE.idFromName("gate"));
  const admitted = await gate.admit(visitor, network, Date.now());
  if (!admitted.ok) {
    const body = { error: "demo_limit", limit: admitted.limit };
    return refuse(request, 429, body, admitted.limit, admitted.retryAt);
  }

  const fresh = await newSandboxId(env.DEMO_HASH_KEY);
  await env.SANDBOX.get(env.SANDBOX.idFromName(fresh)).create();
  return new Response(null, {
    status: 303,
    headers: {
      location: `${url.origin}${url.pathname}${url.search}`,
      "set-cookie": `${COOKIE}=${fresh}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${DEMO_LIMITS.sandboxLifeMs / 1000}`,
    },
  });
}

/**
 * The same path at DEMO_ORIGIN for a request over plain http, or null for a
 * request over https. The sandbox cookie is Secure, so a browser refuses it
 * over http. Without this step each http visit makes a sandbox, goes to the
 * same http page with no cookie, and makes the next one, until the address has
 * no sandbox left in the hour. The zone setting "Always Use HTTPS" can do the
 * same step, but the limit must hold when that setting changes. 308 keeps the
 * method.
 */
function toHttps(request: Request, env: Cloudflare.Env): Response | null {
  const url = new URL(request.url);
  if (url.protocol !== "http:") return null;
  const location = `${env.DEMO_ORIGIN}${url.pathname}${url.search}`;
  return new Response(null, { status: 308, headers: { location } });
}

export default {
  async fetch(request, env): Promise<Response> {
    // Before each count: this answer reads no store and makes no sandbox.
    const secure = toHttps(request, env);
    if (secure !== null) return withPageHeaders(secure);
    const { pathname } = new URL(request.url);
    // A file of the build. public/_headers sets the headers of these answers.
    if (ASSET_PREFIXES.some((p) => pathname.startsWith(p))) return env.ASSETS.fetch(request);
    // Without its secret the Worker can store no keyed hash, so it answers
    // nothing. wrangler.jsonc names the secret as required, so a deploy without
    // it stops first. This check holds when that setting changes.
    if (!isUsableKey(env.DEMO_HASH_KEY))
      return withPageHeaders(json(503, { error: "not_configured" }));
    // On Cloudflare the header is always set. A missing one means that
    // another path reached the script, so no IP can be counted.
    const ip = request.headers.get("cf-connecting-ip");
    if (ip === null || ip === "") return withPageHeaders(json(400, { error: "no_client_ip" }));
    const now = Date.now();
    const flood = (until: number): Response => {
      const limit = "requestsPerIpPerMinute";
      const body = { error: "demo_limit", limit };
      return withPageHeaders(refuse(request, 429, body, limit, until));
    };
    if (!FIRST.take(ip, now)) return flood(FIRST.until(ip, now));
    const visitor = await visitorKey(env.DEMO_HASH_KEY, ip);
    // The binding tells no end of its window, so the wait is one full minute.
    if (await overFlood(env, visitor)) return flood(now + 60_000);
    const bounded = await capped(request);
    if (bounded === null) return withPageHeaders(json(413, { error: "body_too_large" }));
    // The clear IP goes no further than this line.
    const network = await networkKey(env.DEMO_HASH_KEY, ip);
    return withPageHeaders(await route(bounded, env, visitor, network));
  },
} satisfies ExportedHandler<Cloudflare.Env>;

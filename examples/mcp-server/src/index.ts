import type { MailPort } from "@authtempo/core";
import { requireMcpAuth } from "@authtempo/verify/mcp";
import { type Env, MCP_SCOPE, makeAuth, mcpResource } from "./auth.js";
import { mcpHandler } from "./mcp.js";

export type { Env } from "./auth.js";

/** The hosts of a local run: the hostname of a URL, as the URL parser writes it. */
const LOCAL_HOSTS: ReadonlySet<string> = new Set(["localhost", "127.0.0.1", "[::1]"]);

/**
 * The line and the error text of a mail on a BASE_URL that is not local. It
 * holds no user data. Not an export: workerd reads each named export of the
 * main module as an entrypoint, and a string export stops its start.
 */
const NO_MAIL_LINE =
  "my-app: no mail transport: replace the body of send in mailFor of src/index.ts with a call to your mail provider (https://authtempo.com/docs/guides/mail-transport/)";

/**
 * The error of a mail with no transport. Core logs an unhandled error by its
 * class name only, never by its message, because a message can hold a token
 * (appErrorName of @authtempo/core). So the name says which port failed.
 */
class NoMailTransportError extends Error {
  constructor() {
    super(NO_MAIL_LINE);
    this.name = "NoMailTransportError";
  }
}

/**
 * Your mail transport. Core calls `send` once per mail: a magic link, an
 * email code, a reset link. Replace the body of `send` with a call to your
 * mail provider before a deploy.
 *
 * Until then, on a local run, `send` writes each mail as one console line, so
 * you can finish a sign-in with no mail provider. A sign-in link is a
 * credential: it must never reach a log outside local development. So a local
 * run needs two things. The host of BASE_URL, the origin that you configure
 * for the app, is local. And `servedLocally`: the host of the request URL is
 * local (createWorker reads it). Cloudflare sets the request URL from the host
 * that it routed, so a deployed Worker never has a local one, also when its
 * BASE_URL is local by mistake (ruling T12 of the tutorials plan). Neither test
 * reads NODE_ENV or a Host header: any caller can send `Host: localhost`. On
 * any other run, `send` writes a fixed line with no user data and throws, so
 * a deploy with no mail fails at once (the sign-in request answers 500) and
 * not in silence.
 */
export function mailFor(baseURL: string, servedLocally: boolean): MailPort {
  return {
    async send(message) {
      if (servedLocally && LOCAL_HOSTS.has(new URL(baseURL).hostname)) {
        const text = message.text.replace(/\s+/g, " ").trim();
        console.log(`my-app: LOCAL DEV MAIL, NOT FOR A DEPLOY: to ${message.to}: ${text}`);
        return;
      }
      console.error(NO_MAIL_LINE);
      throw new NoMailTransportError();
    },
  };
}

/** What the app takes from outside. The test passes a mail port that keeps the mails. */
export interface Deps {
  mail: MailPort;
}

/** The app: the auth routes, the OAuth metadata, and the MCP route. */
export function createApp(env: Env, deps: Deps) {
  const auth = makeAuth(env, deps.mail);
  // The source is core's auth in this same Worker: it reads the token with
  // no fetch, so the Worker never fetches its own host.
  const mcp = requireMcpAuth(auth, mcpHandler, {
    resource: mcpResource(env),
    scopes: [MCP_SCOPE],
  });
  return {
    auth,
    async fetch(request: Request): Promise<Response> {
      const { pathname } = new URL(request.url);
      // The metadata documents live at the origin root, where an MCP client looks.
      if (pathname.startsWith("/.well-known/")) return auth.wellKnown(request);
      if (pathname.startsWith("/auth/")) return auth.handle(request);
      if (pathname === "/mcp") return mcp(request);
      return new Response("not found", { status: 404 });
    },
  };
}

/**
 * The Worker: one app per isolate and request host kind. The bindings stay the
 * same for the life of the isolate. The mail port of an app cannot see the
 * request, so a request with a local host and one with another host get two.
 */
export function createWorker(mailOf: (env: Env, servedLocally: boolean) => MailPort) {
  const apps = new Map<boolean, ReturnType<typeof createApp>>();
  const appOf = (env: Env, servedLocally: boolean) => {
    const kept = apps.get(servedLocally);
    if (kept) return kept;
    const made = createApp(env, { mail: mailOf(env, servedLocally) });
    apps.set(servedLocally, made);
    return made;
  };
  return {
    fetch(request: Request, env: Env): Promise<Response> {
      // The platform sets the request URL, not the caller (ruling T12).
      return appOf(env, LOCAL_HOSTS.has(new URL(request.url).hostname)).fetch(request);
    },
    // The cron trigger of wrangler.jsonc runs this. It deletes the rows that no flow can use.
    // A cron run has no request and sends no mail: the app of a host that is not local.
    async scheduled(_controller: ScheduledController, env: Env, ctx: ExecutionContext) {
      ctx.waitUntil(appOf(env, false).auth.api.sweepExpired());
    },
  } satisfies ExportedHandler<Env>;
}

export default createWorker((env, servedLocally) => mailFor(env.BASE_URL, servedLocally));

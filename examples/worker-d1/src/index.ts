import { createD1Adapter, createD1Limiter } from "@authtempo/adapter-d1";
import {
  type Auth,
  type AuthConfig,
  createAuth,
  type HooksConfig,
  type MailPort,
} from "@authtempo/core";
import { workersLogsSink } from "@authtempo/observe/workers-logs";

/** The bindings and vars of wrangler.jsonc, and the secret of `wrangler secret put AUTH_SECRET`. */
export interface Env {
  DB: D1Database;
  BASE_URL: string;
  AUTH_SECRET: string;
}

/** The hosts of a local run: the hostname of a URL, as the URL parser writes it. */
const LOCAL_HOSTS: ReadonlySet<string> = new Set(["localhost", "127.0.0.1", "[::1]"]);

/**
 * The line and the error text of a mail on a BASE_URL that is not local. It
 * holds no user data. Not an export: workerd reads each named export of the
 * main module as an entrypoint, and a string export stops its start.
 */
const NO_MAIL_LINE =
  "my-app: no mail transport: replace the body of send in mailFor of src/index.ts with a call to your mail provider (step 5 of https://authtempo.com/docs/operations/deploy/)";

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
 * Until then, on a local BASE_URL, `send` writes each mail as one console line,
 * so you can finish a sign-in with no mail provider. A sign-in link is a
 * credential: it must never reach a log outside local development. So the
 * test is the host of BASE_URL, the origin that you configure for the app. It
 * is not NODE_ENV, and not the Host header of a request: any caller can send
 * `Host: localhost`. On any other BASE_URL, `send` writes a fixed line with no
 * user data and throws, so a deploy with no mail fails at once (the sign-in
 * request answers 500) and not in silence.
 */
export function mailFor(baseURL: string): MailPort {
  return {
    async send(message) {
      if (LOCAL_HOSTS.has(new URL(baseURL).hostname)) {
        const text = message.text.replace(/\s+/g, " ").trim();
        console.log(`my-app: local development mail, not for a deploy: to ${message.to}: ${text}`);
        return;
      }
      console.error(NO_MAIL_LINE);
      throw new NoMailTransportError();
    },
  };
}

/**
 * The Worker. The test passes a mail port that keeps the mails, and hooks of its own.
 * `mailPort` is a port, or a port for the env: the default export gives mailFor of
 * BASE_URL. `more` adds config keys for one env, after the keys below. The measure
 * entry (src/measure.ts) adds the password config and its own sink with it.
 */
export function createWorker(
  mailPort: MailPort | ((env: Env) => MailPort),
  hooks?: HooksConfig,
  more?: (env: Env) => Partial<AuthConfig>,
) {
  // One auth instance per isolate. The bindings stay the same for the life of the isolate.
  let auth: Auth | null = null;
  const getAuth = (env: Env): Auth =>
    (auth ??= createAuth({
      baseURL: env.BASE_URL,
      secret: env.AUTH_SECRET,
      trustedOrigins: [env.BASE_URL],
      storage: createD1Adapter(env.DB),
      // The owned limiter counts in D1, so every isolate shares one count.
      // The default limiter counts per isolate, and is for tests only.
      limiter: createD1Limiter(env.DB),
      mail: typeof mailPort === "function" ? mailPort(env) : mailPort,
      ...(hooks ? { hooks } : {}),
      // Each event of core goes to Workers Logs as one JSON object. wrangler.jsonc
      // turns the logs on. With a sink, core writes no console line of its own.
      // The sink scrubs the secret of the config from each field, as the last guard.
      observe: { sink: workersLogsSink({ secrets: [env.AUTH_SECRET] }) },
      ...(more ? more(env) : {}),
    }));

  return {
    async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
      const url = new URL(request.url);
      const a = getAuth(env);
      const viaHandle = url.pathname.startsWith("/auth/");
      try {
        // The events flush after the answer. Bound on purpose: an unbound
        // ctx.waitUntil throws Illegal invocation (Cloudflare Workers best
        // practices, read 2026-10-14).
        if (viaHandle) return await a.handle(request, { waitUntil: (p) => ctx.waitUntil(p) });
        if (url.pathname === "/me") {
          const s = await a.session(request);
          if (!s) return Response.json({ error: "unauthorized" }, { status: 401 });
          const res = Response.json({ email: s.user.email });
          // A sliding refresh moved the expiry: renew the cookie, or the browser drops it early.
          const renewed = a.sessionCookie(request, s);
          if (renewed) res.headers.append("set-cookie", renewed);
          return res;
        }
        return new Response("not found", { status: 404 });
      } finally {
        // handle flushes its own events. A call outside it, such as the session
        // read of /me, flushes here, or its events wait for the next handle call.
        if (!viaHandle) ctx.waitUntil(a.observe.flush());
      }
    },
    // The cron trigger of wrangler.jsonc runs this. It deletes the rows that no flow can use.
    async scheduled(
      _controller: ScheduledController,
      env: Env,
      ctx: ExecutionContext,
    ): Promise<void> {
      ctx.waitUntil(getAuth(env).api.sweepExpired());
    },
  } satisfies ExportedHandler<Env>;
}

export default createWorker((env) => mailFor(env.BASE_URL));

import { createPostgresAdapter, createPostgresLimiter } from "@authtempo/adapter-postgres";
import { type AuthConfig, createAuth, type HooksConfig, type MailPort } from "@authtempo/core";
import { workersLogsSink } from "@authtempo/observe/workers-logs";
import postgres from "postgres";

/** The bindings and vars of wrangler.jsonc, and the secret of `wrangler secret put AUTH_SECRET`. */
export interface Env {
  HYPERDRIVE: Hyperdrive;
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
 * Your mail transport. Core calls `send` once per mail. Replace the body of
 * `send` with a call to your mail provider before a deploy.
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

/**
 * The Worker. The test passes a mail port that keeps the mails, and hooks of its own.
 * `mailPort` is a port, or a port for the env and the request host: the default export
 * gives mailFor. `more` adds config keys for one env, after the keys below. The test
 * adds `phone` with it.
 */
export function createWorker(
  mailPort: MailPort | ((env: Env, servedLocally: boolean) => MailPort),
  hooks?: HooksConfig,
  more?: (env: Env) => Partial<AuthConfig>,
) {
  const mailOf = (env: Env, servedLocally: boolean) =>
    typeof mailPort === "function" ? mailPort(env, servedLocally) : mailPort;
  return {
    async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
      // One client per request, as the adapter README asks on Workers: one
      // connection, no prepared statements, and no type fetch through Hyperdrive.
      // Warning: with max 1, a before hook must not query this client. See the
      // one-connection rule in the docs.
      const sql = postgres(env.HYPERDRIVE.connectionString, {
        max: 1,
        prepare: false,
        fetch_types: false,
      });
      // createAuth sends no query, so the client needs no end when it throws.
      const auth = createAuth({
        baseURL: env.BASE_URL,
        secret: env.AUTH_SECRET,
        trustedOrigins: [env.BASE_URL],
        storage: createPostgresAdapter(sql),
        // The owned limiter counts in Postgres, so every isolate shares one count.
        limiter: createPostgresLimiter(sql),
        // The platform sets the request URL, not the caller (ruling T12).
        mail: mailOf(env, LOCAL_HOSTS.has(new URL(request.url).hostname)),
        ...(hooks ? { hooks } : {}),
        // Each event of core goes to Workers Logs as one JSON object. wrangler.jsonc
        // turns the logs on. With a sink, core writes no console line of its own.
        // The sink scrubs the secret of the config from each field, as the last guard.
        observe: { sink: workersLogsSink({ secrets: [env.AUTH_SECRET] }) },
        ...(more ? more(env) : {}),
      });
      // Some routes do work after the answer, such as the phone code SMS. That
      // work goes to waitUntil and still queries this client. So the client
      // ends only after each promise kept here settles. The call keeps
      // ctx.waitUntil bound: an unbound ctx.waitUntil throws Illegal invocation
      // (Cloudflare Workers best practices, read 2026-10-14).
      const kept: Promise<unknown>[] = [];
      const waitUntil = (p: Promise<unknown>) => {
        kept.push(p);
        ctx.waitUntil(p);
      };
      const url = new URL(request.url);
      const viaHandle = url.pathname.startsWith("/auth/");
      try {
        // The events flush after the answer.
        if (viaHandle) return await auth.handle(request, { waitUntil });
        if (url.pathname === "/me") {
          const s = await auth.session(request);
          if (!s) return Response.json({ error: "unauthorized" }, { status: 401 });
          const res = Response.json({ email: s.user.email });
          // A sliding refresh moved the expiry: renew the cookie, or the browser drops it early.
          const renewed = auth.sessionCookie(request, s);
          if (renewed) res.headers.append("set-cookie", renewed);
          return res;
        }
        return new Response("not found", { status: 404 });
      } finally {
        // handle flushes its own events. This Auth lives for one request, so an
        // event of a call outside handle, such as the session read of /me,
        // flushes here or never. The flush uses no connection.
        if (!viaHandle) ctx.waitUntil(auth.observe.flush());
        // An end at once refuses each query of the work after the answer. The
        // answer is still 200, but no SMS, no mail, and no row go out.
        ctx.waitUntil(Promise.allSettled(kept).then(() => sql.end({ timeout: 5 })));
      }
    },
    // The cron trigger of wrangler.jsonc runs this. It deletes the rows that no flow can use.
    async scheduled(
      _controller: ScheduledController,
      env: Env,
      ctx: ExecutionContext,
    ): Promise<void> {
      const sql = postgres(env.HYPERDRIVE.connectionString, {
        max: 1,
        prepare: false,
        fetch_types: false,
      });
      const auth = createAuth({
        baseURL: env.BASE_URL,
        secret: env.AUTH_SECRET,
        trustedOrigins: [env.BASE_URL],
        storage: createPostgresAdapter(sql),
        limiter: createPostgresLimiter(sql),
        // A cron run has no request and sends no mail.
        mail: mailOf(env, false),
        // The sweep flushes its own events before it answers.
        observe: { sink: workersLogsSink({ secrets: [env.AUTH_SECRET] }) },
      });
      ctx.waitUntil(auth.api.sweepExpired().finally(() => sql.end({ timeout: 5 })));
    },
  } satisfies ExportedHandler<Env>;
}

export default createWorker((env, servedLocally) => mailFor(env.BASE_URL, servedLocally));

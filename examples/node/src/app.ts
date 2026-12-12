import { createPostgresAdapter, createPostgresLimiter } from "@authtempo/adapter-postgres";
import { type Auth, createAuth, type MailPort } from "@authtempo/core";
import { readBearer } from "@authtempo/core/credentials";
import { createVerifier } from "@authtempo/verify";
import type { Sql } from "postgres";

export interface AppOptions {
  /** The origin where the server answers, such as https://api.example.com. */
  baseURL: string;
  /** At least 32 characters. Keep it in a secret store, never in the code. */
  secret: string;
  sql: Sql;
  mail: MailPort;
}

/**
 * The header that the server sets from the socket address. The server drops
 * a copy that the caller sent, so a caller cannot choose its own IP for the
 * per-IP limits.
 */
export const CLIENT_IP_HEADER = "x-tempo-client-ip";

/** The hosts of a local run: the hostname of a URL, as the URL parser writes it. */
const LOCAL_HOSTS: ReadonlySet<string> = new Set(["localhost", "127.0.0.1", "[::1]"]);

/** The line and the error text of a mail on a BASE_URL that is not local. It holds no user data. */
export const NO_MAIL_LINE =
  "my-app: no mail transport: replace the body of send in mailFor of src/app.ts with a call to your mail provider (https://authtempo.com/docs/guides/mail-transport/)";

/** The listen addresses that only this machine can reach: the loopback addresses. */
const LOOPBACK_BINDS: ReadonlySet<string> = new Set(["127.0.0.1", "::1", "localhost"]);

/**
 * True when the server listens on a loopback address only, as the scaffold
 * does (HOST, default 127.0.0.1). A bind of 0.0.0.0, ::, or a public address
 * is no local run. A proxy on this machine can still reach a loopback bind:
 * the README says that this server must never run where others can reach it.
 */
export function listensLocally(host: string): boolean {
  return LOOPBACK_BINDS.has(host);
}

/** True when the host of an origin is local: localhost, 127.0.0.1, or [::1]. */
export function isLocalOrigin(origin: string): boolean {
  return LOCAL_HOSTS.has(new URL(origin).hostname);
}

/**
 * The error of a mail with no transport. Core logs an unhandled error by its
 * class name only, never by its message, because a message can hold a token
 * (appErrorName of @authtempo/core). So the name says which port failed.
 */
export class NoMailTransportError extends Error {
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
 * for the app, is local. And `servedLocally`: the server listens on a loopback
 * address only (listensLocally). The request URL of this server comes from
 * BASE_URL, and no platform sets a host here, so the listen address is the
 * second sign (ruling T12 of the tutorials plan). Neither test reads NODE_ENV
 * or a Host header: any caller can send `Host: localhost`. On any other run,
 * `send` writes a fixed line with no user data and throws, so a deploy with no
 * mail fails at once (the sign-in request answers 500) and not in silence.
 */
export function mailFor(baseURL: string, servedLocally: boolean): MailPort {
  return {
    async send(message) {
      if (servedLocally && isLocalOrigin(baseURL)) {
        const text = message.text.replace(/\s+/g, " ").trim();
        console.log(`my-app: LOCAL DEV MAIL, NOT FOR A DEPLOY: to ${message.to}: ${text}`);
        return;
      }
      console.error(NO_MAIL_LINE);
      throw new NoMailTransportError();
    },
  };
}

/** A server of each runtime: Node's http module, or Bun.serve. */
export type Serve = (
  handler: (request: Request) => Promise<Response>,
  options: { port: number; hostname: string; origin: string },
) => Promise<{ close(): Promise<void> }>;

export function createApp(options: AppOptions): {
  auth: Auth;
  fetch(request: Request): Promise<Response>;
} {
  const auth = createAuth({
    baseURL: options.baseURL,
    secret: options.secret,
    trustedOrigins: [options.baseURL],
    storage: createPostgresAdapter(options.sql),
    // The owned limiter counts in Postgres, so every process shares one count.
    limiter: createPostgresLimiter(options.sql),
    mail: options.mail,
    // The default reads cf-connecting-ip, which only Cloudflare sets. Off
    // Workers any caller can send it, so read the header the server sets.
    clientIp: (request) => request.headers.get(CLIENT_IP_HEADER),
  });
  // A route that a server which is not the auth app would serve (plan 11d). Here the
  // auth app is this process, so the verifier reads the key set and the live check
  // through the handler; another server passes no fetch and reads them over HTTP.
  const verifier = createVerifier({
    issuer: `${options.baseURL}/auth`,
    audience: options.baseURL,
    // A sign-out ends access at once: one live check per request.
    checkSessionEnd: true,
    fetch: (input, init) => auth.handle(new Request(input, init)),
  });
  return {
    auth,
    async fetch(request) {
      const url = new URL(request.url);
      if (url.pathname.startsWith("/auth/")) return auth.handle(request);
      if (url.pathname === "/me") {
        const s = await auth.session(request);
        if (!s) return Response.json({ error: "unauthorized" }, { status: 401 });
        const res = Response.json({ email: s.user.email });
        // A sliding refresh moved the expiry: renew the cookie, or the browser drops it early.
        const renewed = auth.sessionCookie(request, s);
        if (renewed) res.headers.append("set-cookie", renewed);
        return res;
      }
      if (url.pathname === "/files") {
        const r = await verifier.verifyRequest(request);
        // The auth app limited the live checks: 429. It did not answer: try again later, not "sign in again".
        if (!r.ok)
          return Response.json(
            { error: r.code },
            { status: r.code === "rate_limited" ? 429 : 503 },
          );
        // A refused bearer gets error="invalid_token" (RFC 6750 section 3.1). No bearer,
        // and a Basic header is none, gets the plain challenge. The verifier reads the
        // bearer only, never a cookie, so a cookie does not change this answer.
        if (r.value?.kind !== "session-jwt")
          return verifier.unauthorized({ invalidToken: readBearer(request) !== null });
        return Response.json({ owner: r.value.email });
      }
      return new Response("not found", { status: 404 });
    },
  };
}

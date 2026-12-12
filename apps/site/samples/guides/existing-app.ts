import { createPostgresAdapter, createPostgresLimiter } from "@authtempo/adapter-postgres";
import { type Auth, createAuth, type MailPort } from "@authtempo/core";
import postgres, { type Sql } from "postgres";

/**
 * The header that your server sets from the socket address. The server drops
 * a copy that the caller sent, so a caller cannot choose its own IP for the
 * per-IP limits.
 */
export const CLIENT_IP_HEADER = "x-tempo-client-ip";

export interface AuthSettings {
  /** The origin of the app, with no path, such as http://localhost:3000. */
  baseURL: string;
  /** The value of AUTH_SECRET. Keep it in a file that git ignores, never in the code. */
  secret: string;
  /** The origin of each browser page that posts to the auth routes. */
  trustedOrigins: string[];
  /** The Postgres client of the app. */
  sql: Sql;
  /** The mail port: appMail over the mail code of the app, or noMailYet. */
  mail: MailPort;
}

/** The one function of the app that calls createAuth. */
export function appAuth(settings: AuthSettings): Auth {
  return createAuth({
    baseURL: settings.baseURL,
    secret: settings.secret,
    trustedOrigins: settings.trustedOrigins,
    storage: createPostgresAdapter(settings.sql),
    // The owned limiter counts in Postgres, so each process shares one count.
    limiter: createPostgresLimiter(settings.sql),
    mail: settings.mail,
    // The default reads cf-connecting-ip, which only Cloudflare sets. Off
    // Workers a caller can send it, so read the header that your server sets.
    clientIp: (request) => request.headers.get(CLIENT_IP_HEADER),
  });
}

/**
 * The auth of the app from its env file: AUTH_SECRET and DATABASE_URL. Call it
 * with process.env. Node reads .env when you start it with `node --env-file=.env`.
 */
export function authFromEnv(
  env: { AUTH_SECRET?: string | undefined; DATABASE_URL?: string | undefined },
  options: { baseURL: string; trustedOrigins: string[]; mail: MailPort },
): { auth: Auth; sql: Sql } {
  const { AUTH_SECRET, DATABASE_URL } = env;
  if (!AUTH_SECRET) throw new Error("set AUTH_SECRET in the env file");
  if (!DATABASE_URL) throw new Error("set DATABASE_URL in the env file");
  const sql = postgres(DATABASE_URL);
  return { auth: appAuth({ ...options, secret: AUTH_SECRET, sql }), sql };
}

/** A mail port over the mail code of the app. Core calls send once for each mail. */
export function appMail(
  send: (to: string, subject: string, text: string, html?: string) => Promise<void>,
): MailPort {
  return { send: (m) => send(m.to, m.subject, m.text, m.html) };
}

/**
 * The mail port of an app with no mail code yet. A sign-in request answers
 * 500 until you replace it with appMail.
 */
export const noMailYet: MailPort = {
  async send() {
    throw new Error("no mail transport: give appAuth the mail code of the app");
  },
};

/** The protected route GET /me: the address of the signed-in person, or 401. */
export async function me(auth: Auth, request: Request): Promise<Response> {
  const session = await auth.session(request);
  if (!session) return Response.json({ error: "unauthorized" }, { status: 401 });
  const res = Response.json({ email: session.user.email });
  // A sliding refresh moved the expiry: send the renewed cookie, or the browser drops it early.
  const renewed = auth.sessionCookie(request, session);
  if (renewed) res.headers.append("set-cookie", renewed);
  return res;
}

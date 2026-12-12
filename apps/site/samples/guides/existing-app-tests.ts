import { randomBytes } from "node:crypto";
import { applyPostgresMigrations } from "@authtempo/adapter-postgres";
import postgres, { type Sql } from "postgres";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { appAuth, appMail, authFromEnv, me, noMailYet } from "./existing-app.ts";

/** The local URL of the app. */
const BASE = "http://localhost:3000";

/** A new secret for each run, as `authtempo secret` makes one: 32 random bytes. */
const secret = () => randomBytes(32).toString("base64url");

/**
 * The tests of the auth module. Call it from one test file of the app, with the
 * URL of a test database on this machine. Never give it the database of
 * production. The tests run in a new schema, and delete it at the end.
 */
export function authModuleTests(databaseUrl: string | undefined): void {
  describe("the auth module of the app", () => {
    const schema = `test_${randomBytes(6).toString("hex")}`;
    let sql: Sql;

    beforeAll(async () => {
      if (!databaseUrl) throw new Error("authModuleTests needs the URL of a test database");
      const admin = postgres(databaseUrl, { max: 1, onnotice: () => {} });
      try {
        await admin.unsafe(`CREATE SCHEMA ${schema}`);
      } finally {
        await admin.end();
      }
      sql = postgres(databaseUrl, { onnotice: () => {}, connection: { search_path: schema } });
      // The migrations of `authtempo migrate --target postgres`. They wait on one
      // advisory lock, which another test of the database can hold.
      await applyPostgresMigrations(sql);
    }, 60_000);

    afterAll(async () => {
      await sql?.unsafe(`DROP SCHEMA IF EXISTS ${schema} CASCADE`);
      await sql?.end();
    });

    it("signs a person in, and the protected route answers the address", async () => {
      // A mail port that keeps each mail, in place of the mail code of the app.
      const kept: { to: string; subject: string; text: string }[] = [];
      const auth = appAuth({
        baseURL: BASE,
        secret: secret(),
        trustedOrigins: [BASE],
        sql,
        mail: appMail(async (to, subject, text) => {
          kept.push({ to, subject, text });
        }),
      });

      const ask = await auth.handle(
        new Request(`${BASE}/auth/magic-link/request`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ email: "ada@example.com" }),
        }),
      );
      expect(ask.status).toBe(200);
      expect(kept.map((m) => m.to)).toEqual(["ada@example.com"]);

      // The person opens the link. The test posts its token, as the confirm page does.
      const link = new URL(/https?:\/\/\S+/.exec(kept[0]?.text ?? "")?.[0] ?? "");
      const verify = await auth.handle(
        new Request(`${BASE}/auth/magic-link/verify`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ token: link.searchParams.get("token") }),
        }),
      );
      expect(verify.status).toBe(200);
      const cookie =
        verify.headers
          .getSetCookie()
          .find((c) => c.startsWith("__Host-tempo_session="))
          ?.split(";")[0] ?? "";
      expect(cookie).not.toBe("");

      const session = await auth.handle(
        new Request(`${BASE}/auth/session`, { headers: { cookie } }),
      );
      expect(((await session.json()) as { user: { email: string } }).user.email).toBe(
        "ada@example.com",
      );
      const route = await me(auth, new Request(`${BASE}/me`, { headers: { cookie } }));
      expect(route.status).toBe(200);
      expect(await route.json()).toEqual({ email: "ada@example.com" });
    });

    it("refuses a request with no session", async () => {
      const auth = appAuth({
        baseURL: BASE,
        secret: secret(),
        trustedOrigins: [BASE],
        sql,
        mail: noMailYet,
      });
      const route = await me(auth, new Request(`${BASE}/me`));
      expect(route.status).toBe(401);
      expect(await route.json()).toEqual({ error: "unauthorized" });
    });

    it("answers 500 to a sign-in request while the mail port throws", async () => {
      const auth = appAuth({
        baseURL: BASE,
        secret: secret(),
        trustedOrigins: [BASE],
        sql,
        mail: noMailYet,
      });
      const ask = await auth.handle(
        new Request(`${BASE}/auth/magic-link/request`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ email: "bob@example.com" }),
        }),
      );
      expect(ask.status).toBe(500);
    });

    it("reads AUTH_SECRET and DATABASE_URL from the env file, and refuses a missing one", async () => {
      const options = { baseURL: BASE, trustedOrigins: [BASE], mail: noMailYet };
      expect(() => authFromEnv({ DATABASE_URL: databaseUrl }, options)).toThrow(
        "set AUTH_SECRET in the env file",
      );
      expect(() => authFromEnv({ AUTH_SECRET: secret() }, options)).toThrow(
        "set DATABASE_URL in the env file",
      );
      const app = authFromEnv({ AUTH_SECRET: secret(), DATABASE_URL: databaseUrl }, options);
      try {
        // The route of core answers 401 with no session: the client reached the database.
        const res = await app.auth.handle(new Request(`${BASE}/auth/session`));
        expect(res.status).toBe(401);
        expect(await app.sql`SELECT 1 AS one`).toEqual([{ one: 1 }]);
      } finally {
        await app.sql.end();
      }
    });
  });
}

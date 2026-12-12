import { randomBytes } from "node:crypto";
import type { Sql } from "postgres";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { freshPostgres } from "../support/postgres.ts";
import { appAuth, appMail, me, noMailYet } from "./existing-app.ts";

/** The local URL of the app. */
const BASE = "http://localhost:3000";

let sql: Sql;
let drop: () => Promise<void> = async () => {};

beforeAll(async () => {
  // A test database with the migrations of `authtempo migrate --target postgres`.
  ({ sql, drop } = await freshPostgres());
  // The migrations run under one advisory lock, which another test of the
  // database can hold. 60 s gives a loaded machine room.
}, 60_000);

afterAll(() => drop());

/** A new secret for each run, as `authtempo secret` makes one: 32 random bytes. */
const secret = () => randomBytes(32).toString("base64url");

describe("add authtempo to an existing app", () => {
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

    const session = await auth.handle(new Request(`${BASE}/auth/session`, { headers: { cookie } }));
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
});

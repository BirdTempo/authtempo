import { applyPostgresMigrations } from "@authtempo/adapter-postgres";
import { createPbkdf2PasswordHash, type MailMessage } from "@authtempo/core";
import { createRecordingSms } from "@authtempo/core/testing";
import postgres from "postgres";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import * as entry from "../src/index";
import worker, { createWorker, type Env, mailFor } from "../src/index";

/** The fixed line of mailFor on a BASE_URL that is not local: no user data, the action, and the docs URL. */
const NO_MAIL_LINE =
  "my-app: no mail transport: replace the body of send in mailFor of src/index.ts with a call to your mail provider (https://authtempo.com/docs/guides/mail-transport/)";
/** The start of the console line of a mail on a local run (LOCAL_MAIL_LINE of the CLI). */
const LOCAL_MAIL = "my-app: LOCAL DEV MAIL, NOT FOR A DEPLOY:";

it("exports a function or a handler object only, as workerd needs of the main module", () => {
  // workerd reads each named export of the main module as an entrypoint: a string
  // export stops the start with "Incorrect type for map entry" (wrangler 4.148.0).
  for (const [name, value] of Object.entries(entry))
    expect(typeof value === "function" || (typeof value === "object" && value !== null), name).toBe(
      true,
    );
});

// The tsconfig has workers-types only, so type the one Node global this file reads.
const processEnv = (
  globalThis as unknown as { process: { env: Record<string, string | undefined> } }
).process.env;

/** The address of a Postgres where the test may make a database. */
function serverUrl(name: string): string {
  const url = processEnv[name];
  if (url === undefined || url === "")
    throw new Error(
      `${name} is not set. Set it to the URL of a local Postgres where the test may make a database: the docker run step of README.md starts one.`,
    );
  return url;
}
const ADMIN_URL = serverUrl("TEMPO_AUTH_PG_URL");
const DB = `ex_${crypto.randomUUID().replaceAll("-", "")}`;
const DB_URL = ADMIN_URL.replace(/\/[^/]+$/, `/${DB}`);
const BASE = "https://example.test";

const env: Env = {
  HYPERDRIVE: { connectionString: DB_URL } as unknown as Hyperdrive,
  BASE_URL: BASE,
  AUTH_SECRET: "0123456789abcdef0123456789abcdef",
};
const pending: Promise<unknown>[] = [];
const ctx = {
  waitUntil(p: Promise<unknown>) {
    pending.push(p);
  },
  passThroughOnException() {},
} as unknown as ExecutionContext;

beforeAll(async () => {
  const admin = postgres(ADMIN_URL, { max: 1, onnotice: () => {} });
  try {
    await admin.unsafe(`CREATE DATABASE ${DB}`);
  } catch (e) {
    // A refused connection arrives as an AggregateError with an empty message,
    // so name the error code when there is one.
    const why = (e as { code?: string }).code ?? (e as Error).message;
    throw new Error(
      `this test needs Postgres at ${new URL(ADMIN_URL).host}: ${why}. Start it, or give the URL of a Postgres that answers.`,
    );
  } finally {
    await admin.end({ timeout: 5 });
  }
  const sql = postgres(DB_URL, { max: 1, onnotice: () => {} });
  await applyPostgresMigrations(sql);
  await sql.end({ timeout: 5 });
});

// The drop is slow while other suites create, write, and drop databases on
// the same Postgres. Measured on 2026-10-20, it took 0.03 to 0.8 s alone.
// While core, compat, and the adapters ran their tests, it took 8.3, 15.4,
// and 28.6 s (one-minute load 13 to 28). The default hook limit of 10 s
// failed the unfiltered runs, so the drop gets 60 s, about twice the worst.
afterAll(async () => {
  await Promise.all(pending);
  const admin = postgres(ADMIN_URL, { max: 1, onnotice: () => {} });
  await admin.unsafe(`DROP DATABASE IF EXISTS ${DB} WITH (FORCE)`);
  await admin.end({ timeout: 5 });
}, 60_000);

const json = (path: string, body: unknown) =>
  new Request(`${BASE}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });

it("signs a person in by magic link on Postgres and reads /me with the session cookie", async () => {
  const sent: MailMessage[] = [];
  const app = createWorker({
    async send(m) {
      sent.push(m);
    },
  });
  const ask = await app.fetch(
    json("/auth/magic-link/request", { email: "ada@example.com" }),
    env,
    ctx,
  );
  expect(await ask.json()).toEqual({ sent: true });
  const link = /https:\/\/\S+/.exec(sent.at(-1)?.text ?? "")?.[0] ?? "";
  const token = new URL(link).searchParams.get("token") ?? "";

  const verify = await app.fetch(json("/auth/magic-link/verify", { token }), env, ctx);
  expect(verify.status).toBe(200);
  const cookie = (verify.headers.get("set-cookie") ?? "").split(";")[0] ?? "";

  const me = await app.fetch(new Request(`${BASE}/me`, { headers: { cookie } }), env, ctx);
  expect(await me.json()).toEqual({ email: "ada@example.com" });
});

/** The console lines of one call, by stream. Each argument of console.log or console.error, joined. */
async function consoleOf<T>(run: () => Promise<T>) {
  const log = vi.spyOn(console, "log").mockImplementation(() => {});
  const error = vi.spyOn(console, "error").mockImplementation(() => {});
  try {
    const result = await run();
    const lines = (spy: typeof log) => spy.mock.calls.map((c) => c.map(String).join(" "));
    return { result, logged: lines(log), errors: lines(error) };
  } finally {
    log.mockRestore();
    error.mockRestore();
  }
}

// Ruling T11 of the tutorials plan: mail.send of the scaffold. A sign-in link is a
// credential, so it goes to the console only on a local run. Ruling T12: on Workers a
// local run needs a local BASE_URL AND a request URL with a local host. Cloudflare
// sets the request URL from the host that it routed, so a deployed Worker never has one.
describe("the mail transport of the scaffold", () => {
  const LOCAL = "http://localhost:8787";
  /** The host of a deployed Worker: Cloudflare puts it in the request URL. */
  const DEPLOYED = "https://my-app.example.workers.dev";
  // An address of each request: the Postgres limiter counts the requests of each address
  // for the whole file, and the other rows of this file sign ada@example.com in.
  let rows = 0;
  const request = (origin: string, headers: Record<string, string> = {}) =>
    new Request(`${origin}/auth/magic-link/request`, {
      method: "POST",
      headers: { "content-type": "application/json", ...headers },
      body: JSON.stringify({ email: `row${++rows}@example.com` }),
    });
  /** The default form of the Worker. */
  const app = () => createWorker((e, servedLocally) => mailFor(e.BASE_URL, servedLocally));
  /** No line holds a link of the verify route or an address of a request. */
  const noLink = (lines: string[]) =>
    expect(lines.join("\n")).not.toMatch(/magic-link\/verify|row\d+@example\.com/);

  it("writes the link to one loud console line when BASE_URL and the request URL are local", async () => {
    const { result, logged, errors } = await consoleOf(() =>
      app().fetch(request(LOCAL), { ...env, BASE_URL: LOCAL }, ctx),
    );
    expect(result.status).toBe(200);
    expect(errors).toEqual([]);
    const line = logged.find((l) => l.startsWith(LOCAL_MAIL));
    expect(line).toMatch(
      /^my-app: LOCAL DEV MAIL, NOT FOR A DEPLOY: to row\d+@example\.com: .*http:\/\/localhost:8787\/auth\/magic-link\/verify\?token=ml_\S+/,
    );
  });

  it("T12: logs no link and answers 500 when BASE_URL is local and the request URL is not", async () => {
    const { result, logged, errors } = await consoleOf(() =>
      app().fetch(request(DEPLOYED), { ...env, BASE_URL: LOCAL }, ctx),
    );
    expect(result.status).toBe(500);
    noLink([...logged, ...errors]);
    expect(errors).toContain(NO_MAIL_LINE);
  });

  it("T12: a forged Host header of localhost on a request URL that is not local changes nothing", async () => {
    const { result, logged, errors } = await consoleOf(() =>
      app().fetch(request(DEPLOYED, { host: "localhost:8787" }), { ...env, BASE_URL: LOCAL }, ctx),
    );
    expect(result.status).toBe(500);
    noLink([...logged, ...errors]);
    expect(errors).toContain(NO_MAIL_LINE);
  });

  it("throws on any other BASE_URL with the docs URL, and logs a fixed line with no link", async () => {
    const { result, logged, errors } = await consoleOf(() => worker.fetch(request(BASE), env, ctx));
    expect(result.status).toBe(500);
    noLink([...logged, ...errors]);
    expect(errors).toContain(NO_MAIL_LINE);
    expect(NO_MAIL_LINE).toContain("https://authtempo.com/docs/guides/mail-transport/");
    const thrown = await mailFor(BASE, true)
      .send({
        to: "ada@example.com",
        subject: "s",
        text: `${BASE}/auth/magic-link/verify?token=ml_x`,
      })
      .catch((e: unknown) => e);
    // Core logs an unhandled error by its class name only: this name says which port failed.
    expect((thrown as Error).name).toBe("NoMailTransportError");
  });

  it("logs no link for a request whose Host is localhost when BASE_URL is not local", async () => {
    const { result, logged, errors } = await consoleOf(() =>
      worker.fetch(request(LOCAL, { host: "localhost:8787" }), env, ctx),
    );
    expect(env.BASE_URL).toBe(BASE);
    expect(result.status).toBe(500);
    noLink([...logged, ...errors]);
    expect(errors).toContain(NO_MAIL_LINE);
  });
});

// The phone code request and the code-mode sign-up do their store work and
// their send after the answer (ruling 23 of plan 12i). That work queries the
// per-request client, so the Worker must end the client after it, not at once.
it("sends the phone code and the sign-up code after the answer on the per-request client", async () => {
  const sms = createRecordingSms();
  const sent: MailMessage[] = [];
  const app = createWorker(
    {
      async send(m) {
        sent.push(m);
      },
    },
    undefined,
    () => ({
      password: { hash: createPbkdf2PasswordHash({ iterations: 1000 }), verifyBy: "code" },
      phone: { sms, regions: ["+1"], signUp: true },
    }),
  );

  const phone = await app.fetch(json("/auth/phone/request", { phone: "+14155550100" }), env, ctx);
  expect(phone.status).toBe(200);
  const signUp = await app.fetch(
    json("/auth/password/sign-up", {
      email: "grace@example.com",
      password: "correct horse battery",
    }),
    env,
    ctx,
  );
  expect(signUp.status).toBe(200);
  await Promise.all(pending);

  expect(sms.sent).toHaveLength(1);
  expect(sent.map((m) => m.to)).toEqual(["grace@example.com"]);
  const sql = postgres(DB_URL, { max: 1, onnotice: () => {} });
  try {
    const users = await sql<
      { n: number }[]
    >`SELECT count(*)::int AS n FROM ta_user WHERE email = 'grace@example.com'`;
    expect(users[0]?.n).toBe(1);
    const codes = await sql<
      { purpose: string }[]
    >`SELECT purpose FROM ta_verification WHERE purpose IN ('phone-otp', 'password-verify-otp') ORDER BY purpose`;
    expect(codes.map((c) => c.purpose)).toEqual(["password-verify-otp", "phone-otp"]);
  } finally {
    await sql.end({ timeout: 5 });
  }
});

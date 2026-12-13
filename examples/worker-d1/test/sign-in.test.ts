import { createExecutionContext, env } from "cloudflare:test";
import type { MailMessage } from "@authtempo/core";
import { describe, expect, it, vi } from "vitest";
import * as entry from "../src/index";
import worker, { createWorker, mailFor } from "../src/index";

const BASE = "https://example.test";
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
const json = (path: string, body: unknown) =>
  new Request(`${BASE}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });

it("signs a person in by magic link on D1 and reads /me with the session cookie", async () => {
  const sent: MailMessage[] = [];
  const app = createWorker({
    async send(m) {
      sent.push(m);
    },
  });

  const ask = await app.fetch(
    json("/auth/magic-link/request", { email: "ada@example.com" }),
    env,
    createExecutionContext(),
  );
  expect(await ask.json()).toEqual({ sent: true });
  const link = /https:\/\/\S+/.exec(sent.at(-1)?.text ?? "")?.[0] ?? "";
  const token = new URL(link).searchParams.get("token") ?? "";

  const verify = await app.fetch(
    json("/auth/magic-link/verify", { token }),
    env,
    createExecutionContext(),
  );
  expect(verify.status).toBe(200);
  const cookie = (verify.headers.get("set-cookie") ?? "").split(";")[0] ?? "";
  expect(cookie.startsWith("__Host-tempo_session=ts_")).toBe(true);

  const me = await app.fetch(
    new Request(`${BASE}/me`, { headers: { cookie } }),
    env,
    createExecutionContext(),
  );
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
  const ask = (origin: string, email: string, headers: Record<string, string> = {}) =>
    new Request(`${origin}/auth/magic-link/request`, {
      method: "POST",
      headers: { "content-type": "application/json", ...headers },
      body: JSON.stringify({ email }),
    });
  /** A new Worker of the default form, so no auth of another test is in its cache. */
  const app = () => createWorker((e, servedLocally) => mailFor(e.BASE_URL, servedLocally));
  /** No line holds a link of the verify route or the address of the request. */
  const noLink = (lines: string[], email: string) =>
    expect(lines.join("\n")).not.toMatch(new RegExp(`magic-link/verify|${email}`));

  it("writes the link to one loud console line when BASE_URL and the request URL are local", async () => {
    const { result, logged, errors } = await consoleOf(() =>
      app().fetch(
        ask(LOCAL, "local@example.com"),
        { ...env, BASE_URL: LOCAL },
        createExecutionContext(),
      ),
    );
    expect(result.status).toBe(200);
    expect(errors).toEqual([]);
    const line = logged.find((l) => l.startsWith(LOCAL_MAIL));
    expect(line).toMatch(
      /^my-app: LOCAL DEV MAIL, NOT FOR A DEPLOY: to local@example\.com: .*http:\/\/localhost:8787\/auth\/magic-link\/verify\?token=ml_\S+/,
    );
    expect(line).not.toContain("\n");
  });

  it("throws on any other BASE_URL with the docs URL, and logs a fixed line with no link", async () => {
    const { result, logged, errors } = await consoleOf(() =>
      worker.fetch(ask(BASE, "deploy@example.com"), env, createExecutionContext()),
    );
    expect(result.status).toBe(500);
    noLink([...logged, ...errors], "deploy@example.com");
    expect(errors).toContain(NO_MAIL_LINE);
    expect(NO_MAIL_LINE).toContain("https://authtempo.com/docs/guides/mail-transport/");
    const thrown = await mailFor(BASE, true)
      .send({
        to: "ada@example.com",
        subject: "s",
        text: `${BASE}/auth/magic-link/verify?token=ml_x`,
      })
      .catch((e: unknown) => e);
    expect(thrown).toBeInstanceOf(Error);
    // Core logs an unhandled error by its class name only: this name says which port failed.
    expect((thrown as Error).name).toBe("NoMailTransportError");
    expect((thrown as Error).message).toBe(NO_MAIL_LINE);
  });

  it("logs no link for a request whose Host is localhost when BASE_URL is not local", async () => {
    const { result, logged, errors } = await consoleOf(() =>
      worker.fetch(
        ask(LOCAL, "host@example.com", { host: "localhost:8787" }),
        env,
        createExecutionContext(),
      ),
    );
    expect(env.BASE_URL).toBe(BASE);
    expect(result.status).toBe(500);
    noLink([...logged, ...errors], "host@example.com");
    expect(errors).toContain(NO_MAIL_LINE);
  });

  it("T12: logs no link and answers 500 when BASE_URL is local and the request URL is not", async () => {
    // A deployed Worker whose BASE_URL is local by mistake (vars, a dashboard variable, --var).
    const { result, logged, errors } = await consoleOf(() =>
      app().fetch(
        ask(DEPLOYED, "deployed@example.com"),
        { ...env, BASE_URL: LOCAL },
        createExecutionContext(),
      ),
    );
    expect(result.status).toBe(500);
    noLink([...logged, ...errors], "deployed@example.com");
    expect(errors).toContain(NO_MAIL_LINE);
  });

  it("T12: a forged Host header of localhost on a request URL that is not local changes nothing", async () => {
    const { result, logged, errors } = await consoleOf(() =>
      app().fetch(
        ask(DEPLOYED, "forged@example.com", { host: "localhost:8787" }),
        { ...env, BASE_URL: LOCAL },
        createExecutionContext(),
      ),
    );
    expect(result.status).toBe(500);
    noLink([...logged, ...errors], "forged@example.com");
    expect(errors).toContain(NO_MAIL_LINE);
  });
});

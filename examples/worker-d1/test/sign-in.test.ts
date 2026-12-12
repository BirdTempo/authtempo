import { createExecutionContext, env } from "cloudflare:test";
import type { MailMessage } from "@authtempo/core";
import { describe, expect, it, vi } from "vitest";
import * as entry from "../src/index";
import worker, { createWorker, mailFor } from "../src/index";

const BASE = "https://example.test";
/** The fixed line of mailFor on a BASE_URL that is not local: no user data, the action, and the docs URL. */
const NO_MAIL_LINE =
  "my-app: no mail transport: replace the body of send in mailFor of src/index.ts with a call to your mail provider (step 5 of https://authtempo.com/docs/operations/deploy/)";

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
// credential, so it goes to the console on a local BASE_URL only.
describe("the mail transport of the scaffold", () => {
  const LOCAL = "http://localhost:8787";

  it("writes the link to one console line on a local BASE_URL, so a sign-in works with no provider", async () => {
    const app = createWorker((e) => mailFor(e.BASE_URL));
    const local = { ...env, BASE_URL: LOCAL };
    const { result, logged, errors } = await consoleOf(() =>
      app.fetch(
        new Request(`${LOCAL}/auth/magic-link/request`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ email: "ada@example.com" }),
        }),
        local,
        createExecutionContext(),
      ),
    );
    expect(result.status).toBe(200);
    expect(errors).toEqual([]);
    const line = logged.find((l) => l.startsWith("my-app: local development mail"));
    expect(line).toMatch(
      /^my-app: local development mail, not for a deploy: to ada@example\.com: .*http:\/\/localhost:8787\/auth\/magic-link\/verify\?token=ml_\S+/,
    );
    expect(line).not.toContain("\n");
  });

  it("throws on any other BASE_URL with the docs URL, and logs a fixed line with no link", async () => {
    const { result, logged, errors } = await consoleOf(() =>
      worker.fetch(
        json("/auth/magic-link/request", { email: "ada@example.com" }),
        env,
        createExecutionContext(),
      ),
    );
    expect(result.status).toBe(500);
    expect([...logged, ...errors].join("\n")).not.toMatch(/magic-link\/verify|ada@example\.com/);
    expect(errors).toContain(NO_MAIL_LINE);
    expect(NO_MAIL_LINE).toContain("https://authtempo.com/docs/operations/deploy/");
    const thrown = await mailFor(BASE)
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
        new Request(`${LOCAL}/auth/magic-link/request`, {
          method: "POST",
          headers: { "content-type": "application/json", host: "localhost:8787" },
          body: JSON.stringify({ email: "ada@example.com" }),
        }),
        env,
        createExecutionContext(),
      ),
    );
    expect(env.BASE_URL).toBe(BASE);
    expect(result.status).toBe(500);
    expect([...logged, ...errors].join("\n")).not.toMatch(/magic-link\/verify|ada@example\.com/);
    expect(errors).toContain(NO_MAIL_LINE);
  });
});

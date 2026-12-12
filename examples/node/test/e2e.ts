// One magic link sign-in through the real HTTP server of this runtime, on a
// local Postgres (plan 11a, Review Focus 5). `pnpm test` runs it with Node and
// then with Bun. It prints one summary line and exits 1 on a failure.
import { applyPostgresMigrations } from "@authtempo/adapter-postgres";
import { DEFAULT_COOKIE_NAME } from "@authtempo/core/credentials";
import postgres from "postgres";
import { createApp, listensLocally, mailFor, NO_MAIL_LINE, type Serve } from "../src/app.ts";

const runtime = "Bun" in globalThis ? "bun" : "node";

/** The address of a Postgres where the test may make a database. */
function serverUrl(name: string): string {
  const url = process.env[name];
  if (url === undefined || url === "")
    throw new Error(
      `${name} is not set. Set it to the URL of a local Postgres where the test may make a database: the docker run step of README.md starts one.`,
    );
  return url;
}
const version = runtime === "bun" ? Bun.version : process.versions.node;
const serve: Serve =
  runtime === "bun"
    ? (await import("../src/server-bun.ts")).serveBun
    : (await import("../src/server-node.ts")).serveNode;
/** A socket that holds a free port of 127.0.0.1 from the OS, so a listen on the port fails. */
async function holdPort(): Promise<{ port: number; close(): Promise<void> }> {
  const { createServer } = await import("node:net");
  const held = createServer();
  await new Promise<void>((done, fail) => {
    held.once("error", fail);
    held.listen(0, "127.0.0.1", () => done());
  });
  const address = held.address();
  const port = typeof address === "object" && address !== null ? address.port : 0;
  return { port, close: () => new Promise<void>((done) => held.close(() => done())) };
}
/**
 * A free port from the OS. A fixed port met EADDRINUSE when this test and the
 * init scaffold test of the CLI ran at once (lane item P1 of plan 12g).
 */
async function freePort(): Promise<number> {
  const probe = await holdPort();
  await probe.close();
  return probe.port;
}
/** The most ports that `listen` tries. */
const LISTEN_TRIES = 3;
/** The error of `listen` when each port that it tried was in use. */
class PortInUse extends Error {
  port: number;
  constructor(port: number, tries: number) {
    super(`the listen failed with EADDRINUSE on ${tries} ports`);
    this.port = port;
  }
}
/**
 * Serves the handler of `make(base)` on a free port. The probe of freePort
 * closes before the server listens, so another process can take the port.
 * A listen that fails with EADDRINUSE then tries a new port.
 */
async function listen(
  make: (base: string) => (request: Request) => Promise<Response>,
  nextPort: () => Promise<number> = freePort,
): Promise<{ base: string; server: { close(): Promise<void> }; tries: number }> {
  for (let tries = 1; ; tries++) {
    const port = await nextPort();
    const base = `http://127.0.0.1:${port}`;
    try {
      const live = await serve(make(base), { port, hostname: "127.0.0.1", origin: base });
      return { base, server: live, tries };
    } catch (e) {
      if ((e as { code?: unknown }).code !== "EADDRINUSE") throw e;
      if (tries >= LISTEN_TRIES) throw new PortInUse(port, tries);
    }
  }
}
/**
 * The failure line of an error, with a hint at the server that failed. The
 * listen of the app server runs after the database exists. A port failure is
 * no fault of Postgres, so its line names the port, not Postgres.
 */
function failureLine(e: unknown): string {
  const message = e instanceof Error ? e.message : String(e);
  if (e instanceof PortInUse) return `${message}; another process holds port ${e.port}`;
  // The host and the port only: the URL can hold a password.
  return `${message}; does the Postgres at ${new URL(ADMIN_URL).host} answer?`;
}
const ADMIN_URL = serverUrl("TEMPO_AUTH_PG_URL");
const DB = `ex_${runtime}_${crypto.randomUUID().replaceAll("-", "")}`;
const DB_URL = ADMIN_URL.replace(/\/[^/]+$/, `/${DB}`);

const failures: string[] = [];
let checks = 0;
function expectThat(ok: boolean, what: string): void {
  checks++;
  if (!ok) failures.push(what);
}
const json = (body: unknown) => ({
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify(body),
});

/**
 * The console lines of one call, each with its stream ("log: " or "error: ").
 * The lines do not reach the terminal. The summary line prints after each call.
 */
async function quiet<T>(run: () => Promise<T>): Promise<{ result: T; lines: string[] }> {
  const lines: string[] = [];
  const { log, error } = console;
  console.log = (...a: unknown[]) => lines.push(`log: ${a.map(String).join(" ")}`);
  console.error = (...a: unknown[]) => lines.push(`error: ${a.map(String).join(" ")}`);
  try {
    return { result: await run(), lines };
  } finally {
    console.log = log;
    console.error = error;
  }
}

/**
 * A link request with the Host header `host`, over a plain socket: fetch sets
 * Host from the URL. Answers the status of the answer.
 */
async function rawPost(port: number, host: string, email: string): Promise<number> {
  const { connect } = await import("node:net");
  const body = JSON.stringify({ email });
  return new Promise((done, fail) => {
    const socket = connect(port, "127.0.0.1", () => {
      socket.write(
        `POST /auth/magic-link/request HTTP/1.1\r\nHost: ${host}\r\ncontent-type: application/json\r\ncontent-length: ${Buffer.byteLength(body)}\r\nconnection: close\r\n\r\n${body}`,
      );
    });
    let answer = "";
    socket.setEncoding("utf8");
    socket.on("data", (d) => {
      answer += d;
    });
    socket.on("error", fail);
    socket.on("close", () => done(Number(/^HTTP\/1\.1 (\d{3})/.exec(answer)?.[1] ?? "0")));
  });
}

const admin = postgres(ADMIN_URL, { max: 1, onnotice: () => {} });
let sql: ReturnType<typeof postgres> | null = null;
let server: { close(): Promise<void> } | null = null;
try {
  // The retry, before the database exists: a held port fails the first
  // listen, and the next port serves.
  const held = await holdPort();
  try {
    const ports = [held.port];
    const probe = await listen(
      () => async () => new Response("ok"),
      async () => ports.shift() ?? freePort(),
    );
    await probe.server.close();
    expectThat(
      probe.tries === 2 && probe.base !== `http://127.0.0.1:${held.port}`,
      `a listen on a held port took ${probe.tries} tries`,
    );
  } finally {
    await held.close();
  }
  // Three held ports fail each listen, and the failure line names the last port.
  const three = [await holdPort(), await holdPort(), await holdPort()];
  try {
    const ports = three.map((h) => h.port);
    const line = await listen(
      () => async () => new Response("ok"),
      async () => ports.shift() ?? freePort(),
    ).then(async (served) => {
      await served.server.close();
      return `a listen served on try ${served.tries}`;
    }, failureLine);
    expectThat(
      line ===
        `the listen failed with EADDRINUSE on 3 ports; another process holds port ${three[2]?.port}`,
      `three held ports gave: ${line}`,
    );
  } finally {
    for (const h of three) await h.close();
  }

  await admin.unsafe(`CREATE DATABASE ${DB}`);
  const db = postgres(DB_URL, { max: 2, onnotice: () => {} });
  sql = db;
  await applyPostgresMigrations(db);
  // The mail transport of the scaffold (ruling T11): the server origin is local and
  // the server listens on 127.0.0.1 (ruling T12), so mailFor writes each mail to one
  // console line, and the link comes from there.
  const live = await listen(
    (base) =>
      createApp({
        baseURL: base,
        secret: "0123456789abcdef0123456789abcdef",
        sql: db,
        mail: mailFor(base, listensLocally("127.0.0.1")),
      }).fetch,
  );
  server = live.server;
  const BASE = live.base;

  const asked = await quiet(() =>
    fetch(`${BASE}/auth/magic-link/request`, json({ email: "ada@example.com" })),
  );
  const ask = asked.result;
  expectThat(ask.status === 200, `the link request answered ${ask.status}`);
  const line = asked.lines.find((l) => l.startsWith("log: my-app: LOCAL DEV MAIL")) ?? "";
  expectThat(
    asked.lines.length === 1 &&
      line.startsWith("log: my-app: LOCAL DEV MAIL, NOT FOR A DEPLOY: to ada@example.com: "),
    `the local mail wrote ${JSON.stringify(asked.lines)}`,
  );
  const link = /https?:\/\/\S+/.exec(line)?.[0];
  const token = link ? (new URL(link).searchParams.get("token") ?? "") : "";
  expectThat(
    token.startsWith("ml_") && link?.startsWith(`${BASE}/auth/magic-link/verify?`) === true,
    "no magic link of the server origin in the console line",
  );
  const verify = await fetch(`${BASE}/auth/magic-link/verify`, json({ token }));
  expectThat(verify.status === 200, `the verify answered ${verify.status}`);
  const cookie = (verify.headers.getSetCookie()[0] ?? "").split(";")[0] ?? "";
  const me = (await (await fetch(`${BASE}/me`, { headers: { cookie } })).json()) as {
    email?: string;
  };
  expectThat(me.email === "ada@example.com", `/me answered ${JSON.stringify(me)}`);
  // A server that is not the auth app verifies a session JWT (plan 11d): /files.
  const minted = (await (await fetch(`${BASE}/auth/token`, { headers: { cookie } })).json()) as {
    token?: string;
  };
  expectThat(typeof minted.token === "string", "GET /auth/token gave no token");
  const files = await fetch(`${BASE}/files`, {
    headers: { authorization: `Bearer ${minted.token ?? ""}` },
  });
  // A 404 answers text, not JSON: the check below then names the status.
  const owner = (await files.json().catch(() => ({}))) as { owner?: string };
  expectThat(
    files.status === 200 && owner.owner === "ada@example.com",
    `/files answered ${files.status}`,
  );
  const anonymous = await fetch(`${BASE}/files`);
  expectThat(anonymous.status === 401, `/files with no token answered ${anonymous.status}`);
  // A Basic header is no bearer: the plain challenge, with no error code (RFC 6750 section 3.1).
  const basic = await fetch(`${BASE}/files`, { headers: { authorization: "Basic dXNlcjpwYXNz" } });
  expectThat(
    basic.status === 401 && basic.headers.get("www-authenticate") === "Bearer",
    `/files with a Basic header answered ${basic.status} with ${basic.headers.get("www-authenticate")}`,
  );
  // A refused bearer gets error="invalid_token": the verifier read it and refused it.
  const refused = await fetch(`${BASE}/files`, {
    headers: { authorization: "Bearer ts_not_a_token" },
  });
  expectThat(
    refused.status === 401 &&
      refused.headers.get("www-authenticate") === 'Bearer error="invalid_token"',
    `/files with a refused bearer answered ${refused.status} with ${refused.headers.get("www-authenticate")}`,
  );
  // The verifier reads the bearer only: a session cookie beside it does not hide the refusal.
  const withCookie = await fetch(`${BASE}/files`, {
    headers: { cookie: `${DEFAULT_COOKIE_NAME}=ts_x`, authorization: "Bearer ts_refused" },
  });
  expectThat(
    withCookie.status === 401 &&
      withCookie.headers.get("www-authenticate") === 'Bearer error="invalid_token"',
    `/files with a cookie and a refused bearer answered ${withCookie.status} with ${withCookie.headers.get("www-authenticate")}`,
  );

  // A BASE_URL that is not local: the send throws an error of a fixed name with
  // the docs URL, and the console gets a fixed line with no link and no address.
  const DEPLOY = "https://example.com";
  const thrown = await quiet(() =>
    mailFor(DEPLOY, true)
      .send({
        to: "ada@example.com",
        subject: "s",
        text: `${DEPLOY}/auth/magic-link/verify?token=ml_x`,
      })
      .then(
        () => null,
        (e: unknown) => e,
      ),
  );
  const error = thrown.result as Error | null;
  expectThat(error?.name === "NoMailTransportError", `the send threw ${String(error?.name)}`);
  expectThat(
    error?.message === NO_MAIL_LINE &&
      NO_MAIL_LINE.includes("https://authtempo.com/docs/guides/mail-transport/"),
    `the error text is ${String(error?.message)}`,
  );
  expectThat(
    thrown.lines.join("\n") === `error: ${NO_MAIL_LINE}`,
    `a non-local send wrote ${JSON.stringify(thrown.lines)}`,
  );
  // A request with Host: localhost to a server whose BASE_URL is not local: the
  // origin of the config decides, never a header that the caller sends.
  const deployed = await listen(
    () =>
      createApp({
        baseURL: DEPLOY,
        secret: "0123456789abcdef0123456789abcdef",
        sql: db,
        mail: mailFor(DEPLOY, true),
      }).fetch,
  );
  try {
    const port = new URL(deployed.base).port;
    const hosted = await quiet(() => rawPost(Number(port), "localhost", "host@example.com"));
    expectThat(hosted.result === 500, `the request with Host: localhost answered ${hosted.result}`);
    // The fixed line of the scaffold, then the line of core, which names the class only.
    expectThat(
      hosted.lines.join("\n") ===
        `error: ${NO_MAIL_LINE}\nerror: authtempo: unhandled error POST /magic-link/request NoMailTransportError`,
      `the request with Host: localhost wrote ${JSON.stringify(hosted.lines)}`,
    );
  } finally {
    await deployed.server.close();
  }

  // Ruling T12: a node or bun server has no request host that the platform sets, so the
  // second condition is the listen address. Only a loopback bind is a local run.
  expectThat(
    ["127.0.0.1", "::1", "localhost"].every(listensLocally) &&
      !["0.0.0.0", "::", "203.0.113.5", "192.168.1.2", ""].some(listensLocally),
    "listensLocally takes an address that others can reach",
  );
  // A local BASE_URL on a server that listens on each interface: no link, the fixed line.
  const open = await quiet(() =>
    mailFor("http://localhost:3000", listensLocally("0.0.0.0"))
      .send({
        to: "open@example.com",
        subject: "s",
        text: "http://localhost:3000/auth/magic-link/verify?token=ml_x",
      })
      .then(
        () => null,
        (e: unknown) => e,
      ),
  );
  expectThat(
    (open.result as Error | null)?.name === "NoMailTransportError",
    `a local BASE_URL on 0.0.0.0 threw ${String((open.result as Error | null)?.name)}`,
  );
  expectThat(
    open.lines.join("\n") === `error: ${NO_MAIL_LINE}`,
    `a local BASE_URL on 0.0.0.0 wrote ${JSON.stringify(open.lines)}`,
  );
} catch (e) {
  failures.push(failureLine(e));
} finally {
  await server?.close();
  await sql?.end({ timeout: 5 });
  await admin.unsafe(`DROP DATABASE IF EXISTS ${DB} WITH (FORCE)`).catch(() => {});
  await admin.end({ timeout: 5 });
}
const pass = failures.length === 0 && checks === 21;
console.log(
  `${runtime}-e2e: ${pass ? "PASS" : "FAIL"} version=${version} checks=${checks} failures=${failures.length}`,
);
for (const f of failures) console.error(`${runtime}-e2e: ${f}`);
if (!pass) process.exit(1);

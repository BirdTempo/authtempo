// The server of a deploy. Set DATABASE_URL, AUTH_SECRET, BASE_URL, HOST, and
// PORT, then run it with Node (`node src/main.ts`) or Bun (`bun src/main.ts`).
import { applyPostgresMigrations } from "@authtempo/adapter-postgres";
import postgres from "postgres";
import { createApp, mailFor, type Serve } from "./app.ts";

/** The step that gives each value in a new app: README.md lists the steps. */
const FILLED_BY: Readonly<Record<string, string>> = {
  BASE_URL: ".env.example gives the local origin; copy it to .env",
  DATABASE_URL: ".env.example names the local Postgres of the docker run step; copy it to .env",
  AUTH_SECRET: "run pnpm exec authtempo secret --write-env .env",
};

function required(name: string): string {
  const value = process.env[name];
  if (!value) {
    console.error(`main: set ${name}: ${FILLED_BY[name]}, then start with --env-file=.env`);
    process.exit(2);
  }
  return value;
}

const baseURL = required("BASE_URL");
const sql = postgres(required("DATABASE_URL"), { max: 10 });
// Once per process start. The migrations are safe to run from two processes at once.
await applyPostgresMigrations(sql);
const app = createApp({ baseURL, secret: required("AUTH_SECRET"), sql, mail: mailFor(baseURL) });
const serve: Serve =
  "Bun" in globalThis
    ? (await import("./server-bun.ts")).serveBun
    : (await import("./server-node.ts")).serveNode;
await serve(app.fetch, {
  port: Number(process.env.PORT ?? "3000"),
  hostname: process.env.HOST ?? "127.0.0.1",
  origin: baseURL,
});
console.log(`main: listening for ${baseURL}`);

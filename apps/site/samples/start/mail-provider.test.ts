import { createServer, type IncomingMessage, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import type { MailMessage } from "@authtempo/core";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createMagicLinkAuth } from "../guides/magic-link.ts";
import { call, harness } from "../support/harness.ts";
import { providerMail } from "./mail-provider.ts";

// The example of the tutorials and of guides/mail-transport.mdx: the send of a deploy, one
// POST to the HTTP API of a mail provider. A stub server on 127.0.0.1 stands in for the
// provider, so no request leaves the machine.

const message: MailMessage = {
  to: "you@example.com",
  subject: "Sign in",
  text: "Open this link to sign in.",
};

interface Seen {
  method: string;
  path: string;
  authorization: string;
  body: unknown;
}

/** A stub provider that keeps each request and answers `status`, or never answers. */
async function stubProvider(status: number | "never") {
  const seen: Seen[] = [];
  let got: () => void = () => {};
  const received = new Promise<void>((done) => {
    got = done;
  });
  const server: Server = createServer((req: IncomingMessage, res) => {
    let raw = "";
    req.on("data", (chunk) => {
      raw += chunk;
    });
    req.on("end", () => {
      seen.push({
        method: req.method ?? "",
        path: req.url ?? "",
        authorization: req.headers.authorization ?? "",
        body: JSON.parse(raw),
      });
      got();
      if (status !== "never") res.writeHead(status).end();
    });
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  const { port } = server.address() as AddressInfo;
  const stop = () => {
    server.closeAllConnections();
    return new Promise<void>((done) => server.close(() => done()));
  };
  stops.push(stop);
  return { url: `http://127.0.0.1:${port}/send`, seen, received };
}

const stops: (() => Promise<void>)[] = [];

afterEach(async () => {
  vi.restoreAllMocks();
  for (const stop of stops.splice(0)) await stop();
});

describe("providerMail", () => {
  it("sends one POST with the key and the fields of the mail", async () => {
    const provider = await stubProvider(202);
    await providerMail(provider.url, "key-1").send(message);
    expect(provider.seen).toEqual([
      { method: "POST", path: "/send", authorization: "Bearer key-1", body: message },
    ]);
  });

  it("sends html only when the message has it", async () => {
    const provider = await stubProvider(202);
    await providerMail(provider.url, "key-1").send({ ...message, html: "<p>Sign in</p>" });
    expect(provider.seen[0]?.body).toEqual({ ...message, html: "<p>Sign in</p>" });
  });

  it("throws MailProviderError on an answer that is not ok, so core logs the name", async () => {
    const provider = await stubProvider(401);
    const sent = providerMail(provider.url, "key-1").send(message);
    await expect(sent).rejects.toMatchObject({ name: "MailProviderError" });
    await expect(sent).rejects.toThrow("the mail provider answered 401");
  });

  it("ends the wait with a TimeoutError of its signal when the provider does not answer", async () => {
    // The test aborts the signal itself after the provider got the request: no wall clock.
    const controller = new AbortController();
    const timeout = vi.spyOn(AbortSignal, "timeout").mockReturnValue(controller.signal);
    const provider = await stubProvider("never");
    const sent = providerMail(provider.url, "key-1").send(message);
    await provider.received;
    controller.abort(new DOMException("The operation timed out.", "TimeoutError"));
    await expect(sent).rejects.toMatchObject({ name: "TimeoutError" });
    expect(timeout).toHaveBeenCalledWith(10_000);
  });

  it("makes core answer 500 and keep the link unsent when the provider refuses", async () => {
    const provider = await stubProvider(503);
    const h = harness();
    const lines: string[] = [];
    vi.spyOn(console, "error").mockImplementation((...args: unknown[]) => {
      lines.push(args.map(String).join(" "));
    });
    const auth = createMagicLinkAuth({ ...h, mail: providerMail(provider.url, "key-1") });
    const ask = await call(auth, "POST", "/auth/magic-link/request", { email: "you@example.com" });
    expect(ask.status).toBe(500);
    expect(await ask.json()).toEqual({ error: "internal" });
    expect(provider.seen).toHaveLength(1);
    expect(
      lines.some(
        (l) => l.includes("authtempo: unhandled error") && l.includes("MailProviderError"),
      ),
    ).toBe(true);
    // The link row stays, not spent. Core sends no second mail.
    const rows = await h.storage.findMany("verification", [
      { field: "purpose", op: "eq", value: "magic-link" },
    ]);
    expect(rows.map((r) => r.consumedAt)).toEqual([null]);
  });
});

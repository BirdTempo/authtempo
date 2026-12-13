import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { type Auth, type AuthEvent, createAuth } from "@authtempo/core";
import { reportKeyAgreement } from "@authtempo/core/transport-report";
import { afterEach, describe, expect, it } from "vitest";
import { harness } from "../support/harness.ts";
import { bootWithReport } from "./observe-key-agreement.ts";

/** An Auth of the harness, with a sink that keeps each event when `keep` is given. */
function authOf(keep?: AuthEvent[]) {
  const h = harness();
  return createAuth({
    baseURL: "https://api.example.com",
    trustedOrigins: ["https://app.example.com"],
    secret: h.secret,
    storage: h.storage,
    mail: h.mail,
    ...(keep === undefined ? {} : { observe: { sink: { write: (b) => void keep.push(...b) } } }),
  });
}

const servers: Server[] = [];
const stops: (() => void)[] = [];
/** The count of TCP connections that each served URL accepted. */
const accepted = new Map<string, number>();

/** A keep-alive http server on 127.0.0.1, and its URL. */
async function serve(): Promise<string> {
  const server = createServer((_req, res) => res.end("ok"));
  servers.push(server);
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/`;
  accepted.set(url, 0);
  server.on("connection", () => accepted.set(url, (accepted.get(url) ?? 0) + 1));
  return url;
}

/**
 * One request, with its body read. The socket goes back to the pool one turn
 * after the body ends (Node 26.10.0, 2026-12-13): without that turn the next
 * request opens a new socket.
 */
const get = async (url: string) => {
  const body = await (await fetch(url)).text();
  await new Promise((done) => setImmediate(done));
  return body;
};

const hopsOf = (events: AuthEvent[]) => events.filter((e) => e.name === "outbound.key_agreement");

describe("the key agreement report sample", () => {
  afterEach(async () => {
    for (const stop of stops.splice(0)) stop();
    for (const s of servers.splice(0)) {
      s.closeAllConnections();
      await new Promise((done) => s.close(done));
    }
  });

  it("starts the report after the Auth and before the first query, so the query hop has an event", async () => {
    const events: AuthEvent[] = [];
    const url = await serve();
    const order: string[] = [];
    const { auth, stopReport } = await bootWithReport(
      () => {
        order.push("auth");
        return authOf(events);
      },
      async () => {
        order.push("first query");
        expect(await get(url)).toBe("ok");
      },
    );
    stops.push(stopReport);
    await auth.observe.flush();
    expect(order).toEqual(["auth", "first query"]);
    expect(hopsOf(events)).toMatchObject([
      { host: "127.0.0.1", source: "fetch", postQuantum: "no", code: "loopback" },
    ]);
  });

  it("gives no event and no notice for a connection that is open at the call", async () => {
    const events: AuthEvent[] = [];
    const auth: Auth = authOf(events);
    const pooled = await serve();
    expect(await get(pooled)).toBe("ok");
    stops.push(reportKeyAgreement(auth));
    expect(await get(pooled)).toBe("ok");
    await auth.observe.flush();
    expect(accepted.get(pooled)).toBe(1);
    expect(hopsOf(events)).toEqual([]);
    expect(events.filter((e) => e.name === "outbound.report_limited")).toEqual([]);
    expect(await get(await serve())).toBe("ok");
    await auth.observe.flush();
    expect(hopsOf(events)).toHaveLength(1);
  });

  it("throws with no observe.sink, as the page says", async () => {
    await expect(
      bootWithReport(
        () => authOf(),
        async () => {},
      ),
    ).rejects.toThrow(
      "reportKeyAgreement needs observe.sink: without a sink no one reads the report",
    );
  });
});

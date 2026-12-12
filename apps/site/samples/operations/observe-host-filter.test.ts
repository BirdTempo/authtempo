import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { type AuthEvent, createAuth } from "@authtempo/core";
import { reportKeyAgreement } from "@authtempo/core/transport-report";
import { describe, expect, it } from "vitest";
import { harness } from "../support/harness.ts";
import { withoutHosts } from "./observe-host-filter.ts";

describe("the host filter sample", () => {
  it("drops the host of each hop event, and keeps each other field and each other event", async () => {
    const written: AuthEvent[] = [];
    const sink = withoutHosts({ write: (batch) => void written.push(...batch) });
    const base = {
      level: "info",
      at: "2026-12-13T00:00:00.000Z",
      traceId: "t",
      spanId: "s",
    } as const;
    await sink.write([
      { ...base, name: "outbound.key_agreement", host: "tenant-a.db.internal", port: 5432 },
      { ...base, name: "sign_in", host: "kept.example" },
    ]);
    expect(written).toEqual([
      { ...base, name: "outbound.key_agreement", port: 5432 },
      { ...base, name: "sign_in", host: "kept.example" },
    ]);
  });

  it("gives the sink a hop event of the report with its port and no host", async () => {
    const written: AuthEvent[] = [];
    const h = harness();
    const auth = createAuth({
      baseURL: "https://api.example.com",
      trustedOrigins: ["https://app.example.com"],
      secret: h.secret,
      storage: h.storage,
      mail: h.mail,
      observe: { sink: withoutHosts({ write: (batch) => void written.push(...batch) }) },
    });
    const server = createServer((_req, res) => res.end("ok"));
    await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
    const stop = reportKeyAgreement(auth);
    try {
      const { port } = server.address() as AddressInfo;
      expect(await (await fetch(`http://127.0.0.1:${port}/`)).text()).toBe("ok");
      await auth.observe.flush();
      const hops = written.filter((e) => e.name === "outbound.key_agreement");
      expect(hops).toMatchObject([{ port, source: "fetch" }]);
      expect(hops[0]).not.toHaveProperty("host");
    } finally {
      stop();
      server.closeAllConnections();
      await new Promise((done) => server.close(done));
    }
  });
});

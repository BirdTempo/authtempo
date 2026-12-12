import { readFileSync } from "node:fs";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { CLIENT_CLASSES, clientId } from "../src/data/site-analytics.ts";
import { type CountEvent, classify, clientClass, fileKind } from "../worker/count.ts";
import { createSink } from "../worker/sink.ts";
import { MEASUREMENT_ENDPOINT, measurementSink, toPayload } from "../worker/sinks/measurement.ts";

// Plan 2026-12-12-site-analytics, Task 3. The tests make no network call: each
// sink gets a stub `send`. The secret is a test value, never a real one.
const SECRET = "test-secret-not-real";
const ID = "G-TEST";
const ORIGIN = "https://authtempo.com";

/** A GET of one path of the site, with the given headers. */
function get(path: string, headers: Record<string, string> = {}): Request {
  return new Request(`${ORIGIN}${path}`, { headers });
}

/** The event of a request that must be counted. The test fails when it is not. */
function event(request: Request, status = 200): CountEvent {
  const e = classify(request, status);
  if (e === null) throw new Error(`no event for ${request.method} ${request.url}`);
  return e;
}

const SAMPLE: CountEvent = {
  name: "agent_fetch",
  path: "/llms.txt",
  kind: "llms",
  client: "ClaudeBot",
  status: 200,
};

/** Each param name prefix that the protocol reserves (P7, read 2026-12-12). */
const RESERVED = ["_", "firebase_", "ga_", "google_", "gtag."];

/** Each text that a call to `console` got in the test. */
let logged: string[] = [];

beforeEach(() => {
  logged = [];
  for (const m of ["log", "info", "warn", "error", "debug", "trace"] as const) {
    vi.spyOn(console, m).mockImplementation((...args: unknown[]) => {
      logged.push(args.map(String).join(" "));
    });
  }
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("count: fileKind", () => {
  it("1. names each kind", () => {
    expect(fileKind("/llms.txt")).toBe("llms");
    expect(fileKind("/llms-full.txt")).toBe("llms_full");
    expect(fileKind("/llms-get-started.txt")).toBe("llms_group");
    expect(fileKind("/index.md")).toBe("markdown");
    expect(fileKind("/prompts/passkeys.txt")).toBe("prompt");
    expect(fileKind("/robots.txt")).toBe("robots");
    expect(fileKind("/agent/index.json")).toBe("agent_index");
    expect(fileKind("/docs/start/index.md")).toBe("markdown");
  });

  it("2. refuses each other path", () => {
    for (const p of [
      "/",
      "/docs/start/",
      "/index.html",
      "/_astro/a.js",
      "/llms.md",
      "/prompts/",
      "/docs/reference/openapi.json",
    ]) {
      expect(fileKind(p), p).toBeNull();
    }
  });
});

describe("count: clientClass", () => {
  it("3. gives a coarse class", () => {
    expect(clientClass("Mozilla/5.0 (compatible; ChatGPT-User/1.0; +https://openai.com/bot)")).toBe(
      "ChatGPT-User",
    );
    expect(clientClass("Claude-SearchBot/1.0")).toBe("Claude-SearchBot");
    expect(clientClass("Mozilla/5.0 (Macintosh) Safari/605.1")).toBe("browser");
    expect(clientClass("curl/8.7.1")).toBe("other");
    expect(clientClass("q".repeat(4000))).toBe("other");
    expect(clientClass(null)).toBe("other");
    // The longest name wins: Applebot-Extended holds Applebot.
    expect(clientClass("Mozilla/5.0 (compatible; Applebot-Extended/0.1)")).toBe(
      "Applebot-Extended",
    );
    expect(clientClass("mozilla/5.0 (compatible; applebot/0.1)")).toBe("Applebot");
  });
});

describe("count: classify and the payload", () => {
  it("4. drops the query", () => {
    const e = event(get("/llms.txt?token=abc#x"));
    expect(e.path).toBe("/llms.txt");
    const text = JSON.stringify(toPayload(e));
    expect(text).not.toContain("token");
    expect(text).not.toContain("abc");
    expect(text).not.toContain("?");
    expect(text).not.toContain("#");
  });

  it("5. holds no person data", () => {
    const request = get("/llms.txt", {
      "CF-Connecting-IP": "203.0.113.9",
      Cookie: "sid=cookievalue42",
      Referer: "https://example.com/page?ref=refvalue42",
      "User-Agent": "Mozilla/5.0 (Macintosh) Safari/605.1",
      "Accept-Language": "fr-FR",
    });
    const e = event(request);
    expect(Object.keys(e).sort()).toEqual(["client", "kind", "name", "path", "status"]);
    const payload = toPayload(e);
    expect(Object.keys(payload).sort()).toEqual(["client_id", "events"]);
    expect(Object.keys(payload.events[0]).sort()).toEqual(["name", "params"]);
    expect(Object.keys(payload.events[0].params).sort()).toEqual([
      "client",
      "file_kind",
      "path",
      "status",
    ]);
    const text = JSON.stringify(payload);
    for (const held of [
      "203.0.113.9",
      "Mozilla",
      "Safari",
      "cookievalue42",
      "sid=",
      "example.com",
      "refvalue42",
      "fr-FR",
    ]) {
      expect(text, held).not.toContain(held);
    }
  });

  it("6. uses a fixed id", () => {
    const a = toPayload({ ...SAMPLE, client: "GPTBot" });
    const b = toPayload({ ...SAMPLE, client: "GPTBot", path: "/robots.txt", kind: "robots" });
    expect(a.client_id).toBe("20261212.1");
    expect(b.client_id).toBe("20261212.1");
    for (const p of [a, b]) {
      const text = JSON.stringify(p);
      for (const key of ["session_id", "user_id", "timestamp_micros", "engagement_time_msec"]) {
        expect(text, key).not.toContain(key);
      }
    }
  });

  it("7. skips what is no read", () => {
    expect(classify(new Request(`${ORIGIN}/llms.txt`, { method: "POST", body: "x" }), 200)).toBe(
      null,
    );
    expect(classify(new Request(`${ORIGIN}/llms.txt`, { method: "HEAD" }), 200)).toBeNull();
    expect(classify(get("/llms.txt"), 404)).toBeNull();
    expect(classify(get("/llms.txt"), 206)).toBeNull();
    expect(classify(get("/docs/start/"), 200)).toBeNull();
    // Ruling G4: the count is of full reads only. A 304 means that the client
    // already holds the file, so the module itself gives no event for it.
    expect(classify(get("/llms.txt"), 304)).toBeNull();
    expect(event(get("/llms.txt"), 200).status).toBe(200);
  });

  it("8. obeys the limits", () => {
    const long = `/${"a".repeat(290)}/index.md`;
    expect(long).toHaveLength(300);
    const e = event(get(long));
    expect(e.kind).toBe("markdown");
    expect(e.path).toBe(long.slice(0, 100));
    const payload = toPayload(e);
    const params = payload.events[0].params;
    expect(params.path).toHaveLength(100);
    // A name has at most 40 characters: letters, digits, and `_`, with a letter first (P7).
    const NAME = /^[A-Za-z][A-Za-z0-9_]{0,39}$/;
    expect(payload.events[0].name).toMatch(NAME);
    for (const [name, value] of Object.entries(params)) {
      expect(name).toMatch(NAME);
      expect(String(value).length, name).toBeLessThanOrEqual(100);
      for (const prefix of RESERVED) expect(name.startsWith(prefix), name).toBe(false);
    }
    // The sink holds its own limit, also for an event that did not come from classify.
    expect(toPayload({ ...SAMPLE, path: long }).events[0].params.path).toBe(long.slice(0, 100));
  });

  it("12. keeps control characters and a line feed out", () => {
    // The URL parser removes a line feed and a tab, so the path is the file.
    const e = event(get("/llms\n.txt"));
    expect(e.path).toBe("/llms.txt");
    // The URL parser encodes each other control character; such a path has no kind.
    expect(classify(get("/docs/a\u0001b/index.md"), 200)).toBeNull();
    expect(classify(get("/docs/a%0Ab/index.md"), 200)).toBeNull();
    // fileKind refuses the raw characters too.
    expect(fileKind("/docs/a\nb/index.md")).toBeNull();
    expect(fileKind("/docs/a\u0000b/index.md")).toBeNull();
    expect(fileKind("/prompts/a\rb.txt")).toBeNull();
  });

  it("13. reduces a user-agent of 10 000 characters to a class", () => {
    const plain = "Q".repeat(10_000);
    const e = event(get("/llms.txt", { "User-Agent": plain }));
    expect(e.client).toBe("other");
    expect(JSON.stringify(toPayload(e))).not.toContain("Q");
    const named = `Mozilla/5.0 ${"Z".repeat(9_977)} GPTBot/1.0`;
    expect(named).toHaveLength(10_000);
    const n = event(get("/llms.txt", { "User-Agent": named }));
    expect(n.client).toBe("GPTBot");
    expect(JSON.stringify(toPayload(n))).not.toContain("Z");
  });

  it("14. does not read Global Privacy Control (ruling Q5)", () => {
    const plain = event(get("/llms.txt", { "User-Agent": "ClaudeBot/1.0" }));
    const gpc = event(get("/llms.txt", { "User-Agent": "ClaudeBot/1.0", "Sec-GPC": "1" }));
    expect(gpc).toEqual(plain);
  });

  it("15. sends only a class name of the list", () => {
    const payload = toPayload({ ...SAMPLE, client: "free text from a header" });
    expect(payload.events[0].params.client).toBe("other");
    expect(payload.client_id).toBe(clientId("other"));
    for (const ua of [null, "", "curl/8.7.1", "Mozilla/5.0", "ClaudeBot/1.0", "x".repeat(10_000)]) {
      expect(CLIENT_CLASSES, String(ua).slice(0, 20)).toContain(clientClass(ua));
    }
  });

  it("16. keeps the supplier out of the seam", () => {
    const count = readFileSync(new URL("../worker/count.ts", import.meta.url), "utf8");
    for (const name of [/google/i, /measurement/i, /\bga4?\b/i, /GA_/, /gtag/i, /api_secret/i]) {
      expect(count, String(name)).not.toMatch(name);
    }
    expect(count).not.toContain("sinks/");
  });
});

describe("sink", () => {
  it("9. needs both values", () => {
    const send = vi.fn<typeof fetch>();
    expect(createSink({ GA_MEASUREMENT_ID: ID }, send)).toBeNull();
    expect(createSink({ GA_MEASUREMENT_ID: ID, GA_API_SECRET: "" }, send)).toBeNull();
    expect(createSink({ GA_MEASUREMENT_ID: "", GA_API_SECRET: SECRET }, send)).toBeNull();
    expect(createSink({ GA_API_SECRET: SECRET }, send)).toBeNull();
    expect(createSink({}, send)).toBeNull();
    expect(send).not.toHaveBeenCalled();
  });

  it("10. posts one request", async () => {
    const send = vi.fn<typeof fetch>(async () => new Response(null, { status: 204 }));
    const sink = createSink({ GA_MEASUREMENT_ID: ID, GA_API_SECRET: SECRET }, send);
    if (sink === null) throw new Error("no sink");
    await expect(sink.send(SAMPLE)).resolves.toBeUndefined();
    expect(send).toHaveBeenCalledTimes(1);
    const call = send.mock.calls[0];
    if (call === undefined) throw new Error("no call");
    const [input, init] = call;
    const url = new URL(String(input));
    expect(`${url.origin}${url.pathname}`).toBe(MEASUREMENT_ENDPOINT);
    expect([...url.searchParams.keys()].sort()).toEqual(["api_secret", "measurement_id"]);
    expect(url.searchParams.get("measurement_id")).toBe(ID);
    expect(url.searchParams.get("api_secret")).toBe(SECRET);
    expect(init?.method).toBe("POST");
    expect(new Headers(init?.headers).get("Content-Type")).toBe("application/json");
    expect(JSON.parse(String(init?.body))).toEqual(toPayload(SAMPLE));
    expect(MEASUREMENT_ENDPOINT).toBe("https://www.google-analytics.com/mp/collect");
    expect(logged).toEqual([]);
  });

  describe("11. drops a failure", () => {
    /**
     * Runs one send on the test clock, and holds that it ends with no value,
     * one call, no log, and no timer left.
     */
    async function dropped(send: typeof fetch): Promise<void> {
      vi.useFakeTimers();
      const spy = vi.fn(send);
      const sink = measurementSink(ID, SECRET, spy);
      const settled = sink.send(SAMPLE);
      await expect(settled).resolves.toBeUndefined();
      expect(spy).toHaveBeenCalledTimes(1);
      expect(vi.getTimerCount()).toBe(0);
      expect(logged).toEqual([]);
    }

    it("rejects with an error that holds the URL", async () => {
      await dropped(async (input) => {
        throw new Error(`send failed: ${String(input)}`);
      });
    });

    it("throws at once with an error that holds the URL", async () => {
      await dropped((input) => {
        throw new Error(`send failed: ${String(input)}`);
      });
    });

    it("answers 500", async () => {
      await dropped(async () => new Response("server error", { status: 500 }));
    });

    it("never settles: ends at the limit of 2 000 ms on the test clock", async () => {
      vi.useFakeTimers();
      let signal: AbortSignal | undefined;
      const spy = vi.fn<typeof fetch>((_input, init) => {
        signal = init?.signal ?? undefined;
        return new Promise<Response>(() => {});
      });
      const sink = measurementSink(ID, SECRET, spy);
      let done = false;
      const settled = sink.send(SAMPLE).then((v) => {
        done = true;
        return v;
      });
      await vi.advanceTimersByTimeAsync(1_999);
      expect(done).toBe(false);
      expect(signal?.aborted).toBe(false);
      await vi.advanceTimersByTimeAsync(1);
      expect(done).toBe(true);
      await expect(settled).resolves.toBeUndefined();
      expect(signal?.aborted).toBe(true);
      expect(spy).toHaveBeenCalledTimes(1);
      expect(vi.getTimerCount()).toBe(0);
      expect(logged).toEqual([]);
    });

    it("17. shows the secret in no log and no value", async () => {
      const sends: (typeof fetch)[] = [
        async (input) => {
          throw new Error(String(input));
        },
        (input) => {
          throw new TypeError(String(input));
        },
        async (input) => new Response(String(input), { status: 500 }),
      ];
      for (const send of sends) {
        const value = await measurementSink(ID, SECRET, send).send(SAMPLE);
        expect(String(value)).not.toContain(SECRET);
      }
      expect(logged.join("\n")).not.toContain(SECRET);
      expect(logged).toEqual([]);
    });
  });
});

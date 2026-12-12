// The Worker script of the site on workerd (plan 2026-12-12-site-analytics,
// Task 4). The pool runs the settings of wrangler.jsonc: the assets of dist,
// the binding ASSETS, run_worker_first, and the vars. vitest.pool.config.ts
// adds the test secret and the bytes of a few files of dist.
//
// Three paths serve a request here:
// - SELF: the default export of the Worker, as the runtime calls it, with the
//   context of the runtime. In @cloudflare/vitest-plugin 1.4.0, SELF calls the
//   Worker for each path: it does not pass the router of the assets, so
//   run_worker_first has no effect here (measured 2026-12-13: a GET of / ran
//   the Worker). So the proof that an HTML page runs no Worker is the config
//   check: test/check-worker-config.test.ts rows 10, 12, and 13.
// - worker.fetch: the Worker script, called with the real ASSETS binding.
// - ENV.ASSETS.fetch: the assets with no Worker: the answer of a static asset request.
// The reader must get the same answer from each path.
//
// No test reaches the network. Each test that can send replaces the global
// fetch with a stub, and the pool config refuses each other outbound fetch.
import { createExecutionContext, env, SELF, waitOnExecutionContext } from "cloudflare:test";
import { afterEach, describe, expect, it, vi } from "vitest";
import COUNTED from "#count-manifest";
import { MEASUREMENT_ID } from "../../src/data/site-analytics.ts";
import type { CountSink } from "../../worker/count.ts";
import worker, { createWorker, type Env } from "../../worker/index.ts";
import { createSink } from "../../worker/sink.ts";
import { MEASUREMENT_ENDPOINT } from "../../worker/sinks/measurement.ts";

/** The bindings of wrangler.jsonc and the test bindings of vitest.pool.config.ts. */
const ENV = env as unknown as Env & {
  /** The text of a few files of dist, by URL path. */
  DIST_FILES: Record<string, string>;
  /** The URL path of one prompt file and of one file under /_astro/. */
  PROMPT_PATH: string;
  ASTRO_PATH: string;
};

const ORIGIN = "https://authtempo.com";
/** The test value of the secret (plan Global Constraints). No file holds a real secret. */
const SECRET = "test-secret-not-real";

const url = (path: string) => `${ORIGIN}${path}`;
const get = (path: string, headers: Record<string, string> = {}) =>
  new Request(url(path), { headers });

/** The bytes of a file of dist, as the pool config read them. */
function distBytes(path: string): Uint8Array {
  const text = ENV.DIST_FILES[path];
  if (text === undefined) throw new Error(`vitest.pool.config.ts gives no text of ${path}`);
  return new TextEncoder().encode(text);
}

/**
 * What a reader gets: the status, each header, and the body as its length and
 * its SHA-256. agent/index.json has 6 MB, and a compare of each byte through
 * the matcher takes seconds; two equal digests mean equal bytes.
 */
async function seen(r: Response) {
  const bytes = await r.arrayBuffer();
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return {
    status: r.status,
    headers: [...r.headers].sort(([a], [b]) => a.localeCompare(b)),
    body: {
      length: bytes.byteLength,
      sha256: [...digest].map((b) => b.toString(16).padStart(2, "0")).join(""),
    },
  };
}

/** A test context that keeps each promise of waitUntil. */
function testContext() {
  const waited: Promise<unknown>[] = [];
  const ctx = {
    waitUntil: (p: Promise<unknown>) => {
      waited.push(p);
    },
    passThroughOnException: () => {},
    props: {},
  } as unknown as ExecutionContext;
  return { ctx, waited };
}

/** Each outbound call: the URL, the method, and the body. */
interface Sent {
  url: string;
  method: string;
  body: string;
}

/**
 * Replaces the global fetch, the one door to the network, with a stub. Each
 * call is kept. `answer` gives the result of the stub.
 */
function stubOutbound(answer: () => Promise<Response>): Sent[] {
  const sent: Sent[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const request = new Request(input as RequestInfo, init as RequestInit);
    // The call is kept before the first await, so a count right after SELF.fetch sees it.
    const call: Sent = { url: request.url, method: request.method, body: "" };
    sent.push(call);
    call.body = await request.text();
    return answer();
  });
  return sent;
}

/** Runs the Worker with the real ASSETS binding, and waits for each waitUntil. */
async function viaWorker(request: Request, e: Env = ENV): Promise<Response> {
  const ctx = createExecutionContext();
  const response = await worker.fetch(request, e, ctx);
  await waitOnExecutionContext(ctx);
  return response;
}

/** A spy sink: it keeps each event and sends nothing. */
function spySink() {
  const send = vi.fn(async () => {});
  const sink: CountSink = { send };
  return { send, make: () => sink };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("the site Worker", () => {
  it("row 1: serves the file unchanged", async () => {
    const sent = stubOutbound(async () => new Response(null, { status: 204 }));
    for (const path of ["/llms.txt", "/robots.txt"]) {
      const r = await SELF.fetch(url(path));
      expect(r.status, path).toBe(200);
      expect(new Uint8Array(await r.arrayBuffer()), path).toEqual(distBytes(path));
    }
    expect(sent).toHaveLength(2);
  });

  // U5: the rules of dist/_headers apply to the answer of env.ASSETS.fetch in
  // a Worker that runs first. The asset worker of workerd adds them in its
  // own handler (workers-shared, attachCustomHeaders), for the router and
  // for the binding alike. Task 6 reads the live headers after the deploy.
  it("row 2: keeps each header of dist/_headers on each counted kind", async () => {
    stubOutbound(async () => new Response(null, { status: 204 }));
    const rules = ENV.DIST_FILES["/_headers"] ?? "";
    const policy = /^ {2}Content-Security-Policy: (.+)$/m.exec(rules)?.[1];
    expect(policy).toMatch(/^default-src 'self'; script-src /);
    for (const path of [
      "/llms.txt",
      "/robots.txt",
      "/docs/start/index.md",
      ENV.PROMPT_PATH,
      "/agent/index.json",
    ]) {
      const self = await SELF.fetch(url(path));
      const direct = await ENV.ASSETS.fetch(url(path));
      const a = await seen(self);
      expect(a, path).toEqual(await seen(direct));
      expect(a.status, path).toBe(200);
      const h = new Map(a.headers);
      expect(h.get("content-security-policy"), path).toBe(policy);
      expect(h.get("x-content-type-options"), path).toBe("nosniff");
      expect(h.get("referrer-policy"), path).toBe("no-referrer");
      expect(h.get("etag"), path).toMatch(/^"[0-9a-f]+"$/);
      expect(h.get("cache-control"), path).toBeTruthy();
      expect(h.get("content-type"), path).toBeTruthy();
    }
  });

  it("keeps the answer of each kind of request byte for byte, with and without the Worker", async () => {
    const sent = stubOutbound(async () => new Response(null, { status: 204 }));
    const first = await ENV.ASSETS.fetch(url("/llms.txt"));
    const tag = first.headers.get("etag") ?? "";
    await first.arrayBuffer();
    const cases: { name: string; path: string; init?: RequestInit; status: number }[] = [
      { name: "an HTML page", path: "/docs/start/", status: 200 },
      { name: "a .md twin", path: "/docs/start/index.md", status: 200 },
      { name: "a .txt prompt", path: ENV.PROMPT_PATH, status: 200 },
      { name: "a 404", path: "/prompts/nope.txt", status: 404 },
      { name: "a HEAD request", path: "/llms.txt", init: { method: "HEAD" }, status: 200 },
      {
        name: "a range request",
        path: "/llms.txt",
        init: { headers: { Range: "bytes=0-9" } },
        status: 200,
      },
      {
        name: "a conditional request",
        path: "/llms.txt",
        init: { headers: { "If-None-Match": tag } },
        status: 304,
      },
      { name: "the OpenAPI document", path: "/docs/reference/openapi.json", status: 200 },
      {
        name: "a refused method",
        path: "/llms.txt",
        init: { method: "POST", body: "x" },
        status: 405,
      },
    ];
    for (const c of cases) {
      const without = await seen(await ENV.ASSETS.fetch(new Request(url(c.path), c.init)));
      expect(without.status, c.name).toBe(c.status);
      expect(await seen(await viaWorker(new Request(url(c.path), c.init))), c.name).toEqual(
        without,
      );
      expect(await seen(await SELF.fetch(new Request(url(c.path), c.init))), c.name).toEqual(
        without,
      );
    }
    const openapi = await ENV.ASSETS.fetch(url("/docs/reference/openapi.json"));
    expect(openapi.headers.get("access-control-allow-origin")).toBe("*");
    // Only the two GET reads of the .md twin and the prompt are counted (each by
    // two paths); HEAD, the 304, the 404, and the POST send nothing. The range
    // answer of the assets is a 200 GET, so it counts (2 more).
    expect(sent.map((s) => new URL(s.url).origin + new URL(s.url).pathname)).toEqual(
      Array(6).fill(MEASUREMENT_ENDPOINT),
    );
  });

  it("row 3: does not wait for the send", async () => {
    const events: string[] = [];
    let called: () => void = () => {};
    const sendCalled = new Promise<void>((resolve) => {
      called = resolve;
    });
    const hung = createWorker({
      createSink: () => ({
        send: () => {
          events.push("send");
          called();
          return new Promise<void>(() => {});
        },
      }),
    });
    const { ctx, waited } = testContext();
    const answer = hung.fetch(get("/llms.txt"), ENV, ctx).then((r) => {
      events.push("answer");
      return r;
    });
    // The order of events, not the clock: after the send starts, the answer
    // settles before the next task of the event loop.
    await sendCalled;
    await new Promise<void>((resolve) => setTimeout(resolve, 0));
    events.push("next task");
    expect(events).toEqual(["send", "answer", "next task"]);
    const r = await answer;
    expect(r.status).toBe(200);
    expect(new Uint8Array(await r.arrayBuffer())).toEqual(distBytes("/llms.txt"));
    expect(waited).toHaveLength(1);
    const state = await Promise.race([
      (waited[0] as Promise<unknown>).then(() => "settled"),
      Promise.resolve("pending"),
    ]);
    expect(state).toBe("pending");
  });

  it("row 4: survives a failed send, with no retry", async () => {
    for (const answer of [
      async (): Promise<Response> => {
        throw new TypeError("network down");
      },
      async () => new Response("no", { status: 500 }),
    ]) {
      const sent = stubOutbound(answer);
      const r = await viaWorker(get("/llms.txt"));
      expect(r.status).toBe(200);
      expect(new Uint8Array(await r.arrayBuffer())).toEqual(distBytes("/llms.txt"));
      expect(sent).toHaveLength(1);
      vi.restoreAllMocks();
    }
  });

  it("row 5: never shows the secret", async () => {
    const spies = (["log", "info", "warn", "error", "debug", "trace"] as const).map((m) =>
      vi.spyOn(console, m).mockImplementation(() => {}),
    );
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      throw new Error(`fetch failed: ${String(input instanceof Request ? input.url : input)}`);
    });
    const r = await viaWorker(get("/llms.txt"));
    expect(globalThis.fetch).toHaveBeenCalledTimes(1);
    for (const s of spies) expect(s).not.toHaveBeenCalled();
    expect(r.status).toBe(200);
    expect(JSON.stringify([...r.headers])).not.toContain(SECRET);
    expect(await r.text()).not.toContain(SECRET);
  });

  it("row 6: counts no miss, and no invented path (ruling G3)", async () => {
    const sent = stubOutbound(async () => new Response(null, { status: 204 }));
    const page404 = distBytes("/404.html");
    for (const path of [
      "/prompts/nope.txt",
      "/docs/reset/abc123tokenvalue/index.md",
      "/llms-abc123.txt",
    ]) {
      const r = await SELF.fetch(url(path));
      expect(r.status, path).toBe(404);
      expect(new Uint8Array(await r.arrayBuffer()), path).toEqual(page404);
    }
    expect(sent).toEqual([]);
  });

  it("row 6: counts no invented path that an asset rule answers with 200 (ruling G3)", async () => {
    const spy = spySink();
    const always200 = {
      ...ENV,
      ASSETS: { fetch: async () => new Response("rewritten", { status: 200 }) },
    } as unknown as Env;
    const w = createWorker({ createSink: spy.make });
    for (const path of [
      "/docs/reset/abc123tokenvalue/index.md",
      "/llms-abc123.txt",
      "/prompts/abc123token.txt",
      "/.git/index.md",
    ]) {
      const { ctx } = testContext();
      expect((await w.fetch(get(path), always200, ctx)).status, path).toBe(200);
    }
    expect(spy.send).not.toHaveBeenCalled();
    // The control: a real agent file with the same 200 is counted.
    const { ctx } = testContext();
    await w.fetch(get("/llms.txt"), always200, ctx);
    expect(spy.send).toHaveBeenCalledTimes(1);
  });

  it("row 7: counts nothing outside the list", async () => {
    const spy = spySink();
    const w = createWorker({ createSink: spy.make });
    for (const path of ["/", "/docs/start/", ENV.ASTRO_PATH]) {
      const { ctx, waited } = testContext();
      expect((await w.fetch(get(path), ENV, ctx)).status, path).toBe(200);
      expect(waited, path).toEqual([]);
    }
    expect(spy.send).not.toHaveBeenCalled();
    const { ctx } = testContext();
    await w.fetch(get("/robots.txt"), ENV, ctx);
    expect(spy.send).toHaveBeenCalledTimes(1);
  });

  it("row 8: sends the right event", async () => {
    const sent = stubOutbound(async () => new Response(null, { status: 204 }));
    const r = await viaWorker(get("/docs/start/index.md?x=1", { "User-Agent": "ClaudeBot/1.0" }));
    expect(r.status).toBe(200);
    expect(sent).toHaveLength(1);
    const [call] = sent;
    expect(call?.method).toBe("POST");
    const target = new URL(call?.url ?? "");
    expect(target.origin + target.pathname).toBe(MEASUREMENT_ENDPOINT);
    expect([...target.searchParams]).toEqual([
      ["measurement_id", MEASUREMENT_ID],
      ["api_secret", SECRET],
    ]);
    expect(JSON.parse(call?.body ?? "")).toEqual({
      client_id: "20261212.4",
      events: [
        {
          name: "agent_fetch",
          params: {
            path: "/docs/start/index.md",
            file_kind: "markdown",
            client: "ClaudeBot",
            status: 200,
          },
        },
      ],
    });
  });

  it("row 9: runs with no secret, and with a secret of white space (review M3)", async () => {
    const sent = stubOutbound(async () => new Response(null, { status: 204 }));
    const { GA_API_SECRET: _drop, ...noSecret } = ENV;
    for (const e of [
      noSecret as Env,
      { ...ENV, GA_API_SECRET: "" },
      { ...ENV, GA_API_SECRET: " \t\n " },
      { ...ENV, GA_MEASUREMENT_ID: "  " },
    ]) {
      const r = await viaWorker(get("/llms.txt"), e);
      expect(r.status).toBe(200);
      expect(new Uint8Array(await r.arrayBuffer())).toEqual(distBytes("/llms.txt"));
    }
    expect(sent).toEqual([]);
    expect(createSink({ GA_MEASUREMENT_ID: MEASUREMENT_ID, GA_API_SECRET: "   " })).toBeNull();
    expect(createSink({ GA_MEASUREMENT_ID: " ", GA_API_SECRET: SECRET })).toBeNull();
    // A value with white space around it sends the value with no white space.
    const padded = await viaWorker(get("/llms.txt"), {
      ...ENV,
      GA_MEASUREMENT_ID: ` ${MEASUREMENT_ID}\n`,
      GA_API_SECRET: ` ${SECRET} `,
    });
    expect(padded.status).toBe(200);
    expect(sent).toHaveLength(1);
    expect([...new URL(sent[0]?.url ?? "").searchParams]).toEqual([
      ["measurement_id", MEASUREMENT_ID],
      ["api_secret", SECRET],
    ]);
  });

  it("counts a GET only: HEAD and a refused method pass through and send nothing", async () => {
    const sent = stubOutbound(async () => new Response(null, { status: 204 }));
    for (const method of ["HEAD", "POST", "PUT", "DELETE", "OPTIONS"]) {
      const init: RequestInit =
        method === "POST" || method === "PUT" ? { method, body: "x" } : { method };
      const direct = await seen(await ENV.ASSETS.fetch(new Request(url("/llms.txt"), init)));
      expect(await seen(await SELF.fetch(new Request(url("/llms.txt"), init))), method).toEqual(
        direct,
      );
    }
    expect(sent).toEqual([]);
  });

  it("never fails an answer when the sink cannot be made", async () => {
    const w = createWorker({
      createSink: () => {
        throw new Error("no sink");
      },
    });
    const { ctx, waited } = testContext();
    const r = await w.fetch(get("/llms.txt"), ENV, ctx);
    expect(r.status).toBe(200);
    expect(new Uint8Array(await r.arrayBuffer())).toEqual(distBytes("/llms.txt"));
    expect(waited).toEqual([]);
  });

  // Review M4: each step of the count, also the rule of the event, runs inside
  // the try. A later path rule that throws (such as decodeURIComponent on a bad
  // escape) must give the reader the answer of the assets unchanged.
  it("never fails an answer when the rule of the event throws", async () => {
    const spy = spySink();
    const w = createWorker({
      createSink: spy.make,
      classify: () => {
        throw new URIError("URI malformed");
      },
    });
    const { ctx, waited } = testContext();
    const r = await w.fetch(get("/llms.txt"), ENV, ctx);
    const direct = await ENV.ASSETS.fetch(get("/llms.txt"));
    expect(await seen(r)).toEqual(await seen(direct));
    expect(r.status).toBe(200);
    expect(waited).toEqual([]);
    expect(spy.send).not.toHaveBeenCalled();
  });

  it("serves no manifest and no ignore file", async () => {
    for (const path of ["/count-manifest.json", "/.assetsignore"])
      expect((await SELF.fetch(url(path))).status, path).toBe(404);
    expect(COUNTED).toContain("/llms.txt");
    expect(COUNTED).not.toContain("/count-manifest.json");
  });
});

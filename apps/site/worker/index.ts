/**
 * The Worker script of the site (plan 2026-12-12-site-analytics, Task 4).
 *
 * Cloudflare runs it first only for the paths of `assets.run_worker_first` in
 * wrangler.jsonc: the count patterns of src/data/site-analytics.ts. Each other
 * request, such as each HTML page, is a static asset request that runs no
 * script (fact P9).
 *
 * The script serves the answer of the assets as it is: the same status, the
 * same headers, and the same body. It changes no header. The rules of
 * dist/_headers stay on the answer, because the assets add them to the answer
 * of the ASSETS binding too (U5, proven by the pool tests).
 *
 * Then it counts the read. It counts a GET whose answer is 200 and whose path
 * is a row of dist/count-manifest.json, the files of the build (ruling G3). The
 * count is of full reads only (ruling G4):
 * - A HEAD is not counted: its answer has no body, so the client read no file.
 * - A 304 is not counted: the client already holds the file from an earlier
 *   read, and only asks if it changed. The analytics page says that a cached
 *   read is not counted.
 * - A 404 and an invented path are not counted: no file of the build was read.
 * The send goes to ctx.waitUntil, and the script never awaits it. So a slow,
 * failed, or hung send never delays or changes an answer. Each step of the
 * count runs inside the try: a fault in the count drops the count, never the
 * answer (review M4). The script holds no console call: a log would hold the
 * IP and the user-agent.
 */
import COUNTED_PATHS from "#count-manifest";
import { classify } from "./count.ts";
import { createSink, type SinkEnv } from "./sink.ts";

/** The bindings of the Worker: the assets, the var of the id, and the secret (if set). */
export interface Env extends SinkEnv {
  ASSETS: Fetcher;
}

/** The paths that the Worker counts: the agent files of the build. */
const COUNTED: ReadonlySet<string> = new Set(COUNTED_PATHS);

/**
 * The event of an answer, or null. The manifest gate is here; the rule of the
 * method and of the status (GET with 200 only, ruling G4) is in classify, the
 * one source of that rule.
 */
function countable(request: Request, response: Response, rule: typeof classify) {
  if (!COUNTED.has(new URL(request.url).pathname)) return null;
  return rule(request, response.status);
}

/**
 * The handler of the Worker. A test gives its own `createSink`, and can give
 * its own `classify` (the rule of the event) to prove that a fault of the rule
 * stays inside the try.
 */
export function createWorker(deps: { createSink: typeof createSink; classify?: typeof classify }) {
  const rule = deps.classify ?? classify;
  return {
    async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
      const response = await env.ASSETS.fetch(request);
      try {
        const event = countable(request, response, rule);
        const sink = event === null ? null : deps.createSink(env);
        if (event !== null && sink !== null) ctx.waitUntil(sink.send(event));
      } catch {
        // The count is a help for the owner, not a part of the answer: drop it.
      }
      return response;
    },
  } satisfies ExportedHandler<Env>;
}

export default createWorker({ createSink });

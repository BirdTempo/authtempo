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
 * is a row of dist/count-manifest.json, the files of the build (ruling G3). A
 * HEAD, a 304, a 404, and an invented path send nothing. The send goes to
 * ctx.waitUntil, and the script never awaits it. So a slow, failed, or hung
 * send never delays or changes an answer. A fault in the count drops the count,
 * never the answer. The script holds no console call: a log would hold the IP
 * and the user-agent.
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

/** The event of an answer, or null: only a counted file with status 200 is a read. */
function countable(request: Request, response: Response) {
  if (response.status !== 200) return null;
  if (!COUNTED.has(new URL(request.url).pathname)) return null;
  return classify(request, response.status);
}

/** The handler of the Worker. A test gives its own `createSink`. */
export function createWorker(deps: { createSink: typeof createSink }) {
  return {
    async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
      const response = await env.ASSETS.fetch(request);
      try {
        const event = countable(request, response);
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

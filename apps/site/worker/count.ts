/**
 * The count of agent file reads (plan 2026-12-12-site-analytics, Task 3).
 *
 * This module is the seam. It decides what is counted, and it builds a neutral
 * event. It names no service: a sink turns the event into the call of one
 * service (worker/sink.ts picks the sink). A new service plugs into the same
 * two calls, `createSink(env)` and `sink.send(event)`.
 *
 * The event holds the event name, the path with no query and no fragment, the
 * kind of file, a client class from a fixed list, and the status, which is
 * always 200: only a full read is counted (ruling G4). It never
 * holds an IP, a part of the user-agent, a query, a cookie, a referrer, another
 * header value, or an id of a person. The site does not honour Global Privacy
 * Control (owner ruling Q5 of 2026-12-12), so no header changes the count.
 *
 * The module uses Web APIs only, so it runs in the Worker and in Node.
 */
import { COUNT_EVENT, CRAWLER_CLASSES, type FileKind } from "../src/data/site-analytics.ts";

/**
 * One full read of an agent file. Each value comes from a fixed set or from the
 * checked path. `status` is always 200 (ruling G4): it states that the answer
 * was the whole file, and a sink sends it as one of the four values of the page.
 */
export interface CountEvent {
  name: typeof COUNT_EVENT;
  path: string;
  kind: FileKind;
  client: string;
  status: 200;
}

/** The place where an event goes. `send` never rejects, and it ends in a short time. */
export interface CountSink {
  send(event: CountEvent): Promise<void>;
}

/**
 * The most characters of `path` in an event. A short value fits each sink:
 * the first sink of this site takes at most 100 characters for a value. No real
 * agent file has a longer path, so a longer path is a miss of the assets.
 */
export const PATH_MAX = 100;

/**
 * One segment of a path that the count accepts: letters, digits, `.`, `_`,
 * `~`, and `-`. Each agent file of the site has such a path. A path with each
 * other character (a control character, a space, or a `%` escape) has no kind,
 * so no event holds it, and a cut at PATH_MAX never splits an escape.
 */
const SEGMENT = "[A-Za-z0-9._~-]+";

/** The kinds in the order of the test. The first match wins. */
const KINDS: readonly (readonly [RegExp, FileKind])[] = [
  [/^\/llms\.txt$/, "llms"],
  [/^\/llms-full\.txt$/, "llms_full"],
  [/^\/llms-[a-z0-9-]+\.txt$/, "llms_group"],
  [new RegExp(`^(?:/${SEGMENT})*/index\\.md$`), "markdown"],
  [new RegExp(`^/prompts/${SEGMENT}\\.txt$`), "prompt"],
  [/^\/robots\.txt$/, "robots"],
  [/^\/agent\/index\.json$/, "agent_index"],
];

/** The kind of agent file at `pathname`, or null for each other path. */
export function fileKind(pathname: string): FileKind | null {
  for (const [pattern, kind] of KINDS) if (pattern.test(pathname)) return kind;
  return null;
}

/** The crawler names, the longest first, so `Applebot-Extended` wins over `Applebot`. */
const BY_LENGTH: readonly (readonly [string, string])[] = [...CRAWLER_CLASSES]
  .sort((a, b) => b.length - a.length)
  .map((name) => [name.toLowerCase(), name] as const);

/**
 * The coarse class of a client: the longest crawler name that the header
 * holds, else `browser` for a header that starts with `Mozilla/`, else `other`.
 * The compare is in lower case. The result is always a name of CLIENT_CLASSES,
 * so no part of the header leaves this function.
 */
export function clientClass(userAgent: string | null): string {
  if (userAgent === null) return "other";
  const ua = userAgent.toLowerCase();
  for (const [lower, name] of BY_LENGTH) if (ua.includes(lower)) return name;
  return ua.startsWith("mozilla/") ? "browser" : "other";
}

/**
 * The event of one answer, or null when the answer is no full read of an agent
 * file: a method that is not GET, a status that is not 200, or a path with no
 * kind. The count is of full reads only (ruling G4, 2026-12-13): a HEAD has no
 * body, and a 304 means that the client already holds the file from an earlier
 * read. The path is the pathname only, so no query and no fragment reach the event.
 */
export function classify(request: Request, status: number): CountEvent | null {
  if (request.method !== "GET") return null;
  if (status !== 200) return null;
  const pathname = new URL(request.url).pathname;
  const kind = fileKind(pathname);
  if (kind === null) return null;
  return {
    name: COUNT_EVENT,
    path: pathname.slice(0, PATH_MAX),
    kind,
    client: clientClass(request.headers.get("User-Agent")),
    status,
  };
}

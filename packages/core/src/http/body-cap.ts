import { ipKey } from "../limiter/ip-key.js";
import { readCappedOutcome } from "../primitives/read-capped.js";
import type { RouteKey } from "./route-list.js";

/**
 * The request body limits of core (rulings 43 and 46 of the 12j lane). The
 * limits are our own, so no platform limit holds them alone. A cap must
 * also hold under the memory of a Workers isolate (128 MB for all its
 * requests), not only bound the bytes. A parse of 8 MiB of `[[[...]]]`
 * keeps 236 MB, so one global cap of 8 MiB let one body stop an isolate.
 *
 * The derivation, done 2026-10-30. `body-cap.test.ts` walks the body schema
 * of each route of `ROUTE_CONTRACT` and computes its largest valid body. It
 * takes each `max` of length and of items, and 3 bytes for each UTF-16 unit
 * of a string. A character that is not a control character takes at most 3
 * bytes in UTF-8. A form value takes 9 bytes for each unit (`%XX%XX%XX`).
 * The count leaves out two forms of 6 bytes for one unit. The first is the
 * `\u` escape of a control character other than a line break or a tab. The
 * second is the `\u` escape of each unit that is not ASCII from an
 * ASCII-only encoder. The default of Python's `json.dumps` is such an
 * encoder. No field of a route holds a control character in normal use. A
 * body of such an encoder can take up to twice the count. When most of its
 * text is not ASCII, it can pass the cap and answer 413: such a client must
 * send UTF-8 for long text.
 *
 * Each route gets the next power of two above its own largest valid body,
 * and at least `BODY_CAP_FLOOR`. The test emits the table and fails when a
 * route is above its cap or when a cap is not its derived value.
 */
export const BODY_CAP_FLOOR = 65_536;

/**
 * The routes whose cap is above `BODY_CAP_FLOOR`, from the derivation of
 * 2026-10-30. `POST /social/apple/callback`: 132 537 bytes. The two SSO
 * connection writes: 4 705 416 bytes (`idpMetadata`, `certificates`, and
 * the `mfa` lists). That derivation gave 4 705 616 bytes. On 2026-11-01
 * plan 12l moved the id of the update into its query, so its largest body
 * lost 200 bytes. Every other route has a largest body of at most 55 629
 * bytes (`POST /reauth`). The SSO writes read the body after the session
 * check, the limit of the user, and the manager guard (`managedLargeCall`
 * in routes/sso.ts, plan 12l).
 *
 * `POST /sso/setup/connection` (plan 13a Task 11, ruling R5): the draft takes the IdP fields of
 * the connection write and no owner key (`mfa` and `scimRoles` are owner keys). Its largest body
 * is 2 332 941 bytes (`idpMetadata` and `certificates`), so the next power of two is 4 MiB. The
 * route reads the body after the setup cookie check (`setupSessionRoute`), so a caller with no
 * live cookie reads no byte. Its reads count on the client of the address, as an anonymous read.
 */
export const BODY_CAPS: Readonly<Partial<Record<RouteKey, number>>> = Object.freeze({
  "POST /social/apple/callback": 262_144,
  "POST /sso/setup/connection": 4_194_304,
  "POST /sso/connections/create": 8_388_608,
  "POST /sso/connections/update": 8_388_608,
});

/**
 * The largest cap of any route. No binding buffers a body before core: each
 * passes the raw stream, and core reads at most the cap of the route. The
 * Fastify binding sets no `bodyLimit` (ruling 51 Low 1 of the 12j lane). A
 * host limit before core, such as `BODY_SIZE_LIMIT` of SvelteKit's Node
 * adapter, must allow this value, or the host refuses a valid SSO write.
 */
export const REQUEST_BODY_MAX = 8_388_608;

/**
 * The deepest nesting of `[` and `{` that a JSON body may have. The deepest
 * schema is 4 (`POST /oauth/register`: the body, `jwks`, `keys`, one key).
 * The margin is 12 for the nodes that no schema bounds. A passkey response
 * holds the extension outputs of the client: `prf.results.first` nests 3
 * more levels. A JWK may hold an array. The `metadata` of an organization
 * or of an API token is a record of any values. That record is at depth 2
 * of its body, so its values nest at most 14 levels. A deeper value answers
 * `invalid_body` (ruling 51 Low 5 of the 12j lane). No release exists, so
 * no stored row holds a deeper value. The test holds each number.
 */
export const BODY_DEPTH_MAX = 16;

/**
 * The most items of a JSON body: each `[`, `{`, and `,` outside a string.
 * The largest valid body has 229 items by the schema (the SSO connection
 * update), 328 with `scimRoles` at its engine bound of 100 entries. It had
 * 230 and 329 until plan 12l moved the id of the update into its query on
 * 2026-11-01. The next power of two is 512. The limit is 8 times that, for
 * the nodes that no schema bounds. Such nodes are a passkey response, a JWK
 * set, and the keys that an object that is not strict ignores. Each item
 * makes at most one value, so a parsed body holds at most this many values
 * beside its strings. So an 8 MiB body of empty arrays cannot exhaust a
 * 128 MB isolate.
 */
export const BODY_ITEMS_MAX = 4096;

/**
 * The most pairs of a form body. A form has one more pair than its `&`
 * separators, as `URLSearchParams` splits the text (ruling 51 Major 1 of the
 * 12j lane). Node's `URLSearchParams` takes time of the pairs times the
 * length for a key with no `=`. A form of 540 759 pairs of `a&` at
 * `SAML_FORM_MAX` took 5.2 s. A form of `=&` pairs kept 64 to 80 MB of
 * heap. The derivation, done 2026-10-30: the form route with the most
 * fields is `POST /oauth/token`, 12. The next power of two is 16. The limit
 * is 8 times that, as for the items, for the fields that a client adds and
 * a route ignores. At 128 a form of `SAML_FORM_MAX` in 128 pairs of
 * long keys with no `=` parses in about 2 ms on Node 26. A run of
 * 2026-10-30 took 1.4 ms. The derivation again, 2026-11-27 (plan 14a Task
 * 5): the token exchange takes the token route to 19 fields. The next power
 * of two is 32, so the limit is 256. A run of 2026-11-27 (Node 26.10, load
 * 15) parsed 256 such pairs in 2.2 ms, and 128 pairs in 1.2 ms (median of
 * 7). Task 7 (2026-11-27) adds `target_client_id` and `dpop_jkt`: 21 fields,
 * the next power of two is still 32, and the limit stays 256. The pair count
 * does not bound each cost. One key
 * of `+` at `SAML_FORM_MAX` parses in 23 to 27 ms and peaks at 60 MB of
 * heap. Node turns each `+` into a space (ruling 59 Low 2). The `form-plus`
 * shape of `body-memory.test.ts` bounds that heap.
 */
export const FORM_PAIRS_MAX = 256;

/**
 * The most bytes that the request reads above the floor may hold at once in
 * one isolate. These are the reads of `BODY_CAPS`, of the SAML ACS form, and
 * of the SCIM body (ruling 51 Minor 2 of the 12j lane). The limit of the
 * SSO writes bounds their rate, not how many run at once. A read past its
 * half of the budget answers 503 `body_busy` with `Retry-After`. A read
 * counts the bytes that it holds, so a small body at a route of a large cap
 * holds little.
 *
 * The derivation, measured 2026-10-30 with Node 26.10.0 at a load of about
 * 4. A child with a heap of 128 MB ran K reads of 8 MiB at once in chunks of
 * 64 KiB (`body-memory-child.mjs budget K`). With no budget, the live heap
 * and array buffers grew with K. Sampled after a GC, the growth was 11 MB
 * for K = 1, 35 MB for 4, and 68 MB for 8. It was 132 MB for 16 and 245 MB
 * for 30. Each read in flight holds about 8 MB of chunks, so a heap limit
 * cannot see this memory. Sampled with no GC, the garbage of the reads that
 * ended counts too. A budget of 4 reads held the live growth at 36 MB. But
 * its growth with garbage reached 112 to 118 MB over a base of 21 MB, past
 * the 128 MB of an isolate. A budget of 2 reads holds the live growth at
 * 20 MB. It holds the growth with garbage at 97 MB or less for every K up to
 * 60. So the budget is 2 reads of `REQUEST_BODY_MAX`. `body-memory.test.ts`
 * runs the budget's reads at once and one more, and a burst of 30, and
 * measures them.
 *
 * The budget is two halves that do not lend bytes to each other (ruling 66
 * Major 1 of the 12j lane). `LARGE_READ_USER_BUDGET` is for the reads of
 * signed-in users, and `LARGE_READ_ANON_BUDGET` is for every other read. The
 * two halves add up to the budget, and the test holds it.
 */
export const LARGE_READ_BUDGET = 2 * 8_388_608;

/**
 * The most bytes that the large reads of signed-in users hold at once in
 * one isolate. It is half of `LARGE_READ_BUDGET` (ruling 66 Major 1 of the
 * 12j lane). A read counts here when its client is a user (`user:<id>`),
 * which `managedLargeCall` and `countSsoLargeRead` bind after the session
 * check (plan 12l). Each user may hold up to the cap of its read in this half
 * (`largeShareOf`). So the reads of any count of accounts cannot reach the
 * other half: SAML sign-in, the Apple callback, and SCIM writes keep it.
 *
 * The derivation, done 2026-10-30. Before the halves, two free accounts
 * each held 8 MiB of one SSO write for 64 s. Together they filled the
 * budget (Major 1 of rr-12j-bodycap4). Half of the budget is 8 MiB, the cap
 * of an SSO write. So this half holds one SSO write of the largest valid
 * body (4 705 416 bytes since plan 12l). A second such write at the same
 * time answers 503, and its client sends it again after `Retry-After`. One
 * account that stalls a write holds this half for at most 32 s
 * (`LARGE_READ_USER_MIN_RATE`). It runs one read at a time
 * (`LARGE_READS_PER_USER`), 6 times in an hour. The hour limit is
 * `SSO_LARGE_READ_PER_USER` in routes/sso.ts (ruling 69 of the 12j lane).
 */
export const LARGE_READ_USER_BUDGET = 8_388_608;

/**
 * The most large reads that one signed-in user runs at once (ruling 69 of
 * the 12j lane). A second read of the same user, while one runs, answers
 * 503 `body_busy` before any byte.
 *
 * The derivation, done 2026-10-30. The user half holds one SSO write of the
 * cap, and a person who sets up SSO sends one write at a time. So a second
 * read of one account at once serves no setup. Three rules bound one
 * account: one read at a time, `LARGE_READ_USER_MIN_RATE`, and the limit of
 * 6 reads per hour. So an account holds the user half at most 6 times in an
 * hour, each time for at most 32 s.
 */
export const LARGE_READS_PER_USER = 1;

/**
 * The most bytes that every other large read holds at once in one isolate.
 * It is the other half of `LARGE_READ_BUDGET` (ruling 66 Major 1 of the 12j
 * lane). A read counts here when its client is an IP (`ip:<key>`), or when
 * no bind names its client. So stalled anonymous posts cannot reach the
 * half of the users, and the SSO write of a signed-in user still reads.
 *
 * The derivation, done 2026-10-30. 8 MiB holds 7 SAML forms of
 * `SAML_FORM_MAX` (1 081 519 bytes), 32 Apple callbacks at their cap, or 8
 * SCIM bodies at once. Each of these reads ends within 10 s
 * (`largeReadDeadlineMs`). So 2 IPs that each hold `LARGE_READ_SHARE` fill
 * this half for 10 s, and must send 8 MiB each 10 s to keep it full. The
 * limits page states this residual limit. Ruling 69 of the 12j lane
 * corrects the 4 keys at 16 MiB of ruling 66 to these 2 keys at 8 MiB. The
 * client with no IP is one such key (ruling 69).
 */
export const LARGE_READ_ANON_BUDGET = 8_388_608;

/** The seconds of `Retry-After` of `body_busy`: a large read in flight ends within about this time. */
export const BODY_BUSY_RETRY_SECONDS = 1;

/**
 * The longest time that a read above the floor waits for its next chunk
 * (ruling 59 Major 1 of the 12j lane). Past it, the read stops, frees its
 * bytes of the budget, and answers 408 `body_timeout`. Before this limit, a
 * client that sent most of a large body and stalled held its bytes of the
 * budget while its socket lived. Fastify 5.12.5 sets no request timeout,
 * and the Node http server ends a request only after 300 s.
 *
 * The derivation, done 2026-10-30. A client at `LARGE_READ_MIN_RATE` sends
 * a chunk of 64 KiB each 0.5 s. A TCP sender that loses a segment tries
 * again after 1 s, then 2 s, then 4 s. RFC 6298 sections 2.1 and 5.5 set an
 * initial timeout of 1 s, which doubles at each loss. So three lost tries
 * in a row take 7 s, and 10 s keeps a margin over them.
 */
export const LARGE_READ_IDLE_MS = 10_000;

/**
 * The slowest rate, in bytes per second, at which a read above the floor
 * may arrive in all. Ruling 59 Major 1 of the 12j lane sets it. A read
 * must end within the time of its cap at this rate, and at least within
 * `LARGE_READ_DEADLINE_FLOOR_MS` (`largeReadDeadlineMs`). Past it, the read
 * stops as at the idle limit. So a client that sends a byte each few
 * seconds cannot hold its bytes of the budget for long.
 *
 * The derivation, done 2026-10-30. 128 KiB per second is 1 Mbit/s, the
 * upload rate of a slow mobile link. At this rate a SAML form of
 * `SAML_FORM_MAX` (1 081 519 bytes) takes 8.3 s of its 10 s. A client that
 * is slower than this for a large body gets 408. The reads of a signed-in
 * user take `LARGE_READ_USER_MIN_RATE` in place of this rate.
 */
export const LARGE_READ_MIN_RATE = 131_072;

/**
 * The slowest rate, in bytes per second, at which a large read of a
 * signed-in user may arrive in all. Ruling 69 of the 12j lane sets it. Such
 * a read is an SSO connection write: no other route above the floor reads
 * after a session check.
 *
 * The derivation, done 2026-10-30. At `LARGE_READ_MIN_RATE`, one free
 * account that stalled a write of the cap held the user half for 64 s. At
 * 256 KiB per second (2 Mbit/s), a write of the cap (8 MiB) takes 32 s. The
 * largest valid write (4 705 416 bytes since plan 12l) takes 18 s. So
 * one stall holds the user half for at most 32 s. An admin whose link is
 * slower than this gets 408 for a large write, and the limits page says so.
 */
export const LARGE_READ_USER_MIN_RATE = 262_144;

/**
 * The least time that a read above the floor may take in all. It is the
 * idle limit, so a read of a small cap never ends sooner than a read that
 * only waits. The SAML form, the Apple callback, and the SCIM body each get
 * this time. An SSO connection write of a user gets 32 s (2026-10-30,
 * ruling 69).
 */
export const LARGE_READ_DEADLINE_FLOOR_MS = 10_000;

/**
 * The longest time in ms that a large read of a signed-in user may take
 * with no spend (ruling 79 of the 12j lane). A read that takes longer runs
 * the work that `bindSlowRead` bound to its request. It runs it at each
 * end: whole, 408 `body_timeout`, a closed socket, or past its cap. At an
 * SSO connection write, that work spends the rest of the user's window of
 * `sso-large-read:user` (`spendLargeReads` in routes/sso.ts). Before this
 * rule only a 408 spent. A client that sent its last bytes just before the
 * deadline, or closed its socket, held the user half for 32 s for free.
 *
 * The derivation, done 2026-10-31. The largest valid SSO connection write,
 * 4 705 416 bytes since plan 12l, takes 4.5 s at 1 MiB per second
 * (8 Mbit/s). A time of 8 s keeps a margin over it. It is less than
 * `LARGE_READ_IDLE_MS` and `LARGE_READ_DEADLINE_FLOOR_MS`, so each 408 of
 * a large read takes longer. A read that spends nothing holds the user half
 * for at most 8 s. An admin on a slower link still gets a write that takes
 * longer. Only the next large write of the account waits for the next
 * window.
 */
export const LARGE_READ_SLOW_MS = 8_000;

/**
 * The link rate in bytes per second of the derivation of
 * `LARGE_READ_SLOW_MS` (ruling 84 Low 2 of the 12j lane). It is 1 MiB per
 * second, 8 Mbit/s. No read uses it. The limits page states this rate and
 * the time of the largest valid write at it. The facts test of the site
 * holds both numbers to this value and to `largestBodies` of
 * test/body-limits.ts.
 *
 * The derivation, done 2026-10-31. The largest valid SSO connection write is
 * 4 705 416 bytes since plan 12l. At this rate it takes 4.5 s, so
 * `LARGE_READ_SLOW_MS`, 8 s, keeps a margin over it.
 */
export const LARGE_READ_SLOW_LINK_RATE = 1_048_576;

/**
 * The time in ms that a whole read above the floor of a cap of `cap` bytes
 * may take at `rate` bytes per second. The rate is `LARGE_READ_MIN_RATE`
 * for a read before a session, and `LARGE_READ_USER_MIN_RATE` for a read of
 * a user.
 */
export function largeReadDeadlineMs(cap: number, rate: number = LARGE_READ_MIN_RATE): number {
  return Math.max(LARGE_READ_DEADLINE_FLOOR_MS, Math.ceil((cap * 1000) / rate));
}

/**
 * The most bytes that the large reads of one IP hold at once (rulings 59
 * and 66 Major 1 of the 12j lane). It is a quarter of `LARGE_READ_BUDGET`,
 * half of `LARGE_READ_ANON_BUDGET`. A client is its IP for a read before a
 * session (`bindBodyClient`). A read past the share of its IP answers 503
 * `body_busy`, as a read past its half does. So 16 stalled posts of one IP
 * hold at most half of the anonymous half, and the other IPs keep the rest.
 * A user has no such share: it may hold the cap of its read in its half.
 * A request with no client IP, `ip:unknown`, takes this share as one IP
 * does (ruling 69 of the 12j lane).
 *
 * The derivation, done 2026-10-30. 4 MiB is 3 SAML forms of
 * `SAML_FORM_MAX` (1 081 519 bytes), 16 Apple callbacks, or 4 SCIM bodies
 * from one IP at once.
 */
export const LARGE_READ_SHARE = 4_194_304;

/**
 * The bytes that `client` may hold in a read of `cap`. A user may hold the
 * cap. Every other client, an IP or the one client with no IP, may hold
 * `LARGE_READ_SHARE` (ruling 69 of the 12j lane).
 */
export function largeShareOf(client: string, cap: number): number {
  return isUserClient(client) ? cap : LARGE_READ_SHARE;
}

/** The client of a read before a session from `ip`: `ip:` and the key of `ipKey`, as the limiter keys an IP. */
export function ipBodyClient(ip: string | null): string {
  return `ip:${ipKey(ip)}`;
}

/**
 * The client of a request with no client IP, or with no bind: `ip:unknown`,
 * as the limiter keys it. It takes the share of one IP, and its reads count
 * in the anonymous half (ruling 69 of the 12j lane). On a host with no
 * `clientIp`, every request without the header is this one client of 4 MiB.
 * So one caller with no header holds at most that share, and the clients
 * with an IP key keep the rest of the half. Ruling 66 gave it no share, and
 * one such caller then filled the anonymous half alone.
 */
const UNKNOWN_CLIENT = ipBodyClient(null);

/**
 * The start of the client of a signed-in user. The manager routes of
 * routes/sso.ts (`managedCall` and `managedLargeCall`) and
 * `countSsoLargeRead` bind `user:<id>` (plan 12l).
 */
const USER_CLIENT = "user:";

/** True when the reads of `client` count in `LARGE_READ_USER_BUDGET`, else in `LARGE_READ_ANON_BUDGET`. */
function isUserClient(client: string): boolean {
  return client.startsWith(USER_CLIENT);
}

/** The bytes that each half of the budget allows (ruling 66). */
const HALF_BUDGET = { user: LARGE_READ_USER_BUDGET, anon: LARGE_READ_ANON_BUDGET } as const;

/** The bytes that the reads above the floor of each half hold now, in this isolate. */
const heldIn = { user: 0, anon: 0 };

/** The bytes that the reads above the floor of each client hold now. An entry goes at 0. */
const heldBy = new Map<string, number>();

/** The large reads that each user runs now (`LARGE_READS_PER_USER`). An entry goes at 0. */
const readsOf = new Map<string, number>();

/** True when `client` is a user that runs all the large reads that it may run at once. */
function userReadsFull(client: string): boolean {
  return isUserClient(client) && (readsOf.get(client) ?? 0) >= LARGE_READS_PER_USER;
}

/** The cap of a route: its entry of `BODY_CAPS`, else the floor. */
export function bodyCapOf(key: RouteKey | undefined): number {
  return (key === undefined ? undefined : BODY_CAPS[key]) ?? BODY_CAP_FLOOR;
}

/** The route of each request that the router dispatches. A body read takes the cap of its route. */
const ROUTE_OF = new WeakMap<Request, RouteKey>();

/**
 * Binds `request` to the route that serves it, so `readBodyText` reads at
 * most the cap of that route. The router calls it before each handler. A
 * request with no route reads at most `BODY_CAP_FLOOR`.
 */
export function bindBodyRoute(request: Request, key: RouteKey | undefined): void {
  if (key !== undefined) ROUTE_OF.set(request, key);
}

/** The cap of the body of `request`, by the route that the router bound to it. */
export function bodyCapOfRequest(request: Request): number {
  return bodyCapOf(ROUTE_OF.get(request));
}

/** The client of each request, for its share of the budget. */
const CLIENT_OF = new WeakMap<Request, string>();

/**
 * Binds `request` to its client for the large reads. The router binds
 * `ip:<key>` before each handler (the key of `ipKey`), and a session check
 * binds `user:<id>`. The reads of a user count in
 * `LARGE_READ_USER_BUDGET`, the others in `LARGE_READ_ANON_BUDGET`. A later
 * bind takes the place of an earlier one.
 */
export function bindBodyClient(request: Request, client: string): void {
  CLIENT_OF.set(request, client);
}

/**
 * The client of `request` for its half and its share of the budget. A
 * request with no bind is `ip:unknown`, the client with no IP, whose reads
 * count in the anonymous half.
 */
export function bodyClientOf(request: Request): string {
  return CLIENT_OF.get(request) ?? UNKNOWN_CLIENT;
}

/** The work of each request at the end of a slow large read (`bindSlowRead`). */
const SLOW_OF = new WeakMap<Request, () => Promise<void>>();

/**
 * Binds `request` to `onSlow` (rulings 75 and 79 of the 12j lane). A large
 * read of a user of the request runs it at its end when the read took more
 * than `LARGE_READ_SLOW_MS`. It runs at each end: whole, 408, a closed
 * socket, or past its cap. `managedLargeCall` and `countSsoLargeRead` bind
 * it for an SSO connection write (plan 12l). There it spends the rest of
 * the user's large reads in the window of `sso-large-read:user`. A read
 * that ends within that time, and a read that cannot start, never run it.
 */
export function bindSlowRead(request: Request, onSlow: () => Promise<void>): void {
  SLOW_OF.set(request, onSlow);
}

/**
 * A request body past the cap of its route, or a body that could not be
 * read. The router answers it 413 `body_too_large` for every route. So a
 * route that maps its own failures, such as a form post that redirects,
 * cannot hide the cap.
 */
export class BodyTooLarge extends Error {
  readonly cap: number;
  constructor(cap: number) {
    super(`the request body is more than ${cap} bytes`);
    this.name = "BodyTooLarge";
    this.cap = cap;
  }
}

/**
 * A read above the floor in one of three states. The reads of its half of
 * the isolate hold that half (`LARGE_READ_USER_BUDGET` or
 * `LARGE_READ_ANON_BUDGET`). The reads of its client hold its share
 * (`largeShareOf`). Its user runs another large read
 * (`LARGE_READS_PER_USER`). The router answers it 503 `body_busy` with
 * `Retry-After` for every route, and the SCIM routes answer their own 503.
 */
export class BodyBusy extends Error {
  constructor() {
    super("the large request reads of its half of this isolate, or of its client, are full");
    this.name = "BodyBusy";
  }
}

/**
 * A read above the floor that got no chunk for `LARGE_READ_IDLE_MS`, or that
 * did not end within `largeReadDeadlineMs` of its cap. The read stopped and
 * freed its bytes of the budget. The router answers it 408 `body_timeout`
 * for every route (ruling 59 Major 1 of the 12j lane).
 */
export class BodyTimeout extends Error {
  constructor(ms: number) {
    super(`the request body did not arrive within ${ms} ms`);
    this.name = "BodyTimeout";
  }
}

/**
 * True when a large read of `client` at the cap `cap` can start now. The
 * body declares `length` bytes (ruling 72 Minor 1 of the 12j lane).
 * False while the user runs a large read (`LARGE_READS_PER_USER`), or when
 * the half or the share of `client` has no room for the declared bytes. A
 * body with no length needs 1 byte. A length past `cap` gives true: that
 * read answers 413 before any byte. The SSO connection writes check it
 * before the counts of the user, so a read that cannot start answers 503
 * and spends no count. Before this, a retry after `Retry-After` spent the
 * hour's count. A body with no length meets a full half at its first chunk.
 */
export function largeReadCanStart(client: string, cap: number, length: string | null): boolean {
  if (userReadsFull(client)) return false;
  const declared = length === null ? 0 : Number(length);
  if (declared > cap) return true;
  const bytes = declared >= 1 ? declared : 1;
  const half = isUserClient(client) ? "user" : "anon";
  return (
    heldIn[half] + bytes <= HALF_BUDGET[half] &&
    (heldBy.get(client) ?? 0) + bytes <= largeShareOf(client, cap)
  );
}

/**
 * The body stream of `request`, or false when the body was read before or
 * a reader holds its lock. An app that called `getReader()` and read
 * nothing leaves `bodyUsed` false, and a `Response` of a locked stream
 * throws. The one raw read of a request body in core.
 */
function freshBody(request: Request): ReadableStream<Uint8Array> | null | false {
  const body = request.body;
  return request.bodyUsed || body?.locked === true ? false : body;
}

/**
 * True when the body of `request` was not read or locked before, so a clone
 * of it can be read. A compat package checks it before its clone.
 */
export function bodyReadable(request: Request): boolean {
  return freshBody(request) !== false;
}

/**
 * The request body as bytes, at most `cap`. The one read of a request
 * body in core: every reader of a route, the SAML ACS form, and the SCIM
 * body read through it. The read is a stream read that stops at the cap,
 * so a false or absent `content-length` cannot pass it. A declared length
 * past the cap stops the read before the first byte. It throws
 * `BodyTooLarge` past the cap, on a read error, and when the request
 * aborts. A read with a cap above the floor holds its bytes against the
 * half of `client` and against the share of `client` until it ends. It
 * throws `BodyBusy` past either one (ruling 66). A user runs one such read
 * at a time: a second throws `BodyBusy` before any byte (ruling 69). It
 * throws `BodyTimeout` when it gets no chunk for `LARGE_READ_IDLE_MS`. It
 * also throws it when it does not end within `largeReadDeadlineMs` of its
 * cap, at the rate of a user for a user (ruling 69). Each end frees its
 * bytes (ruling 59 of the 12j lane). Then a large read of a user that took
 * more than `LARGE_READ_SLOW_MS`, or that stopped at a deadline, runs its
 * slow work. That is the work that `bindSlowRead` bound to the request, and
 * it runs at any end (rulings 75 and 79). The user runs no other large read
 * until that work ends. Workers, Node, Bun, and Deno each give
 * `request.body` as a stream. Null when the body was read or locked before,
 * such as by app middleware. It is also null at a chunk that is not bytes.
 * Each reader answers it `invalid_body`, not 500 (ruling 46 Low 1, ruling
 * 51 Low 3, and ruling 59 Low 1 of the 12j lane).
 */
export async function readBodyBytes(
  request: Request,
  cap: number,
  client: string = bodyClientOf(request),
): Promise<Uint8Array | null> {
  // The bytes that `hooks.request` read first (`hookBodyBytes`). The stream is spent, and the cap still holds.
  if (HOOK_BODY.has(request)) {
    const kept = HOOK_BODY.get(request) ?? null;
    if (kept !== null && kept.length > cap) throw new BodyTooLarge(cap);
    return kept;
  }
  const body = freshBody(request);
  if (body === false) return null;
  const length = request.headers.get("content-length");
  const large = cap > BODY_CAP_FLOOR;
  const user = isUserClient(client);
  // One large read of a user at a time: a second gets no byte and answers body_busy (ruling 69).
  if (large && userReadsFull(client)) {
    body?.cancel().catch(() => {});
    throw new BodyBusy();
  }
  let held = 0;
  let busy = false;
  // A read above the floor stops at its deadlines, so a stalled client frees its bytes.
  const stop = new AbortController();
  const abort = () => stop.abort();
  let timedOut = 0;
  const expire = (ms: number) => () => {
    timedOut = ms;
    stop.abort();
  };
  let idle: ReturnType<typeof setTimeout> | undefined;
  let whole: ReturnType<typeof setTimeout> | undefined;
  if (large) {
    if (request.signal.aborted) stop.abort();
    else request.signal.addEventListener("abort", abort, { once: true });
    idle = setTimeout(expire(LARGE_READ_IDLE_MS), LARGE_READ_IDLE_MS);
    const deadline = largeReadDeadlineMs(
      cap,
      user ? LARGE_READ_USER_MIN_RATE : LARGE_READ_MIN_RATE,
    );
    whole = setTimeout(expire(deadline), deadline);
  }
  const half = user ? "user" : "anon";
  const share = largeShareOf(client, cap);
  const release = () => {
    if (held === 0) return;
    heldIn[half] -= held;
    const left = (heldBy.get(client) ?? 0) - held;
    if (left > 0) heldBy.set(client, left);
    else heldBy.delete(client);
    held = 0;
  };
  const take = (bytes: number) => {
    clearTimeout(idle);
    idle = setTimeout(expire(LARGE_READ_IDLE_MS), LARGE_READ_IDLE_MS);
    const mine = heldBy.get(client) ?? 0;
    if (heldIn[half] + bytes > HALF_BUDGET[half] || mine + bytes > share) {
      // Free the bytes of this read at once, so no other read in flight meets a full budget.
      release();
      busy = true;
      return false;
    }
    heldIn[half] += bytes;
    heldBy.set(client, mine + bytes);
    held += bytes;
    return true;
  };
  const counted = large && user;
  if (counted) readsOf.set(client, (readsOf.get(client) ?? 0) + 1);
  // Real time, not the injected clock: the time that a read holds its bytes (ruling 79).
  const started = Date.now();
  try {
    const read = await readCappedOutcome(
      new Response(body, length === null ? {} : { headers: { "content-length": length } }),
      cap,
      large ? stop.signal : request.signal,
      large ? take : undefined,
    );
    if (busy) throw new BodyBusy();
    if (timedOut > 0) throw new BodyTimeout(timedOut);
    // A chunk that is not bytes: a bad body, which no count saw (ruling 59 Low 1).
    if (read === "chunk") return null;
    if (!(read instanceof Uint8Array)) throw new BodyTooLarge(cap);
    return read;
  } finally {
    clearTimeout(idle);
    clearTimeout(whole);
    request.signal.removeEventListener("abort", abort);
    release();
    try {
      // A slow read of a user runs its work after it frees its bytes (rulings 75 and 79).
      // It runs at each end: whole, 408, a closed socket, or past its cap. Its slot holds until then.
      if (counted && (timedOut > 0 || Date.now() - started > LARGE_READ_SLOW_MS))
        await SLOW_OF.get(request)?.();
    } finally {
      if (counted) {
        const left = (readsOf.get(client) ?? 1) - 1;
        if (left > 0) readsOf.set(client, left);
        else readsOf.delete(client);
      }
    }
  }
}

/** The body that `hookBodyBytes` read for a request: bytes, or null for a body that was read before. */
const HOOK_BODY = new WeakMap<Request, Uint8Array | null>();

/** The routes with a body reader of their own cap: the SCIM writes and the SAML ACS. */
const OWN_BODY_READER =
  /^(?:(?:POST|PUT|PATCH|DELETE|GET) \/scim\/v2\/|POST \/sso\/:connectionId\/acs$)/;

/**
 * The body of `request` for `hooks.request` (an integrator report of
 * 2026-11-25). It is the one read of the body: the read stops at the cap of
 * the floor, and the bytes stay with the request, so the handler's read
 * gets the same bytes and the same cap. `undefined` on a route that this
 * read must not touch. A route of `BODY_CAPS` reads above the floor and
 * binds its slow work in its handler, before its read. The SCIM writes and
 * the SAML ACS read with a cap of their own. A read here would change the
 * answer of such a route, so the hook gets no body there.
 */
export async function hookBodyBytes(request: Request): Promise<Uint8Array | null | undefined> {
  const key = ROUTE_OF.get(request);
  if (key === undefined || key in BODY_CAPS || OWN_BODY_READER.test(key)) return undefined;
  if (!HOOK_BODY.has(request)) HOOK_BODY.set(request, await readBodyBytes(request, BODY_CAP_FLOOR));
  return HOOK_BODY.get(request) ?? null;
}

/**
 * The request body as text, at most `cap` bytes, by `readBodyBytes`. The
 * cap is that of the request's route by default. The read counts on the
 * share of `client`, by default the client bound to the request. A compat
 * package that reads a clone names the client of the request it cloned.
 * The decode is that of `request.text()`: UTF-8, with a replacement
 * character for a bad byte and a leading BOM removed. Null when the body
 * was read before.
 */
export async function readBodyText(
  request: Request,
  cap: number = bodyCapOfRequest(request),
  client: string = bodyClientOf(request),
): Promise<string | null> {
  const bytes = await readBodyBytes(request, cap, client);
  return bytes === null ? null : new TextDecoder().decode(bytes);
}

/**
 * True when the JSON text nests `[` and `{` at most `depthMax` deep and has
 * at most `itemsMax` items outside its strings. By default these are the
 * limits of a route body. The SCIM body passes its own item limit
 * (`SCIM_ITEMS_MAX`, ruling 56 of the 12j lane). One pass over the text,
 * before `JSON.parse`, so a body that would take more memory than its bytes
 * never becomes values. The scan does not check the grammar: `JSON.parse`
 * does that next.
 */
export function jsonShapeFits(
  text: string,
  depthMax: number = BODY_DEPTH_MAX,
  itemsMax: number = BODY_ITEMS_MAX,
): boolean {
  let depth = 0;
  let items = 0;
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (inString) {
      // A backslash takes the next unit with it, so `\"` does not end the string.
      if (c === 0x5c) i++;
      else if (c === 0x22) inString = false;
    } else if (c === 0x22) inString = true;
    else if (c === 0x5b || c === 0x7b) {
      depth++;
      items++;
      if (depth > depthMax || items > itemsMax) return false;
    } else if (c === 0x5d || c === 0x7d) depth--;
    else if (c === 0x2c && ++items > itemsMax) return false;
  }
  return true;
}

/**
 * The value of a JSON body text. It is `undefined` for text that is not
 * JSON, that does not fit the shape limits, or for a body read before (null).
 */
export function parseBodyJson(text: string | null): unknown {
  if (text === null || !jsonShapeFits(text)) return undefined;
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

/**
 * True when the form text has at most `FORM_PAIRS_MAX` pairs. One pass over
 * the text, before `URLSearchParams`, so the parse never meets more pairs.
 */
export function formPairsFit(text: string): boolean {
  let pairs = 1;
  for (let at = text.indexOf("&"); at !== -1; at = text.indexOf("&", at + 1))
    if (++pairs > FORM_PAIRS_MAX) return false;
  return true;
}

/**
 * The pairs of a form body text, or null for text with more than
 * `FORM_PAIRS_MAX` pairs, or for a body read before (null).
 */
export function parseBodyForm(text: string | null): URLSearchParams | null {
  return text !== null && formPairsFit(text) ? new URLSearchParams(text) : null;
}

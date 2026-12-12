/**
 * The sink of the Google Analytics 4 Measurement Protocol (plan
 * 2026-12-12-site-analytics, Task 3). This is the only Worker file that names
 * the supplier. It turns a neutral CountEvent into one protocol call.
 *
 * Fact P7, read again 2026-12-12 on
 * developers.google.com/analytics/devguides/collection/protocol/ga4/reference
 * (last updated 2026-12-08) and /sending-events (last updated 2026-12-11):
 * POST to /mp/collect with `measurement_id` and `api_secret` in the query and a
 * JSON body; `client_id` is required; an event name and a param name have at
 * most 40 characters, letters, digits, and `_`, with a letter first; a value
 * has at most 100 characters; a param name must not start with `_`,
 * `firebase_`, `ga_`, `google_`, or `gtag.`; the answer is 2xx also for a wrong
 * payload. "Don't generate a synthetic session_id parameter on your server":
 * the payload holds no session_id.
 */
import { CLIENT_CLASSES, clientId } from "../../src/data/site-analytics.ts";
import type { CountEvent, CountSink } from "../count.ts";

/**
 * The default endpoint, not the EU endpoint `region1.google-analytics.com`
 * (ruling Q11, 2026-12-12): the count holds no person data.
 */
export const MEASUREMENT_ENDPOINT = "https://www.google-analytics.com/mp/collect";

/**
 * The time limit of one send. After it, the send aborts and ends, so a hung call ends.
 *
 * The platform limit, read 2026-12-13 (review M3): for an HTTP request,
 * "`ctx.waitUntil()` can extend execution for up to 30 seconds after the
 * response is sent or the client disconnects". The 30 seconds are shared by
 * each waitUntil call of the request. A promise that has not settled then is
 * canceled. Sources: developers.cloudflare.com/workers/runtime-apis/context/
 * (modified 2026-11-18) and /workers/platform/limits/ (modified 2026-11-25).
 * The Worker gives one send to waitUntil, so 2 000 ms is far under 30 000 ms:
 * the send ends by its own timer, not by a cancel of the platform.
 */
export const SEND_LIMIT_MS = 2_000;

/** The most characters of a param value (P7). */
const VALUE_MAX = 100;

/** The body of one protocol call. */
export interface MeasurementPayload {
  client_id: string;
  events: [
    {
      name: string;
      params: { path: string; file_kind: string; client: string; status: 200 };
    },
  ];
}

/**
 * The payload of one event. `client_id` is the fixed id of the client class
 * (ruling Q9), so the payload holds no id of a person. A client that is not a
 * name of CLIENT_CLASSES goes as `other`, so no free text reaches the call.
 * `status` is always 200: only a full read is an event (ruling G4). It stays in
 * the payload because the analytics page and the custom dimension of the owner
 * (plan, owner step 7) name it, and it holds no request data.
 */
export function toPayload(event: CountEvent): MeasurementPayload {
  const client = CLIENT_CLASSES.includes(event.client) ? event.client : "other";
  return {
    client_id: clientId(client),
    events: [
      {
        name: event.name,
        params: {
          path: event.path.slice(0, VALUE_MAX),
          file_kind: event.kind,
          client,
          status: event.status,
        },
      },
    ],
  };
}

/** Drops a value or an error. The error can hold the URL, which holds the secret. */
function drop(): undefined {
  return undefined;
}

/**
 * A sink that posts each event to the protocol. The URL holds the API secret
 * (P7), so no error leaves `send`: it catches each error and each timeout and
 * drops it, with no log, no retry, and no read of the answer body. `send`
 * resolves with `undefined` within SEND_LIMIT_MS and never rejects.
 */
export function measurementSink(id: string, secret: string, send: typeof fetch): CountSink {
  const query = new URLSearchParams({ measurement_id: id, api_secret: secret });
  const url = `${MEASUREMENT_ENDPOINT}?${query}`;
  return {
    send(event: CountEvent): Promise<void> {
      const abort = new AbortController();
      let timer: ReturnType<typeof setTimeout> | undefined;
      const limit = new Promise<undefined>((resolve) => {
        timer = setTimeout(() => {
          abort.abort();
          resolve(undefined);
        }, SEND_LIMIT_MS);
      });
      // The async function turns a throw of `send` into a rejection, and the
      // `then` drops it. The post keeps its handler after the limit wins, so a
      // late rejection is never unhandled.
      const post = (async () => {
        const answer = await send(url, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(toPayload(event)),
          signal: abort.signal,
        });
        // Free the connection; the answer has no use (P7: 2xx also for a wrong payload).
        await answer.body?.cancel();
      })().then(drop, drop);
      return Promise.race([post, limit]).then(() => {
        // The Workers types take a number or null, not undefined (tsconfig.pool.json).
        if (timer !== undefined) clearTimeout(timer);
      });
    },
  };
}

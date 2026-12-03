/**
 * The fetch rules of the verifier (plan 11d).
 * Each call to the auth app follows no redirect, as every provider fetch of core does since plan 12b.
 * An answer must not steer the call to another address.
 * Each call has a deadline that the verifier owns.
 * So a hung auth app costs a resource server `timeoutMs`, not a hung request.
 */

/** The deadline of one call when the options name none. */
export const TIMEOUT_DEFAULT_MS = 5000;
/** The shortest deadline. A shorter one fails on a healthy network. */
export const TIMEOUT_MIN_MS = 100;
/** The longest deadline, as core's `password.legacyVerify.timeoutMs`. */
export const TIMEOUT_MAX_MS = 30_000;

/**
 * A fetch as the verifier calls it: one request, one response. Not `typeof fetch`: Bun's type
 * adds `preconnect`, which a handler such as `(input, init) => auth.handle(...)` has no use for,
 * and a cast in the app would also hide a wrong return type (plan 11d Task 14 review, M1).
 */
export type FetchLike = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

/**
 * The fetch that every call of the verifier goes through.
 * A 3xx answer comes back with its status and no body, so the reader answers `unexpected` with that status.
 * A browser-like runtime gives an `opaqueredirect` answer under `redirect: "manual"`.
 * That answer has no status to pass on, so it rejects, and the reader answers `network` with status 0.
 */
export function ownedFetch(fetchFn: FetchLike, timeoutMs: number): FetchLike {
  return async (input, init) => {
    const res = await fetchFn(input, {
      ...init,
      redirect: "manual",
      // One deadline for the call and the read of its body.
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (res.type === "opaqueredirect")
      throw new TypeError("authtempo verify: the auth app answered a redirect");
    if (res.status >= 300 && res.status < 400) {
      await res.body?.cancel().catch(() => {});
      return new Response(null, { status: res.status });
    }
    return res;
  };
}

/**
 * The bytes of a body, or null when it is longer than `max` bytes. The one
 * copy of the body cap. It counts each chunk as it reads, and it stops and
 * cancels the stream at the first byte above `max`. A read error rejects.
 *
 * It copies each chunk into one buffer and drops the chunk, because a chunk of
 * one byte can keep a buffer of some kilobytes. The buffer doubles, up to
 * `max`, so a body of one-byte chunks costs no quadratic copy. During a
 * growth, the old and the new buffer exist together. So the read never holds
 * more than one chunk and two buffers of at most `max` bytes each.
 */
export async function cappedBytes(
  body: ReadableStream<Uint8Array> | null,
  max: number,
): Promise<Uint8Array<ArrayBuffer> | null> {
  const reader = body?.getReader();
  if (!reader) return new Uint8Array(0);
  let all = new Uint8Array(0);
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    const at = size;
    size += value.byteLength;
    if (size > max) {
      await reader.cancel().catch(() => {});
      return null;
    }
    if (size > all.byteLength) {
      const grown = new Uint8Array(Math.min(max, Math.max(size, all.byteLength * 2)));
      grown.set(all.subarray(0, at));
      all = grown;
    }
    all.set(value, at);
  }
  // The caller gets a buffer of the exact size, with no spare bytes after the body.
  return size === all.byteLength ? all : all.slice(0, size);
}

/** The body as text, or null when it is longer than `max` bytes. */
export async function cappedText(res: Response, max: number): Promise<string | null> {
  const bytes = await cappedBytes(res.body, max);
  return bytes === null ? null : new TextDecoder().decode(bytes);
}

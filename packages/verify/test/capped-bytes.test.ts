import { afterEach, describe, expect, it, vi } from "vitest";
import { cappedBytes, cappedText } from "../src/fetch.js";

/** The cap of these tests. It is no power of two, so the growth must stop at it. */
const MAX = 1000;

afterEach(() => {
  vi.restoreAllMocks();
});

/**
 * A body that makes one chunk for each read. With a high water mark of 0, the
 * stream calls `chunk(i)` only when the reader asks for chunk `i`. So all the
 * work of the reader on chunk `i - 1` is done by then.
 */
function bodyOf(count: number, chunk: (i: number) => Uint8Array, onCancel: () => void = () => {}) {
  let i = 0;
  return new ReadableStream<Uint8Array>(
    {
      pull(c) {
        if (i === count) c.close();
        else c.enqueue(chunk(i++));
      },
      cancel: onCancel,
    },
    { highWaterMark: 0 },
  );
}

/** One byte at the end of its own large buffer, as a runtime can give it. */
function smallInLarge(value: number): Uint8Array {
  const chunk = new Uint8Array(new ArrayBuffer(4096), 4095, 1);
  chunk[0] = value;
  return chunk;
}

describe("the body cap keeps no chunk", () => {
  it("takes the bytes of each chunk before it asks for the next one", async () => {
    const chunks: Uint8Array[] = [];
    const body = bodyOf(MAX, (i) => {
      // The reader asks for more, so it must be done with each older chunk.
      chunks.at(-1)?.fill(0xff);
      const chunk = smallInLarge(i % 251);
      chunks.push(chunk);
      return chunk;
    });
    const bytes = await cappedBytes(body, MAX);
    expect(chunks).toHaveLength(MAX);
    // The last chunk gets no mark: the stream closes with no new chunk.
    expect(chunks.slice(0, -1).every((c) => c[0] === 0xff)).toBe(true);
    expect(bytes).toEqual(Uint8Array.from({ length: MAX }, (_, i) => i % 251));
  });

  it.each([1, 3])("answers bytes that share no buffer with a chunk, for %i chunks", async (n) => {
    const chunks: Uint8Array[] = [];
    const body = bodyOf(n, (i) => {
      const chunk = new Uint8Array(10).fill(i + 1);
      chunks.push(chunk);
      return chunk;
    });
    const bytes = await cappedBytes(body, MAX);
    expect(chunks).toHaveLength(n);
    for (const c of chunks) {
      expect(bytes?.buffer).not.toBe(c.buffer);
      c.fill(0xff);
    }
    expect(bytes).toEqual(Uint8Array.from({ length: n * 10 }, (_, i) => Math.floor(i / 10) + 1));
  });

  it("answers a buffer of the exact size, with no spare bytes", async () => {
    const bytes = await cappedBytes(
      bodyOf(5, (i) => smallInLarge(i)),
      MAX,
    );
    expect(bytes).toEqual(new Uint8Array([0, 1, 2, 3, 4]));
    expect(bytes?.byteOffset).toBe(0);
    expect(bytes?.buffer.byteLength).toBe(5);
  });

  it("copies at most three times the bytes of a body of one-byte chunks", async () => {
    const count = 8192;
    const set = vi.spyOn(Uint8Array.prototype, "set");
    const bytes = await cappedBytes(
      bodyOf(count, (i) => smallInLarge(i % 251)),
      count,
    );
    const copied = set.mock.calls.reduce((sum, [from]) => sum + from.length, 0);
    set.mockRestore();
    expect(bytes).toEqual(Uint8Array.from({ length: count }, (_, i) => i % 251));
    // Each byte goes in once, and the doubled buffers add less than two times more.
    expect(copied).toBeGreaterThanOrEqual(count);
    expect(copied).toBeLessThanOrEqual(3 * count);
  });

  it("allocates no buffer larger than the cap", async () => {
    const set = vi.spyOn(Uint8Array.prototype, "set");
    const bytes = await cappedBytes(
      bodyOf(MAX, (i) => smallInLarge(i % 251)),
      MAX,
    );
    // The size of each buffer that the read copied into.
    const sizes = set.mock.contexts.map((to) => (to as Uint8Array).buffer.byteLength);
    set.mockRestore();
    expect(bytes?.byteLength).toBe(MAX);
    expect(sizes.length).toBeGreaterThanOrEqual(MAX);
    expect(Math.max(...sizes)).toBe(MAX);
  });
});

describe("the answers of the body cap", () => {
  const shapes = [
    { name: "one chunk", size: (total: number) => total },
    { name: "one-byte chunks", size: () => 1 },
    { name: "chunks of 7 bytes", size: () => 7 },
  ];

  /** A body of `total` bytes in chunks of `size` bytes. The last chunk can be shorter. */
  function split(total: number, size: number, onCancel?: () => void) {
    return bodyOf(
      Math.ceil(total / size),
      (i) => new Uint8Array(Math.min(size, total - i * size)).fill(97),
      onCancel,
    );
  }

  it.each(shapes)("answers a body of exactly the cap, in $name", async ({ size }) => {
    const cancel = vi.fn();
    const bytes = await cappedBytes(split(MAX, size(MAX), cancel), MAX);
    expect(bytes).toEqual(new Uint8Array(MAX).fill(97));
    expect(cancel).not.toHaveBeenCalled();
  });

  it.each(shapes)("answers null one byte over, and cancels the stream, in $name", async (s) => {
    const cancel = vi.fn();
    // A longer body: only the cancel can end the read.
    const total = MAX + 1;
    const body = bodyOf(
      Number.POSITIVE_INFINITY,
      () => new Uint8Array(s.size(total)).fill(97),
      cancel,
    );
    expect(await cappedBytes(body, MAX)).toBeNull();
    expect(cancel).toHaveBeenCalledTimes(1);
  });

  it("answers null when the cancel rejects", async () => {
    const body = split(MAX + 1, MAX + 1, () => {
      throw new Error("cancel failed");
    });
    expect(await cappedBytes(body, MAX)).toBeNull();
  });

  it.each([
    { name: "no content-length", headers: {} },
    { name: "a content-length that is too small", headers: { "content-length": "1" } },
    { name: "a content-length that is too large", headers: { "content-length": "999999" } },
  ])("counts the bytes that it reads, with $name", async ({ headers }) => {
    expect(await cappedText(new Response(split(MAX, 7), { headers }), MAX)).toBe("a".repeat(MAX));
    expect(await cappedText(new Response(split(MAX + 1, 7), { headers }), MAX)).toBeNull();
  });

  it("answers an empty body for no stream, a closed stream, and empty chunks", async () => {
    const none = new Uint8Array(0);
    expect(await cappedBytes(null, MAX)).toEqual(none);
    expect(await cappedBytes(split(0, 1), MAX)).toEqual(none);
    const empty = () => bodyOf(3, () => new Uint8Array(0));
    expect(await cappedBytes(empty(), MAX)).toEqual(none);
    expect(await cappedBytes(empty(), 0)).toEqual(none);
    expect(await cappedText(new Response(null), MAX)).toBe("");
  });

  it("rejects with the error of the read", async () => {
    const fault = new Error("the connection broke");
    const body = bodyOf(3, (i) => {
      if (i === 2) throw fault;
      return smallInLarge(i);
    });
    await expect(cappedBytes(body, MAX)).rejects.toBe(fault);
  });
});

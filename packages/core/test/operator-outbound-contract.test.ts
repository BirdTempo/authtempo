import { describe, expect, it } from "vitest";
import { ROUTE_CONTRACT } from "../src/http/contract/index.js";
import { outboundQuery } from "../src/http/contract/operator.js";
import { IMPERSONATION_REFUSED } from "../src/http/impersonation-rules.js";
import { ROUTES } from "../src/http/route-list.js";
import {
  OPERATOR_SECRETS_PER_IP,
  OUTBOUND_CURSOR_MAX_CHARS,
  OUTBOUND_HOST_MAX_CHARS,
  OUTBOUND_HOSTS_MAX,
  OUTBOUND_HOSTS_TOTAL_MAX,
  OUTBOUND_KINDS,
  OUTBOUND_PAGE_READS_MAX,
  OUTBOUND_PAGES_MAX,
  OUTBOUND_SOURCE_MAX_CHARS,
  type OutboundHost,
} from "../src/operator-secret.js";

// Plan q1 Task 0: the contract of GET /operator/outbound (contract rulings H1, H2, H8, H11, H15).
// Task 1 mounts the route, and Task 3 reads it in the CLI. This file holds each name of Task 0.

const KEY = "GET /operator/outbound";
const contract = ROUTE_CONTRACT[KEY];
const answer = contract.answer.schema;

/** A short entry of the list. */
function entry(i: number): OutboundHost {
  return { kind: "client_jwks", host: `h${i}.example`, port: 443, source: `client.${i}.jwksUri` };
}

/** One page of `count` short entries, the last page. */
function page(count: number): { hosts: OutboundHost[]; nextCursor: string | null } {
  return { hosts: Array.from({ length: count }, (_, i) => entry(i)), nextCursor: null };
}

/** True when the answer schema takes `value`. */
function parses(value: unknown): boolean {
  return answer.safeParse(value).success;
}

describe("the contract of GET /operator/outbound (plan q1 Task 0)", () => {
  it("exports the names (row 1)", () => {
    // H11: core holds no host of the breach check, the captcha, or OTLP, so those kinds go.
    expect(OUTBOUND_KINDS).toEqual(["social", "sso", "client_jwks", "client_logout"]);
    expect(OUTBOUND_HOSTS_MAX).toBe(128);
    expect(OUTBOUND_HOSTS_TOTAL_MAX).toBe(1024);
    expect(OUTBOUND_HOST_MAX_CHARS).toBe(253);
    expect(OUTBOUND_SOURCE_MAX_CHARS).toBe(128);
    expect(OUTBOUND_CURSOR_MAX_CHARS).toBe(128);
    // H8: a full page holds 128, so 1024 entries need at least 8 pages.
    expect(OUTBOUND_HOSTS_TOTAL_MAX / OUTBOUND_HOSTS_MAX).toBe(8);
    // H19 (2): a page sends at most 8 row reads; the CLI reads at most 16 pages, under the
    // 120 calls per IP per hour of the shared operator limiter, with room for other calls.
    expect(OUTBOUND_PAGE_READS_MAX).toBe(8);
    expect(OUTBOUND_PAGES_MAX).toBe(16);
    expect(OUTBOUND_PAGES_MAX).toBeGreaterThanOrEqual(
      OUTBOUND_HOSTS_TOTAL_MAX / OUTBOUND_HOSTS_MAX,
    );
    expect(OUTBOUND_PAGES_MAX).toBeLessThan(OPERATOR_SECRETS_PER_IP.max / 4);
  });

  it("caps one page at OUTBOUND_HOSTS_MAX entries (row 2)", () => {
    expect(parses(page(128))).toBe(true);
    expect(parses(page(129))).toBe(false);
    expect(parses({ ...page(1), nextCursor: "c" })).toBe(true);
  });

  it("keeps a page at its bounds under the body cap of the CLI", () => {
    const longest: OutboundHost = {
      kind: "client_logout",
      host: "h".repeat(OUTBOUND_HOST_MAX_CHARS),
      port: 65535,
      source: "s".repeat(OUTBOUND_SOURCE_MAX_CHARS),
    };
    const full = {
      hosts: Array.from({ length: OUTBOUND_HOSTS_MAX }, () => longest),
      nextCursor: "c".repeat(OUTBOUND_CURSOR_MAX_CHARS),
    };
    expect(parses(full)).toBe(true);
    const bytes = (v: unknown) => new TextEncoder().encode(JSON.stringify(v)).length;
    expect(bytes(longest)).toBe(440);
    // BODY_CAP_BYTES of the CLI is 65,536 (packages/cli/src/checks.ts); Task 3 holds it there.
    expect(bytes(full)).toBe(56_603);
    expect(bytes(full)).toBeLessThan(65_536);
    // One character past each bound fails.
    expect(parses({ hosts: [{ ...longest, host: "h".repeat(254) }], nextCursor: null })).toBe(
      false,
    );
    expect(parses({ hosts: [{ ...longest, source: "s".repeat(129) }], nextCursor: null })).toBe(
      false,
    );
    expect(parses({ hosts: [], nextCursor: "c".repeat(129) })).toBe(false);
    for (const port of [0, 65536, 443.5])
      expect(parses({ hosts: [{ ...entry(0), port }], nextCursor: null }), `port ${port}`).toBe(
        false,
      );
    expect(parses({ hosts: [{ ...entry(0), host: "" }], nextCursor: null })).toBe(false);
    expect(parses({ hosts: [{ ...entry(0), source: "" }], nextCursor: null })).toBe(false);
    expect(parses({ hosts: [], nextCursor: "" })).toBe(false);
  });

  it("takes no kind without a source in core (row 3)", () => {
    for (const kind of ["otlp", "breach_check", "captcha"])
      expect(parses({ hosts: [{ ...entry(0), kind }], nextCursor: null }), kind).toBe(false);
    for (const kind of OUTBOUND_KINDS)
      expect(parses({ hosts: [{ ...entry(0), kind }], nextCursor: null }), kind).toBe(true);
  });

  it("holds no URL and no member outside the contract (row 4)", () => {
    const withUrl = { ...entry(0), url: "https://h0.example/keys.json" };
    expect(parses({ hosts: [withUrl], nextCursor: null })).toBe(false);
    // H8: the page has `nextCursor` in place of `truncated`.
    expect(parses({ hosts: [], nextCursor: null, truncated: false })).toBe(false);
    expect(parses({ hosts: [] })).toBe(false);
  });

  it("takes the query cursor and no other key", () => {
    expect(contract.query.schema).toBe(outboundQuery);
    expect(contract.query.parsedBy).toBe("zod");
    expect(outboundQuery.safeParse({}).success).toBe(true);
    expect(outboundQuery.safeParse({ cursor: "c" }).success).toBe(true);
    expect(outboundQuery.safeParse({ cursor: "c".repeat(128) }).success).toBe(true);
    expect(outboundQuery.safeParse({ cursor: "c".repeat(129) }).success).toBe(false);
    expect(outboundQuery.safeParse({ cursor: "" }).success).toBe(false);
    expect(outboundQuery.safeParse({ kind: "sso" }).success).toBe(false);
  });

  it("lists the route after GET /operator/info (row 5)", () => {
    const keys = ROUTES.map((r) => `${r.method} ${r.path}`);
    expect(keys.indexOf(KEY)).toBe(keys.indexOf("GET /operator/info") + 1);
    expect(ROUTES.find((r) => `${r.method} ${r.path}` === KEY)).toEqual({
      method: "GET",
      path: "/operator/outbound",
      feature: "operator",
      auth: ["operator"],
      // invalid_body: a cursor or a key that the query schema refuses (H8).
      codes: ["rate_limited", "unauthorized", "invalid_body", "impersonation_session"],
      oauthCodes: [],
    });
  });

  it("refuses an impersonation session (row 6)", () => {
    expect(IMPERSONATION_REFUSED.has(KEY)).toBe(true);
  });
});

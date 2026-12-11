import type { ResolvedConfig } from "../../config.js";
import { isPlainObject } from "../../config-paths.js";
import {
  OUTBOUND_HOST_MAX_CHARS,
  OUTBOUND_HOSTS_MAX,
  OUTBOUND_KINDS,
  OUTBOUND_PAGE_READS_MAX,
  type OutboundHost,
  type OutboundKind,
} from "../../operator-secret.js";
import { hasRefusedChar } from "../../primitives/text.js";
import { fail, ok, type Result } from "../../result.js";
import type { OAuthClientRow, SsoConnectionRow } from "../../schema.js";

/** One page of `GET /operator/outbound` (contract ruling H8). */
export interface OutboundPage {
  hosts: OutboundHost[];
  /** The cursor of the next page, or null when no source follows this page. */
  nextCursor: string | null;
}

/**
 * A DNS name in LDH form (RFC 1123 section 2.1): labels of 1 to 63
 * lower-case letters, digits, and hyphens, joined by dots. A label starts and
 * ends with a letter or a digit, so no host starts with "-" and reads as an
 * option of a command. An IPv4 literal in dotted form has this form too.
 */
const LDH_NAME = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;
/** The text of an IPv6 literal after the URL parser: hex digits and colons, in lower case. */
const IPV6_TEXT = /^[0-9a-f:]{2,39}$/;

/**
 * The host and the port of an outbound URL, or null (contract rulings H2,
 * H19 (1)). Null for a value that does not parse, a scheme other than
 * `https:`, a port of 0, or a host that is not an LDH DNS name of at most
 * `OUTBOUND_HOST_MAX_CHARS` or an IP literal. The URL parser keeps quotes,
 * `$`, `(`, `;`, `&`, and other text in a host; such a host gives no entry,
 * so no host needs a JSON escape and none reaches a terminal with shell
 * text. The parser gives an IDN as punycode in lower case and an IP literal
 * in its short form. One trailing dot goes, so `rp.example.` and
 * `rp.example` are one host. The host of IPv6 has no brackets, and the port
 * is the URL port or 443. The user part, the path, and the query stay out: a
 * URL can hold a secret.
 */
export function outboundHostOf(url: string): { host: string; port: number } | null {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return null;
  }
  if (u.protocol !== "https:") return null;
  const port = u.port === "" ? 443 : Number(u.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  const name = u.hostname;
  if (name.startsWith("[") && name.endsWith("]")) {
    const v6 = name.slice(1, -1);
    return IPV6_TEXT.test(v6) ? { host: v6, port } : null;
  }
  const host = name.endsWith(".") ? name.slice(0, -1) : name;
  if (host.length > OUTBOUND_HOST_MAX_CHARS || !LDH_NAME.test(host)) return null;
  return { host, port };
}

/** One URL of the config or of a row, and the source that names it. The URL can be any JSON value of a row. */
interface Named {
  url: unknown;
  source: string;
}

/**
 * One unit of the order: a social provider, an SSO connection, or a client.
 * A page never splits a unit, so the cursor of a page names its last unit:
 * `social:<index>` or `<kind>:<row id>`.
 */
interface Unit {
  kind: OutboundKind;
  key: string;
  named: Named[];
}

/** The kinds that the rows of a table give, in the order of `OUTBOUND_KINDS`. */
const ROW_KINDS = ["sso", "client_jwks", "client_logout"] as const;
type RowKind = (typeof ROW_KINDS)[number];

/** The longest row id of a cursor: core makes 26 characters, and the compat package keeps up to 64. */
const ROW_ID_MAX = 64;
/** The index of a social provider in a cursor: a whole number in its short form. */
const SOCIAL_INDEX = /^(0|[1-9][0-9]{0,3})$/;

/**
 * The kind and the key of a cursor, or null for a cursor of another form.
 * A row id that names no row is a good cursor: the next page starts after
 * that id, so a row that goes away between two pages moves no entry.
 */
function parseCursor(value: string): { kind: OutboundKind; key: string } | null {
  const at = value.indexOf(":");
  if (at < 0) return null;
  const kind = value.slice(0, at);
  const key = value.slice(at + 1);
  if (kind === "social") return SOCIAL_INDEX.test(key) ? { kind, key } : null;
  const row = ROW_KINDS.find((k) => k === kind);
  if (row === undefined) return null;
  if (key.length === 0 || key.length > ROW_ID_MAX || hasRefusedChar(key)) return null;
  return { kind: row, key };
}

/**
 * The social providers in the order of the config. `oidc` gives `tokenUrl`
 * and `jwksUrl`, `oauth2` gives `tokenUrl`, and a discovery entry gives its
 * `issuer`. The authorize URL stays out: the browser goes there, not core.
 * The user info host of an `oauth2` preset lives in a function, so it stays
 * out too (contract ruling H12).
 */
function socialUnits(config: ResolvedConfig): Unit[] {
  return config.social.providers.map((p, index) => {
    const at = (field: string) => `social.${p.name}.${field}`;
    const named: Named[] =
      p.kind === "oidc"
        ? [
            { url: p.tokenUrl, source: at("tokenUrl") },
            { url: p.jwksUrl, source: at("jwksUrl") },
          ]
        : p.kind === "oauth2"
          ? [{ url: p.tokenUrl, source: at("tokenUrl") }]
          : [{ url: p.issuer, source: at("issuer") }];
    return { kind: "social", key: String(index), named };
  });
}

/** An OIDC connection: its issuer, then the token and key set endpoints when it has them. */
function ssoUnit(row: SsoConnectionRow): Unit {
  const endpoints = isPlainObject(row.config.endpoints) ? row.config.endpoints : {};
  const at = (field: string) => `sso.${row.id}.${field}`;
  return {
    kind: "sso",
    key: row.id,
    named: [
      { url: row.config.issuer, source: at("issuer") },
      { url: endpoints.tokenUrl, source: at("tokenUrl") },
      { url: endpoints.jwksUrl, source: at("jwksUrl") },
    ],
  };
}

/**
 * At most `limit` units of one table after the id `after`, by id. Each read
 * is one statement. A `cimd` client is out: its host is the host of its
 * client id, which the client chose (spec 8.3).
 *
 * The cost of one statement (review M4 of Task 1): it returns at most
 * `limit` rows, but no index holds its filter. `oauthClient` has no index,
 * and the indexes of `ssoConnection` do not hold `kind`. So the database can
 * scan the table up to the row where the limit fills, and with few matching
 * rows the whole table, `cimd` rows too. D1 bills the rows that a statement
 * reads. An index needs a migration, which plan q1 does not make (H6).
 */
async function readUnits(
  config: ResolvedConfig,
  kind: RowKind,
  after: string | undefined,
  limit: number,
): Promise<Unit[]> {
  const from =
    after === undefined ? [] : [{ field: "id" as const, op: "gt" as const, value: after }];
  const sort = { field: "id" as const, dir: "asc" as const, notNull: true as const };
  if (kind === "sso") {
    const rows = await config.storage.findMany(
      "ssoConnection",
      [{ field: "kind", op: "eq", value: "oidc" }, ...from],
      { sort, limit },
    );
    return rows.map(ssoUnit);
  }
  const field = kind === "client_jwks" ? "jwksUri" : "backchannelLogoutUri";
  const rows: OAuthClientRow[] = await config.storage.findMany(
    "oauthClient",
    [
      { field: "kind", op: "in", value: ["registered", "api"] },
      { field, op: "ne", value: null },
      ...from,
    ],
    { sort, limit },
  );
  return rows.map((row) => ({
    kind,
    key: row.id,
    named: [{ url: row[field], source: `client.${row.id}.${field}` }],
  }));
}

/** The key of one host and port. A space is in no host. */
const hostKey = (h: { host: string; port: number }) => `${h.host} ${h.port}`;

/**
 * One page of the outbound hosts of the deployment (plan q1, contract
 * rulings H1, H2, H5, H8). It sends no request to a host.
 *
 * The order: the kind in the order of `OUTBOUND_KINDS`; then the social
 * providers in the order of the config, and the rows of a table by id; then
 * the fields of a unit in a fixed order. The order is the same on each call
 * while the config and the rows stay the same. A value that
 * `outboundHostOf` refuses gives no entry.
 *
 * One host and port is one entry on a page: the entry keeps the first
 * source by the order. A row entry on the host and port of a social entry
 * is never listed, on any page. Two rows on two pages can name one host:
 * the CLI probes it once (H5). A page that reads no row of an earlier page
 * cannot know their hosts.
 *
 * The cost: no read for the social providers. Then reads of `ssoConnection`
 * (with `sso.oidc`) and of `oauthClient` for each client kind (with
 * `oauth`), in that order. Each read takes the room left on the page and one
 * row more, so at most `OUTBOUND_HOSTS_MAX + 1` rows. A read that fills its
 * limit is followed by the next read of the same kind; a read with fewer
 * rows ends the kind. The page ends when it is full or when it has sent
 * `OUTBOUND_PAGE_READS_MAX` reads (contract ruling H19 (2)), with a cursor.
 * So one page sends at most 8 statements and reads at most 1032 rows, also
 * when many rows name one host. A page never splits a unit, so it can hold
 * fewer entries than the cap.
 *
 * The cursor is `social:<index>` or `<kind>:<row id>`: the last unit of the
 * page. A cursor of another form answers `invalid_body`. A cursor of a list
 * that changed starts after its unit: a row that is gone, or an index past
 * the providers, moves on to the next unit.
 */
export async function listOutboundHosts(
  config: ResolvedConfig,
  input: { cursor?: string } = {},
): Promise<Result<OutboundPage>> {
  const start = input.cursor === undefined ? null : parseCursor(input.cursor);
  if (input.cursor !== undefined && start === null) return fail("invalid_body");
  const first = start === null ? 0 : OUTBOUND_KINDS.indexOf(start.kind);
  const seen = new Set<string>();
  // An object, so the closures below and the reads after them share one state.
  const page: { hosts: OutboundHost[]; last: string | null } = { hosts: [], last: null };
  /** The entries of a unit that are new on the page. */
  const fresh = (unit: Unit): OutboundHost[] => {
    const out: OutboundHost[] = [];
    const mine = new Set<string>();
    for (const n of unit.named) {
      const at = typeof n.url === "string" ? outboundHostOf(n.url) : null;
      if (at === null || seen.has(hostKey(at)) || mine.has(hostKey(at))) continue;
      mine.add(hostKey(at));
      out.push({ kind: unit.kind, host: at.host, port: at.port, source: n.source });
    }
    return out;
  };
  /** Takes the unit when its new entries fit; false: the page ends before it. */
  const take = (unit: Unit): boolean => {
    const entries = fresh(unit);
    if (page.hosts.length + entries.length > OUTBOUND_HOSTS_MAX) return false;
    for (const e of entries) {
      page.hosts.push(e);
      seen.add(hostKey(e));
    }
    page.last = `${unit.kind}:${unit.key}`;
    return true;
  };
  // A unit has at most three entries, so the first unit of a page always fits and sets `last`.
  const more = (): Result<OutboundPage> => ok({ hosts: page.hosts, nextCursor: page.last });
  const social = socialUnits(config);
  const socialFrom =
    start === null ? 0 : start.kind === "social" ? Number(start.key) + 1 : social.length;
  // The social hosts of the earlier pages: a later source on such a host gives no entry (H5).
  for (const unit of social.slice(0, socialFrom)) for (const e of fresh(unit)) seen.add(hostKey(e));
  for (const unit of social.slice(socialFrom)) if (!take(unit)) return more();
  let reads = 0;
  for (const kind of ROW_KINDS) {
    if (OUTBOUND_KINDS.indexOf(kind) < first) continue;
    // Core contacts an OIDC connection only while sso.oidc is on (H19 (3)).
    if (kind === "sso" ? !config.sso?.oidc : !config.oauth) continue;
    let after = start !== null && start.kind === kind ? start.key : undefined;
    for (;;) {
      // The read budget of a page (H19 (2)): with it spent, a source can follow.
      if (reads === OUTBOUND_PAGE_READS_MAX) return more();
      const limit = OUTBOUND_HOSTS_MAX - page.hosts.length + 1;
      const units = await readUnits(config, kind, after, limit);
      reads += 1;
      for (const unit of units) if (!take(unit)) return more();
      // Fewer rows than the limit: the table has no more rows of this kind.
      if (units.length < limit) break;
      after = units[units.length - 1]?.key;
    }
  }
  return ok({ hosts: page.hosts, nextCursor: null });
}

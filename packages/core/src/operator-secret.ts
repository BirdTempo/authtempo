import { hasRefusedChar } from "./primitives/text.js";

/**
 * The form of the operator secret (plan 11c): 32 to 512 visible ASCII
 * characters. The operator route and `authtempo keys rotate` read this one
 * rule, so the CLI refuses a value before it costs one of the five calls per
 * hour. The entry `@authtempo/core/operator-secret` exports it, outside the
 * main entry: it is for the CLI, not for an app. The entry also exports the
 * limits of the operator routes, which the CLI prints. It exports the text
 * rules of the operator tools too, which the CLI checks before a request (plan 12f
 * ruling 40). It exports the names of the outbound host list too, which
 * `authtempo check --outbound` reads (plan q1), and the post-quantum group,
 * its protocol, and the local rule, of which core is the one source (plan q2,
 * ruling J2). It imports `primitives/text.ts` and `transport/names.ts` only,
 * so the CLI loads no engine module.
 */
export {
  isLoopbackHost,
  LOCAL_RULE_TEXT,
  POST_QUANTUM_GROUP,
  POST_QUANTUM_PROTOCOL,
} from "./transport/names.js";

export const OPERATOR_SECRET = /^[\x21-\x7e]{32,512}$/;

/** True when `value` has the form of an operator secret. */
export function isOperatorSecret(value: string): boolean {
  return OPERATOR_SECRET.test(value);
}

/**
 * The limit of the key rotation (plan 11c): 5 calls per IP per hour,
 * right or wrong secret, in the app's limiter. A rotation is rare, so the
 * sixth call of an hour waits, and a guess costs one count of five.
 */
export const OPERATOR_PER_IP = { seconds: 3600, max: 5 };

/**
 * The limit of the secret routes and the info route (plan 11c2). 120 per IP
 * per hour for status, rewrap, and info, with a right or a wrong secret. A
 * rewrap of 100 000 rows at 1000 rows per call needs 100 calls; the 5 per
 * hour of keys/rotate would take 20 hours. A guess costs one count of 120,
 * and the secret has at least 32 visible characters. Core's limiter and the
 * stop text and help of the CLI read this one value.
 */
export const OPERATOR_SECRETS_PER_IP = { seconds: 3600, max: 120 };

/**
 * The limit of every secret call to the user, session, and audit routes
 * (plan 12f, spec 26 item 12). It is 600 per IP per hour, with a right or
 * a wrong secret. A support script that pages through 50 000 users at 100
 * per page needs 500 calls. A guess costs one count of 600. The CLI prints
 * this value (ruling 10 of plan 12f).
 */
export const OPERATOR_USERS_PER_IP = { seconds: 3600, max: 600 };

/**
 * The limit of each operator secret on the user, session, and audit routes
 * (ruling 38 of plan 12f). It allows 600 calls per hour after the secret
 * matches, from any IP. The count per IP bounds the guesses. This count bounds
 * a stolen secret: at 100 users a page it reads at most 60 000 users an
 * hour, from any number of IPs.
 */
export const OPERATOR_USERS_PER_SECRET = { seconds: 3600, max: 600 };

/**
 * The limit of the account delete route of each actor (plan 12f2 Task 5):
 * 100 calls per hour on `operator-delete:actor:<kind>:<id>`. A delete
 * cannot be undone, so the count bounds what a leaked secret or a stolen
 * operator session destroys before the owner revokes it. Every call of the
 * route counts after the actor read, before the body and the scope check.
 * The app in process counts on no key: it is the app's own code.
 */
export const OPERATOR_DELETE_PER_ACTOR = { seconds: 3600, max: 100 };

/**
 * The limit of the user create route of each actor (plan 12f2 Task 5):
 * 200 calls per hour on `operator-create:actor:<kind>:<id>`. Each create
 * can send one mail, an invitation or a reset link, so a leaked secret or
 * a stolen operator session must not become a mail cannon. Every call of
 * the route counts after the actor read, before the body and the scope
 * check. The app in process counts on no key: it is the app's own code.
 */
export const OPERATOR_CREATE_PER_ACTOR = { seconds: 3600, max: 200 };

/**
 * The longest reason of an operator act, in UTF-16 code units (spec 26
 * item 5). A reason is a short note for a later reader of the audit row,
 * not a document. The engine and the CLI read this one value.
 */
export const REASON_MAX = 500;

/**
 * True when a reason passes the rule of spec 26 item 5: 1 to `REASON_MAX`
 * UTF-16 code units, with no character of `hasRefusedChar`. That is the
 * class of the user name: no control character, line or paragraph
 * separator, lone surrogate, or format character except U+200C and U+200D
 * (plan 12f, final review m5). A space and U+00A0 (Zs) pass. The CLI
 * states the same class in `REASON_RULE` (ruling 66). The engine
 * (`operatorReason`) and the CLI check with this one function.
 */
export function isOperatorReason(value: string): boolean {
  return value.length > 0 && value.length <= REASON_MAX && !hasRefusedChar(value);
}

/** How the operator proved the identity of the person (spec 26 item 5). */
export const PROOF_METHODS = ["document", "in_person", "video", "knowledge", "other"] as const;

/**
 * The oldest proof that a disable of the second factor accepts: 7 days.
 * ASVS 5.0.0 6.4.4: "Verify that if a multi-factor authentication factor is
 * lost, evidence of identity proofing is performed at the same level as
 * during enrollment." An old check is not evidence of the person who asks now.
 */
export const PROOF_MAX_AGE_MS = 7 * 24 * 3600 * 1000;

/**
 * The longest proof reference, in UTF-16 code units. The reference is the
 * case id in the app's own system, never the evidence: the audit table must
 * hold no personal document.
 */
export const REFERENCE_MAX = 200;

/**
 * The kinds of an outbound host that `GET /operator/outbound` lists (plan
 * q1). Each kind has a config value or a row that names its host: a social
 * provider, an SSO OIDC connection, and the `jwks_uri` and the back-channel
 * logout URI of an OAuth client. Core holds a function or a port for the
 * breach check, the captcha, and OTLP, and no host, so those kinds are out
 * (contract ruling H11). The operator gives their hosts with `--outbound-host`.
 */
export const OUTBOUND_KINDS = ["social", "sso", "client_jwks", "client_logout"] as const;
export type OutboundKind = (typeof OUTBOUND_KINDS)[number];

/**
 * One host of the list. `source` names the config value or the row, for
 * example `client.<id>.jwksUri`. The entry holds no path, no query, and no
 * secret (contract ruling H2).
 */
export interface OutboundHost {
  kind: OutboundKind;
  host: string;
  port: number;
  source: string;
}

/** The longest host: the longest DNS name in text form, 253 characters (RFC 1035 section 2.3.4). */
export const OUTBOUND_HOST_MAX_CHARS = 253;

/**
 * The longest source. A source is `<group>.<name or id>.<field>`. The longest
 * group and field are `client.` and `.backchannelLogoutUri`, 28 characters.
 * A row id has at most 64 characters (core makes 26; the compat package keeps
 * longer ids), so a source has at most 92 characters. 128 leaves a margin.
 */
export const OUTBOUND_SOURCE_MAX_CHARS = 128;

/**
 * A DNS name in LDH form (RFC 1123 section 2.1): labels of 1 to 63
 * lower-case letters, digits, and hyphens, joined by dots. A label starts and
 * ends with a letter or a digit, so no host starts with "-" and reads as an
 * option of a command. An IPv4 literal in dotted form has this form too.
 */
const OUTBOUND_DNS_NAME =
  /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;
/** The text of an IPv6 literal after the URL parser: hex digits and colons, in lower case. */
const OUTBOUND_IPV6_TEXT = /^[0-9a-f:]{2,39}$/;

/**
 * True when `host` has the form of the host of an entry (contract rulings
 * H19 (1), H22 (2)): an LDH DNS name of at most `OUTBOUND_HOST_MAX_CHARS`,
 * with no trailing dot, or the text of an IPv6 literal with no brackets. The
 * route lists only such a host, and the CLI refuses a page with another
 * host. One rule for both: no host needs a JSON escape, and none reaches a
 * terminal with shell text.
 */
export function isOutboundHostText(host: string): boolean {
  if (host.includes(":")) return OUTBOUND_IPV6_TEXT.test(host);
  return host.length <= OUTBOUND_HOST_MAX_CHARS && OUTBOUND_DNS_NAME.test(host);
}

/**
 * True when `source` has the form of the source of an entry (contract ruling
 * H22 (2)): letters, digits, `.`, `_`, and `-`, at most
 * `OUTBOUND_SOURCE_MAX_CHARS`. Core makes `social.<provider name>.<field>`,
 * `sso.<row id>.<field>`, and `client.<row id>.<field>`; a provider name is
 * `[a-z][a-z0-9-]*`, and core makes each row id of letters, digits, `_`, and
 * `-`. The CLI refuses a page with another source, so a quote or `$(` of a
 * hostile route never reaches a line that an operator can copy into a
 * shell. A row id of another form, which only an imported row can hold,
 * stops the CLI with exit 2: the CLI fails closed.
 */
export function isOutboundSourceText(source: string): boolean {
  return source.length <= OUTBOUND_SOURCE_MAX_CHARS && /^[A-Za-z0-9._-]+$/.test(source);
}

/**
 * The longest cursor of the list (contract ruling H8). The route makes the
 * cursor, and the CLI sends it back as it is. A cursor names a kind and a
 * row id of at most 64 characters, so 128 leaves a margin and keeps the
 * query of each call short.
 */
export const OUTBOUND_CURSOR_MAX_CHARS = 128;

/**
 * The most entries of one page of `GET /operator/outbound` (contract ruling
 * H8). An entry has at most 440 bytes of JSON: kind 13, host 253, port 5,
 * source 128, and 41 bytes of keys and quotes. A host and a source hold no
 * character that JSON escapes: a host is a DNS name of letters, digits,
 * hyphens, and dots, or an IP literal (contract ruling H19 (1)), and a
 * source is a fixed group and field, a provider name, and a row id of core.
 * So a page of 128 entries with a cursor of 128
 * characters has at most 56,603 bytes, under `BODY_CAP_BYTES` (65,536) of
 * the CLI. A larger page would make the CLI stop on a deployment that is
 * correct.
 */
export const OUTBOUND_HOSTS_MAX = 128;

/**
 * The most entries that the CLI reads in all, over each page (contract ruling
 * H8). A full page holds 128 entries, so that is at least 8 pages. A page can
 * hold fewer (`OUTBOUND_PAGE_READS_MAX`), so the CLI also stops at
 * `OUTBOUND_PAGES_MAX` pages. At the 10-second time limit of the CLI, 1024
 * handshakes in series end in at most 171 minutes. A deployment with more
 * hosts gets the skip `outbound_truncated`, which fails `--strict`: a strict
 * run must not pass with hosts that it did not read.
 */
export const OUTBOUND_HOSTS_TOTAL_MAX = 1024;

/**
 * The most row reads of one page of `GET /operator/outbound` (contract ruling
 * H19 (2)). A page reads rows until it holds `OUTBOUND_HOSTS_MAX` entries or
 * it has sent this many reads; then it answers with `nextCursor`. Each read
 * returns at most `OUTBOUND_HOSTS_MAX + 1` rows, so a page reads at most 1032
 * rows. With the limiter call that is 9 storage calls, far under the 50
 * queries of one D1 request on Workers Free. Many rows with one host (one IdP
 * for many organizations) then fill a page of few entries in 8 reads, not in
 * 8 pages.
 */
export const OUTBOUND_PAGE_READS_MAX = 8;

/**
 * The most pages of `GET /operator/outbound` that the CLI reads in one check
 * (contract ruling H19 (2)). Each page is one call on `operator-secrets:ip`,
 * which allows 120 calls per IP per hour for status, rewrap, info, and this
 * list together (`OPERATOR_SECRETS_PER_IP`). 16 pages leave more than 100
 * calls of the hour for other operator calls and later checks. A list that
 * needs more pages gets `outbound_truncated`, which fails `--strict`.
 */
export const OUTBOUND_PAGES_MAX = 16;

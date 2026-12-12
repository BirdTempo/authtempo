/**
 * The capability matrix of /compare/post-quantum/ and /compare/agents/ (the
 * site update of 2026-12-11, owner decision 2; split by ruling S7 of
 * 2026-12-12). It puts the post-quantum and agent capabilities of authtempo
 * beside 17 other auth providers, one page for each group. Each cell about
 * another provider has a public source and the day of the read, or it is
 * null: no full read confirmed it, and the page shows MATRIX_PAGE.notChecked.
 * No cell names a price, a plan, or a tier (decision 3 of 2026-10-14).
 * Task 0 gives the types and the names; Task 3 fills the rows and the sources.
 * check-matrix holds each rule; check-compare holds each authtempo cell to the code.
 */

import { POST_QUANTUM_GROUP } from "@authtempo/cli";
import { COSE_ALGORITHMS } from "@authtempo/core";
import type { CodeHold } from "../../scripts/check-compare.ts";
import { readRepoText } from "./repo.ts";

/** The providers of the matrix, in the order of the page. Each one is a row of each table. */
export const MATRIX_PROVIDERS = [
  "auth0",
  "okta",
  "clerk",
  "workos",
  "stytch",
  "descope",
  "supabase",
  "firebase",
  "cognito",
  "entra",
  "fusionauth",
  "keycloak",
  "better-auth",
  "ory",
  "logto",
  "kinde",
  "frontegg",
] as const;

/** One provider of the matrix, by its key. The page id of a cell is `mx-<row>-<provider>`. */
export type MatrixProvider = (typeof MATRIX_PROVIDERS)[number];

/**
 * The name that the page shows for each provider. otherNames() of compare.ts
 * reads each one, in full and in short, so check-claims fails a root page
 * that names one outside the fact pages.
 */
export const MATRIX_NAMES: Readonly<Record<MatrixProvider, string>> = {
  auth0: "Auth0",
  okta: "Okta",
  clerk: "Clerk",
  workos: "WorkOS",
  stytch: "Stytch",
  descope: "Descope",
  supabase: "Supabase Auth",
  firebase: "Firebase Authentication",
  cognito: "Amazon Cognito",
  entra: "Microsoft Entra External ID",
  fusionauth: "FusionAuth",
  keycloak: "Keycloak",
  "better-auth": "Better Auth",
  ory: "Ory",
  logto: "Logto",
  kinde: "Kinde",
  frontegg: "Frontegg",
};

/**
 * The state of one cell. "no-evidence" means that the read found no public
 * evidence; it never means that the provider lacks the feature. "no" and
 * "mixed" are measures of our TLS probe only: "no" says that no host of the
 * provider chose the hybrid group at that time. check-matrix refuses "no" on
 * a cell that is not a probe, so no cell says that a provider lacks a feature.
 */
export type MatrixState =
  | "yes"
  | "beta"
  | "preview"
  | "early-access"
  | "announced"
  | "no-evidence"
  | "mixed"
  | "no"
  | "not-applicable";

/**
 * One public source of a cell, by its key. `url` is null for a search: then
 * `text` is the search text. `dated` is the date that the source states, and
 * `read` is the day of our read, both ISO dates. A search snippet is no kind:
 * a cell rests on a full read of a page, a repository, release notes, or our probe.
 */
export interface MatrixSource {
  key: string;
  kind: "page" | "repository" | "release-notes" | "probe" | "search";
  url: string | null;
  text: string;
  dated: string;
  read: string;
}

/** One cell about another provider: its state, its text, the keys of its sources, and the day of the read. */
export interface MatrixCell {
  state: MatrixState;
  text: string;
  keys: readonly string[];
  read: string;
}

/**
 * The cell of authtempo: its text, where the code holds it (check-compare
 * fails a hold that the code lacks), and the guide that states it.
 */
export interface AuthtempoCell {
  text: string;
  holds: CodeHold;
  guide: string;
}

/** The groups of the matrix. Each group has a page of its own (ruling S7 of 2026-12-12). */
export const MATRIX_GROUPS = ["post-quantum", "agents"] as const;

/** One group of the matrix: the rows, the rows of no evidence, and the rows of "where others do more" of one page. */
export type MatrixGroup = (typeof MATRIX_GROUPS)[number];

/**
 * The page of each group and its entry of the collection `site`. Ruling S7 of
 * 2026-12-12 split the one page of both groups: it had 913 bytes left under
 * the 60 000 of ruling Q5, and each refresh of a cell adds bytes.
 */
export const MATRIX_PAGES: Readonly<Record<MatrixGroup, { path: string; entry: string }>> = {
  "post-quantum": { path: "/compare/post-quantum/", entry: "compare-post-quantum" },
  agents: { path: "/compare/agents/", entry: "compare-agents" },
};

/** One capability of the matrix. A cell is null when no full read confirmed it. */
export interface MatrixRow {
  id: string;
  group: MatrixGroup;
  capability: string;
  authtempo: AuthtempoCell;
  cells: Readonly<Record<MatrixProvider, MatrixCell | null>>;
}

/** A capability with no public evidence at any of the 17 providers on the day of the read, with what was searched. */
export interface NoEvidenceRow {
  id: string;
  group: MatrixGroup;
  capability: string;
  keys: readonly string[];
  read: string;
  authtempo: AuthtempoCell;
}

/** A topic where other providers do more, as /compare/ keeps a section for it. */
export interface OthersMoreRow {
  id: string;
  group: MatrixGroup;
  topic: string;
  others: string;
  authtempo: string;
  keys: readonly string[];
  read: string;
}

/** One host of the TLS probe: the group that it chose, its protocol, or the error of the handshake. */
export interface TlsProbeHost {
  provider: MatrixProvider;
  host: string;
  group: string | null;
  protocol: string | null;
  error: string | null;
}

/**
 * The record of the TLS probe that scripts/probe-tls.ts writes by hand. It
 * holds the times, the versions, the method, and the hosts. It holds no
 * place, no IP, and no city (ruling Q2 of the site update).
 */
export interface TlsProbe {
  start: string;
  end: string;
  node: string;
  openssl: string;
  method: string;
  hosts: TlsProbeHost[];
}

/** The probe record, by its path from the repository root. git must track it (check-matrix). */
export const PROBE_FILE = "apps/site/src/data/tls-probe.json";

/** The probe record. It throws when the file is missing, so the page claims no probe that it cannot read. */
export function readProbe(): TlsProbe {
  const text = readRepoText(PROBE_FILE);
  if (text === null) throw new Error(`compare-matrix.ts: ${PROBE_FILE} is missing`);
  return JSON.parse(text) as TlsProbe;
}

const PROBE = readProbe();
/** The day of the probe. Each cell of the probe has this read day. */
const PROBE_DAY = PROBE.start.slice(0, 10);
/** The day of each read of the site update. */
const READ = "2026-12-11";

/** A cell of a state, with its text and its keys, read on READ. */
function cell(state: MatrixState, text: string, ...keys: string[]): MatrixCell {
  return { state, text, keys, read: READ };
}
/** A cell with no public evidence, and the search that found none. */
function none(key: string, text = "No public evidence."): MatrixCell {
  return cell("no-evidence", text, key);
}

/**
 * The cells of `pq-tls` from the probe: "yes" when each host of the provider
 * chose the hybrid group, "mixed" when some did, and "no" when none did. A
 * provider with no host in the file is "not-applicable": the operator or the
 * app runs it. A provider whose hosts all failed the handshake is null.
 */
export function tlsCells(probe: TlsProbe): Record<MatrixProvider, MatrixCell | null> {
  const day = probe.start.slice(0, 10);
  const one = (p: MatrixProvider): MatrixCell | null => {
    const all = probe.hosts.filter((h) => h.provider === p);
    if (all.length === 0)
      return {
        state: "not-applicable",
        text: "No hosted host: the operator or the app runs it.",
        keys: [],
        read: day,
      };
    const hosts = all.filter((h) => h.error === null);
    if (hosts.length === 0) return null;
    const hybrid = hosts.filter((h) => h.group === POST_QUANTUM_GROUP).length;
    const others = [
      ...new Set(hosts.map((h) => h.group ?? "no group").filter((g) => g !== POST_QUANTUM_GROUP)),
    ];
    const failed = all.length - hosts.length;
    const text = [
      `${hybrid} of ${hosts.length} hosts chose ${POST_QUANTUM_GROUP}.`,
      others.length === 0
        ? ""
        : `${hybrid === 0 ? "They" : "The others"} chose ${others.join(" or ")}.`,
      failed === 0 ? "" : `${failed} gave no handshake.`,
    ];
    const state: MatrixState = hybrid === hosts.length ? "yes" : hybrid === 0 ? "no" : "mixed";
    return { state, text: text.filter((t) => t !== "").join(" "), keys: ["P1"], read: day };
  };
  return Object.fromEntries(MATRIX_PROVIDERS.map((p) => [p, one(p)])) as Record<
    MatrixProvider,
    MatrixCell | null
  >;
}

/**
 * The sources of the matrix, by key. Each page was read in full on its read
 * day, and each search ran on that day. A URL that now redirects is the URL
 * of its target. `dated` is the date that the source states, or "undated".
 */
export const MATRIX_SOURCES: readonly MatrixSource[] = [
  ...(
    [
      [
        "K1",
        "page",
        "https://www.descope.com/blog/post/descope-post-quantum-cryptography",
        "Descope blog: post-quantum cryptography",
        "2026-12-06",
      ],
      [
        "K2",
        "page",
        "https://workos.com/blog/workos-and-the-move-to-post-quantum-cryptography",
        "WorkOS blog: post-quantum",
        "2026-12-04",
      ],
      [
        "K3",
        "page",
        "https://clerk.com/docs/guides/how-clerk-works/security/post-quantum-cryptography",
        "Clerk docs: post-quantum cryptography",
        "undated",
      ],
      [
        "K5",
        "page",
        "https://supabase.com/blog/post-quantum-cryptography-and-your-supabase-project",
        "Supabase blog: post-quantum",
        "2026-12-04",
      ],
      [
        "K6",
        "page",
        "https://www.ory.com/blog/post-quantum-cryptography",
        "Ory blog: post-quantum cryptography",
        "2026-12-08",
      ],
      [
        "K8",
        "page",
        "https://fusionauth.io/blog/pqc-move-fast-dont-panic",
        "FusionAuth blog: the post-quantum plan",
        "undated",
      ],
      [
        "K8b",
        "release-notes",
        "https://fusionauth.io/docs/release-notes",
        "FusionAuth release notes: 1.70 of 2026-10-28 and 1.71 of 2026-11-17",
        "undated",
      ],
      [
        "K10",
        "repository",
        "https://github.com/better-auth/better-auth/pull/13098",
        "Better Auth pull request 13098: ML-DSA JWT keys",
        "2026-12-07",
      ],
      [
        "K10b",
        "release-notes",
        "https://github.com/better-auth/better-auth/releases/tag/v1.8.0-beta.13",
        "Better Auth v1.8.0-beta.13, a pre-release; stable is v1.7.30",
        "2026-12-07",
      ],
      [
        "K11",
        "repository",
        "https://github.com/better-auth/better-auth/pull/13125",
        "Better Auth pull request 13125: ML-DSA passkeys",
        "2026-12-07",
      ],
      [
        "K12",
        "repository",
        "https://github.com/keycloak/keycloak/issues/43690",
        "Keycloak issue 43690: post-quantum readiness, milestone 27.0",
        "2025-10-24",
      ],
      [
        "K12b",
        "repository",
        "https://github.com/keycloak/keycloak/issues/50084",
        "Keycloak issue 50084: ML-DSA passkeys, milestone 27.0",
        "2026-12-04",
      ],
      [
        "K13",
        "page",
        "https://www.okta.com/blog/product-innovation/quantum-computing-identity-security-risks/",
        "Okta blog: quantum computing risks",
        "2026-08-06",
      ],
      [
        "K14",
        "page",
        "https://www.microsoft.com/security/blog/2025/08/20/quantum-safe-security-progress-towards-next-generation-cryptography/",
        "Microsoft blog: quantum-safe progress",
        "2025-08-20",
      ],
      [
        "K14b",
        "page",
        "https://microsoft.com/en-us/security/blog/2026/06/30/microsoft-advances-quantum-safe-security-as-the-risk-timeline-shifts",
        "Microsoft blog: quantum-safe security, 2026",
        "2026-06-30",
      ],
      [
        "K15",
        "page",
        "https://cloud.google.com/blog/products/identity-security/pqc-in-plaintext-google-clouds-post-quantum-cryptography-roadmap",
        "Google Cloud blog: the post-quantum roadmap",
        "2026-08-12",
      ],
      [
        "K16",
        "page",
        "https://aws.amazon.com/security/post-quantum-cryptography/aws-pq-readiness-confidentiality/",
        "AWS: post-quantum readiness of each service",
        "undated",
      ],
      [
        "K19",
        "page",
        "https://auth0.com/blog/auth0-for-ai-agents-generally-available/",
        "Auth0 blog: Auth0 for AI Agents is GA",
        "2025-11-19",
      ],
      [
        "K20",
        "page",
        "https://www.okta.com/newsroom/articles/auth0-may-2026-product-innovations/",
        "Okta newsroom: Auth0 news, May 2026",
        "2026-05-21",
      ],
      [
        "K21",
        "page",
        "https://www.okta.com/newsroom/press-releases/okta-brings-first-class-identity-to-ai-agents-with-agent-sso/",
        "Okta press release: Agent SSO is GA",
        "2026-08-24",
      ],
      [
        "K22",
        "release-notes",
        "https://www.okta.com/blog/product-innovations/",
        "Okta product innovations: dated releases",
        "undated",
      ],
      [
        "K23",
        "page",
        "https://developer.okta.com/docs/guides/configure-ciba/main/",
        "Okta developer guide: CIBA",
        "undated",
      ],
      [
        "K24",
        "page",
        "https://clerk.com/agent-authentication",
        "Clerk: agent authentication for MCP servers",
        "undated",
      ],
      [
        "K24b",
        "release-notes",
        "https://clerk.com/changelog/2026-10-30-clerk-for-agent-auth",
        "Clerk changelog: Clerk for Agent Auth",
        "2026-10-30",
      ],
      ["K25", "page", "https://workos.com/mcp", "WorkOS: AuthKit for MCP", "undated"],
      [
        "K25b",
        "release-notes",
        "https://workos.com/changelog/agent-auth",
        "WorkOS changelog: Agent Auth",
        "undated",
      ],
      [
        "K25c",
        "release-notes",
        "https://workos.com/changelog/token-exchange-for-workos-connect",
        "WorkOS changelog: token exchange",
        "2026-11-10",
      ],
      [
        "K25d",
        "page",
        "https://workos.com/blog/august-2026-updates",
        "WorkOS blog: the updates of August 2026",
        "2026-09-02",
      ],
      [
        "K26",
        "page",
        "https://stytch.com/blog/connected-apps-standalone/",
        "Stytch blog: Connected Apps is GA",
        "2025-09-09",
      ],
      ["K26b", "page", "https://stytch.com/connected-apps", "Stytch: Connected Apps", "undated"],
      [
        "K27",
        "page",
        "https://www.descope.com/press-release/agentic-identity-hub-2.5",
        "Descope: Agentic Identity Hub 2.5",
        "2026-06-09",
      ],
      [
        "K27b",
        "page",
        "https://www.descope.com/blog/post/ciba-ai-agents-hooks",
        "Descope blog: CIBA for AI agents",
        "2026-07-09",
      ],
      [
        "K27c",
        "page",
        "https://docs.descope.com/agentic-identity-hub/core-components/mcp-servers/registration-methods",
        "Descope docs: MCP registration",
        "undated",
      ],
      [
        "K28",
        "page",
        "https://supabase.com/docs/guides/auth/oauth-server/getting-started",
        "Supabase docs: the OAuth 2.1 server",
        "undated",
      ],
      [
        "K28b",
        "page",
        "https://supabase.com/docs/guides/auth/oauth-server/mcp-authentication",
        "Supabase docs: MCP authentication",
        "undated",
      ],
      [
        "K30",
        "release-notes",
        "https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-whats-new.html",
        "Amazon Cognito: what's new",
        "undated",
      ],
      [
        "K32",
        "page",
        "https://fusionauth.io/blog/announcing-fusionauth-1-70",
        "FusionAuth blog: version 1.70",
        "undated",
      ],
      [
        "K33",
        "release-notes",
        "https://github.com/keycloak/keycloak/releases/tag/26.8.0",
        "Keycloak 26.8.0 release notes",
        "2026-10-01",
      ],
      [
        "K33b",
        "page",
        "https://www.keycloak.org/securing-apps/mcp-authz-server",
        "Keycloak: MCP authorization",
        "undated",
      ],
      [
        "K33c",
        "page",
        "https://www.keycloak.org/server/features",
        "Keycloak: server features",
        "undated",
      ],
      [
        "K34",
        "page",
        "https://better-auth.com/docs/plugins/oauth-provider",
        "Better Auth docs: the OAuth provider",
        "undated",
      ],
      [
        "K34b",
        "page",
        "https://better-auth.com/docs/beta/plugins/ciba",
        "Better Auth 1.8 beta docs: CIBA",
        "undated",
      ],
      [
        "K34c",
        "page",
        "https://better-auth.com/docs/beta/plugins/oauth-provider/tokens",
        "Better Auth 1.8 beta docs: tokens",
        "undated",
      ],
      [
        "K35",
        "page",
        "https://www.ory.com/blog/ory-launches-agent-security",
        "Ory blog: Ory Agent Security",
        "2026-06-09",
      ],
      [
        "K35b",
        "page",
        "https://www.ory.com/agentic-ai-security",
        "Ory: agentic AI security",
        "undated",
      ],
      [
        "K35c",
        "repository",
        "https://github.com/ory/hydra/issues/4061",
        "Ory Hydra issue 4061: CIMD, closed as completed",
        "2026-11-20",
      ],
      [
        "K36",
        "release-notes",
        "https://blog.logto.io/changelogs/2026-august",
        "Logto changelog: August 2026",
        "2026-08-31",
      ],
      ["K36b", "page", "https://logto.io/solutions/ai", "Logto: auth for AI agents", "undated"],
      ["K37", "page", "https://docs.kinde.com/mcp-servers/", "Kinde docs: MCP servers", "undated"],
      [
        "K37b",
        "page",
        "https://docs.kinde.com/mcp-servers/add-mcp-connection/",
        "Kinde docs: add an MCP connection",
        "undated",
      ],
      ["K38", "page", "https://agen.co/platform", "Agen.co by Frontegg: the platform", "undated"],
      [
        "K38b",
        "page",
        "https://developers.frontegg.com/ciam/guides/frontegg-ai/agent-authorization",
        "Frontegg docs: agent authorization",
        "undated",
      ],
      [
        "K38c",
        "page",
        "https://developers.frontegg.com/ciam/guides/authentication/m2m/token-exchange",
        "Frontegg docs: token exchange",
        "undated",
      ],
    ] as const
  ).map(
    ([key, kind, url, text, dated]): MatrixSource => ({ key, kind, url, text, dated, read: READ }),
  ),
  { key: "P1", kind: "probe", url: null, text: PROBE_FILE, dated: PROBE_DAY, read: PROBE_DAY },
  ...(
    [
      [
        "S1",
        '"Auth0 post-quantum cryptography ML-DSA token signing", and a site search of auth0.com',
      ],
      [
        "S2",
        '"Stytch post-quantum cryptography", "stytch.com post-quantum OR ML-DSA OR ML-KEM", and a site search of stytch.com',
      ],
      [
        "S3",
        '"Logto post-quantum JWT signing ML-DSA blog", a site search of logto.io, and the GitHub issues of logto-io/logto',
      ],
      [
        "S4",
        '"Kinde post-quantum OR quantum-safe token signing roadmap", and a site search of kinde.com',
      ],
      [
        "S5",
        '"Logto OR Kinde OR Frontegg post-quantum cryptography", and a site search of frontegg.com',
      ],
      ["S6", '"passkeys ML-DSA-44 COSE -48 support identity provider 2026"'],
      [
        "S7",
        '"Firebase Authentication AI agents MCP OAuth OR Identity Platform agent identity 2026"',
      ],
      [
        "S8",
        '"Microsoft Entra External ID AI agents MCP server authorization customer tenant 2026"',
      ],
      ["S10", "The Amazon Cognito what's new page, searched for CIBA"],
      [
        "S11",
        '"AI agent authorization signed receipt OR tamper-evident audit log agent actions", with the name of each provider',
      ],
      [
        "S12",
        '"identity provider canary OR honeytoken OR decoy credentials AI agents", with the name of each provider',
      ],
      [
        "S13",
        '"auth provider AI agent budget per run spending limit", with the name of each provider',
      ],
      [
        "S14",
        "K19, K23, K25d, K26b, K27b, K33c, K34b, and K38, read for a passkey assertion bound to one approval",
      ],
      [
        "S15",
        "K1, K2, K3, K5, K6, K8, K13, K14b, K15, and K16, read for a check that reports the TLS group of each outbound host",
      ],
      ["S16", "The Okta post-quantum blog of 2026-08-06, read for ML-DSA and token signing"],
      [
        "S17",
        "The Google Cloud post-quantum roadmap of 2026-08-12, read for Firebase and Identity Platform",
      ],
      ["S18", "The AWS post-quantum readiness page, read for the token signing of Amazon Cognito"],
      [
        "S19",
        "The Microsoft quantum-safe posts of 2025-08-20 and 2026-06-30, read for the token signing of Entra",
      ],
      ["S20", "The Stytch guide for AI agents and apps, read for RFC 8693 token exchange"],
      [
        "S21",
        "The Supabase OAuth server and MCP guides, read for token exchange and the approval of one action",
      ],
      ["S22", "The Ory Hydra issues, read for RFC 8693: request 1218 is open from 2018-12-08"],
      ["S23", "The FusionAuth 1.70 blog, read for the approval of one action"],
      ["S24", "The Ory Agent Security and agentic AI pages, read for the approval of one action"],
      ["S25", "The Clerk for Agent Auth changelog, read for token exchange, approval, and audit"],
    ] as const
  ).map(
    ([key, text]): MatrixSource => ({
      key,
      kind: "search",
      url: null,
      text,
      dated: READ,
      read: READ,
    }),
  ),
];

/** The cells of one row, in the order of MATRIX_PROVIDERS. null is a cell that no full read confirmed. */
type Cells = Record<MatrixProvider, MatrixCell | null>;

/**
 * The rows of the two tables. A cell states only what its sources say. No
 * cell names a price, a plan, or a tier.
 */
export const MATRIX_ROWS: readonly MatrixRow[] = [
  {
    id: "pq-tokens",
    group: "post-quantum",
    capability: "ML-DSA-signed tokens",
    authtempo: {
      text: 'jwtMint.alg "ML-DSA-44" signs each JWT of core. The default is EdDSA. It does not work with oauth.',
      holds: { key: "jwtMint.alg" },
      guide: "/docs/operations/key-rotation/#switch-to-ml-dsa-44",
    },
    cells: {
      auth0: none("S1"),
      okta: none("S16"),
      clerk: cell("announced", "Post-quantum session token signatures planned for Q1 2027.", "K3"),
      workos: cell(
        "announced",
        "Post-quantum algorithms are a target for the first half of 2027.",
        "K2",
      ),
      stytch: none("S2"),
      descope: cell(
        "yes",
        "Opt-in ML-DSA-44 for session and refresh tokens. The default stays RS256.",
        "K1",
      ),
      supabase: cell(
        "announced",
        "ML-DSA comes after interim ES384 and ES512 options, with no date.",
        "K5",
      ),
      firebase: none("S17"),
      cognito: none("S18"),
      entra: none("S19"),
      fusionauth: cell(
        "announced",
        "Post-quantum token signing planned for the first half of 2027.",
        "K8",
      ),
      keycloak: cell("announced", "Open issues for ML-DSA under the epic of release 27.0.", "K12"),
      "better-auth": cell(
        "beta",
        "ML-DSA keys for the JWT plugin in v1.8.0-beta.13.",
        "K10",
        "K10b",
      ),
      ory: cell(
        "announced",
        "Opt-in ML-DSA signing for Hydra and Kratos: in progress, no date.",
        "K6",
      ),
      logto: none("S3"),
      kinde: none("S4"),
      frontegg: none("S5"),
    } satisfies Cells,
  },
  {
    id: "pq-passkeys",
    group: "post-quantum",
    capability: "ML-DSA passkeys",
    authtempo: {
      text: `passkey.algorithms takes ${COSE_ALGORITHMS.ML_DSA_44}, the id of ML-DSA-44, where the Web Crypto of the runtime has it. A user also needs an authenticator that makes an ML-DSA-44 key, and most authenticators make classical keys.`,
      holds: { key: "passkey.algorithms" },
      guide: "/docs/reference/config/#passkeys",
    },
    cells: {
      auth0: none("S6"),
      okta: none("S6"),
      clerk: none("S6"),
      workos: none("S6"),
      stytch: none("S6"),
      descope: cell(
        "announced",
        "Passkeys will follow as authenticators add support, with no date.",
        "K1",
      ),
      supabase: cell("announced", "Passkeys are in an evaluation, with no date.", "K5"),
      firebase: none("S6"),
      cognito: none("S6"),
      entra: none("S6"),
      fusionauth: none("S6"),
      keycloak: cell(
        "announced",
        "Done for release 27.0, which is not out on the read day.",
        "K12b",
      ),
      "better-auth": cell(
        "beta",
        "New registrations prefer ML-DSA-44 in v1.8.0-beta.13.",
        "K11",
        "K10b",
      ),
      ory: cell("announced", "ML-DSA passkeys for Kratos are in progress.", "K6"),
      logto: none("S6"),
      kinde: none("S6"),
      frontegg: none("S6"),
    } satisfies Cells,
  },
  {
    id: "pq-plan",
    group: "post-quantum",
    capability: "Published post-quantum plan",
    authtempo: {
      text: "A docs page states what is post-quantum, what stays classical, and what stays open. It gives no dates.",
      holds: { file: "apps/site/src/content/docs/docs/concepts/post-quantum.md" },
      guide: "/docs/concepts/post-quantum/",
    },
    cells: {
      auth0: none("S1", "No public evidence of a plan from Auth0."),
      okta: cell(
        "yes",
        "A plan in two phases, hybrid key exchange first. It gives no dates.",
        "K13",
      ),
      clerk: cell(
        "yes",
        "A docs table with dates: RSA-3072 from 2026-12-04, post-quantum signatures in Q1 2027.",
        "K3",
      ),
      workos: cell("yes", "A blog post: post-quantum algorithms in the first half of 2027.", "K2"),
      stytch: none("S2"),
      descope: cell("yes", "A blog post. Its one date is 2027-03-15, for certificates.", "K1"),
      supabase: cell("yes", "Post-quantum TLS certificates in 2027. No date for ML-DSA.", "K5"),
      firebase: cell(
        "yes",
        "A Google Cloud roadmap with dates to 2029. It does not name Firebase.",
        "K15",
      ),
      cognito: cell("yes", "An AWS page lists the state of Cognito. It gives no dates.", "K16"),
      entra: cell(
        "yes",
        "A Microsoft program names Entra authentication: early adoption by 2029, done by 2033.",
        "K14",
        "K14b",
      ),
      fusionauth: cell(
        "yes",
        "Hybrid TLS in 1.71. Token signing planned for the first half of 2027.",
        "K8",
        "K8b",
      ),
      keycloak: cell(
        "yes",
        "A public epic with the milestone 27.0. It gives no calendar date.",
        "K12",
      ),
      "better-auth": null,
      ory: cell("yes", "A status table: done or in progress. It gives no dates.", "K6"),
      logto: none("S3"),
      kinde: none("S4"),
      frontegg: none("S5"),
    } satisfies Cells,
  },
  {
    id: "pq-tls",
    group: "post-quantum",
    capability: `Hosted host chooses ${POST_QUANTUM_GROUP} (our probe)`,
    authtempo: {
      text: `Your host chooses the group. authtempo check offers ${POST_QUANTUM_GROUP} before three classical groups and reads the group of the host.`,
      holds: { command: "check" },
      guide: "/docs/reference/cli/check/#key_agreement",
    },
    cells: tlsCells(PROBE),
  },
  {
    id: "ag-product",
    group: "agents",
    capability: "Agent product and its status",
    authtempo: {
      text: "Agent grants in core: units, a rate per minute, a scope, a resource, and a life.",
      holds: { feature: "agents" },
      guide: "/docs/guides/agent-grants/#the-delegation-request",
    },
    cells: {
      auth0: cell("yes", "Auth0 for AI Agents, GA on 2025-11-19.", "K19"),
      okta: cell(
        "yes",
        "Okta for AI Agents, GA on 2026-04-30, with GA releases to 2026-12-09.",
        "K22",
      ),
      clerk: cell("beta", "Clerk for Agent Auth, in a private beta from 2026-10-30.", "K24b"),
      workos: cell("early-access", "Agent Auth, in early access.", "K25b"),
      stytch: cell("yes", "Connected Apps, GA on 2025-09-09.", "K26"),
      descope: cell("yes", "Agentic Identity Hub 2.5, with no status label.", "K27"),
      supabase: cell("beta", "An OAuth 2.1 server for MCP clients, in beta.", "K28", "K28b"),
      firebase: none("S7"),
      cognito: cell(
        "yes",
        "Token exchange, DCR, and CIMD for MCP clients and AI agents, from 2026-11.",
        "K30",
      ),
      entra: none("S8", "No public evidence for External ID."),
      fusionauth: cell("yes", "Version 1.70: CIMD and token exchange for AI agents.", "K32", "K8b"),
      keycloak: cell(
        "preview",
        "Token exchange delegation for AI agents, a preview in 26.8.0.",
        "K33",
      ),
      "better-auth": cell(
        "yes",
        "MCP and CIMD stable. Token exchange and CIBA in the 1.8 beta.",
        "K34",
        "K34b",
      ),
      ory: cell("yes", "Ory Agent Security, available from 2026-06-09.", "K35"),
      logto: cell("yes", "Auth for AI agents and MCP servers. CIMD apps in 1.43.0.", "K36", "K36b"),
      kinde: cell("beta", "MCP connections, in beta.", "K37"),
      frontegg: cell("yes", "Agen.co by Frontegg, with no status label.", "K38"),
    } satisfies Cells,
  },
  {
    id: "ag-narrow",
    group: "agents",
    capability: "Delegated token for an agent",
    authtempo: {
      text: "RFC 8693 token exchange gives an agent grant. A grant never has more than its parent.",
      holds: { feature: "agents" },
      guide: "/docs/guides/agent-grants/#how-a-grant-narrows",
    },
    cells: {
      auth0: cell(
        "yes",
        "On-Behalf-Of Token Exchange: a scoped token for the next service.",
        "K20",
      ),
      okta: cell(
        "yes",
        "Agent SSO with Cross App Access, GA. Scoped tokens at each MCP hop.",
        "K21",
        "K22",
      ),
      clerk: none("S25"),
      workos: cell(
        "yes",
        "RFC 8693 in WorkOS Connect. The new token can have fewer scopes.",
        "K25c",
      ),
      stytch: none("S20"),
      descope: cell("yes", "OAuth token exchange for delegated agent access.", "K27"),
      supabase: none("S21"),
      firebase: none("S7"),
      cognito: cell(
        "yes",
        "RFC 8693: a narrower scope, one audience, and no refresh token.",
        "K30",
      ),
      entra: none("S8", "No public evidence for External ID."),
      fusionauth: cell("yes", "RFC 8693 with tokens of fewer scopes, version 1.70.", "K32", "K8b"),
      keycloak: cell(
        "preview",
        "Token exchange delegation with consent, a preview in 26.8.0.",
        "K33",
      ),
      "better-auth": cell("beta", "RFC 8693 token exchange in the 1.8 beta.", "K34c"),
      ory: none("S22"),
      logto: cell("yes", "Token exchange gives a scoped token for your API.", "K36b"),
      kinde: null,
      frontegg: cell("yes", "RFC 8693: an agent gets a delegated token for the user.", "K38c"),
    } satisfies Cells,
  },
  {
    id: "ag-approval",
    group: "agents",
    // Ruling S9 (review M3): the cells of Okta and Keycloak are CIBA with no agent named, so
    // the column states what each cell shows: a person approves one action.
    capability: "Approval of one action by a person",
    authtempo: {
      text: "The person approves one exact action: the grant, the tool, a hash of the arguments, and a summary.",
      holds: { key: "agents.approval" },
      guide: "/docs/guides/agent-grants/#what-an-approval-binds-to",
    },
    cells: {
      auth0: cell("yes", "Asynchronous Authorization by CIBA, GA.", "K19"),
      okta: cell("yes", "CIBA approval of one transaction. The guide does not name agents.", "K23"),
      clerk: none("S25"),
      workos: cell("early-access", "Airlock can send a call to a person for approval.", "K25d"),
      stytch: cell(
        "yes",
        "Device authorization flows ask a person to approve some operations.",
        "K26b",
      ),
      descope: cell(
        "yes",
        "CIBA approval of an agent action. Email is the one channel.",
        "K27b",
        "K27",
      ),
      supabase: none("S21"),
      firebase: none("S7"),
      cognito: none("S10"),
      entra: none("S8", "No public evidence for External ID."),
      fusionauth: none("S23"),
      keycloak: cell(
        "yes",
        "CIBA is a supported feature, on by default. The page does not name agents.",
        "K33c",
      ),
      "better-auth": cell(
        "beta",
        "A CIBA plugin in the 1.8 beta, for an agent that needs approval.",
        "K34b",
      ),
      ory: none("S24"),
      logto: null,
      kinde: null,
      frontegg: cell("yes", "A verdict for each action can ask a person.", "K38"),
    } satisfies Cells,
  },
  {
    id: "ag-mcp",
    group: "agents",
    capability: "MCP authorization",
    authtempo: {
      text: "The OAuth provider of core takes dynamic registration and CIMD (oauth.registration).",
      holds: { feature: "oauthRegistration" },
      guide: "/docs/guides/oauth-provider/#client-metadata-documents",
    },
    cells: {
      auth0: cell("yes", "Auth for MCP, GA on 2026-05-21.", "K20"),
      okta: cell(
        "yes",
        "One authorization server for many MCP servers, and CIMD for agents, GA.",
        "K22",
      ),
      clerk: cell("yes", "Clerk issues the tokens of your MCP server after a consent page.", "K24"),
      workos: cell("yes", "AuthKit is an OAuth 2.1 authorization server for MCP.", "K25"),
      stytch: cell("yes", "OAuth 2.1 with DCR and CIMD.", "K26b"),
      descope: cell("yes", "CIMD, DCR, and pre-registration for MCP servers.", "K27c"),
      supabase: cell("beta", "An OAuth 2.1 server in beta, with optional DCR.", "K28", "K28b"),
      firebase: none("S7"),
      cognito: cell("yes", "DCR and CIMD for MCP clients, from 2026-11-19.", "K30"),
      entra: none("S8", "No public evidence for External ID."),
      fusionauth: cell("yes", "CIMD registration, version 1.70.", "K32", "K8b"),
      keycloak: cell("yes", "DCR is supported. CIMD is experimental.", "K33b"),
      "better-auth": cell("yes", "An MCP plugin with DCR and CIMD.", "K34"),
      ory: cell(
        "yes",
        "OAuth 2.1 for MCP servers. CIMD on Ory Network from 2026-11-20.",
        "K35b",
        "K35c",
      ),
      logto: cell("yes", "Dynamic apps with CIMD in 1.43.0.", "K36"),
      kinde: cell(
        "beta",
        'MCP connections in beta. Each client sends a "user API key".',
        "K37",
        "K37b",
      ),
      frontegg: cell(
        "yes",
        "Your product as a governed MCP server, with policies for each agent.",
        "K38",
        "K38b",
      ),
    } satisfies Cells,
  },
  {
    id: "ag-audit",
    group: "agents",
    capability: "Audit of agent actions",
    authtempo: {
      text: "Numbered receipts for each grant. Each page has a signed head that checkReceiptHead checks.",
      holds: { key: "agents.receipts" },
      guide: "/docs/guides/agent-grants/#the-signed-head",
    },
    cells: {
      auth0: cell(
        "announced",
        "Agent as Principal, announced for a developer preview in June 2026, would audit agent actions apart from users. No later Auth0 page confirms it.",
        "K20",
      ),
      okta: cell("yes", "Agent Gateway audits the connections of agents, GA on 2026-10-08.", "K22"),
      clerk: none("S25"),
      workos: cell("early-access", "Airlock logs each request and its verdict.", "K25d"),
      stytch: null,
      descope: cell("yes", "Attribution and audits for agents, in 2.5.", "K27"),
      supabase: null,
      firebase: none("S7"),
      cognito: null,
      entra: none("S8", "No public evidence for External ID."),
      fusionauth: cell("yes", "Each token exchange attempt goes in the audit log.", "K32"),
      keycloak: cell("preview", "Audit events of each delegation, a preview in 26.8.0.", "K33"),
      "better-auth": null,
      ory: cell("yes", "Audit trails of agent actions.", "K35"),
      logto: null,
      kinde: cell("beta", "An audit entry for each tool call that Kinde proxies.", "K37"),
      frontegg: cell("yes", "Each verdict is logged as evidence.", "K38"),
    } satisfies Cells,
  },
];

/** The capabilities with no public evidence at any of the 17 providers on the day of the search. */
export const NO_EVIDENCE_ROWS: readonly NoEvidenceRow[] = [
  {
    id: "budget",
    group: "agents",
    capability: "A budget of units in an agent grant",
    keys: ["S13"],
    read: READ,
    authtempo: {
      text: "A grant holds units and a rate per minute.",
      holds: { key: "agents.budget" },
      guide: "/docs/guides/agent-grants/#the-delegation-request",
    },
  },
  {
    id: "canary",
    group: "agents",
    capability: "Canary values and decoy tools",
    keys: ["S12"],
    read: READ,
    authtempo: {
      text: "A canary value or a decoy tool trips the grant. By default the trip ends it.",
      holds: { key: "agents.canary" },
      guide: "/docs/guides/agent-grants/#canaries-and-decoy-tools",
    },
  },
  {
    id: "receipts",
    group: "agents",
    capability: "Signed receipts of agent actions",
    keys: ["S11"],
    read: READ,
    authtempo: {
      text: "Numbered receipts, and a signed head for each page of them.",
      holds: { key: "agents.receipts" },
      guide: "/docs/guides/agent-grants/#the-signed-head",
    },
  },
  {
    id: "presence",
    group: "agents",
    capability: "A passkey bound to one approval",
    keys: ["S14"],
    read: READ,
    authtempo: {
      text: 'An approval can need one passkey assertion over its own challenge. The default is "none".',
      holds: { key: "agents.approval.presence" },
      guide: "/docs/guides/agent-grants/#the-proof-of-presence",
    },
  },
  {
    id: "outbound",
    group: "post-quantum",
    capability: "A TLS report for each outbound host",
    keys: ["S15"],
    read: READ,
    authtempo: {
      text: "authtempo check --outbound gives one line for each outbound host that it can name, and for each host that you give with --outbound-host.",
      // The text claims the flag --outbound, so the hold is its module, not the command (review M7).
      holds: { file: "packages/cli/src/outbound.ts" },
      guide: "/docs/reference/cli/check/#outbound_key_agreement",
    },
  },
];

/** The version of core, for the row of a release with a stability label. It throws with no version, so the row never states a wrong one. */
const CORE_VERSION = (() => {
  const v = (
    JSON.parse(readRepoText("packages/core/package.json") ?? "{}") as { version?: unknown }
  ).version;
  if (typeof v !== "string")
    throw new Error("compare-matrix.ts: packages/core/package.json has no version");
  return v;
})();
const tls = tlsCells(PROBE);
const hosted = MATRIX_PROVIDERS.filter((p) => tls[p] !== null && tls[p].state !== "not-applicable");

/**
 * The topics where other providers do more, as /compare/ keeps a section for
 * them (owner decision 2 of 2026-12-11). The authtempo side says what it has,
 * and what it does not have.
 */
export const OTHERS_MORE_ROWS: readonly OthersMoreRow[] = [
  {
    id: "hybrid-host",
    group: "post-quantum",
    topic: `A hosted host that chooses ${POST_QUANTUM_GROUP}`,
    others: `In our probe, ${hosted.filter((p) => tls[p]?.state === "yes").length} of ${hosted.length} hosted providers chose it on each host, and ${hosted.filter((p) => tls[p]?.state === "mixed").length} on some hosts.`,
    authtempo:
      "authtempo runs on your host, so your host chooses the group. authtempo check reads it.",
    keys: ["P1"],
    read: PROBE_DAY,
  },
  {
    id: "ciba",
    group: "agents",
    topic: "Approval by CIBA",
    others:
      "Auth0 ships CIBA approval as GA. Okta, Descope, and Keycloak have CIBA, and Better Auth has it in a beta.",
    authtempo: "An approve page binds one action. authtempo has no CIBA.",
    keys: ["K19", "K23", "K27b", "K33c", "K34b"],
    read: READ,
  },
  {
    id: "mcp-ga",
    group: "agents",
    topic: "MCP authorization in a GA release",
    others: "Okta ships CIMD for agents as GA on 2026-10-01, and Auth0 ships Auth for MCP as GA.",
    authtempo: `authtempo has DCR and CIMD at version ${CORE_VERSION}.${CORE_VERSION.startsWith("0.") ? " No release of authtempo is 1.0 yet." : ""}`,
    keys: ["K22", "K20"],
    read: READ,
  },
  {
    id: "vault",
    group: "agents",
    topic: "A vault of third-party tokens for agents",
    others: "Auth0 has Token Vault, and Logto has Secret Vault.",
    authtempo: "Core stores no access token of a provider.",
    keys: ["K19", "K36b"],
    read: READ,
  },
  {
    id: "xaa",
    group: "agents",
    topic: "Cross-app access",
    others: "Okta ships Agent SSO with Cross App Access as GA on 2026-08-24.",
    authtempo: "authtempo has no cross-app access.",
    keys: ["K21"],
    read: READ,
  },
];

/** Where the code holds a claim, in the words of the page. */
export function holdText(h: CodeHold): string {
  if ("key" in h) return `config key ${h.key}`;
  if ("command" in h) return `command authtempo ${h.command}`;
  if ("feature" in h) return `route feature ${h.feature}`;
  if ("file" in h) return `file ${h.file}`;
  if ("route" in h) return `route ${h.route}`;
  return `route auth ${h.auth}`;
}

/**
 * Each authtempo cell of the matrix, by its page id, with where the code
 * holds it. check-compare fails a hold that the code lacks.
 */
export function matrixClaims(): { id: string; holds: CodeHold }[] {
  return [
    ...MATRIX_ROWS.map((r) => ({ id: `mxa-${r.id}`, holds: r.authtempo.holds })),
    ...NO_EVIDENCE_ROWS.map((n) => ({ id: `mxn-${n.id}`, holds: n.authtempo.holds })),
  ];
}

/** Each source key that a fact names: the keys of a cell, of a row of no evidence, or of a row of "where others do more". */
export function namedKeys(
  rows: readonly MatrixRow[],
  none: readonly NoEvidenceRow[],
  more: readonly OthersMoreRow[],
): Set<string> {
  return new Set([
    ...rows.flatMap((r) => Object.values(r.cells).flatMap((c) => c?.keys ?? [])),
    ...none.flatMap((n) => n.keys),
    ...more.flatMap((m) => m.keys),
  ]);
}

/**
 * The facts of the page of one group, and the sources that they name, in the
 * order of MATRIX_SOURCES. A source of the other page only stays off this page.
 */
export function matrixGroup(group: MatrixGroup): {
  rows: MatrixRow[];
  none: NoEvidenceRow[];
  more: OthersMoreRow[];
  sources: MatrixSource[];
} {
  const rows = MATRIX_ROWS.filter((r) => r.group === group);
  const none = NO_EVIDENCE_ROWS.filter((n) => n.group === group);
  const more = OTHERS_MORE_ROWS.filter((m) => m.group === group);
  const named = namedKeys(rows, none, more);
  return { rows, none, more, sources: MATRIX_SOURCES.filter((s) => named.has(s.key)) };
}

/** "2026-12-11T14:35:08.082Z" as "2026-12-11 14:35:08". */
const at = (iso: string) => `${iso.slice(0, 10)} ${iso.slice(11, 19)}`;

/** The labels of the matrix page outside its entry. check-terms and check-sentences read them. */
export const MATRIX_PAGE = {
  provider: "Provider",
  authtempo: "authtempo",
  read: "Read",
  sources: "Sources",
  notChecked: "Not checked",
  guide: "Guide",
  code: "Code",
  capability: "Capability",
  searched: "Searched",
  topic: "Topic",
  others: "Others",
  dated: "dated",
  readLower: "read",
  probeNote: `One probe from one network at one time: ${at(PROBE.start)} to ${at(PROBE.end)} UTC. Method: ${PROBE.method}, in Node ${PROBE.node} with OpenSSL ${PROBE.openssl}. Another tenant, region, or custom domain can give another result.`,
} as const;

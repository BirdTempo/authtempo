/**
 * The capability matrix of /compare/agents-and-post-quantum/ (the site update
 * of 2026-12-11, owner decision 2). It puts the post-quantum and agent
 * capabilities of authtempo beside 17 other auth providers. Each cell about
 * another provider has a public source and the day of the read, or it is
 * null: no full read confirmed it, and the page shows MATRIX_PAGE.notChecked.
 * No cell names a price, a plan, or a tier (decision 3 of 2026-10-14).
 * Task 0 gives the types and the names; Task 3 fills the rows and the sources.
 */

import type { CodeHold } from "../../scripts/check-compare.ts";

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
 * evidence; it never means that the provider lacks the feature.
 */
export type MatrixState =
  | "yes"
  | "beta"
  | "preview"
  | "early-access"
  | "announced"
  | "no-evidence"
  | "mixed"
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

/** One capability of the matrix. A cell is null when no full read confirmed it. */
export interface MatrixRow {
  id: string;
  group: "post-quantum" | "agents";
  capability: string;
  authtempo: AuthtempoCell;
  cells: Readonly<Record<MatrixProvider, MatrixCell | null>>;
}

/** A capability with no public evidence at any of the 17 providers on the day of the read, with what was searched. */
export interface NoEvidenceRow {
  id: string;
  capability: string;
  keys: readonly string[];
  read: string;
  authtempo: AuthtempoCell;
}

/** A topic where other providers do more, as /compare/ keeps a section for it. */
export interface OthersMoreRow {
  id: string;
  topic: string;
  others: string;
  authtempo: string;
  keys: readonly string[];
  read: string;
}

/** The sources of the matrix, by key. Task 3 fills it. */
export const MATRIX_SOURCES: readonly MatrixSource[] = [];

/** The rows of the two tables. Task 3 fills them. */
export const MATRIX_ROWS: readonly MatrixRow[] = [];

/** The capabilities with no public evidence at any provider. Task 3 fills them. */
export const NO_EVIDENCE_ROWS: readonly NoEvidenceRow[] = [];

/** The topics where other providers do more. Task 3 fills them. */
export const OTHERS_MORE_ROWS: readonly OthersMoreRow[] = [];

/** The labels of the matrix page outside its entry. Task 3 adds probeNote. */
export const MATRIX_PAGE = {
  provider: "Provider",
  authtempo: "authtempo",
  read: "Read",
  sources: "Sources",
  notChecked: "Not checked",
} as const;

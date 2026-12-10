import type { ResolvedConfig } from "../config.js";
import { randomToken } from "../primitives/crypto.js";
import { clientRef } from "../redact.js";
import type { ClientAuthMethod, OAuthClientRow } from "../schema.js";
import type { Where } from "../storage/port.js";
import { deleteTreesOf, endGrantsOfClient, endHeldOf, endTreesOfClient } from "./agent-grants.js";
import { newClientSecret } from "./oauth-client-secret.js";
import { CLIENT_ID_PREFIX, type ClientFields, validClientMetadata } from "./oauth-clients.js";
import { deleteFamilies, endFamilies, familyEnds } from "./oauth-family.js";
import { type OAuthResult, oauthFail, oauthOk } from "./oauth-result.js";
import { redirectSector, sectorOf } from "./oauth-subject.js";

/**
 * The in-process client API of the provider (plan 12e, `api.oauth.clients`).
 * No route serves it: an app calls it from its own admin code.
 *
 * The secret rule is in `oauth-client-secret.ts`. The secret leaves the
 * server once, in the answer of create or rotate.
 */

/** The page size of `listClients`: the default and the most. */
const LIST_MAX = 100;
/**
 * The hours that the old secret of a rotation still passes: 0 to 168,
 * default 24. A deploy of the client's new secret needs a window; a week
 * bounds a leaked old secret.
 */
const KEEP_OLD_HOURS_DEFAULT = 24;
const KEEP_OLD_HOURS_MAX = 168;
const HOUR_MS = 3_600_000;
/** A list cursor: the creation time in epoch milliseconds, a dot, and the client id. */
const CURSOR_RE = /^(\d{1,15})\.(.+)$/;

/** The fields that a create or an update takes. A field left out keeps its default or its value. */
export interface ClientInput {
  name?: string | null;
  redirectUris?: string[];
  /** Default `none`. An update cannot change it. */
  authMethod?: ClientAuthMethod;
  grantTypes?: string[];
  jwks?: Record<string, unknown> | null;
  jwksUri?: string | null;
  /** The app scopes that this client may ask on the `client_credentials` grant. No built-in scope. */
  credentialsScopes?: string[];
  /** True when this client may call the introspection endpoint. */
  introspect?: boolean;
  postLogoutRedirectUris?: string[];
  /** The https URI that gets the back-channel logout token, or null: none. Needs `oauth.fetch`. */
  backchannelLogoutUri?: string | null;
  /** True when the logout token must hold `sid`. Core always sends it. */
  backchannelLogoutSessionRequired?: boolean;
  subjectType?: "public" | "pairwise";
  dpopBound?: boolean;
}

/** Every field of a client but the two secret hashes. */
export type ClientSummary = Omit<OAuthClientRow, "secretHash" | "previousSecretHash">;

/** The metadata name of each input field, for `validClientMetadata`. */
const METADATA_NAMES: Readonly<Record<keyof ClientInput, string>> = {
  name: "client_name",
  redirectUris: "redirect_uris",
  authMethod: "token_endpoint_auth_method",
  grantTypes: "grant_types",
  jwks: "jwks",
  jwksUri: "jwks_uri",
  credentialsScopes: "credentials_scopes",
  introspect: "introspect",
  postLogoutRedirectUris: "post_logout_redirect_uris",
  backchannelLogoutUri: "backchannel_logout_uri",
  backchannelLogoutSessionRequired: "backchannel_logout_session_required",
  subjectType: "subject_type",
  dpopBound: "dpop_bound_access_tokens",
};

function summaryOf(row: OAuthClientRow): ClientSummary {
  const { secretHash: _s, previousSecretHash: _p, ...summary } = row;
  return summary;
}

/** The input in metadata names, or null when it holds a key that is not a field of `ClientInput`. */
function metadataOf(input: Record<string, unknown>): Record<string, unknown> | null {
  const m: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(input)) {
    if (value === undefined) continue;
    if (!Object.hasOwn(METADATA_NAMES, key)) return null;
    m[METADATA_NAMES[key as keyof ClientInput]] = value;
  }
  return m;
}

/** The input of a row, for an update that changes some fields. */
function inputOf(row: ClientFields): Required<ClientInput> {
  return {
    name: row.name,
    redirectUris: row.redirectUris,
    authMethod: row.authMethod,
    grantTypes: row.grantTypes,
    jwks: row.jwks,
    jwksUri: row.jwksUri,
    credentialsScopes: row.credentialsScopes,
    introspect: row.introspect,
    postLogoutRedirectUris: row.postLogoutRedirectUris,
    backchannelLogoutUri: row.backchannelLogoutUri,
    backchannelLogoutSessionRequired: row.backchannelLogoutSessionRequired,
    subjectType: row.subjectType,
    dpopBound: row.dpopBound,
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

async function clientRow(
  config: ResolvedConfig,
  clientId: unknown,
): Promise<OAuthClientRow | null> {
  if (typeof clientId !== "string") return null;
  return config.storage.findOne("oauthClient", [{ field: "id", op: "eq", value: clientId }]);
}

/**
 * A new client of kind `api`. A secret method answers its secret here, once.
 * No route makes such a client, so a refusal emits its event too (plan 12h Task 6).
 */
export async function createClient(
  config: ResolvedConfig,
  input: ClientInput,
): Promise<OAuthResult<{ client: ClientSummary; clientSecret?: string }>> {
  const r = await newApiClient(config, input);
  config.observe.emit(
    r.ok
      ? {
          name: "oauth.client_register",
          clientRef: await clientRef(r.value.client.id),
          outcome: "success",
        }
      : { name: "oauth.client_register", outcome: "failure", code: r.error },
  );
  return r;
}

async function newApiClient(
  config: ResolvedConfig,
  input: ClientInput,
): Promise<OAuthResult<{ client: ClientSummary; clientSecret?: string }>> {
  const m = isRecord(input) ? metadataOf(input) : null;
  if (!m) return oauthFail("invalid_client_metadata");
  const fields = validClientMetadata(config, m, "create");
  if (!fields.ok) return fields;
  const now = config.clock.now();
  const secret = await newClientSecret(fields.value.authMethod);
  const row = await config.storage.create("oauthClient", {
    id: randomToken(CLIENT_ID_PREFIX),
    // An operator made this client on purpose: the 90-day idle sweep of plan 9g keeps it.
    kind: "api",
    lastSeenAt: now,
    createdAt: now,
    updatedAt: now,
    ...fields.value,
    secretHash: secret?.hash ?? null,
    secretExpiresAt: null,
    previousSecretHash: null,
    previousSecretUntil: null,
  });
  return oauthOk({
    client: summaryOf(row),
    ...(secret ? { clientSecret: secret.secret } : {}),
  });
}

/** One client of any kind, or `invalid_client`. */
export async function getClient(
  config: ResolvedConfig,
  input: { clientId: string },
): Promise<OAuthResult<ClientSummary>> {
  const row = await clientRow(config, input?.clientId);
  return row ? oauthOk(summaryOf(row)) : oauthFail("invalid_client");
}

/**
 * The clients of every kind, newest first, `limit` (1 to 100, default 100)
 * per page. `next` is the cursor of the next page, or null on the last page.
 * The port has no OR, so a page past the cursor is two reads: the rest of
 * the cursor's own time, then the older times.
 */
export async function listClients(
  config: ResolvedConfig,
  input: { cursor?: string; limit?: number } = {},
): Promise<OAuthResult<{ clients: ClientSummary[]; next: string | null }>> {
  const limit = input.limit ?? LIST_MAX;
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > LIST_MAX)
    return oauthFail("invalid_request");
  const cursor = input.cursor === undefined ? null : CURSOR_RE.exec(input.cursor);
  if (input.cursor !== undefined && !cursor) return oauthFail("invalid_request");
  const order = {
    sort: [
      { field: "createdAt" as const, dir: "desc" as const },
      { field: "id" as const, dir: "desc" as const },
    ],
  };
  // One row more than the page: it tells whether a next page exists.
  const want = limit + 1;
  let rows: OAuthClientRow[];
  if (!cursor) {
    rows = await config.storage.findMany("oauthClient", [], { ...order, limit: want });
  } else {
    const at = new Date(Number(cursor[1]));
    const same: Where<"oauthClient">[] = [
      { field: "createdAt", op: "eq", value: at },
      { field: "id", op: "lt", value: cursor[2] },
    ];
    rows = await config.storage.findMany("oauthClient", same, { ...order, limit: want });
    if (rows.length < want)
      rows = rows.concat(
        await config.storage.findMany(
          "oauthClient",
          [{ field: "createdAt", op: "lt", value: at }],
          { ...order, limit: want - rows.length },
        ),
      );
  }
  const page = rows.slice(0, limit);
  const last = page[page.length - 1];
  const next = rows.length > limit && last ? `${last.createdAt.getTime()}.${last.id}` : null;
  return oauthOk({ clients: page.map(summaryOf), next });
}

/**
 * Changes the fields that `input` names on a `cl_` client. A CIMD client
 * answers `invalid_client`: its document is the source of its fields. The id, the
 * method, and the secret never change here: `invalid_client_metadata` for
 * `authMethod` or any key that is not a field of `ClientInput`.
 */
export async function updateClient(
  config: ResolvedConfig,
  input: { clientId: string } & Omit<ClientInput, "authMethod">,
): Promise<OAuthResult<ClientSummary>> {
  if (!isRecord(input)) return oauthFail("invalid_client_metadata");
  const { clientId, ...patch } = input;
  const row = await clientRow(config, clientId);
  if (!row || row.kind === "cimd") return oauthFail("invalid_client");
  if ("authMethod" in patch) return oauthFail("invalid_client_metadata");
  const change = metadataOf(patch);
  const whole = metadataOf(inputOf(row));
  if (!change || !whole) return oauthFail("invalid_client_metadata");
  const fields = validClientMetadata(config, { ...whole, ...change }, "create");
  if (!fields.ok) return fields;
  // A new sector gives each user of a pairwise client a new subject, and the
  // client loses its users. So the sector stays (ruling 32 of plan 12e).
  if (
    row.subjectType === "pairwise" &&
    fields.value.subjectType === "pairwise" &&
    redirectSector(fields.value.redirectUris) !== sectorOf(row)
  )
    return oauthFail("invalid_client_metadata");
  const now = config.clock.now();
  await config.storage.update("oauthClient", [{ field: "id", op: "eq", value: row.id }], {
    ...fields.value,
    updatedAt: now,
  });
  return oauthOk(summaryOf({ ...row, ...fields.value, updatedAt: now }));
}

/**
 * Deletes a client with every row that names it, in one transaction. The
 * rows are the consents, the refresh tokens, the device grants, the session
 * links, and the back-channel logouts to deliver. The last three tables have no index
 * on `clientId`, so their deletes scan; this call is an admin action, not a
 * request path. After the commit, each refresh family of the client ends
 * with its mark (`endFamilies`, ruling 43 of plan 12e).
 *
 * The agent grants of the client go too (plan 14a Task 10, rulings R23,
 * T10-R1, T10-R4, and T10-R6). Before the transaction, while the client row
 * stays: the update of the trees of the client (`endTreesOfClient`), then the
 * held loop (`endHeldOf`), which ends each live row that the client holds in
 * a tree of another root client, with the rows below it (review R3-M1). Then
 * the transaction deletes the client row first, so a delegation that reads
 * its client after its insert finds none and removes its own row (CR1, CR3).
 * Its last statement ends the trees again, after the refresh rows for the
 * lock order (CR16). After the commit: `endFamilies`; one delete of each
 * refresh row of the client that a request in flight wrote; the held loop
 * again, for a row that committed during the first one; and the tree delete,
 * one page in each transaction (`deleteTreesOf`). The page loop runs until no
 * row is left, so it also takes a row that commits after the transaction
 * (R18). The grant steps run also with `agents` off (ruling T10-R5).
 *
 * D1 can stop a call at its 51st query. A stop in the first held loop leaves
 * the client row in place, with each subtree that the call ended, and the
 * next delete call reads only the live rows left and goes on. Each held top
 * gets its second run right after its page, so a child of a third client
 * that raced its first update ends too (final review I2). A stop after the
 * transaction leaves the client gone and each page that committed deleted.
 * A grant that a delegation commits after the first held loop can stay live
 * until a later delete call for the same id ends it: such a call runs the
 * grant steps again and answers `invalid_client` as before.
 *
 * One `agents.end` for each committed step that ended rows, at once: the
 * first tree update, each held page, the transaction, and each step after it
 * (review R3-M2). So a call that D1 stops loses no count.
 *
 * The D1 statements: 1 read of the client; 1 tree update and H of the held
 * loop (1 for each read, the last one empty, and 2 for each held top); 9 in
 * the transaction (6 deletes, the read of `deleteFamilies`, and the tree
 * update with its undo read); 1 + 2F of `endFamilies` for F families; 1
 * delete; 1 held read; and P of `deleteTreesOf` (5 for each 50 rows of
 * trees, 7 for each page of a held subtree, 2 at the end; plan 14b added the
 * canary delete, and plan 14c the approval delete before the transaction of
 * each page, rulings A27 and A29 (1)). So 14 + 2F + H + P, and 17 + 2F with
 * no grant (9 + 2F before plan 14a). A call for an id with no client row:
 * 1 + 1 + 1 + H + P, so 6 with no grant. Measured on D1 2026-12-09 (plan 14b
 * Task 12, head 70bac441a with the fix round of the task, Apple M5 Max, 18
 * cores, load 9.22; adapter-d1/test/agent-sweep-budget.test.ts) for 300
 * one-row trees with a refresh family each: the first call meets query 51 in
 * `endFamilies` (its last statement deletes the refresh rows of one family)
 * and deletes no grant row; the second call finds no client and deletes the
 * 300 rows in 31 queries (30 and the schema check). With the approval delete
 * of plan 14c the second call sends 37 by count (6 pages of 5, 2 at the end,
 * 4 of the start, and the schema check); Task 12 measures it.
 */
export async function deleteClient(
  config: ResolvedConfig,
  input: { clientId: string },
): Promise<OAuthResult<{ ok: true }>> {
  const row = await clientRow(config, input?.clientId);
  if (!row) {
    if (typeof input?.clientId === "string") await deleteGrantsOf(config, input.clientId, true);
    return oauthFail("invalid_client");
  }
  const byClient = [{ field: "clientId" as const, op: "eq" as const, value: row.id }];
  const ends = familyEnds();
  const end = grantEnd(config);
  const emit = endedEvent(config);
  await endGrantsOfClient(config.storage, { clientId: row.id }, end, emit);
  let ended = 0;
  await config.storage.transaction(async (tx) => {
    ended = 0;
    await tx.delete("oauthClient", [{ field: "id", op: "eq", value: row.id }]);
    await tx.delete("oauthConsent", byClient);
    await deleteFamilies(tx, byClient, ends);
    await tx.delete("oauthDevice", byClient);
    await tx.delete("oauthSessionClient", byClient);
    await tx.delete("oauthLogout", byClient);
    ended = await endTreesOfClient(tx, { clientId: row.id }, end);
  });
  emit(ended);
  await endFamilies(config, ends);
  await deleteGrantsOf(config, row.id, false);
  return oauthOk({ ok: true });
}

/** The end of the grants of a client that goes: an end of core, now. */
const grantEnd = (config: ResolvedConfig) => ({
  reason: "operator" as const,
  at: config.clock.now(),
});

/** Emits one `agents.end` for a committed step that ended rows. */
const endedEvent = (config: ResolvedConfig) => (count: number) => {
  if (count > 0) config.observe.emit({ name: "agents.end", reason: "operator", count });
};

/**
 * The grant steps of a client delete after its transaction: the end of the
 * trees of the client with `fixed` (a call for an id with no client row),
 * the delete of each refresh row of the client, the held loop, then
 * `deleteTreesOf`, one page in each transaction. A statement outside a
 * transaction commits alone, so no lock order applies to it. One
 * `agents.end` for each committed step that ended rows.
 */
async function deleteGrantsOf(
  config: ResolvedConfig,
  clientId: string,
  fixed: boolean,
): Promise<void> {
  const end = grantEnd(config);
  const emit = endedEvent(config);
  if (fixed) emit(await endTreesOfClient(config.storage, { clientId }, end));
  await config.storage.delete("oauthToken", [{ field: "clientId", op: "eq", value: clientId }]);
  await endHeldOf(config.storage, { clientId }, end, { committed: emit });
  await deleteTreesOf(config.storage, { clientId });
}

/**
 * A new secret for a secret client. The old one passes for `keepOldHours`
 * more (0 to 168, default 24). A second rotation inside that window drops
 * the oldest secret at once.
 */
export async function rotateClientSecret(
  config: ResolvedConfig,
  input: { clientId: string; keepOldHours?: number },
): Promise<OAuthResult<{ client: ClientSummary; clientSecret: string }>> {
  const row = await clientRow(config, input?.clientId);
  if (!row || row.kind === "cimd") return oauthFail("invalid_client");
  const hours = input.keepOldHours ?? KEEP_OLD_HOURS_DEFAULT;
  if (!Number.isSafeInteger(hours) || hours < 0 || hours > KEEP_OLD_HOURS_MAX)
    return oauthFail("invalid_client_metadata");
  const secret = await newClientSecret(row.authMethod);
  if (!secret || row.secretHash === null) return oauthFail("invalid_client_metadata");
  const now = config.clock.now();
  const data = {
    secretHash: secret.hash,
    previousSecretHash: hours > 0 ? row.secretHash : null,
    previousSecretUntil: hours > 0 ? new Date(now.getTime() + hours * HOUR_MS) : null,
    updatedAt: now,
  };
  // The guard on the read hash: of two rotations at once, one wins. The
  // other answers invalid_request, so no caller holds a secret that never works.
  const n = await config.storage.update(
    "oauthClient",
    [
      { field: "id", op: "eq", value: row.id },
      { field: "secretHash", op: "eq", value: row.secretHash },
    ],
    data,
  );
  if (n !== 1) return oauthFail("invalid_request");
  return oauthOk({ client: summaryOf({ ...row, ...data }), clientSecret: secret.secret });
}

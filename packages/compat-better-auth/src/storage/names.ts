import { BetterAuthCompatError } from "../compat-error.js";

/** The tables of migration 0001. A shipped migration's text never changes, so this list never grows. */
export type BaseTable =
  | "user"
  | "session"
  | "account"
  | "verification"
  | "organization"
  | "member"
  | "invitation"
  | "passkey";

/**
 * Every Better Auth table this package reads or writes. These are 0001's
 * tables, the three tables of plan 12k, `apikey`, and four tables of
 * @better-auth/sso and @better-auth/scim. Only `moveBetterAuthApiKeys` reads
 * `apikey` (plan 12k Task 12). Only `copyBetterAuthSso` reads the four
 * (plan 12d Task 14).
 */
export type BetterAuthTable =
  | BaseTable
  | "organizationRole"
  | "team"
  | "teamMember"
  | "apikey"
  | CopiedSsoTable;

/** The Better Auth tables that `copyBetterAuthSso` reads. No migration writes them. */
export type CopiedSsoTable = "ssoProvider" | "scimUser" | "scimGroup" | "scimGroupMember";

export const BETTER_AUTH_TABLES: readonly BaseTable[] = [
  "user",
  "session",
  "account",
  "verification",
  "organization",
  "member",
  "invitation",
  "passkey",
];

/**
 * Every table of `BetterAuthTable`, for the names. Better Auth's
 * `organizationRole` (its dynamicAccessControl table) comes from migration
 * 0010, which creates it when it is absent (plan 12k Task 10). So do `team`
 * and `teamMember`, the tables of its teams option (Task 11).
 */
export const MAPPED_TABLES: readonly BetterAuthTable[] = [
  ...BETTER_AUTH_TABLES,
  "organizationRole",
  "team",
  "teamMember",
];

/**
 * Every table that has names: the mapped tables, `apikey`, and the tables
 * that `copyBetterAuthSso` reads. None of those is mapped, and an app
 * without the plugin has none. So no check or test walks it as a mapped table.
 */
export const NAMED_TABLES: readonly BetterAuthTable[] = [
  ...MAPPED_TABLES,
  "apikey",
  "ssoProvider",
  "scimUser",
  "scimGroup",
  "scimGroupMember",
];

/**
 * The Better Auth 1.7 field names this package reads or writes, per table,
 * plus the `ta` columns migration 0001 adds. Better Auth's other columns
 * (accessToken, refreshToken, idToken, scope, logo, aaguid) stay as they are:
 * an insert leaves them null and an update never names them.
 */
export const TABLE_FIELDS: Record<BetterAuthTable, readonly string[]> = {
  user: [
    "id",
    "name",
    "email",
    "emailVerified",
    "image",
    "createdAt",
    "updatedAt",
    "taBannedAt",
    "taBanReason",
    "taBanUntil",
    // Better Auth's plugin columns that migration 0012 adds when absent (plan 12i).
    "username",
    "displayUsername",
    "phoneNumber",
    "phoneNumberVerified",
    "isAnonymous",
  ],
  session: [
    "id",
    "expiresAt",
    "token",
    "createdAt",
    "updatedAt",
    "ipAddress",
    "userAgent",
    "userId",
    "activeOrganizationId",
    "taLastSeenAt",
    "taFreshAt",
    "taActorId",
    "activeTeamId",
    // Core's proof mark of the session, from migration 0013 (plan 12p).
    "taProved",
    // Core's client label of the session, from migration 0017 (plan 16a).
    "taClient",
  ],
  account: [
    "id",
    "issuer",
    "accountId",
    "providerId",
    "userId",
    "password",
    "createdAt",
    "updatedAt",
    "taLinkedAt",
  ],
  verification: [
    "id",
    "identifier",
    "value",
    "expiresAt",
    "createdAt",
    "updatedAt",
    "taPurpose",
    "taValueHash",
    "taConsumedAt",
    "taData",
    "taSecretVersion",
  ],
  organization: ["id", "name", "slug", "logo", "createdAt", "metadata", "taUpdatedAt"],
  member: ["id", "organizationId", "userId", "role", "createdAt", "taUpdatedAt"],
  invitation: [
    "id",
    "organizationId",
    "email",
    "role",
    "status",
    "expiresAt",
    "createdAt",
    "inviterId",
    "taTokenHash",
    "taAcceptedAt",
    "taUpdatedAt",
    "teamId",
  ],
  passkey: [
    "id",
    "name",
    "publicKey",
    "userId",
    "credentialID",
    "counter",
    "deviceType",
    "backedUp",
    "transports",
    "createdAt",
    "aaguid",
    "taUpdatedAt",
    "taDiscoverable",
    "taPrf",
    "taLargeBlob",
  ],
  // Better Auth 1.7.2's columns (organization.mjs, read 2026-10-21) and taRank of migration 0010.
  organizationRole: [
    "id",
    "organizationId",
    "role",
    "permission",
    "createdAt",
    "updatedAt",
    "taRank",
  ],
  // Better Auth 1.7.2's columns of its teams option (organization.mjs:587 to :662, read
  // 2026-10-21) and the two ta columns of migration 0010.
  team: ["id", "name", "memberCount", "organizationId", "createdAt", "updatedAt"],
  teamMember: [
    "id",
    "teamId",
    "userId",
    "membershipKey",
    "createdAt",
    "taOrganizationId",
    "taUpdatedAt",
  ],
  // @better-auth/api-key 1.7.5's columns (dist/types-y22rgFHR.d.mts, read 2026-10-21).
  // No migration writes this table, and the storage never maps a model onto it.
  apikey: [
    "id",
    "configId",
    "name",
    "start",
    "referenceId",
    "prefix",
    "key",
    "refillInterval",
    "refillAmount",
    "lastRefillAt",
    "enabled",
    "rateLimitEnabled",
    "rateLimitTimeWindow",
    "rateLimitMax",
    "requestCount",
    "remaining",
    "lastRequest",
    "expiresAt",
    "createdAt",
    "updatedAt",
    "permissions",
    "metadata",
  ],
  // The columns that copyBetterAuthSso reads, read 2026-10-22: @better-auth/sso
  // 1.7.2 dist/index.mjs:4546 to :4591, and @better-auth/scim 1.7.2
  // dist/index.mjs:7315, :7480, and :7532. No migration writes these tables.
  ssoProvider: [
    "id",
    "issuer",
    "oidcConfig",
    "samlConfig",
    "userId",
    "providerId",
    "organizationId",
    "domain",
    "domainVerified",
  ],
  scimUser: [
    "id",
    "connectionId",
    "provisioningDomainId",
    "userId",
    "userName",
    "displayName",
    "serializedAttributes",
    "externalId",
    "active",
  ],
  scimGroup: ["id", "connectionId", "provisioningDomainId", "displayName", "externalId"],
  scimGroupMember: ["id", "groupId", "scimUserId"],
};

/**
 * Better Auth fields that only some apps have, per table: the admin
 * plugin's ban fields. Only migration 0009 names them, to copy a ban into
 * core's columns (ruling 62 M1). They take the same naming rules, and
 * `fieldOf` does not know them, because no statement reads or writes them.
 */
export const OPTIONAL_FIELDS: Partial<Record<BetterAuthTable, readonly string[]>> = {
  user: ["banned", "banReason", "banExpires"],
};

export interface NamingOptions {
  /** How a field with no explicit column is named. Default "camel", Better Auth's own default. */
  casing?: "camel" | "snake";
  /** SQL table names that differ from the model name, for example consumere's `users`. */
  tables?: Partial<Record<BetterAuthTable, string>>;
  /** SQL column names by Better Auth field name. They win over `casing`. */
  columns?: Partial<Record<BetterAuthTable, Record<string, string>>>;
  /** Postgres only: the schema of the Better Auth tables, for example consumerc's `auth`. */
  pgSchema?: string;
}

export interface Names {
  readonly pgSchema: string | null;
  /** Quoted, and qualified with the Postgres schema when one is set. */
  table(t: BetterAuthTable): string;
  rawTable(t: BetterAuthTable): string;
  /** Quoted. */
  column(t: BetterAuthTable, field: string): string;
  rawColumn(t: BetterAuthTable, field: string): string;
  /** The Better Auth field of a SQL column, or null when the table field list does not know it. */
  fieldOf(t: BetterAuthTable, rawColumn: string): string | null;
}

const IDENT = /^[A-Za-z_][A-Za-z0-9_]*$/;

function ident(name: string, path: string): string {
  if (!IDENT.test(name)) {
    throw new BetterAuthCompatError([
      `${path}: "${name}" is not a plain SQL identifier (letters, digits, and _ only)`,
    ]);
  }
  return name;
}

/** `emailVerified` to `email_verified`, `credentialID` to `credential_id`, as Drizzle schemas name them. */
export function snake(field: string): string {
  return field.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase();
}

export function resolveNames(options: NamingOptions = {}): Names {
  const casing = options.casing ?? "camel";
  const pgSchema = options.pgSchema === undefined ? null : ident(options.pgSchema, "pgSchema");
  const tables = new Map<BetterAuthTable, string>();
  const forward = new Map<BetterAuthTable, Map<string, string>>();
  const back = new Map<BetterAuthTable, Map<string, string>>();
  for (const t of NAMED_TABLES) {
    tables.set(t, ident(options.tables?.[t] ?? t, `tables.${t}`));
    const f = new Map<string, string>();
    const b = new Map<string, string>();
    for (const field of TABLE_FIELDS[t]) {
      const column = ident(
        options.columns?.[t]?.[field] ?? (casing === "snake" ? snake(field) : field),
        `columns.${t}.${field}`,
      );
      f.set(field, column);
      b.set(column, field);
    }
    for (const field of OPTIONAL_FIELDS[t] ?? [])
      f.set(
        field,
        ident(
          options.columns?.[t]?.[field] ?? (casing === "snake" ? snake(field) : field),
          `columns.${t}.${field}`,
        ),
      );
    forward.set(t, f);
    back.set(t, b);
  }
  const quote = (s: string) => `"${s}"`;
  const rawTable = (t: BetterAuthTable) => tables.get(t) ?? t;
  const rawColumn = (t: BetterAuthTable, field: string) => {
    const c = forward.get(t)?.get(field);
    if (c === undefined) throw new Error(`authtempo compat: no column for ${t}.${field}`);
    return c;
  };
  return {
    pgSchema,
    table: (t) => (pgSchema ? `${quote(pgSchema)}.${quote(rawTable(t))}` : quote(rawTable(t))),
    rawTable,
    column: (t, field) => quote(rawColumn(t, field)),
    rawColumn,
    fieldOf: (t, c) => back.get(t)?.get(c) ?? null,
  };
}

import {
  ClaimLostError,
  type Clock,
  DEFAULT_RESERVED_SLUGS,
  holdClaim,
  isGithubSubject,
  isPendingProvider,
  LEGACY_VERIFY_HASH,
  newId,
  normalizeEmail,
  normalizeSlug,
  PENDING_HASH_PREFIX,
  PENDING_PROVIDER_PREFIX,
  releaseClaim,
  type StorageAdapter,
  StorageError,
  validImageUrl,
  validOrganizationName,
  validUserName,
} from "@authtempo/core";
// SUBJECT_MAX is the longest subject that core's social sign-in answers. A
// longer subject is dropped and listed as `identity:<provider>:subject_length`.
import { SUBJECT_MAX } from "@authtempo/core/sql";
import { type LegacyFormat, parseLegacyHash } from "@authtempo/legacy-hashes";
import { importId } from "./ids.js";
import {
  ImportConflictError,
  type ImportOptions,
  type ImportOrganization,
  type ImportReport,
  type ImportRole,
  type ImportUser,
  isRefusal,
  type RepairRefusal,
  type SkipReason,
  type Source,
} from "./types.js";

/**
 * Core's social providers (spec 8.3 as amended by plan 9c), with the subject
 * form of each, as core's preset answers it. A provider outside this map is
 * dropped and listed as `identity:<provider>`. A subject outside its form is
 * dropped and listed as `identity:<provider>:subject_form`: an identity that
 * the preset can never answer would only hold the key against a real user.
 * - github: the numeric user id as decimal text, by core's own rule
 *   (`isGithubSubject`, which core's preset also applies).
 * - linkedin: LinkedIn's OIDC `sub`. It is pairwise per client id (the
 *   discovery document's `subject_types_supported`, read 2026-10-12), so it
 *   matches only while the app keeps the same LinkedIn client id. A reader
 *   gives an id of the older LinkedIn API the name `linkedin_legacy`, which
 *   this map drops.
 */
const SOCIAL: ReadonlyMap<string, ((subject: string) => boolean) | null> = new Map<
  string,
  ((subject: string) => boolean) | null
>([
  ["google", null],
  ["apple", null],
  ["github", isGithubSubject],
  ["linkedin", null],
]);

/**
 * The mark of a pending identity row (ruling 24 of plan 12q). The importer
 * writes the identity of a held user with the provider `pending$<provider>`.
 * It writes the real provider at the activation step, after the check.
 * - Core owns the mark (`PENDING_PROVIDER_PREFIX`, ruling 32). Core takes a
 *   provider name only in the form `PROVIDER_NAME_RE`, which has no `$`. So
 *   no sign-in finds a pending row, and core counts it as no way in.
 * - Core's identity lists skip it, and an unlink answers `not_found`.
 * - A claim deletes it, as it deletes each identity other than `email`.
 * - So the identity is live only from its activation. A claim that verified
 *   the user before the check leaves no live row of the import.
 *
 * It answers the provider of the pending row of an identity of `provider`.
 */
function pendingProvider(provider: string): string {
  return `${PENDING_PROVIDER_PREFIX}${provider}`;
}
const RANK: Record<ImportRole, number> = { member: 1, admin: 2, owner: 3 };
/**
 * The skip for a record whose write meets a unique_violation on both
 * attempts, by the model the error names. The second plan reads every key
 * again, so only a write that raced the import twice gets here.
 */
const RACE_REASON: ReadonlyMap<string, SkipReason> = new Map<string, SkipReason>([
  ["user", "email_taken"],
  ["identity", "identity_taken"],
  ["passkey", "duplicate_passkey"],
  ["organization", "slug_taken"],
]);

interface Resolved {
  onEmailTaken: "skip" | "fail";
  dryRun: boolean;
  formats: ReadonlySet<LegacyFormat>;
  legacyVerify: boolean;
  /** A Map, not an object: a source role named `constructor` or `__proto__` must miss. */
  roles: ReadonlyMap<string, ImportRole>;
  reserved: ReadonlySet<string>;
  repair: boolean;
  now: () => Date;
}

/**
 * What a dry run has planned so far. A real run writes each record before it
 * reads the next, so its reads see the earlier records; a dry run writes
 * nothing, so it keeps them here, and its report equals a real run's.
 */
interface Planned {
  users: Map<string, { verified: boolean }>;
  emails: Set<string>;
  identities: Set<string>;
  credentials: Set<string>;
  orgs: Set<string>;
  slugs: Set<string>;
}

type Plan<T, R> =
  | { kind: "exists" }
  | { kind: "partial"; missing: string[]; repairRefused?: RepairRefusal }
  | { kind: "repair"; missing: string[]; rows: R }
  | { kind: "skip"; reason: SkipReason }
  | { kind: "write"; rows: T };

interface UserRows {
  id: string;
  email: string;
  name: string | null;
  image: string | null;
  verified: boolean;
  identities: { provider: string; subject: string }[];
  password: string | null;
  passkeys: ImportUser["passkeys"];
  refused: string | null;
  dropped: string[];
}

interface OrgRows {
  id: string;
  name: string;
  slug: string;
  members: { userId: string; role: ImportRole }[];
  dropped: string[];
  skippedMembers: { sourceId: string; reason: SkipReason }[];
}

/** A user's credential rows: all of them for a new user, the missing ones for a repair. */
interface CredentialRows {
  userId: string;
  identities: { provider: string; subject: string }[];
  password: string | null;
  passkeys: ImportUser["passkeys"];
}

/**
 * The rows a user repair writes, and the user row as the guards read it. The
 * repair checks that row again after its writes, with a conditional update
 * on `seen` (I-3 of the plan 9b2 final review).
 */
interface RepairRows extends CredentialRows {
  /** The address as the guard read it. A core user can have no address (plan 12i); an import never writes one. */
  seen: { email: string | null; emailVerified: boolean };
  /**
   * The pending password row of a run that stopped after its create, or
   * null. The repair deletes it before its own create: the key of a
   * password row is its user.
   */
  stopped: { id: string; hash: string } | null;
  /**
   * The pending identity rows of a run that stopped after their create. The
   * repair deletes them before its own create: the key of an identity row
   * is its provider and its subject.
   */
  stoppedIdentities: { id: string; provider: string }[];
}

/** The ids of the rows `writeCredentials` wrote, so a write or a repair can delete exactly its own rows. */
interface Written {
  /** `written` is the provider that the row holds, `provider` the one that it gets at its activation. */
  identities: { id: string; provider: string; written: string }[];
  password: { id: string; hash: string } | null;
  passkeys: string[];
}

/** The member rows of an organization: all of them for a new one, all of them for a repair. */
type OrgMembers = Pick<OrgRows, "id" | "members" | "dropped" | "skippedMembers">;

function emptyReport(source: Source, dryRun: boolean): ImportReport {
  return {
    source: source.name,
    dryRun,
    created: { user: 0, identity: 0, password: 0, passkey: 0, organization: 0, member: 0 },
    exists: { user: 0, organization: 0 },
    skipped: [],
    refusedHashes: [],
    dropped: [],
    refusals: 0,
    hashFormats: {},
    partial: [],
    repaired: [],
  };
}

/** The key of a user record in `hashFormats`: the format of its hash, the reader's refused tag, or `none`. */
function hashKey(r: ImportUser): string {
  if (r.password === null) return "none";
  return "refused" in r.password ? r.password.refused : formatName(r.password.hash);
}

/**
 * Adds one to `counts[key]` as an own key. A reader's refused tag can come
 * from the export (the Clerk hasher name). A plain assignment of `__proto__`
 * would set the prototype and count nothing.
 */
function addOne(counts: Record<string, number>, key: string): void {
  const n = (Object.hasOwn(counts, key) ? (counts[key] ?? 0) : 0) + 1;
  Object.defineProperty(counts, key, {
    value: n,
    enumerable: true,
    writable: true,
    configurable: true,
  });
}

function skip(
  report: ImportReport,
  kind: "user" | "organization" | "member",
  sourceId: string,
  reason: SkipReason,
): void {
  report.skipped.push({ kind, sourceId, reason });
  if (isRefusal(reason)) report.refusals++;
}

/** Each slug normalized as core does. A value that is not a slug is an error, as core's config makes it. */
function reservedSet(options: ImportOptions): Set<string> {
  const out = new Set<string>();
  const all = [
    ...DEFAULT_RESERVED_SLUGS,
    ...(options.reservedSlugs ?? []),
    ...(options.platformSlug !== undefined ? [options.platformSlug] : []),
  ];
  for (const s of all) {
    const n = normalizeSlug(s);
    if (n === null)
      throw new Error(`authtempo import: a reserved or platform slug is not a slug: ${s}`);
    out.add(n);
  }
  return out;
}

/** Core's own names map to themselves; the reader's map, then the caller's, win over them. */
function roleMap(source: Source, options: ImportOptions): Map<string, ImportRole> {
  const out = new Map<string, ImportRole>([
    ["owner", "owner"],
    ["admin", "admin"],
    ["member", "member"],
  ]);
  for (const map of [source.roles, options.roleMap ?? {}]) {
    for (const [from, to] of Object.entries(map)) {
      // The CLI reads the map from text, so a value outside core's three names is an error.
      if (!Object.hasOwn(RANK, to))
        throw new Error(
          `authtempo import: role ${from} maps to ${to}, not owner, admin, or member`,
        );
      out.set(from, to);
    }
  }
  return out;
}

/** The format name a report gives a hash it refuses: the tag, or "unknown". */
export function formatName(hash: string): string {
  if (hash === LEGACY_VERIFY_HASH) return "legacy-verify";
  const parsed = parseLegacyHash(hash);
  if (parsed) return parsed.format;
  const tag = /^\$([a-z0-9-]{1,32})\$/.exec(hash)?.[1];
  return tag ? `${tag} (malformed or out of bounds)` : "unknown";
}

/**
 * Moves users, identities, password hashes, passkeys, organizations, and
 * members from a provider's export into core's tables through the storage
 * port (spec 17). It writes only the rows a sign-up, a social sign-in, a
 * claim, or an organization create would write, so it seeds no state core
 * cannot reach:
 * - The `email` identity only for a verified user (core makes it once the
 *   address is proved).
 * - An unverified user keeps at most one credential: the password, else the
 *   first social identity. Core reaches no unverified user with two (a second
 *   method answers `email_taken_unverified`). The rest is dropped and listed.
 * - A passkey and a membership only for a verified user (registration and
 *   addMember refuse an unverified one).
 * - A hash only in a format the app's seam verifies; any other is refused and
 *   listed, and the user is imported with no password (a reset or a magic
 *   link signs them in).
 * - An organization only with an owner.
 * - A name only inside core's rule: an organization with an invalid name is
 *   skipped (`invalid_name`), and an invalid user name is dropped and listed.
 * - An image only when it passes core's `validImageUrl`.
 * - A slug outside core's reserved set, the app's `reservedSlugs`, and the
 *   app's platform organization slug.
 * Each record is one transaction. The key is the id `importId` derives from
 * the source id, so a second run of the same export finds every record and
 * writes nothing. Without `repair`, a user that exists by that id is never
 * written again, even when its rows changed since: a claim may have removed a
 * claimant's credentials, and a re-run must not restore them. A record whose
 * id exists without all its rows is reported in `partial`; with `repair` it
 * gets exactly the missing rows, unless a guard refuses (`RepairRefusal`).
 */
export async function importUsers(
  storage: StorageAdapter,
  source: Source,
  options: ImportOptions,
): Promise<ImportReport> {
  const o: Resolved = {
    onEmailTaken: options.onEmailTaken ?? "skip",
    dryRun: options.dryRun ?? false,
    // No default (spec 17.1): the list is the app seam's, and only the caller knows it.
    formats: new Set(options.formats),
    legacyVerify: options.legacyVerify ?? false,
    roles: roleMap(source, options),
    reserved: reservedSet(options),
    repair: options.repair ?? false,
    now: options.now ?? (() => new Date()),
  };
  const report = emptyReport(source, o.dryRun);
  const planned: Planned = {
    users: new Map(),
    emails: new Set(),
    identities: new Set(),
    credentials: new Set(),
    orgs: new Set(),
    slugs: new Set(),
  };
  for await (const record of source.records()) {
    if (record.kind === "user") {
      // Before any skip rule: the line counts every user record of the export.
      addOne(report.hashFormats, hashKey(record));
      await importUser(storage, source, record, o, report, planned);
    } else await importOrganization(storage, source, record, o, report, planned);
  }
  return report;
}

const key = (provider: string, subject: string) => `${provider}\u001f${subject}`;

async function planUser(
  db: StorageAdapter,
  source: Source,
  r: ImportUser,
  o: Resolved,
  planned: Planned,
): Promise<Plan<UserRows, RepairRows>> {
  if (r.skip) return { kind: "skip", reason: r.skip };
  const email = r.email === null ? null : normalizeEmail(r.email);
  if (email === null) return { kind: "skip", reason: "no_email" };
  const id = await importId("user", source.name, r.sourceId);
  if (planned.users.has(id)) return { kind: "exists" };
  const rows = userRows(source, r, id, email, o);
  if (rows === null) return { kind: "skip", reason: "duplicate_passkey" };
  const found = await db.findOne("user", [{ field: "id", op: "eq", value: id }]);
  if (found) return existingUser(db, rows, o, planned);
  if (
    planned.emails.has(email) ||
    (await db.findOne("user", [{ field: "email", op: "eq", value: email }]))
  )
    return { kind: "skip", reason: "email_taken" };
  const own = [...rows.identities];
  if (rows.verified) own.push({ provider: "email", subject: email });
  for (const i of own) {
    if (
      planned.identities.has(key(i.provider, i.subject)) ||
      (await db.findOne("identity", [
        { field: "provider", op: "eq", value: i.provider },
        { field: "subject", op: "eq", value: i.subject },
      ]))
    )
      return { kind: "skip", reason: "identity_taken" };
  }
  const kept: ImportUser["passkeys"] = [];
  for (const p of rows.passkeys) {
    if (
      planned.credentials.has(p.credentialId) ||
      (await db.findOne("passkey", [{ field: "credentialId", op: "eq", value: p.credentialId }]))
    )
      rows.dropped.push("passkey:taken");
    else kept.push(p);
  }
  return { kind: "write", rows: { ...rows, passkeys: kept } };
}

/**
 * The rows the record maps to, before any read: the same answer for a new
 * user and for one that exists by its id. Null when the record holds one
 * passkey `credentialId` twice; core keeps one row per credential.
 */
function userRows(
  source: Source,
  r: ImportUser,
  id: string,
  email: string,
  o: Resolved,
): UserRows | null {
  const dropped: string[] = [...(r.dropped ?? [])];
  // Core's sign-up refuses a name outside its rule, and a user with no name is
  // a state core reaches, so the importer keeps the user and drops the name.
  let name = r.name;
  if (name !== null && !validUserName(name)) {
    dropped.push("name:invalid");
    name = null;
  }
  let image = r.image;
  // Core's one image rule (plan 12a): the social fill, the hook patch, and the importer read it.
  if (image !== null && !validImageUrl(image)) {
    dropped.push("image:invalid");
    image = null;
  }
  let password: string | null = null;
  let refused: string | null = null;
  if (r.password && "refused" in r.password) refused = r.password.refused;
  else if (r.password) {
    const h = r.password.hash;
    const parsed = h === LEGACY_VERIFY_HASH ? null : parseLegacyHash(h);
    if (h === LEGACY_VERIFY_HASH ? o.legacyVerify : parsed !== null && o.formats.has(parsed.format))
      password = h;
    else refused = formatName(h);
  }
  const identities: { provider: string; subject: string }[] = [];
  for (const i of r.identities) {
    if (!SOCIAL.has(i.provider)) {
      dropped.push(`identity:${i.provider}`);
      continue;
    }
    const form = SOCIAL.get(i.provider);
    if (form && !form(i.subject)) {
      dropped.push(`identity:${i.provider}:subject_form`);
      continue;
    }
    if (i.subject.length > SUBJECT_MAX) {
      dropped.push(`identity:${i.provider}:subject_length`);
      continue;
    }
    if (identities.some((x) => x.provider === i.provider && x.subject === i.subject)) continue;
    identities.push(i);
  }
  let passkeys = r.passkeys;
  if (source.name !== "authjs") {
    // Only the Auth.js reader confirms the relying party id a passkey binds to.
    for (const _ of passkeys) dropped.push("passkey:not_authjs");
    passkeys = [];
  }
  if (!r.emailVerified) {
    // One credential at most: the password, else the first social identity.
    const keep = password !== null ? 0 : 1;
    for (const i of identities.splice(keep))
      dropped.push(`unverified_extra_credential:${i.provider}`);
    for (const _ of passkeys) dropped.push("passkey:unverified");
    passkeys = [];
  }
  // After both drops: a record is skipped only for a passkey it would write.
  if (new Set(passkeys.map((p) => p.credentialId)).size !== passkeys.length) return null;
  return {
    id,
    email,
    name,
    image,
    verified: r.emailVerified,
    identities,
    password,
    passkeys,
    refused,
    dropped,
  };
}

/**
 * A user that exists by its import id. Without `repair` it is never written
 * again. When it lacks a row its record maps to, the report lists it as
 * `partial` with each missing row kind. The importer cannot tell why a row
 * is missing (see `ImportReport.partial`), so with `repair` it writes the
 * missing rows only when no guard of `repairRefusal` objects. A pending
 * password row counts as missing (`PENDING_HASH_PREFIX`). A run that stopped
 * after its create left it, and no sign-in takes it. A pending identity row
 * (`pendingProvider`) counts as missing for the same reason.
 */
async function existingUser(
  db: StorageAdapter,
  rows: UserRows,
  o: Resolved,
  planned: Planned,
): Promise<Plan<UserRows, RepairRows>> {
  const missing: string[] = [];
  const fill: CredentialRows = { userId: rows.id, identities: [], password: null, passkeys: [] };
  const own = rows.verified
    ? [{ provider: "email", subject: rows.email }, ...rows.identities]
    : rows.identities;
  const stoppedIdentities: RepairRows["stoppedIdentities"] = [];
  for (const i of own) {
    const row = await db.findOne("identity", [
      { field: "userId", op: "eq", value: rows.id },
      { field: "provider", op: "eq", value: i.provider },
      { field: "subject", op: "eq", value: i.subject },
    ]);
    if (!row) {
      missing.push(`identity:${i.provider}`);
      fill.identities.push(i);
      // Only the write of an unverified user writes a pending identity row.
      const pending = rows.verified
        ? null
        : await db.findOne("identity", [
            { field: "userId", op: "eq", value: rows.id },
            { field: "provider", op: "eq", value: pendingProvider(i.provider) },
            { field: "subject", op: "eq", value: i.subject },
          ]);
      if (pending) stoppedIdentities.push({ id: pending.id, provider: pending.provider });
    }
  }
  let stopped: RepairRows["stopped"] = null;
  if (rows.password !== null) {
    const row = await db.findOne("password", [{ field: "userId", op: "eq", value: rows.id }]);
    if (!row || row.hash.startsWith(PENDING_HASH_PREFIX)) {
      missing.push("password");
      fill.password = rows.password;
      if (row) stopped = { id: row.id, hash: row.hash };
    }
  }
  for (const p of rows.passkeys) {
    const row = await db.findOne("passkey", [
      { field: "credentialId", op: "eq", value: p.credentialId },
    ]);
    // A credential another user holds was dropped as `passkey:taken` on the first run.
    // A dry run keeps the credentials of the earlier records in `planned`, as a
    // real run reads them from the rows it wrote.
    if (!row && !planned.credentials.has(p.credentialId)) {
      missing.push("passkey");
      fill.passkeys.push(p);
    }
  }
  if (missing.length === 0) return { kind: "exists" };
  if (!o.repair) return { kind: "partial", missing };
  const guard = await repairRefusal(db, rows, fill, planned);
  return "refused" in guard
    ? { kind: "partial", missing, repairRefused: guard.refused }
    : { kind: "repair", missing, rows: { ...fill, seen: guard.seen, stopped, stoppedIdentities } };
}

/**
 * Why a repair must not write `fill`, or the user row as the guards read it
 * (the repair checks that row again after its writes). The cases are
 * `RepairRefusal`'s.
 */
async function repairRefusal(
  db: StorageAdapter,
  rows: UserRows,
  fill: CredentialRows,
  planned: Planned,
): Promise<{ refused: RepairRefusal } | { seen: RepairRows["seen"] }> {
  const found = await db.findOne("user", [{ field: "id", op: "eq", value: rows.id }]);
  if (!found || found.emailVerified !== rows.verified) return { refused: "verified_since_import" };
  // Both addresses are normalized: the record's by userRows, the row's by core.
  if (found.email !== rows.email && fill.identities.some((i) => i.provider === "email"))
    return { refused: "email_changed" };
  if (!rows.verified) {
    // A pending password row is no credential: no sign-in takes it (`existingUser`).
    const password = await db.findOne("password", [{ field: "userId", op: "eq", value: rows.id }]);
    const active = password !== null && !password.hash.startsWith(PENDING_HASH_PREFIX);
    // A pending identity row is no credential either: no sign-in finds it.
    const identities = await db.findMany("identity", [
      { field: "userId", op: "eq", value: rows.id },
      { field: "provider", op: "ne", value: "email" },
    ]);
    const held =
      (active ? password : null) ??
      identities.find((i) => !isPendingProvider(i.provider)) ??
      (await db.findOne("passkey", [{ field: "userId", op: "eq", value: rows.id }]));
    if (held) return { refused: "credential_exists" };
  }
  for (const i of fill.identities) {
    // A dry run keeps the identities of the earlier records in `planned`, as a
    // real run reads them from the rows it wrote.
    const held =
      planned.identities.has(key(i.provider, i.subject)) ||
      (await db.findOne("identity", [
        { field: "provider", op: "eq", value: i.provider },
        { field: "subject", op: "eq", value: i.subject },
      ]));
    if (held) return { refused: "identity_taken" };
  }
  // The importer stores no state from the first run, so it cannot tell a claim
  // from a newer export. A claim always writes the `email` identity, so a
  // verified user that holds it gets no credential back from a repair.
  if (
    found.emailVerified &&
    !fill.identities.some((i) => i.provider === "email") &&
    (fill.password !== null || fill.passkeys.length > 0 || fill.identities.length > 0)
  )
    return { refused: "claimed" };
  return { seen: { email: found.email, emailVerified: found.emailVerified } };
}

/** The identity, password, and passkey rows of one user, as a sign-up, a social sign-in, or a claim writes them. */
async function writeCredentials(
  tx: StorageAdapter,
  c: CredentialRows,
  now: Date,
  /**
   * A repair, and the write of an unverified user, write the password row
   * pending (`PENDING_HASH_PREFIX`) and activate it after the other writes.
   */
  pending = false,
  /** A write under the hold of a claim writes each identity row pending too (`pendingProvider`). */
  held = false,
): Promise<Written> {
  const written: Written = { identities: [], password: null, passkeys: [] };
  for (const i of c.identities) {
    const id = newId(now);
    const provider = held ? pendingProvider(i.provider) : i.provider;
    written.identities.push({ id, provider: i.provider, written: provider });
    await tx.create("identity", {
      id,
      userId: c.userId,
      provider,
      subject: i.subject,
      linkedAt: now,
      createdAt: now,
      updatedAt: now,
    });
  }
  if (c.password !== null) {
    const id = newId(now);
    const hash = pending ? `${PENDING_HASH_PREFIX}${c.password}` : c.password;
    written.password = { id, hash };
    await tx.create("password", {
      id,
      userId: c.userId,
      hash,
      createdAt: now,
      updatedAt: now,
    });
  }
  for (const p of c.passkeys) {
    const id = newId(now);
    written.passkeys.push(id);
    await tx.create("passkey", {
      id,
      userId: c.userId,
      ...p,
      // The extension flags of plan 12i: no export holds them.
      discoverable: null,
      prf: false,
      largeBlob: false,
      createdAt: now,
      updatedAt: now,
    });
  }
  return written;
}

/**
 * The activation of the pending rows of a write or a repair, after its
 * other writes. The password row goes by its id and the pending string. Each
 * pending identity row goes by its id and its pending provider, and it gets
 * its real provider. Null when each update matched its row. Else the reason
 * of the record's `partial` entry:
 * - `claimed` for zero rows. Another flow deleted the pending row, or wrote
 *   the owner's hash into the password row. It runs after the release, so a
 *   claim after the release can delete the row first.
 * - `identity_taken` when another user took the identity on D1 since the
 *   plan read it: the unique key of the provider and the subject. On D1 a
 *   throw here would run the undo log after the release, so the caller
 *   deletes its rows instead. Postgres and MySQL throw, and the plan runs
 *   once more (`afterViolation`).
 */
async function activated(
  tx: StorageAdapter,
  written: Written,
  hash: string | null,
  now: Date,
): Promise<RepairRefusal | null> {
  if (
    written.password !== null &&
    (await tx.update(
      "password",
      [
        { field: "id", op: "eq", value: written.password.id },
        { field: "hash", op: "eq", value: written.password.hash },
      ],
      { hash: hash as string, updatedAt: now },
    )) === 0
  )
    return "claimed";
  for (const i of written.identities) {
    if (i.written === i.provider) continue;
    try {
      const n = await tx.update(
        "identity",
        [
          { field: "id", op: "eq", value: i.id },
          { field: "provider", op: "eq", value: i.written },
        ],
        { provider: i.provider, updatedAt: now },
      );
      if (n === 0) return "claimed";
    } catch (err) {
      if (
        !tx.isolated &&
        err instanceof StorageError &&
        err.code === "unique_violation" &&
        err.model === "identity"
      )
        return "identity_taken";
      throw err;
    }
  }
  return null;
}

/**
 * Deletes the rows that `writeCredentials` wrote, by id. The password row
 * goes also by the string it wrote: an owner's reset can keep a row id and
 * write the owner's hash. The caller then commits, with no throw. On D1 a
 * throw runs the adapter's undo log, which deletes a created row by its id
 * only. That undo does not check what a claim or a reset wrote into the row
 * since.
 */
async function deleteWritten(tx: StorageAdapter, written: Written): Promise<void> {
  for (const i of written.identities)
    await tx.delete("identity", [{ field: "id", op: "eq", value: i.id }]);
  if (written.password !== null)
    await tx.delete("password", [
      { field: "id", op: "eq", value: written.password.id },
      { field: "hash", op: "eq", value: written.password.hash },
    ]);
  for (const id of written.passkeys)
    await tx.delete("passkey", [{ field: "id", op: "eq", value: id }]);
}

/** The hold of the claim of a user: the value of core `holdClaim`, for its release. */
type Hold = { until: Date | null };

/**
 * The hold of the claim of the user (core `holdClaim`), or null when a claim
 * holds the user or verified it before the hold. The caller then writes
 * nothing, and the record is `partial` with `claimed`.
 */
async function heldClaim(tx: StorageAdapter, userId: string, clock: Clock): Promise<Hold | null> {
  try {
    return { until: await holdClaim(tx, userId, clock) };
  } catch (err) {
    if (err instanceof ClaimLostError) return null;
    throw err;
  }
}

/**
 * The check of the user row after the writes: an update by its id, and by
 * the address and the flag that the plan read. False when the address or
 * the flag changed since. No clock bounds this check (ruling 20 of plan
 * 12q). So a claim that verified the user at any time before this check
 * makes the caller delete its rows.
 */
async function userUnchanged(
  tx: StorageAdapter,
  userId: string,
  seen: RepairRows["seen"],
  now: Date,
): Promise<boolean> {
  return (
    (await tx.update(
      "user",
      [
        { field: "id", op: "eq", value: userId },
        { field: "email", op: "eq", value: seen.email },
        { field: "emailVerified", op: "eq", value: seen.emailVerified },
      ],
      { updatedAt: now },
    )) > 0
  );
}

/**
 * The guards after the writes of a user, then the activation. First the
 * release of the hold, if the caller took one. Then the check of the user
 * row (`userUnchanged`), so it is the last statement before the activation.
 * Then the activation of the pending rows (`activated`). A failure of any of
 * them deletes the written rows by id (`deleteWritten`), and it answers the
 * reason. Null when it kept the rows. It never throws to undo, as core's
 * sign-up never does.
 */
async function keepWritten(
  tx: StorageAdapter,
  userId: string,
  seen: RepairRows["seen"],
  hold: Hold | undefined,
  written: Written,
  hash: string | null,
  now: Date,
): Promise<RepairRefusal | null> {
  const released = hold === undefined || (await releaseClaim(tx, userId, hold.until));
  const lost =
    !released || !(await userUnchanged(tx, userId, seen, now))
      ? "claimed"
      : await activated(tx, written, hash, now);
  if (lost !== null) await deleteWritten(tx, written);
  return lost;
}

/**
 * Writes the missing rows of a user. For an unverified user the writes go
 * under the hold of its claim (decision 5 of plan 12q). The order is the
 * hold, the delete of the pending rows of a stopped run, and the writes.
 * Then the release, the check of the user row, and the activation
 * (`keepWritten`). This is the pattern of core's sign-up
 * (`engine/password.ts`, `insertSignUp`).
 * - A claim (core `claimEmail`) takes the same hold first: on Postgres and
 *   MySQL the row lock of the user, on D1 the lease. So a claim waits for
 *   this commit, or answers 409 on D1, and it writes nothing in the window.
 *   A claim that held the user first makes the hold fail, and the repair
 *   writes nothing. The record stays `partial` with `claimed`.
 * - On D1 the lease guards only while it lives. A claim that verified the
 *   user before the hold makes the hold fail: it reads the flag. A claim
 *   that took the stale lease of the hold makes the release fail. A claim
 *   that verified the user before the check makes the check fail. So a
 *   claim that verified the user before the check leaves no row of this
 *   repair.
 * - The check also catches an address change (I-3 of the plan 9b2 final
 *   review). Zero rows means that the address or the flag changed.
 * - The release comes before the activation. After a failed release the
 *   password row is still pending, so no sign-in can use it before its
 *   delete. A claim after the release deletes the pending row, and the
 *   check or the activation then fails.
 * - The password row goes in pending (`PENDING_HASH_PREFIX`), and a sign-in
 *   refuses a pending row. On D1 the writes are visible at once. So a
 *   sign-in with the imported hash fails until the activation.
 * - Under the hold a social identity goes in pending too (`pendingProvider`,
 *   ruling 24 of plan 12q). So no sign-in finds it until the activation.
 *   Before, an import that waited 60 seconds in the hold left a live
 *   identity on the owner's account until its delete. A claimant's sign-in
 *   then got a proved session there.
 * - After the activation a sign-in with the identity gets an unproved
 *   session while the user is unverified. The claim later deletes the
 *   identity and ends that session. An unverified user has no passkey.
 * - A run that stops inside the hold leaves the lease on D1. A claim of the
 *   user answers as above for 60 seconds, and then it takes the lease. A
 *   repair answers `claimed` until the sweep deletes the lease: the hold
 *   takes no stale lease (core `holdClaim`).
 * A verified user has no claim and no hold. Its repair writes, then sends
 * the same check, then the activation. Its identities go in active.
 */
async function repairUser(
  tx: StorageAdapter,
  p: Extract<Plan<UserRows, RepairRows>, { kind: "repair" }>,
  now: Date,
  clock: Clock,
): Promise<Plan<UserRows, RepairRows>> {
  const { seen, stopped, stoppedIdentities, userId } = p.rows;
  const partial = (why: RepairRefusal): Plan<UserRows, RepairRows> => ({
    kind: "partial",
    missing: p.missing,
    repairRefused: why,
  });
  const hold = seen.emailVerified ? undefined : await heldClaim(tx, userId, clock);
  if (hold === null) return partial("claimed");
  // By its id and its string, as `deleteWritten` deletes.
  if (stopped)
    await tx.delete("password", [
      { field: "id", op: "eq", value: stopped.id },
      { field: "hash", op: "eq", value: stopped.hash },
    ]);
  for (const i of stoppedIdentities)
    await tx.delete("identity", [
      { field: "id", op: "eq", value: i.id },
      { field: "provider", op: "eq", value: i.provider },
    ]);
  const written = await writeCredentials(tx, p.rows, now, true, hold !== undefined);
  const lost = await keepWritten(tx, userId, seen, hold, written, p.rows.password, now);
  return lost === null ? p : partial(lost);
}

/**
 * Writes a new user, then its rows. A verified user has no claim, so its
 * rows go in active with no hold. For an unverified user with a credential,
 * the hold of its claim (core `holdClaim`) comes right after the user row.
 * Then come the writes, the release, the check of the user row, and the
 * activation, as in `repairUser`.
 * - On D1 the user row is visible at once. A claim can read it and take its
 *   lease before the hold. The hold then fails, the import writes nothing
 *   more, and the record is `partial` with `claimed`. The user row stays:
 *   after the claim it is the owner's.
 * - A claim after the hold answers 409 on D1 and waits elsewhere. So no
 *   claim deletes before these writes and flips after them (probe I1 of
 *   review-12p-fix34, open point 1 of fix round 5 of plan 12p).
 * - The flag read of the hold, the release, and the check catch a claim
 *   past the life of a lease, as in `repairUser`.
 * - The identity goes in pending under the hold, and the activation makes it
 *   live, as in `repairUser`. So a claimant's sign-in finds no imported
 *   identity on a verified account while the import runs.
 */
async function writeUser(
  tx: StorageAdapter,
  r: ImportUser,
  p: Extract<Plan<UserRows, RepairRows>, { kind: "write" }>,
  now: Date,
  clock: Clock,
): Promise<Plan<UserRows, RepairRows> | Clear> {
  const rows = p.rows;
  // Ruling I1A-R4 of plan 14a: an account delete keeps the agent grant rows of the user for the
  // sweep, and `importId` makes the same id again. So the old rows would come back with the new
  // user row. One read finds them by the index [userId, id]. Only when a row exists, two deletes
  // take each refresh row and each grant row of the id: no user row of it exists yet, so each
  // such row is an orphan. The order needs no lock for each door and for a root delegation: they
  // read a live user row, and the user row comes after the deletes. One race stays (review N1):
  // a child delegation reads the user only before its insert, and its check after the insert
  // reads the parent and no user (agent-delegate.ts, `standsAfterInsert`). So on Postgres a
  // request that read its subject before the account delete, and that commits its child after
  // the delete statement here and before this commit, keeps a live child with the new user row.
  // That needs one request that spans both the account delete and the re-import run, so the
  // window is negligible, and the child is a narrowed grant of an access token the person gave.
  const ofId = [{ field: "userId", op: "eq", value: rows.id }] as const;
  const old = await tx.findMany("agentGrant", [...ofId], { limit: 1 });
  if (old.length > 0) {
    await tx.delete("oauthToken", [...ofId]);
    await tx.delete("agentGrant", [...ofId]);
  }
  // Ruling C46 of plan 14b: the account delete keeps the canaries and the receipts of the user
  // too, also after the grant rows went. With the new user row they became rows of a user who
  // exists: no sweep removes them, the new user can read the receipts, and on D1 a leftover row
  // stops the undo of this user create. The canaries of one user are few (10 for each grant),
  // so they go here, after the grants, in the lock order of ruling P-R10. A user can own
  // millions of receipts, and on D1 a delete in a transaction sends each row back for the
  // undo (ruling C40). So the record ends with `clear`: this transaction commits the deletes
  // above and writes no user row, `clearReceipts` deletes the receipts by pages outside it,
  // and the record is planned again. After the grant rows go, no flow writes a receipt of the id.
  const canary = await tx.findMany("agentCanary", [...ofId], { limit: 1 });
  if (canary.length > 0) await tx.delete("agentCanary", [...ofId]);
  const receipt = await tx.findMany("agentReceipt", [...ofId], { limit: 1 });
  if (receipt.length > 0) return { kind: "clear", userId: rows.id };
  // Rulings A18 and A29 (2) of plan 14c: the account delete keeps the approvals of the user too.
  // Each new ask deletes the dead rows of its grant, so one grant holds about the rows of its last
  // window of the ask limiter (11 at `ttlMinutes` 10 and 41 at 60, with the default window of the
  // family `agents-approval:grant` and a shared limiter; an app can change the window in
  // `limits.windows`), and the default limiter adds one window for each isolate: no fixed bound
  // holds for the user's rows. On
  // D1 a delete in a transaction sends each row back for the undo, so no transaction deletes an
  // approval (ruling A27). So one row ends the record with `clear` as a receipt does, and
  // `clearReceipts` deletes them.
  const approval = await tx.findMany("agentApproval", [...ofId], { limit: 1 });
  if (approval.length > 0) return { kind: "clear", userId: rows.id };
  // The user row first: a password or identity row can carry a foreign key to it (plan 9).
  await tx.create("user", {
    id: rows.id,
    email: rows.email,
    emailVerified: rows.verified,
    name: rows.name,
    image: rows.image,
    bannedAt: null,
    banReason: null,
    banUntil: null,
    username: null,
    displayUsername: null,
    phone: null,
    isAnonymous: false,
    createdAt: r.createdAt ?? now,
    updatedAt: now,
  });
  // An unverified user keeps no passkey (`userRows`), so its rows are a password or an identity.
  const held = !rows.verified && (rows.password !== null || rows.identities.length > 0);
  const missing = rows.identities.map((i) => `identity:${i.provider}`);
  if (rows.password !== null) missing.push("password");
  const partial = (why: RepairRefusal): Plan<UserRows, RepairRows> => ({
    kind: "partial",
    missing,
    repairRefused: why,
  });
  const hold = held ? await heldClaim(tx, rows.id, clock) : undefined;
  if (hold === null) return partial("claimed");
  const written = await writeCredentials(
    tx,
    {
      userId: rows.id,
      identities: rows.verified
        ? [{ provider: "email", subject: rows.email }, ...rows.identities]
        : rows.identities,
      password: rows.password,
      passkeys: rows.passkeys,
    },
    now,
    !rows.verified,
    hold !== undefined,
  );
  if (hold === undefined) return p;
  const seen = { email: rows.email, emailVerified: false };
  const lost = await keepWritten(tx, rows.id, seen, hold, written, rows.password, now);
  return lost === null ? p : partial(lost);
}

/**
 * The end of a transaction of `writeUser` that found receipts or approvals of a deleted user with
 * the id (ruling C46 of plan 14b, ruling A29 (2) of plan 14c): it wrote no user row. `importUser`
 * deletes them with `clearReceipts` and plans the record again.
 */
interface Clear {
  kind: "clear";
  userId: string;
}

/**
 * The clears of one record. The transaction of a `clear` deleted the grant rows of the id, so no
 * flow writes a receipt or an approval of it after the first clear: the second plan finds none.
 * A third find stops the run with an error, so a fault can never loop.
 */
const RECEIPT_CLEARS = 2;

/**
 * The receipts of one page of `clearReceipts`: the page of the sweep step of gone users
 * (`GONE_RECEIPT_PAGE` of core). Core makes each receipt id, `ar_` and 26 characters, so 1000 ids
 * are about 32 000 bytes: one list of the `in` rule of core (2000 values and 90 000 bytes).
 */
const RECEIPT_CLEAR_PAGE = 1000;

/**
 * Deletes the receipts of the deleted user `userId`, page by page, with no transaction (ruling
 * C46 of plan 14b): on D1 a delete in a transaction sends each row back for the undo, and a user
 * can own millions of receipts (ruling C40). Each page reads the user row first and stops when it
 * exists: another run of the same export made the user, and a user who exists keeps each row.
 * Each page then reads the ids of at most `RECEIPT_CLEAR_PAGE` receipts by the index
 * `[userId, id]` and deletes them by id. A stop leaves the rest to the next run or to the sweep:
 * the user is still gone, so the sweep step of gone users takes them.
 *
 * After the first user read, one delete takes each approval of the id by `userId`, the prefix
 * of the index `[userId, expiresAt]`, with no transaction (rulings A22, A27, and A29 (2) of plan
 * 14c). The import finds a reused id only in its transaction, so this is the first place
 * outside one. The grant rows of the id went in that transaction, so no ask writes a new row.
 */
async function clearReceipts(storage: StorageAdapter, userId: string): Promise<void> {
  for (let first = true; ; first = false) {
    if (await storage.findOne("user", [{ field: "id", op: "eq", value: userId }])) return;
    if (first)
      await storage.delete("agentApproval", [{ field: "userId", op: "eq", value: userId }]);
    const page = await storage.findMany(
      "agentReceipt",
      [{ field: "userId", op: "eq", value: userId }],
      { limit: RECEIPT_CLEAR_PAGE },
    );
    if (page.length === 0) return;
    await storage.delete("agentReceipt", [{ field: "id", op: "in", value: page.map((x) => x.id) }]);
    if (page.length < RECEIPT_CLEAR_PAGE) return;
  }
}

function count(report: ImportReport, rows: UserRows): void {
  report.created.user++;
  report.created.identity += rows.identities.length + (rows.verified ? 1 : 0);
  if (rows.password !== null) report.created.password++;
  report.created.passkey += rows.passkeys.length;
}

/**
 * Plans inside the transaction and writes there, so the reads and the writes
 * see one state. A unique_violation (an app sign-up raced the import) is
 * caught outside the transaction, never inside (plan 3 rule: Postgres has
 * aborted it), and the record is planned once more, so the report names the
 * winner's row.
 */
async function importUser(
  storage: StorageAdapter,
  source: Source,
  r: ImportUser,
  o: Resolved,
  report: ImportReport,
  planned: Planned,
): Promise<void> {
  const now = o.now();
  // The hold reads the clock at its write: see `CLAIM_LEASE_MS` of core.
  const clock: Clock = { now: o.now };
  let plan: Plan<UserRows, RepairRows> | null = null;
  for (let attempt = 0, clears = 0; plan === null; ) {
    try {
      const out: Plan<UserRows, RepairRows> | Clear = o.dryRun
        ? await planUser(storage, source, r, o, planned)
        : await storage.transaction(async (tx) => {
            const p = await planUser(tx, source, r, o, planned);
            if (p.kind === "write") return writeUser(tx, r, p, now, clock);
            if (p.kind === "repair") return repairUser(tx, p, now, clock);
            return p;
          });
      if (out.kind !== "clear") plan = out;
      else if (clears++ < RECEIPT_CLEARS) await clearReceipts(storage, out.userId);
      else
        throw new Error(
          `authtempo import: receipts or approvals of the deleted user ${out.userId} stay`,
        );
    } catch (err) {
      plan = afterViolation(err, attempt++);
    }
  }
  if (plan.kind === "exists") {
    report.exists.user++;
    return;
  }
  if (plan.kind === "partial") {
    report.partial.push({
      kind: "user",
      sourceId: r.sourceId,
      missing: plan.missing,
      ...(plan.repairRefused !== undefined ? { repairRefused: plan.repairRefused } : {}),
    });
    return;
  }
  if (plan.kind === "repair") {
    report.repaired.push({ kind: "user", sourceId: r.sourceId, rows: plan.missing });
    // A dry run plans the next records against these rows, as a real run reads them.
    for (const i of plan.rows.identities) planned.identities.add(key(i.provider, i.subject));
    for (const p of plan.rows.passkeys) planned.credentials.add(p.credentialId);
    // A second record with this id is `exists`, in a dry run as in a real run.
    planned.users.set(plan.rows.userId, { verified: r.emailVerified });
    return;
  }
  if (plan.kind === "skip") {
    skip(report, "user", r.sourceId, plan.reason);
    // What the reader left out, also for a skipped user: for example the raw
    // Cognito status of a status_unknown user, which the operator must see.
    for (const item of r.dropped ?? []) report.dropped.push({ sourceId: r.sourceId, item });
    if (
      o.onEmailTaken === "fail" &&
      (plan.reason === "email_taken" || plan.reason === "identity_taken")
    )
      throw new ImportConflictError(r.sourceId, plan.reason, report);
    return;
  }
  const rows = plan.rows;
  count(report, rows);
  if (rows.refused !== null)
    report.refusedHashes.push({ sourceId: r.sourceId, format: rows.refused });
  for (const item of rows.dropped) report.dropped.push({ sourceId: r.sourceId, item });
  planned.users.set(rows.id, { verified: rows.verified });
  planned.emails.add(rows.email);
  for (const i of rows.identities) planned.identities.add(key(i.provider, i.subject));
  if (rows.verified) planned.identities.add(key("email", rows.email));
  for (const p of rows.passkeys) planned.credentials.add(p.credentialId);
}

/**
 * The catch outside the transaction. A first unique_violation (an app write
 * raced the import) answers null: plan the record once more, and the second
 * plan sees the winner's row. A second one skips the record by the model the
 * error names, so the run goes on and the report stays whole. Any other error
 * stops the run.
 * An organization repair that meets a unique_violation on a member row needs
 * no other code: the second plan finds the member that the other write made,
 * so the organization is `exists`. Only a second violation throws (`member` is
 * not in RACE_REASON), as for a new organization.
 */
function afterViolation<T, R>(err: unknown, attempt: number): Plan<T, R> | null {
  if (!(err instanceof StorageError) || err.code !== "unique_violation") throw err;
  if (attempt === 0) return null;
  const reason = RACE_REASON.get(err.model);
  if (reason === undefined) throw err;
  return { kind: "skip", reason };
}

/** A slug from a name: NFKC, lower case, every run of other characters a hyphen, at most 64 characters. */
export function slugFrom(name: string): string {
  return name
    .normalize("NFKC")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .slice(0, 64)
    .replace(/^-+|-+$/g, "");
}

/**
 * The member rows of an organization record, with the role map and the
 * owner rule. Null when no member maps to an owner and no admin can become
 * one (the record is skipped, or a repair refused, as `no_owner`).
 */
async function planMembers(
  db: StorageAdapter,
  source: Source,
  r: ImportOrganization,
  o: Resolved,
  planned: Planned,
): Promise<Omit<OrgMembers, "id"> | null> {
  const members: OrgRows["members"] = [];
  const dropped: string[] = [];
  const skippedMembers: OrgRows["skippedMembers"] = [];
  for (const m of r.members) {
    const userId = await importId("user", source.name, m.userSourceId);
    const known =
      planned.users.get(userId) ??
      (await db
        .findOne("user", [{ field: "id", op: "eq", value: userId }])
        .then((u) => (u ? { verified: u.emailVerified } : undefined)));
    if (!known) {
      skippedMembers.push({ sourceId: m.userSourceId, reason: "user_not_imported" });
      continue;
    }
    if (!known.verified) {
      skippedMembers.push({ sourceId: m.userSourceId, reason: "user_unverified" });
      continue;
    }
    if (members.some((x) => x.userId === userId)) continue;
    let role: ImportRole | null = null;
    for (const sourceRole of m.roles) {
      const mapped = o.roles.get(sourceRole);
      if (!mapped) dropped.push(`role:${sourceRole}->member`);
      const rank = mapped ?? "member";
      if (role === null || RANK[rank] > RANK[role]) role = rank;
    }
    if (role === null) {
      dropped.push("role:none->member");
      role = "member";
    }
    members.push({ userId, role });
  }
  if (!members.some((m) => m.role === "owner")) {
    const first = members.find((m) => m.role === "admin");
    if (!first) return null;
    first.role = "owner";
    dropped.push(`promoted_owner:${first.userId}`);
  }
  return { members, dropped, skippedMembers };
}

async function planOrganization(
  db: StorageAdapter,
  source: Source,
  r: ImportOrganization,
  o: Resolved,
  planned: Planned,
): Promise<Plan<OrgRows, OrgMembers>> {
  // A reader skip (no_source_id): with no id there is no import key.
  if (r.skip) return { kind: "skip", reason: r.skip };
  const id = await importId("organization", source.name, r.sourceId);
  if (planned.orgs.has(id)) return { kind: "exists" };
  if (await db.findOne("organization", [{ field: "id", op: "eq", value: id }])) {
    // Core reaches no organization with no member (the last-owner rule), so
    // one with none is a run that stopped between the organization row and
    // its members.
    const member = await db.findOne("member", [{ field: "organizationId", op: "eq", value: id }]);
    if (member) return { kind: "exists" };
    if (!o.repair) return { kind: "partial", missing: ["member"] };
    const m = await planMembers(db, source, r, o, planned);
    return m === null
      ? { kind: "partial", missing: ["member"], repairRefused: "no_owner" }
      : { kind: "repair", missing: ["member"], rows: { id, ...m } };
  }
  // Core's organization create refuses a name outside its rule, so no import makes one.
  const name = r.name;
  if (name === null || !validOrganizationName(name))
    return { kind: "skip", reason: "invalid_name" };
  // The source's slug when the export has one, else one from the name. A
  // name with no ASCII letter or digit gives none: the skip is a refusal, so
  // the CLI exits 1 and a person sets the slug.
  const slug = normalizeSlug(r.slug ?? slugFrom(name));
  if (slug === null) return { kind: "skip", reason: "invalid_slug" };
  if (o.reserved.has(slug)) return { kind: "skip", reason: "reserved_slug" };
  if (
    planned.slugs.has(slug) ||
    (await db.findOne("organization", [{ field: "slug", op: "eq", value: slug }]))
  )
    return { kind: "skip", reason: "slug_taken" };
  const m = await planMembers(db, source, r, o, planned);
  if (m === null) return { kind: "skip", reason: "no_owner" };
  return { kind: "write", rows: { id, name, slug, ...m } };
}

async function writeMembers(
  tx: StorageAdapter,
  organizationId: string,
  members: OrgRows["members"],
  now: Date,
): Promise<void> {
  for (const m of members) {
    await tx.create("member", {
      id: newId(now),
      organizationId,
      userId: m.userId,
      role: m.role,
      createdAt: now,
      updatedAt: now,
    });
  }
}

async function importOrganization(
  storage: StorageAdapter,
  source: Source,
  r: ImportOrganization,
  o: Resolved,
  report: ImportReport,
  planned: Planned,
): Promise<void> {
  const now = o.now();
  let plan: Plan<OrgRows, OrgMembers> | null = null;
  for (let attempt = 0; plan === null; attempt++) {
    try {
      plan = o.dryRun
        ? await planOrganization(storage, source, r, o, planned)
        : await storage.transaction(async (tx) => {
            const p = await planOrganization(tx, source, r, o, planned);
            if (p.kind === "repair") await writeMembers(tx, p.rows.id, p.rows.members, now);
            if (p.kind !== "write") return p;
            await tx.create("organization", {
              id: p.rows.id,
              slug: p.rows.slug,
              name: p.rows.name,
              metadata: null,
              createdAt: r.createdAt ?? now,
              updatedAt: now,
            });
            await writeMembers(tx, p.rows.id, p.rows.members, now);
            return p;
          });
    } catch (err) {
      plan = afterViolation(err, attempt);
      if (plan === null) continue;
    }
  }
  if (plan.kind === "exists") {
    report.exists.organization++;
    return;
  }
  if (plan.kind === "partial") {
    report.partial.push({
      kind: "organization",
      sourceId: r.sourceId,
      missing: plan.missing,
      ...(plan.repairRefused !== undefined ? { repairRefused: plan.repairRefused } : {}),
    });
    return;
  }
  if (plan.kind === "repair") {
    report.repaired.push({
      kind: "organization",
      sourceId: r.sourceId,
      rows: plan.rows.members.map(() => "member"),
    });
    for (const s of plan.rows.skippedMembers) skip(report, "member", s.sourceId, s.reason);
    for (const item of plan.rows.dropped) report.dropped.push({ sourceId: r.sourceId, item });
    planned.orgs.add(plan.rows.id);
    return;
  }
  if (plan.kind === "skip") {
    skip(report, "organization", r.sourceId, plan.reason);
    return;
  }
  report.created.organization++;
  report.created.member += plan.rows.members.length;
  for (const s of plan.rows.skippedMembers) skip(report, "member", s.sourceId, s.reason);
  for (const item of plan.rows.dropped) report.dropped.push({ sourceId: r.sourceId, item });
  planned.orgs.add(plan.rows.id);
  planned.slugs.add(plan.rows.slug);
}

import {
  type AuthConfig,
  type MailMessage,
  type ResolvedConfig,
  resolveConfig,
} from "../src/config.js";
import { type VerifySteps, verifySteps } from "../src/engine/create-steps.js";
import type { UserVerifyVia } from "../src/engine/hooks.js";
import { createSession, type ResolvedSession, resolveSession } from "../src/engine/sessions.js";
import { createDefaultObserver } from "../src/observe/observer.js";
import { systemClock } from "../src/primitives/clock.js";
import { newId } from "../src/primitives/ids.js";
import type { UserRow } from "../src/schema.js";
import { createMemoryAdapter } from "../src/storage/memory.js";
import type { Where } from "../src/storage/port.js";

export const BASE_URL = "https://api.example.com";

/** The hook that the event recorder sets (plan 12h Task 12). With no recorder, a call does nothing. */
type RecordHook = (kind: "credential" | "address", value: string) => void;
const record = (): RecordHook | undefined =>
  (globalThis as { __authtempoRecord?: RecordHook }).__authtempoRecord;

/**
 * Puts a token, a code, or a password that a helper mints on the deny list
 * of the event check. No event of the suite may hold it. Answers the value.
 */
export function recordCredential(value: string): string {
  record()?.("credential", value);
  return value;
}

/**
 * Puts an email, an IP, or a user agent of a request on the address list of
 * the event check. No event may hold it under the default include. Answers
 * the value.
 */
export function recordAddress(value: string): string {
  record()?.("address", value);
  return value;
}

/** The addresses of a request that a helper builds: the IP and agent headers, and a body email. */
function recordRequest(headers: Record<string, string>, body?: unknown): void {
  for (const name of ["cf-connecting-ip", "x-forwarded-for", "user-agent"]) {
    const value = headers[name];
    if (value !== undefined) recordAddress(value);
  }
  if (typeof body === "object" && body !== null) {
    const email: unknown = (body as { email?: unknown }).email;
    if (typeof email === "string") recordAddress(email);
  }
}
export const APP_ORIGIN = "https://app.example.com";

/**
 * A router call that waits for the work after the answer (ruling 23 of plan
 * 12i). So a test reads the SMS that a route sent. The router catches each
 * rejection of that work, so the wait never throws.
 */
export function settled(
  route: (
    request: Request,
    options?: { waitUntil?: (p: Promise<unknown>) => void },
  ) => Promise<Response>,
): (request: Request) => Promise<Response> {
  return async (request) => {
    const after: Promise<unknown>[] = [];
    const res = await route(request, { waitUntil: (p) => void after.push(p) });
    await Promise.all(after);
    return res;
  };
}

/**
 * The time limit of a core test that makes hundreds of rows or calls (review
 * m3 of plan 12d Task 4b). The default of 5 s is too short under load. The
 * test "keeps at most 500 discovery entries" took 288 ms alone. It timed out
 * at 5 s in 2 of 3 core runs while other lanes ran their tests. The demo
 * pool tests use the same limit (apps/demo/test/test-time.ts).
 */
export const LONG_TEST_MS = 20_000;

/**
 * The filter of the operator audit rows that name no organization: the operator acts on a user
 * (plan 13b decision 4). Since plan 13b Task 4, a member add or a role change in a setup also
 * writes a row. That row names its organization, so this filter keeps it out of a test that
 * counts the operator acts.
 */
export const OPERATOR_ROWS: Where<"operatorAudit">[] = [
  { field: "organizationId", op: "eq", value: null },
];

export function makeAuth(overrides: Partial<AuthConfig> = {}) {
  let current = new Date("2026-01-01T00:00:00.000Z");
  const clock = {
    now: () => current,
    advance(ms: number) {
      current = new Date(current.getTime() + ms);
    },
  };
  const sent: MailMessage[] = [];
  const storage = createMemoryAdapter();
  const config = resolveConfig({
    baseURL: BASE_URL,
    secret: "0123456789abcdef0123456789abcdef",
    trustedOrigins: [APP_ORIGIN],
    storage,
    mail: {
      send: async (m) => {
        sent.push(m);
      },
    },
    clock,
    ...overrides,
  });
  async function seedUser(email: string): Promise<UserRow> {
    recordAddress(email);
    const now = clock.now();
    return storage.create("user", {
      id: newId(now),
      email,
      emailVerified: true,
      name: null,
      image: null,
      bannedAt: null,
      banReason: null,
      banUntil: null,
      username: null,
      displayUsername: null,
      phone: null,
      isAnonymous: false,
      createdAt: now,
      updatedAt: now,
    });
  }
  return { config, storage, mail: sent, clock, seedUser };
}

/**
 * A resolved session of `user`, as a sign-in by the user's own proof opens
 * it (plan 12p). Its `proved` flag is the value that the engine now sets
 * (`provedAtOpen`, ruling 20 of plan 12p). That is the verified flag of an
 * address, false for an anonymous user, and true for any other user. A test
 * of a form that takes the session in place of a bare user calls it.
 */
export async function sessionFor(
  config: ResolvedConfig,
  user: UserRow,
): Promise<ResolvedSession & { token: string }> {
  const { token } = await createSession(config, {
    userId: user.id,
    ip: null,
    userAgent: null,
    proved: user.email === null ? !user.isAnonymous : user.emailVerified,
  });
  recordCredential(token);
  const resolved = await resolveSession(config, token);
  if (!resolved) throw new Error("sessionFor: no live session");
  return { ...resolved, token };
}

/**
 * The address of a test user that has one. A user can have no address
 * from schema version 15 (plan 12i), so a test reads it through this
 * check, never an assertion. It throws for a user with no address.
 */
export function emailOf(user: { email: string | null }): string {
  if (user.email === null) throw new Error("the test user has no address");
  return user.email;
}

export function post(path: string, body: unknown, headers: Record<string, string> = {}): Request {
  recordRequest(headers, body);
  return new Request(`${BASE_URL}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json", origin: APP_ORIGIN, ...headers },
    body: JSON.stringify(body),
  });
}

export function get(path: string, headers: Record<string, string> = {}): Request {
  recordRequest(headers);
  return new Request(`${BASE_URL}${path}`, { headers });
}

/** The token from a magic link the fake mail port recorded. */
export function tokenFromMail(text: string): string {
  const m = /token=([A-Za-z0-9_%-]+)/.exec(text);
  if (!m?.[1]) throw new Error("no token in mail");
  return recordCredential(decodeURIComponent(m[1]));
}

export function platformAuth() {
  return makeAuth({
    organizations: {
      platformRole: "operator",
      platformOrganization: "platform-co",
      ranks: { viewer: 1, member: 2, admin: 3, owner: 4, operator: 5 },
    },
  });
}

/** The platform slug is reserved, so the app seeds the organization and root's membership through storage, as a migration would. */
export async function seedPlatform(auth: ReturnType<typeof makeAuth>) {
  const root = await auth.seedUser("root@example.com");
  const now = auth.clock.now();
  const platformOrg = await auth.storage.create("organization", {
    id: "org-platform",
    slug: "platform-co",
    name: "Platform",
    metadata: null,
    createdAt: now,
    updatedAt: now,
  });
  await auth.storage.create("member", {
    id: "m-root",
    organizationId: platformOrg.id,
    userId: root.id,
    role: "owner,operator",
    createdAt: now,
    updatedAt: now,
  });
  return { root, platformOrg };
}

/**
 * The verify steps of a flow with no hook set (plan 12a, Task 18), for a
 * test that calls a resolver directly. The resolver runs `before` itself.
 * A claim's lease reads the host clock.
 */
export function noVerifyHooks(via: UserVerifyVia): VerifySteps {
  return verifySteps(
    {
      hooks: {
        organization: {},
        session: {},
        user: {},
        identity: {},
        operator: {},
        sso: {},
        scim: {},
        anonymous: {},
        request: {},
        agents: {},
      },
      observe: DEFAULT_OBSERVE,
      clock: systemClock,
    },
    via,
  );
}

/**
 * The observer of a config with no `observe` (plan 12h). A test that calls an
 * engine part directly uses it. It writes the log lines of today.
 */
export const DEFAULT_OBSERVE = createDefaultObserver({ clock: systemClock, secrets: new Set() });

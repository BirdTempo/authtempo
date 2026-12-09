import { createAuth, type StorageAdapter } from "@authtempo/core";
import type { Sql } from "postgres";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { createPostgresAdapter } from "../src/index.js";
import { freshDatabase, PG_URL, postgres } from "./db.js";

// Plan 14b Task 14: the races of the receipt numbers and of the taint on the real Postgres
// adapter, through core's built output and `auth.handle`. Each instance of core runs on a
// client of one connection, so the calls of a round are requests on their own connections.
// Gates in the storage view hold the calls of a round at known steps, so they are in flight
// at one time. No pause runs. A setup instance on its own client makes each grant.

const BASE = "https://api.example.com";
const ISSUER = `${BASE}/auth`;
const RESOURCE = `${BASE}/mcp`;
const REDIRECT = "https://client.example.com/callback";
const EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS = "urn:ietf:params:oauth:token-type:access_token";
const ROUNDS = 50;

let db: Awaited<ReturnType<typeof freshDatabase>>;
let clients: Sql[] = [];
beforeEach(async () => {
  db = await freshDatabase();
});
afterEach(async () => {
  await Promise.all(clients.map((c) => c.end({ timeout: 5 })));
  clients = [];
  await db.close();
});

/** A client of one connection on the schema of `db`. */
async function connection(): Promise<Sql> {
  const [row] = await db.sql<{ schema: string }[]>`select current_schema() as schema`;
  const sql = postgres(PG_URL, {
    max: 1,
    onnotice: () => {},
    connection: { search_path: row?.schema ?? "" },
  });
  clients.push(sql);
  return sql;
}

/**
 * A promise that a step of another call opens (`open`). `release` opens it when the call that
 * holds the step ended with no such step, so no call hangs. `by` tells which one opened it.
 * No gate has a time limit.
 */
function gate() {
  let opened: "step" | "release" | null = null;
  let resolve = () => {};
  const done = new Promise<void>((r) => {
    resolve = r;
  });
  const to = (how: "step" | "release") => () => {
    if (opened !== null) return;
    opened = how;
    resolve();
  };
  return { done, open: to("step"), release: to("release"), by: () => opened };
}

/** The steps of one instance in one round, on its `agentGrant` calls, also in a transaction. */
interface Steps {
  afterRead?: () => void;
  beforeUpdate?: () => Promise<void>;
  afterUpdate?: () => void;
}

/** The Postgres adapter of `sql`, with the steps of the round that `holder.steps` names. */
function stepped(sql: Sql, holder: { steps: Steps }): StorageAdapter {
  const view = (inner: StorageAdapter): StorageAdapter =>
    new Proxy(inner, {
      get(target, key, receiver) {
        const value = Reflect.get(target, key, receiver) as unknown;
        if (typeof value !== "function") return value;
        if (key === "transaction")
          return (fn: (tx: StorageAdapter) => Promise<unknown>) =>
            (value as (f: typeof fn) => Promise<unknown>).call(target, (tx) => fn(view(tx)));
        return async (...args: unknown[]) => {
          const s = holder.steps;
          const grant = args[0] === "agentGrant";
          if (grant && key === "update") await s.beforeUpdate?.();
          const out = await (value as (...a: unknown[]) => Promise<unknown>).apply(target, args);
          if (grant && key === "findOne") s.afterRead?.();
          if (grant && key === "update") s.afterUpdate?.();
          return out;
        };
      },
    }) as StorageAdapter;
  return view(createPostgresAdapter(sql));
}

function form(path: string, body: Record<string, string>, headers: Record<string, string>) {
  return new Request(`${ISSUER}${path}`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", ...headers },
    body: new URLSearchParams(body).toString(),
  });
}

async function tokenOf(res: Response): Promise<string> {
  if (res.status !== 200) throw new Error(`token answered ${res.status}: ${await res.text()}`);
  return ((await res.json()) as { access_token: string }).access_token;
}

const gidOf = (jwt: string) =>
  String(
    (
      JSON.parse(atob((jwt.split(".")[1] ?? "").replaceAll("-", "+").replaceAll("_", "/"))) as {
        gid?: string;
      }
    ).gid,
  );

/** `n` instances on `n` connections, a setup instance, C, I, and a user token of C. */
async function world(n: number) {
  const mail: string[] = [];
  const now = new Date("2026-12-09T00:00:00.000Z");
  const config = {
    baseURL: BASE,
    secret: "0123456789abcdef".repeat(2),
    trustedOrigins: [],
    // The races are of storage: no limit decides a round.
    limiter: { allow: async () => true },
    mail: { send: async (m: { text: string }) => void mail.push(m.text) },
    clock: { now: () => now },
    oauth: {
      resources: [RESOURCE],
      scopes: { read: "Read your mail", write: "Change your mail" },
      registration: { cimd: false, dynamic: true },
    },
  };
  const holders = Array.from({ length: n }, () => ({ steps: {} as Steps }));
  const instances = [];
  for (const holder of holders)
    instances.push(createAuth({ ...config, storage: stepped(await connection(), holder) }));
  const storage = createPostgresAdapter(db.sql);
  const setup = createAuth({ ...config, storage });
  const clientsApi = setup.api.oauth?.clients;
  if (!clientsApi) throw new Error("oauth is off");
  const basic = async (input: Parameters<typeof clientsApi.create>[0]) => {
    const made = await clientsApi.create(input);
    if (!made.ok || !made.value.clientSecret) throw new Error("client create");
    const { id } = made.value.client;
    return { id, header: `Basic ${btoa(`${id}:${made.value.clientSecret}`)}` };
  };
  const c = await basic({
    name: "Mail app",
    authMethod: "client_secret_basic",
    redirectUris: [REDIRECT],
    grantTypes: ["authorization_code", "refresh_token", EXCHANGE],
  });
  const rs = await basic({
    name: "Mail server",
    authMethod: "client_secret_basic",
    grantTypes: ["client_credentials"],
    credentialsScopes: ["read"],
    introspect: true,
  });
  await setup.api.requestMagicLink({ email: "ada@example.com", ip: null });
  const link = decodeURIComponent(/token=([A-Za-z0-9_%-]+)/.exec(mail.at(-1) ?? "")?.[1] ?? "");
  const signed = await setup.api.verifyMagicLink({ token: link, ip: null, userAgent: null });
  if (!signed.ok || !("token" in signed.value)) throw new Error("no session");
  const cookie = `__Host-tempo_session=${signed.value.token}`;
  const b64url = (bytes: Uint8Array) =>
    btoa(String.fromCharCode(...bytes))
      .replaceAll("+", "-")
      .replaceAll("/", "_")
      .replace(/=+$/, "");
  const verifier = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const challenge = b64url(
    new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))),
  );
  const query = new URLSearchParams({
    response_type: "code",
    client_id: c.id,
    redirect_uri: REDIRECT,
    code_challenge: challenge,
    code_challenge_method: "S256",
    scope: "read write",
    resource: RESOURCE,
    state: "st-1",
  });
  const page = await setup.handle(
    new Request(`${ISSUER}/oauth/authorize?${query}`, { headers: { cookie } }),
  );
  const requestId = /name="request_id" value="(oq_[A-Za-z0-9_-]{43})"/.exec(await page.text());
  const done = await setup.handle(
    new Request(`${ISSUER}/oauth/authorize`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", origin: BASE, cookie },
      body: new URLSearchParams({ request_id: requestId?.[1] ?? "", decision: "allow" }).toString(),
    }),
  );
  const code =
    new URL(done.headers.get("location") ?? "https://x.invalid/").searchParams.get("code") ?? "";
  const user = await tokenOf(
    await setup.handle(
      form(
        "/oauth/token",
        {
          grant_type: "authorization_code",
          code,
          code_verifier: verifier,
          redirect_uri: REDIRECT,
          resource: RESOURCE,
        },
        { authorization: c.header },
      ),
    ),
  );
  /** A new root grant of the user: its agent token. */
  const grant = async () =>
    tokenOf(
      await setup.handle(
        form(
          "/oauth/token",
          {
            grant_type: EXCHANGE,
            subject_token: user,
            subject_token_type: ACCESS,
            scope: "read",
            purpose: "sort mail",
            agent_name: "sorter",
          },
          { authorization: c.header },
        ),
      ),
    );
  /** A delegation below the grant of `subject` by C on `auth`: the answer. */
  const delegateFrom = async (auth: ReturnType<typeof createAuth>, subject: string) => {
    const res = await auth.handle(
      form(
        "/oauth/token",
        {
          grant_type: EXCHANGE,
          subject_token: subject,
          subject_token_type: ACCESS,
          scope: "read",
          purpose: "sort mail",
          agent_name: "helper",
        },
        { authorization: c.header },
      ),
    );
    return res.status === 200
      ? ((await res.json()) as { access_token: string }).access_token
      : null;
  };
  /** One call of the use route by I on `auth`. */
  const use = async (
    auth: ReturnType<typeof createAuth>,
    token: string,
    fields: Record<string, string>,
  ) => {
    const res = await auth.handle(
      form("/oauth/agents/use", { token, ...fields }, { authorization: rs.header }),
    );
    return { status: res.status, body: (await res.json()) as unknown };
  };
  /** Runs `runs[i]` on instance `i` with `steps[i]`, all at one time. */
  const round = async <T>(steps: Steps[], runs: (() => Promise<T>)[]) => {
    steps.forEach((s, i) => {
      const h = holders[i];
      if (h) h.steps = s;
    });
    const out = await Promise.all(runs.map((run) => run()));
    for (const h of holders) h.steps = {};
    return out;
  };
  return { instances, storage, grant, use, round, delegateFrom };
}

const WRITE = { tool: "save", effect: "write" };
const READ = { tool: "fetch", effect: "read", source: "untrusted" };
const ALLOW = { status: 200, body: { decision: "allow" } };
const TAINTED = { status: 200, body: { decision: "deny", reason: "grant_tainted" } };

describe("receipt races on Postgres (plan 14b Task 14)", () => {
  it(`seq race: ${ROUNDS} rounds of 4 recorded writes at one time on one grant give seq 1 to ${ROUNDS * 4} with no gap and no repeat`, {
    timeout: 300_000,
  }, async () => {
    const w = await world(4);
    const token = await w.grant();
    const gid = gidOf(token);
    for (let r = 0; r < ROUNDS; r++) {
      // Each use holds its update until each of the 4 read the grant row: 3 of them lose a try.
      const reads = [gate(), gate(), gate(), gate()];
      const steps: Steps[] = reads.map((g) => ({
        afterRead: g.open,
        beforeUpdate: async () => {
          await Promise.all(reads.map((x) => x.done));
        },
      }));
      const answers = await w.round(
        steps,
        w.instances.map(
          (auth) => () =>
            w.use(auth, token, WRITE).finally(() => {
              for (const g of reads) g.release();
            }),
        ),
      );
      expect({ r, answers }).toEqual({ r, answers: [ALLOW, ALLOW, ALLOW, ALLOW] });
      expect({ r, gates: reads.map((g) => g.by()) }).toEqual({
        r,
        gates: ["step", "step", "step", "step"],
      });
    }
    const rows = await w.storage.findMany(
      "agentReceipt",
      [{ field: "grantId", op: "eq", value: gid }],
      {
        sort: { field: "seq", dir: "asc" },
      },
    );
    expect(rows.map((x) => x.seq)).toEqual(Array.from({ length: ROUNDS * 4 }, (_, i) => i + 1));
    expect(rows.every((x) => x.decision === "allow" && x.tool === "save")).toBe(true);
    const row = await w.storage.findOne("agentGrant", [{ field: "id", op: "eq", value: gid }]);
    expect(row?.seq).toBe(ROUNDS * 4);
  });

  it(`taint race: ${ROUNDS} rounds of an untrusted read and a recorded write at one time on a clean grant; then ${ROUNDS} rounds with the write held until the taint commits`, {
    timeout: 300_000,
  }, async () => {
    const w = await world(2);
    const seen = { allow: 0, tainted: 0 };
    for (let r = 0; r < ROUNDS * 2; r++) {
      const held = r >= ROUNDS;
      const token = await w.grant();
      const gid = gidOf(token);
      // A start barrier: each call waits at its grant read until the other read its own.
      const [readA, readB, tainted] = [gate(), gate(), gate()];
      const steps: Steps[] = [
        {
          afterRead: readA.open,
          beforeUpdate: () => readB.done,
          afterUpdate: tainted.open,
        },
        {
          afterRead: readB.open,
          beforeUpdate: async () => {
            await readA.done;
            if (held) await tainted.done;
          },
        },
      ];
      const releaseAll = () => {
        for (const g of [readA, readB, tainted]) g.release();
      };
      const [read, write] = await w.round(steps, [
        () =>
          w.use(w.instances[0] as ReturnType<typeof createAuth>, token, READ).finally(releaseAll),
        () =>
          w.use(w.instances[1] as ReturnType<typeof createAuth>, token, WRITE).finally(releaseAll),
      ]);
      expect({ r, read }).toEqual({ r, read: ALLOW });
      expect({ r, gates: [readA.by(), readB.by(), ...(held ? [tainted.by()] : [])] }).toEqual({
        r,
        gates: held ? ["step", "step", "step"] : ["step", "step"],
      });
      const row = await w.storage.findOne("agentGrant", [{ field: "id", op: "eq", value: gid }]);
      expect({ r, taintedBy: row?.taintedBy, tainted: row?.taintedAt instanceof Date }).toEqual({
        r,
        taintedBy: "fetch",
        tainted: true,
      });
      const receipts = await w.storage.findMany("agentReceipt", [
        { field: "grantId", op: "eq", value: gid },
      ]);
      if (held) expect({ r, write }).toEqual({ r, write: TAINTED });
      if (JSON.stringify(write) === JSON.stringify(ALLOW)) {
        seen.allow++;
        expect({ r, receipts: receipts.map((x) => [x.seq, x.decision]) }).toEqual({
          r,
          receipts: [[1, "allow"]],
        });
      } else {
        seen.tainted++;
        expect({ r, write }).toEqual({ r, write: TAINTED });
        expect({ r, receipts: receipts.map((x) => [x.seq, x.decision, x.reason]) }).toEqual({
          r,
          receipts: [[1, "deny", "grant_tainted"]],
        });
      }
      expect(row?.seq).toBe(1);
    }
    expect(seen.allow + seen.tainted).toBe(ROUNDS * 2);
    expect(seen.tainted).toBeGreaterThanOrEqual(ROUNDS);
  });

  it(`escape by a racing child (P-R9): in ${ROUNDS / 2} rounds a delegation reads the clean parent G, an untrusted read taints G and commits, and then the reserve runs: the child is tainted and its write denies`, {
    timeout: 300_000,
  }, async () => {
    const w = await world(2);
    const [reader, delegator] = w.instances as [
      ReturnType<typeof createAuth>,
      ReturnType<typeof createAuth>,
    ];
    for (let r = 0; r < ROUNDS / 2; r++) {
      const token = await w.grant();
      const gid = gidOf(token);
      const [parentRead, tainted] = [gate(), gate()];
      let reserves = 0;
      const steps: Steps[] = [
        // The read: its update waits until the delegation read the parent row.
        { beforeUpdate: () => parentRead.done, afterUpdate: tainted.open },
        // The delegation: its first update of agentGrant (the reserve) waits for the taint.
        {
          afterRead: parentRead.open,
          beforeUpdate: async () => {
            if (reserves++ === 0) await tainted.done;
          },
        },
      ];
      const releaseAll = () => {
        parentRead.release();
        tainted.release();
      };
      const [read, child] = await w.round<unknown>(steps, [
        () => w.use(reader, token, READ).finally(releaseAll),
        () => w.delegateFrom(delegator, token).finally(releaseAll),
      ]);
      expect({ r, read, gates: [parentRead.by(), tainted.by()] }).toEqual({
        r,
        read: ALLOW,
        gates: ["step", "step"],
      });
      if (typeof child !== "string") throw new Error(`round ${r}: the delegation failed`);
      const row = await w.storage.findOne("agentGrant", [
        { field: "id", op: "eq", value: gidOf(child) },
      ]);
      expect({ r, parent: gid, taintedBy: row?.taintedBy }).toEqual({
        r,
        parent: row?.parentId,
        taintedBy: "fetch",
      });
      expect({ r, write: await w.use(reader, child, WRITE) }).toEqual({ r, write: TAINTED });
    }
  });
});

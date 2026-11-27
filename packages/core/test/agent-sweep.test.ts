import { describe, expect, it, vi } from "vitest";
import type { AuthConfig } from "../src/config.js";
import { childPath } from "../src/engine/agent-grants.js";
import { AGENT_SWEEP_MAX, sweepAgentGrants, sweepExpired } from "../src/engine/sweep.js";
import { SWEEP_KEYS } from "../src/engine/sweep-keys.js";
import { AGENT_GRANT_KEEP_DAYS, type AgentGrantRow } from "../src/schema.js";
import { meterOf } from "../src/storage/meter.js";
import type { StorageAdapter } from "../src/storage/port.js";
import { makeAuth } from "./helpers.js";
import { OTHER_RESOURCE, RESOURCE, SCOPES } from "./oauth-helpers.js";
import { seedOrganization, ssoAuth, verifiedDomain } from "./sso/helpers.js";

/**
 * The sweep of old agent grants (plan 14a Task 13). Each row is one that
 * the product writes: a delegation gives a life of at most `maxLifeHours`
 * (24 by default, 720 at most), an end sets `endedAt` once, and a refresh
 * row never outlives its grant. The clock is the clock of the config.
 */

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const KEEP = AGENT_GRANT_KEEP_DAYS * DAY;
/** The default life of a grant: `agents.maxLifeHours` 24. */
const LIFE = 24 * HOUR;

const OAUTH: Exclude<AuthConfig["oauth"], false | undefined> = {
  resources: [RESOURCE, OTHER_RESOURCE],
  scopes: SCOPES,
  registration: { cimd: false, dynamic: true },
};

function world(extra: Partial<AuthConfig> = {}) {
  return makeAuth({ oauth: OAUTH, ...extra });
}

/** A grant row. The path and the depth come from the parent, the root fields from the root. */
function grant(
  id: string,
  parent: AgentGrantRow | null,
  times: { createdAt: Date; expiresAt: Date; endedAt?: Date | null },
  over: Partial<AgentGrantRow> = {},
): AgentGrantRow {
  const endedAt = times.endedAt ?? null;
  const row: AgentGrantRow = {
    id,
    rootId: parent?.rootId ?? id,
    parentId: parent?.id ?? null,
    path: childPath(parent, id),
    depth: (parent?.depth ?? 0) + 1,
    userId: parent?.userId ?? "u1",
    clientId: parent?.clientId ?? "cl_C",
    rootClientId: parent?.rootClientId ?? "cl_C",
    agentName: "sorter",
    purpose: "sort mail",
    scopes: ["read"],
    resource: RESOURCE,
    expiresAt: times.expiresAt,
    endedAt,
    endReason: endedAt === null ? null : "user",
    endedBy: endedAt === null ? null : "u1",
    dpopJkt: null,
    unitsTotal: null,
    unitsLeft: null,
    perMinute: null,
    children: 0,
    createdAt: times.createdAt,
    updatedAt: endedAt ?? times.createdAt,
    ...over,
  };
  // A delegation counts in its parent, and the count never goes down.
  if (parent !== null) parent.children += 1;
  return row;
}

/** A grant that ended at `endedAt`, made one hour before its end, with the default life. */
function endedAt(id: string, at: Date, parent: AgentGrantRow | null = null): AgentGrantRow {
  const createdAt = new Date(at.getTime() - HOUR);
  const expiresAt = new Date(createdAt.getTime() + LIFE);
  return grant(id, parent, { createdAt, expiresAt, endedAt: at });
}

/** A grant with no end that expires at `at`, with the default life. */
function expiringAt(id: string, at: Date, parent: AgentGrantRow | null = null): AgentGrantRow {
  return grant(id, parent, { createdAt: new Date(at.getTime() - LIFE), expiresAt: at });
}

async function seed(storage: StorageAdapter, rows: AgentGrantRow[]): Promise<void> {
  for (const row of rows) await storage.create("agentGrant", row);
}

/** A refresh row of `of`, as `writeRefresh` writes it; null: a refresh row of a consent. */
async function refresh(
  storage: StorageAdapter,
  id: string,
  of: AgentGrantRow | null,
  now: Date,
): Promise<void> {
  await storage.create("oauthToken", {
    id,
    tokenHash: `r-${id}`,
    familyId: `f-${id}`,
    userId: of?.userId ?? "u1",
    clientId: of?.clientId ?? "cl_C",
    scopes: ["offline_access"],
    resource: RESOURCE,
    // The refresh row of an agent grant never outlives the grant (R21).
    expiresAt: of === null ? new Date(now.getTime() + DAY) : of.expiresAt,
    usedAt: null,
    parentId: null,
    dpopJkt: null,
    grantId: of?.id ?? null,
    createdAt: of?.createdAt ?? now,
    updatedAt: of?.createdAt ?? now,
  });
}

async function grantIds(storage: StorageAdapter): Promise<string[]> {
  return (await storage.findMany("agentGrant", [])).map((r) => r.id).sort();
}

async function refreshIds(storage: StorageAdapter): Promise<string[]> {
  return (await storage.findMany("oauthToken", [])).map((r) => r.id).sort();
}

const ago = (now: Date, ms: number) => new Date(now.getTime() - ms);

describe("the sweep of old agent grants (plan 14a Task 13)", () => {
  it("old end: a row ended 30 days and 1 ms ago goes with its refresh row; agentGrants 1", async () => {
    const w = world();
    const now = w.clock.now();
    const old = endedAt("ag_old", ago(now, KEEP + 1));
    // The life of 24 hours: the row expired 29 days ago, so only its end makes it old.
    expect(old.expiresAt.getTime()).toBeGreaterThan(now.getTime() - KEEP);
    const live = grant("ag_live", null, {
      createdAt: ago(now, HOUR),
      expiresAt: new Date(now.getTime() + 23 * HOUR),
    });
    await seed(w.storage, [old, live]);
    await refresh(w.storage, "rt_old", old, now);
    await refresh(w.storage, "rt_live", live, now);
    await refresh(w.storage, "rt_consent", null, now);
    const result = await sweepExpired(w.config);
    expect(result.agentGrants).toBe(1);
    expect(await grantIds(w.storage)).toEqual(["ag_live"]);
    expect(await refreshIds(w.storage)).toEqual(["rt_consent", "rt_live"]);
  });

  it("old end, the step alone: the refresh rows of the deleted grants go in the step, and no other", async () => {
    // The refresh step of the sweep runs first and deletes each expired refresh row. So this
    // case calls the step alone: the rows are as the product leaves them before a sweep.
    const w = world();
    const now = w.clock.now();
    const old = endedAt("ag_old", ago(now, KEEP + 1));
    const kept = endedAt("ag_kept", ago(now, KEEP));
    await seed(w.storage, [old, kept]);
    await refresh(w.storage, "rt_old_1", old, now);
    await refresh(w.storage, "rt_old_2", old, now);
    await refresh(w.storage, "rt_kept", kept, now);
    await refresh(w.storage, "rt_consent", null, now);
    expect(await sweepAgentGrants(w.storage, now, meterOf(w.storage, 0))).toBe(1);
    expect(await grantIds(w.storage)).toEqual(["ag_kept"]);
    expect(await refreshIds(w.storage)).toEqual(["rt_consent", "rt_kept"]);
  });

  it("young end: a row ended 29 days ago stays", async () => {
    const w = world();
    const now = w.clock.now();
    await seed(w.storage, [endedAt("ag_young", ago(now, 29 * DAY))]);
    expect((await sweepExpired(w.config)).agentGrants).toBe(0);
    expect(await grantIds(w.storage)).toEqual(["ag_young"]);
  });

  it("old expiry: a row with no end whose expiresAt is 30 days and 1 ms ago goes", async () => {
    const w = world();
    const now = w.clock.now();
    await seed(w.storage, [expiringAt("ag_old", ago(now, KEEP + 1))]);
    expect((await sweepExpired(w.config)).agentGrants).toBe(1);
    expect(await grantIds(w.storage)).toEqual([]);
  });

  it("live: a live row stays, and a row with no end that expired less than 30 days ago stays", async () => {
    const w = world();
    const now = w.clock.now();
    const live = grant("ag_live", null, {
      createdAt: ago(now, HOUR),
      expiresAt: new Date(now.getTime() + 23 * HOUR),
    });
    await seed(w.storage, [live, expiringAt("ag_expired", ago(now, 29 * DAY))]);
    expect((await sweepExpired(w.config)).agentGrants).toBe(0);
    expect(await grantIds(w.storage)).toEqual(["ag_expired", "ag_live"]);
  });

  it("the edge: 30 days and 1 ms is old, 30 days is not, for the end and for the expiry", async () => {
    const w = world();
    const now = w.clock.now();
    await seed(w.storage, [
      endedAt("ag_end_old", ago(now, KEEP + 1)),
      endedAt("ag_end_edge", ago(now, KEEP)),
      expiringAt("ag_exp_old", ago(now, KEEP + 1)),
      expiringAt("ag_exp_edge", ago(now, KEEP)),
    ]);
    expect((await sweepExpired(w.config)).agentGrants).toBe(2);
    expect(await grantIds(w.storage)).toEqual(["ag_end_edge", "ag_exp_edge"]);
  });

  it("the clock of the config: a row ended 29 days ago goes 1 day and 1 ms later, not 1 day later", async () => {
    // The clock of `makeAuth` is in January 2026. A sweep that read the clock of the machine
    // would find this row old at once.
    const w = world();
    const now = w.clock.now();
    await seed(w.storage, [endedAt("ag_young", ago(now, 29 * DAY))]);
    expect((await sweepExpired(w.config)).agentGrants).toBe(0);
    w.clock.advance(DAY);
    expect((await sweepExpired(w.config)).agentGrants).toBe(0);
    w.clock.advance(1);
    expect((await sweepExpired(w.config)).agentGrants).toBe(1);
    expect(await grantIds(w.storage)).toEqual([]);
  });

  it("a row that is both ended and expired long ago counts one time", async () => {
    const w = world();
    const now = w.clock.now();
    // Made 40 days ago: ended after 1 hour, expired after 24 hours. Both reads find them.
    const both = (id: string) =>
      grant(id, null, {
        createdAt: ago(now, 40 * DAY),
        expiresAt: ago(now, 40 * DAY - LIFE),
        endedAt: ago(now, 40 * DAY - HOUR),
      });
    await seed(w.storage, [
      both("ag_both_1"),
      both("ag_both_2"),
      both("ag_both_3"),
      endedAt("ag_end_1", ago(now, KEEP + 1)),
      endedAt("ag_end_2", ago(now, KEEP + 1)),
      expiringAt("ag_exp_1", ago(now, KEEP + 1)),
      expiringAt("ag_exp_2", ago(now, KEEP + 1)),
    ]);
    // The id lists of the grant delete, inside the transaction.
    const lists: string[][] = [];
    const base = w.storage;
    const storage: StorageAdapter = {
      ...base,
      transaction: (work) =>
        base.transaction((tx) =>
          work({
            ...tx,
            delete: (model, where) => {
              if (model === "agentGrant")
                lists.push((where[0] as { value: string[] } | undefined)?.value ?? []);
              return tx.delete(model, where);
            },
          }),
        ),
    };
    expect((await sweepExpired({ ...w.config, storage })).agentGrants).toBe(7);
    expect(lists.map((l) => l.length)).toEqual([7]);
    expect(new Set(lists.flat()).size).toBe(7);
    expect(await grantIds(w.storage)).toEqual([]);
  });

  for (const kind of ["ended", "expired"] as const)
    it(`cap: 101 old ${kind} rows, 100 go, and the next sweep takes 1`, async () => {
      const w = world();
      const now = w.clock.now();
      const rows: AgentGrantRow[] = [];
      for (let i = 0; i < AGENT_SWEEP_MAX + 1; i++) {
        const id = `ag_${String(i).padStart(3, "0")}`;
        rows.push(
          kind === "ended" ? endedAt(id, ago(now, KEEP + 1)) : expiringAt(id, ago(now, KEEP + 1)),
        );
      }
      await seed(w.storage, rows);
      const reads = vi.spyOn(w.storage, "findMany");
      expect((await sweepExpired(w.config)).agentGrants).toBe(100);
      for (const [model, , options] of reads.mock.calls)
        if (model === "agentGrant") expect(options?.limit).toBeLessThanOrEqual(AGENT_SWEEP_MAX);
      expect(await grantIds(w.storage)).toHaveLength(1);
      expect((await sweepExpired(w.config)).agentGrants).toBe(1);
      expect(await grantIds(w.storage)).toEqual([]);
    });

  it("a parent never goes while a row below it stays: a second pass of R18 ended the grandchild 1 s later", async () => {
    const w = world();
    const now = w.clock.now();
    const end = ago(now, KEEP + 1);
    const root = endedAt("ag_root", end);
    const child = endedAt("ag_child", end, root);
    // A delegation that committed while the end ran: the second pass ended it 1 s later.
    const late = endedAt("ag_late", new Date(end.getTime() + 1000), child);
    // A sibling tree of the same end, with no late row: it goes.
    const other = endedAt("ag_other", end);
    const otherChild = endedAt("ag_other_child", end, other);
    await seed(w.storage, [root, child, late, other, otherChild]);
    expect((await sweepExpired(w.config)).agentGrants).toBe(2);
    expect(await grantIds(w.storage)).toEqual(["ag_child", "ag_late", "ag_root"]);
    w.clock.advance(1000);
    expect((await sweepExpired(w.config)).agentGrants).toBe(3);
    expect(await grantIds(w.storage)).toEqual([]);
  });

  it("the rows below go first: 100 roots and their 100 children, all old, go in two sweeps", async () => {
    // The roots were made first, so a read in the order of the store finds the roots first.
    // Each root then has a row below it outside the read, and no row could ever go.
    const w = world();
    const now = w.clock.now();
    const end = ago(now, KEEP + 1);
    const roots: AgentGrantRow[] = [];
    for (let i = 0; i < AGENT_SWEEP_MAX; i++)
      roots.push(endedAt(`ag_r${String(i).padStart(3, "0")}`, end));
    const children = roots.map((r) => endedAt(`${r.id}_c`, end, r));
    await seed(w.storage, [...roots, ...children]);
    expect((await sweepExpired(w.config)).agentGrants).toBe(100);
    expect(await grantIds(w.storage)).toEqual(roots.map((r) => r.id).sort());
    expect((await sweepExpired(w.config)).agentGrants).toBe(100);
    expect(await grantIds(w.storage)).toEqual([]);
  });

  it("a grant of a user and a client that are gone: the old row goes, the young row stays", async () => {
    const w = world();
    const now = w.clock.now();
    const gone = { userId: "u_gone", clientId: "cl_gone", rootClientId: "cl_gone" };
    const old = endedAt("ag_old", ago(now, KEEP + 1));
    const young = endedAt("ag_young", ago(now, DAY));
    await seed(w.storage, [
      { ...old, ...gone },
      { ...young, ...gone },
    ]);
    expect(await w.storage.findMany("user", [])).toEqual([]);
    expect(await w.storage.findMany("oauthClient", [])).toEqual([]);
    expect((await sweepExpired(w.config)).agentGrants).toBe(1);
    expect(await grantIds(w.storage)).toEqual(["ag_young"]);
  });

  for (const [name, extra] of [
    ["agents: false", { agents: false }],
    ["oauth off", { oauth: false }],
  ] as const)
    it(`off (${name}): no call to agentGrant, and agentGrants 0`, async () => {
      const w = name === "oauth off" ? makeAuth() : world(extra);
      const now = w.clock.now();
      await seed(w.storage, [endedAt("ag_old", ago(now, KEEP + 1))]);
      // The model of each call of the store, outside a transaction and inside one.
      const models: string[] = [];
      const methods = ["findMany", "findOne", "delete", "deleteRows", "update"] as const;
      const record = (store: StorageAdapter): StorageAdapter => {
        const out = { ...store } as Record<string, unknown>;
        for (const method of methods) {
          const original = store[method] as ((...a: unknown[]) => unknown) | undefined;
          if (original)
            out[method] = (...args: unknown[]) => {
              models.push(String(args[0]));
              return original.apply(store, args);
            };
        }
        out.transaction = (work: (tx: StorageAdapter) => Promise<unknown>) =>
          store.transaction((tx) => work(record(tx)));
        return out as unknown as StorageAdapter;
      };
      const result = await sweepExpired({ ...w.config, storage: record(w.storage) });
      expect(result.agentGrants).toBe(0);
      expect(models.length).toBeGreaterThan(0);
      expect(models).not.toContain("agentGrant");
      expect(await grantIds(w.storage)).toEqual(["ag_old"]);
    });

  it("a stop between the refresh delete and the grant delete undoes both: one transaction", async () => {
    const w = world();
    const now = w.clock.now();
    const old = endedAt("ag_old", ago(now, KEEP + 1));
    await seed(w.storage, [old]);
    await refresh(w.storage, "rt_old", old, now);
    const base = w.storage;
    // The second delete of the step throws, inside the transaction.
    const failing: StorageAdapter = {
      ...base,
      transaction: (work) =>
        base.transaction((tx) =>
          work({
            ...tx,
            delete: (model, where) =>
              model === "agentGrant"
                ? Promise.reject(new Error("too many queries"))
                : tx.delete(model, where),
          }),
        ),
    };
    await expect(sweepAgentGrants(failing, now, meterOf(failing, 0))).rejects.toThrow(
      "too many queries",
    );
    expect(await grantIds(base)).toEqual(["ag_old"]);
    expect(await refreshIds(base)).toEqual(["rt_old"]);
  });

  it("a storage fault of the step writes sweep.agent_grants_stopped and counts 0; the counts above stay", async () => {
    const events: { name: string }[] = [];
    const w = world({ observe: { sink: { write: (batch) => void events.push(...batch) } } });
    const now = w.clock.now();
    await seed(w.storage, [endedAt("ag_old", ago(now, KEEP + 1))]);
    await w.storage.create("trustedDevice", {
      id: "d-expired",
      userId: "u1",
      tokenHash: "d-hash",
      expiresAt: ago(now, HOUR),
      lastSeenAt: now,
      createdAt: now,
      updatedAt: now,
    });
    const findMany = w.storage.findMany.bind(w.storage);
    w.storage.findMany = ((model, where, options) =>
      model === "agentGrant"
        ? Promise.reject(new Error("too many queries"))
        : findMany(model, where, options)) as StorageAdapter["findMany"];
    const result = await sweepExpired(w.config);
    w.storage.findMany = findMany;
    expect(result.agentGrants).toBe(0);
    expect(result.trustedDevices).toBe(1);
    await w.config.observe.flush();
    expect(events.filter((e) => e.name === "sweep.agent_grants_stopped")).toHaveLength(1);
    expect(await grantIds(w.storage)).toEqual(["ag_old"]);
  });

  it("budget: while the calls that stay are below the calls of the step, it does not start, and a later sweep takes the row", async () => {
    // 25 verified domains due for their recheck take the calls of the first sweeps. The step
    // comes after the recheck, in the calls that stay.
    // An open limiter: the 25 verifies of the setup would hit the limit of the verify route.
    const w = ssoAuth({ oauth: OAUTH, limiter: { allow: async () => true } });
    // Five organizations of five domains each, inside `limits.domainsPerOrganization`.
    for (let o = 0; o < 5; o++) {
      const organizationId = await seedOrganization(w, `org${o}`);
      for (let d = 0; d < 5; d++) await verifiedDomain(w, organizationId, `d${d}.org${o}.example`);
    }
    w.clock.advance(31 * DAY);
    const now = w.clock.now();
    await seed(w.storage, [endedAt("ag_old", ago(now, KEEP + 1))]);
    const passes: { calls: number; agentGrants: number; read: boolean }[] = [];
    for (let i = 0; i < 6 && !passes.some((p) => p.agentGrants > 0); i++) {
      const reads = vi.spyOn(w.storage, "findMany");
      const start = w.storage.statementsSent?.() ?? 0;
      const asked = w.a.calls.length + w.b.calls.length;
      const result = await sweepExpired(w.config);
      const calls =
        (w.storage.statementsSent?.() ?? 0) - start + w.a.calls.length + w.b.calls.length - asked;
      passes.push({
        calls,
        agentGrants: result.agentGrants,
        read: reads.mock.calls.some(([model]) => model === "agentGrant"),
      });
      reads.mockRestore();
    }
    for (const p of passes) expect(p.calls).toBeLessThanOrEqual(50);
    // The first sweep leaves fewer calls than the 5 of the step: no read of agentGrant.
    expect(passes[0]).toMatchObject({ agentGrants: 0, read: false });
    expect(passes.at(-1)?.agentGrants).toBe(1);
    expect(await grantIds(w.storage)).toEqual([]);
  });

  it("SWEEP_KEYS holds agentGrants", () => {
    expect(SWEEP_KEYS.agentGrants).toBe(true);
  });
});

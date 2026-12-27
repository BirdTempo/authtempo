import { DurableObject } from "cloudflare:workers";
import { DEMO_LIMITS, type GateLimit } from "./facts.js";

/**
 * The gate keeps a visitor key for one window at most, and its alarm deletes
 * it. The platform can still restore a deleted row for 30 days by
 * point-in-time recovery (read 2026-10-20). So a row holds the keyed hash of
 * src/visitor-key.ts and never an IP.
 */
const KEEP_MS = DEMO_LIMITS.windowMs;
const DAY_MS = 86_400_000;

/**
 * The one gate of new sandboxes, at idFromName("gate"). It keeps one row per
 * admitted sandbox with its visitor key, its network key, and its time. No
 * other place keeps a visitor key past one hour: each sandbox stores one in its
 * own rows, and its alarm deletes them. Only the gate stores a network key. Per
 * window, it admits sandboxesPerIp rows of one key, sandboxesPerNetwork rows of
 * one IPv6 /48, and sandboxesTotal rows in all. Its alarm deletes each row one
 * hour after its visit (ruling 32). Per UTC day, it admits sandboxesPerDay in
 * all. The table of that count holds a day and a number, so it has no data of
 * a visitor.
 */
export class Gate extends DurableObject<Cloudflare.Env> {
  constructor(ctx: DurableObjectState, env: Cloudflare.Env) {
    super(ctx, env);
    ctx.storage.sql.exec(
      "CREATE TABLE IF NOT EXISTS admit (visitor TEXT NOT NULL, network TEXT, at INTEGER NOT NULL)",
    );
    ctx.storage.sql.exec(
      "CREATE TABLE IF NOT EXISTS admit_day (day INTEGER PRIMARY KEY, n INTEGER NOT NULL)",
    );
  }

  /**
   * Admits one new sandbox for `visitor`, the key that visitorKey() makes of
   * the IP. `network` is the key that networkKey() makes, or null for IPv4.
   * The Worker makes the keys, so no IP reaches this object.
   */
  async admit(
    visitor: string,
    network: string | null,
    now: number,
  ): Promise<{ ok: true } | { ok: false; limit: GateLimit; retryAt: number }> {
    const sql = this.ctx.storage.sql;
    sql.exec("DELETE FROM admit WHERE at <= ?", now - KEEP_MS);
    // The day count comes first, because its wait is the longest. A visitor
    // who waits for an hourly limit would else meet this one next.
    const day = Math.floor(now / DAY_MS);
    sql.exec("DELETE FROM admit_day WHERE day < ?", day);
    const today = sql.exec<{ n: number }>("SELECT n FROM admit_day WHERE day = ?", day).toArray();
    if ((today[0]?.n ?? 0) >= DEMO_LIMITS.sandboxesPerDay)
      return { ok: false, limit: "sandboxesPerDay", retryAt: (day + 1) * DAY_MS };
    // An hourly refusal names the time when its oldest counted row leaves the window.
    const perIp = sql
      .exec<{ n: number; m: number | null }>(
        "SELECT count(*) AS n, min(at) AS m FROM admit WHERE visitor = ?",
        visitor,
      )
      .one();
    if (perIp.n >= DEMO_LIMITS.sandboxesPerIp)
      return { ok: false, limit: "sandboxesPerIp", retryAt: (perIp.m ?? now) + KEEP_MS };
    // SQL compares no row with null, so an IPv4 visit counts 0 here.
    const perNetwork = sql
      .exec<{ n: number; m: number | null }>(
        "SELECT count(*) AS n, min(at) AS m FROM admit WHERE network = ?",
        network,
      )
      .one();
    if (perNetwork.n >= DEMO_LIMITS.sandboxesPerNetwork)
      return { ok: false, limit: "sandboxesPerNetwork", retryAt: (perNetwork.m ?? now) + KEEP_MS };
    const total = sql
      .exec<{ n: number; m: number | null }>("SELECT count(*) AS n, min(at) AS m FROM admit")
      .one();
    if (total.n >= DEMO_LIMITS.sandboxesTotal)
      return { ok: false, limit: "sandboxesTotal", retryAt: (total.m ?? now) + KEEP_MS };
    sql.exec("INSERT INTO admit (visitor, network, at) VALUES (?, ?, ?)", visitor, network, now);
    sql.exec(
      "INSERT INTO admit_day (day, n) VALUES (?, 1) ON CONFLICT (day) DO UPDATE SET n = n + 1",
      day,
    );
    // With no new visitor, no admit runs, so the alarm deletes each row at one hour.
    if ((await this.ctx.storage.getAlarm()) === null) await this.alarmAtOldest();
    return { ok: true };
  }

  /** Deletes each row of one hour or more, then sets the alarm for the next oldest row. */
  override async alarm(): Promise<void> {
    this.ctx.storage.sql.exec("DELETE FROM admit WHERE at <= ?", Date.now() - KEEP_MS);
    await this.alarmAtOldest();
  }

  /** The alarm at the oldest row plus one hour, or no alarm when the table is empty. */
  private async alarmAtOldest(): Promise<void> {
    const oldest = this.ctx.storage.sql.exec("SELECT min(at) AS m FROM admit").one().m;
    if (typeof oldest === "number") await this.ctx.storage.setAlarm(oldest + KEEP_MS);
  }
}

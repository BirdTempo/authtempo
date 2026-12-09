import { describe, expect, it } from "vitest";
import type { AuthConfig } from "../src/config.js";
import { requestEmailOtp, verifyEmailOtp } from "../src/engine/email-otp.js";
import { prepareSession } from "../src/engine/sessions.js";
import type { AuthEvent } from "../src/observe/port.js";
import { SCHEMA_VERSION, schema } from "../src/schema.js";
import { MYSQL_STRINGS } from "../src/storage/ddl.js";
import { makeAuth } from "./helpers.js";

// Schema version 20 (plan 16a Task 1): the client label of a session. Only the
// handoff redeem sets it (Task 7). A hook cannot set it. Every other sign-in
// writes null, and a row of version 19 reads null after the migration.

const EMAIL = "ada@example.com";

/** A memory store with the email code on and a recording sink. */
function observed(hooks: AuthConfig["hooks"] = {}) {
  const batches: AuthEvent[][] = [];
  const auth = makeAuth({
    emailOtp: {},
    hooks,
    observe: { sink: { write: (b) => void batches.push([...b]) } },
  });
  async function events(): Promise<AuthEvent[]> {
    await auth.config.observe.flush();
    return batches.flat();
  }
  return { auth, storage: auth.storage, events };
}

/** An email code sign-in through the engine: the request, the code in the mail, the verify. */
async function emailCodeSignIn(world: ReturnType<typeof observed>) {
  const { config, mail } = world.auth;
  const sent = await requestEmailOtp(config, { email: EMAIL, ip: null });
  if (!sent.ok) throw new Error(sent.code);
  const code = /\b(\d{6})\b/.exec(mail.at(-1)?.text ?? "")?.[1];
  if (code === undefined) throw new Error("no code in the mail");
  return verifyEmailOtp(config, { email: EMAIL, code, ip: null, userAgent: null });
}

describe("schema version 20 (plan 16a)", () => {
  it("version: is schema version 20 or later", () => {
    // Plan 14b moves the version to 21: test/schema-v21.test.ts pins it.
    expect(SCHEMA_VERSION).toBeGreaterThanOrEqual(20);
  });

  it("shape: client is the last field of the session, a nullable string with no index", () => {
    expect(Object.entries(schema.session.fields).at(-1)).toEqual([
      "client",
      { type: "string", nullable: true },
    ]);
    // The keys of the session do not change, and MySQL stores the label as TEXT.
    expect(schema.session.unique).toEqual([["tokenHash"]]);
    expect(schema.session.indexes).toEqual([["userId"], ["activeOrganizationId"]]);
    expect(MYSQL_STRINGS["session.client"]).toBeUndefined();
  });

  it("default null: an email code sign-in on memory writes a session with client null", async () => {
    const world = observed();
    const r = await emailCodeSignIn(world);
    expect(r.ok).toBe(true);
    const rows = await world.storage.findMany("session", []);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toHaveProperty("client", null);
  });

  it("hook refused: a session.beforeCreate answer of client is hook_failed with no session row", async () => {
    const world = observed({ session: { beforeCreate: () => ({ client: "x" }) as never } });
    expect(await emailCodeSignIn(world)).toMatchObject({ ok: false, code: "hook_failed" });
    const refused = (await world.events()).filter((e) => e.name === "session.patch_refused");
    expect(refused).toHaveLength(1);
    expect(refused[0]).toMatchObject({ what: "field", field: "client" });
    expect(await world.storage.findMany("session", [])).toEqual([]);
  });

  it("plumbing: prepareSession carries the label of the flow past the hook, and writes nothing", async () => {
    // Task 7 passes the label at the handoff redeem. This case reads the prepared input only, so
    // it stores no session with a label.
    const world = observed({ session: { beforeCreate: () => ({ ip: "203.0.113.9" }) } });
    const user = await world.auth.seedUser(EMAIL);
    const open = { user, ip: null, userAgent: null, via: "handoff" as const };
    const labeled = await prepareSession(world.auth.config, { ...open, client: "desktop" });
    expect(labeled.input).toMatchObject({ client: "desktop", ip: "203.0.113.9" });
    // No label from the flow gives no label: createSession then writes null.
    expect((await prepareSession(world.auth.config, open)).input).not.toHaveProperty("client");
    expect(await world.storage.findMany("session", [])).toEqual([]);
  });
});

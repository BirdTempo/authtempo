import { env, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import {
  isSandboxId,
  isUsableKey,
  networkKey,
  newSandboxId,
  visitorKey,
} from "../src/visitor-key.js";
import worker from "../src/worker.js";
import { TEST_HASH_KEY } from "./hash-key.js";
import { call, type Jar, lastLink, mailbox, ORIGIN, SANDBOX_COOKIE, sandboxId } from "./helpers.js";
import { keyOf, unknownId } from "./visitors.js";

const OTHER_KEY = "a second key, as after a change of the secret";

/** Every row of every table of one object, as text. */
function dump(stub: DurableObjectStub): Promise<string> {
  return runInDurableObject(stub, (_instance, state) => {
    const sql = state.storage.sql;
    const tables = sql
      .exec<{ name: string }>(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE '\\_cf%' ESCAPE '\\'",
      )
      .toArray();
    return JSON.stringify(
      tables.map(({ name }) => [name, sql.exec(`SELECT * FROM "${name}"`).toArray()]),
    );
  });
}

function gate() {
  return env.GATE.get(env.GATE.idFromName("gate"));
}

describe("the visitor key", () => {
  it("is 32 hex characters, the same for one IP, and another for another IP or secret", async () => {
    const key = await visitorKey(TEST_HASH_KEY, "203.0.113.70");
    expect(key).toMatch(/^[0-9a-f]{32}$/);
    expect(await visitorKey(TEST_HASH_KEY, "203.0.113.70")).toBe(key);
    expect(await visitorKey(TEST_HASH_KEY, "203.0.113.71")).not.toBe(key);
    expect(await visitorKey(OTHER_KEY, "203.0.113.70")).not.toBe(key);
  });

  it("is HMAC-SHA256 of the use and the IP, cut to 16 bytes", async () => {
    // From openssl: printf 'ip:203.0.113.70' | openssl dgst -sha256 -hmac "$TEST_HASH_KEY".
    expect(await visitorKey(TEST_HASH_KEY, "203.0.113.70")).toBe(
      "49ef9a0a818b97dec2b1dd4a8ffba48f",
    );
  });

  it("is one key for each address of an IPv6 /64", async () => {
    const key = await visitorKey(TEST_HASH_KEY, "2001:db8:1:2::1");
    expect(await visitorKey(TEST_HASH_KEY, "2001:db8:1:2:ffff::9")).toBe(key);
    expect(await visitorKey(TEST_HASH_KEY, "2001:db8:1:3::1")).not.toBe(key);
  });
});

describe("the network key", () => {
  it("is one key for each /64 of an IPv6 /48, and null for IPv4", async () => {
    const key = await networkKey(TEST_HASH_KEY, "2001:db8:1:2::1");
    expect(key).toMatch(/^[0-9a-f]{32}$/);
    expect(await networkKey(TEST_HASH_KEY, "2001:db8:1:ffff::9")).toBe(key);
    expect(await networkKey(TEST_HASH_KEY, "2001:db8:2:2::1")).not.toBe(key);
    expect(await visitorKey(TEST_HASH_KEY, "2001:db8:1:2::1")).not.toBe(key);
    expect(await networkKey(TEST_HASH_KEY, "203.0.113.70")).toBeNull();
    expect(await networkKey(TEST_HASH_KEY, "::ffff:203.0.113.70")).toBeNull();
  });
});

describe("no IP in a store", () => {
  it("keeps the key and no IP in the gate, the sandbox, and the mail", async () => {
    const ip = "203.0.113.72";
    // Cloudflare or a proxy can fill each of these with the IP of the visitor.
    const headers = {
      "cf-connecting-ip": ip,
      "cf-connecting-ipv6": "2001:db8:77::1",
      "cf-pseudo-ipv4": ip,
      "true-client-ip": ip,
      "x-forwarded-for": ip,
      "x-real-ip": ip,
    };
    const jar: Jar = { cookies: new Map() };
    expect((await call(jar, "GET", "/", undefined, headers)).status).toBe(303);
    const email = "pat@example.com";
    // Two sign-ins, so core also writes what it writes for a known user.
    for (let i = 0; i < 2; i++) {
      await call(jar, "POST", "/auth/magic-link/request", { email }, headers);
      const token = (await lastLink(jar, email)).searchParams.get("token") ?? "";
      const form = new URLSearchParams({ token });
      const done = await call(jar, "POST", "/auth/magic-link/verify", form, headers);
      expect(done.status).toBeLessThan(400);
    }
    const key = await keyOf(ip);
    const sandbox = await dump(env.SANDBOX.get(env.SANDBOX.idFromName(sandboxId(jar))));
    const store = await dump(gate());
    // The key is in both stores, so the dump reads the rows that would hold an IP.
    expect(sandbox).toContain(`"ip":"${key}"`);
    expect(store).toContain(`"visitor":"${key}"`);
    for (const text of [sandbox, store, JSON.stringify(await mailbox(jar))]) {
      expect(text).not.toContain(ip);
      expect(text).not.toContain("2001:db8:77");
    }
  });
});

describe("the request that a sandbox gets", () => {
  it("holds the visitor key and none of the headers with an IP", async () => {
    // Core reads one header today. This holds the rule for a later reader too.
    let got: Request | null = null;
    const stub = {
      exists: async () => true,
      handle: async (request: Request) => {
        got = request;
        return new Response(null, { status: 204 });
      },
    };
    const ip = "203.0.113.75";
    const res = await worker.fetch(
      new Request(`${ORIGIN}/`, {
        headers: {
          cookie: `${SANDBOX_COOKIE}=${await unknownId()}`,
          accept: "text/html",
          "cf-connecting-ip": ip,
          "cf-connecting-ipv6": "2001:db8:77::1",
          "cf-pseudo-ipv4": ip,
          "true-client-ip": ip,
          "x-forwarded-for": ip,
          "x-real-ip": ip,
          "x-demo-client-ip": ip,
        },
      }) as Parameters<typeof worker.fetch>[0],
      { ...env, SANDBOX: { idFromName: () => null, get: () => stub } } as unknown as Cloudflare.Env,
    );
    expect(res.status).toBe(204);
    const names = [...((got as Request | null)?.headers ?? new Headers())];
    expect(Object.fromEntries(names)).toEqual({
      cookie: expect.any(String),
      accept: "text/html",
      "x-demo-client-ip": await keyOf(ip),
    });
  });
});

describe("the sandbox id", () => {
  it("passes the check of its own secret only", async () => {
    const id = await newSandboxId(TEST_HASH_KEY);
    expect(id).toMatch(/^[0-9a-f]{32}$/);
    expect(await isSandboxId(TEST_HASH_KEY, id)).toBe(true);
    expect(await isSandboxId(OTHER_KEY, id)).toBe(false);
    // One changed character fails, in the random part and in the check part.
    for (const at of [0, 15, 16, 31]) {
      const other = id[at] === "0" ? "1" : "0";
      const changed = id.slice(0, at) + other + id.slice(at + 1);
      expect({ at, ok: await isSandboxId(TEST_HASH_KEY, changed) }).toEqual({ at, ok: false });
    }
    expect(await isSandboxId(TEST_HASH_KEY, `${id}0`)).toBe(false);
    expect(await isSandboxId(TEST_HASH_KEY, "")).toBe(false);
  });

  it("makes no sandbox call for an id that the Worker did not sign", async () => {
    // The Worker runs here on its own env, with a SANDBOX that counts each call.
    const names: string[] = [];
    const counted = {
      ...env,
      SANDBOX: {
        idFromName: (name: string) => {
          names.push(name);
          return env.SANDBOX.idFromName(name);
        },
        get: (id: DurableObjectId) => env.SANDBOX.get(id),
      } as unknown as Cloudflare.Env["SANDBOX"],
    };
    const post = (id: string) =>
      worker.fetch(
        new Request(`${ORIGIN}/auth/magic-link/request`, {
          method: "POST",
          headers: { cookie: `${SANDBOX_COOKIE}=${id}`, "cf-connecting-ip": "203.0.113.73" },
        }) as Parameters<typeof worker.fetch>[0],
        counted,
      );
    expect((await post("0123456789abcdef0123456789abcdef")).status).toBe(409);
    expect(names).toEqual([]);
    const signed = await unknownId();
    expect((await post(signed)).status).toBe(409);
    expect(names).toEqual([signed]);
  });
});

describe("a Worker with no usable secret", () => {
  it("takes a secret of 32 characters or more only", () => {
    expect(isUsableKey("k".repeat(32))).toBe(true);
    for (const bad of ["k".repeat(31), "", undefined]) expect(isUsableKey(bad)).toBe(false);
  });

  it("answers 503 and makes no gate call", async () => {
    let calls = 0;
    const spy = {
      idFromName: () => {
        calls += 1;
        throw new Error("no call is right here");
      },
    };
    for (const key of [undefined, "short"]) {
      const res = await worker.fetch(
        new Request(`${ORIGIN}/`, {
          headers: { "cf-connecting-ip": "203.0.113.74" },
        }) as Parameters<typeof worker.fetch>[0],
        { ...env, DEMO_HASH_KEY: key, GATE: spy, SANDBOX: spy } as unknown as Cloudflare.Env,
      );
      expect(res.status).toBe(503);
      expect(await res.json()).toEqual({ error: "not_configured" });
      expect(res.headers.get("set-cookie")).toBeNull();
    }
    expect(calls).toBe(0);
  });
});

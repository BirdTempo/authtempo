import { beforeAll, describe, expect, it } from "vitest";
import type { JwtMintConfig } from "../src/config.js";
import { createAuth } from "../src/create-auth.js";
import { verifyLocal } from "../src/engine/jwt.js";
import { createSession } from "../src/engine/sessions.js";
import type { AuthEvent } from "../src/observe/port.js";
import {
  decodeJws,
  JWK_PRIVATE_MEMBERS,
  type JwsAlg,
  RETIRED_KEY_MS,
} from "../src/primitives/jwk.js";
import type { JwkRow } from "../src/schema.js";
import type { StorageAdapter } from "../src/storage/port.js";
import { APP_ORIGIN, BASE_URL, get, makeAuth, recordCredential } from "./helpers.js";
import { requireMlDsa } from "./support/ml-dsa.js";

/** A read of the key set never retires a key. Only a signature, a rotation, or a key that does not open does. */

const SECRET = "0123456789abcdef0123456789abcdef";

/** Steps that a test puts between two storage calls on the `jwk` model. Each one runs when it is set. */
interface Between {
  afterRead?: (() => Promise<unknown>) | undefined;
  /** After a key left the slot: the gap before the new key. */
  afterRetire?: () => Promise<unknown>;
  beforeCreate?: () => Promise<unknown>;
}

function withSteps(storage: StorageAdapter, between: Between): StorageAdapter {
  return new Proxy(storage, {
    get(target, key, receiver) {
      const value = Reflect.get(target, key, receiver);
      const isRead = key === "findOne" || key === "findMany";
      if (key !== "create" && key !== "update" && !isRead) return value;
      return async (model: string, ...args: unknown[]) => {
        if (model === "jwk" && key === "create") await between.beforeCreate?.();
        const answer = await (value as (...a: unknown[]) => Promise<unknown>).call(
          target,
          model,
          ...args,
        );
        if (model === "jwk" && isRead) await between.afterRead?.();
        if (model === "jwk" && key === "update" && (args[1] as Partial<JwkRow>).slot === null)
          await between.afterRetire?.();
        return answer;
      };
    },
  });
}

/** One database and clock, with one signed-in user. Each `app` is one version of the app on it. */
async function world() {
  const between: Between = {};
  const base = makeAuth();
  const storage = withSteps(base.storage, between);
  const user = await base.seedUser("ada@example.com");
  const { token, session } = await createSession(base.config, {
    userId: user.id,
    ip: null,
    userAgent: null,
    proved: true,
  });
  recordCredential(token);
  const events: AuthEvent[] = [];

  function app(alg: JwsAlg, more: JwtMintConfig = {}) {
    const auth = createAuth({
      baseURL: BASE_URL,
      secret: SECRET,
      trustedOrigins: [APP_ORIGIN],
      storage,
      mail: { send: async () => {} },
      clock: base.clock,
      limiter: base.config.limiter,
      jwtMint: { alg, ...more },
      observe: { sink: { write: (b) => void events.push(...b) } },
    });
    const { jwt } = auth.api;
    if (!jwt) throw new Error("jwtMint is off");
    return {
      auth,
      jwt,
      /** The token of `GET /token`. */
      async mint() {
        const res = await auth.handle(
          get("/auth/token", { cookie: `__Host-tempo_session=${token}` }),
        );
        expect(res.status).toBe(200);
        return ((await res.json()) as { token: string }).token;
      },
      /** The `kid` and `alg` of each key of `GET /jwks`, in order. */
      async read() {
        const res = await auth.handle(get("/auth/jwks"));
        expect(res.status).toBe(200);
        const { keys } = (await res.json()) as { keys: { kid: string; alg: string }[] };
        return keys.map((k) => [k.kid, k.alg]);
      },
      /** The `kid` and `why` of each `jwt.key_retire` event of the world. */
      async retires() {
        await auth.observe.flush();
        return events.filter((e) => e.name === "jwt.key_retire").map((e) => [e.kid, e.why]);
      },
    };
  }
  const rows = () => base.storage.findMany("jwk", []);
  return { ...base, between, user, session, app, rows };
}

const kidOf = (token: string) => decodeJws(token)?.header.kid ?? "";

/** The public half of a key of an alg that this core does not know. */
const NEWER_JWK = { kty: "AKP", alg: "ML-DSA-65", pub: "AAAA", kid: "newer", use: "sig" };

/**
 * The two writes of a newer core that signs with an alg this core does not
 * know: the old key retires, and the new key takes the slot. `more` adds
 * members to its public half.
 */
async function newerCoreSigns(
  w: Awaited<ReturnType<typeof world>>,
  more: Record<string, unknown> = {},
) {
  const now = w.clock.now();
  await w.storage.update("jwk", [{ field: "slot", op: "eq", value: "signing" }], {
    slot: null,
    retiredAt: now,
    updatedAt: now,
  });
  await w.storage.create("jwk", {
    id: "newer",
    publicJwk: { ...NEWER_JWK, ...more },
    privateKey: "sealed",
    slot: "signing",
    retiredAt: null,
    createdAt: now,
    updatedAt: now,
    secretVersion: 1,
  });
}

beforeAll(requireMlDsa);

describe("a read of the key set", () => {
  const changes: [from: JwsAlg, to: JwsAlg][] = [
    ["EdDSA", "ES256"],
    ["EdDSA", "ML-DSA-44"],
    ["ML-DSA-44", "EdDSA"],
  ];
  it.each(changes)(
    "keeps the %s key after a change to %s, until the first signature",
    async (from, to) => {
      const w = await world();
      const old = await w.app(from).mint();
      const before = await w.rows();

      const next = w.app(to);
      for (let hour = 0; hour < 48; hour++) {
        w.clock.advance(3_600_000);
        expect(await next.read()).toEqual([[kidOf(old), from]]);
      }
      expect(await w.rows()).toEqual(before);
      expect(await next.retires()).toEqual([]);

      const signedAt = w.clock.now();
      // The session lives 30 days, so the cookie of the world still mints.
      const fresh = await next.mint();
      expect(decodeJws(fresh)?.header.alg).toBe(to);
      expect(await next.retires()).toEqual([[kidOf(old), "alg"]]);
      expect((await w.rows()).find((r) => r.id === kidOf(old))).toMatchObject({
        slot: null,
        retiredAt: signedAt,
      });
      const both = [
        [kidOf(fresh), to],
        [kidOf(old), from],
      ];
      expect(await next.read()).toEqual(both);

      // The 24 hours start at the signature. The `exp` of the old token is past, so this reads its signature alone.
      w.clock.advance(RETIRED_KEY_MS - 1);
      expect(await verifyLocal(w.config, old)).not.toBeNull();
      expect(await next.read()).toEqual(both);
      w.clock.advance(1);
      expect(await verifyLocal(w.config, old)).toBeNull();
      expect(await next.read()).toEqual([[kidOf(fresh), to]]);
    },
  );

  it("keeps the key of a live token listed while two versions with two algs serve 110 reads each", async () => {
    const w = await world();
    const a = w.app("EdDSA");
    const b = w.app("ES256");
    const live = await a.mint();
    const before = await w.rows();
    for (let i = 0; i < 110; i++) {
      for (const version of [a, b]) {
        // The route and `api.jwt.jwks` in turn.
        const kids =
          i % 2 === 0
            ? (await version.read()).map(([kid]) => kid)
            : (await version.jwt.jwks()).keys.map((k) => k.kid);
        expect(kids).toEqual([kidOf(live)]);
      }
    }
    expect(await w.rows()).toEqual(before);
    expect(await a.retires()).toEqual([]);
    expect(await b.retires()).toEqual([]);
    for (const version of [a, b]) expect((await version.jwt.verify(live))?.sub).toBe(w.user.id);
  });

  it("makes the first key on an empty table, with its own alg, and the first signature uses it", async () => {
    const w = await world();
    expect(await w.rows()).toEqual([]);
    const a = w.app("ES256");
    const [[kid, alg] = []] = await a.read();
    expect(alg).toBe("ES256");
    expect((await w.rows()).map((r) => [r.id, r.slot])).toEqual([[kid, "signing"]]);
    expect(kidOf(await a.mint())).toBe(kid);
    expect(await w.rows()).toHaveLength(1);
    expect(await a.retires()).toEqual([]);
  });

  it("leaves one key, in both sets, when two versions with two algs read an empty table at once", async () => {
    const w = await world();
    const a = w.app("EdDSA");
    const b = w.app("ES256");
    const [first, second] = await Promise.all([a.read(), b.read()]);
    const rows = await w.rows();
    expect(rows).toHaveLength(1);
    expect(first).toEqual([[rows[0]?.id, rows[0]?.publicJwk.alg]]);
    expect(second).toEqual(first);
    expect(await a.retires()).toEqual([]);
    expect(await b.retires()).toEqual([]);
  });

  it("changes nothing of a signature: two versions with two algs still retire the key of each other", async () => {
    const w = await world();
    const a = w.app("EdDSA");
    const b = w.app("ES256");
    const tokens: string[] = [];
    for (const version of [a, b, a]) {
      w.clock.advance(1000);
      tokens.push(await version.mint());
      await a.read();
      await b.read();
    }
    const [one = "", two = "", three = ""] = tokens.map(kidOf);
    expect(new Set([one, two, three]).size).toBe(3);
    expect(await b.read()).toEqual([
      [three, "EdDSA"],
      [two, "ES256"],
      [one, "EdDSA"],
    ]);
    await b.auth.observe.flush();
    expect(await a.retires()).toEqual([
      [one, "alg"],
      [two, "alg"],
    ]);
  });

  it("makes no key in the gap of a change of key: 110 signatures and 10 rotations, with a read in each gap", async () => {
    const w = await world();
    const a = w.app("EdDSA");
    const b = w.app("ES256");
    const first = kidOf(await b.mint());
    const inGap: unknown[] = [];
    w.between.afterRetire = async () => inGap.push(await b.read());

    const kids = new Set<string>();
    for (let i = 0; i < 110; i++) {
      const r = await a.jwt.mint({ userId: w.user.id, sessionId: w.session.id });
      if (!r.ok) throw new Error(r.code);
      kids.add(kidOf(r.value.token));
    }
    // One change of key, so one gap. The read in it lists the key that just retired.
    expect(kids.size).toBe(1);
    expect(inGap).toEqual([[[first, "ES256"]]]);
    expect(await a.retires()).toEqual([[first, "alg"]]);
    expect(await w.rows()).toHaveLength(2);

    for (let i = 0; i < 10; i++) {
      w.clock.advance(1000);
      const { kid } = await a.jwt.rotate();
      expect((await a.read())[0]).toEqual([kid, "EdDSA"]);
    }
    expect(inGap).toHaveLength(11);
    expect((await a.retires()).map(([, why]) => why)).toEqual(["alg", ...Array(10).fill("rotate")]);
    expect(await w.rows()).toHaveLength(12);
  });

  it("makes a key again when the slot is empty and the last key retired 24 hours ago", async () => {
    const w = await world();
    const a = w.app("EdDSA");
    const old = kidOf(await a.mint());
    // A signature that ends between its two writes, such as at a stop of the process, leaves this state.
    const now = w.clock.now();
    await w.storage.update("jwk", [{ field: "id", op: "eq", value: old }], {
      slot: null,
      retiredAt: now,
      updatedAt: now,
    });
    w.clock.advance(RETIRED_KEY_MS - 1);
    expect(await a.read()).toEqual([[old, "EdDSA"]]);
    expect(await w.rows()).toHaveLength(1);
    w.clock.advance(1);
    const [[kid, alg] = []] = await a.read();
    expect(alg).toBe("EdDSA");
    expect(kid).not.toBe(old);
    expect(kidOf(await a.mint())).toBe(kid);
  });

  it("signs on an empty table while two first reads of another version make their keys", async () => {
    const w = await world();
    const a = w.app("EdDSA");
    const b = w.app("ES256");
    // Both reads saw the empty table, and each one waits just before its create.
    const go: (() => void)[] = [];
    let ready = () => {};
    const both = new Promise<void>((resolve) => {
      ready = resolve;
    });
    w.between.beforeCreate = () =>
      new Promise<void>((resolve) => {
        go.push(resolve);
        if (go.length === 2) ready();
      });
    // The reads can be ready in another order than they started. So a step waits for the end of
    // either one: the other one still waits, and cannot end.
    const running = new Set<Promise<unknown>>();
    for (let i = 0; i < 2; i++) {
      const read: Promise<unknown> = b.read().finally(() => running.delete(read));
      running.add(read);
    }
    await both;

    // The worst order. Each time the signature saw the empty slot, one of them takes it first.
    let step = 0;
    w.between.beforeCreate = async () => {
      if (step === 2) return;
      go[step++]?.();
      await Promise.race(running);
    };
    expect(decodeJws(await a.mint())?.header.alg).toBe("EdDSA");
    expect(step).toBe(2);
    expect(running.size).toBe(0);
    expect((await w.rows()).map((r) => r.publicJwk.alg).sort()).toEqual([
      "ES256",
      "ES256",
      "EdDSA",
    ]);
  });

  it("lists a key once when a rotation comes between the two reads of the list", async () => {
    const w = await world();
    const a = w.app("EdDSA");
    const old = kidOf(await a.mint());
    let rotated: { kid: string } | undefined;
    w.between.afterRead = async () => {
      w.between.afterRead = undefined;
      rotated = await a.jwt.rotate();
    };
    expect(await a.read()).toEqual([[old, "EdDSA"]]);
    if (!rotated) throw new Error("no rotation came between the reads");
    expect(await a.read()).toEqual([
      [rotated.kid, "EdDSA"],
      [old, "EdDSA"],
    ]);
  });

  it("lists the old key, and makes none, when a rotation retires it between the two reads of the list", async () => {
    const w = await world();
    const a = w.app("EdDSA");
    const b = w.app("ES256");
    const old = kidOf(await a.mint());
    // The rotation starts after the first of the two reads, and stops in its gap until the list is done.
    let leaveGap = () => {};
    const gapEnds = new Promise<void>((resolve) => {
      leaveGap = resolve;
    });
    let rotation: Promise<{ kid: string }> | undefined;
    w.between.afterRead = () => {
      w.between.afterRead = undefined;
      return new Promise<void>((inGap) => {
        w.between.afterRetire = () => {
          inGap();
          return gapEnds;
        };
        rotation = a.jwt.rotate();
      });
    };
    const listed = await b.read();
    const inGap = await w.rows();
    leaveGap();
    if (!rotation) throw new Error("no rotation came between the reads");
    const { kid } = await rotation;

    expect(inGap.map((r) => [r.id, r.slot])).toEqual([[old, null]]);
    expect(listed).toEqual([[old, "EdDSA"]]);
    expect(await b.read()).toEqual([
      [kid, "EdDSA"],
      [old, "EdDSA"],
    ]);
    expect((await w.rows()).map((r) => r.publicJwk.alg)).toEqual(["EdDSA", "EdDSA"]);
    expect(await a.retires()).toEqual([[old, "rotate"]]);
  });

  it.each(JWK_PRIVATE_MEMBERS)("never lists a key with the private member %s", async (member) => {
    const w = await world();
    const a = w.app("EdDSA");
    const old = await a.mint();
    // No version of core stores this row. The check guards the public answer if one ever does.
    await newerCoreSigns(w, { [member]: "AAAA" });
    const before = await w.rows();
    expect(await a.read()).toEqual([[kidOf(old), "EdDSA"]]);
    expect(await w.rows()).toEqual(before);
    expect(await a.retires()).toEqual([]);
    // The same key, retired.
    const next = await a.mint();
    expect(await a.retires()).toEqual([["newer", "alg"]]);
    expect(await a.read()).toEqual([
      [kidOf(next), "EdDSA"],
      [kidOf(old), "EdDSA"],
    ]);
  });

  it("lists a signing key of an unknown alg first, as it is stored, and changes nothing", async () => {
    const w = await world();
    const a = w.app("EdDSA");
    const old = await a.mint();
    await newerCoreSigns(w);
    const before = await w.rows();
    expect(await a.read()).toEqual([
      ["newer", "ML-DSA-65"],
      [kidOf(old), "EdDSA"],
    ]);
    expect((await a.jwt.jwks()).keys[0]).toEqual(NEWER_JWK);
    expect((await a.jwt.verify(old))?.sub).toBe(w.user.id);

    // Past 24 hours no retired key is left.
    w.clock.advance(RETIRED_KEY_MS);
    expect(await a.read()).toEqual([["newer", "ML-DSA-65"]]);
    expect(await w.rows()).toEqual(before);
    expect(await a.retires()).toEqual([]);

    // A signature of this version still retires the unknown key, as before.
    const next = await a.mint();
    expect(await a.retires()).toEqual([["newer", "alg"]]);
    expect(await a.read()).toEqual([
      [kidOf(next), "EdDSA"],
      ["newer", "ML-DSA-65"],
    ]);
  });
});

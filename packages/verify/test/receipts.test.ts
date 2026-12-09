import type { AgentReceiptJson } from "@authtempo/core";
import { RECEIPT_HEAD_TYP, receiptRowsHash } from "@authtempo/core/credentials";
import { describe, expect, it } from "vitest";
import { createVerifier } from "../src/index.js";
import { accessToken, ISSUER, MCP, makeServer, ownKey, signedIn } from "./harness.js";

/**
 * `Verifier.checkReceiptHead` (plan 14b Task 10, contract section 7, ruling
 * C17). A head is a compact JWS of core's key with `typ`
 * `agent-receipts+jwt` and the claims `iss`, `iat`, `gid`, `seq`, `first`,
 * and `rows`. The check reads the key set of the verifier, as the check of
 * an access token does, and then holds the page against the claims.
 */

const G = "ag_01JX0000000000000000000000";
const H = "ag_01JX0000000000000000000001";
const IAT = 1_798_000_000;

/** One receipt of grant `grantId` with the number `seq`. */
function receipt(grantId: string, seq: number): AgentReceiptJson {
  return {
    id: `ar_01JX${String(seq).padStart(22, "0")}`,
    grantId,
    seq,
    rootId: grantId,
    clientId: "cl_agent",
    actors: ["sorter"],
    tool: "save",
    effect: "write",
    source: "trusted",
    units: 1,
    detailsHash: null,
    summary: `save ${seq}`,
    decision: "allow",
    reason: null,
    approvalId: null,
    createdAt: new Date(IAT * 1000 + seq).toISOString(),
  };
}

/** The receipts with the numbers `from` to `to`. */
const page = (from: number, to: number, grantId = G): AgentReceiptJson[] =>
  Array.from({ length: to - from + 1 }, (_, i) => receipt(grantId, from + i));

type Key = Awaited<ReturnType<typeof ownKey>>;

/** A head over `rows`, as core signs it, with `claims` and `header` over the defaults. */
async function headOf(
  key: Key,
  rows: readonly AgentReceiptJson[],
  claims: Record<string, unknown> = {},
  header: Record<string, unknown> = {},
): Promise<string> {
  return key.sign(
    { typ: RECEIPT_HEAD_TYP, ...header },
    {
      iss: ISSUER,
      iat: IAT,
      gid: G,
      first: rows[0]?.seq ?? 1,
      seq: rows.at(-1)?.seq ?? 1,
      rows: await receiptRowsHash(rows),
      ...claims,
    },
  );
}

/** A verifier whose key set holds `key` only. */
const verifierOf = (key: Key) =>
  createVerifier({ issuer: ISSUER, resources: [MCP], accept: ["oauth"], fetch: key.fetch });

describe("Verifier.checkReceiptHead (plan 14b Task 10)", () => {
  it("head ok: a page of 100 rows under a head of the verifier's key", async () => {
    const key = await ownKey();
    const rows = page(1, 100);
    expect(RECEIPT_HEAD_TYP).toBe("agent-receipts+jwt");
    expect(
      await verifierOf(key).checkReceiptHead({ head: await headOf(key, rows), receipts: rows }),
    ).toEqual({ ok: true, grantId: G, first: 1, last: 100 });
    // A later page: the numbers 101 to 150.
    const next = page(101, 150);
    expect(
      await verifierOf(key).checkReceiptHead({ head: await headOf(key, next), receipts: next }),
    ).toEqual({ ok: true, grantId: G, first: 101, last: 150 });
  });

  it("forged: a head of another key with the same kid answers signature", async () => {
    const key = await ownKey();
    const other = await ownKey();
    const rows = page(1, 100);
    expect(
      await verifierOf(key).checkReceiptHead({ head: await headOf(other, rows), receipts: rows }),
    ).toEqual({ ok: false, reason: "signature" });
  });

  it("the algorithm rule: alg none, another alg, an unknown kid, and text that is no JWS answer signature", async () => {
    const key = await ownKey();
    const rows = page(1, 3);
    const v = verifierOf(key);
    const heads = [
      await headOf(key, rows, {}, { alg: "none" }),
      await headOf(key, rows, {}, { alg: "HS256" }),
      await headOf(key, rows, {}, { alg: "ES256" }),
      await headOf(key, rows, {}, { kid: "own-2" }),
      `${(await headOf(key, rows)).split(".").slice(0, 2).join(".")}.`,
      "x",
      "",
    ];
    for (const head of heads)
      expect({ head, r: await v.checkReceiptHead({ head, receipts: rows }) }).toEqual({
        head,
        r: { ok: false, reason: "signature" },
      });
  });

  it("wrong typ: a valid access token as the head answers claims", async () => {
    const server = makeServer();
    const s = await signedIn(server);
    const token = await accessToken(server, s.cookie);
    const v = createVerifier({
      issuer: ISSUER,
      resources: [MCP],
      accept: ["oauth"],
      fetch: server.fetch,
      clock: server.clock,
    });
    // The token is valid for the verifier: only its typ refuses it as a head.
    const caller = await v.verifyRequest(
      new Request(MCP, { headers: { authorization: `Bearer ${token}` } }),
    );
    expect(caller.ok && caller.value?.kind).toBe("oauth");
    expect(await v.checkReceiptHead({ head: token, receipts: page(1, 2) })).toEqual({
      ok: false,
      reason: "claims",
    });
    // Each claim of a head, signed with another typ or with none.
    const key = await ownKey();
    const rows = page(1, 2);
    for (const typ of ["at+jwt", "JWT", "Agent-Receipts+JWT", null])
      expect({
        typ,
        r: await verifierOf(key).checkReceiptHead({
          head: await headOf(key, rows, {}, { typ }),
          receipts: rows,
        }),
      }).toEqual({ typ, r: { ok: false, reason: "claims" } });
  });

  it("iss and the claim forms: another issuer or a claim of a wrong form answers claims", async () => {
    const key = await ownKey();
    const rows = page(1, 3);
    const v = verifierOf(key);
    const wrong: Record<string, unknown>[] = [
      { iss: "https://other.example.com/auth" },
      { iss: `${ISSUER}/` },
      { iss: undefined },
      { iat: "1798000000" },
      { iat: undefined },
      { gid: 7 },
      { gid: undefined },
      { first: "1" },
      { first: 1.5 },
      { seq: "3" },
      { seq: undefined },
      { rows: undefined },
      { rows: 7 },
    ];
    for (const claims of wrong)
      expect({
        claims,
        r: await v.checkReceiptHead({ head: await headOf(key, rows, claims), receipts: rows }),
      }).toEqual({ claims, r: { ok: false, reason: "claims" } });
  });

  it("changed row: one summary changed in the page answers rows", async () => {
    const key = await ownKey();
    const rows = page(1, 100);
    const head = await headOf(key, rows);
    const changed = rows.map((r) => (r.seq === 42 ? { ...r, summary: "save 43" } : r));
    expect(await verifierOf(key).checkReceiptHead({ head, receipts: changed })).toEqual({
      ok: false,
      reason: "rows",
    });
  });

  it("row keys: an extra key answers rows, and another key order does not matter", async () => {
    const key = await ownKey();
    const rows = page(1, 5);
    const head = await headOf(key, rows);
    const v = verifierOf(key);
    const extra = rows.map((r) => (r.seq === 3 ? { ...r, extra: "x" } : r));
    expect(await v.checkReceiptHead({ head, receipts: extra as AgentReceiptJson[] })).toEqual({
      ok: false,
      reason: "rows",
    });
    const reversed = rows.map(
      (r) => Object.fromEntries(Object.entries(r).reverse()) as unknown as AgentReceiptJson,
    );
    expect(await v.checkReceiptHead({ head, receipts: reversed })).toEqual({
      ok: true,
      grantId: G,
      first: 1,
      last: 5,
    });
  });

  it("gap: a page with seq 1, 2, 4 and a head over it answers gap", async () => {
    const key = await ownKey();
    const rows = [receipt(G, 1), receipt(G, 2), receipt(G, 4)];
    const head = await headOf(key, rows);
    expect(await verifierOf(key).checkReceiptHead({ head, receipts: rows })).toEqual({
      ok: false,
      reason: "gap",
    });
    // A page out of order, and a repeated number, under a head over each.
    for (const odd of [
      [receipt(G, 1), receipt(G, 3), receipt(G, 2), receipt(G, 4)],
      [receipt(G, 1), receipt(G, 2), receipt(G, 2), receipt(G, 3)],
    ])
      expect(
        await verifierOf(key).checkReceiptHead({ head: await headOf(key, odd), receipts: odd }),
      ).toEqual({ ok: false, reason: "gap" });
  });

  it("rows before gap (final review 1, finding 1): a row removed from a signed page answers rows; a page that core signed with a hole answers gap", async () => {
    const key = await ownKey();
    const v = verifierOf(key);
    // The head covers rows 1 to 5; the page in transit lost row 3.
    const rows = page(1, 5);
    const head = await headOf(key, rows);
    const removed = rows.filter((r) => r.seq !== 3);
    expect(await v.checkReceiptHead({ head, receipts: removed })).toEqual({
      ok: false,
      reason: "rows",
    });
    // Core signs a page as it reads it: a number with no row (a failed insert on D1) is a hole in
    // the rows that the head covers. The rows hold, so the answer is gap: authentic, not whole.
    const holed = [receipt(G, 4), receipt(G, 6)];
    expect(await v.checkReceiptHead({ head: await headOf(key, holed), receipts: holed })).toEqual({
      ok: false,
      reason: "gap",
    });
  });

  it("other grant: a row of grant H under a head of G answers claims", async () => {
    const key = await ownKey();
    const rows = page(1, 5).map((r) => (r.seq === 3 ? { ...r, grantId: H } : r));
    // The head covers the rows as they are, so only the grant rule refuses them.
    const head = await headOf(key, rows);
    expect(await verifierOf(key).checkReceiptHead({ head, receipts: rows })).toEqual({
      ok: false,
      reason: "claims",
    });
  });

  it("replay: the head of page 1 with the rows of page 2 answers claims", async () => {
    const key = await ownKey();
    const head = await headOf(key, page(1, 100));
    expect(await verifierOf(key).checkReceiptHead({ head, receipts: page(101, 200) })).toEqual({
      ok: false,
      reason: "claims",
    });
    // The rows of page 2 under a head with the right first number and the last of page 1.
    const shifted = await headOf(key, page(1, 100), { first: 101 });
    expect(
      await verifierOf(key).checkReceiptHead({ head: shifted, receipts: page(101, 200) }),
    ).toEqual({ ok: false, reason: "claims" });
    // A part of page 1 under its head: the first row gone, or the last row gone.
    for (const part of [page(2, 100), page(1, 99)])
      expect(await verifierOf(key).checkReceiptHead({ head, receipts: part })).toEqual({
        ok: false,
        reason: "claims",
      });
  });

  it("empty: [] with any head answers claims (ruling C17)", async () => {
    const key = await ownKey();
    const v = verifierOf(key);
    for (const head of [
      await headOf(key, page(1, 3)),
      await headOf(key, [], { first: 1, seq: 0 }),
      await headOf(key, page(1, 3), {}, { alg: "none" }),
      "x",
    ])
      expect(await v.checkReceiptHead({ head, receipts: [] })).toEqual({
        ok: false,
        reason: "claims",
      });
  });

  it("a key set that does not answer: the check rejects, and gives no verdict", async () => {
    const key = await ownKey();
    const rows = page(1, 3);
    const head = await headOf(key, rows);
    const v = createVerifier({
      issuer: ISSUER,
      resources: [MCP],
      accept: ["oauth"],
      fetch: (async () => {
        throw new TypeError("fetch failed");
      }) as typeof fetch,
    });
    await expect(v.checkReceiptHead({ head, receipts: rows })).rejects.toThrow(/key set/);
  });
});

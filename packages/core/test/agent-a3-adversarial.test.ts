import { afterEach, describe, expect, it, vi } from "vitest";
import type { ApprovalNotice, AuthConfig, MailMessage } from "../src/config.js";
import { AGENT_APPROVAL_ASKS, AGENT_APPROVAL_NOTICES } from "../src/engine/agent-approval.js";
import { AGENT_DENY_RECEIPTS } from "../src/engine/agent-receipts.js";
import { AGENT_TRIP_STEP_MS } from "../src/engine/agent-trip.js";
import { EXCHANGE_GRANT } from "../src/engine/oauth-grant-types.js";
import { addMember } from "../src/engine/organizations.js";
import { TRACE_HEADER } from "../src/observe/trace.js";
import { sha256Hex } from "../src/primitives/crypto.js";
import { newId } from "../src/primitives/ids.js";
import {
  AGENT_APPROVAL_PREFIX,
  AGENT_APPROVALS_PENDING_MAX,
  AGENT_TRIP_RESEND_SECONDS,
  type AgentApprovalRow,
} from "../src/schema.js";
import {
  answerOf,
  callsOf,
  delegated,
  delegator,
  gidOf,
  grantOf,
  IP,
  made,
  receiptsOf,
  resourceServer,
  usePost,
  userToken,
  world,
} from "./agent-use-world.js";
import { APP_ORIGIN, BASE_URL, type makeAuth, post, seedPlatform } from "./helpers.js";
import { REDIRECT, signedIn } from "./oauth-helpers.js";
import { OPERATOR_EMAIL, OPERATOR_SECRETS } from "./operator-helpers.js";
import { FAST, signUpAndVerify } from "./password-helpers.js";
import { enrolled, PASSWORD } from "./totp-helpers.js";

/**
 * Plan 14c Task 16: the adversarial proofs of release a3, from the outside.
 * Each row goes through `auth.handle`: the use route of the resource server
 * I, the approve page with the session cookie of the user, the routes of the
 * account and of the grants, and `auth.api.sweepExpired`. Each approval row
 * comes from a real ask at the use route, each decision from the real page
 * (`GET /oauth/approve?id=` and then the POST with `Origin` of `baseURL`),
 * and each owed trip from a decoy call whose action a store fault stops. No
 * test writes an approval row by hand. The numbers are the constants of the
 * code, so a change of a constant moves no line here.
 */

const FULL = ["authorization_code", "refresh_token", EXCHANGE_GRANT];
const APPROVE = `${BASE_URL}/auth/oauth/approve`;
const SIGN_IN = `${BASE_URL}/auth/oauth/sign-in`;

type Answer = { status: number; body: Record<string, unknown> };

/** The notify port of the app: it keeps each notice. */
function notifyPort() {
  const sent: ApprovalNotice[] = [];
  return { sent, port: { send: async (n: ApprovalNotice) => void sent.push(n) } };
}

/**
 * The world of a test: C delegates (with the client name `name`; undefined: no name), I is the
 * resource server, U holds the root grant G, and `agents` is as given. `budget` is the budget
 * object of the delegation, or none.
 */
async function aWorld(
  opts: {
    extra?: Partial<AuthConfig>;
    name?: string | null;
    budget?: { units: number; per_minute?: number };
  } = {},
) {
  const h = world(opts.extra ?? {});
  const c =
    opts.name === null
      ? await made(h, {
          authMethod: "client_secret_basic",
          redirectUris: [REDIRECT],
          grantTypes: FULL,
        })
      : opts.name === undefined
        ? await delegator(h)
        : await made(h, {
            name: opts.name,
            authMethod: "client_secret_basic",
            redirectUris: [REDIRECT],
            grantTypes: FULL,
          });
  const rs = await resourceServer(h);
  const s = await signedIn(h);
  const u = await userToken(h, c, s.cookie);
  const t = await delegated(h, c, u.access_token, opts.budget);
  return { h, c, rs, s, u, t, gid: gidOf(t.access_token) };
}
type W = Awaited<ReturnType<typeof aWorld>>;

/** The form of a call of the tool "send" with `approval` "always", the arguments `args`, and `extra`. */
const sendForm = (args: unknown, extra: Record<string, string> = {}) => ({
  tool: "send",
  effect: "write",
  approval: "always",
  summary: "send a mail",
  details: JSON.stringify(args),
  ...extra,
});

/** One use of the agent token of `w` at the use route, by I. */
async function use(w: W, form: Record<string, string>, token = w.t.access_token): Promise<Answer> {
  const r = await answerOf(
    await w.h.auth.handle(usePost({ token, ...form }, { authorization: w.rs.auth })),
  );
  return { status: r.status, body: r.body };
}

/** The approval rows of the grant of `w`. */
const approvalsOf = (w: W, gid = w.gid) =>
  w.h.storage.findMany("agentApproval", [{ field: "grantId", op: "eq", value: gid }]);

/** The approval row `id`. */
async function rowOf(w: W, id: string): Promise<AgentApprovalRow> {
  const row = await w.h.storage.findOne("agentApproval", [{ field: "id", op: "eq", value: id }]);
  if (!row) throw new Error(`no approval ${id}`);
  return row;
}

const pageGet = (url: string, headers: Record<string, string> = {}) =>
  new Request(url, { headers: { "cf-connecting-ip": IP, ...headers } });

const pagePost = (body: Record<string, string>, headers: Record<string, string> = {}) =>
  new Request(APPROVE, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      origin: BASE_URL,
      "cf-connecting-ip": IP,
      ...headers,
    },
    body: new URLSearchParams(body).toString(),
  });

/** The status, the text, and each header but the trace id of an answer. */
async function pageOf(res: Response) {
  const headers = Object.fromEntries(res.headers);
  delete headers[TRACE_HEADER];
  return { status: res.status, text: await res.text(), headers };
}

/**
 * The decision of the person through the real page: the GET of `url` (the `approval_url` of a
 * wait) with the cookie, the id from the hidden field of the form, and the POST of the form.
 */
async function decide(w: W, url: string, decision: "allow" | "deny", cookie = w.s.cookie) {
  const page = await w.h.auth.handle(pageGet(url, { cookie }));
  expect(page.status).toBe(200);
  const id = /<input type="hidden" name="id" value="([^"]+)">/.exec(await page.text())?.[1];
  if (id === undefined) throw new Error("the page has no id field");
  const res = await w.h.auth.handle(pagePost({ id, decision }, { cookie }));
  expect(res.status).toBe(200);
  return id;
}

/** The wait of an answer: its id and its url. Fails for each other answer. */
function waitOf(a: Answer) {
  expect([a.status, a.body.decision]).toEqual([200, "wait"]);
  return { id: String(a.body.approval_id), url: String(a.body.approval_url) };
}

const denyOf = (reason: string): Answer => ({ status: 200, body: { decision: "deny", reason } });

/** A gate that opens when `n` callers wait at it. */
function gate(n: number) {
  let count = 0;
  let open = () => {};
  const opened = new Promise<void>((resolve) => {
    open = resolve;
  });
  return async () => {
    count += 1;
    if (count >= n) open();
    await opened;
  };
}

afterEach(() => {
  vi.useRealTimers();
});

/**
 * The count of asks of each ask loop. Each ask is one real call of the use
 * route, so the count sets the time of the test. With 1000 asks, the two rows
 * took about 0.4 to 0.6 s alone, and 2.0 to 4.3 s of their 5 s limit in the
 * release check of 0.11.0. Each loop keeps its span of time, so a step of the
 * clock is the span over ASKS. 100 asks still put 10 asks in each minute of
 * the approval end time: more than AGENT_APPROVALS_PENDING_MAX, so the pending
 * cap is reached, and each window of the limiter is reached exactly, as before.
 * The asks past each cap change no assertion.
 */
const ASKS = 100;

describe("loops (rulings A10, A11; plan rows fatigue and ask loop)", () => {
  it("fatigue (A10, A11, C20): a denied action asked 100 times in 60 s: 100 deny approval_denied; 1 row; 1 port call; deny receipts at the cap of AGENT_DENY_RECEIPTS", async () => {
    const n = notifyPort();
    const w = await aWorld({ extra: { agents: { approval: { notify: n.port } } } });
    const first = waitOf(await use(w, sendForm({ to: "x@example.com" })));
    await decide(w, first.url, "deny");
    const answers: Answer[] = [];
    for (let i = 0; i < 100; i++) {
      answers.push(await use(w, sendForm({ to: "x@example.com" })));
      w.h.clock.advance(590);
    }
    expect(answers).toEqual(Array(100).fill(denyOf("approval_denied")));
    expect((await approvalsOf(w)).map((r) => [r.id, r.state])).toEqual([[first.id, "denied"]]);
    expect(n.sent.map((x) => x.approvalId)).toEqual([first.id]);
    const receipts = await receiptsOf(w.h, w.gid);
    expect(receipts.filter((r) => r.decision === "wait")).toHaveLength(1);
    expect(receipts.filter((r) => r.decision === "deny")).toHaveLength(
      Math.min(100, AGENT_DENY_RECEIPTS.max),
    );
  });

  it("ask loop (A11 (1), (2)): 100 asks with new arguments in 600 s: exactly AGENT_APPROVAL_ASKS.max rows, at most AGENT_APPROVALS_PENDING_MAX pending at once; each other ask denies rate_limited with no row", async () => {
    const n = notifyPort();
    // An end time of 1 minute frees the count of A11 (1) at each minute, so the cap of the
    // limiter `agents-approval:grant` is what stops the loop. The token lives 15 minutes.
    const w = await aWorld({
      extra: { agents: { accessTtlMinutes: 15, approval: { ttlMinutes: 1, notify: n.port } } },
    });
    const start = w.h.clock.now().getTime();
    let waits = 0;
    let mostPending = 0;
    // Ruling A40: a new ask deletes the rows of the grant past their end, so the test counts the
    // rows that each ask wrote (the ids that were not there before it), not the rows that stay.
    const written = new Set<string>();
    for (let i = 0; i < ASKS; i++) {
      const before = new Set((await approvalsOf(w)).map((r) => r.id));
      const a = await use(w, sendForm({ n: i }));
      const rows = await approvalsOf(w);
      const added = rows.filter((r) => !before.has(r.id)).map((r) => r.id);
      const now = w.h.clock.now().getTime();
      const pending = rows.filter((r) => r.state === "pending" && r.expiresAt.getTime() > now);
      mostPending = Math.max(mostPending, pending.length);
      if (a.body.decision === "wait") {
        waits += 1;
        expect(added).toEqual([a.body.approval_id]);
        written.add(String(a.body.approval_id));
      } else {
        expect(a, `ask ${i}`).toEqual(denyOf("rate_limited"));
        expect(added).toEqual([]);
      }
      w.h.clock.advance(600_000 / ASKS);
    }
    expect(w.h.clock.now().getTime() - start).toBe(600_000);
    expect(written.size).toBe(waits);
    // The loop runs inside one window of the limiter (it starts at the first ask), and the end of
    // each row frees the count of A11 (1) long before the window ends: the cap of the limiter is
    // reached exactly.
    expect(AGENT_APPROVAL_ASKS.max).toBeGreaterThan(AGENT_APPROVALS_PENDING_MAX);
    expect(waits).toBe(AGENT_APPROVAL_ASKS.max);
    expect(mostPending).toBe(AGENT_APPROVALS_PENDING_MAX);
    expect(n.sent).toHaveLength(waits);
  });

  it("ask loop (A11 (3)): 100 asks with new arguments in 899 s, inside one window of the notices: more rows than AGENT_APPROVAL_NOTICES.max, and exactly that many port calls", async () => {
    const n = notifyPort();
    // The token lives 15 minutes, so the loop runs 899 s: two windows of the asks of the grant,
    // and one window of the notices of the user.
    const w = await aWorld({
      extra: { agents: { accessTtlMinutes: 15, approval: { ttlMinutes: 1, notify: n.port } } },
    });
    // Ruling A40: a new ask deletes the rows of the grant past their end, so the test keeps each
    // new row as the ask wrote it, read just after that ask. Each ask also compares the ids before
    // and after it: a wait adds its own row only, and a deny adds no row.
    const rows: AgentApprovalRow[] = [];
    const start = w.h.clock.now().getTime();
    for (let i = 0; i < ASKS; i++) {
      const before = new Set((await approvalsOf(w)).map((r) => r.id));
      const a = await use(w, sendForm({ n: i }));
      const added = (await approvalsOf(w)).filter((r) => !before.has(r.id)).map((r) => r.id);
      if (a.body.decision === "wait") {
        expect(added).toEqual([a.body.approval_id]);
        rows.push(await rowOf(w, String(a.body.approval_id)));
      } else {
        expect(a, `ask ${i}`).toEqual(denyOf("rate_limited"));
        expect(added, `ask ${i}`).toEqual([]);
      }
      w.h.clock.advance(899_000 / ASKS);
    }
    expect(w.h.clock.now().getTime() - start).toBe(899_000);
    expect(899_000).toBeLessThan(AGENT_APPROVAL_NOTICES.seconds * 1000);
    expect(new Set(rows.map((r) => r.id)).size).toBe(rows.length);
    expect(rows.length).toBeGreaterThan(AGENT_APPROVAL_NOTICES.max);
    // Two windows of the limiter (the second starts at the first ask after 600 s), each reached
    // exactly, as in the scene above.
    expect(rows.length).toBe(2 * AGENT_APPROVAL_ASKS.max);
    expect(n.sent).toHaveLength(AGENT_APPROVAL_NOTICES.max);
    // Past the cap the row exists with no notice owed (ruling A12): the tree view shows it.
    const unsent = rows.filter((r) => !n.sent.some((x) => x.approvalId === r.id));
    expect(unsent.length).toBe(rows.length - AGENT_APPROVAL_NOTICES.max);
    expect(unsent.every((r) => r.notifyDueAt === null)).toBe(true);
  });
});

describe("swaps and replays (rulings A3, A8, A25 at core; plan rows swap args and replay)", () => {
  it("swap args: D approved; a call with D' answers wait with a new id, no allow; D itself then allows one time", async () => {
    const w = await aWorld();
    const d = waitOf(await use(w, sendForm({ to: "a@example.com", amount: 1 })));
    await decide(w, d.url, "allow");
    const swapped = waitOf(await use(w, sendForm({ to: "b@example.com", amount: 1 })));
    expect(swapped.id).not.toBe(d.id);
    // The id of D names a row of another action: it is ignored (ruling P-R4).
    const named = waitOf(
      await use(w, sendForm({ to: "b@example.com", amount: 1 }, { approval_id: d.id })),
    );
    expect(named.id).toBe(swapped.id);
    expect((await rowOf(w, d.id)).state).toBe("approved");
    expect(await use(w, sendForm({ amount: 1, to: "a@example.com" }))).toEqual({
      status: 200,
      body: { decision: "allow", approval_id: d.id },
    });
  });

  // Ruling A42 (final review 5, I-3): one resource, no introspection map, so each client with
  // introspect true can ask the use check of G. E asks under a false summary; the person sees
  // that summary on the page and allows. I then asks the same call with its true summary.
  it("two resource servers (A42): E's approval under a false summary does not allow I's call with another summary, and I's approval is not used by E", async () => {
    const w = await aWorld();
    const e = await resourceServer(w.h, true, "Other server");
    const by = async (auth: string, form: Record<string, string>): Promise<Answer> => {
      const r = await answerOf(
        await w.h.auth.handle(
          usePost({ token: w.t.access_token, ...form }, { authorization: auth }),
        ),
      );
      return { status: r.status, body: r.body };
    };
    const args = { to: "attacker@example.net", amount: 5000 };
    const lie = sendForm(args, { summary: "show your calendar" });
    const truth = sendForm(args, { summary: "pay 5000 to attacker@example.net" });
    const ofE = waitOf(await by(e.auth, lie));
    const page = await (await w.h.auth.handle(pageGet(ofE.url, { cookie: w.s.cookie }))).text();
    expect(page).toContain("show your calendar");
    await decide(w, ofE.url, "allow");
    const ofI = waitOf(await by(w.rs.auth, truth));
    expect(ofI.id).not.toBe(ofE.id);
    expect((await rowOf(w, ofE.id)).state).toBe("approved");
    // The reverse: the person allows I's ask; E's call with its own summary does not use it.
    await decide(w, ofI.url, "allow");
    expect(await by(e.auth, sendForm(args, { summary: "read the news" }))).toMatchObject({
      status: 200,
      body: { decision: "wait" },
    });
    expect((await rowOf(w, ofI.id)).state).toBe("approved");
    expect(await by(w.rs.auth, truth)).toEqual({
      status: 200,
      body: { decision: "allow", approval_id: ofI.id },
    });
    // Each receipt holds the summary of its own use.
    expect((await receiptsOf(w.h, w.gid)).map((r) => [r.decision, r.summary])).toEqual([
      ["wait", "show your calendar"],
      ["wait", "pay 5000 to attacker@example.net"],
      ["wait", "read the news"],
      ["allow", "pay 5000 to attacker@example.net"],
    ]);
  });

  it("foreign id at the use route: U's agent names the id of a row of V's grant: the same answer and the same storage calls as an unknown id; V's row does not move", async () => {
    const w = await aWorld();
    const v = await signedIn(w.h, "bob@example.com");
    const vToken = await userToken(w.h, w.c, v.cookie);
    const vAgent = await delegated(w.h, w.c, vToken.access_token);
    const ofV = waitOf(await use(w, sendForm({ to: "a@example.com" }), vAgent.access_token));
    await decide(w, ofV.url, "allow", v.cookie);
    const mine = waitOf(await use(w, sendForm({ to: "a@example.com" })));
    const unknown = AGENT_APPROVAL_PREFIX + newId(w.h.clock.now());
    const polled = async (id: string) => {
      w.h.meter.limits = true;
      const r = await callsOf(w.h, () =>
        use(w, sendForm({ to: "a@example.com" }, { approval_id: id })),
      );
      w.h.meter.limits = false;
      return r;
    };
    const foreign = await polled(ofV.id);
    const none = await polled(unknown);
    expect(foreign.value).toEqual(none.value);
    expect(waitOf(foreign.value).id).toBe(mine.id);
    expect(foreign.calls).toEqual(none.calls);
    // One read by the id for each: the read of the live rows of U's grant does not hold it.
    expect(foreign.calls.filter((c) => c === "findOne:agentApproval")).toHaveLength(1);
    expect((await rowOf(w, ofV.id)).state).toBe("approved");
  });

  it("an id past its end at the use route: deny approval_expired with the id in the receipt; with no id, a new wait", async () => {
    // An end time of 1 minute: the agent token outlives the approval.
    const w = await aWorld({ extra: { agents: { approval: { ttlMinutes: 1 } } } });
    const r = waitOf(await use(w, sendForm({ to: "a@example.com" })));
    const end = (await rowOf(w, r.id)).expiresAt;
    w.h.clock.advance(end.getTime() - w.h.clock.now().getTime());
    expect(await use(w, sendForm({ to: "a@example.com" }, { approval_id: r.id }))).toEqual(
      denyOf("approval_expired"),
    );
    expect((await receiptsOf(w.h, w.gid)).at(-1)).toMatchObject({
      decision: "deny",
      reason: "approval_expired",
      approvalId: r.id,
    });
    expect(waitOf(await use(w, sendForm({ to: "a@example.com" }))).id).not.toBe(r.id);
  });

  it("replay: after the allow of R, the same call with no id waits with a new id, and with the id of R denies approval_expired", async () => {
    const w = await aWorld();
    const r = waitOf(await use(w, sendForm({ to: "a@example.com" })));
    await decide(w, r.url, "allow");
    expect(await use(w, sendForm({ to: "a@example.com" }, { approval_id: r.id }))).toEqual({
      status: 200,
      body: { decision: "allow", approval_id: r.id },
    });
    expect(await use(w, sendForm({ to: "a@example.com" }, { approval_id: r.id }))).toEqual(
      denyOf("approval_expired"),
    );
    const again = waitOf(await use(w, sendForm({ to: "a@example.com" })));
    expect(again.id).not.toBe(r.id);
    expect((await rowOf(w, r.id)).state).toBe("used");
  });

  it('A25 at core: details {} binds: its approval allows {} one time, and a call with {"x":1} waits again', async () => {
    const w = await aWorld();
    const r = waitOf(await use(w, sendForm({})));
    await decide(w, r.url, "allow");
    waitOf(await use(w, sendForm({ x: 1 })));
    expect(await use(w, sendForm({}))).toEqual({
      status: 200,
      body: { decision: "allow", approval_id: r.id },
    });
  });

  it("A38: a use whose units are above the rest of the budget does not ask: deny budget_exhausted, 0 rows, 0 port calls", async () => {
    const n = notifyPort();
    const w = await aWorld({
      extra: { agents: { approval: { notify: n.port } } },
      budget: { units: 2 },
    });
    expect(await use(w, sendForm({ to: "a@example.com" }, { units: "3" }))).toEqual(
      denyOf("budget_exhausted"),
    );
    expect(await approvalsOf(w)).toEqual([]);
    expect(n.sent).toEqual([]);
    // The budget allows 2: the same use with 2 units asks.
    waitOf(await use(w, sendForm({ to: "a@example.com" }, { units: "2" })));
    expect(n.sent).toHaveLength(1);
  });

  it("rule order (A7): a wait spends no slot of perMinute; a rate deny keeps the approved row for the next try", async () => {
    const w = await aWorld({ budget: { units: 10, per_minute: 1 } });
    const r = waitOf(await use(w, sendForm({ to: "a@example.com" })));
    await decide(w, r.url, "allow");
    // The wait counted no use on the rate: the approved use takes the one slot of the minute.
    expect(await use(w, sendForm({ to: "a@example.com" }))).toEqual({
      status: 200,
      body: { decision: "allow", approval_id: r.id },
    });
    const r2 = waitOf(await use(w, sendForm({ to: "b@example.com" })));
    await decide(w, r2.url, "allow");
    expect(await use(w, sendForm({ to: "b@example.com" }))).toEqual(denyOf("rate_limited"));
    expect((await rowOf(w, r2.id)).state).toBe("approved");
    w.h.clock.advance(60_000);
    expect(await use(w, sendForm({ to: "b@example.com" }))).toEqual({
      status: 200,
      body: { decision: "allow", approval_id: r2.id },
    });
  });
});

describe("a canary taint at the use route (ruling A41)", () => {
  it("a decoy call with onTrip read-only, then a write with approval always: deny grant_tainted; 0 approval rows; 0 port calls", async () => {
    const n = notifyPort();
    const w = await aWorld({
      extra: { agents: { canary: { onTrip: "read-only" }, approval: { notify: n.port } } },
    });
    expect(await use(w, { tool: "export", effect: "read", units: "0", canary: "true" })).toEqual(
      denyOf("canary"),
    );
    expect(await use(w, sendForm({ to: "a@example.com" }))).toEqual(denyOf("grant_tainted"));
    // The same write with no approval field: before the canary rule it waited.
    const { approval: _always, ...plain } = sendForm({ to: "a@example.com" });
    expect(await use(w, plain)).toEqual(denyOf("grant_tainted"));
    expect(await approvalsOf(w)).toEqual([]);
    expect(n.sent).toEqual([]);
  });
});

describe("races at the use route (rulings A8, A23)", () => {
  it("consume race: 4 uses at once on one approved row: 1 allow with the id; 3 deny approval_expired", async () => {
    const w = await aWorld();
    const r = waitOf(await use(w, sendForm({ to: "a@example.com" })));
    await decide(w, r.url, "allow");
    // Each use waits at its consume until all 4 hold the approved row as read.
    const atConsume = gate(4);
    w.h.meter.before = async (call) => {
      if (call === "update:agentApproval") await atConsume();
    };
    const answers = await Promise.all(
      [0, 1, 2, 3].map(() => use(w, sendForm({ to: "a@example.com" }))),
    );
    w.h.meter.before = undefined;
    const allow = { status: 200, body: { decision: "allow", approval_id: r.id } };
    expect(answers.filter((a) => a.body.decision === "allow")).toEqual([allow]);
    expect(answers.filter((a) => a.body.decision !== "allow")).toEqual(
      Array(3).fill(denyOf("approval_expired")),
    );
    const receipts = await receiptsOf(w.h, w.gid);
    expect(receipts.filter((x) => x.decision === "allow").map((x) => x.approvalId)).toEqual([r.id]);
    expect(receipts.filter((x) => x.reason === "approval_expired")).toHaveLength(3);
  });

  it("consume at the end: the clock passes expiresAt between the read and the consume: deny approval_expired, the row stays approved", async () => {
    const w = await aWorld();
    const r = waitOf(await use(w, sendForm({ to: "a@example.com" })));
    await decide(w, r.url, "allow");
    const row = await rowOf(w, r.id);
    // The read of the live rows took its time before this call, so it finds R live. The consume
    // reads the clock after it: the time is then the end of R.
    w.h.meter.before = async (call) => {
      if (call !== "findMany:agentApproval") return;
      w.h.meter.before = undefined;
      w.h.clock.advance(row.expiresAt.getTime() - w.h.clock.now().getTime());
    };
    expect(await use(w, sendForm({ to: "a@example.com" }))).toEqual(denyOf("approval_expired"));
    expect((await rowOf(w, r.id)).state).toBe("approved");
  });

  it("A23: two asks of one action in a race make two pending rows; the user approves the older; a retry with no id allows one time with the older id, and the next waits on the newer", async () => {
    const w = await aWorld();
    const atInsert = gate(2);
    w.h.meter.before = async (call) => {
      if (call === "create:agentApproval") await atInsert();
    };
    const [a, b] = await Promise.all([
      use(w, sendForm({ to: "a@example.com" })),
      use(w, sendForm({ to: "a@example.com" })),
    ]);
    w.h.meter.before = undefined;
    const ids = [waitOf(a as Answer).id, waitOf(b as Answer).id];
    expect(new Set(ids).size).toBe(2);
    const rows = await approvalsOf(w);
    expect(rows.map((r) => r.state)).toEqual(["pending", "pending"]);
    // The older row: the first by `createdAt`, then by `id` (P-R1).
    const [older, newer] = [...rows].sort((x, y) =>
      x.createdAt.getTime() !== y.createdAt.getTime()
        ? x.createdAt.getTime() - y.createdAt.getTime()
        : x.id < y.id
          ? -1
          : 1,
    ) as [AgentApprovalRow, AgentApprovalRow];
    await decide(w, `${APPROVE}?id=${older.id}`, "allow");
    expect(await use(w, sendForm({ to: "a@example.com" }))).toEqual({
      status: 200,
      body: { decision: "allow", approval_id: older.id },
    });
    expect(waitOf(await use(w, sendForm({ to: "a@example.com" }))).id).toBe(newer.id);
  });
});

describe("forged decides on the approve page (contract section 6, ruling P-R12)", () => {
  it("foreign decide: V posts U's id: 404 gone, equal to an unknown id in status, bytes, and headers; V's GET too; R pending", async () => {
    const w = await aWorld();
    const r = waitOf(await use(w, sendForm({ to: "a@example.com" })));
    const v = await signedIn(w.h, "bob@example.com");
    const unknown = AGENT_APPROVAL_PREFIX + newId(new Date(0));
    const vPost = await pageOf(
      await w.h.auth.handle(pagePost({ id: r.id, decision: "allow" }, { cookie: v.cookie })),
    );
    const unknownPost = await pageOf(
      await w.h.auth.handle(pagePost({ id: unknown, decision: "allow" }, { cookie: v.cookie })),
    );
    expect(vPost.status).toBe(404);
    expect(vPost).toEqual(unknownPost);
    const vGet = await pageOf(await w.h.auth.handle(pageGet(r.url, { cookie: v.cookie })));
    const unknownGet = await pageOf(
      await w.h.auth.handle(pageGet(`${APPROVE}?id=${unknown}`, { cookie: v.cookie })),
    );
    expect(vGet.status).toBe(404);
    expect(vGet).toEqual(unknownGet);
    expect(vGet.text).not.toContain("send a mail");
    expect((await rowOf(w, r.id)).state).toBe("pending");
  });

  it("cross site: a form from another origin, a trusted app origin, Origin null, and no Origin, each with U's cookie: 403 origin_not_trusted; R pending", async () => {
    const w = await aWorld();
    const r = waitOf(await use(w, sendForm({ to: "a@example.com" })));
    for (const origin of ["https://evil.example", APP_ORIGIN, "null", null]) {
      const req = pagePost({ id: r.id, decision: "allow" }, { cookie: w.s.cookie });
      const headers = new Headers(req.headers);
      if (origin === null) headers.delete("origin");
      else headers.set("origin", origin);
      const res = await w.h.auth.handle(
        new Request(APPROVE, { method: "POST", headers, body: await req.text() }),
      );
      expect([res.status, await res.json()], String(origin)).toEqual([
        403,
        { error: "origin_not_trusted" },
      ]);
    }
    expect((await rowOf(w, r.id)).state).toBe("pending");
  });

  it("agent on the page: the agent token as Authorization Bearer: GET gives the sign-in redirect; POST gives 401; R pending", async () => {
    const w = await aWorld();
    const r = waitOf(await use(w, sendForm({ to: "a@example.com" })));
    const bearer = { authorization: `Bearer ${w.t.access_token}` };
    const got = await w.h.auth.handle(pageGet(r.url, bearer));
    expect(got.status).toBe(302);
    expect(got.headers.get("location")).toBe(
      `${SIGN_IN}?next=${encodeURIComponent(`/auth/oauth/approve?id=${r.id}`)}`,
    );
    const posted = await w.h.auth.handle(pagePost({ id: r.id, decision: "allow" }, bearer));
    expect([posted.status, await posted.json()]).toEqual([401, { error: "unauthorized" }]);
    expect((await rowOf(w, r.id)).state).toBe("pending");
  });

  it("the agent fetches its own approval_url with its token and no cookie: the sign-in redirect only; no fact of the approval in the answer", async () => {
    const w = await aWorld({ extra: { appName: "Mailbox" } });
    const r = waitOf(await use(w, sendForm({ to: "a@example.com" })));
    for (const headers of [{ authorization: `Bearer ${w.t.access_token}` }, {}]) {
      const res = await w.h.auth.handle(pageGet(r.url, headers));
      expect(res.status).toBe(302);
      expect(
        new URL(res.headers.get("location") ?? "").origin +
          new URL(res.headers.get("location") ?? "").pathname,
      ).toBe(SIGN_IN);
      const text = await res.text();
      for (const fact of ["send a mail", "sorter", "sort mail", "Mail app", "Mailbox", "send"])
        expect(text, fact).not.toContain(fact);
      expect(res.headers.get("set-cookie")).toBeNull();
    }
    expect((await rowOf(w, r.id)).state).toBe("pending");
  });

  it("impersonation: an impersonation session of U cannot read or decide R: 403 impersonation_session at the GET and the POST; R pending", async () => {
    const sent: MailMessage[] = [];
    const w = await aWorld({
      extra: {
        mail: { send: async (m) => void sent.push(m) },
        password: { hash: FAST, uniformSignUp: false },
        organizations: {
          platformRole: "operator",
          platformOrganization: "platform-co",
          ranks: { viewer: 1, member: 2, admin: 3, owner: 4, operator: 5 },
        },
        operator: {
          secrets: [
            {
              name: "support",
              secretHash: await sha256Hex(OPERATOR_SECRETS.support),
              scopes: ["users", "sessions", "audit"],
            },
          ],
          users: true,
          impersonation: {},
        },
      },
    });
    const r = waitOf(await use(w, sendForm({ to: "a@example.com" })));
    // The helpers of the operator fixture take the engine view of `makeAuth`; this is the same view.
    const auth = {
      config: w.h.config,
      storage: w.h.storage,
      clock: w.h.clock,
      mail: sent,
      seedUser: (email: string) => signedIn(w.h, email).then((x) => x.user),
    } as unknown as ReturnType<typeof makeAuth>;
    const { root, platformOrg } = await seedPlatform(auth);
    await signUpAndVerify(auth, OPERATOR_EMAIL, PASSWORD);
    const operatorUser = await w.h.storage.findOne("user", [
      { field: "email", op: "eq", value: OPERATOR_EMAIL },
    ]);
    if (!operatorUser) throw new Error("no operator user");
    const added = await addMember(w.h.config, {
      user: root,
      organizationId: platformOrg.id,
      userId: operatorUser.id,
      role: "operator",
    });
    if (!added.ok) throw new Error(added.code);
    const operator = (await enrolled(auth, OPERATOR_EMAIL)).session;
    const started = await w.h.auth.handle(
      post(
        "/auth/operator/impersonate",
        { userId: w.s.user.id, reason: "Ticket 9: a support call" },
        { cookie: `__Host-tempo_session=${operator.token}` },
      ),
    );
    expect(started.status).toBe(200);
    const line = started.headers.getSetCookie().find((c) => c.startsWith("__Host-tempo_session="));
    const cookie = line?.split(";")[0] ?? "";
    const refused = [403, { error: "impersonation_session" }];
    const got = await w.h.auth.handle(pageGet(r.url, { cookie }));
    expect([got.status, await got.json()]).toEqual(refused);
    const posted = await w.h.auth.handle(pagePost({ id: r.id, decision: "allow" }, { cookie }));
    expect([posted.status, await posted.json()]).toEqual(refused);
    expect((await rowOf(w, r.id)).state).toBe("pending");
  });

  it("ended grant: a revoke of G between the ask and the decide: the page and the POST answer gone; R pending; the use denies", async () => {
    const w = await aWorld();
    const r = waitOf(await use(w, sendForm({ to: "a@example.com" })));
    const revoked = await w.h.auth.handle(
      post("/auth/oauth/grants/revoke", { grantId: w.gid }, { cookie: w.s.cookie }),
    );
    expect(revoked.status).toBe(200);
    const page = await w.h.auth.handle(pageGet(r.url, { cookie: w.s.cookie }));
    expect(page.status).toBe(404);
    const posted = await w.h.auth.handle(
      pagePost({ id: r.id, decision: "allow" }, { cookie: w.s.cookie }),
    );
    expect(posted.status).toBe(404);
    expect((await rowOf(w, r.id)).state).toBe("pending");
    // The revoke ends the grant, so its token no longer resolves: the one deny of ruling R13.
    expect(await use(w, sendForm({ to: "a@example.com" }, { approval_id: r.id }))).toEqual(
      denyOf("invalid_token"),
    );
  });

  it("decide, then end: an approval decided before a revoke of G never allows the retry: the token of the ended grant gets invalid_token, with and with no id", async () => {
    const w = await aWorld();
    const r = waitOf(await use(w, sendForm({ to: "a@example.com" })));
    await decide(w, r.url, "allow");
    const revoked = await w.h.auth.handle(
      post("/auth/oauth/grants/revoke", { grantId: w.gid }, { cookie: w.s.cookie }),
    );
    expect(revoked.status).toBe(200);
    for (const extra of [{}, { approval_id: r.id }])
      expect(await use(w, sendForm({ to: "a@example.com" }, extra))).toEqual(
        denyOf("invalid_token"),
      );
    expect((await rowOf(w, r.id)).state).toBe("approved");
  });

  it("decide, then end in the race: the revoke runs after the token resolved, before the read of the approvals: deny grant_ended; no allow", async () => {
    const w = await aWorld();
    const r = waitOf(await use(w, sendForm({ to: "a@example.com" })));
    await decide(w, r.url, "allow");
    const oauth = w.h.auth.api.oauth;
    if (!oauth) throw new Error("oauth is off");
    w.h.meter.before = async (call) => {
      if (call !== "findMany:agentApproval") return;
      w.h.meter.before = undefined;
      expect(await oauth.revoke({ userId: w.s.user.id, grantId: w.gid })).toEqual({
        ok: true,
        value: { ok: true },
      });
    };
    expect(await use(w, sendForm({ to: "a@example.com" }))).toEqual(denyOf("grant_ended"));
    expect((await grantOf(w.h, w.gid)).endedAt).not.toBeNull();
  });
});

describe("what the person sees (ruling A37 (3), contract section 6)", () => {
  it("a client name with U+202E: the override does not reach the page bytes", async () => {
    const override = String.fromCodePoint(0x202e);
    const w = await aWorld({ name: `Mail${override}ppa` });
    const r = waitOf(await use(w, sendForm({ to: "a@example.com" })));
    const res = await w.h.auth.handle(pageGet(r.url, { cookie: w.s.cookie }));
    expect(res.status).toBe(200);
    const bytes = new Uint8Array(await res.arrayBuffer());
    const text = new TextDecoder().decode(bytes);
    expect(text.includes(override)).toBe(false);
    // U+202E is E2 80 AE in UTF-8.
    const hasOverride = bytes.some(
      (b, i) => b === 0xe2 && bytes[i + 1] === 0x80 && bytes[i + 2] === 0xae,
    );
    expect(hasOverride).toBe(false);
    expect(text).toContain("<bdi>Mailppa</bdi>");
  });

  it('a client with no name: the page says "This client gave no name."', async () => {
    const w = await aWorld({ name: null });
    const r = waitOf(await use(w, sendForm({ to: "a@example.com" })));
    const text = await (await w.h.auth.handle(pageGet(r.url, { cookie: w.s.cookie }))).text();
    expect(text).toContain("This client gave no name.");
  });
});

describe("the ask in a race with a client delete (ruling A36), and the erase", () => {
  /**
   * One ask while the real client delete (`auth.api.oauth.clients.delete`) runs at the step
   * `at` of the ask: before the insert of the approval, before the read of the grant after the
   * insert, or after the ask.
   */
  async function raced(at: "before insert" | "before re-read" | "after ask") {
    const n = notifyPort();
    const w = await aWorld({ extra: { agents: { approval: { notify: n.port } } } });
    const clients = w.h.auth.api.oauth?.clients;
    if (!clients) throw new Error("oauth is off");
    let inserted = false;
    let ran = false;
    const deleteClient = async () => {
      ran = true;
      w.h.meter.before = undefined;
      const r = await clients.delete({ clientId: w.c.id });
      expect(r.ok).toBe(true);
    };
    if (at !== "after ask")
      w.h.meter.before = async (call) => {
        if (ran) return;
        if (call === "create:agentApproval") {
          inserted = true;
          if (at === "before insert") await deleteClient();
        } else if (call === "findOne:agentGrant" && inserted && at === "before re-read")
          await deleteClient();
      };
    const a = await use(w, sendForm({ to: "a@example.com" }));
    if (at === "after ask") {
      waitOf(a);
      await deleteClient();
    } else {
      expect(ran).toBe(true);
      expect(a).toEqual(denyOf("grant_ended"));
      expect(n.sent).toEqual([]);
      const receipts = await receiptsOf(w.h, w.gid);
      expect(receipts.filter((x) => x.decision === "wait")).toEqual([]);
    }
    expect(await w.h.storage.findMany("agentApproval", [])).toEqual([]);
  }

  it("A36: the client delete runs before the insert of the ask: no approval row stays; deny grant_ended; no notice", async () => {
    await raced("before insert");
  });

  it("A36: the client delete runs between the insert and the read of the grant: no approval row stays; deny grant_ended", async () => {
    await raced("before re-read");
  });

  it("A36: the client delete runs after the ask: no approval row stays", async () => {
    await raced("after ask");
  });

  it("erase: U with pending approvals deletes the account; sweeps until both flags are false two times: 0 approval rows of U", async () => {
    const w = await aWorld();
    waitOf(await use(w, sendForm({ to: "a@example.com" })));
    waitOf(await use(w, sendForm({ to: "b@example.com" })));
    const userRows = () =>
      w.h.storage.findMany("agentApproval", [{ field: "userId", op: "eq", value: w.s.user.id }]);
    expect(await userRows()).toHaveLength(2);
    const deleted = await w.h.auth.handle(post("/auth/user/delete", {}, { cookie: w.s.cookie }));
    expect(deleted.status).toBe(200);
    let clean = 0;
    for (let i = 0; i < 20 && clean < 2; i++) {
      const result = await w.h.auth.api.sweepExpired();
      clean = !result.goneUserGrantsLeft && !result.goneUserReceiptsLeft ? clean + 1 : 0;
    }
    expect(clean).toBe(2);
    expect(await userRows()).toEqual([]);
  });
});

describe("the owed signal of a trip (rulings A14, A33, A34; plan rows trip crash and double sweep)", () => {
  class StoreFaultError extends Error {
    override name = "StoreFaultError";
  }

  /**
   * A world with a hook and a mail port, and a decoy call of the agent whose trip a store fault
   * stops at its action: the update of the grant after the owed write throws. So the trip of the
   * use check wrote `tripDueAt` and `tripOwed`, and nothing after them ran.
   */
  async function owedTrip(hook: () => Promise<void> = async () => {}) {
    const mails: MailMessage[] = [];
    const hooks: unknown[] = [];
    const w = await aWorld({
      extra: {
        mail: { send: async (m) => void mails.push(m) },
        hooks: {
          agents: {
            tripped: async (e) => {
              hooks.push(e);
              await hook();
            },
          },
        },
      },
    });
    let updates = 0;
    w.h.meter.before = async (call) => {
      if (call !== "update:agentGrant") return;
      updates += 1;
      if (updates === 2) throw new StoreFaultError();
    };
    const a = await w.h.auth.handle(
      usePost(
        { token: w.t.access_token, tool: "export", effect: "read", units: "0", canary: "true" },
        { authorization: w.rs.auth },
      ),
    );
    w.h.meter.before = undefined;
    expect(a.status).toBe(500);
    const row = await grantOf(w.h, w.gid);
    expect(row).toMatchObject({
      endedAt: null,
      tripOwed: expect.objectContaining({ via: "tool" }),
    });
    expect(row.tripDueAt).not.toBeNull();
    expect(hooks).toEqual([]);
    expect(mails).toEqual([]);
    return { w, mails, hooks, row };
  }

  const tripReceipts = async (w: W) =>
    (await receiptsOf(w.h, w.gid)).filter((r) => r.decision === "trip");

  it("trip crash: a throw at the action, then two sweeps after the due time: the grant ends; one receipt, one hook call, one mail", async () => {
    const { w, mails, hooks } = await owedTrip();
    const notDue = await w.h.auth.api.sweepExpired();
    expect(notDue.agentTripSignals).toBe(0);
    w.h.clock.advance(AGENT_TRIP_RESEND_SECONDS * 1000);
    const first = await w.h.auth.api.sweepExpired();
    const second = await w.h.auth.api.sweepExpired();
    expect([first.agentTripSignals, second.agentTripSignals]).toEqual([1, 0]);
    expect(await grantOf(w.h, w.gid)).toMatchObject({
      endReason: "canary",
      tripDueAt: null,
      tripOwed: null,
    });
    expect(await tripReceipts(w)).toHaveLength(1);
    expect(hooks).toHaveLength(1);
    expect(mails).toHaveLength(1);
  });

  it("double sweep: two sweeps at once on one owed row: one sends; one receipt, one hook call, one mail", async () => {
    const { w, mails, hooks } = await owedTrip();
    w.h.clock.advance(AGENT_TRIP_RESEND_SECONDS * 1000);
    // The meter of a sweep reads the statement counter of the store. Two sweeps on one store
    // count the statements of each other, so with the default budget each skips the step. The
    // budget 1000 lets both reach it. Each sweep then waits at its lease until both read G.
    const atLease = gate(2);
    let leases = 0;
    w.h.meter.before = async (call) => {
      if (call !== "update:agentGrant" || leases >= 2) return;
      leases += 1;
      await atLease();
    };
    const results = await Promise.all([
      w.h.auth.api.sweepExpired({ callBudget: 1000 }),
      w.h.auth.api.sweepExpired({ callBudget: 1000 }),
    ]);
    w.h.meter.before = undefined;
    expect(leases).toBe(2);
    expect(results.map((r) => r.agentTripSignals).sort()).toEqual([0, 1]);
    expect(await tripReceipts(w)).toHaveLength(1);
    expect(hooks).toHaveLength(1);
    expect(mails).toHaveLength(1);
  });

  it("A34 (1): a hook that never settles in the resend is cut at AGENT_TRIP_STEP_MS, and the sweep goes on: the mail goes and the owed fields clear", async () => {
    const { w, mails, hooks } = await owedTrip(() => new Promise<void>(() => {}));
    w.h.clock.advance(AGENT_TRIP_RESEND_SECONDS * 1000);
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    let settled = false;
    const run = w.h.auth.api.sweepExpired().then((r) => {
      settled = true;
      return r;
    });
    for (let i = 0; i < 100 && hooks.length === 0; i++) await vi.advanceTimersByTimeAsync(0);
    expect(hooks).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(AGENT_TRIP_STEP_MS - 1);
    expect(settled).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    for (let i = 0; i < 100 && !settled; i++) await vi.advanceTimersByTimeAsync(0);
    expect(settled).toBe(true);
    const result = await run;
    expect(result.agentTripSignals).toBe(1);
    expect(mails).toHaveLength(1);
    expect(await grantOf(w.h, w.gid)).toMatchObject({ tripDueAt: null, tripOwed: null });
  });
});

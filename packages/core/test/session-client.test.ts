import { describe, expect, it } from "vitest";
import type { AuthConfig, MailMessage } from "../src/config.js";
import { createAuth } from "../src/create-auth.js";
import { SESSIONS_CONTRACT } from "../src/http/contract/sessions.js";
import { SessionJson, SessionReadAnswer } from "../src/http/contract/shapes.js";
import { randomBase64Url, sha256Base64Url } from "../src/primitives/crypto.js";
import { createMemoryAdapter } from "../src/storage/memory.js";
import { APP_ORIGIN, BASE_URL, get, post, recordCredential } from "./helpers.js";

// Plan 16a Task 2 (decision D3b): the session JSON and the session list carry the client label.

const EMAIL = "ada@example.com";
const HANDOFF: NonNullable<AuthConfig["handoff"]> = {
  schemes: ["consumera://"],
  clients: { electron: ["consumera://auth"] },
};

function server() {
  const mail: MailMessage[] = [];
  const auth = createAuth({
    baseURL: BASE_URL,
    secret: "0123456789abcdef0123456789abcdef",
    trustedOrigins: [APP_ORIGIN],
    storage: createMemoryAdapter(),
    mail: {
      send: async (m) => {
        mail.push(m);
      },
    },
    handoff: HANDOFF,
  });
  return { auth, mail };
}
type Server = ReturnType<typeof server>;

interface SessionBody {
  token?: string;
  session: { id: string; client?: string | null };
}

/** A sign-in by an email code. Answers the token and the session id of the answer. */
async function emailCodeSignIn(s: Server): Promise<{ token: string; id: string }> {
  expect((await s.auth.handle(post("/auth/otp/request", { email: EMAIL }))).status).toBe(200);
  const code = /\b(\d{6})\b/.exec(s.mail.at(-1)?.text ?? "")?.[1];
  if (!code) throw new Error("no code mailed");
  const res = await s.auth.handle(post("/auth/otp/verify", { email: EMAIL, code }));
  expect(res.status).toBe(200);
  const body = (await res.json()) as SessionBody;
  if (!body.token) throw new Error("no token");
  recordCredential(body.token);
  return { token: body.token, id: body.session.id };
}

/**
 * The start with `client=electron`, the sign-in in the browser by an email
 * code, the continue, and the redeem. Answers the redeem response and the
 * browser session.
 */
async function handOff(s: Server) {
  const verifier = randomBase64Url(32);
  const challenge = await sha256Base64Url(verifier);
  const q = new URLSearchParams({ challenge, redirect: "consumera://auth", client: "electron" });
  const started = await s.auth.handle(get(`/auth/handoff/start?${q.toString()}`));
  expect(started.status).toBe(200);
  const h = /data-continue="\/auth\/handoff\/continue\?h=(hs_[A-Za-z0-9_-]+)"/.exec(
    await started.text(),
  )?.[1];
  if (!h) throw new Error("no handoff id on the page");
  const browser = await emailCodeSignIn(s);
  const cont = await s.auth.handle(
    new Request(`${BASE_URL}/auth/handoff/continue`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        origin: BASE_URL,
        cookie: `__Host-tempo_session=${browser.token}`,
      },
      body: new URLSearchParams({ h }).toString(),
    }),
  );
  expect(cont.status).toBe(302);
  const code = /[?&]code=(hc_[A-Za-z0-9_-]{43})/.exec(cont.headers.get("location") ?? "")?.[1];
  if (!code) throw new Error("no code in the location");
  const redeemed = await s.auth.handle(
    new Request(`${BASE_URL}/auth/handoff/redeem`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ code, verifier }),
    }),
  );
  return { redeemed, browser };
}

/** The redeemed handoff session: its token and its session id. */
async function handoffSession(s: Server) {
  const { redeemed, browser } = await handOff(s);
  expect(redeemed.status).toBe(200);
  const body = (await redeemed.json()) as SessionBody;
  if (!body.token) throw new Error("no token");
  recordCredential(body.token);
  return { token: body.token, id: body.session.id, body, browser };
}

const bearer = (token: string) => ({ authorization: `Bearer ${token}` });

async function readSession(s: Server, token: string) {
  const res = await s.auth.handle(get("/auth/session", bearer(token)));
  expect(res.status).toBe(200);
  return (await res.json()) as SessionBody;
}

describe("the client label in the session answers (plan 16a decision D3b)", () => {
  it("T2-1 handoff session: GET /session answers the label of the start", async () => {
    const s = server();
    const { token } = await handoffSession(s);
    expect((await readSession(s, token)).session.client).toBe("electron");
  });

  it("T2-2 redeem answer: POST /handoff/redeem answers the label", async () => {
    const s = server();
    const { body } = await handoffSession(s);
    expect(body.session.client).toBe("electron");
  });

  it("T2-3 other session: an email code session answers client null", async () => {
    const s = server();
    const { token } = await emailCodeSignIn(s);
    const read = await readSession(s, token);
    expect(read.session).toHaveProperty("client");
    expect(read.session.client).toBeNull();
  });

  it("T2-4 the list: GET /sessions answers the label of each row", async () => {
    const s = server();
    const handoff = await handoffSession(s);
    const res = await s.auth.handle(get("/auth/sessions", bearer(handoff.token)));
    expect(res.status).toBe(200);
    const json = await res.json();
    const list = SESSIONS_CONTRACT["GET /sessions"].answer.schema.parse(json);
    expect(list.sessions).toHaveLength(2);
    // Newest first: the handoff session opened after the browser sign-in.
    expect(list.sessions.map((r) => [r.id, r.client])).toEqual([
      [handoff.id, "electron"],
      [handoff.browser.id, null],
    ]);
  });

  it("T2-5 the session read: auth.session(request) holds the label", async () => {
    const s = server();
    const { token, id } = await handoffSession(s);
    const resolved = await s.auth.session(new Request(`${BASE_URL}/x`, { headers: bearer(token) }));
    expect(resolved?.session.id).toBe(id);
    expect(resolved?.session.client).toBe("electron");
  });

  it("T2-6 strict shape: SessionJson parses the answer of T2-1 and refuses an extra key", async () => {
    const s = server();
    const { token } = await handoffSession(s);
    const read = await readSession(s, token);
    expect(SessionReadAnswer.safeParse(read).success).toBe(true);
    const parsed = SessionJson.safeParse(read.session);
    expect(parsed.success).toBe(true);
    expect(parsed.data?.client).toBe("electron");
    expect(SessionJson.safeParse({ ...read.session, extra: 1 }).success).toBe(false);
  });
});

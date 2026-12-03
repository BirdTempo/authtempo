import { type ClientCode, createClient } from "@authtempo/client";
import {
  base64Url,
  makePkce,
  type PkceCrypto,
  parseReturnedUrl,
  webCrypto,
} from "@authtempo/client/oauth";
import type { PublicSession } from "@authtempo/core";
import { HANDOFF_CALLS } from "./calls.js";

export interface HandoffOpener {
  /**
   * Opens `url` in the system browser and resolves with the full URL the app
   * received on `redirect`, or null when the person cancelled or the wait
   * ended. It must not resolve with a URL from another flow.
   */
  open(url: string, redirect: string): Promise<string | null>;
}

export type HandoffCode = ClientCode | "redirect_mismatch" | "state_mismatch";
export interface HandoffFailure {
  ok: false;
  code: HandoffCode;
  status: number;
}
export type HandoffSession = { token: string } & PublicSession;
export type HandoffResult = { ok: true; value: HandoffSession } | HandoffFailure;

export interface HandoffOptions {
  baseURL: string;
  basePath?: string | undefined;
  /** `<scheme>auth`, where `<scheme>` is an entry of the API's `handoff.schemes` with its `://`, such as `consumera://auth`. Or the loopback URL the API's `devRedirectPattern` admits. */
  redirect: string;
  /** The label of the API's `handoff.clients` whose list holds `redirect` (plan 16a). The start URL sends it as one `client` parameter. */
  client?: string | undefined;
  opener: HandoffOpener;
  fetch?: typeof fetch | undefined;
  crypto?: PkceCrypto | undefined;
}

export interface Handoff {
  /** One full sign-in: start URL to the opener, the returned code redeemed with this call's verifier. */
  signIn(): Promise<HandoffResult>;
  /**
   * The start URL for a given challenge; exposed for apps that open the browser themselves.
   * It adds `&state=<state>` only when `state` is given. Such an app compares the returned state itself.
   */
  startUrl(challenge: string, state?: string): string;
}

/**
 * The label pattern of core's `HANDOFF_CLIENT_RE`. A copy, so that a native
 * bundle does not load core at run time. A test of this package compares it
 * with core's pattern, so the two cannot drift in silence. Not an export of
 * the package entry.
 */
export const HANDOFF_CLIENT_PATTERN = /^[a-z0-9-]{1,32}$/;

function encode(s: string): string {
  return encodeURIComponent(s);
}

/**
 * The raw values of `state` in the pairs that core appended after the
 * redirect. A dev redirect's own query comes before them and is not read,
 * so its own `state` pair does not count. The key is decoded, so `st%61te`
 * counts too. Call it only after `parseReturnedUrl` answered ok: that parser
 * decoded each of these pairs, so the decode here does not throw.
 */
function returnedStates(redirect: string, url: string): string[] {
  const states: string[] = [];
  for (const pair of url.slice(redirect.length + 1).split("&")) {
    const i = pair.indexOf("=");
    const key = i < 0 ? pair : pair.slice(0, i);
    if (decodeURIComponent(key.replace(/\+/g, " ")) === "state") {
      states.push(i < 0 ? "" : pair.slice(i + 1));
    }
  }
  return states;
}

/**
 * One sign-in is one PKCE pair. The verifier stays in this function's frame
 * and leaves the process once, in the redeem body. The returned URL must sit
 * on the configured redirect, or no redeem happens.
 */
export function createHandoff(options: HandoffOptions): Handoff {
  // Core refuses such a start with invalid_body on the browser page, and the app would see only cancelled.
  if (options.client !== undefined && !HANDOFF_CLIENT_PATTERN.test(options.client)) {
    throw new Error(
      `authtempo handoff: the option client must match ${HANDOFF_CLIENT_PATTERN.source}, the label pattern of handoff.clients; got ${JSON.stringify(options.client)}`,
    );
  }
  const basePath = options.basePath ?? "/auth";
  const c = options.crypto ?? webCrypto();
  // A trailing slash on baseURL would build `//auth/handoff/start`, which the router answers with 404.
  const baseURL = options.baseURL.replace(/\/$/, "");
  const client = createClient({
    baseURL,
    basePath,
    credentials: "omit",
    ...(options.fetch ? { fetch: options.fetch } : {}),
  });
  const startPath = HANDOFF_CALLS[0].path;
  // One `client` and one `state` at most: core refuses a start with two of either (plan 16a).
  const label = options.client === undefined ? "" : `&client=${encode(options.client)}`;
  const startUrl = (challenge: string, state?: string) =>
    `${baseURL}${basePath}${startPath}?challenge=${encode(challenge)}&redirect=${encode(options.redirect)}${state === undefined ? "" : `&state=${encode(state)}`}${label}`;
  async function run(): Promise<HandoffResult> {
    const { verifier, challenge } = await makePkce(c);
    // 32 random bytes, 43 base64url characters: the pattern of core's HANDOFF_STATE_RE admits it as is.
    const state = base64Url(c.randomBytes(32));
    const returned = await options.opener.open(startUrl(challenge, state), options.redirect);
    if (returned === null) return { ok: false, code: "cancelled", status: 0 };
    const parsed = parseReturnedUrl(options.redirect, returned);
    if (!parsed.ok) return { ok: false, code: "redirect_mismatch", status: 0 };
    const code = parsed.params.code;
    if (!code) return { ok: false, code: "unexpected", status: 0 };
    // Core sends the state back byte for byte. Exactly one pair must hold it, or no redeem happens.
    const states = returnedStates(options.redirect, returned);
    if (states.length !== 1 || states[0] !== state) {
      return { ok: false, code: "state_mismatch", status: 0 };
    }
    return client.handoff.redeem({ code, verifier });
  }
  // Single flight. On Expo a second openAuthSessionAsync call can reject while the first session is open, and signIn must not reject for a platform event.
  // A second caller gets the first call's result. The slot clears when the call ends.
  let inFlight: Promise<HandoffResult> | null = null;
  return {
    startUrl,
    signIn() {
      inFlight ??= run().finally(() => {
        inFlight = null;
      });
      return inFlight;
    },
  };
}

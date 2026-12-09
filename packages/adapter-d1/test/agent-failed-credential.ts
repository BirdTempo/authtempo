import {
  atResource,
  type Client,
  clientOf,
  clientPost,
  delegation,
  type Engine,
  FULL,
  ISSUER,
  invocation,
  listOf,
  type Options,
  REDIRECT,
  signIn,
  usePost,
  userToken,
} from "./agent-grants-world.js";

/**
 * The failed credential rows of plan 14b Task 12: one random `tk_` value and one random
 * unsigned JWS at each credential reader, one invocation each. This module uses only the names
 * of agent-grants-world.ts that main `eb66ffca8` has too, and no config key of plan 14b. So the
 * same code ran on `eb66ffca8` in a detached worktree for the "before" counts.
 *
 * The JWS is a real access token of this instance with random bytes in place of its signature:
 * the form of a canary (`typ` "at+jwt" and a kid of core), so it pays the lookup of plan 14b.
 */

export const READERS = [
  "caller",
  "tokensCurrent",
  "token",
  "introspect",
  "use",
  "userinfo",
] as const;
export type Reader = (typeof READERS)[number];

const b64url = (bytes: Uint8Array) =>
  btoa(String.fromCharCode(...bytes))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");

/** A value of the API token form that no row holds, built at run time. */
export const randomApiToken = () => `tk_${b64url(crypto.getRandomValues(new Uint8Array(32)))}`;

/** `jwt` with random bytes of the same length in place of its signature. */
export function unsigned(jwt: string): string {
  const [h, p, s] = jwt.split(".");
  const bytes = Math.floor(((s ?? "").length * 3) / 4);
  return `${h}.${p}.${b64url(crypto.getRandomValues(new Uint8Array(bytes)))}`;
}

/** The request of `reader` with `value`, or the in-process call. */
function ask(reader: Reader, c: Client, rs: Client, value: string) {
  switch (reader) {
    case "caller":
      return (auth: Engine) => auth.caller(atResource(value));
    case "tokensCurrent":
      return (auth: Engine) => auth.api.tokens.current({ token: value });
    case "token":
      return async (auth: Engine) => auth.handle(await delegation(c, value));
    case "introspect":
      return async (auth: Engine) =>
        auth.handle(await clientPost(rs, "/oauth/introspect", { token: value }));
    case "use":
      return async (auth: Engine) => auth.handle(await usePost(rs, value));
    case "userinfo":
      return (auth: Engine) =>
        auth.handle(
          new Request(`${ISSUER}/oauth/userinfo`, {
            headers: { authorization: `Bearer ${value}` },
          }),
        );
  }
}

/** What one reader sent for one value: the queries, the list of statements, and the answer. */
export interface Sent {
  queries: number;
  list: string[];
  answer: string;
}

/** The answer of a reader as one text: the status and body of a response, else the JSON. */
async function answerOf(value: unknown): Promise<string> {
  if (value instanceof Response) return `${value.status} ${await value.text()}`;
  return JSON.stringify(value);
}

/** The counts of each reader for a random `tk_` value and a random unsigned JWS. */
export async function failedCredentials(
  setup: Engine,
  opts: Options = {},
): Promise<Record<"apiToken" | "jws", Record<Reader, Sent>>> {
  const c = await clientOf(setup, {
    name: "Mail app",
    authMethod: "client_secret_basic",
    redirectUris: [REDIRECT],
    grantTypes: FULL,
  });
  const rs = await clientOf(setup, {
    name: "Mail server",
    authMethod: "client_secret_basic",
    grantTypes: ["client_credentials"],
    credentialsScopes: ["read"],
    introspect: true,
  });
  const u = await userToken(setup, c, await signIn(setup));
  const out = { apiToken: {}, jws: {} } as Record<"apiToken" | "jws", Record<Reader, Sent>>;
  for (const reader of READERS) {
    for (const [kind, value] of [
      ["apiToken", randomApiToken()],
      ["jws", unsigned(u.access_token)],
    ] as const) {
      const r = await invocation(
        ask(reader, c, rs, value) as (a: Engine) => Promise<unknown>,
        opts,
      );
      out[kind][reader] = {
        queries: r.count.queries,
        list: listOf(r.count),
        answer: await answerOf(r.value),
      };
    }
  }
  return out;
}

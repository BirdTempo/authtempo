import { type Auth, createAuth } from "@authtempo/core";
import { createVerifier } from "@authtempo/verify";
import { exampleConfig, exampleWorker } from "./app.js";

// The entry of the ML-DSA-44 proof (plan 17a Task 5), for local runs only. Only
// wrangler.ml-dsa.jsonc names it, so the deployed bundle of wrangler.jsonc holds
// none of this code. proof/ml-dsa-no-flag.mjs also starts it with wrangler.jsonc.

let auth: Auth | null = null;

/** The example with ML-DSA-44. `oauth` is off: core refuses the pair (plan 17a, decision D2). */
function mlDsaAuth(env: Env): Auth {
  auth ??= createAuth({
    ...exampleConfig(env),
    oauth: false,
    jwtMint: { alg: "ML-DSA-44" },
  });
  return auth;
}

/**
 * What a verifier in this Worker answers for a token. It reads the key set of
 * the request, not of the auth app, so it answers also where core does not start.
 */
async function verify(request: Request, env: Env): Promise<Response> {
  const { token, keys } = (await request.json()) as { token: string; keys: unknown[] };
  const verifier = createVerifier({
    issuer: `${env.BASE_URL}/auth`,
    audience: env.BASE_URL,
    fetch: async () => Response.json({ keys }),
  });
  return Response.json(
    await verifier.verifyRequest(
      new Request(env.BASE_URL, { headers: { authorization: `Bearer ${token}` } }),
    ),
  );
}

const example = exampleWorker(mlDsaAuth);

export default {
  ...example,
  // The two proof routes build no core instance, so they answer without the flag too.
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const { pathname } = new URL(request.url);
    if (pathname === "/__proof/runtime")
      return Response.json({
        supports: typeof (SubtleCrypto as unknown as { supports?: unknown }).supports,
      });
    if (pathname === "/__proof/verify") return verify(request, env);
    return example.fetch(request, env, ctx);
  },
} satisfies ExportedHandler<Env>;

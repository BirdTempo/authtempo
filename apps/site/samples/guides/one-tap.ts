import { createAuth, type MailPort, type StorageAdapter } from "@authtempo/core";

/**
 * The Google values. Read each one from your secret store, such as the env
 * file of the app. `env` has no default, so a call without it fails to compile.
 */
export interface OneTapEnv {
  GOOGLE_CLIENT_ID: string;
  GOOGLE_CLIENT_SECRET: string;
}

/** Google sign-in with One Tap, beside the redirect flow. */
export function createOneTapAuth(
  deps: { storage: StorageAdapter; mail: MailPort; secret: string },
  env: OneTapEnv,
  // Tests serve their own key set through this fetch. An app leaves it out.
  fetchFn?: typeof fetch,
) {
  return createAuth({
    baseURL: "https://api.example.com",
    appURL: "https://app.example.com",
    trustedOrigins: ["https://app.example.com"],
    secret: deps.secret,
    storage: deps.storage,
    mail: deps.mail,
    social: {
      google: { clientId: env.GOOGLE_CLIENT_ID, clientSecret: env.GOOGLE_CLIENT_SECRET },
      // On by default with google or apple. requireNonce: true is the default: keep it.
      idToken: { requireNonce: true },
      ...(fetchFn ? { fetch: fetchFn } : {}),
    },
  });
}

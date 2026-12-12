import { createAuth, type MailPort, type StorageAdapter } from "@authtempo/core";

/** The Google values. Read them from your secret store. The placeholders only build the config. */
export interface OneTapEnv {
  GOOGLE_CLIENT_ID: string;
  GOOGLE_CLIENT_SECRET: string;
}

const PLACEHOLDERS: OneTapEnv = {
  GOOGLE_CLIENT_ID: "web-client.apps.googleusercontent.com",
  GOOGLE_CLIENT_SECRET: "google-client-secret",
};

/** Google sign-in with One Tap, beside the redirect flow. */
export function createOneTapAuth(
  deps: { storage: StorageAdapter; mail: MailPort; secret: string },
  // Tests serve their own key set through this fetch. An app leaves it out.
  fetchFn?: typeof fetch,
  env: OneTapEnv = PLACEHOLDERS,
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

import { createAuth, type MailPort, type StorageAdapter } from "@authtempo/core";

/** The Apple values. Read them from your secret store. The placeholders only build the config. */
export interface NativeAppleEnv {
  APPLE_SERVICES_ID: string;
  APPLE_TEAM_ID: string;
  APPLE_KEY_ID: string;
  /** The PKCS#8 PEM of the Sign in with Apple key. */
  APPLE_PRIVATE_KEY: string;
}

const PLACEHOLDERS: NativeAppleEnv = {
  APPLE_SERVICES_ID: "com.example.web",
  APPLE_TEAM_ID: "TEAMID1234",
  APPLE_KEY_ID: "KEYID12345",
  APPLE_PRIVATE_KEY: "-----BEGIN PRIVATE KEY-----\n…\n-----END PRIVATE KEY-----",
};

/** Sign in with Apple on the web, and from the native sheet of the iOS app. */
export function createNativeAppleAuth(
  deps: { storage: StorageAdapter; mail: MailPort; secret: string },
  // Tests serve their own key set through this fetch. An app leaves it out.
  fetchFn?: typeof fetch,
  env: NativeAppleEnv = PLACEHOLDERS,
) {
  return createAuth({
    baseURL: "https://api.example.com",
    appURL: "https://app.example.com",
    trustedOrigins: ["https://app.example.com"],
    secret: deps.secret,
    storage: deps.storage,
    mail: deps.mail,
    social: {
      apple: {
        // The Services ID of the web flow.
        clientId: env.APPLE_SERVICES_ID,
        teamId: env.APPLE_TEAM_ID,
        keyId: env.APPLE_KEY_ID,
        privateKey: env.APPLE_PRIVATE_KEY,
        // The bundle id of the iOS app: the audience of a token of the native sheet.
        audiences: ["com.example.ios"],
      },
      ...(fetchFn ? { fetch: fetchFn } : {}),
    },
  });
}

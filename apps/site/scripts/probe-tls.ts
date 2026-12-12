// The TLS probe of the matrix page (site update of 2026-12-11). Run it BY HAND
// only, from the folder apps/site: `node scripts/probe-tls.ts`. It makes one
// TLS handshake with each host below and writes src/data/tls-probe.json. No
// build, check, or test runs it, because a check must not call the network.
//
// The file records the time, the versions, the method, and for each host its
// group, its protocol, or its error. It records no place, no IP, and no city
// (ruling Q2): the page says "one network" and the time, never where.
import { writeFileSync } from "node:fs";
import tls from "node:tls";
import type { MatrixProvider, TlsProbe, TlsProbeHost } from "../src/data/compare-matrix.ts";

/**
 * The hosts of each hosted provider. A name such as example.us.auth0.com is
 * not a known tenant: it reaches the tenant edge of the provider and shows its
 * TLS. Keycloak and Better Auth have no host: the operator or the app runs them.
 */
const HOSTS: readonly [MatrixProvider, readonly string[]][] = [
  [
    "auth0",
    ["example.us.auth0.com", "example.eu.auth0.com", "samples.auth0.com", "manage.auth0.com"],
  ],
  [
    "okta",
    [
      "dev-123456.okta.com",
      "trial-123.okta.com",
      "example.okta-emea.com",
      "login.okta.com",
      "okta.okta.com",
      "example.oktapreview.com",
    ],
  ],
  ["clerk", ["api.clerk.com", "clerk.clerk.com", "accounts.clerk.dev"]],
  ["workos", ["api.workos.com", "example.authkit.app", "signin.authkit.app"]],
  ["stytch", ["api.stytch.com", "test.stytch.com"]],
  ["descope", ["api.descope.com", "auth.descope.io"]],
  ["supabase", ["api.supabase.com", "supabase.com"]],
  ["firebase", ["identitytoolkit.googleapis.com", "securetoken.googleapis.com"]],
  ["cognito", ["cognito-idp.us-east-1.amazonaws.com", "example.auth.us-east-1.amazoncognito.com"]],
  ["entra", ["contoso.ciamlogin.com", "login.ciamlogin.com", "login.microsoftonline.com"]],
  ["fusionauth", ["sandbox.fusionauth.io", "account.fusionauth.io"]],
  ["ory", ["example.projects.oryapis.com", "api.console.ory.sh"]],
  ["logto", ["example.logto.app", "cloud.logto.io"]],
  ["kinde", ["example.kinde.com", "app.kinde.com"]],
  ["frontegg", ["example.frontegg.com", "api.frontegg.com", "app.frontegg.com"]],
];

/** One handshake with the default groups of this Node, and a check of the certificate. */
function probe(provider: MatrixProvider, host: string): Promise<TlsProbeHost> {
  return new Promise((done) => {
    const s = tls.connect({ host, port: 443, servername: host, timeout: 10_000 }, () => {
      const key = s.getEphemeralKeyInfo();
      const group = key !== null && "name" in key && typeof key.name === "string" ? key.name : null;
      done({ provider, host, group, protocol: s.getProtocol(), error: null });
      s.end();
    });
    s.on("error", (e: NodeJS.ErrnoException) =>
      done({ provider, host, group: null, protocol: null, error: e.code ?? e.message }),
    );
    s.on("timeout", () => {
      done({ provider, host, group: null, protocol: null, error: "timeout" });
      s.destroy();
    });
  });
}

const start = new Date().toISOString();
const hosts: TlsProbeHost[] = [];
for (const [provider, names] of HOSTS)
  for (const host of names) hosts.push(await probe(provider, host));
const record: TlsProbe = {
  start,
  end: new Date().toISOString(),
  node: process.versions.node,
  openssl: process.versions.openssl,
  // The group is the name that getEphemeralKeyInfo() gives after the handshake.
  method: "tls.connect with the default groups and a check of the certificate",
  hosts,
};
writeFileSync(
  new URL("../src/data/tls-probe.json", import.meta.url),
  `${JSON.stringify(record, null, 2)}\n`,
);
console.log(`probe-tls: wrote ${hosts.length} hosts, ${record.start} to ${record.end}`);

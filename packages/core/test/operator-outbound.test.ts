import { afterEach, describe, expect, it, vi } from "vitest";
import { type AuthConfig, resolveConfig } from "../src/config.js";
import { createAuth } from "../src/create-auth.js";
import { findClient } from "../src/engine/oauth-clients.js";
import { outboundHostOf } from "../src/engine/operator/outbound.js";
import { createMemoryLimiter } from "../src/limiter/memory.js";
import {
  isOutboundHostText,
  isOutboundSourceText,
  OUTBOUND_CURSOR_MAX_CHARS,
  OUTBOUND_HOST_MAX_CHARS,
  OUTBOUND_HOSTS_MAX,
  OUTBOUND_PAGE_READS_MAX,
  OUTBOUND_SOURCE_MAX_CHARS,
  type OutboundHost,
} from "../src/operator-secret.js";
import { sha256Hex } from "../src/primitives/crypto.js";
import { createTestIdp } from "../src/testing/saml-idp.js";
import { APP_ORIGIN, BASE_URL, get, makeAuth, post, recordCredential } from "./helpers.js";
import { REDIRECT, RESOURCE, SCOPES } from "./oauth-helpers.js";
import { fakeDns, SSO_APP } from "./sso/helpers.js";

/**
 * Plan q1 Task 1: `GET /operator/outbound`, the outbound hosts of the
 * deployment, in pages (contract rulings H1, H2, H5, H8, H11, H12, H15, H16).
 */

afterEach(() => {
  vi.restoreAllMocks();
});

const SECRET = "operator-outbound-0123456789abcdef-0123";
const WRONG = "operator-outbound-wrong-0123456789abcdef";
const IP = "203.0.113.61";
const PATH = "/auth/operator/outbound";
const CORP_SECRET = "corp-secret-81f3";
const CORP_CLIENT = "corp-client-5d20";
const PARTNER_CLIENT = "partner-client-77c1";

/** The social providers of row 1: the GitHub preset, `corp` with endpoints, `partner` with discovery. */
const SOCIAL = {
  github: { clientId: "github-client-0a1b", clientSecret: "github-secret-9c8d" },
  oidc: [
    {
      name: "corp",
      label: "Corp",
      issuer: "https://login.corp.example",
      clientId: CORP_CLIENT,
      clientSecret: CORP_SECRET,
      endpoints: {
        authorizeUrl: "https://login.corp.example/authorize",
        tokenUrl: "https://login.corp.example:8443/token",
        jwksUrl: "https://keys.corp.example/jwks",
      },
    },
    {
      name: "partner",
      label: "Partner",
      issuer: "https://idp.partner.example/tenant-7",
      clientId: PARTNER_CLIENT,
      clientSecret: "partner-secret-3e4f",
    },
  ],
};

/** The four entries of row 1, in the order of the providers. */
const SOCIAL_HOSTS: OutboundHost[] = [
  { kind: "social", host: "github.com", port: 443, source: "social.github.tokenUrl" },
  { kind: "social", host: "login.corp.example", port: 8443, source: "social.corp.tokenUrl" },
  { kind: "social", host: "keys.corp.example", port: 443, source: "social.corp.jwksUrl" },
  { kind: "social", host: "idp.partner.example", port: 443, source: "social.partner.issuer" },
];

interface Page {
  hosts: OutboundHost[];
  nextCursor: string | null;
}

/**
 * One app with the operator secret, the social providers of row 1, SSO, and
 * OAuth. Each fetch of the config counts its calls and answers 500, so a
 * request to a host shows in `fetches`. `extra` replaces a top key.
 * `social: false` leaves the providers out; `operator: false` the operator.
 */
async function world(
  extra: Partial<AuthConfig> = {},
  on: { social?: boolean; operator?: boolean } = {},
) {
  recordCredential(SECRET);
  const base = makeAuth();
  const fetches = { social: 0, oauth: 0, sso: 0 };
  const counting = (name: keyof typeof fetches) =>
    (async () => {
      fetches[name] += 1;
      return new Response(null, { status: 500 });
    }) as typeof fetch;
  const input: AuthConfig = {
    baseURL: BASE_URL,
    secret: "0123456789abcdef0123456789abcdef",
    trustedOrigins: [APP_ORIGIN],
    storage: base.storage,
    clock: base.clock,
    mail: { send: async () => {} },
    limiter: createMemoryLimiter(base.clock),
    ...(on.operator === false ? {} : { operator: { secretHash: await sha256Hex(SECRET) } }),
    organizations: {
      platformRole: "operator",
      platformOrganization: "platform-co",
      ranks: { viewer: 1, member: 2, admin: 3, owner: 4, operator: 5 },
    },
    sso: { oidc: true, saml: true, dns: [fakeDns("a", {})], fetch: counting("sso") },
    oauth: {
      resources: [RESOURCE],
      scopes: SCOPES,
      registration: { cimd: true, dynamic: true },
      fetch: counting("oauth"),
    },
    social:
      on.social === false
        ? { fetch: counting("social") }
        : { ...SOCIAL, fetch: counting("social") },
    ...extra,
  };
  const auth = createAuth(input);
  const list = async (query = "", secret = SECRET) =>
    auth.handle(
      get(`${PATH}${query}`, { "cf-connecting-ip": IP, authorization: `Operator ${secret}` }),
    );
  /** One page with status 200, as text and as JSON. */
  const page = async (query = ""): Promise<{ text: string; body: Page }> => {
    const res = await list(query);
    const text = await res.text();
    if (res.status !== 200) throw new Error(`the route answered ${res.status} ${text}`);
    return { text, body: JSON.parse(text) as Page };
  };
  /** A new organization of a new owner: its id. */
  const organization = async (slug: string) => {
    const owner = await base.seedUser(`owner@${slug}.example`);
    const made = await auth.api.createOrganization({ user: owner, slug, name: slug });
    if (!made.ok) throw new Error(made.code);
    return made.value.organization.id;
  };
  /** An OIDC connection of `organizationId` through `api.sso`: its id. */
  const oidc = async (
    organizationId: string,
    issuer: string,
    endpoints?: { tokenUrl: string; jwksUrl: string },
  ) => {
    const made = await auth.api.sso?.connections.create({
      actor: SSO_APP,
      organizationId,
      kind: "oidc",
      label: "IdP",
      issuer,
      clientId: "sso-client",
      clientSecret: "sso-secret-0123456789abcdef",
      ...(endpoints ? { endpoints: { authorizeUrl: `${issuer}/authorize`, ...endpoints } } : {}),
    });
    if (!made?.ok) throw new Error(made?.code ?? "no sso api");
    return made.value.id;
  };
  /** A SAML connection of `organizationId` through `api.sso`: core fetches nothing for it. */
  const saml = async (organizationId: string) => {
    const idp = await createTestIdp({ alg: "rsa" });
    const made = await auth.api.sso?.connections.create({
      actor: SSO_APP,
      organizationId,
      kind: "saml",
      label: "SAML IdP",
      idpEntityId: idp.entityId,
      ssoUrl: "https://saml.idp.example/sso",
      certificates: [idp.certificatePem],
    });
    if (!made?.ok) throw new Error(made?.code ?? "no sso api");
    return made.value.id;
  };
  /** An `api` client with a `jwks_uri`: its id. */
  const keyClient = async (jwksUri: string) => {
    const made = await auth.api.oauth?.clients.create({
      redirectUris: [REDIRECT],
      authMethod: "private_key_jwt",
      jwksUri,
    });
    if (!made?.ok) throw new Error(made?.error ?? "no oauth api");
    return made.value.client.id;
  };
  /** `count` api clients, each with a key set on its own host: the hosts by client id. */
  const keyClients = async (count: number) => {
    const hosts = new Map<string, string>();
    for (let i = 0; i < count; i++)
      hosts.set(await keyClient(`https://rp-${i}.example.com/keys.json`), `rp-${i}.example.com`);
    return { hosts, ids: [...hosts.keys()].sort() };
  };
  return {
    auth,
    base,
    input,
    fetches,
    list,
    page,
    organization,
    oidc,
    saml,
    keyClient,
    keyClients,
  };
}
type World = Awaited<ReturnType<typeof world>>;

/** The entries of one kind. */
const ofKind = (body: Page, kind: OutboundHost["kind"]) =>
  body.hosts.filter((h) => h.kind === kind);

/** A registered client of the register route with the URIs of row 3: its id. */
async function registeredClient(w: World): Promise<string> {
  const res = await w.auth.handle(
    post("/auth/oauth/register", {
      redirect_uris: [REDIRECT],
      token_endpoint_auth_method: "private_key_jwt",
      jwks_uri: "https://rp.example.com/keys.json",
      backchannel_logout_uri: "https://rp.example.com:8443/logout?tenant=7",
    }),
  );
  if (res.status !== 201) throw new Error(`register answered ${res.status}`);
  return ((await res.json()) as { client_id: string }).client_id;
}

describe("the host rule of the outbound list (plan q1 Task 1)", () => {
  it("drops a user part, a path, and a query (row 4)", () => {
    expect(outboundHostOf("https://u:pw@h.example:444/p?q=1")).toEqual({
      host: "h.example",
      port: 444,
    });
    expect(outboundHostOf("https://h.example:443/p")).toEqual({ host: "h.example", port: 443 });
  });

  it("refuses http, a host of 254 characters, and a value that does not parse (row 5)", () => {
    const label = "a".repeat(62);
    const long = `${label}.${label}.${label}.${label}.ab`;
    expect(long).toHaveLength(254);
    const longest = long.slice(0, 253);
    expect(outboundHostOf("http://h.example/")).toBeNull();
    expect(outboundHostOf(`https://${long}/`)).toBeNull();
    expect(outboundHostOf("not a url")).toBeNull();
    expect(outboundHostOf(`https://${longest}/`)).toEqual({ host: longest, port: 443 });
    expect(outboundHostOf("https://[2001:db8::1]/")).toEqual({ host: "2001:db8::1", port: 443 });
  });

  it("lists a DNS name of letters, digits, hyphens, and dots, or an IP literal, and no other host (H19 (1))", () => {
    // The URL parser keeps each of these characters in a host; each gives no entry.
    for (const url of [
      'https://a"b.example/x',
      "https://a'b.example/",
      "https://$(x).example/",
      "https://a`b`.example/",
      "https://a;b&c.example/",
      "https://a!b.example/",
      "https://a_b.example/",
      `https://${"a".repeat(64)}.example/`,
      "https://rp.example../k",
    ])
      expect(outboundHostOf(url), url).toBeNull();
    // A label of 63 characters is the longest.
    const label = "a".repeat(63);
    expect(outboundHostOf(`https://${label}.example/`)).toEqual({
      host: `${label}.example`,
      port: 443,
    });
    // The parser gives an IDN as punycode, in lower case: that form is the host.
    expect(outboundHostOf("https://bücher.example/")).toEqual({
      host: "xn--bcher-kva.example",
      port: 443,
    });
    expect(outboundHostOf("https://BÜCHER.Example./")).toEqual({
      host: "xn--bcher-kva.example",
      port: 443,
    });
    // One trailing dot goes, so one host gives one entry (review M2).
    expect(outboundHostOf("https://rp.example./k")).toEqual({ host: "rp.example", port: 443 });
    // IP literals: the parser gives IPv4 in dotted form and IPv6 in short, lower-case form.
    expect(outboundHostOf("https://0x7f.1/")).toEqual({ host: "127.0.0.1", port: 443 });
    expect(outboundHostOf("https://[2001:DB8::1]:8443/")).toEqual({
      host: "2001:db8::1",
      port: 8443,
    });
    expect(outboundHostOf("https://[::ffff:1.2.3.4]/")).toEqual({
      host: "::ffff:102:304",
      port: 443,
    });
  });

  it("refuses a label that starts or ends with a hyphen (RFC 1123 LDH)", () => {
    // A host that starts with "-" reads as an option when an operator pastes it into a command.
    for (const host of ["-a.com", "a-.com", "-", "a.-b.com"])
      expect(outboundHostOf(`https://${host}/`), host).toBeNull();
    // A hyphen inside a label, two hyphens (the IDN form), and a label of one character pass.
    for (const host of ["a-b.com", "x--y.com", "a.com"])
      expect(outboundHostOf(`https://${host}/`), host).toEqual({ host, port: 443 });
  });

  it("exports the host rule and the source rule of an entry, for the CLI (H22 (2))", () => {
    for (const host of ["github.com", "a-b.example", "203.0.113.9", "2001:db8::1", "::1"])
      expect({ host, ok: isOutboundHostText(host) }).toEqual({ host, ok: true });
    for (const host of [
      "GitHub.com",
      "-a.com",
      "a-.com",
      "rp.example.",
      "git'hub.com",
      "a_b.com",
      "[::1]",
      `${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(62)}`,
      "",
    ])
      expect({ host, ok: isOutboundHostText(host) }).toEqual({ host, ok: false });
    for (const source of [
      "social.github.tokenUrl",
      "sso.01J2ABCDEF0123456789ABCDEF.issuer",
      `client.cl_${"A".repeat(20)}-_x.backchannelLogoutUri`,
      "s".repeat(OUTBOUND_SOURCE_MAX_CHARS),
    ])
      expect({ source, ok: isOutboundSourceText(source) }).toEqual({ source, ok: true });
    for (const source of [
      'a"$(rm)`.tokenUrl',
      "social.git hub.tokenUrl",
      "social/github",
      "s".repeat(OUTBOUND_SOURCE_MAX_CHARS + 1),
      "",
    ])
      expect({ source, ok: isOutboundSourceText(source) }).toEqual({ source, ok: false });
  });

  it("refuses port 0: a port is 1 to 65535 (H19 (1))", () => {
    expect(outboundHostOf("https://h.example:0/x")).toBeNull();
    expect(outboundHostOf("https://h.example:1/x")).toEqual({ host: "h.example", port: 1 });
    expect(outboundHostOf("https://h.example:65535/x")).toEqual({ host: "h.example", port: 65535 });
    expect(outboundHostOf("https://h.example:65536/x")).toBeNull();
  });

  it("keeps a page of the longest hosts and sources under the bound of OUTBOUND_HOSTS_MAX", () => {
    const label = "a".repeat(63);
    const at = outboundHostOf(`https://${label}.${label}.${label}.${"a".repeat(61)}:65535/`);
    expect(at?.host).toHaveLength(OUTBOUND_HOST_MAX_CHARS);
    const entry = {
      kind: "client_logout",
      host: at?.host,
      port: at?.port,
      source: "s".repeat(OUTBOUND_SOURCE_MAX_CHARS),
    };
    const body = JSON.stringify({
      hosts: Array.from({ length: OUTBOUND_HOSTS_MAX }, () => entry),
      nextCursor: "c".repeat(OUTBOUND_CURSOR_MAX_CHARS),
    });
    // The bound that operator-secret.ts states: no host character needs a JSON escape.
    expect(body.length).toBe(56_603);
  });
});

describe("GET /operator/outbound (plan q1 Task 1)", () => {
  it("lists the hosts of the social config in the order of the providers (row 1)", async () => {
    const w = await world();
    const { body } = await w.page();
    expect(body).toEqual({ hosts: SOCIAL_HOSTS, nextCursor: null });
  });

  it("lists the SSO hosts of each organization by connection id, with no SAML entry (row 2)", async () => {
    const w = await world();
    const a = await w.organization("acme");
    const b = await w.organization("beta");
    const ids = [
      await w.oidc(a, "https://acme.okta.example/oauth2", {
        tokenUrl: "https://acme.okta.example/token",
        jwksUrl: "https://keys.okta.example/jwks",
      }),
      await w.oidc(b, "https://login.beta.example/tenant"),
    ];
    await w.saml(b);
    const { body } = await w.page();
    const [first, second] = [...ids].sort();
    const hostsOf = (id: string | undefined) =>
      id === ids[0]
        ? [
            // The issuer and the token endpoint share one host and port: one entry (H5).
            { kind: "sso", host: "acme.okta.example", port: 443, source: `sso.${id}.issuer` },
            { kind: "sso", host: "keys.okta.example", port: 443, source: `sso.${id}.jwksUrl` },
          ]
        : [{ kind: "sso", host: "login.beta.example", port: 443, source: `sso.${id}.issuer` }];
    expect(ofKind(body, "sso")).toEqual([...hostsOf(first), ...hostsOf(second)]);
    expect(body.hosts).toHaveLength(SOCIAL_HOSTS.length + 3);
    expect(JSON.stringify(body)).not.toContain("saml.idp.example");
  });

  it("lists one entry for a host and port that two sources name, with the first source by the order (H5)", async () => {
    const w = await world();
    const a = await w.organization("acme");
    const b = await w.organization("beta");
    const ids = [
      await w.oidc(a, "https://shared.okta.example/a"),
      await w.oidc(b, "https://shared.okta.example/b"),
    ].sort();
    // A client key set on the host of the GitHub preset: the social entry keeps it.
    await w.keyClient("https://github.com/rp/keys.json");
    const { body } = await w.page();
    expect(ofKind(body, "sso")).toEqual([
      { kind: "sso", host: "shared.okta.example", port: 443, source: `sso.${ids[0]}.issuer` },
    ]);
    expect(ofKind(body, "client_jwks")).toEqual([]);
    expect(body.hosts.filter((h) => h.host === "github.com")).toEqual([SOCIAL_HOSTS[0]]);
  });

  it("lists a client by its hosts only, with no path and no query (row 3)", async () => {
    const w = await world();
    const id = await registeredClient(w);
    const { text, body } = await w.page();
    expect([...ofKind(body, "client_jwks"), ...ofKind(body, "client_logout")]).toEqual([
      { kind: "client_jwks", host: "rp.example.com", port: 443, source: `client.${id}.jwksUri` },
      {
        kind: "client_logout",
        host: "rp.example.com",
        port: 8443,
        source: `client.${id}.backchannelLogoutUri`,
      },
    ]);
    for (const part of ["/logout", "tenant", "keys.json", "https:"])
      expect(text).not.toContain(part);
  });

  it("names each host and source in the forms that the CLI checks (H22 (2))", async () => {
    const w = await world();
    const a = await w.organization("acme");
    await w.oidc(a, "https://acme.okta.example/oauth2", {
      tokenUrl: "https://acme.okta.example/token",
      jwksUrl: "https://keys.okta.example/jwks",
    });
    await registeredClient(w);
    await w.keyClient("https://keys.rp.example/keys.json");
    const { body } = await w.page();
    expect(new Set(body.hosts.map((h) => h.kind))).toEqual(
      new Set(["social", "sso", "client_jwks", "client_logout"]),
    );
    for (const h of body.hosts)
      expect({
        h,
        host: isOutboundHostText(h.host),
        source: isOutboundSourceText(h.source),
      }).toEqual({ h, host: true, source: true });
  });

  it("caps a page at 128 entries and gives the next page by the cursor (row 6)", async () => {
    const w = await world({}, { social: false });
    const { hosts, ids } = await w.keyClients(OUTBOUND_HOSTS_MAX + 1);
    const entry = (id: string): OutboundHost => ({
      kind: "client_jwks",
      host: hosts.get(id) ?? "",
      port: 443,
      source: `client.${id}.jwksUri`,
    });
    const one = await w.page();
    const again = await w.page();
    expect(again.text).toBe(one.text);
    expect(one.body.hosts).toHaveLength(OUTBOUND_HOSTS_MAX);
    // Entry 1 is the client with the smallest id; the page is the first 128 by id.
    expect(one.body.hosts).toEqual(ids.slice(0, OUTBOUND_HOSTS_MAX).map(entry));
    expect(one.body.nextCursor).toBe(`client_jwks:${ids[OUTBOUND_HOSTS_MAX - 1]}`);
    const two = await w.page(`?cursor=${encodeURIComponent(one.body.nextCursor ?? "")}`);
    expect(two.body).toEqual({ hosts: ids.slice(OUTBOUND_HOSTS_MAX).map(entry), nextCursor: null });
  });

  it("fills the cap with no next page (row 7)", async () => {
    const w = await world({}, { social: false });
    await w.keyClients(OUTBOUND_HOSTS_MAX);
    const { body } = await w.page();
    expect(body.hosts).toHaveLength(OUTBOUND_HOSTS_MAX);
    expect(body.nextCursor).toBeNull();
  });

  it("reads at most one bounded page of rows of each table for a page", async () => {
    const w = await world();
    await registeredClient(w);
    const reads = vi.spyOn(w.base.storage, "findMany");
    await w.page();
    const rows = reads.mock.calls
      .filter(([model]) => model === "ssoConnection" || model === "oauthClient")
      .map(([model, , opts]) => [model, opts?.limit]);
    // Each read takes the room left on the page and one row more, which shows a next page.
    // Social gives 4 entries, and the key set of the client 1 more.
    expect(rows).toEqual([
      ["ssoConnection", OUTBOUND_HOSTS_MAX - 4 + 1],
      ["oauthClient", OUTBOUND_HOSTS_MAX - 4 + 1],
      ["oauthClient", OUTBOUND_HOSTS_MAX - 5 + 1],
    ]);
  });

  it("goes on after a cursor row that is gone, and after a cursor that the route did not make", async () => {
    const w = await world({}, { social: false });
    const { ids } = await w.keyClients(OUTBOUND_HOSTS_MAX + 2);
    const one = await w.page();
    const cursor = one.body.nextCursor ?? "";
    // The row of the cursor goes away between the two calls.
    await w.auth.api.oauth?.clients.delete({ clientId: ids[OUTBOUND_HOSTS_MAX - 1] ?? "" });
    const two = await w.page(`?cursor=${encodeURIComponent(cursor)}`);
    expect(two.body.hosts.map((h) => h.source)).toEqual(
      ids.slice(OUTBOUND_HOSTS_MAX).map((id) => `client.${id}.jwksUri`),
    );
    expect(two.body.nextCursor).toBeNull();
    // A cursor past each row, and a social index past the list, of the right form.
    expect((await w.page("?cursor=client_logout%3Azzzz")).body).toEqual({
      hosts: [],
      nextCursor: null,
    });
    expect((await w.page("?cursor=social%3A9999")).body.hosts).toHaveLength(OUTBOUND_HOSTS_MAX);
  });

  it("drops a row host that a config host names, also on a later page (H17)", async () => {
    const w = await world();
    await w.keyClient("https://github.com/rp/keys.json");
    await w.keyClient("https://rp-1.example.com/keys.json");
    // A cursor past the social providers: the page starts at the rows.
    const { body } = await w.page("?cursor=sso%3A0");
    expect(body.hosts.map((h) => h.host)).toEqual(["rp-1.example.com"]);
  });

  it("lists no OIDC connection row while sso.oidc is off (H19 (3))", async () => {
    const w = await world();
    await w.oidc(await w.organization("acme"), "https://acme.okta.example/oauth2");
    expect(ofKind((await w.page()).body, "sso")).toHaveLength(1);
    // The same storage under a config with sso.oidc off: core contacts no OIDC connection.
    const off = createAuth({
      ...w.input,
      sso: { saml: true, dns: [fakeDns("a", {})] },
    });
    const res = await off.handle(
      get(PATH, { "cf-connecting-ip": IP, authorization: `Operator ${SECRET}` }),
    );
    const body = (await res.json()) as Page;
    expect(res.status).toBe(200);
    expect(ofKind(body, "sso")).toEqual([]);
    expect(body.hosts).toEqual(SOCIAL_HOSTS);
  });

  it("stops a page after OUTBOUND_PAGE_READS_MAX row reads when many rows name one host (H19 (2))", async () => {
    // 1030 rows: the 8 reads of page 1 take 129 + 7 x 128 = 1025 rows, so 5 rows are left.
    const count = 1030;
    const w = await world({}, { social: false });
    // One IdP host for many organizations, each at the default limit of 10 connections. Each
    // create reads the connections of its organization for the limit, so one organization of
    // 1030 rows costs a read of up to 1030 rows for each create. Small organizations keep each
    // read short. Each row is made through api.sso, as the product makes it; the organizations
    // run in parallel, and the creates of one organization in series under its lock.
    const perOrganization = 10;
    const organizations = Math.ceil(count / perOrganization);
    const made = await Promise.all(
      Array.from({ length: organizations }, async (_, o) => {
        const organizationId = await w.organization(`org-${o}`);
        const own: string[] = [];
        for (let i = o * perOrganization; i < Math.min(count, (o + 1) * perOrganization); i++)
          own.push(await w.oidc(organizationId, `https://login.shared.example/tenant-${i}`));
        return own;
      }),
    );
    const ids = made.flat().sort();
    expect(ids).toHaveLength(count);
    const reads = vi.spyOn(w.base.storage, "findMany");
    const rowReads = () =>
      reads.mock.calls
        .filter(([model]) => model === "ssoConnection" || model === "oauthClient")
        .map(([model, , opts]) => [model, opts?.limit]);
    const one = await w.page();
    expect(one.body).toEqual({
      hosts: [
        { kind: "sso", host: "login.shared.example", port: 443, source: `sso.${ids[0]}.issuer` },
      ],
      nextCursor: `sso:${ids[1024]}`,
    });
    expect(rowReads()).toEqual([
      ["ssoConnection", OUTBOUND_HOSTS_MAX + 1],
      ...Array.from({ length: OUTBOUND_PAGE_READS_MAX - 1 }, () => [
        "ssoConnection",
        OUTBOUND_HOSTS_MAX,
      ]),
    ]);
    reads.mockClear();
    const two = await w.page(`?cursor=${encodeURIComponent(one.body.nextCursor ?? "")}`);
    // The host comes again on the next page (H17); the CLI merges it.
    expect(two.body).toEqual({
      hosts: [
        { kind: "sso", host: "login.shared.example", port: 443, source: `sso.${ids[1025]}.issuer` },
      ],
      nextCursor: null,
    });
    expect(rowReads()).toEqual([
      ["ssoConnection", OUTBOUND_HOSTS_MAX + 1],
      ["oauthClient", OUTBOUND_HOSTS_MAX],
      ["oauthClient", OUTBOUND_HOSTS_MAX],
    ]);
  });

  it("sends no request to a host (row 8)", async () => {
    const w = await world();
    const a = await w.organization("acme");
    await w.oidc(a, "https://acme.okta.example/oauth2");
    await registeredClient(w);
    for (const key of Object.keys(w.fetches)) w.fetches[key as keyof World["fetches"]] = 0;
    await w.page();
    expect(w.fetches).toEqual({ social: 0, oauth: 0, sso: 0 });
  });

  it("holds no client secret and no client id (row 9)", async () => {
    const w = await world();
    const { text } = await w.page();
    for (const value of [
      CORP_SECRET,
      CORP_CLIENT,
      PARTNER_CLIENT,
      "github-client-0a1b",
      "clientId",
    ])
      expect(text).not.toContain(value);
  });

  it("leaves a client of a metadata document out (row 10)", async () => {
    const w = await world();
    const doc = "https://client.example.com/oauth/client.json";
    const second = resolveConfig({
      ...w.input,
      oauth: {
        resources: [RESOURCE],
        scopes: SCOPES,
        registration: { cimd: true, dynamic: true },
        fetch: (async () =>
          Response.json({
            client_id: doc,
            client_name: "Doc client",
            redirect_uris: [REDIRECT],
            token_endpoint_auth_method: "private_key_jwt",
            jwks_uri: "https://client.example.com/keys.json",
          })) as typeof fetch,
      },
    });
    // The lookup of the authorize step reads the document and writes the row.
    expect(await findClient(second, doc)).toMatchObject({
      kind: "cimd",
      jwksUri: "https://client.example.com/keys.json",
    });
    // The row is in storage with its key set: only the kind keeps it out.
    expect(
      await w.base.storage.findOne("oauthClient", [{ field: "id", op: "eq", value: doc }]),
    ).toMatchObject({ kind: "cimd", jwksUri: "https://client.example.com/keys.json" });
    const { body } = await w.page();
    expect(ofKind(body, "client_jwks")).toEqual([]);
  });

  it("answers 401 to another secret with one log line (row 11)", async () => {
    const w = await world();
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    const res = await w.list("", WRONG);
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ error: "unauthorized" });
    expect(errors.mock.calls).toEqual([
      ["authtempo: operator route unauthorized", "GET /operator/outbound", "secret_mismatch"],
    ]);
  });

  it("answers 429 to the 121st call of an hour from one IP (row 12)", async () => {
    const w = await world();
    for (let i = 0; i < 120; i++) expect((await w.list()).status).toBe(200);
    const res = await w.list();
    expect(res.status).toBe(429);
    expect(await res.json()).toEqual({ error: "rate_limited" });
  });

  it("answers 400 invalid_body to another query key or a bad cursor (row 14, H16)", async () => {
    const w = await world();
    const bad = [
      "?kind=sso",
      "?cursor=",
      "?cursor=nope",
      "?cursor=social%3Ax",
      "?cursor=social%3A01",
      "?cursor=otlp%3A1",
      "?cursor=sso%3A",
      "?cursor=sso%3Aa%01b",
      `?cursor=sso%3A${"a".repeat(65)}`,
      `?cursor=sso%3A${"a".repeat(124)}`,
      "?cursor=social%3A0&cursor=social%3A1",
    ];
    for (const query of bad) {
      const res = await w.list(query);
      expect({ query, status: res.status, body: await res.json() }).toEqual({
        query,
        status: 400,
        body: { error: "invalid_body" },
      });
    }
  });

  it("answers 404 with no operator (row 15)", async () => {
    const w = await world({}, { operator: false });
    const res = await w.list();
    expect(res.status).toBe(404);
    expect(await res.json()).toEqual({ error: "not_found" });
  });
});

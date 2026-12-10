import { describe, expect, it } from "vitest";
import { defaultConsentPage } from "../src/http/consent-page.js";
import { consentPagePolicy } from "../src/http/csp.js";
import {
  DEVICE_WARNING,
  type DevicePageInput,
  defaultDevicePage,
} from "../src/http/device-page.js";
import { makeAuth } from "./helpers.js";

const input = {
  action: "/auth/oauth/authorize",
  appName: "Acme & Co",
  clientName: `Evil "client" <b>`,
  clientId: "cl_x",
  redirectTo: "https://client.example.com",
  email: "ada@example.com",
  scopes: [{ name: "mcp:read", description: "Read <your> documents" }],
  resource: "https://api.example.com/mcp",
  otherResources: [] as string[],
  fields: { client_id: "cl_x", state: `"><script>` },
};

/** The consent step of the device page, with the values of the consent page. */
const deviceInput: Extract<DevicePageInput, { step: "consent" }> = {
  step: "consent",
  action: "/auth/oauth/device",
  appName: "Acme & Co",
  email: "ada@example.com",
  clientName: "Living room TV",
  clientId: "cl_x",
  userCode: "ABCD-EFGH",
  scopes: [{ name: "mcp:read", description: "Read <your> documents" }],
  resource: "https://api.example.com/mcp",
  otherResources: [],
  warning: DEVICE_WARNING,
  fields: { user_code: "ABCD-EFGH" },
};

describe("the consent page (plan 9g)", () => {
  it("escapes every value, posts the fields back, and offers allow and deny with no script", () => {
    const html = defaultConsentPage(input);
    expect(html).toContain("Evil &quot;client&quot; &lt;b&gt;");
    expect(html).toContain("Read &lt;your&gt; documents");
    expect(html).toContain('<input type="hidden" name="state" value="&quot;&gt;&lt;script&gt;">');
    expect(html).toContain('<input type="hidden" name="client_id" value="cl_x">');
    expect(html).toContain('<form method="post" action="/auth/oauth/authorize">');
    expect(html).toContain('<button type="submit" name="decision" value="allow">Allow</button>');
    expect(html).toContain('<button type="submit" name="decision" value="deny">Deny</button>');
    expect(html).toContain("Signed in as ada@example.com");
    expect(html).toContain("After your answer, the browser goes to https://client.example.com.");
    expect(html).not.toContain("<script");
    expect(html).not.toContain("<b>");
  });

  it("label (final review of plan 14c, items 5 and 25): the heading names no client; the client name stands in its own frame and <bdi> after the label that says the client gives it; the id after its label", () => {
    const html = defaultConsentPage({ ...input, clientName: "Your bank" });
    expect(html).toContain("<title>Allow a client to use your Acme &amp; Co account?</title>");
    expect(html).toContain("<h1>Allow a client to use your Acme &amp; Co account?</h1>");
    expect(html.split("Your bank")).toHaveLength(2);
    expect(html).toContain(
      '<p class="label">The client gives its own name:</p>\n<div class="chosen"><bdi>Your bank</bdi></div>',
    );
    expect(html).toContain(
      '<p class="label">Client id:</p>\n<div class="chosen"><code><bdi>cl_x</bdi></code></div>',
    );
    // Both client lines come before the scopes: core's text follows them.
    expect(html.indexOf("Client id:")).toBeLessThan(html.indexOf("It asks to:"));
    expect(html.match(/<div class="chosen">/g)).toHaveLength(2);
  });

  it("bidi (items 5 and 23): a client name loses U+202E and U+2028; a name of no visible character, and the id given as the name, get the fixed sentence", () => {
    const html = defaultConsentPage({ ...input, clientName: "‮knab ruoY " });
    expect(html.includes("‮")).toBe(false);
    expect(html.includes(" ")).toBe(false);
    expect(html).toContain("<bdi>knab ruoY</bdi>");
    // The route gives the client id as the name when the client gave none.
    for (const clientName of ["ㅤᅟ", "  ", input.clientId]) {
      const none = defaultConsentPage({ ...input, clientName });
      expect(none, JSON.stringify(clientName)).toContain("<p>This client gave no name.</p>");
      expect(none, JSON.stringify(clientName)).not.toContain("gives its own name");
      expect(none.match(/<div class="chosen">/g), JSON.stringify(clientName)).toHaveLength(1);
    }
  });

  it("clip (item 25): the card and each frame break a long value; a client id of 2048 characters stays in its frame", () => {
    const id = `https://client.example.com/${"a".repeat(2048 - 27)}`;
    const html = defaultConsentPage({ ...input, clientName: id, clientId: id });
    expect(html).toMatch(/\nmain \{[^}]*overflow-wrap: anywhere;/);
    expect(html).toMatch(/\n\.chosen \{[^}]*overflow-wrap: anywhere; overflow: auto; max-height:/);
    expect(html).toContain(`<div class="chosen"><code><bdi>${id}</bdi></code></div>`);
  });

  it("names the resource of the request, and the other resources that the same consent covers (review M-3)", () => {
    const one = defaultConsentPage(input);
    expect(one).toContain("For <code>https://api.example.com/mcp</code>.</p>");
    expect(one).not.toContain("may also use");
    const many = defaultConsentPage({
      ...input,
      otherResources: ["https://api.example.com/files", "https://x.example.com/<b>"],
    });
    expect(many).toContain(
      "For <code>https://api.example.com/mcp</code>. If you allow, it may also use these scopes at <code>https://api.example.com/files</code>, <code>https://x.example.com/&lt;b&gt;</code> with no new question.</p>",
    );
  });

  it("device page (final review of plan 14c, items 5 and 25): the heading names no client; the warning, then the client lines with the label, the <bdi>, the strip, and the frame", () => {
    const html = defaultDevicePage({ ...deviceInput, clientName: "‮Your bank" });
    expect(html).toContain("<title>Allow a device to use your Acme &amp; Co account?</title>");
    expect(html).toContain("<h1>Allow a device to use your Acme &amp; Co account?</h1>");
    expect(html.includes("‮")).toBe(false);
    expect(html).toContain(
      '<p class="label">The client gives its own name:</p>\n<div class="chosen"><bdi>Your bank</bdi></div>',
    );
    expect(html).toContain(
      '<p class="label">Client id:</p>\n<div class="chosen"><code><bdi>cl_x</bdi></code></div>',
    );
    const warning = html.indexOf(DEVICE_WARNING);
    expect(warning).toBeGreaterThan(html.indexOf("<h1>"));
    expect(warning).toBeLessThan(html.indexOf("The client gives its own name:"));
    expect(html.indexOf("Client id:")).toBeLessThan(html.indexOf("It asks to:"));
    expect(html).toMatch(/\nmain \{[^}]*overflow-wrap: anywhere;/);
    expect(html).toMatch(/\n\.chosen \{[^}]*overflow-wrap: anywhere; overflow: auto; max-height:/);
    for (const clientName of ["ㅤ", deviceInput.clientId]) {
      const none = defaultDevicePage({ ...deviceInput, clientName });
      expect(none, JSON.stringify(clientName)).toContain("<p>This client gave no name.</p>");
      expect(none.match(/<div class="chosen">/g), JSON.stringify(clientName)).toHaveLength(1);
    }
  });

  it("adds the redirect's origin or scheme to form-action, and nothing for an IPv6 literal", () => {
    const { config } = makeAuth();
    expect(consentPagePolicy(config, "https://client.example.com/cb?x=1")).toBe(
      "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https://app.example.com https://client.example.com; base-uri 'none'; frame-ancestors 'none'",
    );
    expect(consentPagePolicy(config, "com.example.app:/cb")).toContain(
      "form-action 'self' https://app.example.com com.example.app:;",
    );
    expect(consentPagePolicy(config, "http://[::1]:9/cb")).toContain(
      "form-action 'self' https://app.example.com;",
    );
  });
});

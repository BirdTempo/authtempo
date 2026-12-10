import { describe, expect, it } from "vitest";
import { type ApprovalPageInput, defaultApprovalPage } from "../src/http/approve-page.js";

/**
 * The approve page of core (plan 14c Task 6, contract section 6, ruling
 * A17). The page has three steps and no script. Each value that an agent or
 * a client chose is text: the agent name and the purpose (the delegation),
 * the client name and id (the registration), and the tool and the summary
 * (the ask). The page escapes each of them.
 */

/** A value with markup, both quotes, an entity, and a `javascript:` text. */
const HOSTILE = `<img src=x onerror="alert(1)">'&amp;javascript:alert(2)`;
const ESCAPED = "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;&#39;&amp;amp;javascript:alert(2)";

const ASK: Extract<ApprovalPageInput, { step: "ask" }> = {
  step: "ask",
  action: "/auth/oauth/approve",
  appName: "Example",
  email: "ada@example.com",
  clientName: "Mail app",
  clientId: "cl_mail",
  agentName: "sorter",
  purpose: "sort mail",
  tool: "save",
  summary: "Save the draft",
  expiresAt: new Date("2026-01-01T00:10:00.000Z"),
  fields: { id: "aa_01KCM0000000000000000000AA" },
};

/** The attribute values of each tag of `html`. */
function attributeValues(html: string): string[] {
  return [...html.matchAll(/="([^"]*)"/g)].map((m) => m[1] ?? "");
}

describe("defaultApprovalPage (plan 14c Task 6)", () => {
  it("ask: shows the agent, the client name and id, the purpose, the tool, the summary, the end time, and the address, with one form of the hidden id and two decisions", () => {
    const html = defaultApprovalPage(ASK);
    for (const text of [
      "sorter",
      "Mail app",
      "cl_mail",
      "sort mail",
      "<code><bdi>save</bdi></code>",
      "Save the draft",
      "Thu, 01 Jan 2026 00:10:00 GMT",
      "Signed in as ada@example.com.",
    ])
      expect(html, text).toContain(text);
    expect(html.match(/<form /g)).toHaveLength(1);
    expect(html).toContain('<form method="post" action="/auth/oauth/approve">');
    expect(html).toContain('<input type="hidden" name="id" value="aa_01KCM0000000000000000000AA">');
    expect(html).toContain('<button type="submit" name="decision" value="allow">');
    expect(html).toContain('<button type="submit" name="decision" value="deny">');
    expect(html).toContain('<meta name="referrer" content="strict-origin">');
    expect(html).toContain('<meta name="robots" content="noindex">');
  });

  it("ask: a user with no address and an ask with no summary: the page names no address and says that no summary came", () => {
    const html = defaultApprovalPage({ ...ASK, email: null, summary: null });
    expect(html).toContain("Signed in.");
    expect(html).not.toContain("Signed in as");
    expect(html).toContain("The app gave no summary of this call.");
    expect(html).not.toContain("What the app says this call does:");
  });

  it("bdi: each of the six values that a client or an agent chose stands in its own <bdi> element, after a fixed label that says who chose it (ruling A37 (3))", () => {
    const html = defaultApprovalPage(ASK);
    for (const value of ["Mail app", "cl_mail", "sorter", "sort mail", "save", "Save the draft"])
      expect(html, value).toContain(`<bdi>${value}</bdi>`);
    expect(html.match(/<bdi>/g)).toHaveLength(6);
    expect(html).toContain("The client gives its own name: <strong><bdi>Mail app</bdi></strong>");
    expect(html).toContain("Client id: <code><bdi>cl_mail</bdi></code>");
    expect(html).not.toContain("This client gave no name.");
    expect(html).toContain("The agent calls itself <strong><bdi>sorter</bdi></strong>.");
    expect(html).toContain("The agent states its purpose: <bdi>sort mail</bdi>");
    expect(html).toContain("What the app says this call does: <bdi>Save the draft</bdi>");
    // The purpose is in its own paragraph, never on the line of the summary.
    expect(html).not.toMatch(/Save the draft<\/bdi>[^<]*<bdi>sort mail/);
  });

  it("bidi: a client name with U+202E or U+2028 loses the character on the page and stays inside <bdi> (ruling A37 (3))", () => {
    for (const mark of ["‮", " "]) {
      const html = defaultApprovalPage({ ...ASK, clientName: `${mark}elif_daer loot${mark}` });
      expect(html.includes("‮"), JSON.stringify(mark)).toBe(false);
      expect(html.includes(" "), JSON.stringify(mark)).toBe(false);
      expect(html).toContain("<bdi>elif_daer loot</bdi>");
    }
  });

  it("no name: a client with no name, and a name of only U+202E characters, get the fixed sentence, no empty element, and no name label; the id line stays", () => {
    for (const clientName of [null, "‮‮‮"]) {
      const html = defaultApprovalPage({ ...ASK, clientName });
      const name = JSON.stringify(clientName);
      expect(html, name).toContain("This client gave no name.");
      expect(html, name).not.toContain("<bdi></bdi>");
      expect(html, name).not.toContain("gives its own name");
      expect(html.includes("‮"), name).toBe(false);
      expect(html, name).toContain("Client id: <code><bdi>cl_mail</bdi></code>");
      // The client name has no element: five values in their own <bdi>.
      expect(html.match(/<bdi>/g), name).toHaveLength(5);
    }
  });

  it("name label: the label comes before the name in the page bytes, and a name that holds the label text stays inside its own <bdi> after the real label", () => {
    const html = defaultApprovalPage(ASK);
    const label = html.indexOf("The client gives its own name:");
    expect(label).toBeGreaterThanOrEqual(0);
    expect(label).toBeLessThan(html.indexOf("<bdi>Mail app</bdi>"));
    const fake = "The client gives its own name: Bank";
    const spoof = defaultApprovalPage({ ...ASK, clientName: fake });
    const real = spoof.indexOf("The client gives its own name:");
    const inside = spoof.indexOf(`<bdi>${fake}</bdi>`);
    expect(inside).toBeGreaterThan(real);
    expect(spoof.indexOf("The client gives its own name:", real + 1)).toBe(inside + "<bdi>".length);
  });

  it("arguments: the page says what it shows and what it does not show, and never claims an exact action (ruling A37 (1))", () => {
    const html = defaultApprovalPage(ASK);
    for (const sentence of [
      "This page shows the tool and a summary of the call that the app gave.",
      "This page does not show the arguments of the call.",
      "An allow is for one call with the arguments that the agent sent.",
      "Another call needs a new approval.",
    ])
      expect(html, sentence).toContain(sentence);
    expect(html.toLowerCase()).not.toContain("exact action");
  });

  it("escape: each value that an agent or a client chose is escaped: markup, quotes, and a javascript: text stay text", () => {
    const fields = ["agentName", "purpose", "tool", "summary", "clientName", "clientId"] as const;
    for (const field of fields) {
      const html = defaultApprovalPage({ ...ASK, [field]: HOSTILE });
      expect(html, field).toContain(ESCAPED);
      expect(html, field).not.toContain("<img");
      expect(html, field).not.toContain('"alert(1)"');
      // The value is never an attribute: a javascript: text can be no link or source.
      for (const value of attributeValues(html)) expect(value, field).not.toContain("javascript:");
    }
    const html = defaultApprovalPage({ ...ASK, appName: HOSTILE, fields: { id: HOSTILE } });
    expect(html).not.toContain("<img");
    expect(html).toContain(`value="${ESCAPED}"`);
  });

  it("no script: no step has a script, an event handler, a link, a frame, or a remote source", () => {
    const pages = [
      defaultApprovalPage(ASK),
      defaultApprovalPage({ step: "done", appName: "Example", decision: "allow" }),
      defaultApprovalPage({ step: "done", appName: "Example", decision: "deny" }),
      defaultApprovalPage({ step: "gone", appName: "Example" }),
    ];
    for (const html of pages) {
      expect(html.toLowerCase()).not.toContain("<script");
      expect(html).not.toMatch(/\son[a-z]+=/i);
      expect(html).not.toMatch(/<(a|iframe|img|link|object|embed)\b/i);
      expect(html).not.toMatch(/\s(href|src)=/i);
    }
  });

  it("done: the allow and the deny each say the decision; neither has a form", () => {
    const allow = defaultApprovalPage({ step: "done", appName: "Example", decision: "allow" });
    const deny = defaultApprovalPage({ step: "done", appName: "Example", decision: "deny" });
    expect(allow).toContain("You allowed the action. The agent can run it one time.");
    expect(deny).toContain("You denied the action. The agent cannot run it.");
    for (const html of [allow, deny])
      expect(html).toContain("You can close this page and go back to the agent.");
    expect(allow).not.toContain("<form");
    expect(deny).not.toContain("<form");
    expect(allow).not.toContain("<bdi>");
  });

  it("gone: one page with no form, which names no reason", () => {
    const html = defaultApprovalPage({ step: "gone", appName: "Example" });
    expect(html).toContain("This approval is not open.");
    expect(html).not.toContain("<form");
  });
});

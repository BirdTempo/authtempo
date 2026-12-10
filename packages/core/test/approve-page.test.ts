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
  // Plan 14d: mode "none" and no nonce give the page of 0.7.0.
  presence: { mode: "none", ready: true, hasPasskey: false, until: null, passkeyReadyAt: null },
  nonce: null,
};
const END = "Thu, 01 Jan 2026 00:10:00 GMT";

/** The attribute values of each tag of `html`. */
function attributeValues(html: string): string[] {
  return [...html.matchAll(/="([^"]*)"/g)].map((m) => m[1] ?? "");
}

/** The open tag of a frame: the one block element that holds one chosen value. */
const FRAME_OPEN = '<div class="chosen">';

/**
 * Each frame of `html`, in the order of the bytes: where it starts and ends, and its inner
 * text. A frame holds no element that closes a `div`, so the first `</div>` ends it.
 */
function framesOf(html: string): { start: number; end: number; inner: string }[] {
  return [...html.matchAll(/<div class="chosen">([\s\S]*?)<\/div>/g)].map((m) => ({
    start: m.index,
    end: m.index + m[0].length,
    inner: m[1] ?? "",
  }));
}

/** `html` with each frame removed: the text that core itself writes. */
function outsideFrames(html: string): string {
  return html.replace(/<div class="chosen">[\s\S]*?<\/div>/g, "");
}

/** The labels of the framed values of the ask step, in the order of the page. */
const LABELS = [
  "The client gives its own name:",
  "Client id:",
  "The agent asks to run one call of this tool:",
  "What the app says this call does:",
  "The agent calls itself:",
  "The agent states its purpose:",
];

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
      END,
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
    // The summary has no frame: five values in their own frames.
    expect(framesOf(html)).toHaveLength(5);
  });

  it("order (final review, item 22): core's own facts first: the heading, the address, the client lines, the tool, the summary, then the claims of the agent, the sentences, the end time, and the form", () => {
    const html = defaultApprovalPage(ASK);
    const frames = framesOf(html);
    expect(frames.map((f) => f.inner)).toEqual([
      "<bdi>Mail app</bdi>",
      "<code><bdi>cl_mail</bdi></code>",
      "<code><bdi>save</bdi></code>",
      "<bdi>Save the draft</bdi>",
      "<bdi>sorter</bdi>",
      "<bdi>sort mail</bdi>",
    ]);
    const at = (text: string) => {
      const i = html.indexOf(text);
      expect(i, text).toBeGreaterThanOrEqual(0);
      return i;
    };
    const order = [
      at("<h1>Allow an agent action on your Example account?</h1>"),
      at("Signed in as ada@example.com."),
      ...LABELS.flatMap((label, i) => [at(label), frames[i]?.start ?? -1]),
      at("This page does not show the arguments of the call."),
      at(`Decide before ${END}.`),
      at("<form "),
    ];
    expect(order).toEqual([...order].sort((x, y) => x - y));
  });

  it("frames (final review, item 22): each of the six chosen values stands in its own frame; each label is outside its frame and before it in the bytes", () => {
    const html = defaultApprovalPage(ASK);
    const frames = framesOf(html);
    expect(frames).toHaveLength(6);
    expect(html.split(FRAME_OPEN)).toHaveLength(7);
    const outside = outsideFrames(html);
    for (const [i, label] of LABELS.entries()) {
      const frame = frames[i];
      if (frame === undefined) throw new Error(`no frame ${i}`);
      // The label is core's text: it shows one time, outside each frame.
      expect(outside.split(label), label).toHaveLength(2);
      for (const f of frames) expect(f.inner, label).not.toContain(label);
      // The label comes right before its frame: no other frame is between them.
      const labelAt = html.lastIndexOf(label, frame.start);
      expect(labelAt, label).toBeGreaterThanOrEqual(0);
      expect(
        frames.filter((f) => f.start > labelAt && f.start < frame.start),
        label,
      ).toEqual([]);
    }
    // Each value keeps its own <bdi>: one in each frame, and none outside.
    for (const f of frames) expect(f.inner.match(/<bdi>/g)).toHaveLength(1);
    expect(outside).not.toContain("<bdi>");
  });

  it("spoof (final review, item 22, M3): a purpose that holds the text of the client lines stays inside the frame of the purpose, after the real client lines", () => {
    const fake =
      "sort mail. The client gives its own name: Google. Client id: https://accounts.google.com/c.";
    for (const field of ["purpose", "summary", "agentName"] as const) {
      const html = defaultApprovalPage({ ...ASK, [field]: fake });
      const frames = framesOf(html);
      const holder = frames.find((f) => f.inner.includes(fake));
      if (holder === undefined) throw new Error(`${field}: no frame holds the value`);
      // The real client lines: the first label of each, each outside the frames, before the
      // frame of the real name and the real id.
      const name = html.indexOf("The client gives its own name:");
      const id = html.indexOf("Client id:");
      expect(name, field).toBeLessThan(frames[0]?.start ?? -1);
      expect(id, field).toBeLessThan(frames[1]?.start ?? -1);
      expect(frames[0]?.inner, field).toBe("<bdi>Mail app</bdi>");
      expect(frames[1]?.inner, field).toBe("<code><bdi>cl_mail</bdi></code>");
      // The copy is after the real id frame, and only inside its own frame.
      expect(holder.start, field).toBeGreaterThan(frames[1]?.end ?? Number.POSITIVE_INFINITY);
      expect(outsideFrames(html), field).not.toContain("Google");
      expect(outsideFrames(html).split("Client id:"), field).toHaveLength(2);
    }
  });

  it("clip (final review, item 23): the style of a frame has a border, a background, padding, overflow-wrap anywhere, a clip of the overflow, and a max height", () => {
    const html = defaultApprovalPage(ASK);
    const rule = /\n\.chosen \{([^}]*)\}/.exec(html)?.[1] ?? "";
    for (const decl of [
      "border: 1px solid",
      "background:",
      "padding:",
      "overflow-wrap: anywhere;",
      "overflow: auto;",
      "max-height:",
    ])
      expect(rule, decl).toContain(decl);
    // The one <style> element holds the rule: the CSP allows inline style, and no script.
    expect(html.match(/<style>/g)).toHaveLength(1);
  });

  it("bdi: each of the six values that a client or an agent chose stands in its own <bdi> element, after a fixed label that says who chose it (ruling A37 (3))", () => {
    const html = defaultApprovalPage(ASK);
    for (const value of ["Mail app", "cl_mail", "sorter", "sort mail", "save", "Save the draft"])
      expect(html, value).toContain(`<bdi>${value}</bdi>`);
    expect(html.match(/<bdi>/g)).toHaveLength(6);
    expect(html).toContain(
      `<p class="label">The client gives its own name:</p>\n${FRAME_OPEN}<bdi>Mail app</bdi></div>`,
    );
    expect(html).toContain(
      `<p class="label">Client id:</p>\n${FRAME_OPEN}<code><bdi>cl_mail</bdi></code></div>`,
    );
    expect(html).not.toContain("This client gave no name.");
    expect(html).toContain(
      `<p class="label">The agent calls itself:</p>\n${FRAME_OPEN}<bdi>sorter</bdi></div>`,
    );
    expect(html).toContain(
      `<p class="label">The agent states its purpose:</p>\n${FRAME_OPEN}<bdi>sort mail</bdi></div>`,
    );
    expect(html).toContain(
      `<p class="label">What the app says this call does:</p>\n${FRAME_OPEN}<bdi>Save the draft</bdi></div>`,
    );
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
      expect(html, name).toContain(`Client id:</p>\n${FRAME_OPEN}<code><bdi>cl_mail</bdi></code>`);
      // The client name has no element: five values in their own <bdi> and frames.
      expect(html.match(/<bdi>/g), name).toHaveLength(5);
      expect(framesOf(html), name).toHaveLength(5);
    }
  });

  it("no visible name (final review, item 23): a name of white space, Hangul fillers, combining marks, or other characters that draw nothing counts as no name", () => {
    for (const clientName of ["   ", "ㅤᅟ", "ᅠﾠ", "́́́", " 　\t", "͏️­", "ㅤ ́‮"]) {
      const html = defaultApprovalPage({ ...ASK, clientName });
      const name = JSON.stringify(clientName);
      expect(html, name).toContain("This client gave no name.");
      expect(html, name).not.toContain("gives its own name");
      expect(framesOf(html), name).toHaveLength(5);
    }
    // One character that draws makes a name: the rest of the text stays as it came.
    const html = defaultApprovalPage({ ...ASK, clientName: "ㅤxㅤ" });
    expect(html).toContain(`${FRAME_OPEN}<bdi>ㅤxㅤ</bdi></div>`);
    expect(html).not.toContain("This client gave no name.");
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
      // A value cannot close its frame: the six frames stay.
      expect(framesOf(html), field).toHaveLength(6);
    }
    const html = defaultApprovalPage({ ...ASK, appName: HOSTILE, fields: { id: HOSTILE } });
    expect(html).not.toContain("<img");
    expect(html).toContain(`value="${ESCAPED}"`);
  });

  it("no script outside the passkey state (plan 14d Task 3): each other step and state has no script, no event handler, no link, no frame, and no remote source; the passkey state has none outside its one script", () => {
    const at = ASK.expiresAt;
    const until = new Date("2026-12-10T10:05:00.000Z");
    const pages = [
      defaultApprovalPage(ASK),
      defaultApprovalPage({
        ...ASK,
        presence: { mode: "fresh", ready: true, hasPasskey: false, until, passkeyReadyAt: null },
      }),
      defaultApprovalPage({
        ...ASK,
        presence: { mode: "fresh", ready: false, hasPasskey: false, until, passkeyReadyAt: null },
      }),
      defaultApprovalPage({
        ...ASK,
        presence: {
          mode: "passkey",
          ready: false,
          hasPasskey: false,
          until: null,
          passkeyReadyAt: null,
        },
      }),
      defaultApprovalPage({
        ...ASK,
        presence: {
          mode: "passkey",
          ready: true,
          hasPasskey: true,
          until: null,
          passkeyReadyAt: null,
        },
      }),
      // Rule A (extension Task 10): a young passkey, with a nonce that the page must not use.
      defaultApprovalPage({
        ...ASK,
        presence: {
          mode: "passkey",
          ready: false,
          hasPasskey: false,
          until: null,
          passkeyReadyAt: new Date("2026-01-02T00:00:00.000Z"),
        },
        nonce: "N0",
      }),
      defaultApprovalPage({ step: "done", appName: "Example", decision: "allow", expiresAt: at }),
      defaultApprovalPage({ step: "done", appName: "Example", decision: "deny", expiresAt: at }),
      defaultApprovalPage({ step: "gone", appName: "Example" }),
    ];
    const passkey = defaultApprovalPage({
      ...ASK,
      presence: {
        mode: "passkey",
        ready: true,
        hasPasskey: true,
        until: null,
        passkeyReadyAt: null,
      },
      nonce: "N0",
    });
    expect(passkey.match(/<script/g)).toHaveLength(1);
    pages.push(passkey.replace(/<script[\s\S]*?<\/script>/, ""));
    for (const html of pages) {
      expect(html.toLowerCase()).not.toContain("<script");
      expect(html).not.toMatch(/\son[a-z]+=/i);
      expect(html).not.toMatch(/<(a|iframe|img|link|object|embed)\b/i);
      expect(html).not.toMatch(/\s(href|src)=/i);
    }
  });

  it("done (final review, item 21; re-review N2): the allow gives the end time of the one run, and the deny says that the app does not ask again for this call before the end time; neither has a form", () => {
    const at = ASK.expiresAt;
    const allow = defaultApprovalPage({
      step: "done",
      appName: "Example",
      decision: "allow",
      expiresAt: at,
    });
    const deny = defaultApprovalPage({
      step: "done",
      appName: "Example",
      decision: "deny",
      expiresAt: at,
    });
    expect(allow).toContain("<h1>You allowed the action.</h1>");
    expect(allow).toContain(`<p>The agent can run this call one time, before ${END}.</p>`);
    expect(deny).toContain("<h1>You denied the action.</h1>");
    // Ruling A55 (3): a deny binds to one grant, "this access of the agent". A child grant that
    // this grant delegates to can ask for the same call, so the page says so.
    expect(deny).toContain(
      `<p>For this access of the agent, Example does not ask you again for this call before ${END}. An agent that this agent gives work to has its own access, and it can ask you for the same call.</p>`,
    );
    // A deny holds to its end only. A clear of the taint, `approval: "never"`, or a call with no
    // details needs no approval and never reads the denied row: no line says that the call is
    // denied or cannot run.
    expect(deny).not.toContain("is denied");
    expect(deny).not.toContain("cannot run");
    expect(allow).not.toContain("cannot run");
    for (const html of [allow, deny])
      expect(html).toContain("You can close this page and go back to the agent.");
    expect(allow).not.toContain("<form");
    expect(deny).not.toContain("<form");
    expect(allow).not.toContain("<bdi>");
  });

  it("gone (final review, item 21): one page with no form; it names each cause: unknown, decided, ended, of another account, or an ended access of the agent", () => {
    const html = defaultApprovalPage({ step: "gone", appName: "Example" });
    expect(html).toContain("<h1>This approval is not open.</h1>");
    expect(html).toContain(
      "<p>The approval does not exist, is decided, has ended, or is for another account. Or the access of the agent ended. You can close this page.</p>",
    );
    expect(html).not.toContain("<form");
  });
});

describe("defaultApprovalPage, the step prove (plan 14d Task 0, ruling P13)", () => {
  const RETRY = "/auth/oauth/approve?id=aa_01KCM0000000000000000000AA";
  const prove = (mode: "fresh" | "passkey", appName = "Acme", retry = RETRY) =>
    defaultApprovalPage({ step: "prove", appName, mode, retry });
  /** The one link of the step: back to the page of the same approval. */
  const LINK = `<p><a href="/auth/oauth/approve?id=aa_01KCM0000000000000000000AA">Open the approval again</a></p>`;

  it("prove fresh: one heading, a paragraph that says to confirm in the app and load the page again, the link, no form, no script", () => {
    const html = prove("fresh");
    expect(html.split("<h1>")).toHaveLength(2);
    expect(html).toContain("<h1>The allow did not count.</h1>");
    expect(html).toContain(
      "<p>An allow needs a recent confirmation that it is you. The action is not allowed, and the approval stays open. Confirm that it is you in Acme: sign in again, or use the re-authentication of the app. Then load this page again.</p>",
    );
    // Review M2: the text names no method of a confirmation.
    expect(html).not.toMatch(/password|passkey|email code/i);
    expect(html).toContain(LINK);
    expect(html).not.toContain("<form");
    expect(html.toLowerCase()).not.toContain("<script");
  });

  it("prove passkey: a paragraph that is true for no passkey proof and for a failed one, the link, no form, no script", () => {
    const html = prove("passkey");
    expect(html.split("<h1>")).toHaveLength(2);
    expect(html).toContain("<h1>The allow did not count.</h1>");
    // Review M3: the step answers both `approval_presence_required` and `approval_presence_failed`.
    expect(html).toContain(
      "<p>An allow needs a confirmation with a passkey of your account. The confirmation did not arrive, or it did not pass. The action is not allowed, and the approval stays open. Open the approval again to try one more time, or to deny.</p>",
    );
    expect(html).toContain(LINK);
    expect(html).not.toContain("Confirm that it is you in");
    expect(html).not.toContain("<form");
    expect(html.toLowerCase()).not.toContain("<script");
  });

  it("prove escape: the app name and the link are escaped", () => {
    const html = prove("fresh", HOSTILE, `/a?x="><b>`);
    expect(html).not.toContain("<img");
    expect(html).toContain(ESCAPED);
    expect(html).toContain('<a href="/a?x=&quot;&gt;&lt;b&gt;">');
  });
});

describe("defaultApprovalPage, the presence states of the step ask (plan 14d Task 3, contract section 6)", () => {
  // Five minutes before the end of the approval (`ASK.expiresAt`): the window ends first.
  const UNTIL = new Date("2026-01-01T00:05:00.000Z");
  const FRESH: Extract<ApprovalPageInput, { step: "ask" }> = {
    ...ASK,
    presence: { mode: "fresh", ready: true, hasPasskey: false, until: UNTIL, passkeyReadyAt: null },
  };
  const STALE: Extract<ApprovalPageInput, { step: "ask" }> = {
    ...ASK,
    presence: {
      mode: "fresh",
      ready: false,
      hasPasskey: false,
      until: UNTIL,
      passkeyReadyAt: null,
    },
  };
  const PASSKEY: Extract<ApprovalPageInput, { step: "ask" }> = {
    ...ASK,
    presence: { mode: "passkey", ready: true, hasPasskey: true, until: null, passkeyReadyAt: null },
    nonce: "N0",
  };
  const NO_PASSKEY: Extract<ApprovalPageInput, { step: "ask" }> = {
    ...ASK,
    presence: {
      mode: "passkey",
      ready: false,
      hasPasskey: false,
      until: null,
      passkeyReadyAt: null,
    },
  };
  const ALLOW = '<button type="submit" name="decision" value="allow">Allow one time</button>';
  const DENY = '<button type="submit" name="decision" value="deny">Deny</button>';
  const UNTIL_LINE =
    '<p class="small">You can allow with no new sign-in before Thu, 01 Jan 2026 00:05:00 GMT.</p>';

  /** The text from the open tag of the one script to the end of its close tag. */
  function scriptOf(html: string): string {
    const start = html.indexOf("<script");
    const end = html.indexOf("</script>");
    if (start < 0 || end < start) throw new Error("no script");
    return html.slice(start, end + "</script>".length);
  }

  /** The frames and labels of ruling A37 hold in each state: six frames, each label outside. */
  function expectFrames(html: string, label: string): void {
    expect(
      framesOf(html).map((f) => f.inner),
      label,
    ).toEqual([
      "<bdi>Mail app</bdi>",
      "<code><bdi>cl_mail</bdi></code>",
      "<code><bdi>save</bdi></code>",
      "<bdi>Save the draft</bdi>",
      "<bdi>sorter</bdi>",
      "<bdi>sort mail</bdi>",
    ]);
    for (const l of LABELS) expect(outsideFrames(html).split(l), `${label}: ${l}`).toHaveLength(2);
  }

  it("fresh ready: the page of mode none with one more line that gives the end of the window in the toUTCString form; the two buttons; no script", () => {
    const html = defaultApprovalPage(FRESH);
    expect(html).toContain(ALLOW);
    expect(html).toContain(DENY);
    expect(html.split(UNTIL_LINE)).toHaveLength(2);
    expect(html.replace(`${UNTIL_LINE}\n`, "")).toBe(defaultApprovalPage(ASK));
    expect(html.toLowerCase()).not.toContain("<script");
    expectFrames(html, "fresh ready");
  });

  it("fresh not ready: no allow; one paragraph that says to confirm in the app and load the page again; the Deny button; no script", () => {
    const html = defaultApprovalPage(STALE);
    expect(html).not.toContain('value="allow"');
    expect(html).not.toContain(UNTIL_LINE);
    expect(
      html.split(
        "<p>An allow needs a recent confirmation that it is you. Confirm that it is you in Example: sign in again, or use the re-authentication of the app. Then load this page again. You can deny now.</p>",
      ),
    ).toHaveLength(2);
    // Review M2: the paragraph names no method, as the step prove in mode fresh.
    expect(html).not.toMatch(/password|passkey|email code/i);
    expect(html).toContain(DENY);
    expect(html.match(/<form /g)).toHaveLength(1);
    expect(html.toLowerCase()).not.toContain("<script");
    expectFrames(html, "fresh not ready");
  });

  it("passkey: one script under the nonce; the Allow button needs the script; the hidden passkey field; a noscript block; the plain Deny button; a status line", () => {
    const html = defaultApprovalPage(PASSKEY);
    expect(html.split('<script nonce="N0">')).toHaveLength(2);
    expect(html.match(/<script/g)).toHaveLength(1);
    expect(html.match(/<\/script>/g)).toHaveLength(1);
    // The nonce stands only in the nonce attribute of the one script tag.
    expect(html.split("N0")).toHaveLength(2);
    // A button of the type "button" sends nothing with no script: only the script sends an allow.
    expect(html).toContain('<button type="button" id="allow">Allow with a passkey</button>');
    expect(html).not.toContain('value="allow"');
    expect(html.split('<input type="hidden" name="passkey" value="">')).toHaveLength(2);
    expect(html).toContain(
      "<noscript><p>An allow with a passkey needs scripts in your browser. You can deny with no scripts.</p></noscript>",
    );
    expect(html).toContain(DENY);
    expect(html).toContain('<p class="small" id="status" role="status"></p>');
    // The fields of the form stay: the script reads the id of the hidden field.
    expect(html).toContain('<input type="hidden" name="id" value="aa_01KCM0000000000000000000AA">');
    expect(html.match(/<form /g)).toHaveLength(1);
    expectFrames(html, "passkey");
  });

  it("passkey none: no allow; one paragraph that says an allow needs a passkey that you add in the app; the Deny button; no script", () => {
    const html = defaultApprovalPage(NO_PASSKEY);
    expect(html).not.toContain('value="allow"');
    expect(html).not.toContain('id="allow"');
    expect(
      html.split(
        "<p>An allow needs a passkey of your account. Add a passkey in Example, then load this page again. You can deny now.</p>",
      ),
    ).toHaveLength(2);
    expect(html).toContain(DENY);
    expect(html).not.toContain('name="passkey"');
    expect(html.toLowerCase()).not.toContain("<script");
    expectFrames(html, "passkey none");
  });

  it("page young (rule A, extension Task 10): ready at 2026-12-11T10:00:00Z, the approval ends at 2026-12-10T10:10:00Z: no allow, no script; one paragraph with the ready time and the end; the Deny button", () => {
    const young: Extract<ApprovalPageInput, { step: "ask" }> = {
      ...NO_PASSKEY,
      expiresAt: new Date("2026-12-10T10:10:00.000Z"),
      presence: { ...NO_PASSKEY.presence, passkeyReadyAt: new Date("2026-12-11T10:00:00.000Z") },
    };
    // A nonce changes nothing: the young state has no script.
    for (const nonce of [null, "N0"]) {
      const html = defaultApprovalPage({ ...young, nonce });
      const label = String(nonce);
      expect(html, label).not.toContain('value="allow"');
      expect(html, label).not.toContain('id="allow"');
      expect(html, label).not.toContain('name="passkey"');
      expect(html.toLowerCase(), label).not.toContain("<script");
      expect(html, label).not.toContain("N0");
      expect(
        html.split(
          "<p>A new passkey cannot confirm an allow yet. A passkey of your account can confirm an allow after Fri, 11 Dec 2026 10:00:00 GMT. This approval ends before then, so the agent must ask again later. If you did not add a passkey to your account, deny this action and contact the support of Example. You can deny now.</p>",
        ),
        label,
      ).toHaveLength(2);
      expect(html, label).not.toContain("Load this page again after that time.");
      expect(html, label).not.toContain("Your passkey");
      expect(html, label).not.toContain("Add a passkey in");
      expect(html, label).toContain(DENY);
      expectFrames(html, `young ${label}`);
    }
  });

  it("page young before the end (fix round M1, M5): ready at 2026-12-10T10:05:00Z, the approval ends at 2026-12-10T10:10:00Z: the paragraph tells the person to load the page again after that time, and warns of a passkey that the person did not add", () => {
    const html = defaultApprovalPage({
      ...NO_PASSKEY,
      expiresAt: new Date("2026-12-10T10:10:00.000Z"),
      presence: { ...NO_PASSKEY.presence, passkeyReadyAt: new Date("2026-12-10T10:05:00.000Z") },
    });
    expect(
      html.split(
        "<p>A new passkey cannot confirm an allow yet. A passkey of your account can confirm an allow after Thu, 10 Dec 2026 10:05:00 GMT. Load this page again after that time. If you did not add a passkey to your account, deny this action and contact the support of Example. You can deny now.</p>",
      ),
    ).toHaveLength(2);
    expect(html).not.toContain("This approval ends before then");
    expect(html).not.toContain("Your passkey");
    expect(html).not.toContain('value="allow"');
    expect(html.toLowerCase()).not.toContain("<script");
    expect(html).toContain(DENY);
  });

  it("page young, the edge of the end: a ready time 1 s before the end tells the person to load the page again; a ready time equal to the end says that the approval ends first", () => {
    const end = new Date("2026-12-10T10:10:00.000Z");
    for (const [readyAt, ends] of [
      [new Date("2026-12-10T10:09:59.000Z"), false],
      [end, true],
    ] as const) {
      const html = defaultApprovalPage({
        ...NO_PASSKEY,
        expiresAt: end,
        presence: { ...NO_PASSKEY.presence, passkeyReadyAt: readyAt },
      });
      const sentence = `A passkey of your account can confirm an allow after ${readyAt.toUTCString()}.`;
      const label = readyAt.toISOString();
      expect(html.split(sentence), label).toHaveLength(2);
      expect(
        html.includes("This approval ends before then, so the agent must ask again later."),
        label,
      ).toBe(ends);
      expect(html.includes("Load this page again after that time."), label).toBe(!ends);
    }
  });

  it("page young escape (fix round M5): the app name in the warning is escaped", () => {
    const html = defaultApprovalPage({
      ...NO_PASSKEY,
      appName: HOSTILE,
      presence: { ...NO_PASSKEY.presence, passkeyReadyAt: new Date("2026-01-01T00:05:00.000Z") },
    });
    expect(html).not.toContain("<img");
    expect(html).toContain(
      `If you did not add a passkey to your account, deny this action and contact the support of ${ESCAPED}.`,
    );
  });

  it("no nonce: a passkey and no nonce give no script and no allow (ruling D-R6: the route gives no nonce)", () => {
    const html = defaultApprovalPage({ ...PASSKEY, nonce: null });
    expect(html.toLowerCase()).not.toContain("<script");
    expect(html).not.toContain('value="allow"');
    expect(html).not.toContain('id="allow"');
    expect(html).not.toContain('name="passkey"');
    expect(
      html.split(
        "<p>An allow needs your passkey, and this page cannot ask for it now. Load this page again. You can deny now.</p>",
      ),
    ).toHaveLength(2);
    expect(html).toContain(DENY);
    expectFrames(html, "no nonce");
  });

  it("script fixed: two passkey inputs that differ in each value give the same script text", () => {
    const other: Extract<ApprovalPageInput, { step: "ask" }> = {
      ...PASSKEY,
      action: "/other/oauth/approve",
      appName: "Other",
      email: "bob@example.com",
      clientName: "Other app",
      clientId: "cl_other",
      agentName: "writer",
      purpose: "write mail",
      tool: "send",
      summary: "Send the draft",
      expiresAt: new Date("2026-02-02T00:00:00.000Z"),
      fields: { id: "aa_01KCM0000000000000000000BB" },
    };
    const one = defaultApprovalPage(PASSKEY);
    const two = defaultApprovalPage(other);
    expect(one).not.toBe(two);
    expect(scriptOf(two)).toBe(scriptOf(one));
  });

  it("script values (RF6): hostile client and agent values stay out of the script and stand escaped in their frames; the document holds one script", () => {
    const values = {
      clientName: "</script><script>alert(1)</script>",
      agentName: "‮evil",
      summary: `say "hi" and 'bye'`,
      purpose: "nonce-N0",
    };
    const html = defaultApprovalPage({ ...PASSKEY, ...values });
    const script = scriptOf(html);
    for (const [field, value] of Object.entries(values)) {
      expect(script, field).not.toContain(value);
      expect(script, field).not.toContain(escapeText(value));
    }
    expect(script).not.toContain("‮");
    expect(html.match(/<script/gi)).toHaveLength(1);
    expect(html.match(/<\/script>/gi)).toHaveLength(1);
    const inner = framesOf(html).map((f) => f.inner);
    expect(inner).toEqual([
      "<bdi>&lt;/script&gt;&lt;script&gt;alert(1)&lt;/script&gt;</bdi>",
      "<code><bdi>cl_mail</bdi></code>",
      "<code><bdi>save</bdi></code>",
      "<bdi>say &quot;hi&quot; and &#39;bye&#39;</bdi>",
      "<bdi>‮evil</bdi>",
      "<bdi>nonce-N0</bdi>",
    ]);
  });

  it("script text: it posts the id as JSON to the options path, runs the get ceremony, writes the JSON of the credential, and shows a failure as text", () => {
    const script = scriptOf(defaultApprovalPage(PASSKEY));
    for (const text of [
      '<script nonce="N0">',
      'form.getAttribute("action") + "/passkey/options"',
      'form.elements.namedItem("id")',
      'method: "POST"',
      'credentials: "same-origin"',
      'headers: { "content-type": "application/json" }',
      "body: JSON.stringify({ id: id })",
      "res.status !== 200",
      "PublicKeyCredential.parseRequestOptionsFromJSON",
      "navigator.credentials.get",
      "JSON.stringify(cred.toJSON())",
      'form.elements.namedItem("passkey")',
      "textContent",
      "allow.hidden = true",
      "form.submit()",
    ])
      expect(script, text).toContain(text);
    for (const text of ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval"])
      expect(script, text).not.toContain(text);
  });

  it("fresh window after the end (review M2): a window that ends after the approval, or at the same time, gives the end of the approval in the line", () => {
    for (const until of [
      new Date("2026-01-01T00:20:00.000Z"),
      new Date("2026-01-01T00:10:00.000Z"),
    ]) {
      const html = defaultApprovalPage({
        ...ASK,
        presence: { mode: "fresh", ready: true, hasPasskey: false, until, passkeyReadyAt: null },
      });
      const label = until.toISOString();
      expect(
        html.split(`<p class="small">You can allow with no new sign-in before ${END}.</p>`),
        label,
      ).toHaveLength(2);
      expect(html, label).not.toContain("Thu, 01 Jan 2026 00:20:00 GMT");
    }
  });

  it("fresh with no end (review M4): mode fresh, ready, and until null give the page of mode none, with no line", () => {
    const html = defaultApprovalPage({
      ...ASK,
      presence: {
        mode: "fresh",
        ready: true,
        hasPasskey: false,
        until: null,
        passkeyReadyAt: null,
      },
    });
    expect(html).not.toContain("You can allow with no new sign-in");
    expect(html).toBe(defaultApprovalPage(ASK));
  });

  it("nonce escape (review M4): a nonce with a quote stays inside its attribute", () => {
    const html = defaultApprovalPage({ ...PASSKEY, nonce: 'x" onload="1' });
    expect(html).toContain('<script nonce="x&quot; onload=&quot;1">');
    expect(html).not.toContain('onload="');
    expect(html.match(/<script/g)).toHaveLength(1);
  });

  it("nonce outside the passkey state (review M4): a nonce in mode none or fresh writes no script and changes no byte", () => {
    for (const input of [ASK, FRESH, STALE]) {
      const html = defaultApprovalPage({ ...input, nonce: "N0" });
      const label = `${input.presence.mode} ${input.presence.ready}`;
      expect(html.toLowerCase(), label).not.toContain("<script");
      expect(html, label).not.toContain("N0");
      expect(html, label).toBe(defaultApprovalPage({ ...input, nonce: null }));
    }
  });
});

/** The escaped form of a value, as the page writes it. */
function escapeText(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

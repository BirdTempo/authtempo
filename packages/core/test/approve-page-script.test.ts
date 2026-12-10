import { describe, expect, it } from "vitest";
import { type ApprovalPageInput, defaultApprovalPage } from "../src/http/approve-page.js";

/**
 * The script of the passkey state of the approve page (plan 14d Task 3,
 * review findings I1, M1, M3), run against a DOM double. Core has no DOM
 * library, so this file builds by hand the elements and the browser calls
 * that the script reads. The double takes the form action and the hidden
 * fields from the rendered page, so a change of the page reaches the test.
 */

const ID = "aa_01KCM0000000000000000000AA";
const INPUT: Extract<ApprovalPageInput, { step: "ask" }> = {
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
  fields: { id: ID },
  presence: { mode: "passkey", ready: true, hasPasskey: true, until: null, passkeyReadyAt: null },
  nonce: "N0",
};

const START_FAILED =
  "The page could not start the confirmation with a passkey. Load this page again, or deny.";
const NOT_CONFIRMED = "The passkey did not confirm the allow. Try again, or deny.";
const NO_FEATURE = "This browser cannot use a passkey on this page. You can deny.";
const SEND_FAILED = "The page could not send the allow. Load this page again, or deny.";

const OPTIONS = { challenge: "Y2hhbGxlbmdl", rpId: "example.com", allowCredentials: [] };
const ASSERTION = { id: "cred", type: "public-key", response: { authenticatorData: "AA" } };

type Event = { persisted?: boolean; preventDefault?: () => void };
type GetRequest = { publicKey: unknown; signal?: AbortSignal };
type Listener = (event: Event) => void;
type Entry = [string, string];
type Response = { status: number; json: () => Promise<unknown> };

/** One element of the double: only the members that the script reads. */
class FakeElement {
  readonly tag: string;
  type: string;
  name: string;
  value: string;
  id: string;
  hidden = false;
  disabled = false;
  textContent = "";
  readonly listeners = new Map<string, Listener[]>();
  constructor(tag: string, attributes: Record<string, string> = {}) {
    this.tag = tag;
    this.type = attributes.type ?? "";
    this.name = attributes.name ?? "";
    this.value = attributes.value ?? "";
    this.id = attributes.id ?? "";
  }
  addEventListener(type: string, fn: Listener): void {
    this.listeners.set(type, [...(this.listeners.get(type) ?? []), fn]);
  }
  /** A click as a browser runs it: a disabled button gets no click. */
  click(): void {
    if (this.disabled) return;
    for (const fn of this.listeners.get("click") ?? []) fn({});
  }
}

/** The form of the double. `posts` holds the entry list of each submit. */
class FakeForm extends FakeElement {
  readonly action: string;
  readonly children: FakeElement[] = [];
  readonly posts: Entry[][] = [];
  /** The count of calls of `submit()` that throw before they post. */
  throwsLeft = 0;
  /** The count of submit events that a listener cancelled with `preventDefault`. */
  prevented = 0;
  readonly elements = {
    namedItem: (name: string): FakeElement | null =>
      this.children.find((c) => c.name === name) ?? null,
  };
  constructor(action: string) {
    super("form");
    this.action = action;
  }
  getAttribute(name: string): string | null {
    return name === "action" ? this.action : null;
  }
  appendChild(child: FakeElement): FakeElement {
    this.children.push(child);
    return child;
  }
  removeChild(child: FakeElement): FakeElement {
    const at = this.children.indexOf(child);
    if (at < 0) throw new Error("not a child of the form");
    this.children.splice(at, 1);
    return child;
  }
  /** Only the one selector that the script uses. */
  querySelectorAll(selector: string): FakeElement[] {
    if (selector !== 'input[name="decision"]') throw new Error(`selector ${selector}`);
    return this.children.filter((c) => c.tag === "input" && c.name === "decision");
  }
  /** The entry list of a submit: each named input, then the submitter when there is one. */
  private entries(submitter?: FakeElement): Entry[] {
    const list: Entry[] = this.children
      .filter((c) => c.tag === "input" && c.name !== "")
      .map((c) => [c.name, c.value]);
    if (submitter) list.push([submitter.name, submitter.value]);
    return list;
  }
  submit(): void {
    if (this.throwsLeft > 0) {
      this.throwsLeft -= 1;
      throw new Error("submit failed");
    }
    this.posts.push(this.entries());
  }
  /**
   * A click on a submit button of the form, as the HTML submit algorithm runs it: first the
   * `submit` event, then (when no listener cancelled it) the entry list with the button as the
   * submitter. `submit()` above fires no event, as in a browser.
   */
  submitWith(button: FakeElement): void {
    let cancelled = false;
    const event: Event = {
      preventDefault: () => {
        cancelled = true;
      },
    };
    for (const fn of this.listeners.get("submit") ?? []) fn(event);
    if (cancelled) {
      this.prevented += 1;
      return;
    }
    this.posts.push(this.entries(button));
  }
  /** The values of each input named `decision` that the form holds now. */
  decisions(): string[] {
    return this.children.filter((c) => c.name === "decision").map((c) => c.value);
  }
}

type WorldOptions = {
  answer?: () => Promise<Response>;
  get?: (request: GetRequest) => Promise<unknown>;
  /** The `PublicKeyCredential` of the browser; `null` for a browser that lacks it. */
  credential?: Record<string, unknown> | null;
};

const okAnswer = (body: unknown) => () =>
  Promise.resolve({ status: 200, json: () => Promise.resolve(body) });
const statusAnswer = (status: number) => () =>
  Promise.resolve({ status, json: () => Promise.resolve({ error: "not_found" }) });

/** A `PublicKeyCredential` that refuses JSON that is not options, as the browser does. */
function credentialClass(): Record<string, unknown> {
  return {
    parseRequestOptionsFromJSON: (json: { challenge?: unknown }) => {
      if (typeof json?.challenge !== "string") throw new TypeError("not request options");
      return { parsed: json.challenge };
    },
    prototype: { toJSON() {} },
  };
}

/** The `vm` module of Node. A specifier in a constant keeps it out of the typecheck of core, which has no Node types (as `body-cap.test.ts`). */
const VM_MODULE = "node:vm";
const { runInNewContext } = (await import(/* @vite-ignore */ VM_MODULE)) as {
  runInNewContext(code: string, context: Record<string, unknown>): unknown;
};

/** Lets each pending promise of the script settle: one turn of the Node event loop, no clock. */
const settle = () =>
  new Promise<void>((resolve) =>
    (globalThis as unknown as { setImmediate: (f: () => void) => void }).setImmediate(resolve),
  );

/** Renders the page, builds the double from it, and runs the one script in a new context. */
function world(options: WorldOptions = {}) {
  const html = defaultApprovalPage(INPUT);
  const open = '<script nonce="N0">\n';
  const start = html.indexOf(open);
  const end = html.indexOf("\n</script>");
  if (start < 0 || end < start) throw new Error("no script");
  const script = html.slice(start + open.length, end);
  const action = /<form method="post" action="([^"]*)">/.exec(html)?.[1];
  if (action === undefined) throw new Error("no form");
  const form = new FakeForm(action);
  for (const m of html.matchAll(/<input type="hidden" name="([^"]*)" value="([^"]*)">/g))
    form.appendChild(
      new FakeElement("input", { type: "hidden", name: m[1] ?? "", value: m[2] ?? "" }),
    );
  expect(form.children.map((c) => c.name)).toEqual(["id", "passkey"]);
  const allow = new FakeElement("button", { type: "button", id: "allow" });
  const deny = new FakeElement("button", { type: "submit", name: "decision", value: "deny" });
  const status = new FakeElement("p", { id: "status" });
  const windowListeners: Listener[] = [];
  const fetches: { url: string; init: Record<string, unknown> }[] = [];
  const gets: GetRequest[] = [];
  const credential = options.credential === undefined ? credentialClass() : options.credential;
  const context: Record<string, unknown> = {
    AbortController: globalThis.AbortController,
    document: {
      querySelector: (selector: string) => (selector === "form" ? form : null),
      getElementById: (id: string) => ({ allow, status })[id] ?? null,
      createElement: (tag: string) => new FakeElement(tag),
    },
    window: {
      addEventListener: (type: string, fn: Listener) => {
        if (type === "pageshow") windowListeners.push(fn);
      },
    },
    fetch: (url: string, init: Record<string, unknown>) => {
      fetches.push({ url, init });
      return (options.answer ?? okAnswer(OPTIONS))();
    },
    navigator: {
      credentials: {
        get: (request: GetRequest) => {
          gets.push(request);
          return (options.get ?? (() => Promise.resolve({ toJSON: () => ASSERTION })))(request);
        },
      },
    },
  };
  if (credential !== null) context.PublicKeyCredential = credential;
  runInNewContext(script, context);
  return {
    form,
    allow,
    deny,
    status,
    fetches,
    gets,
    passkey: () => form.elements.namedItem("passkey")?.value,
    pageshow: (persisted: boolean) => {
      for (const fn of windowListeners) fn({ persisted });
    },
  };
}

describe("the script of the approve page, run against a DOM double (plan 14d Task 3, review M3)", () => {
  it("(a) good path: one options request, the JSON of the credential in the passkey field, one submit with one decision allow; after it the added input is gone", async () => {
    const w = world();
    w.allow.click();
    await settle();
    expect(w.fetches).toHaveLength(1);
    expect(w.fetches[0]?.url).toBe("/auth/oauth/approve/passkey/options");
    expect(w.fetches[0]?.init).toEqual({
      method: "POST",
      credentials: "same-origin",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ id: ID }),
    });
    expect(w.gets).toHaveLength(1);
    expect(w.gets[0]?.publicKey).toEqual({ parsed: OPTIONS.challenge });
    // Review M-N3: the ceremony gets a signal, so a Deny can abort it.
    expect(w.gets[0]?.signal).toBeInstanceOf(AbortSignal);
    expect(w.gets[0]?.signal?.aborted).toBe(false);
    expect(w.form.posts).toEqual([
      [
        ["id", ID],
        ["passkey", JSON.stringify(ASSERTION)],
        ["decision", "allow"],
      ],
    ]);
    // Review I1: after the submit the form holds no added decision and no assertion.
    expect(w.form.decisions()).toEqual([]);
    expect(w.passkey()).toBe("");
    expect(w.allow.disabled).toBe(true);
    expect(w.status.textContent).toBe("");
  });

  it("(b) options 404, then 429, then a network error: no submit, the passkey field stays empty, the line of a failed start, Allow enabled again", async () => {
    const answers = [
      statusAnswer(404),
      statusAnswer(429),
      () => Promise.reject(new TypeError("Failed to fetch")),
    ];
    let call = 0;
    const w = world({
      answer: () => {
        const next = answers[call++];
        if (next === undefined) throw new Error("no answer");
        return next();
      },
    });
    for (let i = 0; i < answers.length; i++) {
      w.allow.click();
      await settle();
      expect(w.fetches, `${i}`).toHaveLength(i + 1);
      expect(w.form.posts, `${i}`).toEqual([]);
      expect(w.gets, `${i}`).toEqual([]);
      expect(w.passkey(), `${i}`).toBe("");
      expect(w.form.decisions(), `${i}`).toEqual([]);
      expect(w.status.textContent, `${i}`).toBe(START_FAILED);
      expect(w.allow.disabled, `${i}`).toBe(false);
    }
  });

  it("(c) the ceremony rejects (a cancel), or gives no credential: no submit, the line of a ceremony that did not finish", async () => {
    for (const get of [
      () => Promise.reject(new Error("NotAllowedError")),
      () => Promise.resolve(null),
    ]) {
      const w = world({ get });
      w.allow.click();
      await settle();
      expect(w.gets).toHaveLength(1);
      expect(w.form.posts).toEqual([]);
      expect(w.passkey()).toBe("");
      expect(w.form.decisions()).toEqual([]);
      expect(w.status.textContent).toBe(NOT_CONFIRMED);
      expect(w.allow.disabled).toBe(false);
    }
  });

  it("(d) options JSON that is not options: no ceremony, no submit, the line of a failed start", async () => {
    const w = world({ answer: okAnswer({ x: 1 }) });
    w.allow.click();
    await settle();
    expect(w.gets).toEqual([]);
    expect(w.form.posts).toEqual([]);
    expect(w.passkey()).toBe("");
    expect(w.status.textContent).toBe(START_FAILED);
  });

  it("(e) two clicks start one ceremony and send one submit", async () => {
    const w = world();
    w.allow.click();
    w.allow.click();
    await settle();
    w.allow.click();
    await settle();
    expect(w.fetches).toHaveLength(1);
    expect(w.gets).toHaveLength(1);
    expect(w.form.posts).toHaveLength(1);
  });

  it("(f) the page comes back from the back/forward cache after a submit: the form is clean, Allow works, and a Deny posts one decision (review I1, ruling P2)", async () => {
    const w = world();
    w.allow.click();
    await settle();
    expect(w.form.posts).toHaveLength(1);
    // A load that is not from the cache changes nothing.
    w.pageshow(false);
    expect(w.allow.disabled).toBe(true);
    w.status.textContent = "old line";
    w.pageshow(true);
    expect(w.passkey()).toBe("");
    expect(w.form.decisions()).toEqual([]);
    expect(w.allow.disabled).toBe(false);
    expect(w.status.textContent).toBe("");
    w.form.submitWith(w.deny);
    expect(w.form.posts[1]).toEqual([
      ["id", ID],
      ["passkey", ""],
      ["decision", "deny"],
    ]);
  });

  it("(g) a browser with no PublicKeyCredential, no parseRequestOptionsFromJSON, or no toJSON: Allow hidden, the fixed line, a click sends nothing", async () => {
    const browsers: (Record<string, unknown> | null)[] = [
      null,
      { prototype: { toJSON() {} } },
      { parseRequestOptionsFromJSON: () => ({}), prototype: {} },
    ];
    for (const [i, credential] of browsers.entries()) {
      const w = world({ credential });
      expect(w.allow.hidden, `${i}`).toBe(true);
      expect(w.status.textContent, `${i}`).toBe(NO_FEATURE);
      w.allow.click();
      await settle();
      expect(w.fetches, `${i}`).toEqual([]);
      expect(w.form.posts, `${i}`).toEqual([]);
    }
  });

  it("(h) a submit that throws: the line of an allow that the page could not send; the form keeps no added decision; the next allow posts one decision", async () => {
    const w = world();
    w.form.throwsLeft = 1;
    w.allow.click();
    await settle();
    expect(w.form.posts).toEqual([]);
    expect(w.form.decisions()).toEqual([]);
    expect(w.passkey()).toBe("");
    // Review M-N1: the passkey did confirm, so the line says that the send failed.
    expect(w.status.textContent).toBe(SEND_FAILED);
    expect(w.allow.disabled).toBe(false);
    w.allow.click();
    await settle();
    expect(w.form.posts).toHaveLength(1);
    expect(w.form.posts[0]?.filter(([name]) => name === "decision")).toEqual([
      ["decision", "allow"],
    ]);
    expect(w.form.decisions()).toEqual([]);
  });

  it("(j) toJSON of a good credential throws: no submit, the line of an allow that the page could not send (review M-N1)", async () => {
    const w = world({
      get: () =>
        Promise.resolve({
          toJSON: () => {
            throw new Error("toJSON");
          },
        }),
    });
    w.allow.click();
    await settle();
    expect(w.form.posts).toEqual([]);
    expect(w.form.decisions()).toEqual([]);
    expect(w.passkey()).toBe("");
    expect(w.status.textContent).toBe(SEND_FAILED);
    expect(w.allow.disabled).toBe(false);
  });

  it("(f2) pageshow from the back/forward cache on a dirty form: each of the four parts is back to its start state (review M-N2)", () => {
    const w = world();
    // A browser can restore the state of form controls with the page. The row seeds each part
    // that the handler resets, so a handler with no clean-up fails here.
    const field = w.form.elements.namedItem("passkey");
    if (field === null) throw new Error("no passkey field");
    field.value = JSON.stringify(ASSERTION);
    w.form.appendChild(
      new FakeElement("input", { type: "hidden", name: "decision", value: "allow" }),
    );
    w.allow.disabled = true;
    w.status.textContent = "old line";
    w.pageshow(true);
    expect(w.passkey()).toBe("");
    expect(w.form.decisions()).toEqual([]);
    expect(w.allow.disabled).toBe(false);
    expect(w.status.textContent).toBe("");
  });
});

/** A ceremony that the test ends by hand. With `honoursAbort`, an abort of the signal rejects it. */
function heldCeremony(honoursAbort: boolean) {
  const held: { resolve: (value: unknown) => void } = { resolve: () => {} };
  const get = (request: GetRequest) =>
    new Promise<unknown>((resolve, reject) => {
      held.resolve = resolve;
      if (honoursAbort)
        request.signal?.addEventListener("abort", () => reject(new Error("AbortError")));
    });
  return { get, resolve: (value: unknown) => held.resolve(value) };
}

describe("a Deny wins over a pending passkey confirmation (review M-N3, ruling P2)", () => {
  const DENY_POST: Entry[] = [
    ["id", ID],
    ["passkey", ""],
    ["decision", "deny"],
  ];

  it("(i) Allow, then Deny while the ceremony is pending: one post with one decision deny and an empty passkey; the ceremony gets an abort; the deny is not cancelled", async () => {
    const ceremony = heldCeremony(true);
    const w = world({ get: ceremony.get });
    w.allow.click();
    await settle();
    expect(w.gets).toHaveLength(1);
    w.form.submitWith(w.deny);
    expect(w.form.prevented).toBe(0);
    expect(w.form.posts).toEqual([DENY_POST]);
    expect(w.gets[0]?.signal?.aborted).toBe(true);
    await settle();
    expect(w.form.posts).toEqual([DENY_POST]);
    expect(w.form.decisions()).toEqual([]);
    expect(w.passkey()).toBe("");
    // The page navigates for the deny: no failure line.
    expect(w.status.textContent).toBe("");
  });

  it("(ii) the same, and the authenticator ignores the abort and gives a credential after the deny: no second post, no allow", async () => {
    const ceremony = heldCeremony(false);
    const w = world({ get: ceremony.get });
    w.allow.click();
    await settle();
    w.form.submitWith(w.deny);
    ceremony.resolve({ toJSON: () => ASSERTION });
    await settle();
    expect(w.form.posts).toEqual([DENY_POST]);
    expect(w.form.decisions()).toEqual([]);
    expect(w.passkey()).toBe("");
    expect(w.status.textContent).toBe("");
  });

  it("(iv) Deny on a dirty form: the submit handler cleans the form before the browser reads it", () => {
    const w = world();
    // As (f2): a browser can restore the state of form controls, also with no pageshow.
    const field = w.form.elements.namedItem("passkey");
    if (field === null) throw new Error("no passkey field");
    field.value = JSON.stringify(ASSERTION);
    w.form.appendChild(
      new FakeElement("input", { type: "hidden", name: "decision", value: "allow" }),
    );
    w.form.submitWith(w.deny);
    expect(w.form.posts).toEqual([DENY_POST]);
  });

  it("(iii) Deny before the options answer: no ceremony starts, and the deny is the one post", async () => {
    const w = world();
    w.allow.click();
    w.form.submitWith(w.deny);
    await settle();
    expect(w.fetches).toHaveLength(1);
    expect(w.gets).toEqual([]);
    expect(w.form.posts).toEqual([DENY_POST]);
    expect(w.status.textContent).toBe("");
  });
});

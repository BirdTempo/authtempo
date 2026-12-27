import {
  browserWebAuthn,
  type Client,
  type ClientCode,
  createClient,
  errorText,
} from "../client/index.js";
import { cutTokens } from "./cut.js";

/** A span of the print. textContent only, so an answer is never markup. */
function span(kind: string, value: string): HTMLSpanElement {
  const el = document.createElement("span");
  el.className = kind;
  el.textContent = value;
  return el;
}

/** Writes the print of the last call. */
function show(...parts: (Node | string)[]): void {
  document.getElementById("exchange")?.replaceChildren(...parts);
}

/** A key with its colon, a text, or a number, true, false, or null of printed JSON. */
const JSON_PART = /("(?:[^"\\]|\\.)*")(\s*:)?|\b(?:true|false|null)\b|-?\b\d[\d.eE+-]*/g;

/** The printed JSON as spans, one kind for each part. */
function painted(json: string): (Node | string)[] {
  const out: (Node | string)[] = [];
  let at = 0;
  for (const m of json.matchAll(JSON_PART)) {
    out.push(json.slice(at, m.index));
    const kind = m[1] === undefined ? "value" : m[2] === undefined ? "text" : "key";
    out.push(span(kind, m[0]));
    at = m.index + m[0].length;
  }
  out.push(json.slice(at));
  return out;
}

/** True when the last answer was a refusal of a demo limit. The client knows no such code. */
let limited = false;

/** The fetch of the client: it prints the method, the path, the status, and the JSON answer of each call. */
async function recorded(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  const request = new Request(input, init);
  const res = await fetch(request);
  const json = (res.headers.get("content-type") ?? "").includes("application/json");
  const data: unknown = json ? await res.clone().json() : null;
  limited =
    typeof data === "object" && data !== null && "error" in data && data.error === "demo_limit";
  const answer = json ? painted(JSON.stringify(cutTokens(data), null, 2)) : ["No JSON answer."];
  // The path only: a query can hold a token.
  show(
    span("call-line", `${request.method} ${new URL(request.url).pathname}`),
    " ",
    span(res.ok ? "status" : "status refused", String(res.status)),
    "\n",
    ...answer,
  );
  return res;
}

/** The client of the demo pages. basePath is /auth, the default. */
export const client: Client = createClient({
  baseURL: location.origin,
  fetch: recorded,
  webauthn: browserWebAuthn(),
});

export type Run = (form: FormData) => Promise<unknown>;

/** The text of one field, or "" when the form has no such field. */
export function text(form: FormData, name: string): string {
  const value = form.get(name);
  return typeof value === "string" ? value : "";
}

/** The trimmed text of an optional field, or undefined when it is empty. */
export function optional(form: FormData, name: string): string | undefined {
  const value = text(form, name).trim();
  return value === "" ? undefined : value;
}

/** The two calls of each method page: the session block of the layout. */
const COMMON: Readonly<Record<string, Run>> = {
  session: () => client.session(),
  "sign-out": () => client.signOut(),
};

/** The calls that can send a mail to the mailbox, on any page. */
const MAILS: ReadonlySet<string> = new Set(["sign-up", "request", "request-reset", "invite"]);

/** One sentence for the result of a call: the text of an error code, or what to do next. */
function outcome(name: string, result: unknown): (Node | string)[] {
  if (limited) return ["This sandbox is at a demo limit. Use Start again to get a new sandbox."];
  const r = result as { ok: boolean; code?: ClientCode; value?: unknown };
  if (!r.ok) return [errorText(r.code ?? "unexpected")];
  if (name === "session") {
    const session = r.value as { user: { email: string } } | null;
    return [
      session === null ? "You are signed out." : `You are signed in as ${session.user.email}.`,
    ];
  }
  if (name === "sign-out") return ["You are signed out."];
  if (name === "list" || name === "status") return ["Done. The last call shows the answer."];
  if (!MAILS.has(name)) return ["Done."];
  const link = document.createElement("a");
  link.href = "/mailbox";
  link.textContent = "Open the mailbox";
  return ["Done. The demo sends the mail to the mailbox. ", link];
}

/**
 * Binds each form[data-call] of the page to its call. A form with no call,
 * or a call with no form, throws, so a page and its script cannot drift.
 */
export function bind(runs: Readonly<Record<string, Run>>): void {
  const all: Record<string, Run> = { ...COMMON, ...runs };
  const bound = new Set<string>();
  for (const form of document.querySelectorAll<HTMLFormElement>("form[data-call]")) {
    const name = form.dataset.call ?? "";
    const run = all[name];
    if (run === undefined) throw new Error(`demo: no call for the form ${name}`);
    bound.add(name);
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      // One call at a time: a second press before the answer does nothing.
      if (form.ariaBusy === "true") return;
      const out = form.querySelector(".outcome");
      form.ariaBusy = "true";
      limited = false;
      out?.replaceChildren();
      run(new FormData(form))
        .then((result) => out?.replaceChildren(...outcome(name, result)))
        .catch((error: unknown) => {
          const why = error instanceof Error ? error.message : String(error);
          show(`The call stopped: ${why}`);
          out?.replaceChildren(why);
        })
        .finally(() => {
          form.ariaBusy = null;
        });
    });
  }
  for (const name of Object.keys(all))
    if (!bound.has(name)) throw new Error(`demo: no form for the call ${name}`);
}

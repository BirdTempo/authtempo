import { html } from "../html.js";
import { ART, MARK } from "./art.js";
import { DEMO_PAGES, type PageBody } from "./layout.js";

/** One line for each method page of the list. */
const LINES: Readonly<Record<string, string>> = {
  "/password": "Sign up, sign in, and reset or change a password.",
  "/magic-link": "Sign in with a link from the mailbox.",
  "/email-code": "Sign in with a code from the mailbox.",
  "/passkey": "Add a passkey, then sign in with it.",
  "/social": "Sign in through the demo provider.",
  "/second-factor": "Turn on an authenticator code for a password account.",
  "/tokens": "Make an API token for a script, then revoke it.",
  "/organizations": "Make an organization and invite a second address.",
  "/mailbox": "Read each mail that the demo sends.",
};

export const homePage: PageBody = {
  script: null,
  body: () => html`<p class="lede">This demo runs each sign-in method of authtempo on test data. Each visitor gets a sandbox with its own store, mailbox, and secret. No mail leaves the demo.</p>
<div class="hero-mark at-beat">${MARK}</div>
<h2>Pick a method</h2>
<ul class="tiles">${DEMO_PAGES.filter((p) => p.path !== "/").map(
    (p) =>
      html`<li>${ART[p.path] ?? ""}<h3><a href="${p.path}">${p.title}</a></h3><p>${LINES[p.path] ?? ""}</p></li>`,
  )}</ul>
<p class="foot">Start again deletes your sandbox at once. Then the demo makes a new sandbox for you.</p>`,
};

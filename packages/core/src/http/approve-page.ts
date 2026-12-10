import type { ApprovalPresence } from "../config.js";
import { clientLines, escapeHtml, FRAME_STYLE, framed, signedInAs } from "./confirm-page.js";

/**
 * What the approve page gets (plan 14c, contract section 6). `ask`: the
 * action of one pending approval, with the form that allows or denies it.
 * `done`: the decision is stored, and `expiresAt` is the end of the approval
 * as its row holds it. `gone`: the one page of each id that the user cannot
 * decide; it answers 404.
 *
 * Plan 14d (contract a3d section 6, ruling P13): `ask` gains `presence`, the
 * proof of presence that an allow needs, and `nonce`, the nonce of the one
 * script of the page. Only the step `ask` in mode `"passkey"` with a passkey
 * has a script; the route gives a `nonce` only for that state. `prove`: an
 * allow that did not count for want of a proof; it answers 403, and `retry`
 * is the page URL of the same approval.
 */
export type ApprovalPageInput =
  | {
      step: "ask";
      /** Path the form posts to; same origin as the page. */
      action: string;
      appName: string;
      /** The signed-in user's address. Null for a user with no address. */
      email: string | null;
      /** The client's own name: a claim of the client, not a fact. Null: the client gave no name. */
      clientName: string | null;
      clientId: string;
      agentName: string;
      purpose: string;
      tool: string;
      summary: string | null;
      expiresAt: Date;
      /** The hidden fields of the form. */
      fields: Record<string, string>;
      /**
       * The proof of presence (plan 14d). `mode`: `agents.approval.presence`. `ready`: the page
       * can send an allow now (ruling D-R5). `hasPasskey`: the user has a passkey that can
       * confirm an allow now (admitted, and old enough for rule A); false outside mode
       * `"passkey"`. `until`: in mode `"fresh"`, the end of the window of the session; else
       * null. `passkeyReadyAt` (rule A, contract a3d 11.1): in mode `"passkey"`, the time at
       * which the first passkey of the user becomes old enough, when the user has admitted
       * passkeys and none is old enough yet; else null.
       */
      presence: {
        mode: ApprovalPresence;
        ready: boolean;
        hasPasskey: boolean;
        until: Date | null;
        passkeyReadyAt: Date | null;
      };
      /** The nonce of the script of the passkey state; null for each other state (ruling D-R6). */
      nonce: string | null;
    }
  | { step: "done"; appName: string; decision: "allow" | "deny"; expiresAt: Date }
  | { step: "gone"; appName: string }
  | { step: "prove"; appName: string; mode: "fresh" | "passkey"; retry: string };

const STYLE = `body { font-family: system-ui, sans-serif; margin: 0; display: flex; min-height: 100vh; align-items: center; justify-content: center; background: #f6f6f6; color: #111; }
main { background: #fff; padding: 2rem; border-radius: 0.5rem; box-shadow: 0 1px 4px rgba(0,0,0,0.12); max-width: 28rem; overflow-wrap: anywhere; }
p.small { color: #555; font-size: 0.875rem; }
${FRAME_STYLE}
button { font: inherit; padding: 0.75rem 1.5rem; border: 0; border-radius: 0.375rem; background: #111; color: #fff; cursor: pointer; margin-right: 0.5rem; }
button[value="deny"] { background: #ddd; color: #111; }`;

/**
 * The document of one step: the meta tags `referrer` and `robots` of the
 * device page. `script` is the one script element of the passkey state, or
 * empty: with no script the bytes are the bytes of 0.7.0.
 */
function page(title: string, body: string, script = ""): string {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="strict-origin">
<meta name="robots" content="noindex">
<title>${title}</title>
<style>
${STYLE}
</style>
</head>
<body>
<main>
${body}
</main>
${script}</body>
</html>
`;
}

/**
 * The script of the passkey state (plan 14d, contract section 6). It is
 * fixed text: no value of the page input enters it (ruling A37). The script
 * reads the approval id from the hidden field `id` and derives the options
 * path from the `action` of the form at run time. The nonce stands only in
 * the attribute of the script tag.
 *
 * The flow follows the passkey button of the sign-in page: the feature check
 * of `PublicKeyCredential.parseRequestOptionsFromJSON` and `toJSON`, the
 * options as JSON, `navigator.credentials.get`, and `toJSON` of the result.
 * The script writes the JSON text into the hidden field `passkey`, adds the
 * decision `allow`, and sends the form.
 *
 * Review I1 and ruling P2: a Deny must always work. The route refuses a form
 * with two `decision` values. So `clean()` clears `passkey` and removes each
 * `decision` input of the form (the page writes none; only the script adds
 * one). It runs before the add, directly after `form.submit()` (the submit
 * builds its entry list before it returns), on each failure, and on a
 * `pageshow` with `persisted`: a browser can restore the page from the
 * back/forward cache with the state of its controls.
 *
 * Review M-N3: a Deny wins over a pending confirmation. `form.submit()` fires
 * no `submit` event, so each `submit` event is a submit of the person: the
 * Deny button, or the Enter key, whose default button is Deny. The handler
 * sets `denied`, aborts the ceremony, and cleans the form before the browser
 * reads it. It does not cancel the deny. The script sends an allow only when
 * `denied` is false, also when an authenticator ignores the abort.
 *
 * Reviews M1 and M-N1: three fixed failure lines, written with `textContent`,
 * one for each stage: the options request (no passkey ran), the ceremony,
 * and the send after a good passkey. No detail of an answer goes into a line.
 * After a failure the form is as it was, so the person can try again or deny.
 */
const PASSKEY_SCRIPT = `(function () {
  var form = document.querySelector("form");
  var allow = document.getElementById("allow");
  var status = document.getElementById("status");
  var denied = false;
  var pending = null;
  function say(text) { status.textContent = text; }
  function clean() {
    form.elements.namedItem("passkey").value = "";
    var old = form.querySelectorAll('input[name="decision"]');
    for (var i = 0; i < old.length; i++) form.removeChild(old[i]);
  }
  if (typeof PublicKeyCredential === "undefined" || typeof PublicKeyCredential.parseRequestOptionsFromJSON !== "function" || typeof PublicKeyCredential.prototype.toJSON !== "function") {
    allow.hidden = true;
    say("This browser cannot use a passkey on this page. You can deny.");
    return;
  }
  function fail(text) {
    clean();
    allow.disabled = false;
    say(text);
  }
  function send(json) {
    clean();
    form.elements.namedItem("passkey").value = json;
    var decision = document.createElement("input");
    decision.type = "hidden";
    decision.name = "decision";
    decision.value = "allow";
    form.appendChild(decision);
    form.submit();
    clean();
  }
  form.addEventListener("submit", function () {
    denied = true;
    if (pending) pending.abort();
    clean();
  });
  window.addEventListener("pageshow", function (event) {
    if (!event.persisted) return;
    denied = false;
    clean();
    allow.disabled = false;
    say("");
  });
  allow.addEventListener("click", function () {
    allow.disabled = true;
    denied = false;
    say("");
    var id = form.elements.namedItem("id").value;
    var stage = "start";
    fetch(form.getAttribute("action") + "/passkey/options", {
      method: "POST",
      credentials: "same-origin",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ id: id })
    }).then(function (res) {
      if (res.status !== 200) throw new Error("options");
      return res.json();
    }).then(function (options) {
      var publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options);
      if (denied) throw new Error("denied");
      stage = "ceremony";
      pending = new AbortController();
      return navigator.credentials.get({ publicKey: publicKey, signal: pending.signal });
    }).then(function (cred) {
      pending = null;
      if (denied) return;
      if (!cred) throw new Error("no credential");
      stage = "send";
      send(JSON.stringify(cred.toJSON()));
    }).catch(function () {
      pending = null;
      if (denied) return;
      if (stage === "start") fail("The page could not start the confirmation with a passkey. Load this page again, or deny.");
      else if (stage === "ceremony") fail("The passkey did not confirm the allow. Try again, or deny.");
      else fail("The page could not send the allow. Load this page again, or deny.");
    });
  });
})();`;

/** The first sentence of mode `"fresh"` with no fresh session: the step `prove` and the step `ask`. */
const FRESH_NEEDED = "An allow needs a recent confirmation that it is you.";

/**
 * What the person does in mode `"fresh"` with no fresh session. One text
 * for the step `prove` and the step `ask`, so the two agree. It names no
 * method: core re-authentication takes a password, a passkey, or an email
 * code, and an app can have its own screen (ruling P8). `appName` is escaped.
 */
function confirmInApp(appName: string): string {
  return `Confirm that it is you in ${appName}: sign in again, or use the re-authentication of the app. Then load this page again.`;
}

/**
 * The controls of the form of the step `ask` in each state of contract
 * section 6, and the script of the passkey state. `lead` is the line or
 * paragraph before the form; `controls` are the fields and buttons after
 * the hidden fields; `after` is the text after the form.
 */
function askState(input: Extract<ApprovalPageInput, { step: "ask" }>, appName: string) {
  const allow = '<button type="submit" name="decision" value="allow">Allow one time</button>';
  const deny = '<button type="submit" name="decision" value="deny">Deny</button>';
  const denyOnly = (why: string) => ({
    lead: `\n<p>${why} You can deny now.</p>`,
    controls: deny,
    after: "",
    script: "",
  });
  const { mode, ready, hasPasskey, until, passkeyReadyAt } = input.presence;
  if (mode === "fresh") {
    if (!ready) return denyOnly(`${FRESH_NEEDED} ${confirmInApp(appName)}`);
    // Review M2: the line gives the earlier of the end of the window and the end of the approval.
    // After the end of the approval no allow counts, so a later time would not be true.
    const end =
      until === null ? null : until.getTime() < input.expiresAt.getTime() ? until : input.expiresAt;
    const line =
      end === null
        ? ""
        : `\n<p class="small">You can allow with no new sign-in before ${escapeHtml(end.toUTCString())}.</p>`;
    return { lead: line, controls: `${allow}\n${deny}`, after: "", script: "" };
  }
  if (mode === "passkey") {
    // Rule A (contract a3d 11.1): the user has passkeys, and each is too young to confirm an
    // allow. The page gives the time at which the first one can, and what the person does next:
    // load the page again after that time, or, when the approval ends first, wait for a new ask
    // (after the end no allow counts). The page has no script and does not load itself again.
    // The text does not call the passkey "yours": an agent with the cookie can add a passkey
    // (ruling P26 (1)), so the page tells a person who did not add one to deny and get help.
    // `appName` is escaped.
    if (!hasPasskey && passkeyReadyAt !== null) {
      const next =
        passkeyReadyAt.getTime() >= input.expiresAt.getTime()
          ? "This approval ends before then, so the agent must ask again later."
          : "Load this page again after that time.";
      return denyOnly(
        `A new passkey cannot confirm an allow yet. A passkey of your account can confirm an allow after ${escapeHtml(passkeyReadyAt.toUTCString())}. ${next} If you did not add a passkey to your account, deny this action and contact the support of ${appName}.`,
      );
    }
    if (!hasPasskey)
      return denyOnly(
        `An allow needs a passkey of your account. Add a passkey in ${appName}, then load this page again.`,
      );
    // Ruling D-R6: the route gives a nonce only for the script state. With no nonce the page
    // writes no script, so it shows no Allow button that cannot work.
    if (input.nonce === null)
      return denyOnly(
        "An allow needs your passkey, and this page cannot ask for it now. Load this page again.",
      );
    // The Allow button is not a submit button: with scripts off it sends nothing, so no allow
    // goes with no proof. Only the script sends an allow.
    return {
      lead: "",
      controls: `<input type="hidden" name="passkey" value="">
<button type="button" id="allow">Allow with a passkey</button>
${deny}`,
      after: `
<noscript><p>An allow with a passkey needs scripts in your browser. You can deny with no scripts.</p></noscript>
<p class="small" id="status" role="status"></p>`,
      script: `<script nonce="${escapeHtml(input.nonce)}">
${PASSKEY_SCRIPT}
</script>
`,
    };
  }
  return { lead: "", controls: `${allow}\n${deny}`, after: "", script: "" };
}

/**
 * The approve page of core (plan 14c Task 6, rulings A17 and A37): the one
 * surface of a decision in this release, with no app replacement. The form
 * posts back to core. Only the step `ask` in mode `"passkey"` with a passkey
 * and a nonce has a script (plan 14d); each other step and state has none.
 *
 * Core's own facts come first: the account, then the client lines and the
 * tool. The summary and the claims of the agent come after them. Each value
 * that an agent, a client, or a resource server chose (the client name and
 * id, the tool, the summary, the agent name, and the purpose) stands in its
 * own frame (`framed`): escaped, in its own `<bdi>`, with a fixed label
 * outside the frame that says who chose it. So a value that copies a label
 * line stays inside its frame, after the real line. No value is an
 * attribute, so a `javascript:` text is no link. The client name passes
 * `shownClientName`. The page shows no argument of the call, and says so.
 * The route sets the headers.
 */
export function defaultApprovalPage(input: ApprovalPageInput): string {
  const appName = escapeHtml(input.appName);
  if (input.step === "gone")
    return page(
      "Approval not open",
      `<h1>This approval is not open.</h1>
<p>The approval does not exist, is decided, has ended, or is for another account. Or the access of the agent ended. You can close this page.</p>`,
    );
  if (input.step === "prove") {
    // Plan 14d contract section 6 and ruling P8: core has no re-authentication page of its
    // own. So the step tells the person how to give the proof, and links back to the page of
    // the same approval. No form and no script: a deny is on that page.
    // Mode "passkey": the same text for no proof (`approval_presence_required`) and for a proof
    // that failed (`approval_presence_failed`), so it is true for both.
    const why =
      input.mode === "fresh"
        ? `<p>${FRESH_NEEDED} The action is not allowed, and the approval stays open. ${confirmInApp(appName)}</p>`
        : "<p>An allow needs a confirmation with a passkey of your account. The confirmation did not arrive, or it did not pass. The action is not allowed, and the approval stays open. Open the approval again to try one more time, or to deny.</p>";
    return page(
      "Allow did not count",
      `<h1>The allow did not count.</h1>
${why}
<p><a href="${escapeHtml(input.retry)}">Open the approval again</a></p>`,
    );
  }
  if (input.step === "done") {
    const end = escapeHtml(input.expiresAt.toUTCString());
    // A deny holds only to the end of the approval: until then a use that needs an approval of
    // this call gets the deny, and no new request goes to the person. A use that needs no
    // approval never reads the row: after a clear of the taint, with `approval: "never"`, or
    // with no `details`. So the page says only that no new request comes. An approval belongs to
    // one grant, and the page calls the grant "this access of the agent". A child grant that
    // this grant delegates to has no row of the deny, so it can ask for the same call.
    return page(
      input.decision === "allow" ? "Action allowed" : "Action denied",
      `${
        input.decision === "allow"
          ? `<h1>You allowed the action.</h1>
<p>The agent can run this call one time, before ${end}.</p>`
          : `<h1>You denied the action.</h1>
<p>For this access of the agent, ${appName} does not ask you again for this call before ${end}. An agent that this agent gives work to has its own access, and it can ask you for the same call.</p>`
      }
<p>You can close this page and go back to the agent.</p>`,
    );
  }
  const summary =
    input.summary === null
      ? "<p>The app gave no summary of this call.</p>"
      : framed("What the app says this call does:", input.summary);
  const fields = Object.entries(input.fields)
    .map(([k, v]) => `<input type="hidden" name="${escapeHtml(k)}" value="${escapeHtml(v)}">`)
    .join("\n");
  const state = askState(input, appName);
  // Ruling A37 (1): core keeps only the hash of the arguments, so the page says what it does not show.
  return page(
    `Allow an agent action on your ${appName} account?`,
    `<h1>Allow an agent action on your ${appName} account?</h1>
<p class="small">${signedInAs(input.email)}</p>
${clientLines(input.clientName, input.clientId)}
${framed("The agent asks to run one call of this tool:", input.tool, true)}
${summary}
${framed("The agent calls itself:", input.agentName)}
${framed("The agent states its purpose:", input.purpose)}
<p>This page shows the tool and a summary of the call that the app gave. This page does not show the arguments of the call. An allow is for one call with the arguments that the agent sent. Another call needs a new approval.</p>
<p class="small">Decide before ${escapeHtml(input.expiresAt.toUTCString())}.</p>${state.lead}
<form method="post" action="${escapeHtml(input.action)}">
${fields}
${state.controls}
</form>${state.after}`,
    state.script,
  );
}

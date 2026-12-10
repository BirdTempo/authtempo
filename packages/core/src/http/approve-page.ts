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
       * can send an allow now (ruling D-R5). `hasPasskey`: the user has a passkey; false outside
       * mode `"passkey"`. `until`: in mode `"fresh"`, the end of the window of the session; else
       * null.
       */
      presence: { mode: ApprovalPresence; ready: boolean; hasPasskey: boolean; until: Date | null };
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

/** The document of one step: the meta tags `referrer` and `robots` of the device page, and no script. */
function page(title: string, body: string): string {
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
</body>
</html>
`;
}

/**
 * The approve page of core (plan 14c Task 6, rulings A17 and A37): the one
 * surface of a decision in this release, with no app replacement. No script:
 * the form posts back to core.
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
    const why =
      input.mode === "fresh"
        ? `<p>An allow needs a recent confirmation that it is you. The action is not allowed, and the approval stays open. Confirm that it is you in ${appName}: sign in again, or confirm with your password or passkey. Then load this page again.</p>`
        : "<p>Your passkey did not confirm the allow. The action is not allowed, and the approval stays open. Load this page again to try again.</p>";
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
<p class="small">Decide before ${escapeHtml(input.expiresAt.toUTCString())}.</p>
<form method="post" action="${escapeHtml(input.action)}">
${fields}
<button type="submit" name="decision" value="allow">Allow one time</button>
<button type="submit" name="decision" value="deny">Deny</button>
</form>`,
  );
}

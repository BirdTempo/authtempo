import { removeRefusedChars } from "../primitives/text.js";
import { escapeHtml, signedInAs } from "./confirm-page.js";

/**
 * What the approve page gets (plan 14c, contract section 6). The page has
 * three steps and no script. `ask`: the action of one pending approval, with
 * the form that allows or denies it. `done`: the decision is stored. `gone`:
 * the one page of each id that the user cannot decide; it answers 404.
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
    }
  | { step: "done"; appName: string; decision: "allow" | "deny" }
  | { step: "gone"; appName: string };

const STYLE = `body { font-family: system-ui, sans-serif; margin: 0; display: flex; min-height: 100vh; align-items: center; justify-content: center; background: #f6f6f6; color: #111; }
main { background: #fff; padding: 2rem; border-radius: 0.5rem; box-shadow: 0 1px 4px rgba(0,0,0,0.12); max-width: 28rem; overflow-wrap: anywhere; }
p.small { color: #555; font-size: 0.875rem; }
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
 * One value that a client or an agent chose, as page text: escaped, in its own
 * `<bdi>` element. The element isolates the direction of the value (UAX #9),
 * so an override in the value cannot turn the fixed text around it (ruling A37 (3)).
 */
function chosen(value: string): string {
  return `<bdi>${escapeHtml(value)}</bdi>`;
}

/**
 * The approve page of core (plan 14c Task 6, rulings A17 and A37): the one
 * surface of a decision in this release, with no app replacement. No script:
 * the form posts back to core. Each value that an agent or a client chose (the
 * agent name, the purpose, the client name and id, the tool, and the summary)
 * is text, escaped, in its own `<bdi>`, after a fixed label that says who
 * chose it. No value is an attribute, so a `javascript:` text is no link. The
 * client name also loses each refused character (`removeRefusedChars`): the
 * registration does not refuse a bidi control or a line separator. The page
 * shows no argument of the call, and says so. The route sets the headers.
 */
export function defaultApprovalPage(input: ApprovalPageInput): string {
  const appName = escapeHtml(input.appName);
  if (input.step === "gone")
    return page(
      "Approval not open",
      `<h1>This approval is not open.</h1>
<p>It does not exist, it is decided, or its time ended. You can close this page.</p>`,
    );
  if (input.step === "done")
    return page(
      input.decision === "allow" ? "Action allowed" : "Action denied",
      `${
        input.decision === "allow"
          ? "<h1>You allowed the action. The agent can run it one time.</h1>"
          : "<h1>You denied the action. The agent cannot run it.</h1>"
      }
<p>You can close this page and go back to the agent.</p>`,
    );
  // The label comes before the name, as each other label. A name that is empty after the
  // strip of refused characters is no name: the page shows no empty element.
  const clientName = removeRefusedChars(input.clientName ?? "");
  const clientLine =
    clientName === ""
      ? "This client gave no name."
      : `The client gives its own name: <strong>${chosen(clientName)}</strong>.`;
  const summary =
    input.summary === null
      ? "<p>The app gave no summary of this call.</p>"
      : `<p>What the app says this call does: ${chosen(input.summary)}</p>`;
  const fields = Object.entries(input.fields)
    .map(([k, v]) => `<input type="hidden" name="${escapeHtml(k)}" value="${escapeHtml(v)}">`)
    .join("\n");
  // Ruling A37 (1): core keeps only the hash of the arguments, so the page says what it does not show.
  return page(
    `Allow an agent action on your ${appName} account?`,
    `<h1>Allow an agent action on your ${appName} account?</h1>
<p>An agent asks to run one call of the tool <code>${chosen(input.tool)}</code>.</p>
${summary}
<p>This page shows the tool and a summary of the call that the app gave. This page does not show the arguments of the call. An allow is for one call with the arguments that the agent sent. Another call needs a new approval.</p>
<p>The agent calls itself <strong>${chosen(input.agentName)}</strong>.</p>
<p>The agent states its purpose: ${chosen(input.purpose)}</p>
<p>${clientLine} Client id: <code>${chosen(input.clientId)}</code>.</p>
<p class="small">Decide before ${escapeHtml(input.expiresAt.toUTCString())}.</p>
<p class="small">${signedInAs(input.email)}</p>
<form method="post" action="${escapeHtml(input.action)}">
${fields}
<button type="submit" name="decision" value="allow">Allow one time</button>
<button type="submit" name="decision" value="deny">Deny</button>
</form>`,
  );
}

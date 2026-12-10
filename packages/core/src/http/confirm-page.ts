import { removeRefusedChars } from "../primitives/text.js";

export interface ConfirmPageInput {
  /** Path the form posts to, same origin as the page. */
  action: string;
  /** The clear magic link token. Already format-checked; escape it anyway. */
  token: string;
  /** The app name from the config. Escaped in the title and the heading. */
  appName: string;
}

const ESCAPES: Record<string, string> = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;",
};

/** Escapes the five characters that end or open HTML syntax. */
export function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (ch) => ESCAPES[ch] ?? ch);
}

/** The line that names the signed-in account. A user with no address (plan 12i) gets no name. */
export function signedInAs(email: string | null): string {
  return email === null ? "Signed in." : `Signed in as ${escapeHtml(email)}.`;
}

/**
 * The style of a label and of a frame on a decision page. A frame is the one
 * block element that holds one value that a client, an agent, or a resource
 * server chose. Its border and background show where the value starts and
 * ends, so a value that copies a line of the page cannot read as a line of
 * core. The frame also limits how the value draws: `overflow-wrap: anywhere`
 * breaks a long id, and `overflow: auto` with a max height keeps each glyph
 * inside the frame. A stack of combining marks then cannot cover another
 * line. `auto`, not `hidden`: both clip the drawing, and `auto` lets the
 * person scroll to the end of a long client id.
 */
export const FRAME_STYLE = `.label { margin: 0.75rem 0 0.25rem; }
.chosen { margin: 0 0 0.75rem; padding: 0.375rem 0.5rem; border: 1px solid #888; border-radius: 0.25rem; background: #f1f1f1; overflow-wrap: anywhere; overflow: auto; max-height: 8rem; }`;

/**
 * One chosen value with its label: the label is core's text and stands
 * outside the frame, before it. The value is escaped and stands in its own
 * `<bdi>`, which isolates its direction (UAX #9): an override in the value
 * cannot turn the text around it. `code` shows the value in a code font.
 */
export function framed(label: string, value: string, code = false): string {
  const bdi = `<bdi>${escapeHtml(value)}</bdi>`;
  return `<p class="label">${label}</p>
<div class="chosen">${code ? `<code>${bdi}</code>` : bdi}</div>`;
}

// White space, combining marks, and the default ignorable code points (for example the Hangul
// fillers U+115F, U+1160, U+3164, and U+FFA0, and the variation selectors). The engine gives
// both properties, so core holds no table of characters.
const DRAWS_NOTHING_RE = /^[\s\p{M}\p{Default_Ignorable_Code_Point}]*$/u;

/**
 * The client name that a decision page shows, or null for no name. The page
 * removes each refused character (`removeRefusedChars`): a registration does
 * not refuse a bidi control or a line separator. A name with no character
 * that draws, after that removal, is no name: the page then says that the
 * client gave no name, and never shows an empty frame. Other characters that
 * draw nothing in some fonts (for example U+2800, the blank Braille pattern)
 * still count as a name; the frame shows that the name looks empty.
 */
export function shownClientName(name: string | null): string | null {
  if (name === null) return null;
  const shown = removeRefusedChars(name);
  return DRAWS_NOTHING_RE.test(shown) ? null : shown;
}

/** The client lines of a decision page: the claimed name, or the fixed sentence, then the id. */
export function clientLines(name: string | null, clientId: string): string {
  const shown = shownClientName(name);
  return `${shown === null ? "<p>This client gave no name.</p>" : framed("The client gives its own name:", shown)}
${framed("Client id:", clientId, true)}`;
}

/**
 * The page a magic link opens. It does nothing on load. The person presses
 * the button, and the browser posts the token to `action`. A mail scanner
 * that fetches the link gets this page and consumes nothing. No script, so
 * a scanner that runs JavaScript still consumes nothing.
 */
export function defaultConfirmPage(input: ConfirmPageInput): string {
  const action = escapeHtml(input.action);
  const token = escapeHtml(input.token);
  const appName = escapeHtml(input.appName);
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="strict-origin">
<meta name="robots" content="noindex">
<title>Continue to sign in to ${appName}</title>
<style>
body { font-family: system-ui, sans-serif; margin: 0; display: flex; min-height: 100vh; align-items: center; justify-content: center; background: #f6f6f6; color: #111; }
main { background: #fff; padding: 2rem; border-radius: 0.5rem; box-shadow: 0 1px 4px rgba(0,0,0,0.12); text-align: center; max-width: 24rem; }
button { font: inherit; padding: 0.75rem 1.5rem; border: 0; border-radius: 0.375rem; background: #111; color: #fff; cursor: pointer; }
</style>
</head>
<body>
<main>
<h1>Continue to sign in to ${appName}</h1>
<p>Press the button to finish your sign-in.</p>
<form method="post" action="${action}">
<input type="hidden" name="token" value="${token}">
<button type="submit">Continue</button>
</form>
</main>
</body>
</html>
`;
}

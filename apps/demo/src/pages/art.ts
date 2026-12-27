import { type Html, html } from "../html.js";

/**
 * The drawings of the demo pages. Each one shows the thing that a visitor
 * meets on the page: a field, a code, a link. Each drawing is inline SVG, so
 * it needs no request and takes the colors of the scheme from demo.css. The
 * CSP lets no inline style run, so a class gives each color. A drawing says
 * nothing that the text does not say, so a screen reader skips it.
 */
function drawing(shapes: Html): Html {
  return html`<svg class="art" viewBox="0 0 320 180" aria-hidden="true" focusable="false">${shapes}</svg>`;
}

/** One digit in one cell of the email code. Each digit is its own text, so no answer holds a whole code. */
const cell = (i: number, digit: string) =>
  html`<rect class="field${i === 4 ? " on" : ""}" x="${26 + i * 46}" y="62" width="38" height="56" rx="10"/><text class="mono" x="${45 + i * 46}" y="99">${digit}</text>`;

const dots = (from: number, y: number, count: number, step: number, r: number, tone: string) =>
  Array.from(
    { length: count },
    (_, i) => html`<circle class="${tone}" cx="${from + i * step}" cy="${y}" r="${r}"/>`,
  );

const face = (x: number, letter: string) =>
  html`<circle class="field" cx="${x}" cy="90" r="29"/><text class="sans" x="${x}" y="97">${letter}</text>`;

export const ART: Readonly<Record<string, Html>> = {
  "/password": drawing(
    html`<rect class="field" x="36" y="60" width="248" height="60" rx="14"/>${dots(66, 90, 8, 19, 5.5, "ink")}<rect class="accent" x="215" y="76" width="2.5" height="28" rx="1"/>`,
  ),
  "/magic-link": drawing(
    html`<rect class="field" x="76" y="20" width="168" height="140" rx="14"/><rect class="soft" x="100" y="46" width="88" height="7" rx="3.5"/><rect class="soft" x="100" y="64" width="120" height="7" rx="3.5"/><rect class="accent" x="100" y="94" width="120" height="38" rx="9"/><rect class="on-accent" x="130" y="109.5" width="60" height="7" rx="3.5"/><path class="pointer" d="M203 116v29l7.5-6.5 5 11 6-2.7-5-10.8 9.5-1z"/>`,
  ),
  "/email-code": drawing(
    html`${["4", "8", "1", "9", "", ""].map((d, i) => cell(i, d))}<rect class="accent" x="227.75" y="78" width="2.5" height="24" rx="1"/>`,
  ),
  "/passkey": drawing(
    html`<g class="ridge"><path d="M106 122V84a54 54 0 0 1 108 0v28"/><path d="M124 144V84a36 36 0 0 1 72 0v52"/><path class="on" d="M142 156V84a18 18 0 0 1 36 0v72"/><path d="M160 84v68"/></g>`,
  ),
  "/social": drawing(
    html`${face(84, "A")}<circle class="halo" cx="160" cy="90" r="36"/>${face(160, "G")}${face(236, "A")}`,
  ),
  "/second-factor": drawing(
    html`<circle class="track" cx="160" cy="90" r="64"/><path class="time" d="M160 26a64 64 0 1 1-60.87 44.22"/><text class="mono" x="160" y="86">492</text><text class="mono" x="160" y="112">016</text>`,
  ),
  "/tokens": drawing(
    html`<rect class="code" x="36" y="58" width="248" height="64" rx="14"/><text class="mono code-text" x="80" y="98">tk_</text>${dots(110, 90, 9, 15, 3.5, "code-dot")}<rect class="accent" x="246" y="78" width="10" height="24" rx="1"/>`,
  ),
  "/organizations": drawing(
    html`<path class="wire" d="M160 66v24M88 116v-14a12 12 0 0 1 12-12h120a12 12 0 0 1 12 12v14M160 90v26"/><rect class="ink" x="136" y="20" width="48" height="48" rx="13"/><circle class="field" cx="88" cy="136" r="21"/><circle class="field" cx="160" cy="136" r="21"/><circle class="invited" cx="232" cy="136" r="21"/>`,
  ),
  "/mailbox": drawing(
    html`<rect class="field" x="84" y="24" width="152" height="60" rx="12"/><rect class="field" x="66" y="48" width="188" height="70" rx="13"/><rect class="field" x="46" y="76" width="228" height="84" rx="14"/><circle class="accent" cx="72" cy="103" r="5"/><rect class="ink" x="88" y="99" width="92" height="8" rx="4"/><rect class="soft" x="88" y="119" width="160" height="7" rx="3.5"/><rect class="soft" x="88" y="135" width="112" height="7" rx="3.5"/>`,
  ),
};

/** The mark of authtempo (brand spec 3), as in apps/site. */
export const MARK: Html = html`<svg class="at-mark" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" focusable="false"><rect x="3" y="14" width="3" height="8" rx="1.5"/><rect x="8" y="9" width="3" height="13" rx="1.5"/><rect class="at-mark-accent" x="13" y="2" width="3" height="20" rx="1.5"/><rect x="18" y="11" width="3" height="11" rx="1.5"/></svg>`;

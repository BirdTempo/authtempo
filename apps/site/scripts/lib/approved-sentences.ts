// The approved-sentences rule (ruling P13 of the second wave of prompts) as one
// source for two kinds of agent text: the site prompts (test/prompts-data.test.ts,
// list prompts/approved-sentences.txt) and the MCP skills
// (packages/mcp/test/skills.test.ts, list packages/mcp/test/approved-sentences.txt).
// Each title and each sentence of a text must be a line of its approved list, word
// for word, and each line of a list must be a sentence of a text. A person reads
// each added line in the pull request: that read is the control. The word rules
// below are a second layer: a sentence with a secret word or a request form needs
// a reason code, and a sentence with both needs a code of a reviewed fixed text.
// Task 7 of the tutorials plan moved this code out of the site test, so that the
// skills and the prompts cannot drift to two classifiers. This file imports no
// Node module and no data of the site, so the MCP test imports it with no build.

/**
 * The words of a secret: a value that must never pass through the chat or a tool output.
 * "key" counts only after a word that makes it a credential, or as "the value of the key".
 * So "config key", "the key `sso`", "key set", "the last part of the key", and "site key"
 * (a public value) do not match. "token" counts after such a word, or as "the token".
 */
export const SECRET_WORDS: readonly RegExp[] = [
  /\bsecrets?\b/i,
  /\bAppSecret\b/,
  /\bpasswords?\b/i,
  /\bpassphrases?\b/i,
  /\bpasscodes?\b/i,
  /\bPINs?\b/,
  /\bcredentials?\b/i,
  /\bconnection (?:strings?|URLs?)\b/i,
  /\bdatabase URLs?\b/i,
  /\bDSNs?\b/,
  /\b(?:secret|private|signer|signing|API|access|auth|session|encryption|master|license|client|app) keys?\b/i,
  /\bvalue of (?:the|a|an|its|your|my) (?:\w+ )?keys?\b/i,
  /\bsalt separators?\b/i, // firebase.mdx stores it "as secrets of the API"
  /\b(?:auth|access|bearer|refresh|operator|SCIM|API|session|ID) tokens?\b/i,
  // "the token" as one value; "the tokens" of the api-tokens prompt are the feature.
  /\bthe token\b/i,
  // R3-I1 of fix round 4: the credentials that the docs name. A backup or recovery code signs
  // in past the second factor; a magic, reset, invitation, or setup link signs in or holds a
  // clear token; a session cookie is a session; a PEM holds a private key.
  /\b(?:backup|recovery|one-time) codes?\b/i,
  /\b(?:setup|magic|reset|invitation|invite|confirm) links?\b/i,
  /\bclear tokens?\b/i,
  /\bsession cookies?\b/i,
  /\bcookie values?\b/i,
  /\bPEM\b/,
  // R4-I1 of fix round 5: the store of the secrets, and a value by pronoun. `.env` and
  // `.dev.vars` count in prose; plainOf removes each code span first.
  /\benv file\b/i,
  /\bits value\b/i,
  /\bthe value of it\b/i,
  /(?:^|\s)\.(?:env|dev\.vars)\b/,
];

/** Names of features that are no credential of the person, each removed before the words. */
export const FEATURE_NAMES: readonly string[] = [
  "API tokens", // the feature of the api-tokens prompt: the tokens that the app makes for its users
  "token routes", // the routes of that feature
  "password sign-in", // a sign-in method, not a password
  "breach check of passwords", // the feature of the breach-check prompt
  "reset of a password", // a flow of the email-code prompt
];

/**
 * A request form, in any case: the second layer of P13 (fix round 5). A prompt speaks to
 * the agent about "me"; a skill speaks about "the person" (Task 7 of the tutorials plan
 * added the person forms, which no prompt holds, so the site list kept each code).
 */
export const REQUEST =
  /\b(?:tell me|give me|send me|send|paste|share|what is your|ask me|provide|enter|type|reply|show|let me know|need|copy of|print|echo|read me|in the chat|write its value|ask the person|tell the person|give the person|have the person)\b/i;

/** One line of an approved list. */
export interface Approved {
  /** The line of the file, with no reason. */
  sentence: string;
  /** The reason code after the tab, or null. */
  code: string | null;
  /** A slot line as a pattern over its closed sets, or null for a plain line. */
  form: RegExp | null;
}

/** An approved list and the legend of its codes. */
export interface ApprovedList {
  entries: Approved[];
  codes: Map<string, string>;
}

/**
 * Reads an approved list: "# CODE: meaning" lines give the legend, other "#" lines and
 * empty lines are comments, and each other line is a sentence with an optional tab and code.
 * A slot in braces, such as {path}, takes a value of its closed set in `slots` only.
 */
export function readApproved(
  text: string,
  slots: Readonly<Record<string, readonly string[]>> = {},
): ApprovedList {
  const codes = new Map<string, string>();
  const entries: Approved[] = [];
  for (const line of text.split("\n")) {
    const legend = /^# ([A-Z_]+): (.+)$/.exec(line);
    if (legend) codes.set(legend[1] ?? "", legend[2] ?? "");
    if (line === "" || line.startsWith("#")) continue;
    const [sentence = "", code] = line.split("\t");
    const literal = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const form = /\{[a-z]+\}/.test(sentence)
      ? new RegExp(
          `^${literal(sentence).replace(/\\\{([a-z]+)\\\}/g, (_m, k: string) => {
            const values = slots[k];
            if (values === undefined) throw new Error(`no closed set for the slot ${k}`);
            return `(?:${values.map(literal).join("|")})`;
          })}$`,
        )
      : null;
    entries.push({ sentence, code: code ?? null, form });
  }
  return { entries, codes };
}

/**
 * The sentences of a text, as the approved list holds them: a list marker ("- " or "4. ") goes,
 * and a sentence ends at ".", "!", or "?" before a space, outside a code span.
 */
export function sentencesOf(text: string): string[] {
  const out: string[] = [];
  for (const raw of text.split("\n")) {
    const line = raw.replace(/^(?:- |\d+\. )/, "").trim();
    if (line === "") continue;
    let cur = "";
    let span = false;
    for (let i = 0; i < line.length; i++) {
      const c = line[i] ?? "";
      cur += c;
      if (c === "`") span = !span;
      else if (!span && ".!?".includes(c) && line[i + 1] === " ") {
        out.push(cur.trim());
        cur = "";
      }
    }
    if (cur.trim() !== "") out.push(cur.trim());
  }
  return out;
}

/** The approved entry of one sentence, or undefined. */
export function approvedOf(s: string, list: readonly Approved[]): Approved | undefined {
  return list.find((e) => (e.form === null ? e.sentence === s : e.form.test(s)));
}

/** The text with each code span and URL removed, and each feature name. */
export function plainOf(text: string): string {
  let plain = text.replace(/`[^`\n]*`/g, " ").replace(/https:\/\/\S+/g, " ");
  for (const f of FEATURE_NAMES) plain = plain.split(f).join(" ");
  return plain.replace(/\s+/g, " ").trim();
}

/** Whether a text names a secret by a word of SECRET_WORDS, outside its code spans. */
export function namesSecretWord(text: string): boolean {
  const plain = plainOf(text);
  return SECRET_WORDS.some((w) => w.test(plain));
}

/**
 * Each fault of P13 in the sentences of one text. A fault starts with the id and ": ", and
 * ends with the sentence. `fixed` holds the codes that a sentence with both a secret word and
 * a request may carry: the codes of the reviewed fixed texts of that list.
 */
export function sentenceFaults(
  id: string,
  sentences: readonly string[],
  list: readonly Approved[],
  fixed: ReadonlySet<string>,
): string[] {
  const faults: string[] = [];
  for (const s of sentences) {
    const plain = plainOf(s);
    const secret = SECRET_WORDS.some((w) => w.test(plain));
    const request = REQUEST.test(plain);
    const entry = approvedOf(s, list);
    if (entry === undefined) {
      const why = [secret ? "it names a secret" : "", request ? "it holds a request" : ""]
        .filter((w) => w !== "")
        .join(", and ");
      faults.push(`${id}: not on the approved list${why === "" ? "" : ` (${why})`}: ${s}`);
    } else if ((secret || request) && entry.code === null)
      faults.push(`${id}: an approved sentence with a secret word or a request has no code: ${s}`);
    else if (secret && request && !fixed.has(entry.code ?? ""))
      faults.push(`${id}: a request names a secret: ${s}`);
  }
  return faults;
}

/**
 * The faults of the list itself: an order that is not sorted, a line two times, a code with
 * no legend, a legend of 20 characters or less, and a line with a secret word or a request
 * form and no code.
 */
export function listFaults(list: ApprovedList): string[] {
  const faults: string[] = [];
  const sentences = list.entries.map((e) => e.sentence);
  const sorted = [...sentences].sort();
  const at = sentences.findIndex((s, i) => s !== sorted[i]);
  if (at >= 0) faults.push(`the list is not sorted at: ${sentences[at]}`);
  const seen = new Set<string>();
  for (const s of sentences) {
    if (seen.has(s)) faults.push(`the list holds two times: ${s}`);
    seen.add(s);
  }
  for (const e of list.entries) {
    if (e.code !== null && !list.codes.has(e.code))
      faults.push(`the code ${e.code} has no legend: ${e.sentence}`);
    const plain = plainOf(e.sentence);
    if ((SECRET_WORDS.some((w) => w.test(plain)) || REQUEST.test(plain)) && e.code === null)
      faults.push(`a line with a secret word or a request has no code: ${e.sentence}`);
  }
  for (const [code, meaning] of list.codes)
    if (meaning.length <= 20) faults.push(`the legend of ${code} is too short`);
  return faults;
}

import {
  ENHANCED_MEASUREMENT,
  MEASUREMENT_ID,
  TAG_CONTAINER_ID,
  TAG_SRC,
  USER_DATA_PLACE,
} from "../../src/data/site-analytics.ts";

/**
 * What a container file of Google Tag Manager holds (plan
 * 2026-12-12-site-analytics Task 2). The file `gtm.js?id=<container>` is
 * public. Its resource lists each tag and each variable as an entry
 * `"function":"__<name>"`, and the Google tag names its destination `G-<id>`.
 *
 * Three kinds of entry fail, because each one runs code that the owner writes
 * in the console, with no commit and no review:
 * - `__html`, a Custom HTML tag. The CSP refuses its inline script (U3), but a
 *   change of the CSP would let it run.
 * - `__jsm`, a Custom JavaScript variable. It needs `'unsafe-eval'` (P4).
 * - `__cvt_<id>`, a custom template. It runs sandboxed inside gtm.js and can
 *   send to the listed hosts.
 *
 * One setting of Google Analytics fails too (fix round 1, review finding M5):
 * the collection of user-provided data, the entry `__ogt_1p_data_v2` with
 * `"vtp_isEnabled":true`. With its automatic detection, the tag reads e-mail
 * addresses, phone numbers, and postal addresses from the page and sends
 * them hashed. The site promises page data only. `userData` is null when the
 * container has no such entry.
 *
 * `measurement` lists the enhanced measurement functions (`__ccd_em_*`) of
 * the container: the property records these events on its own. Each one that
 * `expect.measurement` (ENHANCED_MEASUREMENT of src/data/site-analytics.ts)
 * has off, or does not name, fails (fix round 2, the owner decision of
 * 2026-12-13). `measurementMissing` lists each allowed function that the
 * container lacks; it is no failure, and the probe prints it as a warning.
 * The reader reads text only. It makes no request, so a test can run it.
 */
export function containerReport(
  text: string,
  expect: {
    container: string;
    destination: string;
    measurement: readonly { fn: string; setting: string; on: boolean }[];
  },
): {
  functions: string[];
  destinations: string[];
  failures: string[];
  userData: UserData | null;
  measurement: string[];
  measurementMissing: string[];
} {
  const functions = [
    ...new Set([...text.matchAll(/"function"\s*:\s*"(__[A-Za-z0-9_]+)"/g)].map((m) => m[1] ?? "")),
  ].sort();
  const destinations = [
    ...new Set([...text.matchAll(/\bG-[A-Z0-9]{6,14}\b/g)].map((m) => m[0])),
  ].sort();
  const failures: string[] = [];
  if (!text.includes(expect.container))
    failures.push(`the container text lacks ${expect.container}`);
  if (destinations.length !== 1 || destinations[0] !== expect.destination)
    failures.push(
      `the container names the destinations ${destinations.length === 0 ? "(none)" : destinations.join(", ")}; it names only ${expect.destination}`,
    );
  for (const name of functions) {
    if (name === "__html") failures.push("the container holds a Custom HTML tag (__html)");
    else if (name === "__jsm")
      failures.push("the container holds a Custom JavaScript variable (__jsm)");
    else if (name.startsWith("__cvt_"))
      failures.push(`the container holds a custom template (${name})`);
  }
  const userData = userDataOf(text);
  if (userData?.enabled === true)
    failures.push(
      `the container collects user-provided data, with ${userData.auto.length === 0 ? "no automatic detection" : `automatic detection of ${userData.auto.join(", ")}`}; turn off ${USER_DATA_PLACE}. If that setting is off, read the Google tag settings of the web stream: the container file does not name the setting that turns it on`,
    );
  // A pass needs the Google tag of the destination beside the ids (second
  // review M-3): a body that names the ids and runs no tag is no container of
  // the site. The live file of 2026-12-13T02:54:58Z runs it as
  // `{"function":"__gct","vtp_trackingId":"G-K7J07TSRRQ",...}`, beside
  // `__dest_ga`. It holds no `__googtag`, the name that this rule first read.
  if (!googleTagIds(text).includes(expect.destination))
    failures.push(`the container holds no Google tag (__gct) for ${expect.destination}`);
  const measurement = functions.filter((f) => f.startsWith("__ccd_em_"));
  for (const fn of measurement) {
    const known = expect.measurement.find((m) => m.fn === fn);
    if (known === undefined)
      failures.push(
        `the property measures ${fn} on its own, and ENHANCED_MEASUREMENT does not name it; turn it off: ${MEASUREMENT_PLACE}`,
      );
    else if (!known.on)
      failures.push(
        `the property measures "${known.setting}" (${fn}) on its own, and ENHANCED_MEASUREMENT has it off; turn it off: ${MEASUREMENT_PLACE}`,
      );
  }
  const measurementMissing = expect.measurement
    .filter((m) => m.on && !measurement.includes(m.fn))
    .map((m) => m.fn);
  return { functions, destinations, failures, userData, measurement, measurementMissing };
}

/** Where the owner turns an enhanced measurement event on or off. */
export const MEASUREMENT_PLACE =
  "Google Analytics, Admin, Data streams, the web stream, Enhanced measurement";

/**
 * The lines that probe-container prints for one report: `out` to stdout and
 * `err` to stderr, and `ok` for the exit code. An allowed event that the
 * container lacks is a WARN line: the owner keeps it on, but its absence
 * breaks no promise. On a pass, one line names the allowed events that the
 * container holds.
 */
export function probeLines(
  r: ReturnType<typeof containerReport>,
  measurement: readonly { fn: string; setting: string; on: boolean }[],
): { ok: boolean; out: string[]; err: string[] } {
  const out = [`probe-container: functions ${r.functions.join(" ")}`];
  for (const fn of r.measurementMissing) {
    const m = measurement.find((x) => x.fn === fn);
    out.push(
      `probe-container: WARN the container lacks the allowed enhanced measurement event "${m?.setting ?? fn}" (${fn}); the owner keeps it on: ${MEASUREMENT_PLACE}`,
    );
  }
  if (r.failures.length > 0)
    return {
      ok: false,
      out,
      err: [
        ...r.failures.map((f) => `probe-container: ${f}`),
        `probe-container: FAIL functions=${r.functions.length} failures=${r.failures.length}`,
      ],
    };
  // A pass holds no event that is off or unknown, so each event here is on.
  const on = measurement.filter((m) => r.measurement.includes(m.fn));
  out.push(
    `probe-container: enhanced measurement on: ${on.length === 0 ? "(none)" : on.map((m) => `${m.setting} (${m.fn})`).join(", ")}`,
  );
  out.push(
    `probe-container: PASS functions=${r.functions.length} destinations=${r.destinations.join(",")}`,
  );
  return { ok: true, out, err: [] };
}

/**
 * The time limit of the one GET of the container. A host that holds the
 * connection open ends the probe with a failure, not with a hang.
 */
export const PROBE_LIMIT_MS = 30_000;

/**
 * One GET of the published container file TAG_SRC, then containerReport and
 * probeLines. probe-container.ts prints the result by hand, and the deploy
 * guard refuses a deploy on a failure (ruling G5 of the final review). A
 * fetch fault, an answer that is not 2xx, and the time limit each give one
 * failure: the probe cannot show the settings, so it does not pass.
 * `fetcher` is the global fetch; a test gives a stub, so no test reaches the network.
 *
 * Not verified, dated 2026-12-13 (final review M7): the rule below reads the
 * enhanced measurement settings from the `__ccd_em_*` entries of the file. The
 * container file of 2026-12-13 holds one entry for each setting, with no on or
 * off flag in the entry. If an entry stays in the file after its setting is
 * off, this probe fails with the setting off, and the guard refuses each
 * deploy. Then the fix is this rule (read the flag of the entry that Google
 * then writes), or the page sentence, never a way around the gate. The owner
 * reads the probe lines after the first change of the settings (Task 6).
 */
export async function probeContainer(
  fetcher: typeof fetch,
  limitMs: number = PROBE_LIMIT_MS,
): Promise<{ ok: boolean; out: string[]; err: string[]; failures: string[] }> {
  const fault = (failure: string) => ({
    ok: false,
    out: [],
    err: [`probe-container: FAIL ${failure}`],
    failures: [failure],
  });
  let answer: Response;
  try {
    answer = await fetcher(TAG_SRC, {
      method: "GET",
      redirect: "error",
      signal: AbortSignal.timeout(limitMs),
    });
  } catch (e) {
    const timeout = e instanceof Error && e.name === "TimeoutError";
    return fault(
      timeout
        ? `no answer in ${limitMs / 1000} s from ${TAG_SRC}`
        : `the GET of ${TAG_SRC} failed: ${e instanceof Error ? e.message : String(e)}`,
    );
  }
  if (!answer.ok) {
    await answer.body?.cancel().catch(() => undefined);
    return fault(`${TAG_SRC} answered ${answer.status}`);
  }
  // The body read is under the same signal, so the 30 s limit holds it too. A
  // stall or a break after the headers gives one failure, not a stack (second
  // review M-1).
  let text: string;
  try {
    text = await answer.text();
  } catch (e) {
    const timeout = e instanceof Error && e.name === "TimeoutError";
    return fault(
      timeout
        ? `the body of ${TAG_SRC} did not end in ${limitMs / 1000} s`
        : `the read of the body of ${TAG_SRC} failed: ${e instanceof Error ? e.message : String(e)}`,
    );
  }
  const r = containerReport(text, {
    container: TAG_CONTAINER_ID,
    destination: MEASUREMENT_ID,
    measurement: ENHANCED_MEASUREMENT,
  });
  const lines = probeLines(r, ENHANCED_MEASUREMENT);
  return {
    ok: lines.ok,
    out: [
      `probe-container: read ${TAG_SRC}, ${text.length} characters, at ${new Date().toISOString()}`,
      ...lines.out,
    ],
    err: lines.err,
    failures: r.failures,
  };
}

/** The collection of user-provided data: on or off, and each kind of data that it finds on its own. */
export interface UserData {
  enabled: boolean;
  auto: ("email" | "phone" | "address")[];
}

/** The auto settings of `__ogt_1p_data_v2`, in the order that a failure names them. */
const AUTO_KINDS: readonly ["email" | "phone" | "address", string][] = [
  ["email", "vtp_autoEmailEnabled"],
  ["phone", "vtp_autoPhoneEnabled"],
  ["address", "vtp_autoAddressEnabled"],
];

/**
 * The settings of each `__ogt_1p_data_v2` entry of the container, joined: on
 * when one entry is on. A detection counts only when `vtp_isAutoEnabled` is
 * true in the same entry. Null when the container has no such entry.
 */
function userDataOf(text: string): UserData | null {
  const entries = [...text.matchAll(/"function"\s*:\s*"__ogt_1p_data_v2"/g)].map((m) => {
    const entry = enclosingObject(text, m.index ?? 0);
    return (key: string) => new RegExp(`"${key}"\\s*:\\s*(?:true|!0)`).test(entry);
  });
  if (entries.length === 0) return null;
  const enabled = entries.filter((on) => on("vtp_isEnabled"));
  const auto = AUTO_KINDS.filter(([, key]) =>
    enabled.some((on) => on("vtp_isAutoEnabled") && on(key)),
  ).map(([kind]) => kind);
  return { enabled: enabled.length > 0, auto };
}

/** The `vtp_trackingId` of each Google tag entry (`__gct`) of the container. */
function googleTagIds(text: string): string[] {
  return [...text.matchAll(/"function"\s*:\s*"__gct"/g)].flatMap((m) => {
    const id = /"vtp_trackingId"\s*:\s*"([^"]*)"/.exec(enclosingObject(text, m.index ?? 0));
    return id?.[1] === undefined ? [] : [id[1]];
  });
}

/** The text of the `{...}` object that holds the position `at`, read with its strings and its nesting. */
function enclosingObject(text: string, at: number): string {
  const start = text.lastIndexOf("{", at);
  if (start < 0) return "";
  let depth = 0;
  let quoted = false;
  for (let i = start; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === "\\") i += 1;
      else if (c === '"') quoted = false;
    } else if (c === '"') quoted = true;
    else if (c === "{" || c === "[") depth += 1;
    else if (c === "}" || c === "]") {
      depth -= 1;
      if (depth === 0) return text.slice(start, i + 1);
    }
  }
  return text.slice(start);
}

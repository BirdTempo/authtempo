import { windowSeconds } from "./check-limits.ts";
import { cellCodes, cellText, tableRows } from "./lib/html.ts";
import type { SourceFile } from "./lib/limit-windows.ts";
import { type CheckReport, requireCounts } from "./lib/report.ts";

/**
 * The limits page against the constants of core (review I2 of plan 14b Task 12). A row of the
 * table `Key` or of the table `Count` that names a constant in code, such as `RECEIPT_TRIES`,
 * states the value of that constant: the first number of its `Maximum` cell. A window constant
 * `{ seconds, max }` also gives the `Window` cell. check-limits holds the windows of each
 * limiter family to the `limit` calls, but a count such as a try count or a page size had no
 * check, so it could drift from the code and no check failed.
 */

/** A whole number or a limiter window, as one `const` of core holds it. */
export type ConstantValue = number | { seconds: number; max: number };

/** The value of a product of whole numbers such as `15 * 60` or `1_000`, else null. */
function product(text: string): number | null {
  const parts = text.split("*").map((p) => p.trim());
  if (parts.some((p) => !/^[0-9][0-9_]*$/.test(p))) return null;
  return parts.reduce((n, p) => n * Number(p.replaceAll("_", "")), 1);
}

/** The value of each upper case `const` of core whose value is a whole number or a window. */
export function coreConstants(sources: readonly SourceFile[]): Map<string, ConstantValue[]> {
  const out = new Map<string, ConstantValue[]>();
  const add = (name: string, value: ConstantValue) =>
    out.set(name, [...(out.get(name) ?? []), value]);
  for (const s of sources)
    for (const m of s.text.matchAll(/\bconst ([A-Z][A-Z0-9_]*)(?:: [^=]+)? = ([^;]+);/g)) {
      const name = m[1] ?? "";
      const text = (m[2] ?? "").trim();
      const n = product(text);
      if (n !== null) {
        add(name, n);
        continue;
      }
      const w = /^\{ seconds: ([^,]+), max: ([^}]+) \}$/.exec(text);
      const seconds = product(w?.[1] ?? "");
      const max = product(w?.[2] ?? "");
      if (seconds !== null && max !== null) add(name, { seconds, max });
    }
  return out;
}

/** The first whole number of a cell, with the digit groups of "10,000" or "1 000" joined. */
function firstNumber(cell: string): number | null {
  const m = /\d{1,3}(?:[, ]\d{3})+|\d+/.exec(cellText(cell));
  return m ? Number(m[0].replace(/[, ]/g, "")) : null;
}

const NAME = /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$/;

export function checkLimitConstants(
  html: string,
  constants: ReadonlyMap<string, readonly ConstantValue[]>,
): CheckReport {
  const rows = [...tableRows(html, "Key"), ...tableRows(html, "Count")];
  const r: CheckReport = {
    name: "check-limit-constants",
    counts: { rows: rows.length, constants: 0 },
    failures: [],
  };
  for (const row of rows) {
    const label = cellText(row.Key ?? row.Count ?? "").slice(0, 60);
    const names = new Set(Object.values(row).flatMap((cell) => cellCodes(cell)));
    for (const name of [...names].filter((n) => NAME.test(n))) {
      const values = constants.get(name) ?? [];
      const distinct = new Set(values.map((v) => JSON.stringify(v)));
      if (distinct.size !== 1) {
        r.failures.push(
          `row "${label}": ${name} is ${values.length === 0 ? "no constant of core" : "two constants of core with other values"}`,
        );
        continue;
      }
      r.counts.constants = (r.counts.constants ?? 0) + 1;
      const value = values[0] as ConstantValue;
      const max = typeof value === "number" ? value : value.max;
      const stated = firstNumber(row.Maximum ?? "");
      if (stated !== max)
        r.failures.push(`row "${label}": the Maximum ${stated} is not the ${max} of ${name}`);
      if (typeof value === "number") continue;
      if (row.Window === undefined)
        r.failures.push(`row "${label}": ${name} is a window, and the row has no Window`);
      else if (windowSeconds(cellText(row.Window)) !== value.seconds)
        r.failures.push(
          `row "${label}": the Window "${cellText(row.Window)}" is not the ${value.seconds} s of ${name}`,
        );
    }
  }
  return requireCounts(r, ["rows", "constants"]);
}

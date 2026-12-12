/** The rows of the one markdown table whose first header cell is `header`, as cells. */
export function tableRows(source: string, header: string): string[][] | null {
  const lines = source.split("\n").map((l) => l.trim());
  const at = lines.findIndex(
    (l, i) =>
      l.startsWith("|") && cellsOf(l)[0] === header && (lines[i + 1] ?? "").startsWith("| ---"),
  );
  if (at < 0) return null;
  const rows: string[][] = [];
  for (let i = at + 2; i < lines.length && lines[i]?.startsWith("|"); i++)
    rows.push(cellsOf(lines[i] ?? ""));
  return rows;
}

function cellsOf(row: string): string[] {
  return row
    .replace(/^\|/, "")
    .replace(/\|$/, "")
    .split("|")
    .map((c) => c.trim());
}

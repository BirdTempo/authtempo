import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { SITE } from "../scripts/lib/paths.ts";
import { promptText } from "../scripts/lib/prompts.ts";
import { GET_STARTED_RULES, GET_STARTED_STEPS, PROMPTS } from "../src/data/prompts.ts";

// Plan "agent docs and quickstarts" Task 0. The getting-started prompt is the
// file prompts/get-started.txt. An agent runs it on the machine of a reader,
// so each step must hold the names that the plan gives it.

const text = readFileSync(`${SITE}prompts/get-started.txt`, "utf8");
const lines = text.split("\n");

/** The numbered steps, by their number. */
const steps = lines.filter((l) => /^\d+\. /.test(l));

/** The rule lines: each "- " line between "Rules:" and "Steps:". */
const rules = lines
  .slice(lines.indexOf("Rules:") + 1, lines.indexOf("Steps:"))
  .filter((l) => l.startsWith("- "));

describe("prompts/get-started.txt", () => {
  it("has exactly 8 steps, numbered 1 to 8, and each step holds its names", () => {
    expect(steps.map((s) => Number(/^(\d+)\./.exec(s)?.[1]))).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
    expect(GET_STARTED_STEPS.map((s) => s.step)).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
    for (const { step, must } of GET_STARTED_STEPS)
      for (const m of must) expect(steps[step - 1], `step ${step}: ${m}`).toContain(m);
  });

  it("holds each rule of GET_STARTED_RULES", () => {
    expect(rules.length).toBeGreaterThan(0);
    for (const r of GET_STARTED_RULES)
      expect(
        rules.some((l) => l.includes(r)),
        r,
      ).toBe(true);
  });

  it("gives the path with no tools in step 1", () => {
    expect(steps[0]).toContain("ask me to approve the server and to start a new session");
    expect(steps[0]).toContain("https://authtempo.com/llms.txt");
  });

  it("stops at another auth product", () => {
    expect(
      rules.filter((l) => l.includes("stop and show me https://authtempo.com/docs/migrate/")),
    ).toHaveLength(1);
  });

  // Fix round 1, review I1, and fix round 2, N6: the dry run of a remote target connects to
  // that database too, so the ask comes before the dry run and again before the second run.
  it("keeps the migration on this machine, and asks before a remote one", () => {
    const step = steps[4] ?? "";
    expect(step).toContain("Use a database on this machine when the app has one.");
    expect(step).toContain("Never pass `--remote` to `authtempo migrate`.");
    const ask = step.indexOf(
      "If the app has only a remote database, ask me before the dry run, and again before the second run.",
    );
    expect(ask).toBeGreaterThan(-1);
    expect(ask).toBeLessThan(step.indexOf("Run `authtempo migrate --target <target> --dry-run`"));
  });

  // Fix round 2, N2, and ruling Q2 of fix round 3: another product can read AUTH_SECRET, so a
  // line with a value stops the agent. An empty placeholder is no secret: the agent removes it, so
  // the file ends with one AUTH_SECRET line. The commands were run on 2026-12-12 in sh, bash, zsh,
  // and dash on macOS, and in Debian and Alpine, on .env and .dev.vars, with an empty line, a line
  // with a value, no line, and no final newline. Fix round 4: `cat` keeps the mode, the owner, the
  // inode, and a symlink of the file, where `mv` gave mode 0600. `|| true` covers a file that holds
  // only the empty line, where `grep -v` exits 1. A missing file counts as 0 and gets no removal.
  // Run on 2026-12-12 in the same 8 shells, on .env and .dev.vars, with a symlink and a missing file.
  it("stops at an AUTH_SECRET line with a value, and removes an empty one", () => {
    const step = steps[4] ?? "";
    const count = step.indexOf("Run `grep -c '^AUTH_SECRET=.' .env`");
    const missing = step.indexOf("If the file does not exist, the count is 0.");
    const stop = step.indexOf(
      "If the count is above 0, stop and ask me. Do not remove or replace that line.",
    );
    const empty = step.indexOf(
      'If the count is 0 and the file exists, remove an empty `AUTH_SECRET=` line with `t=$(mktemp); grep -v \'^AUTH_SECRET=$\' .env > "$t" || true; cat "$t" > .env; rm "$t"`.',
    );
    expect(count).toBeGreaterThan(-1);
    expect(missing).toBeGreaterThan(count);
    expect(stop).toBeGreaterThan(count);
    expect(empty).toBeGreaterThan(stop);
    expect(empty).toBeLessThan(step.indexOf("Then copy the value"));
  });

  // Fix round 4, M3: the git check comes before step 4 writes any code.
  it("stops outside a git repository before any code is written", () => {
    expect(steps[2]).toContain("If the project is not a git repository, tell me and stop.");
    for (const later of steps.slice(3)) expect(later).not.toContain("not a git repository");
  });

  // Fix round 1, review I2: the agent proves that git ignores each file before it writes the secret.
  it("checks that git ignores the env file and the secret file before the write", () => {
    const step = steps[4] ?? "";
    const ignore = step.indexOf(
      "Run `git check-ignore .dev.vars` on Workers, or `git check-ignore .env` on Node and Bun.",
    );
    expect(ignore).toBeGreaterThan(-1);
    expect(step).toContain("If git does not ignore the file, add it to `.gitignore` first.");
    expect(step).toContain("Give a new path outside the project folder");
    expect(step).toContain("A path in the project must pass `git check-ignore <file>` first.");
    expect(ignore).toBeLessThan(step.indexOf("`authtempo secret --version 1 --out <file>`"));
    expect(ignore).toBeLessThan(step.indexOf("Then copy the value"));
  });

  // Fix round 1, review M4, and fix round 2, N3 and N4: the copy runs in the shell, so the value
  // never enters the transcript. The first echo ends a last line with no newline. The command was
  // run on 2026-12-12 in sh, bash, zsh, and dash on macOS, and in Debian and Alpine, on a file
  // with a final newline and on one without.
  it("copies the secret with a shell command, then deletes the secret file", () => {
    const step = steps[4] ?? "";
    const copy = step.indexOf(
      'Then copy the value with a shell command, such as `(echo; echo "AUTH_SECRET=$(cat <file>)") >> .env`.',
    );
    expect(copy).toBeGreaterThan(-1);
    expect(step).toContain("Do not read the secret file with a tool that shows it.");
    expect(step.indexOf("Delete the secret file after the copy.")).toBeGreaterThan(copy);
  });

  // Fix round 1, review M1, M2, M3.
  it("names the npm rule, the config file of mcp, and the version path with no server", () => {
    expect(rules).toContain(
      "- Install each package from npm by its name. Never use a `workspace:*` version.",
    );
    expect(steps[0]).toContain("The command writes one config file in this folder.");
    expect(steps[0]).toContain("write to the database of `DATABASE_URL`");
    expect(steps[1]).toContain("With no server, tell me that you cannot check the docs version");
  });

  it("is the text of the start row, with no final line feed", () => {
    const start = PROMPTS.find((r) => r.kind === "start");
    expect(start?.id).toBe("get-started");
    if (start) expect(promptText(start)).toBe(text.replace(/\n$/, ""));
  });
});

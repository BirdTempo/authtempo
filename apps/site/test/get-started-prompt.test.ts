import { readFileSync } from "node:fs";
import { STACK_INFO, STACKS } from "@authtempo/cli/stacks";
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

/**
 * The secret step that `authtempo init` prints for each stack, from STACK_INFO of the CLI (the
 * one source), with the env file as the placeholder `<file>` of the prompt. Task 7 of the
 * tutorials plan: the prompt runs the same step for a new app and for an existing app.
 */
const SECRET_STEPS = STACKS.map((stack) => {
  const step = STACK_INFO[stack].next.find((s) => s.startsWith("authtempo secret ")) ?? "";
  const file = step.split(" ").at(-1) ?? "";
  return { stack, step, file, form: step.replace(/ \S+$/, " <file>") };
});

/** The guide for an existing app, and its numbered steps by number. */
const guide = readFileSync(`${SITE}src/content/docs/docs/guides/existing-app.mdx`, "utf8");
const guideSteps = new Map(
  [...guide.matchAll(/^(\d+)\. (.*)$/gm)].map((m) => [Number(m[1]), m[2] ?? ""]),
);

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

  // Task 7 of the tutorials plan, after the rebase on main: `authtempo init` prints the secret
  // step `authtempo secret --write-env <file>`, which fills the empty AUTH_SECRET line. Main's
  // step 5 then counted the line with a value and stopped above 0, so an agent that did the
  // printed steps stopped one step too early. Now step 4 leaves the secret to step 5, and step 5
  // runs the printed step for a new app and for an existing app. The command refuses a line with
  // a value, a tracked file, and a file that git does not ignore (packages/cli/src/commands/secret.ts),
  // so the count, the removal, the secret file, and the hand copy are gone.
  it("runs the secret step that init prints, and leaves it to step 5 after init", () => {
    expect(SECRET_STEPS.map((s) => s.form)).toEqual(
      STACKS.map(() => "authtempo secret --write-env <file>"),
    );
    expect([...new Set(SECRET_STEPS.map((s) => s.file))].sort()).toEqual([".dev.vars", ".env"]);
    const step = steps[4] ?? "";
    const run = step.indexOf(
      "Then run `authtempo secret --write-env <file>`, with `.dev.vars` on Workers or `.env` on Node and Bun as `<file>`.",
    );
    expect(run).toBeGreaterThan(-1);
    for (const s of SECRET_STEPS)
      expect(STACK_INFO[s.stack].secrets.startsWith(s.file), s.stack).toBe(true);
    // Final review M4: step 4 runs no command for an existing app.
    expect(step).toContain("For a new app, the command of step 4 prints the same step.");
    const refuse = step.indexOf("If it refuses, show me its message and stop.");
    expect(refuse).toBeGreaterThan(run);
    expect(step).toContain("Never ask me for the secret, and never print or paste it.");
    for (const gone of ["grep -cE", "mktemp", "--out <file>", "the count", "secret file"])
      expect(step, gone).not.toContain(gone);
    expect(steps[3]).toContain(
      "Do each step that it prints, but the secret, the migration, and the start: steps 5 and 7 do them.",
    );
  });

  // The guide of step 4 gives the same command, so the prompt and the page cannot drift.
  it("gives the same secret step on the guide for an existing app", () => {
    expect(guide).toContain("\npnpm exec authtempo secret --write-env .env\n");
    expect(guide).not.toMatch(/--out|grep -cE|mktemp/);
  });

  // Fix round 4, M3: the git check comes before step 4 writes any code.
  it("stops outside a git repository before any code is written", () => {
    expect(steps[2]).toContain("If the project is not a git repository, tell me and stop.");
    for (const later of steps.slice(3)) expect(later).not.toContain("not a git repository");
  });

  // Final review B-I1: `git check-ignore` prints nothing for a tracked file, and a new
  // `.gitignore` line does not untrack it. So a tracked env file stops the agent first, and a new
  // line gets a second check. Run on 2026-12-12 in sh, bash, zsh, and dash on macOS and in sh and
  // bash on Debian: a tracked file exits 0 at ls-files; an ignored file passes check-ignore; an
  // untracked file and a missing file pass the second check-ignore after the new line.
  it("stops at a tracked env file, and checks the ignore again after a new line", () => {
    const step = steps[4] ?? "";
    const tracked = step.indexOf(
      "Run `git ls-files --error-unmatch .env`, or the same command on `.dev.vars`. If it exits 0, git tracks the file: stop and ask me. Do not write a secret into a tracked file.",
    );
    const ignore = step.indexOf(
      "Run `git check-ignore .dev.vars .dev.vars.authtempo-tmp` on Workers",
    );
    const again = step.indexOf(
      "If a name is missing, add it to `.gitignore` as a line of its own, and run the command again. Go on only when it prints both names.",
    );
    expect(tracked).toBeGreaterThan(-1);
    expect(ignore).toBeGreaterThan(tracked);
    expect(again).toBeGreaterThan(ignore);
    expect(again).toBeLessThan(step.indexOf("`authtempo secret --write-env <file>`"));
  });

  // Final review B-I2: step 4 does only the guide steps that add the packages, the auth module,
  // and the mount. Steps 5 to 7 of the prompt own the secret, the migration, the mail, the route,
  // the test, and the check, with their asks. The guide numbers are read from the guide, so a new
  // step order in the guide fails here.
  it("limits step 4 to the guide steps before the secret, and leaves the rest to steps 5 to 7", () => {
    const step = steps[3] ?? "";
    const first = [...guideSteps].find(([, t]) => t.includes("`authtempo secret"))?.[0] ?? 0;
    expect(first).toBeGreaterThan(1);
    expect(step).toContain(
      `If the project has an app, do steps 1 to ${first - 1} of https://authtempo.com/docs/guides/existing-app/index.md.`,
    );
    expect(guideSteps.get(1)).toContain("`@authtempo/core`");
    expect(guideSteps.get(2)).toContain("`createAuth`");
    expect(guideSteps.get(first - 1)).toContain("`auth.handle`");
    for (let n = 1; n < first; n++)
      expect(guideSteps.get(n), `guide step ${n}`).not.toMatch(/AUTH_SECRET|migrate|check/);
    expect(step).toContain("Steps 5 to 7 below do the rest of that guide.");
    expect(step).not.toContain("do the steps of https://authtempo.com/docs/guides/existing-app/");
  });

  // Fix round 1, review I2: the agent proves that git ignores the env file before the write.
  // The secret step proves it again, with each outer repository (ruling T6 of the tutorials plan).
  // Ruling T14 (a) of the final review: the secret step also needs git to ignore its temp file
  // `<file>.authtempo-tmp` (packages/cli/src/commands/secret.ts), so one check-ignore names both.
  it("checks that git ignores the env file and its temp file before the write", () => {
    const step = steps[4] ?? "";
    const ignore = step.indexOf(
      "Run `git check-ignore .dev.vars .dev.vars.authtempo-tmp` on Workers, or `git check-ignore .env .env.authtempo-tmp` on Node and Bun.",
    );
    expect(ignore).toBeGreaterThan(-1);
    expect(step).toContain("The second name is the temp file that the secret step writes first.");
    expect(ignore).toBeLessThan(step.indexOf("`authtempo secret --write-env <file>`"));
  });

  // Final review M5: step 4 runs the printed `docker run` of a Postgres stack, a throwaway
  // local database. Step 5 asks only before another new database.
  it("lets the printed docker run step make a local database, and asks before any other", () => {
    expect(steps[3]).toContain(
      "The printed `docker run` step starts a throwaway database on this machine, for development only. Run it, and do not ask me first.",
    );
    expect(steps[4]).toContain(
      "Ask me before you make any other new database, such as one for a deploy or one that holds data.",
    );
    expect(steps[4]).not.toContain("Ask me before you make a new database.");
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

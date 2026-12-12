---
title: Start with your coding agent
description: Paste one prompt into a coding agent, and let it add authtempo to your project, from the install to a proven sign-in.
type: tutorial
sources:
  - apps/site/prompts/get-started.txt
  - apps/site/src/data/prompts.ts
sidebar:
  order: 1.5
---

**For:** a developer who uses a coding agent and wants authtempo sign-in in a project.

**What it does:** this page gives the prompt that sets up authtempo in your project, from the install to a proven sign-in.

## Ask your agent

Paste this prompt into your coding agent. The same text is at [`/prompts/get-started.txt`](/prompts/get-started.txt). [Prompts for a coding agent](/docs/reference/prompts/) lists each prompt.

```text
Add authtempo sign-in to this project, from the install to a proven sign-in.
authtempo is an open-source auth library for TypeScript. Its docs are at https://authtempo.com/docs/.
Do the steps in order. Tell me the result of each step in one line.

Rules:
- Read the docs page of a step before you write code for that step.
- Use only the config keys, routes, functions, commands, and flags that the docs name. Do not invent one.
- Never print, log, or commit a secret or a connection string. Keep each one in a file that git ignores.
- Ask me before a deploy and before a change to a remote database. Ask me before a command that deletes or replaces data.
- Do not remove the auth that the app has now. If the app uses another auth product, stop and show me https://authtempo.com/docs/migrate/.
- If a command fails two times, stop. Show me the command, the exit code, and the output.

Steps:
1. Get the docs tools. Run `npx -y @authtempo/cli mcp` with the flag of the editor that you run in. The flags are `--claude-code`, `--cursor`, `--codex`, `--opencode`, and `--vscode`. For another editor, run `npx -y @authtempo/cli mcp --manual`, and add the entry that it prints. The server has the tools `docs.search`, `docs.read`, and `version`. If this session does not show the tools, ask me to approve the server and to start a new session. Until then, read https://authtempo.com/llms.txt, and fetch the Markdown copy of each page that you need.
2. Check the versions. Read the version of `@authtempo/core` in the lockfile, if the project has the package. Call `version`. If the docs are for another version, tell me before you go on.
3. Find the stack. Read `package.json`, the lockfile, and the config files of the project. Name the runtime: Cloudflare Workers, Node, or Bun. Name the database: D1, Postgres, SQLite, or MySQL. Name the framework and the package manager. Read https://authtempo.com/docs/start/index.md. Tell me the stack and the reason for it.
4. Add authtempo. If the project has an app, do the steps of https://authtempo.com/docs/guides/existing-app/index.md. Keep the framework, the database, and the package manager of the app. Read the page of the framework first. The list "Frameworks" of https://authtempo.com/llms.txt has each page. If the project has no app, run `npx -y @authtempo/cli init <dir> --stack <stack>`. The stacks are `workers-d1`, `workers-postgres`, `node`, `bun`, and `mcp-server`. The command writes new files only, and prints the next steps. Do them.
5. Make the app run on this machine. Add `@authtempo/cli` as a dev dependency. Run each `authtempo` command through the package manager, such as `pnpm exec authtempo`. Make the secret with `authtempo secret --version 1 --out <file>`. Give a new file that git ignores. Put the value in `AUTH_SECRET` of `.dev.vars` on Workers, or of `.env` on Node and Bun. Do not show the value, and delete the file after the copy. The key `secret` of the config reads `AUTH_SECRET`. It is version 1, so do not do the hint about `secrets` that the command prints. Use the database that the app has. Ask me before you make a new database. Run `authtempo migrate --target <target> --dry-run`, and show me the list. The targets are `d1`, `postgres`, `sqlite`, and `mysql`. Give the inputs of the target that https://authtempo.com/docs/reference/cli/migrate/index.md names. Then run the command again with no `--dry-run`. authtempo sends each mail through `mail.send` of the config. If the app sends mail now, call that code from `mail.send`. If it does not, ask me for the mail provider, and keep this item for step 8.
6. Add a sign-in page and one protected route. The page asks for a magic link. The route answers the signed-in user, and refuses a request with no session. Follow https://authtempo.com/docs/start/first-sign-in/index.md and the page of the framework. Write one test that signs a person in. Its mail port keeps the mail, as the test of the tutorial does.
7. Prove the result. Run the tests and the typecheck of the app. Start the app, and run `authtempo check <base url>` with the local URL of the app. Exit code 0 shows that no check failed. Show me each line that is not a pass, and tell me what it means.
8. End with a short list of the work that needs me. Use only the items that apply. The items are the sign-in to Cloudflare, the production database, and the deploy. They are also the mail provider with its DNS records, and the domain of the API. The last item is the production value of `AUTH_SECRET`. Give the docs page of each item. https://authtempo.com/docs/operations/deploy/index.md has the deploy steps. After the deploy, I run `authtempo check` with the public URL.
```

## Before you start

- A coding agent that can run a shell command. [The agents guide](/docs/guides/agents/) lists the editors that `authtempo mcp` sets up.
- Node 22.13 or newer on your machine. The CLI and the MCP server need it.
- A project folder, empty or with an app. [Choose your stack](/docs/start/) lists the stacks that `authtempo init` writes.

## Steps

1. Open a terminal in the project folder.
2. Start your coding agent in that folder.
3. Paste the prompt of the part Ask your agent.
4. Answer each question of the agent, and read the one-line result of each step.

## What the agent does

The agent does eight steps in order. It tells you the result of each step in one line.

| Step | What the agent does |
| --- | --- |
| 1 | It adds the MCP server of the docs to your editor, with `authtempo mcp`. |
| 2 | It reads the version of `@authtempo/core` and compares it with the docs. |
| 3 | It finds your runtime, your database, and your framework. |
| 4 | It adds authtempo to your app, or it writes a new project with `authtempo init`. |
| 5 | It makes the secret, runs the migration, and connects `mail.send`. |
| 6 | It adds a sign-in page and one protected route, with one test. |
| 7 | It runs the tests, and it runs `authtempo check` on the local app. |
| 8 | It lists the work that needs you. |

## What needs you

The agent cannot do these items. It lists the items that apply, and gives the docs page of an item when one exists.

- The approval of the MCP server, and a new session of the agent. [The agents guide](/docs/guides/agents/) tells how.
- The sign-in to Cloudflare, and the deploy. [Deploy](/docs/operations/deploy/) gives the steps.
- The production database. [Schema and migrations](/docs/reference/schema/) covers D1 and Postgres.
- The mail provider with its DNS records. [The config](/docs/reference/config/#top-level) shows the `mail` key.
- The domain of the API.
- The production value of `AUTH_SECRET`. [Secrets](/docs/operations/secrets/) tells how.

After the deploy, run `authtempo check` with the public URL of your API.

## Next

- [Add authtempo to an existing app](/docs/guides/existing-app/)
- [Prompts for a coding agent](/docs/reference/prompts/)
- [The agents guide](/docs/guides/agents/)

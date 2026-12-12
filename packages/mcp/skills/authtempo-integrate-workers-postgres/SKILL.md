---
name: authtempo-integrate-workers-postgres
description: Write a new Cloudflare Worker on Postgres through Hyperdrive with authtempo sign-in, through the tools of the authtempo MCP server. Use it when a person asks for authtempo in a new app on Workers and Postgres. In the steps, {dir} is the folder of the new app.
metadata:
  source: /docs/start/workers-hyperdrive/
---

# Add authtempo to a new Worker on Postgres

**For:** a coding agent that writes a new Cloudflare Worker with authtempo on Postgres through Hyperdrive for a person.

**What it does:** the `scaffold` tool writes the app of the tutorial, and gives its next steps. You run those steps, and a person signs in with a magic link.

## Before you start

- The authtempo MCP server runs in this project. Its root is the folder of the project.
- Node 22.18 or newer, pnpm 12.8.1, and Docker for the local Postgres.
- The `@authtempo` packages are on npm, so the app installs them with `pnpm install`.
- A Postgres database and a Cloudflare account, for the deploy at the end.
- Never ask the person to paste a secret into the chat. Never print a secret, and never write one into a file that git tracks.

## Steps

1. Call `docs.read` with the path `/docs/start/workers-hyperdrive/`. Read the page before you write a file.
2. Call `scaffold` with the stack `workers-postgres`. Its dir is {dir}. It writes new files and overwrites no file.
3. With no `scaffold` tool, run `npx -y @authtempo/cli init <dir> --stack workers-postgres` in the shell, with that dir as `<dir>`. It prints the same steps.
4. Show the person the `files` and the `next` list of the answer. The `README.md` of the app gives the same steps, and the check after the start.
5. The tool cannot ask git, so its `next` list always holds `git init`. Run `git rev-parse --show-toplevel` in the new folder. If it prints a path, skip `git init`.
6. Run each other command of the `next` list in the shell, in order, in the new folder.
7. The list starts a local Postgres in Docker, on 127.0.0.1 only. It is for development only, and its password is public. Put no real user data in it.
8. The step `authtempo secret --write-env .dev.vars` writes the secret into `.dev.vars`, which git ignores, and prints no value. If it refuses, show the person its message and stop.
9. The list sets `DATABASE_URL` in the shell to the local Postgres. Run that step and the migration step in one shell command, so the migration reads the value.
10. The last command starts the app and does not stop. Run it in the background. Then do the check of the `README.md`.
11. Do the deploy steps of the page with the person. Each deploy step needs the Cloudflare sign-in of the person.
12. The person sets the `DATABASE_URL` of production in a terminal of their own. Never ask the person for it in the chat.
13. Ask the person to sign in once with a mailed link.
14. When the work ends, remove the local Postgres with the command of the `README.md`. Ask the person first.

## If it fails

- The answer has `isError` and an `exists:` line: a file of the folder exists. Call `scaffold` with a new folder.
- The answer has `isError` and the text "outside the server root": give a relative path inside the root.
- A command of the list exits 2 and prints a `stopped:` line. [The exit codes](/docs/reference/cli/#the-exit-codes) give each code.
- `authtempo migrate` stops before a write. [The version gate](/docs/reference/cli/migrate/#the-version-gate) tells why.
- [`origin_not_trusted`](/docs/reference/errors/#origin_not_trusted): a page posts from an origin that is not `baseURL`. Add the origin to `trustedOrigins`.
- [`rate_limited`](/docs/reference/errors/#rate_limited): a limit of the flow is full. Wait for the window to end.

## Next

- [Your first sign-in from a web app](/docs/start/first-sign-in/)
- After the deploy, use the skill `authtempo-check-deployment`.

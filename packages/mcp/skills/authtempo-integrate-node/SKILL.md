---
name: authtempo-integrate-node
description: Write a new Node server on Postgres with authtempo sign-in, through the tools of the authtempo MCP server. Use it when a person asks for authtempo in a new Node app. In the steps, {dir} is the folder of the new app.
metadata:
  source: /docs/start/node/
---

# Add authtempo to a new Node server

**For:** a coding agent that writes a new Node HTTP server with authtempo on Postgres for a person.

**What it does:** the `scaffold` tool writes the app of the tutorial, and gives its next steps. You run those steps, and a person can sign in with a magic link.

## Before you start

- The authtempo MCP server runs in this project. Its root is the folder of the project.
- Node 22.18 or newer, pnpm 12.8.1, and Docker for the local Postgres.
- The `@authtempo` packages are on npm, so the app installs them with `pnpm install`.
- Never ask the person to paste a secret into the chat. Never print a secret, and never write one into a file that git tracks.

## Steps

1. Call `docs.read` with the path `/docs/start/node/`. Read the page before you write a file.
2. Call `scaffold` with the stack `node`. Its dir is {dir}. It writes new files and overwrites no file.
3. With no `scaffold` tool, run `npx -y @authtempo/cli init <dir> --stack node` in the shell, in the folder of the project. Use that dir as `<dir>`.
4. Show the person the `files` and the `next` list of the answer. The `README.md` of the app gives the same steps, and the check after the start.
5. Follow the `next` steps and the lines after them. Skip `git init` inside a git repository of the person. Run it where that repository ignores the app folder. The git step of the tool asks git first.
6. Run the steps in order, in one shell that starts in the folder of the project. The first step goes into the new folder.
7. The steps start a local Postgres in Docker, on 127.0.0.1 only. It is for development only, and its password is public. Put no real user data in it.
8. The step `pnpm exec authtempo secret --write-env .env` writes the secret into `.env`, which git ignores, and prints no value. If it refuses, show the person its message and stop.
9. The last step starts the server and does not stop. Run it in the background. Then do the check that the lines after the steps give.
10. The server applies the migrations at its start. Do not run them a second time.
11. Then send the sign-in request of the lines after the steps. The process that you started prints a line that starts with `my-app: LOCAL DEV MAIL, NOT FOR A DEPLOY:`, and the line holds the link.
12. Read that line from the output of that process, and follow the part "Sign in on this machine" of `README.md`. The magic link is a credential: give the person no link and no token.
13. Before a deploy, replace `mailFor` of the app with a call to the mail provider of the person. [Send mail from a deploy](/docs/guides/mail-transport/) tells how. Ask the person for the provider. The person keeps the API token of the provider in their own terminal or secret store, never in the chat.
14. When the work ends, remove the local Postgres with the command of the `README.md`. Ask the person first.

## If it fails

- The answer has `isError` and an `exists:` line: a file of the folder exists. Call `scaffold` with a new folder.
- The answer has `isError` and the text "outside the server root": give a relative path inside the root.
- A step exits 2 and prints a `stopped:` line. [The exit codes](/docs/reference/cli/#the-exit-codes) give each code.
- [`origin_not_trusted`](/docs/reference/errors/#origin_not_trusted): a page posts from an origin that is not `baseURL`. Add the origin to `trustedOrigins`.
- [`rate_limited`](/docs/reference/errors/#rate_limited): a limit of the flow is full. Wait for the window to end.
- A sign-in request answers 500, and the log names `NoMailTransportError`: the app has no mail provider, and this run is not local. [Send mail from a deploy](/docs/guides/mail-transport/) gives the fix.

## Next

- [Your first sign-in from a web app](/docs/start/first-sign-in/)
- After the deploy, use the skill `authtempo-check-deployment`.

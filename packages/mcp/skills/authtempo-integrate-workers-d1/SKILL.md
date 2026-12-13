---
name: authtempo-integrate-workers-d1
description: Write a new Cloudflare Worker on D1 with authtempo sign-in, through the tools of the authtempo MCP server. Use it when a person asks for authtempo in a new app on Workers and D1. In the steps, {dir} is the folder of the new app.
metadata:
  source: /docs/start/workers-d1/
---

# Add authtempo to a new Worker on D1

**For:** a coding agent that writes a new Cloudflare Worker with authtempo on a D1 database for a person.

**What it does:** the `scaffold` tool writes the app of the tutorial, and gives its next steps. You run those steps, and a person signs in with a magic link.

## Before you start

- The authtempo MCP server runs in this project. Its root is the folder of the project.
- Node 22.18 or newer, and pnpm 12.8.1.
- The `@authtempo` packages are on npm, so the app installs them with `pnpm install`.
- A Cloudflare account, for the deploy at the end.
- Never ask the person to paste a secret into the chat. Never print a secret, and never write one into a file that git tracks.

## Steps

1. Call `docs.read` with the path `/docs/start/workers-d1/`. Read the page before you write a file.
2. Call `scaffold` with the stack `workers-d1`. Its dir is {dir}. It writes new files and overwrites no file.
3. With no `scaffold` tool, run `npx -y @authtempo/cli init <dir> --stack workers-d1` in the shell, in the folder of the project. Use that dir as `<dir>`.
4. Show the person the `files` and the `next` list of the answer. The `README.md` of the app gives the same steps, and the check after the start.
5. Follow the `next` steps and the lines after them. Skip `git init` inside a git repository of the person. Run it where that repository ignores the app folder. The git step of the tool asks git first.
6. Run the steps in order, in one shell that starts in the folder of the project. The first step goes into the new folder.
7. The step `pnpm exec authtempo secret --write-env .dev.vars` writes the secret into `.dev.vars`, which git ignores, and prints no value. If it refuses, show the person its message and stop.
8. The last step starts the app and does not stop. Run it in the background. Then do the check that the lines after the steps give.
9. Then send the sign-in request of the lines after the steps. The process that you started prints a line that starts with `my-app: LOCAL DEV MAIL, NOT FOR A DEPLOY:`, and the line holds the link.
10. Read that line from the output of that process, and follow the part "Sign in on this machine" of `README.md`. The magic link is a credential: give the person no link and no token.
11. Before a deploy, replace `mailFor` of the app with a call to the mail provider of the person. [Send mail from a deploy](/docs/guides/mail-transport/) tells how. Ask the person for the provider. The person keeps the API token of the provider in their own terminal or secret store, never in the chat.
12. Do the deploy steps of the page with the person. Each deploy step needs the Cloudflare sign-in of the person. Each step that takes a secret runs in a terminal of the person.

## If it fails

- The answer has `isError` and an `exists:` line: a file of the folder exists. Call `scaffold` with a new folder.
- The answer has `isError` and the text "outside the server root": give a relative path inside the root.
- A step exits 2 and prints a `stopped:` line. [The exit codes](/docs/reference/cli/#the-exit-codes) give each code.
- `pnpm exec authtempo migrate` stops before a write. [The version gate](/docs/reference/cli/migrate/#the-version-gate) tells why.
- [`origin_not_trusted`](/docs/reference/errors/#origin_not_trusted): a page posts from an origin that is not `baseURL`. Add the origin to `trustedOrigins`.
- [`rate_limited`](/docs/reference/errors/#rate_limited): a limit of the flow is full. Wait for the window to end.
- A sign-in request answers 500, and the log names `NoMailTransportError`: the app has no mail provider, and this run is not local. [Send mail from a deploy](/docs/guides/mail-transport/) gives the fix.

## Next

- [Your first sign-in from a web app](/docs/start/first-sign-in/)
- After the deploy, use the skill `authtempo-check-deployment`.

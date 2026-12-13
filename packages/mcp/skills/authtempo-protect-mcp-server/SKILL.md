---
name: authtempo-protect-mcp-server
description: Let authtempo sign in the callers of an MCP server of the person, with access tokens for its resource, through the tools of the authtempo MCP server. Use it for a new MCP server on Workers with D1, or for an MCP server that exists. In the steps, {dir} is the folder of a new app.
metadata:
  source: /docs/guides/mcp-server/
---

# Protect an MCP server with authtempo

**For:** a coding agent that adds authtempo sign-in to the MCP server of a person.

**What it does:** core mints the access tokens. `requireMcpAuth` lets a request reach a tool only with a valid token for the MCP resource.

## Before you start

- The authtempo MCP server runs in this project. Its root is the folder of the project.
- Node 22.18 or newer, and pnpm 12.8.1.
- The `@authtempo` packages are on npm, so the app installs them with `pnpm install`.
- A Cloudflare account and a domain on Cloudflare, for the deploy.
- Never ask the person to paste a secret into the chat. Never print a secret, and never write one into a file that git tracks.

## Steps

1. Call `docs.read` with the path `/docs/guides/mcp-server/`. Read the whole page.
2. Ask the person if the MCP server exists. For a new server, do steps 3 to 13. Else do steps 14 to 16.
3. Call `scaffold` with the stack `mcp-server`. Its dir is {dir}. It writes the app of the tutorial.
4. With no `scaffold` tool, run `npx -y @authtempo/cli init <dir> --stack mcp-server` in the shell, in the folder of the project. Use that dir as `<dir>`.
5. Show the person the `files` and the `next` list of the answer. The `README.md` of the app gives the same steps, and the check after the start.
6. Follow the `next` steps and the lines after them. Skip `git init` inside a git repository of the person. Run it where that repository ignores the app folder. The git step of the tool asks git first.
7. Run the steps in order, in one shell that starts in the folder of the project. The first step goes into the new folder.
8. The step `pnpm exec authtempo secret --write-env .dev.vars` writes the secret into `.dev.vars`, which git ignores, and prints no value. If it refuses, show the person its message and stop.
9. The last step starts the app and does not stop. Run it in the background. Then do the check that the lines after the steps give.
10. Then send the sign-in request of the lines after the steps. The process that you started prints a line that starts with `my-app: LOCAL DEV MAIL, NOT FOR A DEPLOY:`, and the line holds the link.
11. Read that line from the output of that process, and follow the part "Sign in on this machine" of `README.md`. The magic link is a credential: give the person no link and no token.
12. Before a deploy, replace `mailFor` of the app with a call to the mail provider of the person. [Send mail from a deploy](/docs/guides/mail-transport/) tells how. Ask the person for the provider. The person keeps the API token of the provider in their own terminal or secret store, never in the chat.
13. Do the deploy steps of the tutorial [An MCP server on Workers with D1](/docs/start/mcp-server/) with the person. They add a route or a custom domain, set `BASE_URL` to that origin, and deploy the Worker. Each deploy step needs the Cloudflare sign-in of the person. Each step that takes a secret runs in a terminal of the person. Then go to step 17.
14. Do step 1 of the guide: turn on `oauth` in the config of core, with each option of that step.
15. Do step 2 of the guide: answer each path under `/.well-known/` with the documents of core.
16. Do step 3 of the guide: wrap the handler of the MCP route in `requireMcpAuth` of `@authtempo/verify/mcp`.
17. Ask the person to connect an MCP client to the deployed origin. Then ask the person to sign in and to call a tool.

## If it fails

- The answer of `scaffold` has `isError` and an `exists:` line: a file of the folder exists. Call `scaffold` with a new folder.
- A step exits 2 and prints a `stopped:` line. [The exit codes](/docs/reference/cli/#the-exit-codes) give each code.
- [`invalid_token`](/docs/reference/errors/#oauth-invalid_token): the token is expired, of another resource, or not an OAuth access token.
- [`insufficient_scope`](/docs/reference/errors/#oauth-insufficient_scope): the token lacks the scope of the challenge. The client must ask for that scope.
- [`invalid_client`](/docs/reference/errors/#oauth-invalid_client): the client id is unknown. It must be the URL of a metadata document that the guarded fetch accepts.
- A source that fails gives 503 with no body. [The verify MCP entry](/docs/reference/verify-mcp/) lists both sources.
- A sign-in request answers 500, and the log names `NoMailTransportError`: the app has no mail provider, and this run is not local. [Send mail from a deploy](/docs/guides/mail-transport/) gives the fix.

## Next

- [An MCP server on Workers with D1](/docs/start/mcp-server/)
- [Be the OAuth and OIDC provider for MCP clients](/docs/guides/oauth-provider/)

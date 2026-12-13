---
"@authtempo/mcp": patch
---

The skill for an existing app writes `AUTH_SECRET` with `authtempo secret --write-env`, the secret step that `authtempo init` prints. The skill no longer counts the line, removes an empty line, or copies a secret file by hand. The command refuses a line with a value, a file that git tracks, and a file that git does not ignore. Each skill that runs an `authtempo` command now also gives the npx form. With no `@authtempo/cli` in the app, the agent runs `npx -y @authtempo/cli`, as the prompts of the site tell.

Before the secret step, the skill for an existing app checks that git ignores the env file and its temp file, with one `git check-ignore`. Each stack skill now ends with the local sign-in. The agent reads the mail line from the output of the server that it started, and follows the `README.md` of the app. Before a deploy, the skill sets the mail provider of the person, and the person keeps its token out of the chat. A 500 with `NoMailTransportError` has a line in "If it fails".

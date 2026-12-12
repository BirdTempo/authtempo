---
"@authtempo/mcp": patch
---

The skill for an existing app writes `AUTH_SECRET` with `authtempo secret --write-env`, the secret step that `authtempo init` prints. It no longer counts the line, removes an empty line, or copies a secret file by hand: the command refuses a line with a value, a file that git tracks, and a file that git does not ignore. Each skill that runs an `authtempo` command also tells the agent to run `npx -y @authtempo/cli` when the app has no `@authtempo/cli`, as the prompts of the site do.

---
"@authtempo/mcp": patch
---

The stack prompts take a folder inside the server root, and give the `init` command for a session with no local tool. The default folder is no longer under `examples/`, and no skill names a clone or a folder of the authtempo repo.

The `scaffold` tool gives a fuller answer. After the JSON, its text holds the lines that `init` prints after its steps. They are the check, the warnings of the local Postgres, the line on `git init`, and the docs link. The `git init` step of `next` asks git first. It skips `git init` inside a git repository that keeps the app, as `init` does. The keys of the answer do not change.

Each stack skill runs the steps that `scaffold` or `authtempo init` gives, in the form that `init` prints. The secret step is `pnpm exec authtempo secret --write-env`: it prints no value, and the skill stops when it refuses. No skill asks the person for a secret in the chat. The Worker on Postgres skill no longer asks for `DATABASE_URL`. The person runs the production database steps in a terminal of their own, and gives only the exit codes and the Hyperdrive id. The MCP server skill keeps the deploy for a new server.

The docs index of the server has a new guide, "Send mail from a deploy". It gives the message of the mail port, the rules for `send`, and a tested call to a mail provider.

The existing-app, deployment check, and migration skills run the CLI as `pnpm exec authtempo`, `npx authtempo` on npm, or `yarn authtempo`, and never as `npm exec authtempo`, which drops flags.

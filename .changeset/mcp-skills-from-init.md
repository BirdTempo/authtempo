---
"@authtempo/mcp": patch
---

The stack prompts take a folder inside the server root, and give the `init` command for a session with no local tool. The default folder is no longer under `examples/`, and no skill names a clone or a folder of the authtempo repo.

Each stack skill runs the next steps that `scaffold` or `authtempo init` gives. It skips `git init` when a git repository holds the new folder. The secret step is `authtempo secret --write-env`: it prints no value, and the skill stops when it refuses. No skill asks the person to paste a secret into the chat. The Worker on Postgres skill no longer asks for `DATABASE_URL`: the steps set it to the local Postgres.

The existing-app skill runs the CLI as `pnpm exec authtempo`, `npx authtempo` on npm, or `yarn authtempo`, and never as `npm exec authtempo`, which drops flags.

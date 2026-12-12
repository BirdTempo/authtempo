---
"@authtempo/cli": minor
---

`authtempo secret --env-file <path>` writes a new app secret into the empty `AUTH_SECRET` line of an env file, with mode 0600, and prints no value. It refuses a file that git tracks or does not ignore, and a line that has a value.

The next steps of `authtempo init` run as printed. A Postgres stack starts a local Postgres with `docker run` first. Each stack fills `AUTH_SECRET` with `authtempo secret --env-file`. The Bun stack starts with `pnpm exec bun --env-file=.env`. `init` then prints a `curl` of `GET /auth/health`.

Each scaffold has a `pnpm-workspace.yaml` whose `allowBuilds` lets pnpm 11 and later run the install scripts of the stack. The `.env.example` of Node and Bun names the local Postgres in `DATABASE_URL`. The files of `authtempo init` name no folder and no script of the authtempo repo.

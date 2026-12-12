---
"@authtempo/cli": minor
---

`authtempo secret --write-env <path>` writes a new app secret into the empty `AUTH_SECRET` line of an env file, with mode 0600, and prints no value. It writes only when git proves that the file is safe. A git work tree must hold it, git must not track it, and git must ignore it and its temp file. Each work tree around that one must do the same. With no git or no work tree it refuses: use `--out` and copy the value. It also refuses a line that has a value.

The next steps of `authtempo init` run as printed. Outside a git work tree they start with `git init`; inside one, `init` prints no `git init` and names the repository. A Postgres stack starts a local Postgres on `127.0.0.1` with `docker run`, and waits until it answers. `init` then says that this database is for local development only. Each stack fills `AUTH_SECRET` with `authtempo secret --write-env`. The Bun stack starts with `pnpm exec bun --env-file=.env`. `init` then prints a `curl` of `GET /auth/health`.

Each scaffold gives a first sign-in on this machine with no mail provider. Its mail transport, `mailFor` of `BASE_URL`, writes each mail as one console line when the host of `BASE_URL` is `localhost`, `127.0.0.1`, or `[::1]`. On any other `BASE_URL`, it throws `NoMailTransportError` with the docs URL, so a deploy with no mail answers 500 at once. The test is the configured origin, never a header of a request. After the check, `init` prints the sign-in request, and the README gives the next steps up to `GET /me`. The `.dev.vars.example` of a Worker stack sets `BASE_URL` to the origin of `wrangler dev`.

Each scaffold has a `pnpm-workspace.yaml` whose `allowBuilds` lets pnpm 11 and later run the install scripts of the stack. Its `.gitignore` lists each copy of a secrets file. The `.env.example` of Node and Bun names the local Postgres in `DATABASE_URL`. The files of `authtempo init` name no folder and no script of the authtempo repo.

---
title: authtempo init
description: Write a new app with a magic link sign-in on Workers with D1, Workers with Postgres, Node, Bun, or an MCP server on Workers with D1.
type: reference
sources:
  - packages/cli/README.md "init"
sidebar:
  order: 2
---

**For:** a developer who starts a new app with authtempo.

**What it does:** this page lists the stacks of `authtempo init`, the files that it writes, and the next steps that it prints.

## Before you start

- Read [The CLI](/docs/reference/cli/) for the exit codes and the output.
- [Choose your stack](/docs/start/) compares the stacks.

## The command

The `@authtempo` packages are on npm. Add the CLI to your app with `pnpm add -D @authtempo/cli`, and run each command as `pnpm exec authtempo …`.

A new app has no CLI yet. Run `init` with `npx` in the folder where the app goes:

```sh
npx -y @authtempo/cli init my-app --stack workers-d1
```

The new app holds the CLI as a dev dependency, so each later step runs `pnpm exec authtempo`.

| Flag | What it does |
| --- | --- |
| `[dir]` | The folder of the app. The default is the current folder. |
| `--stack <stack>` | `workers-d1`, `workers-postgres`, `node`, `bun`, or `mcp-server`. It has no default. |
| `--json` | Prints `{ stack, dir, files, next, exit, stopped }`. `exit`: the exit code of the run. `stopped`: the reason of a stop or a usage error, or null. |
| `-h`, `--help` | Prints the complete help. The command ignores every other argument. |

| Exit code | What it means |
| --- | --- |
| 0 | The command wrote every file, and printed the next steps. |
| 2 | A usage error, or the folder holds a file of the app. The command then writes nothing. |

## The stacks

| Stack | The example that it copies | The tutorial |
| --- | --- | --- |
| `workers-d1` | `examples/worker-d1` | [Workers on D1](/docs/start/workers-d1/) |
| `workers-postgres` | `examples/worker-postgres` | [Workers on Postgres through Hyperdrive](/docs/start/workers-hyperdrive/) |
| `node` | `examples/node` | [Node](/docs/start/node/) |
| `bun` | `examples/node`, with `bun src/main.ts` as its start script | [Bun](/docs/start/bun/) |
| `mcp-server` | `examples/mcp-server`, an MCP server on a Worker with D1 | [An MCP server on Workers with D1](/docs/start/mcp-server/) |

The `node` stack and the `bun` stack need Node 22.18 or newer. Node runs their `.ts` files with its type stripping.

## The files

- Each file of the example app of the stack. The tutorial of the stack shows them.
- `tsconfig.base.json`, a copy of the base config of authtempo. Each `tsconfig*.json` of the app extends it.
- `README.md`, with the next steps, the check, and the links.
- `.gitignore`, which lists `node_modules`, `.wrangler/`, `.dev.vars*`, `.env*`, and `dist`, and keeps `.dev.vars.example` and `.env.example`.
- `.dev.vars.example` on Workers, or `.env.example` on Node and Bun. Its `AUTH_SECRET` line has no value. On Node and Bun, `DATABASE_URL` names the local Postgres of the `docker run` step.
- `pnpm-workspace.yaml`, whose `allowBuilds` lets pnpm run the install scripts of the stack: `esbuild` and `workerd` on Workers, `bun` on Node and Bun. pnpm 11 and later stop an install with `ERR_PNPM_IGNORED_BUILDS` without it. Other package managers do not read it.

## The next steps

`init` prints these steps after `cd my-app`. Each one runs as printed, and the release check runs them from the packed CLI. The start runs in the foreground, so the check runs in a second terminal.

`git init` comes first, because the secret step writes only into a file that git ignores in a git work tree. When the new folder is inside a git work tree already, `init` prints no `git init`. After the steps, it prints `No git init: the app is inside the git repository at <top folder>.`, and the other steps stay the same. A repository can ignore the files of the app, such as a home folder with a `.gitignore` of `*`. `init` asks git about the `package.json` of the app. When git ignores it, `init` prints `git init` and a line that names the repository that ignores the app. When git is missing or cannot answer, `init` prints `git init` and a line that tells you to skip it inside a repository of your own.

The Postgres stacks start a database in Docker on `127.0.0.1` only, and wait until it answers. After the check, `init` prints these lines:

- The local Postgres is for development only: its password tempo is public.
- Put no real user data in it, and keep its bind to 127.0.0.1.
- Deploy with a database that has its own strong password.
- When you finish, remove the container and its data: `docker rm -f -v my-app-postgres`

### `workers-d1`

```sh
cd my-app
git init
pnpm install
cp .dev.vars.example .dev.vars
pnpm exec authtempo secret --write-env .dev.vars
pnpm exec authtempo migrate --target d1
pnpm dev
```

Check: `curl -i http://localhost:8787/auth/health`

### `workers-postgres`

```sh
cd my-app
git init
docker run -d --name my-app-postgres -e POSTGRES_USER=tempo -e POSTGRES_PASSWORD=tempo -e POSTGRES_DB=tempo_auth -p 127.0.0.1:5439:5432 postgres:17.12-alpine
pnpm install
docker exec my-app-postgres timeout 30 sh -c 'until pg_isready -h 127.0.0.1 -U tempo -q; do sleep 1; done'
cp .dev.vars.example .dev.vars
pnpm exec authtempo secret --write-env .dev.vars
export DATABASE_URL='postgres://tempo:tempo@127.0.0.1:5439/tempo_auth'
pnpm exec authtempo migrate --target postgres
pnpm dev
```

Check: `curl -i http://localhost:8787/auth/health`

The migration reads `DATABASE_URL`. `wrangler dev` reads `localConnectionString` of `wrangler.jsonc`, which names the same database. For another Postgres, change both.

### `node`

```sh
cd my-app
git init
docker run -d --name my-app-postgres -e POSTGRES_USER=tempo -e POSTGRES_PASSWORD=tempo -e POSTGRES_DB=tempo_auth -p 127.0.0.1:5439:5432 postgres:17.12-alpine
pnpm install
docker exec my-app-postgres timeout 30 sh -c 'until pg_isready -h 127.0.0.1 -U tempo -q; do sleep 1; done'
cp .env.example .env
pnpm exec authtempo secret --write-env .env
node --env-file=.env src/main.ts
```

Check: `curl -i http://127.0.0.1:3000/auth/health`

### `bun`

```sh
cd my-app
git init
docker run -d --name my-app-postgres -e POSTGRES_USER=tempo -e POSTGRES_PASSWORD=tempo -e POSTGRES_DB=tempo_auth -p 127.0.0.1:5439:5432 postgres:17.12-alpine
pnpm install
docker exec my-app-postgres timeout 30 sh -c 'until pg_isready -h 127.0.0.1 -U tempo -q; do sleep 1; done'
cp .env.example .env
pnpm exec authtempo secret --write-env .env
pnpm exec bun --env-file=.env src/main.ts
```

Check: `curl -i http://127.0.0.1:3000/auth/health`

### `mcp-server`

```sh
cd my-app
git init
pnpm install
cp .dev.vars.example .dev.vars
pnpm exec authtempo secret --write-env .dev.vars
pnpm exec authtempo migrate --target d1
pnpm dev
```

Check: `curl -i http://localhost:8787/auth/health`

## The rules

- The files are those of the example apps, with five changes only.
- The name of the app is `my-app`, and each `@authtempo` package has its exact version.
- Each `tsconfig*.json` extends the copied base config. The test script of `workers-d1` and `mcp-server` has no bundle proof of the example.
- The start script of the Bun stack is `bun src/main.ts`.
- `init` runs no install, starts no container, and needs no network. It prints each of these as a next step.
- `init` writes no secret. The step `authtempo secret --write-env` fills `AUTH_SECRET`, and prints no value. A test scans each file for a key, a token, and a password.
- A folder that holds any file of the stack stops the run with exit 2. `init` then lists each such file, and writes nothing.
- The Node and Bun servers apply the migrations at their start. On Workers, a next step runs `authtempo migrate`.
- `GET /auth/health` answers 200 in each app. `GET /auth/ready` answers 404, because readiness needs `observe` with a sink.
- A new app names each `@authtempo` package at the version of the CLI.

## Next

- [authtempo migrate](/docs/reference/cli/migrate/)
- [Workers on D1](/docs/start/workers-d1/)
- [Deploy](/docs/operations/deploy/)

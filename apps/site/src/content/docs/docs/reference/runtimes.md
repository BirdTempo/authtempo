---
title: Runtimes and compatibility flags
description: The runtimes that authtempo runs on, the Workers flags of each package, and what each runtime needs from the app.
type: reference
sources:
  - README.md "Rules that the code enforces"
  - examples/worker/wrangler.jsonc
  - packages/adapter-sqlite/README.md "Workers"
  - packages/adapter-mysql/README.md "Workers through Hyperdrive"
---

**For:** a developer who picks a runtime, or an operator who writes a `wrangler.jsonc`.

**What it does:** this page lists each runtime, the packages that run on it, and the flags and settings that each needs.

## Before you start

- Read [Choose your stack](/docs/start/) for the four stacks with a tutorial each.

## The runtimes

| Runtime | Version | Storage | Tutorial |
| --- | --- | --- | --- |
| Cloudflare Workers | compatibility date `2026-09-30` | D1, or Postgres through Hyperdrive. Also libSQL over `https:` or `libsql:`, and MySQL through Hyperdrive: each in a bundle proof, not a deploy. | [Workers on D1](/docs/start/workers-d1/), [Workers on Postgres](/docs/start/workers-hyperdrive/) |
| Node | 22 or newer | Postgres. SQLite through `node:sqlite` (Node 22.13 to 22.x, and Node 23.4 or newer), better-sqlite3 (Node 22 or newer), or libSQL. MySQL 8.4 or later. | [Node](/docs/start/node/), [SQLite](/docs/guides/sqlite/), [MySQL](/docs/guides/mysql/) |
| Bun | 1.4.3, the tested version | Postgres. SQLite through `bun:sqlite`. | [Bun](/docs/start/bun/), [SQLite](/docs/guides/sqlite/) |

## The Workers flags

Workers turn Node.js compatibility on by default from compatibility date 2026-08-04.

| Package | The flags | Why |
| --- | --- | --- |
| `@authtempo/core` | `no_nodejs_compat`, `no_nodejs_compat_v2` | Core imports no `node:` module. The flags prove it on each deploy. |
| `@authtempo/adapter-d1` | `no_nodejs_compat`, `no_nodejs_compat_v2` | The same. |
| `@authtempo/compat-better-auth` on D1 | `no_nodejs_compat`, `no_nodejs_compat_v2` | The same. |
| `@authtempo/legacy-hashes` | `no_nodejs_compat`, `no_nodejs_compat_v2` | Its vectors run in a proof Worker with both flags. |
| `@authtempo/adapter-postgres` | `nodejs_compat` | postgres.js needs the Node modules of sockets. |
| `@authtempo/adapter-sqlite` with libSQL | `no_nodejs_compat`, `no_nodejs_compat_v2` | The `libsql` entry and `@libsql/client/web` use `fetch`. A proof Worker bundles them with both flags. |
| `@authtempo/adapter-mysql` | `nodejs_compat` | mysql2 needs the Node modules of sockets. The package needs mysql2 3.24.5 or later. Hyperdrive needs 3.13.0 or later and `disableEval: true`. |
| `@authtempo/core` with `jwtMint.alg: "ML-DSA-44"` | `webcrypto_modern_algorithms`. On Node, no flag: Node 24.7 or newer. | Core signs with the Web Crypto of the runtime. Without ML-DSA-44 there, `createAuth` throws. Cloudflare can change the API of this flag. Node marks the API as experimental, prints a warning, and can change it. |
| `@authtempo/verify` for ML-DSA-44 tokens | `webcrypto_modern_algorithms`. On Node, no flag: Node 24.7 or newer. | The verifier checks with the Web Crypto of the runtime. Without ML-DSA-44 there, it starts, and it answers `null` for each ML-DSA-44 token. Node marks the API as experimental, prints a warning, and can change it. |

- The example Worker bundles itself in its test, and fails on any `node:` import.
- The vitest pool of Workers turns Node.js modules on for its own runner. A test in the pool cannot show a `node:` import. Only the bundle check shows it.
- The import CLI runs on Node.

## What each runtime needs

- **Workers:** the default `clientIp` reads `cf-connecting-ip`, which Cloudflare sets. A password hash needs Workers Paid, because one hash needs more CPU than Workers Free gives one request.
- **Workers with Hyperdrive:** make one postgres.js client for each request with `max: 1`, `prepare: false`, and `fetch_types: false`. End it in `ctx.waitUntil`, but only after the work that `handle` passes to `waitUntil` settles. The phone code request, the phone add, the link-mode and code-mode sign-up, and the resend query that client after the answer. An end at once makes them fail with no SMS and no mail. `examples/worker-postgres` shows the order.
- **Node and Bun:** pass `clientIp`. Without it, a caller sets `cf-connecting-ip` and passes any per-IP limit.
- **Node and Bun:** core uses Web Crypto and the Fetch API of the runtime. Serve `auth.handle` from a server that gives it a `Request`.
- **Serverless Node hosts:** a host that stops the function after the answer also stops the work after the answer. An example is the SMS of a phone code. Pass the host's `waitUntil` to `handle`, or to the binding. The Better Auth shim takes it as the second argument: `toNodeHandler(auth, { waitUntil })` and `toNextJsHandler(auth, { waitUntil })`. On Next, pass `(p) => after(p)` of `next/server`.

## Next

- [Choose your stack](/docs/start/)
- [Deploy](/docs/operations/deploy/)
- [The architecture](/docs/concepts/architecture/)

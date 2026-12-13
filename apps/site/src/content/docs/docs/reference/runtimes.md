---
title: Runtimes and compatibility flags
description: The runtimes that authtempo runs on, the Workers flags of each package, and what each runtime needs from the app.
type: reference
sources:
  - README.md "Rules that the code enforces"
  - examples/worker/wrangler.jsonc
  - packages/adapter-sqlite/README.md "Workers"
  - packages/adapter-mysql/README.md "Workers through Hyperdrive"
  - packages/core/src/transport-report.ts
  - scripts/node-versions-plan.mjs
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

## The key agreement report

`@authtempo/core/transport-report` runs on Node only. On Workers, Bun, and Deno the entry loads with no Node.js module, but `reportKeyAgreement` throws a `TypeError`. [The report of a running process](/docs/concepts/post-quantum/#the-report-of-a-running-process) tells what the report does.

What the report sees depends on the Node version, its OpenSSL, and the kind of socket. Each row is one measure of one official build, on the CI job `node-versions`. A version that is not in the tables is not measured. A build that links another OpenSSL, such as a Homebrew build, can differ.
The first table gives a `fetch` hop and a direct `tls.connect`, each to the hybrid server and to a classical server. The hybrid server is a local server of the same Node. It offers only `X25519MLKEM768` where the runtime has the group. On the four OpenSSL 3.0 rows the runtime has no group, so that server cannot offer the group and keeps its defaults. The classical server offers only X25519.

| Node | OpenSSL | Measured | The hybrid server | A classical server | `source` of a `fetch` hop | A direct `tls.connect` | Events at the start |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 22.0.0 | 3.0.13 | 2026-12-12, CI job `node-versions`, official build | `no`, `post_quantum_off` | `no`, `post_quantum_off` | `fetch` | no event | `tls_sockets_unseen`, `runtime_no_ml_kem` |
| 22.13.0 | 3.0.15 | 2026-12-12, CI job `node-versions`, official build | `no`, `post_quantum_off` | `no`, `post_quantum_off` | `fetch` | no event | `tls_sockets_unseen`, `runtime_no_ml_kem` |
| 22.24.0 | 3.5.10 | 2026-12-13, CI job `node-versions`, official build | `unknown`, `group_not_named` | `no`, `post_quantum_off` | `socket` | one event | none |
| 23.4.0 | 3.0.15 | 2026-12-12, CI job `node-versions`, official build | `no`, `post_quantum_off` | `no`, `post_quantum_off` | `fetch` | no event | `tls_sockets_unseen`, `runtime_no_ml_kem` |
| 24.0.0 | 3.0.16 | 2026-12-12, CI job `node-versions`, official build | `no`, `post_quantum_off` | `no`, `post_quantum_off` | `fetch` | no event | `tls_sockets_unseen`, `runtime_no_ml_kem` |
| 24.7.0 | 3.5.2 | 2026-12-12, CI job `node-versions`, official build | `unknown`, `group_not_named` | `no`, `post_quantum_off` | `socket` | one event | none |
| 24.21.0 | 3.5.8 | 2026-12-13, CI job `node-versions`, official build | `yes` | `no`, `post_quantum_off` | `fetch` | one event | none |
| 26.10.0 | 3.5.8 | 2026-12-13, CI job `node-versions`, official build | `yes` | `no`, `post_quantum_off` | `fetch` | one event | none |

The second table gives five more kinds of socket, each to a hybrid server of its own, as above. Each server is on 127.0.0.1, so a plain socket gives the code `loopback`. To another machine, the code of a plain socket is `socket_unseen`.

| Node | Measured | `net.connect` | `http.request` | `https.request` with an agent | A driver: plain, then `tls.connect` | HTTP/2 |
| --- | --- | --- | --- | --- | --- | --- |
| 22.0.0 | 2026-12-13, CI job `node-versions`, official build | `unknown`, `loopback` | `unknown`, `loopback` | no event | `unknown`, `loopback` | no event |
| 22.13.0 | 2026-12-13, CI job `node-versions`, official build | `unknown`, `loopback` | `unknown`, `loopback` | no event | `unknown`, `loopback` | no event |
| 22.24.0 | 2026-12-13, CI job `node-versions`, official build | `unknown`, `loopback` | `unknown`, `loopback` | `unknown`, `group_not_named` | `unknown`, `loopback` | `unknown`, `group_not_named` |
| 23.4.0 | 2026-12-13, CI job `node-versions`, official build | `unknown`, `loopback` | `unknown`, `loopback` | no event | `unknown`, `loopback` | no event |
| 24.0.0 | 2026-12-13, CI job `node-versions`, official build | `unknown`, `loopback` | `unknown`, `loopback` | no event | `unknown`, `loopback` | no event |
| 24.7.0 | 2026-12-13, CI job `node-versions`, official build | `unknown`, `loopback` | `unknown`, `loopback` | `unknown`, `group_not_named` | `unknown`, `loopback` | `unknown`, `group_not_named` |
| 24.21.0 | 2026-12-13, CI job `node-versions`, official build | `unknown`, `loopback` | `unknown`, `loopback` | `yes` | `unknown`, `loopback` | `yes` |
| 26.10.0 | 2026-12-13, CI job `node-versions`, official build | `unknown`, `loopback` | `unknown`, `loopback` | `yes` | `unknown`, `loopback` | `yes` |

- The CI job `node-versions` runs the report on each official build of the tables, and pins each value. A site test holds both tables to those pins.
- Node 22.0.0, 22.13.0, 23.4.0, and 24.0.0 have OpenSSL 3.0, which has no ML-KEM. So each TLS hop that the report sees is `no`, and the report sends `runtime_no_ml_kem`.
- These four versions do not show a socket that `tls.connect` makes. A direct TLS socket, an `https` request with an agent, and an HTTP/2 session give no event.
- On these four versions the report says so: it sends `tls_sockets_unseen` one time at each start of a report.
- On these four versions a `fetch` hop is still reported. A plain socket of `net.connect` or `http.request` is reported as `unknown`. No hop can be `yes`.
- Node 22.24.0 (OpenSSL 3.5.10) and 24.7.0 (OpenSSL 3.5.2) show each measured kind of socket, but they name no group for `X25519MLKEM768`.
- So on these two versions a hybrid TLS hop is `unknown`, `group_not_named`, never `yes`. A classical hop is `no`.
- On Node 22.24.0 and 24.7.0 the `fetch` of Node names its socket after the report judges the hop. So a `fetch` hop has `source` `socket` there.
- Node 24.21.0 and 26.10.0 (OpenSSL 3.5.8) show each measured kind of socket and name the group. A classical hop is `no`.
- On these two versions a `fetch` hop, a direct TLS socket, an `https` hop, and an HTTP/2 hop are `yes`, with the group `X25519MLKEM768`.
- The driver column is a plain socket that the driver then wraps with `tls.connect`. On each measured Node, the one event is that of the plain socket: `unknown`.
- The TLS of the driver gives no event, because the runtime does not show the upgrade. So the answer stays `unknown`, also when the TLS is post-quantum.
- Node 22.0 to 22.2 have no `process.getBuiltinModule` (Node docs, read 2026-12-12). There the report starts a few ticks after the call, and a hop in those ticks gives no event.

## What each runtime needs

- **Workers:** the default `clientIp` reads `cf-connecting-ip`, which Cloudflare sets. A password hash needs Workers Paid, because one hash needs more CPU than Workers Free gives one request.
- **Workers with Hyperdrive:** make one postgres.js client for each request with `max: 1`, `prepare: false`, and `fetch_types: false`. End it in `ctx.waitUntil`, but only after the work that `handle` passes to `waitUntil` settles. The phone code request, the phone add, the link-mode and code-mode sign-up, and the resend query that client after the answer. An end at once makes them fail with no SMS and no mail. [Workers on Postgres through Hyperdrive](/docs/start/workers-hyperdrive/) shows the order.
- **Node and Bun:** pass `clientIp`. Without it, a caller sets `cf-connecting-ip` and passes any per-IP limit.
- **Node and Bun:** core uses Web Crypto and the Fetch API of the runtime. Serve `auth.handle` from a server that gives it a `Request`.
- **Serverless Node hosts:** a host that stops the function after the answer also stops the work after the answer. An example is the SMS of a phone code. Pass the host's `waitUntil` to `handle`, or to the binding. The Better Auth shim takes it as the second argument: `toNodeHandler(auth, { waitUntil })` and `toNextJsHandler(auth, { waitUntil })`. On Next, pass `(p) => after(p)` of `next/server`.

## Next

- [Choose your stack](/docs/start/)
- [Deploy](/docs/operations/deploy/)
- [The architecture](/docs/concepts/architecture/)

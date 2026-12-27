# @authtempo/demo

The demo Worker of authtempo (plan 11b). Each visitor gets one sandbox: one Durable Object with its own SQLite store, secret, and alarm. The alarm deletes the sandbox 60 minutes after its creation.

The sandbox runs the real `createD1Adapter` and `createD1Limiter` of `@authtempo/adapter-d1` over `src/sqlite-d1.ts`, a D1 surface over `ctx.storage.sql`. The storage and limiter conformance suites of core run against it.

## Commands

Run each command from the repository root.

- `pnpm turbo run test --filter=@authtempo/demo --force`: Turbo runs the build first. The build writes `src/migrations.gen.ts`, the assets, the page scripts, and the bundle of `wrangler deploy --dry-run` with its scan. Then the pool tests and the Node tests read them. Only the build writes `dist` (ruling 44 of the plan 11b lane), so the test and the typecheck need it first.
- `pnpm --filter @authtempo/demo typecheck`: the Worker source, the page scripts, and the tests.
- `pnpm --filter @authtempo/demo dev`: the Worker on your machine. Open `https://localhost:8787/`. `scripts/dev.mjs` runs `wrangler dev` over local https on port 8787 and sets `DEMO_ORIGIN` to that origin. So core trusts the page origin, and each mail link and provider URL leads back to the local run. `DEMO_PORT` names another port. wrangler makes its own certificate, so the browser asks you to accept it. `test/node/dev.test.ts` starts the script on a free port and sends a magic-link request from the page origin.

The package is private, so npm never gets it. The hosted demo is this Worker at `https://demo.authtempo.com`, a custom domain. `workers_dev` and `preview_urls` are off, because core trusts one origin. Only the owner deploys it. `docs/release/RUNBOOK.md` has the steps.

## The secret and the IP

The Worker has one secret, `DEMO_HASH_KEY`. Without it, the Worker answers 503 to each request but an asset. `src/visitor-key.ts` uses it for three values:

- The network key: a keyed hash of the /48 of an IPv6 address. Only the gate stores it, and its alarm deletes it within one hour.
- The visitor key: a keyed hash of the IP. The gate and the sandboxes store this key and no IP, and an alarm deletes it within one hour. Cloudflare can restore the store of a Durable Object for 30 days, and a restored store then holds no IP. This is not anonymous data: a person with the secret and a restored store can test an IP against a key.
- The check part of a sandbox id: a cookie with an invented id makes no Durable Object call.

A request over plain http gets a redirect to the same page at `DEMO_ORIGIN`, before each count. The sandbox cookie is `Secure`, so an http visit can keep no sandbox. `test/https.test.ts` holds this rule.

A change of the secret has no migration. Each open sandbox stops, and its visitor gets a new one at the next visit.

## What the demo shows

`DEMO_FEATURES` in `src/facts.ts` lists the route features that the demo turns on, and `DEMO_EXEMPT` names each other feature with its reason. `test/coverage.test.ts` holds both lists to `ROUTES` of core, both ways. The `/demo/` page of the site reads the same entry, `@authtempo/demo/facts`.

The mail of a sandbox goes to its mailbox page. Social sign-in uses the demo provider of `src/provider.ts`, which core reaches through `social.fetch`. No request leaves the Worker.

## The limits

Each limit is our own code. `src/gate.ts` checks the gate limits, and `src/limits.ts` checks the sandbox limits. A refusal answers 429 `demo_limit` with the name of the limit. No Cloudflare setting holds a limit alone.

| Limit | Value | Source line |
| --- | --- | --- |
| New sandboxes per IP per hour (an IPv6 address counts by its /64) | 5 | `src/facts.ts:138` `sandboxesPerIp` |
| New sandboxes per IPv6 /48 per hour | 30 | `src/facts.ts:144` `sandboxesPerNetwork` |
| New sandboxes in total per hour | 600 | `src/facts.ts:146` `sandboxesTotal` |
| New sandboxes in total per UTC day | 3,000 | `src/facts.ts:153` `sandboxesPerDay` |
| The window of the three hourly gate counts | 1 hour | `src/facts.ts:155` `windowMs` |
| The life of a sandbox from its creation, with no extension on use | 60 minutes | `src/facts.ts:157` `sandboxLifeMs` |
| Users per sandbox | 10 | `src/facts.ts:159` `usersPerSandbox` |
| Passkeys per sandbox | 10 | `src/facts.ts:160` `passkeysPerSandbox` |
| API tokens per sandbox | 10 | `src/facts.ts:161` `tokensPerSandbox` |
| Organizations per sandbox | 10 | `src/facts.ts:162` `organizationsPerSandbox` |
| Mails kept per sandbox, the newest first | 50 | `src/facts.ts:164` `mailsKept` |
| Request body, above which the Worker answers 413 | 16 KiB | `src/facts.ts:166` `bodyBytes` |
| Requests that one sandbox answers in its life | 2,000 | `src/facts.ts:172` `requestsPerSandbox` |
| Requests per IP per minute in one isolate, before any Durable Object call (weak: each isolate counts alone; the binding `FLOOD` counts the same number in one Cloudflare location) | 600 | `src/facts.ts:180` `requestsPerIpPerMinute` |

This table is a copy for a reader. `src/facts.ts` is the source. `test/limits.test.ts` and `test/timer.test.ts` hold each number. When a number changes, change this row in the same commit.

## Owner-run items

The owner list of the site and the demo is one list, in the section "Owner-run items of the site and the demo" of the root `README.md`.

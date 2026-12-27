# Release runbook

This runbook holds the steps of the owner for a release of the authtempo packages (spec 33 item 4.3). Only the owner runs these steps. The loop of plan 12j never publishes, tags, or pushes.

Each step states what breaks without it. The test `scripts/release/test/runbook.test.ts` holds each value of this file to the code, and holds the order of the steps. The site test `apps/site/test/check-pre-release.test.ts` holds the quotes of "The first release" to the site data.

## The values

| Value | Text | Source in the code |
| --- | --- | --- |
| The repository | `https://github.com/BirdTempo/authtempo` | `release/repository.json` |
| The npm scope | `@authtempo` | `SCOPE` in `scripts/release/src/lib/release-facts.ts` |
| The release workflow | `release.yml` | `WORKFLOW_FILE` |
| The workflow of each pull request | `ci.yml` | `CI_FILE` |
| The GitHub environment | `release` | `ENVIRONMENT` |
| The tag | `v<version>`, such as `v0.1.0` | `TAG_PREFIX` and `check-tag` |
| The branch of a patch of an older minor | `release/<major>.<minor>` | `check-tag` |
| The first release | `0.1.0` | `FIRST_RELEASE` |
| The key of a release date | `<name>@<version>` | `entryKey` in `apps/site/scripts/lib/feed.ts` |
| The lowest npm of the job `publish` | `11.5.1` | `NPM_FLOOR` |
| The lowest Node that builds and tests in the workflows | `24.7.0` | `NODE_FLOOR` |
| The security mailbox | `security@authtempo.com` | `SECURITY.md` |

The released packages are the fixed group of `.changeset/config.json`. Every released package has the same version.

- `@authtempo/adapter-d1`
- `@authtempo/adapter-mysql`
- `@authtempo/adapter-postgres`
- `@authtempo/adapter-sqlite`
- `@authtempo/astro`
- `@authtempo/breach-check`
- `@authtempo/captcha-turnstile`
- `@authtempo/cli`
- `@authtempo/client`
- `@authtempo/compat-better-auth`
- `@authtempo/core`
- `@authtempo/express`
- `@authtempo/fastify`
- `@authtempo/handoff`
- `@authtempo/hono`
- `@authtempo/import`
- `@authtempo/legacy-hashes`
- `@authtempo/mcp`
- `@authtempo/next`
- `@authtempo/observe`
- `@authtempo/react`
- `@authtempo/react-router`
- `@authtempo/solid`
- `@authtempo/sveltekit`
- `@authtempo/tanstack-start`
- `@authtempo/verify`
- `@authtempo/vue`

## Once, before the first release

Do these steps in this order, before step 1 of "At each release". Step 8 of "At each release" adds the trusted publishers, and it needs the environment of step 4.

1. Create the npm organization `authtempo` on npmjs.com, with your account as the owner. Without it, npm refuses each `@authtempo` name, and the job `publish` fails.
2. WARNING: Read the whole git history for secrets before you make the repository public. A public history cannot become private again, because each clone and each fork keeps a copy. Read the output of `git log --all -p` for a key, a token, or a password. Each commit names its author too, and the history cannot change after the repository is public. Decide whether that is acceptable before the change. Then make the repository `BirdTempo/authtempo` public. Without it, npm refuses the provenance of each tarball, and the job `publish` fails. The npm docs say: "Provenance generation is not supported for private repositories" (read 2026-10-30).
3. Protect the branch `main`. Require a pull request and the job `check` of `ci.yml`. Select "Do not allow bypassing the above settings", so the rule holds for administrators too. The GitHub docs name this setting (read 2026-10-30). Add the same rule for the branch name pattern "release/*", the branches of a patch of an older minor. Without it, a commit with no check reaches `main`, and `check-tag` accepts a tag on it. By default an administrator, such as you, can push past the rule. `check-tag` also accepts a tag on a release branch. So a push there with no check is a release source too. For `main`, also require the job `node-versions` of `ci.yml`. Without it, a pull request that breaks a promised Node version can merge. Do not require `node-versions` for a release branch that has no such job. Its pull request then waits for a job that never runs.
4. Create the environment `release` in the settings of the repository. Add yourself as the required reviewer. Add a deployment rule that allows the tags `v*` only. Without it, GitHub makes the environment at the first run with no reviewer. The job `publish` then starts with no approval.
5. Add a tag ruleset for `v*` that lets only you create, move, or delete such a tag. Without it, a person with write access starts a release with a tag. GitHub runs `release.yml` from the tagged commit, so `check-tag` guards only what that commit holds.
6. Turn on private vulnerability reporting in the security settings of the repository. Without it, the first channel of `SECURITY.md` does not exist. A reporter then has no private way to report a fault.
7. Create the mailbox `security@authtempo.com`, and send one test mail to it. Without it, each report to the second channel of `SECURITY.md` bounces.
8. Confirm the license exemption of `postgres` 3.4.9 (Unlicense) in `release/license-exempt.json`, or add Unlicense to the allowed licenses. If you remove the entry and allow nothing, `check-dependencies` fails. The CLI depends on `postgres`.
9. Read the log of the first run of the job `check` of `ci.yml` on GitHub. No run has proven `scripts/test-servers.mjs` on a runner of GitHub: it needs Docker, `lsof`, tmpfs, and `mem_limit` there. Before the Turbo lines, find one line `Container authtempo-s<slot>-<service>-1 Healthy` for each service. The six services are `postgres`, `libsql`, `libsql-cli`, `libsql-cli-compat`, `mysql84`, and `mysql97`. If a service has no such line, or a line starts with `test-servers:`, stop and record the line. Without it, a fault of the runner looks like a fault of the code.

## At each release

Dated 2026-12-12, before step 1: read the last run of the workflow `facts-age` on GitHub. It must be green. If it has no green run in the last 7 days, run it by hand. Else a fact or a crawler that we read more than 180 days ago fails the job `check` of `release.yml`, and the release stops.

1. On a clean checkout of `main`, run `git fetch origin`, `pnpm install --frozen-lockfile`, then `pnpm release:check --base origin/main`. The flag compares with the remote `main`, because a local `main` can lag it. On 2026-12-13 a local `main` that nobody pulled failed `check-changesets` with `changed=174`. With no flag, the check takes `origin/main` when the checkout has it, and else `main`. The check starts the test servers of the checkout through `scripts/test-servers.mjs`, so Docker must run. Without Docker, the adapter tests fail. If the check prints FAIL, stop. The job `check` of `release.yml` runs the same commands and fails at the same step.
   - Then write the planned values of this release in `release/rehearsal.json`. `publish` is the UTC time of step 4. `support` holds the rows of `release/support.json` after step 5. `resources` holds the rows of the Resources page of "The first release". The rehearsal reads this file from the checkout, so a change needs no commit.
   - Run `pnpm release:rehearse`. In a copy of the last commit, it runs `pnpm changeset version`, the rewrite of the first release, and the edits of steps 4 to 6. Then it runs `pnpm lint --error-on-warnings` in the copy, so a format fault or a warning fails the rehearsal. Then it runs `pnpm release:check --no-osv --no-dry-run` in the copy, as the job `check` of `ci.yml` runs it on the pull request. It prints one line, `release-rehearsal: PASS` or `release-rehearsal: FAIL`, and the failures below it. If it prints FAIL, stop. Fix what each failure line names: `main`, the plan values of `release/rehearsal.json`, or the changes of the checkout. Then run it again. Without it, the version pull request can fail its own check. At `0.1.0`, 46 tests and one site check failed that way. The dry run did not show it, because it runs no test.
   - Dated 2026-12-13, from the root of the repository, run `pnpm --filter @authtempo/site exec node scripts/probe-container.ts`. A release must not pack the page "Analytics on this site" into the tarball of `@authtempo/mcp` while the probe fails. Without it, a published package cannot change, and it keeps a page that says what the site does not do.
2. Make the version branch: `git switch -c version/<version>`. Do not name it `release/<major>.<minor>`. `check-tag` keeps that name for a patch of an older minor.
3. Run `pnpm changeset version`. Read each version change and each new changelog section. The docs ship in the tarball of `@authtempo/mcp`, as its docs index. A docs change needs no changeset, so docs changes alone make no release. To release them alone, write a changeset `"@authtempo/mcp": patch` by hand before this step. If a section is wrong, discard the output of this step first, because the step deletes each changeset. Run `git restore .` and `git clean -f -- 'packages/*/CHANGELOG.md'`. Then change the changeset, and run this step again.
4. Add one row for each released package to `RELEASE_DATES` in `apps/site/src/data/releases.ts`. The key is `<name>@<version>`. The value is the planned UTC time of the publish in the form `YYYY-MM-DDTHH:MM:SSZ`, such as `2026-11-02T15:00:00Z`. Without it, `check-feed` fails the pull request, and the site build of `main` fails after the merge. Step 14 corrects a wrong day.
5. At a new minor, add its support row. In `release/support.json`, add the row of the minor with the status `current`. Write the UTC day of step 4 in `released`, and each supported schema version in `schemaFrom`. Set the row of the previous minor to `security`, with `securityUntil` 3 months after that day. Set each row past its `securityUntil` day to `unsupported`. Write the same rows in the table of the section "Supported versions" of `SECURITY.md`. Without it, `check-support` fails the pull request. At the first release, `check-security-policy` also fails after the edits of step 6. A patch keeps the table. Write `release/support.json` in the Biome form, because the job `check` of `ci.yml` runs `pnpm lint` and refuses another form.
   - At a new minor, also remove the code of each due item of `release/deprecations.json`, with each of its markers. An item is due at or above its `removeIn`. Keep its entry in the register, because `check-deprecations` holds each due marker gone. Then change the test "reads the real register" in `scripts/release/test/check-deprecations.test.ts` to the new state. Do it on the version branch, before the pull request of step 7. Commit each removal with its changeset before step 3, and do not rebase or amend that commit after step 3. On the version branch, `check-changesets` takes a source change only with a changelog entry of a commit of the branch. Step 3 writes that entry from the changeset. Without the changeset, the job `check` of `ci.yml` fails the pull request. Run `pnpm release:rehearse` after the removal commit, because the rehearsal reads the last commit. Without it, that test fails the evidence run of `pnpm release:check`, and the check stops there. So `check-deprecations` never runs, and no line names a due marker.
6. At the first release only, do the edits of "The first release" below. Each edit has a check that fails until it is done.
7. Push the branch with `git push -u origin version/<version>`. Open the pull request, and wait for the job `check` of `ci.yml`. If it fails, fix the branch. Then merge it.
   - Before the merge, on a clean checkout of the head of the version branch, run `node scripts/test-servers.mjs run --only postgres -- pnpm release:dry-run --at <version>`. Docker must run: the smoke starts the three Postgres stacks of `init` on the Postgres of the test servers. Without it, the smoke fails with `TEMPO_AUTH_PG_URL is not set`. It builds the site and the docs index in a copy of that commit, and packs each package at `<version>`. Then it runs `check-pack` and the smoke on the tarballs. Its last line must be `release-dry-run: PASS` with `version=<version>`. The line `smoke: PASS phase=apps` must show `mcp=3`: the packed MCP server answered `initialize`, `docs.search`, and the tool `scaffold`. Since 2026-12-13 that line must also show `scaffolds=5 typecheck=5 started=5 signins=5 tested=5`. A lower count is a failure, and with no Postgres of the test servers the step fails by design. `check-pack` in it fails the tarball of `@authtempo/mcp` without its docs index. If it prints FAIL, stop, and fix the branch. The job `check` of `ci.yml` runs `release:check --no-dry-run`, so no pull request check builds the index. Without this step, a fault of the index first shows at the tag, and the tag cannot move.
   - Before the merge, also run the workflow `release-dry-run.yml` on the version branch. On GitHub, open Actions, and select `release-dry-run`. Select Run workflow, and select the branch `version/<version>`. Wait for it to end. Its step "Dry run the tarballs" must print `release-dry-run: PASS`, and the line `smoke: PASS phase=apps` must show `scaffolds=5 typecheck=5 started=5`. If it fails, stop, and fix the branch. Write the run id of the `release-dry-run` run in the version pull request. No check links the run to the tag, so this line is the record. It runs the same steps as the job `check` of `release.yml` on a runner, with no publish. Without it, an offline install of a scaffold that the runner cannot do first fails at the tag, and the tag cannot move.
8. On npmjs.com, add a trusted publisher to each released package that has none. At the first release, that is each package. Without it, the job `publish` gets no npm token, and npm refuses each tarball.
   - Organization or user: `BirdTempo`. Repository: `authtempo`. Workflow filename: `release.yml`. Environment name: `release`.
   - Under Allowed actions, select `npm publish`. A configuration made after 2026-09-03 allows only `npm stage publish` by default, and the job `publish` then fails.
   - A new configuration expires when its first publish does not succeed within 2 days. So do this step after the merge of step 7, at most 2 days before the tag of step 9.
   - The job `publish` passes `--tag` to `npm publish`. On the day, read whether `--tag` also needs Allow npm dist-tag. The npm docs (read 2026-10-20 and 2026-10-30) say that dist-tag access is a separate action.
   - If npm offers no trusted publisher for a package with no version, stop. Record the answer of npm and the date. Go to "The token fallback".
   - These facts come from docs.npmjs.com/trusted-publishers, last edited 2026-10-06 and read 2026-10-30.
9. Tag the merge commit on `main` with `v<version>`, and push the tag. A tag on the version branch before the merge fails `check-tag`.
10. Wait for the job `check` of `release.yml`. Then approve the job `publish` in the environment `release`. After a new trusted publisher of step 8, approve it within 2 days of that step.
   - The job `check` builds the docs index of `@authtempo/mcp` into its tarball. `check-pack` fails that tarball without `dist/agent/index.json` and `dist/agent/skills.json`, and the smoke starts its binary and calls `docs.search`. If one of them fails, do not approve. Without the index, the local MCP server from npm cannot start. The tarballs of 0.1.0 to 0.9.0 had no index.
   - At the tag of 0.10.0, read two times in the job `check`: the step `Run pnpm turbo run build index` and the step `Run pnpm release:check`. Write the date, the runner, and the two times in the comment of `timeout-minutes` of the job `check` in `.github/workflows/release.yml`, by a pull request. That release adds two site builds to the job, and the limit of 60 minutes has no runner measure of them yet.
   - At the first tag after 2026-12-12, read the time of the step `Dry run the tarballs` in the job `check`. Write the date, the runner, and the time in the comment of `timeout-minutes` of the job `check` in `.github/workflows/release.yml`, by a pull request. That step now scaffolds, installs, typechecks, and starts the five stacks of `init`. On a host with 18 cores it took 36 to 68 seconds. The review of Task 6 of the tutorials plan estimated 2 to 8 minutes on a runner. The job of 0.10.0 took 44 of its 60 minutes. The step `pnpm release:check --base origin/main --no-scaffolds` skips that part, and its line says `scaffold-part=skipped`.
11. Wait until the job `publish` ends. Then run `node scripts/release/src/verify-published.ts <version>`, with the version of the tag. A run before the end reads a half release, and it sends you to "A failed publish" with no fault. Without the version, it reads the group version of the checkout, which differs for a patch of an older minor. It reads each released name from `.changeset/config.json`, and fails on a version with no provenance attestation on npm. It also fails an attestation of another repository or another workflow than `release.yml`. It also reads the published tarball of the MCP server, and fails when that tarball has no docs index. If it prints FAIL, stop, and read "A failed publish".
   - `release/unindexed-published.json` lists each version of the MCP server with no docs index, from 0.1.0 to 0.9.0. A listed version passes with a note. A row at or above 0.10.0, the first release with the index, fails `verify-published`.
   - A patch of an older minor has no index unless you port the fix. An example is 0.9.1 from the branch `release/<major>.<minor>` of the 0.9 line. Before its tag, port these files to `release/<major>.<minor>`: `COPY_BUILD` in `scripts/release/src/lib/release-copy.ts`, the build line of `.github/workflows/release.yml`, `release/pack-needs.json`, and `scripts/release/src/lib/docs-index.ts` with its use in `check-pack.ts`. If you cannot port them, add a row for the patch with its reason. Add the row on `main` by a pull request, and run `verify-published` from `main`. Without the fix, the local MCP server of that patch cannot start.
12. In a new empty folder, install `@authtempo/core` and `@authtempo/cli` at the new version, and run `npm audit signatures`. If it prints an invalid or a missing signature, stop. Do not compare its counts with the released packages: it counts each installed package, such as each dependency.
13. Run `npm view @authtempo/core@<version> authtempo --json`. If the output has no `breaking` key, `authtempo upgrade` stops for each app with exit 1. Then follow "A bad version", and release a patch.
14. Run `npm view @authtempo/core time --json`, and read the time of the new version. If its day differs from the rows of step 4, correct each row by a pull request. At a new minor, also correct the day `released` of step 5 in `release/support.json` and in `SECURITY.md`.
15. Append one dated evidence line to `docs/release/EVIDENCE.md`, on a new branch, and merge it by a pull request. The protection of `main` refuses a direct push. Name the version, the tagged commit, and the `verify-published` line. Also name the `release-dry-run` line of the step `Dry run the tarballs` of the job `check` of `release.yml`. That dry run reads the tarballs that npm receives. So its line names the version of the tag, such as `version=0.1.0` at `v0.1.0`. Do not copy the `release-dry-run` line of `pnpm release:check` in the same job. That dry run versions a copy to the next minor.
16. Publish the site from the tagged commit, in a clean worktree: run `pnpm turbo run build --filter=@authtempo/site --force`, then `pnpm --filter @authtempo/site exec wrangler deploy`. Without the build, the deploy guard refuses the folder `dist`. A build from `main` can document code that no published version has. Do this step only for a release that gets the dist-tag `latest`. A deploy from the tag of an older minor replaces the site with the docs of that minor. The owner lifted the hold of 2026-10-11 on 2026-12-06, so each release of the highest minor deploys the site. Name the version ID that `wrangler deploy` prints in the evidence line of step 15. So do this step before you open the pull request of step 15. Dated 2026-12-12, the go-live checks of the site pages `/agents/` and `/post-quantum/` follow. The release must hold the flag `--outbound` of `authtempo check`. The page `/post-quantum/` names it. The tag `v0.9.0` holds it, and `v0.8.0` does not. The remote MCP server that `llms.txt` names, `https://mcp.authtempo.com/mcp`, must answer an MCP `initialize` request before the deploy. Without it, the site sends readers to a host that does not answer. After the deploy, read `https://authtempo.com/robots.txt`, the block `## Site` of `/llms.txt`, and the JSON-LD of `/` and of `/docs/faq/`. Dated 2026-12-12, deploy the MCP Worker from the same tagged commit, after the site. Run `pnpm turbo run index --filter=@authtempo/mcp --force`, then `pnpm --filter @authtempo/mcp exec wrangler deploy`. The route of `packages/mcp/wrangler.jsonc` holds the host `mcp.authtempo.com`. Then send an MCP `initialize` request to `https://mcp.authtempo.com/mcp`. The answer must name the version of the release in `serverInfo`. Then send `prompts/list`. It must name one prompt for each skill, with `integrate-existing-app`. The count is the `skills=` value of the `copy-index` line that the index run printed: 16 on 2026-12-12. Without this check, a Worker from a stale index answers the right version with an old set of prompts. Without this deploy, the server answers with the docs of an older release. Name the version ID of this deploy in the evidence line of step 15. Dated 2026-12-12, after the site deploy also read `https://authtempo.com/prompts/get-started.txt`, the block `## Prompts` of `/llms.txt`, and `/llms-getting-started.txt`. Without these files, the prompts on the site send an agent to pages that do not answer. The release must hold the docs index in the tarball of `@authtempo/mcp`. Without it, the local server that `authtempo mcp` writes stops at its start.
   Dated 2026-12-13, the steps of the site analytics. This block is the one ordered list of the owner steps. Steps 1 to 6 are a gate before the deploy of step 7. Do not deploy while step 6 fails. Run each command of this block from the root of the repository. No command changes the folder of the shell. The machine control of this gate is the deploy guard. It refuses the deploy while the probe fails or cannot read the container. The line of the gate then starts with `guard-deploy: check-container: FAIL`. The lines of the probe follow it. The last line names the next step. For a failed probe, the last line is `guard-deploy: FAIL the page Analytics on this site states these settings; change them in Google Analytics, publish the container, then deploy again`. Then go back to step 1. Do not deploy with another config file or with a changed environment to pass it. The manual probe stays as the early signal.
   1. Turn user-provided data collection off. Open Google Analytics, Admin, Property settings, Data collection and modification, Data collection, User-provided data collection, and turn it off. The owner read this path on the screen on 2026-12-13. If the console shows another path, correct `USER_DATA_PLACE` in `apps/site/src/data/site-analytics.ts` and this step together. If the probe still names user-provided data with this setting off, read the Google tag settings of the web stream. The owner decided this on 2026-12-13. Without it, the probe of step 6 fails.
   2. Set the enhanced measurement events. Keep page views, outbound clicks, and file downloads on. Turn scroll, site search, form interactions, and video engagement off. Without it, the probe of step 6 fails. The video setting also loads a host that the CSP refuses.
   3. Keep Google signals off and link no Ads account. Confirm that the URL of the stream is `https://authtempo.com`. Without it, the ad consent types have a use. The CSP refuses the host that Google signals use, so the site loses a page view.
   4. Set the data retention of Google Analytics. Admin, Data settings, Data retention: the ruling of 2026-12-12 is 2 months. This step does not block the deploy. If you skip it, Google Analytics keeps the default period.
   5. Check the Tag Manager container, and publish it. Keep exactly one tag: a Google tag with `G-K7J07TSRRQ` on all pages. Add no Custom HTML tag, no Custom JavaScript variable, and no custom template. Publish the container `GTM-KW2ZCGC3`. The CSP does not stop a person with access to the account from a change of the container. So confirm these at each release. Admin, User Management shows one user with the Publish permission. That Google account has 2-step verification on. The container has no custom template. Without it, one stolen password or one more user puts code on each page. Also the probe of step 6 reads the old container.
   6. Run the probe. Run `pnpm --filter @authtempo/site exec node scripts/probe-container.ts`. Expect exit 0 and the line `probe-container: PASS`. If it still fails on an entry after step 2, stop and report each line of its output. It is not known whether the entry of an event leaves the container file when its setting is off. Do not edit the probe to make it pass. The probe reads one public file. Its result is evidence of one day, not a control.
   7. Deploy the site. Run step 16 above, from the tagged commit. Each page then loads the container. Until step 8, the Worker serves each agent file and counts nothing. If the deploy guard refuses the container, read its last line. If it starts with `guard-deploy: FAIL the page Analytics on this site`, go back to step 1. If it starts with `guard-deploy: FAIL the guard cannot read`, deploy again when a GET of the container answers. If it refuses the folder `dist`, run the build of step 16 again.
   8. Set the Worker secret. First create one secret in Admin, Data streams, the stream, "Measurement Protocol API secrets". Then, in your own terminal, run `pnpm --filter @authtempo/site exec wrangler secret put GA_API_SECRET`. Paste the value at the prompt. Nobody pastes it into a chat or a file. Dated 2026-12-12, set `GA_API_SECRET` before or after the deploy; without it, the Worker serves each file and counts nothing. The var `GA_MEASUREMENT_ID` is in `apps/site/wrangler.jsonc`, so set no other value. If you skip this step, the count never starts.
   9. Add the four custom dimensions. Open Admin, Custom definitions. Add the event-scoped dimensions `path`, `file_kind`, `client`, and `status`. Without them, the reports show the event count only.
   10. Compare the CSP header with the build. Run `curl -sI https://authtempo.com/`, and read the header `content-security-policy`. It must equal the line `Content-Security-Policy` under `/*` in `dist/_headers` of the same build of the site. If it differs, the deploy sent another build, or a rule of the edge changes the header. Record the date.
   11. Compare the setup hash of the live page. Run `pnpm --filter @authtempo/site exec node -e 'Promise.all([import("./scripts/check-script.ts"),import("./src/data/site-analytics.ts")]).then(([a,b])=>console.log(a.scriptHash(b.tagSetupText())))'`. Its `sha256-` value must be in the `script-src` of step 10. The page `https://authtempo.com/` must hold the setup script with that text. If it does not, the live page holds another setup script. Its consent call is not the one in the repository.
   12. Run the probe again. Run `pnpm --filter @authtempo/site exec node scripts/probe-container.ts`. Expect exit 0 and `probe-container: PASS`. If it fails, someone changed the container or a setting after step 6. Report each line of its output.
   13. Compare `/llms.txt` with the build. Run `curl -s https://authtempo.com/llms.txt | cmp - apps/site/dist/llms.txt`. Expect no output and exit 0. If it differs, the Worker or the deploy changed the body. Stop and read the Worker before you go on.
   14. Read the live pages in a browser. Open `https://authtempo.com/` and `https://authtempo.com/docs/start/` with the console and the network list. Expect no CSP refusal, and one `collect` request with `en=page_view` on each page. Record the cookies, and compare them with the region of the browser. If a browser refuses a Google host, add one exact host to `connect-src` with its reason. If no `collect` request appears, no page view reaches Google Analytics. The fallback is then the older inline form of the container code, by its hash.
   15. Read one counted event in Google Analytics. After step 8, run `curl -s https://authtempo.com/llms.txt` one time. The Worker counts a GET with status 200 of a file of the build manifest. It does not count a cached read (304) or a HEAD. It does not count a partial read or a path that is not a file. Then open Realtime and look for `agent_fetch`. Record what Google Analytics shows and what it does not show. If no event appears, the secret is not set or is wrong. The protocol answers 2xx also for a wrong payload. Check step 8 first.
   The validation server `https://www.google-analytics.com/debug/mp/collect` answered `{ "validationMessages": [] }` for one sample payload with the secret `x` on 2026-12-12. That proves the form of the payload only. It does not prove the real secret.
   The way back to static files has one action. Remove the four keys `main`, `assets.binding`, `assets.run_worker_first`, and `vars` of `apps/site/wrangler.jsonc`. Deploy as before. The count then stops, and each file is a static asset again.

Do not run `authtempo init` from the version branch between step 3 and the end of the job `publish`. Do not run it from `main` between the merge of step 7 and the end of the job `publish` either. In that time the scaffold names a version that is not on npm yet, and the texts of `PRE_RELEASE_SENTENCES` and `UNPUBLISHED_FILES` have their published form. A failed publish keeps that state until the rerun, and the token fallback keeps it until its reviewed change.

The commands of steps 9, 11, and 12:

```sh
git switch main && git pull --ff-only
git tag v0.1.0 && git push origin v0.1.0

node scripts/release/src/verify-published.ts 0.1.0

cd "$(mktemp -d)"
npm init -y
npm install @authtempo/core@0.1.0 @authtempo/cli@0.1.0
npm audit signatures
```

Write the real version in place of `0.1.0`.

### The first release

The version pull request of `0.1.0` also makes these edits. Each check fails until its edit is done.

- Run `node scripts/release/src/rewrite-unpublished.ts`. It replaces each note of `UNPUBLISHED_FILES`, each note line of `PAGE_NOTES` on the pages of `UNPUBLISHED_PAGES`, and each text of `PRE_RELEASE_SENTENCES` with its published text. It also removes the section "The versions today" of the versioning page. If it prints FAIL, it writes no file. Then correct the list in the code, and run it again. Without it, `check-pack`, `check-unpublished`, `check-policy-pages`, and `check-pre-release` fail. `check-security-policy` also fails, because after step 5 `SECURITY.md` still says that the channels are not open.
- Then run `pnpm format`, and commit its result with the other edits. A rewritten cell of `apps/site/src/data/compare.ts` can pass the line width of Biome. Without the format, `pnpm lint` of `ci.yml` fails the pull request. A later release has no format step.
- Read each changed file. The script changes only the listed texts. Correct the text around a note by a commit when it still names the clone.
- `check-resources`: in `apps/site/src/content/docs/docs/resources.md`, remove the sentence `RESOURCES_EMPTY`. Add one row for each released package, one row for each example folder, and one row for the demo. A package row links `https://www.npmjs.com/package/<name>`. An example row links `https://github.com/BirdTempo/authtempo/tree/main/examples/<folder>`. The demo row links `/demo/`. The `resources` lines of `release/rehearsal.json` hold these rows for `0.1.0`. The script leaves this text.
- `check-support` and `check-security-policy`: step 5 adds the row of the first minor to `release/support.json`. Write its table in `SECURITY.md` in the place of the first text below, which the script leaves. The forms are below.
- `check-pre-release`: in `apps/site/src/content/docs/docs/reference/routes.md`, do the owner check of `POST /social/:provider/id-token` on a real device. If a check fails, stop the release. Then remove the paragraph and its three steps, the last text below. The script leaves this text.

The texts of `PRE_RELEASE_SENTENCES`, each under its file:

```text
SECURITY.md
  No release exists yet. The first minor is the current minor at its release.
  Until the first release, the two channels are not open, and the times of this policy do not apply.
apps/site/src/content/docs/docs/reference/security-policy.md
  Until the first release, the two channels are not open, and the times of this policy do not apply.
apps/site/src/content/docs/docs/versioning.md
  Every package is private and at version `0.0.0`. No release exists, and the owner decides when the packages publish.
  No release exists yet. The first minor is the current minor at its release.
apps/site/src/content/docs/docs/changelog.mdx
  Until the first release, this page lists no change. The first release adds its section here.
apps/site/src/content/docs/docs/resources.md
  No release exists yet, so no package, example, or demo is published; this page lists them from the first release.
apps/site/src/data/compare.ts
  No release yet.
  No release notes yet.
README.md
  The packages are not on a registry yet.
  After the first release: `pnpm add @authtempo/core @authtempo/adapter-d1`, then `npm audit signatures`.
apps/site/src/content/docs/docs/migrate/better-auth.mdx
      "better-auth": "npm:@authtempo/compat-better-auth@0.0.0",
      "@better-auth/drizzle-adapter": "npm:@authtempo/compat-better-auth@0.0.0",
      "@better-auth/expo": "npm:@authtempo/compat-better-auth@0.0.0",
      "@better-auth/passkey": "npm:@authtempo/compat-better-auth@0.0.0",
      "@better-auth/api-key": "npm:@authtempo/compat-better-auth@0.0.0",
      "@authtempo/core": "0.0.0",
      "@authtempo/client": "0.0.0",
      "@authtempo/handoff": "0.0.0",
      "@authtempo/adapter-d1": "0.0.0",
      "@authtempo/adapter-postgres": "0.0.0"
packages/compat-better-auth/README.md
      "better-auth": "npm:@authtempo/compat-better-auth@0.0.0",
      "@better-auth/drizzle-adapter": "npm:@authtempo/compat-better-auth@0.0.0",
      "@better-auth/expo": "npm:@authtempo/compat-better-auth@0.0.0",
      "@better-auth/passkey": "npm:@authtempo/compat-better-auth@0.0.0",
      "@better-auth/api-key": "npm:@authtempo/compat-better-auth@0.0.0",
      "@better-auth/sso": "npm:@authtempo/compat-better-auth@0.0.0",
      "@better-auth/scim": "npm:@authtempo/compat-better-auth@0.0.0",
      "@authtempo/core": "0.0.0",
      "@authtempo/client": "0.0.0",
      "@authtempo/handoff": "0.0.0",
      "@authtempo/adapter-d1": "0.0.0",
      "@authtempo/adapter-postgres": "0.0.0"
apps/site/src/content/docs/docs/reference/routes.md
  Owner check before the first release with this route. Core's tests use test keys, not real tokens. Run these checks on a real device:

  1. Sign in once with Google One Tap. Give it `providerNonce`, and confirm that the token's `nonce` claim is that value.
  2. Sign in once with the native Apple sheet. Give it `providerNonce`, and confirm that the token's `nonce` claim is that value.
  3. On the Apple token, confirm that `exp` minus `iat` is 86400 seconds or less. Core refuses a token with a longer life.
```

The row of the first minor in `release/support.json`. Write the UTC day of the publish in `released`, and `SCHEMA_VERSION` of `packages/core/src/schema.ts` in `schemaFrom`:

```json
[{ "minor": "0.1", "status": "current", "released": "2026-11-02", "schemaFrom": [16] }]
```

The table of the section "Supported versions" of `SECURITY.md`, in the place of its first text above:

```text
| Minor | Status | Released | Security fixes until | Schema versions |
| --- | --- | --- | --- | --- |
| 0.1 | current | 2026-11-02 | none | 16 |
```

### The token fallback

This branch is a stop: it needs a reviewed change before any publish. `check-workflows` refuses a token in a workflow, so do not add one to `release.yml` by hand.

- The fallback is one first publish with a granular npm token that expires after one day. Then add the trusted publishers, and revoke the token.
- This is the one publish by hand; every other publish goes through the workflow. Take the tarballs of the job `check`. Compare each SHA-256 with `SHA256SUMS`, and run `node scripts/release/src/check-pack.ts` on each tarball first.
- Publish each tarball after the tarballs of its dependencies, so core goes first. Use `npm publish <tarball> --access public --provenance=false` for each tarball.
- A tarball holds `publishConfig.provenance` true, and npm takes the flag of the command over `publishConfig` (npm 11.19.1, `lib/commands/publish.js`, read 2026-10-30). Without the flag, npm asks for provenance outside CI, and the publish fails.
- A version that you publish this way has no attestation. Add one entry for each package that you publish this way to `release/fallback-published.json` by a pull request. The key of an entry is `<name>@<version>`, so one entry passes one package only. Without the entry, `verify-published` fails at step 11. One entry has this form, with the UTC day of the publish in the form `YYYY-MM-DD`:

```json
[{ "package": "@authtempo/core@0.1.0", "date": "2026-11-02", "reason": "npm offered no trusted publisher for a package with no version." }]
```

## Once, after the first publish

1. On npmjs.com, open the settings of each released package. Under Publishing access, select "Require two-factor authentication and disallow tokens". Without it, a stolen token can publish a version.
2. If you used the token fallback, revoke the token. Without it, the token stays valid until its expiry.

## A failed publish

- Rerun the failed jobs of the same run, on the same tag. The job `publish` skips each version that the registry already holds, so it publishes only the rest.
- On the day, read the GitHub docs on a rerun and on the retention of artifacts. A rerun of the job `publish` needs the artifact `tarballs` of the job `check`.
- The registry can show a new version some minutes late. If the rerun stops on a version that exists, wait, and run it again.
- Do not move or delete the tag. Do not publish by hand: "The token fallback" is the one publish by hand.
- A rerun cannot fix a FAIL of `verify-published` on the docs index, because npm never changes a published version. Release a patch with the index fix. For a patch of an older minor, follow step 11.

## A bad version

- Run `npm deprecate @authtempo/<name>@<version> "<reason>"` for each released package. Write the reason and the fixed version in the text.
- Then release a patch with the fix, by the steps of "At each release".
- Never run `npm unpublish`. An app that pins the version then fails its install, and npm never accepts the same version again.
- For a security fault, also follow `SECURITY.md`: an advisory, and a "Security:" line in the changeset of the fix.

## The hosted demo

The demo is the Worker `authtempo-demo` at `https://demo.authtempo.com`. A release does not deploy it. Deploy it when a change of `apps/demo` or of core must reach it. Run each command from the root of a clean worktree of the merged commit.

1. Build the demo with no cache: `pnpm turbo run build --filter=@authtempo/demo --force`. Expect `demo-dry-run: PASS`. Without the build, the deploy sends the old assets. A page script can then call a route that the Worker does not have.
2. At the first deploy only, make the secret `DEMO_HASH_KEY` and deploy with it, by the commands below. The commands print no value. wrangler refuses a deploy without the secret. The Worker also answers 503 without it.
3. At each later deploy, run `pnpm --filter @authtempo/demo exec wrangler deploy`. It keeps the secret.
4. Read the line `Worker Startup Time` that wrangler prints. The platform limit is 1 s, and Cloudflare refuses an upload over it.
5. Open `https://demo.authtempo.com/` in a browser, and sign in by a magic link from the mailbox page. Without this step, no one knows that the live origin and `DEMO_ORIGIN` are equal. If they differ, core refuses each call with `origin_not_trusted`. Then run `curl -sI http://demo.authtempo.com/`. Expect `308` and a `Location` that starts with `https://`. With another answer, a visitor over http goes in a loop and spends each sandbox of the address.
6. At the first deploy, and after each change of a limit, deploy the site too. Do it after the demo, by step 16 of "At each release". `/demo/` links the host and states each limit.

```sh
umask 077
keyfile="$(mktemp)"
printf 'DEMO_HASH_KEY=%s\n' "$(openssl rand -hex 32)" > "$keyfile"
pnpm --filter @authtempo/demo exec wrangler deploy --secrets-file "$keyfile"
rm -f "$keyfile"
```

To change the secret, run the same commands again. Each open sandbox then stops, and its visitor gets a new one at the next visit. The per-IP counts of the last hour start again. To stop the demo, remove its custom domain in the dashboard of Cloudflare, set `DEMO_PUBLISHED` in `apps/demo/src/facts.ts` to `false`, and deploy the site.

## What the checks do not prove

- The job `node-versions` of `ci.yml` runs the built packages on Node 22.0.0, 22.13.0, 22.24.0, 23.4.0, 24.0.0, and 24.7.0. 22.24.0 is the newest Node 22, with OpenSSL 3.5. The same job runs the key agreement report only on the official builds of Node 24.21.0 and 26.10.0. A local Homebrew build measured these two versions first. All other jobs run Node 26.10.0 only. The floor is 22.13 for `@authtempo/cli`, `@authtempo/mcp`, `@authtempo/compat-better-auth`, `@authtempo/import`, and `@authtempo/adapter-sqlite`. It is 22 for the other packages.
- That job loads each entry, signs in, mints and verifies JWTs, and runs `authtempo check`. A newer Node API in other code can still pass every check. An app on the floor then fails at run time.
- It tests the `dist` folders of the workspace, not the packed tarballs. The smoke of the dry run loads the tarballs, on Node 26.10.0 only. It tests the dependency versions of the lockfile only. An app can install a newer version of a dependency, and that version can need a newer Node.
- The range `>=22.13` also covers Node 23.0 to 23.3, and no job runs them. SQLite through `node:sqlite` fails there, because Node 23 has that module with no flag only from 23.4.0. The docs of SQLite name this gap, and `engines` keeps it (owner, 2026-12-06).
- `release.yml` does not run the job `node-versions`. If the branch rule of `main` does not require that job, a pull request can merge while it fails. A release of that commit then breaks a Node version that `engines` promises. Step 3 of "Once, before the first release" makes the job required.
- Two paths stay outside the code: an edited tagged commit, and the publish by hand of "The token fallback". Steps 3, 4, and 5 of "Once, before the first release", step 8 of "At each release", and `verify-published` are the guards.

## Owner-run items of the enterprise setup

No code can run these items. Each needs a real tenant of a provider. The guides of the setup link read the docs of each provider, and no label was checked on a real tenant. The guide pages say so. Do these items before you tell a customer that a guide is checked.

1. Okta. Open an Okta org that you own. Follow the Okta guide of the setup link from the start, with a link of a test organization. Launch a sign-in from the app tile of the SAML app and from the app tile of the OIDC app. Record the proof of each tile launch: the label that you clicked, and the URL that the browser reached. For each unconfirmed label of the guide, record the real label. Then change `okta.ts`. Remove the `unconfirmed` text of each label that you proved. Set `checkedOn` to the day of the check. Run `node scripts/write-guide-pages.ts` in `apps/site`. If you skip it, the page keeps its unconfirmed marks. An IT admin can then meet a label that is not there.
2. Entra ID. Do the same in an Entra ID tenant that you own, with the Entra ID guide. Record the proof of the tile launch of the enterprise app. Record the real label for each unconfirmed label. If you skip it, the launch text stays unconfirmed. An IT admin may then expect a tile that does not start a sign-in.
3. Google Workspace. Do the same in a Google Workspace of your own, with the Google Workspace guide. Record the proof of the tile launch. Record the real label for each unconfirmed label. The guide says that the docs show no way to start from the tile. Check if that is true. If you skip it, the guide stays unconfirmed. A customer may then drop a tile that works, or look for a tile that does not exist.
4. The date check. `check-guides` fails the release when the `checkedOn` date of a guide is older than 180 days. After items 1 to 3, the new dates start a new period. If you skip it, the release stops at `check-guides` once a date is older than 180 days. No one can release until a person reads the provider docs again. Do not set a date that you did not check. The date is a claim to the customer.

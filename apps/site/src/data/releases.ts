/**
 * The feed /feed.xml (plan 11b Task 7, spec 24 item 6). Its path and title,
 * for the feed itself, the footer link, and the head link of the root pages.
 */
export const FEED_PATH = "/feed.xml";
export const FEED_TITLE = "authtempo releases";

/**
 * The date of each release, keyed `<package name>@<version>`, as an RFC 3339
 * date-time in UTC (YYYY-MM-DDTHH:MM:SSZ). Each feed entry takes its updated
 * date from its row (ruling 29 of the plan 11b lane).
 *
 * The release step adds one row with each new version heading of a
 * CHANGELOG.md. check-feed fails a heading with no row and a row with no
 * heading, and build-feed.ts fails a heading with no row. So a release cannot
 * ship with no date, and the two lists cannot drift.
 *
 * The date is a fact of the source, not of the build. Turbo hashes this file,
 * so a cached build writes the same feed as a fresh one. The build reads no
 * clock and no git commit.
 */
export const RELEASE_DATES: Readonly<Record<string, string>> = {
  "@authtempo/adapter-d1@0.1.0": "2026-11-16T09:18:16Z",
  "@authtempo/adapter-mysql@0.1.0": "2026-11-16T09:18:19Z",
  "@authtempo/adapter-postgres@0.1.0": "2026-11-16T09:19:22Z",
  "@authtempo/adapter-sqlite@0.1.0": "2026-11-16T09:16:25Z",
  "@authtempo/astro@0.1.0": "2026-11-16T09:15:56Z",
  "@authtempo/breach-check@0.1.0": "2026-11-16T09:16:28Z",
  "@authtempo/captcha-turnstile@0.1.0": "2026-11-16T09:16:32Z",
  "@authtempo/cli@0.1.0": "2026-11-16T09:16:19Z",
  "@authtempo/client@0.1.0": "2026-11-16T09:18:36Z",
  "@authtempo/compat-better-auth@0.1.0": "2026-11-16T09:16:12Z",
  "@authtempo/core@0.1.0": "2026-11-16T09:16:10Z",
  "@authtempo/express@0.1.0": "2026-11-16T09:17:24Z",
  "@authtempo/fastify@0.1.0": "2026-11-16T09:16:03Z",
  "@authtempo/handoff@0.1.0": "2026-11-16T09:15:47Z",
  "@authtempo/hono@0.1.0": "2026-11-16T09:17:28Z",
  "@authtempo/import@0.1.0": "2026-11-16T09:15:58Z",
  "@authtempo/legacy-hashes@0.1.0": "2026-11-16T09:15:53Z",
  "@authtempo/mcp@0.1.0": "2026-11-16T09:17:01Z",
  "@authtempo/next@0.1.0": "2026-11-16T09:17:05Z",
  "@authtempo/observe@0.1.0": "2026-11-16T09:17:39Z",
  "@authtempo/react@0.1.0": "2026-11-16T09:25:15Z",
  "@authtempo/react-router@0.1.0": "2026-11-16T09:19:15Z",
  "@authtempo/solid@0.1.0": "2026-11-16T09:18:18Z",
  "@authtempo/sveltekit@0.1.0": "2026-11-16T09:16:30Z",
  "@authtempo/tanstack-start@0.1.0": "2026-11-16T09:18:25Z",
  "@authtempo/verify@0.1.0": "2026-11-16T09:17:29Z",
  "@authtempo/vue@0.1.0": "2026-11-16T09:19:32Z",
  "@authtempo/adapter-d1@0.1.1": "2026-11-18T02:06:53Z",
  "@authtempo/adapter-mysql@0.1.1": "2026-11-18T02:07:00Z",
  "@authtempo/adapter-postgres@0.1.1": "2026-11-18T02:08:26Z",
  "@authtempo/adapter-sqlite@0.1.1": "2026-11-18T02:07:10Z",
  "@authtempo/astro@0.1.1": "2026-11-18T02:07:16Z",
  "@authtempo/breach-check@0.1.1": "2026-11-18T02:07:41Z",
  "@authtempo/captcha-turnstile@0.1.1": "2026-11-18T02:07:27Z",
  "@authtempo/cli@0.1.1": "2026-11-18T02:08:16Z",
  "@authtempo/client@0.1.1": "2026-11-18T02:07:32Z",
  "@authtempo/compat-better-auth@0.1.1": "2026-11-18T02:08:02Z",
  "@authtempo/core@0.1.1": "2026-11-18T02:09:41Z",
  "@authtempo/express@0.1.1": "2026-11-18T02:08:01Z",
  "@authtempo/fastify@0.1.1": "2026-11-18T02:09:57Z",
  "@authtempo/handoff@0.1.1": "2026-11-18T02:08:27Z",
  "@authtempo/hono@0.1.1": "2026-11-18T02:09:03Z",
  "@authtempo/import@0.1.1": "2026-11-18T02:08:42Z",
  "@authtempo/legacy-hashes@0.1.1": "2026-11-18T02:08:36Z",
  "@authtempo/mcp@0.1.1": "2026-11-18T02:09:06Z",
  "@authtempo/next@0.1.1": "2026-11-18T02:10:11Z",
  "@authtempo/observe@0.1.1": "2026-11-18T02:10:17Z",
  "@authtempo/react@0.1.1": "2026-11-18T02:08:31Z",
  "@authtempo/react-router@0.1.1": "2026-11-18T02:08:56Z",
  "@authtempo/solid@0.1.1": "2026-11-18T02:08:40Z",
  "@authtempo/sveltekit@0.1.1": "2026-11-18T02:08:45Z",
  "@authtempo/tanstack-start@0.1.1": "2026-11-18T02:08:51Z",
  "@authtempo/verify@0.1.1": "2026-11-18T02:09:15Z",
  "@authtempo/vue@0.1.1": "2026-11-18T02:11:51Z",
  "@authtempo/adapter-d1@0.2.0": "2026-11-26T09:00:00Z",
  "@authtempo/adapter-mysql@0.2.0": "2026-11-26T09:00:00Z",
  "@authtempo/adapter-postgres@0.2.0": "2026-11-26T09:00:00Z",
  "@authtempo/adapter-sqlite@0.2.0": "2026-11-26T09:00:00Z",
  "@authtempo/astro@0.2.0": "2026-11-26T09:00:00Z",
  "@authtempo/breach-check@0.2.0": "2026-11-26T09:00:00Z",
  "@authtempo/captcha-turnstile@0.2.0": "2026-11-26T09:00:00Z",
  "@authtempo/cli@0.2.0": "2026-11-26T09:00:00Z",
  "@authtempo/client@0.2.0": "2026-11-26T09:00:00Z",
  "@authtempo/compat-better-auth@0.2.0": "2026-11-26T09:00:00Z",
  "@authtempo/core@0.2.0": "2026-11-26T09:00:00Z",
  "@authtempo/express@0.2.0": "2026-11-26T09:00:00Z",
  "@authtempo/fastify@0.2.0": "2026-11-26T09:00:00Z",
  "@authtempo/handoff@0.2.0": "2026-11-26T09:00:00Z",
  "@authtempo/hono@0.2.0": "2026-11-26T09:00:00Z",
  "@authtempo/import@0.2.0": "2026-11-26T09:00:00Z",
  "@authtempo/legacy-hashes@0.2.0": "2026-11-26T09:00:00Z",
  "@authtempo/mcp@0.2.0": "2026-11-26T09:00:00Z",
  "@authtempo/next@0.2.0": "2026-11-26T09:00:00Z",
  "@authtempo/observe@0.2.0": "2026-11-26T09:00:00Z",
  "@authtempo/react@0.2.0": "2026-11-26T09:00:00Z",
  "@authtempo/react-router@0.2.0": "2026-11-26T09:00:00Z",
  "@authtempo/solid@0.2.0": "2026-11-26T09:00:00Z",
  "@authtempo/sveltekit@0.2.0": "2026-11-26T09:00:00Z",
  "@authtempo/tanstack-start@0.2.0": "2026-11-26T09:00:00Z",
  "@authtempo/verify@0.2.0": "2026-11-26T09:00:00Z",
  "@authtempo/vue@0.2.0": "2026-11-26T09:00:00Z",
  "@authtempo/adapter-d1@0.3.0": "2026-12-03T09:00:00Z",
  "@authtempo/adapter-mysql@0.3.0": "2026-12-03T09:00:00Z",
  "@authtempo/adapter-postgres@0.3.0": "2026-12-03T09:00:00Z",
  "@authtempo/adapter-sqlite@0.3.0": "2026-12-03T09:00:00Z",
  "@authtempo/astro@0.3.0": "2026-12-03T09:00:00Z",
  "@authtempo/breach-check@0.3.0": "2026-12-03T09:00:00Z",
  "@authtempo/captcha-turnstile@0.3.0": "2026-12-03T09:00:00Z",
  "@authtempo/cli@0.3.0": "2026-12-03T09:00:00Z",
  "@authtempo/client@0.3.0": "2026-12-03T09:00:00Z",
  "@authtempo/compat-better-auth@0.3.0": "2026-12-03T09:00:00Z",
  "@authtempo/core@0.3.0": "2026-12-03T09:00:00Z",
  "@authtempo/express@0.3.0": "2026-12-03T09:00:00Z",
  "@authtempo/fastify@0.3.0": "2026-12-03T09:00:00Z",
  "@authtempo/handoff@0.3.0": "2026-12-03T09:00:00Z",
  "@authtempo/hono@0.3.0": "2026-12-03T09:00:00Z",
  "@authtempo/import@0.3.0": "2026-12-03T09:00:00Z",
  "@authtempo/legacy-hashes@0.3.0": "2026-12-03T09:00:00Z",
  "@authtempo/mcp@0.3.0": "2026-12-03T09:00:00Z",
  "@authtempo/next@0.3.0": "2026-12-03T09:00:00Z",
  "@authtempo/observe@0.3.0": "2026-12-03T09:00:00Z",
  "@authtempo/react@0.3.0": "2026-12-03T09:00:00Z",
  "@authtempo/react-router@0.3.0": "2026-12-03T09:00:00Z",
  "@authtempo/solid@0.3.0": "2026-12-03T09:00:00Z",
  "@authtempo/sveltekit@0.3.0": "2026-12-03T09:00:00Z",
  "@authtempo/tanstack-start@0.3.0": "2026-12-03T09:00:00Z",
  "@authtempo/verify@0.3.0": "2026-12-03T09:00:00Z",
  "@authtempo/vue@0.3.0": "2026-12-03T09:00:00Z",
};

/**
 * The updated date of a feed with no entry. RFC 4287 4.1.1 needs one updated
 * element on the feed. It is the date of plan 11b, which adds the feed.
 */
export const FEED_START = "2026-10-14T00:00:00Z";

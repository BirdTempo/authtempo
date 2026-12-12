# The site: analytics steps for the owner

The page `/docs/site-analytics/` states what the site measures. This file lists the steps that only the owner can do. Do them in this order.

1. Deploy the site as step 16 of `docs/release/RUNBOOK.md` tells.
   - Consequence: each page now loads the Google Tag Manager container. The Worker serves each agent file and counts nothing yet, because it has no secret.
2. In your own terminal, run `cd apps/site && pnpm exec wrangler secret put GA_API_SECRET`. Paste the secret at the prompt.
   - Create the secret first: Google Analytics, Admin, Data streams, the stream, "Measurement Protocol API secrets".
   - Put the secret in no file, no chat, and no log.
   - Consequence: without the secret, the Worker serves each file and counts nothing. The site stays correct. Only the count is missing.
3. Run `node scripts/probe-container.ts` from `apps/site`.
   - Consequence: the probe exits 1 when the published container holds an enhanced measurement event that the page does not name, or collects user-provided data. Change the setting in Google Analytics, publish the container, and run the probe again.
   - The probe reads the public container file. It is evidence of one day, not a control.

The way back to static files: remove the four keys of the Worker from `wrangler.jsonc`. The comment at the top of those keys names them. Then deploy as before.

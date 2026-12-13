---
title: Frequently asked questions
description: Answers to the questions that people ask before they move an app to authtempo, or give an agent a grant, or plan for post-quantum cryptography.
type: reference
sources:
  - apps/site/src/content/docs/docs/migrate/cutover.md "How it behaves"
  - apps/site/src/content/docs/docs/migrate/better-auth.mdx "How it behaves"
  - apps/site/src/content/docs/docs/migrate/supabase.mdx "How it behaves"
  - apps/site/src/content/docs/docs/migrate/clerk.mdx "How it behaves"
  - apps/site/src/content/docs/docs/migrate/auth0.mdx "How it behaves"
  - apps/site/src/content/docs/docs/migrate/firebase.mdx "If it fails"
  - apps/site/src/content/docs/docs/migrate/authjs.mdx "How it behaves"
  - apps/site/src/content/docs/docs/migrate/cognito.mdx "How it behaves"
  - apps/site/src/content/docs/docs/migrate/better-auth.mdx "Change the calls"
  - apps/site/src/content/docs/docs/migrate/workos.mdx "How it behaves"
  - apps/site/src/content/docs/docs/migrate/index.md "Steps"
  - apps/site/src/content/docs/docs/guides/agent-grants.mdx "The delegation request"
  - apps/site/src/content/docs/docs/guides/agent-grants.mdx "How a grant narrows"
  - apps/site/src/content/docs/docs/guides/agent-grants.mdx "Three limits of the design"
  - apps/site/src/content/docs/docs/guides/agent-grants.mdx "Content from an untrusted source"
  - apps/site/src/content/docs/docs/guides/agent-grants.mdx "What an approval binds to"
  - apps/site/src/content/docs/docs/guides/agent-grants.mdx "The proof of presence"
  - apps/site/src/content/docs/docs/guides/agent-grants.mdx "Receipts"
  - apps/site/src/content/docs/docs/guides/agent-grants.mdx "The signed head"
  - apps/site/src/content/docs/docs/guides/agent-grants.mdx "Canaries and decoy tools"
  - apps/site/src/content/docs/docs/guides/mcp-server.mdx "Agent tokens"
  - apps/site/src/content/docs/docs/guides/agents.mdx "Steps"
  - apps/site/src/content/docs/docs/concepts/post-quantum.md "The attack that starts today"
  - apps/site/src/content/docs/docs/concepts/post-quantum.md "What stays open"
  - apps/site/src/content/docs/docs/operations/key-rotation.mdx "Switch to ML-DSA-44"
  - apps/site/src/content/docs/docs/reference/cli/check.md "outbound_key_agreement"
  - apps/site/src/content/docs/docs/reference/config.md "Passkeys"
---

**For:** a developer or an operator with a question about a move to authtempo, about the grants of agents, or about post-quantum cryptography.

**What it does:** this page answers the questions that people ask before a move, and the questions about agents and post-quantum cryptography. Each answer links the docs section that holds the full fact.

## Before you start

- Know your source system. [Choose a migration path](/docs/migrate/) gives the guide of each source.

## Questions

### Do my users have to reset their passwords?

An imported password hash keeps the password: an old hash verifies until the user's first right sign-in. [An Auth0 import](/docs/migrate/auth0/#how-it-behaves) with no hash file imports no password, and [a Cognito user](/docs/migrate/cognito/#how-it-behaves) with a challenge resets the password. [How the cutover behaves](/docs/migrate/cutover/#how-it-behaves) gives the hash rule.

### Do my users stay signed in after the cutover?

No. Every session of the old system ends, and its tokens do not exist in authtempo, as [How the cutover behaves](/docs/migrate/cutover/#how-it-behaves) states.

### Can I go back to the old provider?

After an import, a rollback to the old system loses each user and each change made in authtempo since the cutover. With the compatibility package, the Better Auth tables stay readable by Better Auth. [How the cutover behaves](/docs/migrate/cutover/#how-it-behaves) gives both cases.

### Does my app code change?

An app on Better Auth keeps its code, and changes its package aliases and the options that core refuses. An app that you import changes its auth calls, as the table of [Choose a migration path](/docs/migrate/#steps) shows.

### What happens to a magic link or an invitation that I sent before the cutover?

A pending invitation and a magic link of the old system answer `invalid_token`. Send each invitation again, as [How the cutover behaves](/docs/migrate/cutover/#how-it-behaves) states.

### Which Better Auth options does authtempo refuse?

At start, the shim throws one `BetterAuthCompatError`, and its list names each refused option. The refused options include the plugins `jwt`, `mcp`, `cimd`, `oidc-provider`, and `oauth-provider`, and a provider's `disableImplicitSignUp`. [How it behaves](/docs/migrate/better-auth/#how-it-behaves) gives each rule.

### Does the session cookie of Better Auth keep its name?

No. The session cookie is `__Host-tempo_session`, not `better-auth.session_token`. Change each test and each legal page that names the old cookie, as [How it behaves](/docs/migrate/better-auth/#how-it-behaves) states.

### Does a Better Auth path that my app fetches still work?

No. A Better Auth path that the app calls with its own `fetch` fails. Call the client method instead, as [How it behaves](/docs/migrate/better-auth/#how-it-behaves) states.

### Does every Supabase user import?

No. An SSO user, a banned user, and a phone-only user with no address are skipped. [How it behaves](/docs/migrate/supabase/#how-it-behaves) lists each case.

### Do Clerk passkeys move to authtempo?

No. Clerk passkeys do not move, because the API of Clerk gives no public key. [How it behaves](/docs/migrate/clerk/#how-it-behaves) lists what moves.

### What happens when I import from Auth0 with no hash file?

The command prints one line and imports no password. A reset or a magic link then signs each user in, as [How it behaves](/docs/migrate/auth0/#how-it-behaves) states.

### Why does every imported Firebase password fail?

A hash parameter of the Firebase project is wrong. The export carries no hash parameters, and a wrong value refuses every first sign-in with no line in the report. [If it fails](/docs/migrate/firebase/#if-it-fails) names the cause, and [How it behaves](/docs/migrate/firebase/#how-it-behaves) states the rule of the export.

### Does the import from Auth.js copy the OAuth tokens of the providers?

No. The select leaves out the OAuth tokens of `Account`, because a refresh token gives access to the person's account at the provider. [How it behaves](/docs/migrate/authjs/#how-it-behaves) lists what else the import drops.

### How do my Cognito users keep their passwords?

Core asks Cognito at a password sign-in until a right answer writes core's own hash over the marker. A user with a Cognito challenge, such as the second factor, resets the password. [How it behaves](/docs/migrate/cognito/#how-it-behaves) gives each case.

### Do the JWTs and the OAuth clients of the old system still work?

No. A JWT of the old system stops verifying, and each OAuth client of the old system signs in again. [How the cutover behaves](/docs/migrate/cutover/#how-it-behaves) lists what else ends.

### When do I change the callback URL at GitHub?

A GitHub OAuth App takes one callback URL, so change it at the moment of the cutover. A GitHub App takes several, as the warning in [How the cutover behaves](/docs/migrate/cutover/#how-it-behaves) states.

### Does `getAccessToken` of Better Auth still work?

No: core stores no provider access token, so each caller of `getAccessToken` breaks at the cutover, as [Change the calls](/docs/migrate/better-auth/#change-the-calls) states.

### Can my session cookie cover sibling subdomains?

No: a browser never sends the `__Host-` session cookie to a sibling subdomain, so `advanced.crossSubDomainCookies` breaks at the cutover, as [Change the calls](/docs/migrate/better-auth/#change-the-calls) states.

### Can I move from WorkOS?

Yes: the import moves the users, the identities, the organizations, and the members with no password, as [From WorkOS](/docs/migrate/workos/) tells.

## Questions about agents and post-quantum

### How do I give an AI agent scoped access to my users' accounts?

Give the agent a grant, not the token of the user. The agent host changes its own access token into an agent grant (RFC 8693) with a scope, a purpose, a life, and a budget. A grant never has more than its parent: no other scope, no other resource, and no longer life. [How a grant narrows](/docs/guides/agent-grants/#how-a-grant-narrows) gives each rule.

### How can a user approve an action of an AI agent?

Give the tool `approval: "always"`, and each call of it waits for the person on the approve page of core. The approval binds to one exact action: the grant, the tool, the SHA-256 of the arguments, and the summary. One approval allows one call. [What an approval binds to](/docs/guides/agent-grants/#what-an-approval-binds-to) gives each rule.

### Is my auth ready for post-quantum cryptography?

Partly: check the key agreement of TLS before the signatures, because an attacker can record traffic today and open it with a later quantum computer. A signature is forged only from the day that such a computer exists. `authtempo check` reads the group that your host chooses. [What stays open](/docs/concepts/post-quantum/#what-stays-open) lists the parts that stay classical, such as the certificate of the host and SAML signatures.

### Does authtempo sign tokens with ML-DSA?

Yes: core signs its JWTs with ML-DSA-44 when you set `jwtMint.alg` to `"ML-DSA-44"`, the post-quantum value. An app with `oauth` on cannot use it: `createAuth` throws. Each server that checks the tokens needs an updated verifier and ML-DSA-44 in its runtime. [Switch to ML-DSA-44](/docs/operations/key-rotation/#switch-to-ml-dsa-44) gives the three steps in their order.

### How do I check the post-quantum TLS of my providers?

Run `npx -y @authtempo/cli check <base url> --outbound` with the operator secret of the deployment. It makes one TLS handshake with each host that the operator route or your flags name, and gives one line `outbound_key_agreement` for each. A line passes when the host chooses `X25519MLKEM768` with TLS 1.3, and a database probe sends no user and no password. [The outbound check](/docs/reference/cli/check/#outbound_key_agreement) lists the hosts that you must give with `--outbound-host`.

### How do I limit what an AI agent can spend?

Give the grant a `budget` in the delegation request, such as `{"units":10,"per_minute":30}`. Each tool call spends the units that your `tools` map gives it, 1 by default, and a call past the units left gets `budget_exhausted`. `per_minute` limits the calls in each minute, and it is exact only with a shared limiter. [The delegation request](/docs/guides/agent-grants/#the-delegation-request) gives the range of each field.

### Can I prove that a person approved an agent action?

Not fully, and the default `agents.approval.presence: "none"` asks for no proof. Mode `"fresh"` proves a recent sign-in, not a person, and the passkey prompt of mode `"passkey"` shows the site and the account, not the action. Core keeps no record of the proof on the approval or on a receipt, and the event `agents.approval` carries only the mode. [The proof of presence](/docs/guides/agent-grants/#the-proof-of-presence) gives each mode and its limits.

### How do I see what an agent did with its grant?

Read its numbered receipts: by default core writes one for each allowed write, each new approval, each trip, and most denies. A page with rows has a signed head that `checkReceiptHead` of `@authtempo/verify` checks. A receipt states what core decided, not what the tool did. [The signed head](/docs/guides/agent-grants/#the-signed-head) gives the steps of the check.

### How do I detect a hijacked AI agent?

Set traps that a real task never needs: a canary value from `api.agents.canaries.create`, or a decoy tool with `canary: true`. A use of either at a reader of core trips the grant, and by default the trip ends that grant and each grant below it. A trap finds an agent that touches it, not a hijacked agent that avoids it. [Canaries and decoy tools](/docs/guides/agent-grants/#canaries-and-decoy-tools) gives the steps and the limits.

### What happens when an agent reads a prompt injection?

Core does not look for the injection in the text. It taints the grant when a tool with `source: "untrusted"` reads text of other people, such as a mail or a web page. A write on a tainted grant then waits for the approval of the person, and only the person clears the taint. [Content from an untrusted source](/docs/guides/agent-grants/#content-from-an-untrusted-source) gives the rules and the limits of the taint.

### How do I protect my own MCP server with authtempo?

Turn on `oauth` in core, and wrap the handler of the MCP route in `requireMcpAuth` of `@authtempo/verify/mcp`. A request then reaches a tool only with a valid token for the MCP resource. With a `tools` map, the guard asks the use check of core at each `tools/call` of an agent token. [Agent tokens](/docs/guides/mcp-server/#agent-tokens) tells how to serve agent tokens.

### Can my coding agent read the authtempo docs?

Yes: run `npx -y @authtempo/cli mcp` with the flag of your editor. It adds the authtempo MCP server, with tools to search and read the docs, to the config of your project. With no MCP, give the agent the URL of `llms.txt`, which lists each docs page with a link to its markdown copy. `llms-full.txt` holds the text of each docs page in one file. [Set up an agent](/docs/guides/agents/) gives the steps for the server, and [An agent with no MCP](/docs/guides/agents/#an-agent-with-no-mcp) gives the steps for the files.

### Do passkeys work with ML-DSA-44?

Only partly: core accepts them where the Web Crypto of the runtime has ML-DSA-44, with `-48`, its COSE id, in `passkey.algorithms`. The user also needs an authenticator that makes an ML-DSA-44 key, and most passkey authenticators are [classical](/docs/concepts/post-quantum/#what-stays-open). `createAuth` does not check the runtime, so on a runtime without it each registration of an ML-DSA-44 key answers `passkey_failed`. [Passkeys](/docs/reference/config/#passkeys) gives the rule of each key.

### What stays classical in an authtempo deployment?

The certificate of the host, the ID tokens of social and SSO providers, SAML signatures, and most passkey authenticators stay classical. An app with `oauth` cannot set `ML-DSA-44`, so its JWTs keep a classical signature. On Workers, the TLS of a `fetch` has no product signal, and local workerd is classical. [What stays open](/docs/concepts/post-quantum/#what-stays-open) lists each part.

## Next

- [The cutover](/docs/migrate/cutover/)
- [From Better Auth](/docs/migrate/better-auth/)
- [Give an agent a narrow grant](/docs/guides/agent-grants/)

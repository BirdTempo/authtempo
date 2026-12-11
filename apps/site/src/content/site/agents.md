---
title: An agent gets a budget, not a key.
description: Give an AI agent a narrow grant with a budget. Check each tool call, let the person approve one action, and keep signed receipts.
page: /agents/
---

Give an AI agent a [grant](/docs/guides/agent-grants/#the-delegation-request) with units, a rate per minute, a scope, a resource, and an expiry.

Core serves agent grants on {routes}, and a delegation goes to the token route of the OAuth provider ([`POST /oauth/token`](/docs/reference/routes/#post-oauth-token)).

## A narrower grant, never a wider one.

A client changes an access token of its own into an agent grant by the token exchange of RFC 8693. A grant never has more than its parent: it cannot add a scope, change the resource, or live longer. Below a parent with units, a child gets at most the units that the parent has left. [How a grant narrows](/docs/guides/agent-grants/#how-a-grant-narrows) gives each rule.

## Core checks each tool call.

A resource asks core about each tool call of an agent token. Core answers allow, deny, or wait, and a wait holds the call for the person. The rules run in the order `live`, `canary`, `taint`, `approval`, `rate`, `budget`, and the first deny decides. [The use check](/docs/guides/agent-grants/#the-use-check) lists each reason.

## Untrusted text holds the writes for the person.

Give `source: "untrusted"` to each tool that reads text of other people, such as a mail or a web page. A use of such a tool taints the grant. A write on a tainted grant then waits for the approval of the person, and a read still goes through. Only the person clears the taint ([Content from an untrusted source](/docs/guides/agent-grants/#content-from-an-untrusted-source)).

## The person approves the exact action.

An approval binds to the grant, the tool, a SHA-256 hash of the arguments, and the summary that the person saw. One approval allows one call, and a call with other arguments waits for its own approval. The approve page shows the summary and never the arguments ([What an approval binds to](/docs/guides/agent-grants/#what-an-approval-binds-to)).

## Ask for proof that a person is present.

By default an allow needs no proof: `agents.approval.presence` is `"none"`. With `"fresh"`, an allow needs a recent sign-in or re-authentication of the person. With `"passkey"`, it needs one passkey assertion over a challenge for this approval. A deny needs no proof in each mode ([The proof of presence](/docs/guides/agent-grants/#the-proof-of-presence)).

## A signed record of each decision.

Core writes numbered receipts of the tool calls that it decides: by default each write, each deny, each new approval, and each trip. Each page of receipts has a head that core signs with the key of `jwtMint`. `checkReceiptHead` of `@authtempo/verify` checks the rows of a page against its head ([The signed head](/docs/guides/agent-grants/#the-signed-head)).

## Set traps for a hijacked agent.

A canary is a trap value or a decoy tool that a real task never needs. So a use of it shows a hijacked agent. The use trips the grant, and by default the trip ends the grant and each grant below it ([Canaries and decoy tools](/docs/guides/agent-grants/#canaries-and-decoy-tools)).

## Guard your MCP server.

`requireMcpAuth` of `@authtempo/verify` lets a request reach a tool only with a valid token for the MCP resource. With a `tools` map, it asks the use check at each `tools/call` of an agent token. Without the map, it refuses each agent token ([Agent tokens](/docs/guides/mcp-server/#agent-tokens)).

## Your coding agent reads the docs.

`authtempo mcp` adds the authtempo MCP server to the project config of your editor. The agent then searches the docs, reads pages, and runs the CLI through tools ([Set up an agent](/docs/guides/agents/)).

## What the design does not do.

Plan for each of these limits.

- With the default `agents.approval.presence` `"none"`, the approve step asks for no proof that a person is present ([Three facts of the design](/docs/guides/agent-grants/#three-facts-of-the-design)).
- Mode `"fresh"` proves a recent sign-in, not a person, so it is for a session that was left open ([The limits of each mode](/docs/guides/agent-grants/#the-proof-of-presence-and-the-passkeys)).
- The passkey prompt of the browser shows the site and the account, not the approval ([The proof of presence and the passkeys](/docs/guides/agent-grants/#the-proof-of-presence-and-the-passkeys)).
- The budget, the rate, the taint, and the approvals count only the calls that reach the use check ([Which resource has which check](/docs/guides/agent-grants/#which-resource-has-which-check)).
- A resource that checks the JWT alone takes a token of an ended grant until its `exp` ([Three limits of the design](/docs/guides/agent-grants/#three-limits-of-the-design)).
- `per_minute` counts for each isolate until you set a shared limiter ([Three limits of the design](/docs/guides/agent-grants/#three-limits-of-the-design)).
- A receipt states what core decided, not what the tool did ([Receipts](/docs/guides/agent-grants/#receipts)).

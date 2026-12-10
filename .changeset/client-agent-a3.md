---
"@authtempo/client": minor
---

Breaking: `AgentGrantNodeJSON` gains the required field `approvals`, and `OAuthGrantJSON` gains the required field `approvalsTruncated`. A test double of a grant of `client.oauth.grants()` needs them.

`approvals` lists the pending approvals of the agent grant that are not past their end, the latest end first. A grant that ended or is past its `expiresAt` has an empty list. Each approval has `id`, `tool`, `summary`, `createdAt`, and `expiresAt`, and each date is ISO text. `approvalsTruncated` is true when the person has more pending approvals than the server shows.

Against a core older than this release, the answer has neither field. `client.oauth.grants()` then fills `approvals` with an empty list on each agent grant node at each depth, and `approvalsTruncated` with false on each grant. The person decides an approval on the approve page of core, at `/oauth/approve?id=<id>` under the base path of the auth server. The client gets no new call for it.

Breaking: the `decision` of `AgentReceiptJSON` gains `"wait"`, the receipt of a new approval. A `switch` over it with no default fails its type check. The `approvalId` of a receipt now holds the approval of the use, or null.

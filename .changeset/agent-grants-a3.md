---
"@authtempo/core": minor
---

Agent grants get the approval of one action.

Breaking: `agents.approval` is on by default, with `{ ttlMinutes: 10 }`. A write with `details` on a grant that an untrusted read tainted now answers `wait`, where 0.6.0 answered deny `grant_tainted`. A grant that a canary trip tainted keeps the deny. To keep the deny for each taint, set `agents.approval: false`, or send `approval: "never"` with the use. A guard of `@authtempo/verify` 0.6 reads the `wait` as the deny `invalid_token`, so update `@authtempo/verify` in each resource server. To let the person approve, show the `approval_url` of the wait, or set `agents.approval.notify`.

Breaking: while `agents.approval` is on, `createAuth` throws a `ConfigError` when `baseURL` and `basePath` make an approval URL above 3072 bytes. That is `baseURL` and `basePath` together above 3025 bytes, for each entry of a `baseURL` list. The guard of `@authtempo/verify` reads a longer wait answer as the deny `invalid_token`. Use a shorter `baseURL` or `basePath`, or set `agents.approval: false`.

Breaking: the type `UseAnswer` gains the decision `wait`, and its allow gains the optional `approval_id`. `UseDenyReason` gains `approval_denied` and `approval_expired`. A `switch` over the decisions or the deny reasons with no default fails its type check.

Breaking: `AgentGrantNode` gains the required field `approvals`, and `OAuthGrantSummary` gains the required field `approvalsTruncated`. A test double of a grant summary needs them.

The use check runs the rules `live`, `canary`, `taint`, `approval`, `rate`, and `budget`, in this order. The use route `POST /oauth/agents/use` takes the form fields `approval` (`never` or `always`) and `approval_id`. `api.agents.use` takes `approval` and `approvalId`. A wrong field answers 400 `invalid_request`, and `invalid_body` in process. A use that needs no approval sends no new storage call.

A use needs an approval while `agents.approval` is on and the use has `details`. With `approval: "always"`, each use needs one. With no `approval` field, a write on a grant that an untrusted read tainted needs one while `agents.taint` is on. With `approval: "never"`, no use needs one, and a tainted write denies `grant_tainted`. A use with `approval: "always"` and no `details` is a wrong input. A tainted write with no `details` denies `grant_tainted`, as in 0.6.0. With `agents.approval: false`, `approval: "always"` is a wrong input, and `"never"` is accepted.

A write on a grant that a canary trip tainted denies `grant_tainted`, also with `approval: "always"`. Core asks the person nothing for it. Such a grant has the `taintedBy` `canary`, and so does a child that a delegation made from it. Only the clear of the taint from a fresh session opens the writes again. A canary trip shows that an attacker can hold the agent or its credential. An approval request would then ask the person to pass the writes of the attacker one by one.

A trip with `onTrip: "read-only"` now marks each live grant of its tree with `taintedBy` `canary`, also a grant that an untrusted read tainted before. It writes the time of the trip in `taintedAt`. A grant that has the mark does not change, so a repeat of a trip still changes no row. A trip that marks a grant that an untrusted read tainted changes a row, so it sends the trip mail. A child that a delegation inserts during such a trip gets the mark too. This is also true when the child copied the taint of an untrusted read. Each run of the action of such a trip sends one more update.

An approved write whose grant a canary trip taints between the read and the spend denies `grant_tainted`, and its approval is used. So the person sees an approved action that did not run. After the clear of the taint, the agent asks again, and the person approves again. A write that meets a taint of an untrusted read at that moment runs the rules again.

A decoy call (`canary: true`) passes each input rule of `approval`, `approval_id`, and `details`, so the rule `canary` always decides it. `details` with no canonical JSON give such a call no hash. At the use route, a `details` text of a decoy call that does not parse counts as no `details`.

An approval binds to the action: the grant, the tool, the SHA-256 hash of the canonical JSON of `details`, and the summary of the use. A use with another summary, or with none, is another action, and it gets its own approval. So an approval binds to the text that the person saw. A summary function must give the same text for the same arguments, else each call asks again. Core keeps only the hash. `approval_id` only names the approval that the caller waits for. An id of the correct form that names no approval of the action has no effect.

With no approval of the action, the use answers `wait` with `approval_id`, `approval_url`, `interval`, and `expires_in`. `approval_url` is the approve page of core. The agent sends the same call again after `interval` seconds. While the approval is pending, each such call answers the same `wait`.

Two asks in a race can make two approvals of one action. The use then takes the first of these: a denied approval, the approval that `approval_id` names, the oldest approved one, and the newest pending one. So a deny wins over each other approval of the action, also over the one that the call names.

One approval allows one use. The rule `budget` changes the approval to used in one conditional update before the spend. Of two uses at one time, only one uses the approval, and the other denies `approval_expired`. An allow that used an approval carries `approval_id`. A deny of the rule `rate` keeps the approval for the next try. A deny of the spend after the update uses the approval, so the person must approve again. An approved write runs on a grant that an untrusted read tainted, and the grant stays tainted.

An approval has one end time: its creation time plus `ttlMinutes`, or the end of its grant when that comes first. The person decides before it, and the agent uses the approval before it. After it, the action needs a new approval. When `approval_id` names an approval of the action that is used or past its end, and no later ask deleted it, the use denies `approval_expired`. Each new ask deletes the approvals of its grant that are past their end. An id of a deleted approval names no approval, so it has no effect, and the use can ask again. A denied action denies `approval_denied` until the end of that approval, and core asks nothing. A call with other arguments asks again.

Three bounds limit the asks. A grant has a cap of pending approvals, which a storage read counts; calls in a race can pass it. The limiter family `agents-approval:grant` bounds the new approvals of one grant. The limiter family `agents-approval:user` bounds the notices to one person. Past the first two bounds, the use denies `rate_limited` and writes no row. Past the third, the approval exists and no notice goes. With the default memory limiter, the two families count in each process. Set `limiter` to a shared `LimiterPort` for exact bounds.

Each new ask deletes the approvals of its grant that are past their end, in one more storage call with no transaction. So with a shared limiter, one grant holds only the approvals of about its last `ttlMinutes`. With the default memory limiter, each process adds its own window. When that delete fails, the ask emits no event, and the next ask deletes the rows.

A use whose `units` are above the units left of the grant denies `budget_exhausted` before each approval answer. It asks the person nothing, and it does not use an approved approval. So a person never approves an action that the budget refuses. When the grant ends during an ask, or before the ask writes its row, the use denies `grant_ended`, and no approval stays.

Receipts: a new approval writes a receipt with the decision `wait` and `units` 0, under each `record` mode. An allow that uses an approval writes its receipt under each `record` mode. The receipts of these allows, and of the denies `approval_denied` and `approval_expired`, carry `approvalId`.

The approve page: `GET /oauth/approve?id=` shows one pending approval to its own person, and `POST /oauth/approve` allows or denies it. Both exist while `agents.approval` is on. The page has no script, and no app hook replaces it. It shows the account, the client name and id, the tool, the summary of the call, the agent name, the purpose, and the end time. It does not show the arguments of the call, because core keeps only their hash. The page says so. Each value that an agent, a client, or a resource server chose stands in its own frame and its own `<bdi>` element. A label outside the frame says who chose it. The frame clips a long value, and a client name with no visible character shows as no name. After a deny, the page says that the app does not ask the person again for this call before the end of the approval.

The approve step asks for no fresh session and no proof that a person is present. So an agent that controls the browser of the person can open the page and press Allow.

The GET writes no approval row. A signed-out GET with an approval id sends the person to the sign-in page, and the sign-in comes back to the approve page. With `oauth.signInURL`, the sign-in route of the app gets a held request, as for the device page. The POST needs an `Origin` equal to `baseURL`, else 403 `origin_not_trusted`. It needs a session, else 401. It refuses an impersonation session and an anonymous user. A wrong form answers 400 `invalid_request`. A signed-out GET counts on the limiter family `oauth-authorize:ip`, as the device page does. A POST counts there only when it has the `Origin` of `baseURL` and a session. Each id that the person cannot decide shows the one page "not open", with 404.

`auth.api.oauth.decideApproval({ userId, approvalId, decision })` decides in process, with the `decision` `"allow"` or `"deny"`. It answers `{ state: "approved" }` or `{ state: "denied" }`. It exists while `agents.approval` is on. It applies no session rule: check the session first, and pass the id of its user. An unknown id, an approval of another person, a decided approval, an approval past its end, and a grant that is not live answer `not_found`. The new type `DecideApprovalInput` is its input.

The tree view of `GET /oauth/grants` shows the pending approvals of each live agent grant in `approvals`, the latest end first. Each has `id`, `tool`, `summary`, `createdAt`, and `expiresAt`, and no hash of `details`. An approval past its end does not show. A grant that ended or is past its `expiresAt` shows `approvals: []`. `approvalsTruncated` is true when the person has more pending approvals than the view shows. Pending approvals of grants that the view does not show, or that are not live, count in that cap. Then a shown grant can have an empty list. While `agents.approval` is off, `approvals` is empty and `approvalsTruncated` is false. While `agents.approval` is on, the view of a person with a grant row sends one more storage read. The new type `AgentApprovalNode` is one entry.

The notify port: `agents.approval.notify` is an object with the function `send(notice)` (`ApprovalNotifyPort`). Core sends no mail for an approval. With no port, a person finds an approval in the tree view, or at the `approval_url` that the agent shows. Core calls the port after each new approval with an `ApprovalNotice`. It has `approvalId`, `url`, `user`, `grantId`, `clientId`, `agentName`, `purpose`, `tool`, `summary`, and `expiresAt`. An agent or a client chose `tool`, `summary`, `agentName`, and `purpose`. Show them as plain text, and link only to `url`.

Core sends each notice at least one time while the limiter family `agents-approval:user` allows it. The approval row owes the notice until the port resolves. A port that throws, or that does not resolve in 5 seconds, emits `agents.approval_notify_failed`. The answer of the use does not change. A later call of the agent after the due time takes a lease and sends the notice again. So the port can get one approval two times: key the send on `approvalId`. An agent that never calls again causes no second send. A person whose account is gone gets no notice. A client delete at the moment of an ask can remove the new approval after core read the grant. The port then gets the id of a removed approval, and its link shows the page "not open".

New events: `agents.approval`, with `change` `asked`, `approved`, `denied`, or `used`, and the fault event `agents.approval_notify_failed`. The event `agents.use` gains the decision `wait`. New limiter families: `agents-approval:grant` and `agents-approval:user`.

The approvals go with their grants. The sweep step of old grants, the client delete, and the two sweep steps of deleted users delete them. Each of these deletes has no transaction, and it runs before the transaction of the grant rows. When that transaction fails, the approvals of its grants are gone. No person could decide them. The account delete keeps the approvals of the person, and the sweep removes them. Each page of these sweep steps and of the client delete sends one more delete.

The default consent page and the default device page change their text. The heading names no client: it is `Allow a client to use your ${appName} account?`, or `Allow a device to use your ${appName} account?`. The client name stands after the label "The client gives its own name:", and the client id after "Client id:". Each stands in its own frame and `<bdi>` element. For a client with no name, or with a name equal to its id, the page says that the client gave no name. The form fields and the answers of the routes do not change. An app that tests the text of a default page updates that test.

An app with its own consent page or device page gets the client name as the client gave it. Show it after a label that says the client gives it, in its own `<bdi>` element, and never in the heading. First remove from it each control character, lone surrogate, line or paragraph separator, and format character but U+200C and U+200D. Wrap a long client id with `overflow-wrap: anywhere`.

With `oauth` on and no `agents` key, a deployment of 0.6.0 gets these changes with no config change:

- The routes `GET /oauth/approve` and `POST /oauth/approve`.
- A write with `details` on a grant that an untrusted read tainted answers `wait`. Each new approval writes one approval row and one receipt, and deletes the approvals of its grant that are past their end.
- One more storage read in the tree view of a person with a grant row.
- One more delete in each page of the client delete and of the sweep steps `agentGrants`, `goneUserGrants`, and `goneUserReceipts`.
- The start check of the length of the approval URL.

`agents.approval: false` turns the approvals, the approve page, and `decideApproval` off.

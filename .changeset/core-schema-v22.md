---
"@authtempo/core": minor
---

Breaking: schema version 22 adds the table `agentApproval` and two columns of `agentGrant`. An own storage adapter needs the migration of version 22.

The new table holds the approvals of agent actions. It has a `userId`, so the D1 undo of a user create checks it. It has no unique key, because two asks in a race can make two rows of one action. Its indexes are (`grantId`, `expiresAt`) and (`userId`, `expiresAt`). The account delete keeps its rows, and the sweep removes them. `agentGrant` gets `tripDueAt` and `tripOwed`, both null after the migration: no trip signal is owed. A new index on `tripDueAt` serves the sweep. The conformance suite holds the new rows. It checks one winner of a decide, and the read of the approvals of a grant that are not past their end. It checks the owed write and the clear of a trip. `SCHEMA_VERSION` is 22, and each adapter refuses a database at version 21.

Breaking: the exported row types change. `AgentGrantRow` gains the required fields `tripDueAt` and `tripOwed`. `Models` gains `agentApproval`, so `ModelName` gains it too. The decision of `AgentReceiptRow` and of `AgentReceiptJson` (`ReceiptDecision`) gains `"wait"`. A test double of a grant row needs the two fields. A `switch` over the receipt decision with no default fails its type check.

The new exported types are `AgentApprovalRow`, `ApprovalState`, `TripOwed`, `UseApproval`, and `UseDecision`.

The config key `agents` gets `approval`, with the default `{ ttlMinutes: 10 }`. `ttlMinutes` is a whole number from 1 to 60. `agents.approval: false` turns the approvals off. A value that is not an object or `false` is a config error. An unknown key, and a `notify` that is not an object with a `send` function, are config errors too. In 0.6.0 each value of the key `approval` was a config error.

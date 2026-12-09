---
"@authtempo/core": minor
---

Breaking: schema version 21 adds two tables and three columns of `agentGrant`. An own storage adapter needs the migration of version 21.

The new tables are `agentReceipt`, the receipts of the agent use check, and `agentCanary`, the canaries of an agent grant. Each has a `userId`, so the D1 undo of a user create checks them. The account delete keeps their rows, and the sweep removes them. `agentGrant` gets `seq` (the last receipt number, 0 after the migration), `taintedAt`, and `taintedBy` (both null: clean). The conformance suite holds the new rows. `SCHEMA_VERSION` is 21, and each adapter refuses a database at version 20.

The config key `agents` gets `canary`, `taint`, and `receipts`, with the defaults `{ onTrip: "end" }`, true, and `{ record: "writes", retainDays: 90 }`. `onTrip: "read-only"` with `taint: false` is a config error. `hooks.agents.tripped` is a new hook point. `UseInput` gets the optional `source`, `summary`, `details`, and `canary`.

---
"@authtempo/core": minor
---

Breaking: `SweepResult` gains the required keys `agentReceipts`, `agentReceiptsLeft`, `goneUserReceipts`, and `goneUserReceiptsLeft`. A test double of `SweepResult` needs them.

The sweep removes the receipts and the canaries of the agent grants. The `sweep` event gets the same four fields.

The new step of old receipts deletes the receipts older than `agents.receipts.retainDays`, at most 1000 in one sweep, oldest first. With `agents.receipts` false it keeps the default of 90 days. It runs while `agents` is on. A receipt stays after its grant row goes, so the user can read it to its retain days.

The new step of the receipts of deleted users walks the receipt rows by user id from a cursor of its own. For each user that is gone, it deletes the canaries of the user and the receipts of the page. It reads page after page of 1000 receipt rows while its calls fit, so a larger `callBudget` walks more rows. It leaves the calls of the steps of old grants and old receipts. After a page whose last user exists, the cursor moves past that user. A fault in a later page keeps the count of the pages before it, sets `goneUserReceiptsLeft`, and writes the cursor of the last whole page. The new keys `goneUserReceipts` and `goneUserReceiptsLeft` give its count and its flag. It runs with `agents` on or off. One verification row of the new purpose `agent-receipt-user-cursor` holds its cursor.

The step of the grants of deleted users also deletes the canaries of those users, before its transaction and with no transaction. It now starts only while 7 calls fit (6 before). The step of old grants and the client delete also delete the canaries of their grants. So the step of old grants needs 4 calls (3 before). Each D1 sweep with room sends 2 or 3 more idle queries.

To erase each user who is gone now, run the sweep until `goneUserGrantsLeft` is false two times. Then run it until `goneUserReceiptsLeft` is false two times. Count only the falses of `goneUserReceiptsLeft` that come after the second false of `goneUserGrantsLeft`. A trip can write a receipt of a deleted user while a grant row of that user stays, so the order matters. The runbook "Delete an account" gives the rows that one sweep walks and what to do when a flag stays true. A canary of a deleted user with no grant row and no receipt stays. It never trips: a reader that finds it finds no grant. A storage fault of a new step writes `sweep.gone_user_receipts_stopped` or `sweep.agent_receipts_stopped`.

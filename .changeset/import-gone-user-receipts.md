---
"@authtempo/import": patch
---

A re-import of a deleted user's id deletes the agent canaries and receipts of that id before it writes the user. The canaries go in the record transaction. The receipts go by pages of 1000 with no transaction, and then the import plans the record again. Each new user record costs 2 more reads: the canary read and the receipt read. On D1 a new user record sends 16, 17, or 10 queries, was 14, 15, or 8. A deleted user with a grant, a canary, and 3 receipts sends 22.

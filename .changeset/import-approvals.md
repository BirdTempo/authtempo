---
"@authtempo/import": patch
---

A re-import of a deleted user's id deletes the agent approvals of that id before it writes the user. The record transaction finds an approval with one read, and it ends with no write. Then the import deletes the approvals with no transaction, and it plans the record again. Each new user record costs 1 more read: the approval read.

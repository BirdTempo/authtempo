---
"@authtempo/core": minor
"@authtempo/client": minor
---

Breaking: the session JSON and the session list have the new key client. A test double of PublicSession or SessionSummary adds it.

`GET /session`, each answer of `{ user, session }`, `POST /handoff/redeem`, and each row of `GET /sessions` answer `client`. It is the `handoff.clients` label of a session that a handoff redeem opened, else null. The label tells which redirect received the code, not which program holds the session. The Better Auth compat answers keep their key lists.

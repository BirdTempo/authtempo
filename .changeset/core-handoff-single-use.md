---
"@authtempo/core": minor
---

Breaking: session.afterEnd and the event session.end have the new reason handoff. A switch over the reasons with no default fails its type check.

`handoff.browserSession: "single-use"` makes the browser session of a handoff single-use. The start, the GET continue, and the POST continue accept a browser session only when its sign-in time is at or after the start. An older session gets the sign-in page and mints no code. `api.continueHandoff` checks again in its transaction and answers `session_not_fresh`. The continue ends the browser session in the transaction of the code write, with the reason `handoff`, and its 302 clears the session cookie. The end queues a back-channel sign-out message for at most 20 OAuth client links of the session. The sweep queues the messages of the other links. `api.startHandoff` now answers `startedAt`, and `api.continueHandoff` answers `ended`.

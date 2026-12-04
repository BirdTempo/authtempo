---
"@authtempo/core": patch
---

A token with a malformed key id gets the same answer as an unknown one.

A client metadata document with text that storage refuses gets the answer of an invalid document.

A provider answer with text that storage refuses gets the answer of an invalid one.

Security: Fix the answer to malformed input in a token key id, a client metadata document, and a provider profile (GHSA-fh6h-69fw-rvp6).

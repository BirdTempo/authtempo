---
"@authtempo/core": patch
---

A token with a malformed key id gets the same answer as an unknown one. A client metadata document or a provider answer with text that storage refuses gets the answer of an invalid one.

Versions 0.1.2 and 0.1.3 were tagged and not published. This version is the first published version with these fixes.

Security: Fix the answer to malformed input in a token key id, a client metadata document, and a provider profile (GHSA-fh6h-69fw-rvp6).

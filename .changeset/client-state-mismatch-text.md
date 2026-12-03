---
"@authtempo/client": minor
---

Breaking: `SdkCode` has the new member `state_mismatch`. An app table of the type `Record<SdkCode, string>` adds a text for it.

`errorText` and `errorDocsURL` take `state_mismatch`, the handoff code for a returned URL with a wrong state. Its docs link goes to the failure codes of the handoff. The text of `email_taken_unverified` names each proof of the address: an email link, an email code, or a password reset.

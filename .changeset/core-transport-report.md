---
"@authtempo/core": minor
---

Add the names of the key agreement report. The new event `outbound.key_agreement` names one outbound hop of the process, its host and port, and `postQuantum`: `yes`, `no`, or `unknown`. The new event `outbound.offer_classical` says that the process offers no post-quantum group. Its default line is `authtempo: this process offers no post-quantum key agreement (<code>)`. The new event `outbound.report_limited` says that the report runs but cannot see each hop. Its code is `tls_sockets_unseen` when the Node does not show a socket that `tls.connect` makes. Its code is `module_refused` when the report could not load a Node.js module. Its default line is `authtempo: the key agreement report is limited (<code>)`. The new field kind `host` takes a DNS name or IPv6 text, and no path, query, or user part.

`@authtempo/core/operator-secret` now exports `POST_QUANTUM_GROUP`, `POST_QUANTUM_PROTOCOL`, `isLoopbackHost`, and `LOCAL_RULE_TEXT`. Core is the one source of these names. Their values are the values of `@authtempo/cli` 0.10.0.

Breaking: `EventName` gains `outbound.key_agreement`, `outbound.offer_classical`, and `outbound.report_limited`; a switch over it needs three branches.

Breaking: `FieldKind` gains `host`; a Record over it needs a row.

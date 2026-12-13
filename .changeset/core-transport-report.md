---
"@authtempo/core": minor
---

Add the key agreement report, for Node only. Import `reportKeyAgreement` from the new entry `@authtempo/core/transport-report`, and call `reportKeyAgreement(auth)` with an `auth` that has `observe.sink`. Call it before the first outbound connection of the thread: a connection that is open at the call gives no event while it stays open. The report sends one `outbound.key_agreement` event for each new outbound hop that the runtime shows to the thread that calls it. The event names the host, the port, the source, and `postQuantum`: `yes`, `no`, or `unknown`. The report says `yes` only when it read TLS 1.3 and `X25519MLKEM768` from the socket of that hop. It reads sockets and refuses no connection. On Workers, Bun, and Deno the call throws a `TypeError`.

On Node 22.0.0, 22.13.0, 23.4.0, and 24.0.0 (OpenSSL 3.0), the report sees `fetch` hops and plain sockets. It sees no socket that `tls.connect` makes, such as `https` and HTTP/2, and no hop there can be `yes`. On Node 22.24.0 and 24.7.0 (OpenSSL 3.5) it sees each measured kind of socket. It gets no group name there, so a hybrid hop is `unknown`. On Node 24.21.0 and 26.10.0 (OpenSSL 3.5.8) a hybrid hop is `yes`. On each version, a plain socket and a driver that upgrades its socket to TLS are `unknown`. Each version is an official build, measured on CI ([table](https://authtempo.com/docs/reference/runtimes/#the-key-agreement-report)).

The new event `outbound.offer_classical` says that the process offers no post-quantum group. Its default line is `authtempo: this process offers no post-quantum key agreement (<code>)`. The new event `outbound.report_limited` says that the report runs but cannot see each hop. Its code is `tls_sockets_unseen` when the Node does not show a socket that `tls.connect` makes. Its code is `module_refused` when the report could not load a Node.js module. The entry exports these codes as `REPORT_LIMIT_CODES`, with the type `ReportLimitCode`. Its default line is `authtempo: the key agreement report is limited (<code>)`. The new field kind `host` takes a DNS name or IPv6 text, and no path, query, or user part.

`@authtempo/core/operator-secret` now exports `POST_QUANTUM_GROUP`, `POST_QUANTUM_PROTOCOL`, `isLoopbackHost`, and `LOCAL_RULE_TEXT`. Core is the one source of these names. Their values are the values of `@authtempo/cli` 0.10.0.

Breaking: `EventName` gains `outbound.key_agreement`, `outbound.offer_classical`, and `outbound.report_limited`; a switch over it needs three branches.

Breaking: `FieldKind` gains `host`; a Record over it needs a row.

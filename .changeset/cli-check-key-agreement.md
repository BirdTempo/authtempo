---
"@authtempo/cli": minor
"@authtempo/mcp": minor
---

Breaking: `authtempo check` runs a tenth check, `key_agreement`, so each count and each list of checks has one more entry. With `--strict`, the command now exits 1 for a host that negotiates a classical key agreement, and on a Node that cannot offer the group.

The check makes one TLS handshake with the host of the base URL. It offers the post-quantum group `X25519MLKEM768` first and three classical groups after it, as a browser does. It passes when the host chooses that group with TLS 1.3. A host with a classical group gives the skip `post_quantum_off`, and an `http` base gives the skip `no_tls`. `--strict` keeps the skip `no_tls`, as it keeps `compat_database`. The probe needs Node 24 or newer: an older Node gives the skip `runtime_no_ml_kem`.

`runChecks` takes the probe as the new input `keyAgreement`. A caller that gives none gets the skip `no_tls_probe`. The `check` tool of the MCP server answers the new check, and it makes the handshake behind the same gate as its fetch.

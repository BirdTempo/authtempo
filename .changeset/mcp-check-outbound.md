---
"@authtempo/mcp": minor
---

The io of the MCP server gives the database probe of `authtempo check --outbound`, behind the network gate of the TLS probe. With the gate closed, the probe answers "this tool makes no network call". The `check` tool passes no `--outbound` and no `--target`, so it sends no credential and probes no database. Its own rule refuses the database probe too.

The skill `authtempo-check-deployment` links each new code of the outbound check. It tells the agent to run `authtempo check --outbound` in the shell for the outbound hosts, with the operator secret in `AUTHTEMPO_OPERATOR_SECRET`.

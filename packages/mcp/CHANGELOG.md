# @authtempo/mcp

## 0.11.0

### Patch Changes

- a28edea: The docs index adds the page "Analytics on this site" (`/docs/site-analytics/`), which states what the site measures. The OpenAPI reference page has one corrected sentence: no docs page sends a request to a deployment. The tools and the skill pack do not change.
- 1f319c3: The stack prompts take a folder inside the server root, and give the `init` command for a session with no local tool. The default folder is no longer under `examples/`, and no skill names a clone or a folder of the authtempo repo.
  
  The `scaffold` tool gives a fuller answer. After the JSON, its text holds the lines that `init` prints after its steps. They are the check, the warnings of the local Postgres, the line on `git init`, and the docs link. The `git init` step of `next` asks git first. It skips `git init` inside a git repository that keeps the app, as `init` does. The keys of the answer do not change.
  
  Each stack skill runs the steps that `scaffold` or `authtempo init` gives, in the form that `init` prints. The secret step is `pnpm exec authtempo secret --write-env`: it prints no value, and the skill stops when it refuses. No skill asks the person for a secret in the chat. The Worker on Postgres skill no longer asks for `DATABASE_URL`. The person runs the production database steps in a terminal of their own, and gives only the exit codes and the Hyperdrive id. The MCP server skill keeps the deploy for a new server.
  
  The docs index of the server has a new guide, "Send mail from a deploy". It gives the message of the mail port, the rules for `send`, and a tested call to a mail provider.
  
  The existing-app, deployment check, and migration skills run the CLI as `pnpm exec authtempo`, `npx authtempo` on npm, or `yarn authtempo`, and never as `npm exec authtempo`, which drops flags.
- 8c90e82: The skill for an existing app writes `AUTH_SECRET` with `authtempo secret --write-env`, the secret step that `authtempo init` prints. The skill no longer counts the line, removes an empty line, or copies a secret file by hand. The command refuses a line with a value, a file that git tracks, and a file that git does not ignore. Each skill that runs an `authtempo` command now also gives the npx form. With no `@authtempo/cli` in the app, the agent runs `npx -y @authtempo/cli`, as the prompts of the site tell.
  
  Before the secret step, the skill for an existing app checks that git ignores the env file and its temp file, with one `git check-ignore`. Each stack skill now ends with the local sign-in. The agent reads the mail line from the output of the server that it started, and follows the `README.md` of the app. Before a deploy, the skill sets the mail provider of the person, and the person keeps its token out of the chat. A 500 with `NoMailTransportError` has a line in "If it fails".
- d1d244a: The docs index of the MCP server lists the entry `@authtempo/core/transport-report` and its exports.
- Updated dependencies [99b145d]
- Updated dependencies [ebc2bc0]
- Updated dependencies [ebc2bc0]
- Updated dependencies [317b87e]
  - @authtempo/cli@0.11.0
  - @authtempo/core@0.11.0

## 0.10.0

### Minor Changes

- 4762042: The server has one more prompt, `integrate-existing-app`. It gives a coding agent the steps to add authtempo to an app that exists.

### Patch Changes

- 1e3fb45: The published package now holds the docs index, `dist/agent/index.json`, and the skill pack, `dist/agent/skills.json`. So the local server that `authtempo mcp --<editor>` adds starts from npm. Before, the server stopped at its start with "the docs index ... is missing".
- 7cd0f5e: The remote docs server has its public address, `https://mcp.authtempo.com/mcp`. The config of the Worker holds the route. The help of `authtempo mcp --remote` no longer says that the server is not live.
- Updated dependencies [7cd0f5e]
  - @authtempo/cli@0.10.0
  - @authtempo/core@0.10.0

## 0.9.0

### Minor Changes

- 7a7455a: The io of the MCP server gives the database probe of `authtempo check --outbound`, behind the network gate of the TLS probe. With the gate closed, the probe answers "this tool makes no network call". The `check` tool passes no `--outbound` and no `--target`, so it sends no credential and probes no database. Its own rule refuses the database probe too.
  
  The skill `authtempo-check-deployment` links each new code of the outbound check. It tells the agent to run `authtempo check --outbound` in the shell for the outbound hosts, with the operator secret in `AUTHTEMPO_OPERATOR_SECRET`.

### Patch Changes

- Updated dependencies [7a7455a]
- Updated dependencies [7a7455a]
  - @authtempo/cli@0.9.0
  - @authtempo/core@0.9.0

## 0.8.0

### Patch Changes

- Updated dependencies [5a93c79]
- Updated dependencies [906c25c]
  - @authtempo/core@0.8.0
  - @authtempo/cli@0.8.0

## 0.7.0

### Patch Changes

- Updated dependencies [cca15ef]
- Updated dependencies [cca15ef]
- Updated dependencies [cca15ef]
- Updated dependencies [cca15ef]
  - @authtempo/core@0.7.0
  - @authtempo/cli@0.7.0

## 0.6.0

### Patch Changes

- Updated dependencies [d232de0]
- Updated dependencies [13ccdba]
- Updated dependencies [70bac44]
- Updated dependencies [daa9fd9]
- Updated dependencies [6b6a94f]
- Updated dependencies [16cd884]
- Updated dependencies [f4ab267]
  - @authtempo/core@0.6.0
  - @authtempo/cli@0.6.0

## 0.5.0

### Minor Changes

- fcf1391: Breaking: `authtempo check` runs a tenth check, `key_agreement`, so each count and each list of checks has one more entry. With `--strict`, the command now exits 1 for a host that negotiates a classical key agreement, and on a Node that cannot offer the group.
  
  The check makes one TLS handshake with the host of the base URL. It offers the post-quantum group `X25519MLKEM768` first and three classical groups after it, as a browser does. It passes when the host chooses that group with TLS 1.3. A host with a classical group gives the skip `post_quantum_off`, and an `http` base gives the skip `no_tls`. `--strict` keeps the skip `no_tls`, as it keeps `compat_database`. The probe needs Node 24 or newer: an older Node gives the skip `runtime_no_ml_kem`.
  
  `runChecks` takes the probe as the new input `keyAgreement`. A caller that gives none gets the skip `no_tls_probe`. The `check` tool of the MCP server answers the new check, and it makes the handshake behind the same gate as its fetch.

### Patch Changes

- Updated dependencies [fcf1391]
- Updated dependencies [de544ed]
- Updated dependencies [17997c7]
- Updated dependencies [de544ed]
  - @authtempo/cli@0.5.0
  - @authtempo/core@0.5.0

## 0.4.2

### Patch Changes

- @authtempo/cli@0.4.2
  - @authtempo/core@0.4.2

## 0.4.1

### Patch Changes

- Updated dependencies [9f1cbda]
  - @authtempo/core@0.4.1
  - @authtempo/cli@0.4.1

## 0.4.0

### Patch Changes

- Updated dependencies [c3cc101]
- Updated dependencies [55b0a04]
- Updated dependencies [17d7f4e]
- Updated dependencies [7a064d3]
- Updated dependencies [7e5dc99]
- Updated dependencies [4f3e51c]
- Updated dependencies [cbf24d1]
- Updated dependencies [0418a8f]
- Updated dependencies [da3f7ba]
- Updated dependencies [733c70a]
- Updated dependencies [4908561]
- Updated dependencies [6470f5b]
  - @authtempo/cli@0.4.0
  - @authtempo/core@0.4.0

## 0.3.0

### Patch Changes

- Updated dependencies [fd2cb6f]
- Updated dependencies [1504884]
- Updated dependencies [7198cae]
- Updated dependencies [655f2fc]
- Updated dependencies [a9d839c]
- Updated dependencies [412799f]
- Updated dependencies [0098c6f]
  - @authtempo/core@0.3.0
  - @authtempo/cli@0.3.0

## 0.2.0

### Patch Changes

- Updated dependencies [c79bf6c]
- Updated dependencies [91c6bca]
- Updated dependencies [1a22e8a]
- Updated dependencies [d2be91f]
- Updated dependencies [c657924]
- Updated dependencies [d182103]
- Updated dependencies [e386ff8]
- Updated dependencies [227d5c6]
- Updated dependencies [ee41ba3]
- Updated dependencies [b456151]
- Updated dependencies [bc4768d]
- Updated dependencies [8b3ccc6]
- Updated dependencies [2c2dcbd]
- Updated dependencies [7aa0599]
- Updated dependencies [1a22e8a]
- Updated dependencies [5a0384d]
- Updated dependencies [1b83f8c]
- Updated dependencies [04792aa]
- Updated dependencies [d64537a]
- Updated dependencies [f6ce98f]
- Updated dependencies [01e1b69]
- Updated dependencies [35325a9]
- Updated dependencies [4d41f15]
  - @authtempo/core@0.2.0
  - @authtempo/cli@0.2.0

## 0.1.1

### Patch Changes

- Updated dependencies
  - @authtempo/core@0.1.1
  - @authtempo/cli@0.1.1

## 0.1.0

### Patch Changes

- 8884e61: In `docs.search`, a route link in a table row adds no token to the score of its section. The other words of the row still count. So a longer list of route links does not move its section up. `docs.read` still answers each link.
- 49a63d9: Raise the Node floor in `engines` to 22.13. Each of the three packages needs a package with that floor: mcp needs the CLI, compat-better-auth needs the SQLite adapter, and import needs compat-better-auth.
- 48a2484: Each package names its Node floor in `engines` and lists `CHANGELOG.md` in `files`. The floor is Node 22, or the higher floor that the package already had.
- ba9405b: Core and the MCP server answer the version of their own package. This value is in `GET /operator/info`, in the OpenAPI document, and in the server info and the `version` tool of the MCP server. The build writes it from `package.json`, so it changes with each release.
- d3cc382: Security: Take zod 4.6.6 in core and the MCP server. zod below 4.6.6 can exhaust memory when it validates an oversized constrained collection (GHSA-mrhx-c7xc-m3w5).
- Updated dependencies [552820d]
- Updated dependencies [8a8c319]
- Updated dependencies [e770fa4]
- Updated dependencies [901654f]
- Updated dependencies [b4cd250]
- Updated dependencies [363963e]
- Updated dependencies [7762d73]
- Updated dependencies [39e5ca1]
- Updated dependencies [0347b96]
- Updated dependencies [b8b54a4]
- Updated dependencies [e239c83]
- Updated dependencies [28f0699]
- Updated dependencies [b6da6a3]
- Updated dependencies [552820d]
- Updated dependencies [abf1b79]
- Updated dependencies [f82781f]
- Updated dependencies [d9fe45b]
- Updated dependencies [30e85d8]
- Updated dependencies [a1c5ad8]
- Updated dependencies [d7f436f]
- Updated dependencies [48a2484]
- Updated dependencies [108fbf5]
- Updated dependencies [8953ed5]
- Updated dependencies [f9781f3]
- Updated dependencies [ba9405b]
- Updated dependencies [48a2484]
- Updated dependencies [d3cc382]
  - @authtempo/core@0.1.0
  - @authtempo/cli@0.1.0

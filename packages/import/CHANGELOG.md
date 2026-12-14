# @authtempo/import

## 0.11.0

### Patch Changes

- Updated dependencies [ebc2bc0]
- Updated dependencies [317b87e]
  - @authtempo/core@0.11.0
  - @authtempo/adapter-d1@0.11.0
  - @authtempo/compat-better-auth@0.11.0
  - @authtempo/legacy-hashes@0.11.0

## 0.10.0

### Patch Changes

- @authtempo/adapter-d1@0.10.0
  - @authtempo/compat-better-auth@0.10.0
  - @authtempo/core@0.10.0
  - @authtempo/legacy-hashes@0.10.0

## 0.9.0

### Patch Changes

- Updated dependencies [7a7455a]
  - @authtempo/core@0.9.0
  - @authtempo/adapter-d1@0.9.0
  - @authtempo/compat-better-auth@0.9.0
  - @authtempo/legacy-hashes@0.9.0

## 0.8.0

### Patch Changes

- Updated dependencies [5a93c79]
- Updated dependencies [906c25c]
- Updated dependencies [5a93c79]
- Updated dependencies [906c25c]
  - @authtempo/compat-better-auth@0.8.0
  - @authtempo/core@0.8.0
  - @authtempo/adapter-d1@0.8.0
  - @authtempo/legacy-hashes@0.8.0

## 0.7.0

### Patch Changes

- cca15ef: A re-import of a deleted user's id deletes the agent approvals of that id before it writes the user. The record transaction finds an approval with one read, and it writes no user row. That transaction still commits the deletes of the grant rows and the refresh rows of the id. Then the import deletes the approvals with no transaction, and it plans the record again. Each new user record costs 1 more read: the approval read.
- Updated dependencies [cca15ef]
- Updated dependencies [cca15ef]
- Updated dependencies [cca15ef]
- Updated dependencies [cca15ef]
- Updated dependencies [cca15ef]
  - @authtempo/adapter-d1@0.7.0
  - @authtempo/core@0.7.0
  - @authtempo/compat-better-auth@0.7.0
  - @authtempo/legacy-hashes@0.7.0

## 0.6.0

### Patch Changes

- 6b6a94f: A re-import of a deleted user's id deletes the agent canaries and receipts of that id before it writes the user. The canaries go in the record transaction. The receipts go by pages of 1000 with no transaction, and then the import plans the record again. Each new user record costs 2 more reads: the canary read and the receipt read. On D1 a new user record sends 16, 17, or 10 queries, was 14, 15, or 8. A deleted user with a grant, a canary, and 3 receipts sends 22.
- Updated dependencies [3883603]
- Updated dependencies [d232de0]
- Updated dependencies [13ccdba]
- Updated dependencies [70bac44]
- Updated dependencies [daa9fd9]
- Updated dependencies [6b6a94f]
- Updated dependencies [16cd884]
- Updated dependencies [f4ab267]
  - @authtempo/adapter-d1@0.6.0
  - @authtempo/core@0.6.0
  - @authtempo/compat-better-auth@0.6.0
  - @authtempo/legacy-hashes@0.6.0

## 0.5.0

### Patch Changes

- Updated dependencies [17997c7]
- Updated dependencies [de544ed]
  - @authtempo/core@0.5.0
  - @authtempo/adapter-d1@0.5.0
  - @authtempo/compat-better-auth@0.5.0
  - @authtempo/legacy-hashes@0.5.0

## 0.4.2

### Patch Changes

- Updated dependencies [4f7b709]
  - @authtempo/compat-better-auth@0.4.2
  - @authtempo/adapter-d1@0.4.2
  - @authtempo/core@0.4.2
  - @authtempo/legacy-hashes@0.4.2

## 0.4.1

### Patch Changes

- Updated dependencies [9f1cbda]
  - @authtempo/core@0.4.1
  - @authtempo/adapter-d1@0.4.1
  - @authtempo/compat-better-auth@0.4.1
  - @authtempo/legacy-hashes@0.4.1

## 0.4.0

### Patch Changes

- Updated dependencies [5ad9350]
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
- Updated dependencies [e0d6afe]
  - @authtempo/adapter-d1@0.4.0
  - @authtempo/compat-better-auth@0.4.0
  - @authtempo/core@0.4.0
  - @authtempo/legacy-hashes@0.4.0

## 0.3.0

### Patch Changes

- 3b3fb43: A new user record first reads the agent grants of its import id, 1 more query. When rows exist, 2 more queries delete the grants and their refresh rows. An account delete leaves the agent grants of the user to the sweep. A second run of the same export makes the same id again. So an old grant never returns with the new user. On D1 a new user record sends 14, 15, or 8 queries, was 13, 14, or 7.
- Updated dependencies [7f8b440]
- Updated dependencies [fd2cb6f]
- Updated dependencies [1504884]
- Updated dependencies [7198cae]
- Updated dependencies [655f2fc]
- Updated dependencies [a9d839c]
- Updated dependencies [412799f]
- Updated dependencies [0098c6f]
  - @authtempo/adapter-d1@0.3.0
  - @authtempo/core@0.3.0
  - @authtempo/compat-better-auth@0.3.0
  - @authtempo/legacy-hashes@0.3.0

## 0.2.0

### Patch Changes

- 1a22e8a: The README and one comment of the package name the old binary `authtempo-import` no more. Release 0.2.0 of `@authtempo/cli` removes that binary.
- Updated dependencies [c79bf6c]
- Updated dependencies [996480b]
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
  - @authtempo/adapter-d1@0.2.0
  - @authtempo/compat-better-auth@0.2.0
  - @authtempo/legacy-hashes@0.2.0

## 0.1.1

### Patch Changes

- Updated dependencies
  - @authtempo/core@0.1.1
  - @authtempo/adapter-d1@0.1.1
  - @authtempo/compat-better-auth@0.1.1
  - @authtempo/legacy-hashes@0.1.1

## 0.1.0

### Patch Changes

- f9e9b1d: The password row of a new unverified user is now pending until the import activates it, after its other writes, as in a repair. A sign-in with it fails until then. A run that stops after that pending create leaves the row, and a later run counts it as missing. The record is then `partial`, and a repair writes the password again.
  
  On D1 the import of a new unverified user with a password sends two more queries, the activation.
- f2f1af1: The import of an unverified user, new or repaired, now holds the claim of the user for its writes, through core's `holdClaim`. It takes the hold before its first credential write and releases it before the activation of its pending rows. On Postgres and MySQL a claim of the user waits for the import's commit. On D1 a claim answers 409 `conflict` until the release, and a later claim works. So no claim deletes the claimant's rows before an import write and marks the address verified after it, while its lease lives. A claimant who holds the provider account of an imported social identity gets an unproved session after its activation, and the owner's claim ends it.
  
  When a claim holds the user first, or verified it before the hold, the import writes no credential. The record is then `partial` with `not repaired: claimed`. On D1 the lease guards only while it lives. So the release deletes only the import's own lease, and it fails when a claim took that lease. After the release, the import checks the user row by its address and flag, for a new user and for a repair. When the release or the check fails, the import deletes the rows it wrote, and the record is `partial` with `not repaired: claimed`. So a claim that verified the user before that check leaves no imported row. Under the hold a social identity goes in pending, with the provider `pending$<provider>`, and the activation after the check makes it live. No sign-in finds a pending row, so no imported credential is live before the check passes. When another user takes the identity on D1 before the activation, the import deletes its rows. The record is then `partial` with `not repaired: identity_taken`. A run that stops leaves the pending row, and a later run counts it as missing.
  
  A run that stops inside the hold leaves the lease on D1. A claim answers 409 for 60 seconds, and then it takes the lease. A repair reports `not repaired: claimed` until the sweep deletes the lease. The app's scheduled sweep deletes the lease at its first run 60 seconds or more after its write. The hold takes no stale lease, because a claim can run past the life of its lease.
  
  On D1 the import of a new unverified user sends six more queries. They are the lease create, the flag read of the hold, the release, and the check. An update in a D1 transaction counts two queries. A repair of an unverified user sends four more, because it keeps its own update of the user row as the check. A new unverified user with a social identity sends two more, for the activation of the identity. A verified user sends none more.
- da31e0f: The tarball no longer ships `worker/proof`. The two proof scripts need the repository to run, so they failed from an installed package.
- 49a63d9: Raise the Node floor in `engines` to 22.13. Each of the three packages needs a package with that floor: mcp needs the CLI, compat-better-auth needs the SQLite adapter, and import needs compat-better-auth.
- 48a2484: Each package names its Node floor in `engines` and lists `CHANGELOG.md` in `files`. The floor is Node 22, or the higher floor that the package already had.
- Updated dependencies [a1c5ad8]
- Updated dependencies [552820d]
- Updated dependencies [8a8c319]
- Updated dependencies [48a2484]
- Updated dependencies [b8b54a4]
- Updated dependencies [abf1b79]
- Updated dependencies [d4bc280]
- Updated dependencies [28f0699]
- Updated dependencies [3f1c11c]
- Updated dependencies [762c5c3]
- Updated dependencies [d9fe45b]
- Updated dependencies [30e85d8]
- Updated dependencies [f513359]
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
- Updated dependencies [49a63d9]
- Updated dependencies [48a2484]
- Updated dependencies [108fbf5]
- Updated dependencies [8953ed5]
- Updated dependencies [f9781f3]
- Updated dependencies [ba9405b]
- Updated dependencies [48a2484]
- Updated dependencies [d3cc382]
  - @authtempo/adapter-d1@0.1.0
  - @authtempo/compat-better-auth@0.1.0
  - @authtempo/core@0.1.0
  - @authtempo/legacy-hashes@0.1.0

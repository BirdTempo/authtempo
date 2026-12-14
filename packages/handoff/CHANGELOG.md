# @authtempo/handoff

## 0.11.0

### Patch Changes

- Updated dependencies [ebc2bc0]
- Updated dependencies [317b87e]
  - @authtempo/core@0.11.0
  - @authtempo/client@0.11.0

## 0.10.0

### Patch Changes

- @authtempo/client@0.10.0
  - @authtempo/core@0.10.0

## 0.9.0

### Patch Changes

- Updated dependencies [7a7455a]
  - @authtempo/core@0.9.0
  - @authtempo/client@0.9.0

## 0.8.0

### Patch Changes

- Updated dependencies [5a93c79]
- Updated dependencies [906c25c]
- Updated dependencies [5a93c79]
- Updated dependencies [906c25c]
  - @authtempo/client@0.8.0
  - @authtempo/core@0.8.0

## 0.7.0

### Patch Changes

- Updated dependencies [cca15ef]
- Updated dependencies [cca15ef]
- Updated dependencies [cca15ef]
- Updated dependencies [cca15ef]
  - @authtempo/core@0.7.0
  - @authtempo/client@0.7.0

## 0.6.0

### Patch Changes

- Updated dependencies [d232de0]
- Updated dependencies [13ccdba]
- Updated dependencies [70bac44]
- Updated dependencies [1a52ec0]
- Updated dependencies [6b6a94f]
- Updated dependencies [16cd884]
- Updated dependencies [f4ab267]
  - @authtempo/core@0.6.0
  - @authtempo/client@0.6.0

## 0.5.0

### Patch Changes

- Updated dependencies [17997c7]
- Updated dependencies [de544ed]
  - @authtempo/core@0.5.0
  - @authtempo/client@0.5.0

## 0.4.2

### Patch Changes

- @authtempo/client@0.4.2
  - @authtempo/core@0.4.2

## 0.4.1

### Patch Changes

- Updated dependencies [9f1cbda]
  - @authtempo/core@0.4.1
  - @authtempo/client@0.4.1

## 0.4.0

### Minor Changes

- e0d6afe: Breaking: createHandoff sends a state and refuses a returned URL without the same state. Use a core of the same version.
  
  Each `signIn()` makes a new state of 43 base64url characters and sends it on the start URL. The returned URL must hold one `state`, equal to the sent state byte for byte. A returned URL with no state, an empty state, two states, or another state answers the new code `state_mismatch`, and no redeem call happens. `HandoffCode` gets `state_mismatch`.
  
  `createHandoff` takes `client`, the label of the API's `handoff.clients`. The start URL sends it as one `client` parameter. A label that does not match `^[a-z0-9-]{1,32}$`, an empty one included, throws at construction. `startUrl(challenge, state?)` adds `state` only when given.
  
  The compat client answers `state_mismatch` with `INVALID_REDIRECT_URL` and status 403, as it answers `redirect_mismatch`.

### Patch Changes

- Updated dependencies [f3cfe30]
- Updated dependencies [7a064d3]
- Updated dependencies [7e5dc99]
- Updated dependencies [4f3e51c]
- Updated dependencies [cbf24d1]
- Updated dependencies [0418a8f]
- Updated dependencies [da3f7ba]
- Updated dependencies [733c70a]
- Updated dependencies [4908561]
- Updated dependencies [6470f5b]
  - @authtempo/client@0.4.0
  - @authtempo/core@0.4.0

## 0.3.0

### Patch Changes

- Updated dependencies [fd2cb6f]
- Updated dependencies [d05637e]
- Updated dependencies [7198cae]
- Updated dependencies [655f2fc]
- Updated dependencies [a9d839c]
- Updated dependencies [412799f]
- Updated dependencies [0098c6f]
  - @authtempo/core@0.3.0
  - @authtempo/client@0.3.0

## 0.2.0

### Minor Changes

- 1a22e8a: Breaking: `@authtempo/handoff` no longer exports `makePkce`, `webCrypto`, `base64Url`, `parseReturnedUrl`, `HandoffCrypto`, and `Returned`.
  
  Import them from `@authtempo/client/oauth`. The type `HandoffCrypto` has the name `PkceCrypto` there. The option `crypto` of `createHandoff` and the answer of `expoCrypto` are a `PkceCrypto`.

### Patch Changes

- Updated dependencies [c79bf6c]
- Updated dependencies [45bcab6]
- Updated dependencies [41ad872]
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
- Updated dependencies [01e1b69]
- Updated dependencies [35325a9]
- Updated dependencies [4d41f15]
  - @authtempo/core@0.2.0
  - @authtempo/client@0.2.0

## 0.1.1

### Patch Changes

- Updated dependencies
  - @authtempo/core@0.1.1
  - @authtempo/client@0.1.1

## 0.1.0

### Patch Changes

- 48a2484: Each package names its Node floor in `engines` and lists `CHANGELOG.md` in `files`. The floor is Node 22, or the higher floor that the package already had.
- Updated dependencies [552820d]
- Updated dependencies [8a8c319]
- Updated dependencies [b8b54a4]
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
- Updated dependencies [48a2484]
- Updated dependencies [108fbf5]
- Updated dependencies [8953ed5]
- Updated dependencies [f9781f3]
- Updated dependencies [ba9405b]
- Updated dependencies [48a2484]
- Updated dependencies [d3cc382]
  - @authtempo/core@0.1.0
  - @authtempo/client@0.1.0

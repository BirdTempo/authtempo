# @authtempo/fastify

## 0.1.4

### Patch Changes

- Updated dependencies [c4f384a]
  - @authtempo/core@0.1.4

## 0.1.3

### Patch Changes

- @authtempo/core@0.1.3

## 0.1.2

### Patch Changes

- Updated dependencies [7dff4ba]
  - @authtempo/core@0.1.2

## 0.1.1

### Patch Changes

- Updated dependencies
  - @authtempo/core@0.1.1

## 0.1.0

### Patch Changes

- 39bf297: The plugin of the routes of core passes the raw body stream to core, and Fastify buffers none of it. Core reads at most the cap of each route. The cap is 64 KiB, 256 KiB for the Apple callback, and 8 MiB for the two SSO connection writes. Past it, core answers `body_too_large` (413) with its own headers. Fastify's `bodyLimit` takes no part.
- 48a2484: Each package names its Node floor in `engines` and lists `CHANGELOG.md` in `files`. The floor is Node 22, or the higher floor that the package already had.
- Updated dependencies [552820d]
- Updated dependencies [8a8c319]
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

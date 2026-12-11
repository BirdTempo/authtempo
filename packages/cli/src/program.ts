// The Node entry of the CLI for the MCP server (plan 11e). It imports Node
// modules; the public entry `.` does not. The server calls `main(argv, io)`
// in process and reads the tables below, so each has one source.

export { PROVIDERS } from "./commands/import-core.js";
export { printDrizzle } from "./generate/drizzle.js";
export {
  DIALECTS,
  FORMATS,
  type GenerateDialect,
  type GenerateFormat,
  generateHeader,
  SEALED_OR_HASH,
} from "./generate/header.js";
export { printPrisma } from "./generate/prisma.js";
export { printSql } from "./generate/sql.js";
export type { Io } from "./io.js";
// The TLS probes of `check`: the MCP server gives them to its own io, behind its network gate.
export { type ProbeTarget, probeKeyAgreement } from "./key-agreement.js";
export { COMMANDS, main } from "./main.js";
export { type Ctx, guarded } from "./output.js";
export { NAME_ONLY_FLAGS, SECRETISH_FLAG } from "./secrets.js";
export { type DatabaseProbeTarget, probeDatabaseKeyAgreement } from "./starttls.js";
export { STACK_INFO, STACKS, UNPUBLISHED } from "./templates.js";
export { CLI_VERSION, SCHEMA_VERSION } from "./version.js";

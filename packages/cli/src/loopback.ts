// The one local rule of the CLI (contract H20 (1), review I1 of plan q1
// Task 3). It decides whether a host is this machine: the http base of a
// command (`isLocalHost` of src/net.ts), the hop of the outbound check, and
// the transport rule of the MySQL and libSQL seams (src/transport.ts) read
// this one function. Core holds the rule and its text (ruling J2 of plan q2),
// so the hop report of core and the CLI judge a host one way. This file
// exports them again under the names of each import of the CLI.
// `@authtempo/core/operator-secret` imports no Node.js module: src/checks.ts
// runs in workerd and reads the rule through src/net.ts.
export { isLoopbackHost, LOCAL_RULE_TEXT } from "@authtempo/core/operator-secret";

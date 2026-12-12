import { testPostgresUrl } from "../support/postgres.ts";
import { authModuleTests } from "./existing-app-tests.ts";

// The guide "Add authtempo to an existing app" shows existing-app-tests.ts, and
// a reader calls authModuleTests with the URL of a test database. This runner
// calls the same function with the test Postgres of this worktree, so the
// text on the page is the text that the repo runs.
authModuleTests(testPostgresUrl());

import type { Auth } from "@authtempo/core";
import { reportKeyAgreement } from "@authtempo/core/transport-report";

/**
 * Starts the app with the key agreement report of this thread, on Node only.
 * A connection that is open at the call of `reportKeyAgreement` is not
 * reported while it stays open, and no notice comes. A pool that connects at
 * boot keeps its sockets open. So the order is:
 *
 * 1. `makeAuth` makes the storage client with no query, and the `Auth`.
 * 2. The report starts. The `auth` needs `observe.sink`, else the call throws.
 * 3. `firstQuery` opens the first connection, such as a migration or a
 *    health query.
 *
 * Call `stopReport` at shutdown.
 */
export async function bootWithReport(
  makeAuth: () => Auth,
  firstQuery: () => Promise<void>,
): Promise<{ auth: Auth; stopReport: () => void }> {
  const auth = makeAuth();
  const stopReport = reportKeyAgreement(auth);
  await firstQuery();
  return { auth, stopReport };
}

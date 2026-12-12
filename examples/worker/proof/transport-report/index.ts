// A Worker that imports the key agreement report (plan q2 Task 3, review M4).
// On Workers the call throws its runtime text: the entry is Node.js only. This
// file exists to be bundled: the bundle must hold no `node:` import.
import { reportKeyAgreement } from "@authtempo/core/transport-report";

export default {
  fetch(): Response {
    try {
      reportKeyAgreement({} as Parameters<typeof reportKeyAgreement>[0]);
      return new Response("no throw", { status: 500 });
    } catch (error) {
      return new Response(error instanceof Error ? error.message : "throw", { status: 501 });
    }
  },
};

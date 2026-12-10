/**
 * What the approve page gets (plan 14c, contract section 6). The page has
 * three steps and no script. `ask`: the action of one pending approval, with
 * the form that allows or denies it. `done`: the decision is stored. `gone`:
 * the one page of each id that the user cannot decide; it answers 404.
 * Task 6 adds the page.
 */
export type ApprovalPageInput =
  | {
      step: "ask";
      /** Path the form posts to; same origin as the page. */
      action: string;
      appName: string;
      /** The signed-in user's address. Null for a user with no address. */
      email: string | null;
      /** The client's own name, or its client id when it gave none. A claim of the client, not a fact. */
      clientName: string;
      clientId: string;
      agentName: string;
      purpose: string;
      tool: string;
      summary: string | null;
      expiresAt: Date;
      /** The hidden fields of the form. */
      fields: Record<string, string>;
    }
  | { step: "done"; appName: string; decision: "allow" | "deny" }
  | { step: "gone"; appName: string };

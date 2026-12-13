import type { MailPort } from "@authtempo/core";

/**
 * An example, not a file of init: the mail port of a deploy. Take the URL, the body,
 * and the header from the HTTP API of your own mail provider. Store the key as a secret.
 */
class MailProviderError extends Error {
  constructor(status: number) {
    super(`the mail provider answered ${status}`);
    // Core logs an unhandled error by its class name only.
    this.name = "MailProviderError";
  }
}

/**
 * The longest wait for the provider. Core sets no limit on `send`, and a request that
 * sends a mail waits for it. A provider that does not answer ends with a TimeoutError.
 */
const SEND_TIMEOUT_MS = 10_000;

export function providerMail(apiUrl: string, apiKey: string): MailPort {
  return {
    async send(message) {
      const answer = await fetch(apiUrl, {
        method: "POST",
        headers: { authorization: `Bearer ${apiKey}`, "content-type": "application/json" },
        body: JSON.stringify({
          to: message.to,
          subject: message.subject,
          text: message.text,
          ...(message.html === undefined ? {} : { html: message.html }),
        }),
        signal: AbortSignal.timeout(SEND_TIMEOUT_MS),
      });
      // A throw makes the request answer 500, so no one reads "sent" for a lost mail.
      if (!answer.ok) throw new MailProviderError(answer.status);
    },
  };
}

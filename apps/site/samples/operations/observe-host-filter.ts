import type { AuthEvent, ObserveSink } from "@authtempo/core";

/**
 * A sink that drops the `host` field of each `outbound.key_agreement` event,
 * and then gives the batch to `next`. A host name can name a customer, a
 * tenant, or a token in a subdomain. Core has no option that drops or hashes
 * the field, so the sink of the app does it. The event keeps its port and its
 * answer. Each other event passes as it is.
 */
export function withoutHosts(next: ObserveSink): ObserveSink {
  return {
    write(batch: readonly AuthEvent[]) {
      return next.write(
        batch.map((event) => {
          if (event.name !== "outbound.key_agreement") return event;
          const { host: _host, ...rest } = event;
          return rest as AuthEvent;
        }),
      );
    },
  };
}

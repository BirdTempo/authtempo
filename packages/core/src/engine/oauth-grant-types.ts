/**
 * The grant types of the token endpoint. The file imports nothing, so the
 * event table reads them with no import cycle (plan 12h Task 6).
 */

/** The grants of every provider. */
export const GRANT_TYPES: readonly string[] = ["authorization_code", "refresh_token"];
/** RFC 8628 section 3.4 (read 2026-10-20): the grant type of a device poll (plan 12e). */
export const DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code";
/** The grant type of RFC 6749 section 4.4.2 (plan 12e). */
export const CREDENTIALS_GRANT = "client_credentials";
/**
 * RFC 8693 section 2.1 (read 2026-11-27): the grant type of a token exchange.
 * Core serves it for the delegation of an agent grant (plan 14a).
 */
export const EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange";
/** RFC 8693 section 3 (read 2026-11-27): the token type of an access token. */
export const ACCESS_TOKEN_URN = "urn:ietf:params:oauth:token-type:access_token";
/** Every grant that some config serves: the `grant` list of the `oauth.token` event. */
export const ALL_GRANT_TYPES: readonly string[] = [
  ...GRANT_TYPES,
  CREDENTIALS_GRANT,
  DEVICE_GRANT,
  EXCHANGE_GRANT,
];

import type { ResolvedConfig } from "../config.js";
import { randomBase64Url } from "../primitives/crypto.js";
import { formAction, pageHeaders } from "./csp.js";
import { defaultSignInPage } from "./sign-in-page.js";

/**
 * The sign-in page with its script nonce and policy (plan 5a; one copy for
 * the handoff and the OAuth login step since plan 9g). Every method lands
 * on `continuePath`. `handoff.signInPage` replaces the page for both.
 */
export function signInPageResponse(config: ResolvedConfig, continuePath: string): Response {
  const methods = {
    // False with `magicLink: false` (plan 16a): the page has no link form and no link script.
    magicLink: config.magicLink.enabled,
    google: config.social.providers.some((p) => p.name === "google"),
    apple: config.social.providers.some((p) => p.name === "apple"),
    passkey: config.passkey !== null,
    password: config.password !== null,
    // Plan 9c: GitHub, LinkedIn, and each list entry, with the label the config gives.
    providers: config.social.providers
      .filter((p) => p.name !== "google" && p.name !== "apple")
      .map((p) => ({ name: p.name, label: p.label })),
    // Plan 12d Task 4: the form "Sign in with SSO" while `sso` is on.
    sso: config.sso !== null,
  };
  const nonce = randomBase64Url(16);
  const page = config.captcha?.page ?? null;
  const render = config.handoff?.signInPage ?? defaultSignInPage;
  const html = render({
    basePath: config.basePath,
    continuePath,
    methods,
    nonce,
    appName: config.appName,
    captcha: page
      ? {
          scriptSrc: page.scriptSrc,
          widgetHtml: page.widgetHtml,
          responseField: page.responseField,
        }
      : null,
  });
  // The widget's origins (plan 12b): its script and its frame. With no captcha the policy is as before.
  const sources = page?.cspSources ?? [];
  const extra = sources.length > 0 ? ` ${sources.join(" ")}` : "";
  const frame = sources.length > 0 ? ` frame-src ${sources.join(" ")};` : "";
  const policy = `default-src 'none'; script-src 'nonce-${nonce}'${extra};${frame} style-src 'unsafe-inline'; connect-src 'self'; form-action ${formAction(config)}; base-uri 'none'; frame-ancestors 'none'`;
  return new Response(html, { status: 200, headers: pageHeaders(config, policy) });
}

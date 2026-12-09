import type { ResolvedConfig } from "../config.js";
import { BUILT_IN_SCOPES } from "../engine/oauth-result.js";
import type { RouteFeature, RouteKey } from "../http/route-list.js";
import { VERSION } from "../version.js";

/**
 * The input of the OpenAPI document (plan 11g, spec 25 item 5): six keys and
 * the optional `routes`, and no secret. A test fails when a known secret of a
 * config reaches it.
 */
export interface OpenApiOptions {
  /** The origin of the deployment. With none, the document has a server variable. */
  serverUrl?: string;
  basePath: string;
  cookieName: string;
  features: ReadonlySet<RouteFeature>;
  /**
   * The keys of the routes that the deployment mounts (final review 5 of plan 14b, M2). With
   * it, the document lists only these operations: a sub-key can turn off one route of a feature
   * that is on, such as `GET /oauth/grants/receipts` with `agents.receipts: false`, and the
   * document then listed an operation that answers 404. With none, the document lists each
   * route of each feature of `features`, as the reference document of the site does.
   */
  routes?: ReadonlySet<RouteKey>;
  /** The scope names and their consent texts, the built-in scopes first. */
  scopes: ReadonlyMap<string, string>;
  version: string;
}

/**
 * The five keys of a deployment that the document reads, and nothing else of
 * the config. This module imports no route module, so the opt-in route can
 * import it with no import cycle.
 */
export function deploymentOptions(config: ResolvedConfig): Omit<OpenApiOptions, "features"> {
  return {
    serverUrl: config.baseURL,
    basePath: config.basePath,
    cookieName: config.cookieName,
    scopes: config.oauth?.scopes ?? BUILT_IN_SCOPES,
    version: VERSION,
  };
}

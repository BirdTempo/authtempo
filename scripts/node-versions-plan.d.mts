// The types of node-versions-plan.mjs for node-versions.test.ts.

/** The counts that a run on Node `from` and newer must reach. */
export interface RequiredChecks {
  from: string;
  packages: number;
  entries: number;
  checks: number;
}

export interface PlanManifest {
  name: string;
  engines?: { node?: string } | undefined;
  exports?: object | undefined;
}

export declare const ML_DSA_FLOOR: string;
export declare const REQUIRED_CHECKS: readonly RequiredChecks[];
export declare function compareVersions(a: string, b: string): number;
export declare function floorOf(range: string | undefined): string;
export declare function planOf(
  version: string,
  manifests: readonly PlanManifest[],
): {
  promised: string[];
  notPromised: string[];
  entries: string[];
  required: RequiredChecks | undefined;
};
export declare function verdictOf(
  run: {
    version: string;
    packages: number;
    entries: number;
    checks: number;
    failures: readonly string[];
  },
  required: RequiredChecks | undefined,
): { code: number; line: string; failures: string[] };

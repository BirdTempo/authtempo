/**
 * The type of the import "#count-manifest" (package.json "imports"). The build
 * writes dist/count-manifest.json; wrangler and the pool tests bundle it from
 * there. TypeScript reads this file through the "types" condition, so the
 * typecheck needs no build. check-count-manifest holds the file to dist.
 */
declare const COUNTED_PATHS: readonly string[];
export default COUNTED_PATHS;

// require() of each export of core from CommonJS (plan q2 Task 3, ruling J23).
// Node loads an ES module through require() when its graph has no top-level
// await (require(esm), on by default from Node 22.12.0 and 20.19.0). The
// package resolves its own name, so the exports map decides, as in an app. It
// prints one JSON line: each entry with "ok" or the error code. It reads the build.
const { exports: entries } = require("../../package.json");

const out = {};
for (const entry of Object.keys(entries)) {
  const specifier = entry === "." ? "@authtempo/core" : `@authtempo/core/${entry.slice(2)}`;
  try {
    require(specifier);
    out[entry] = "ok";
  } catch (error) {
    out[entry] = error.code ?? String(error.message).slice(0, 80);
  }
}
console.log(JSON.stringify(out));

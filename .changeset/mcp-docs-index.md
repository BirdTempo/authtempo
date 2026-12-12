---
"@authtempo/mcp": patch
---

The published package now holds the docs index, `dist/agent/index.json`, and the skill pack, `dist/agent/skills.json`. So the local server that `authtempo mcp --<editor>` adds starts from npm. Before, the server stopped at its start with "the docs index ... is missing".

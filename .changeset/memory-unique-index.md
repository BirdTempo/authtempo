---
"@authtempo/core": patch
---

The memory storage adapter keeps an index of each unique key. So `create`, `createMany`, and `update` check a row in a time that does not grow with the table. Before, each new row was checked against each stored row, and a seed of n rows took time in step with n squared. The behaviour does not change: the same rows clash, with the same error and the same key in it.

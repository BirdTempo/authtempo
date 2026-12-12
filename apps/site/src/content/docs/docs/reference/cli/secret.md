---
title: authtempo secret
description: Make a new app secret or operator secret from 32 random bytes. Print it once, write it to a new private file, or write it into an env file.
type: reference
sources:
  - packages/cli/src/commands/secret.ts
  - packages/cli/src/help/secret.ts
sidebar:
  order: 8
---

**For:** an operator who adds an app secret version or makes an operator secret, and a developer who fills `AUTH_SECRET` of a new app.

**What it does:** this page lists the flags of `authtempo secret`, its JSON document, the rules of the generator, and the rules of `--write-env`.

## Before you start

- For an app secret: know the two-phase change of a version. [Secrets](/docs/operations/secrets/) gives the steps.
- For an operator secret: the operator routes read the entries of `operator.secrets` from the config. [Configuration](/docs/reference/config/) lists the key.

## The command

The `@authtempo` packages are on npm. Add the CLI to your app with `pnpm add -D @authtempo/cli`, and run each command as `pnpm exec authtempo …`.

```sh
authtempo secret --version 2
authtempo secret --version 2 --out secret-v2.txt
authtempo secret --operator
authtempo secret --write-env .dev.vars
```

| Flag | What it does |
| --- | --- |
| `--version <n>` | The version of the app secret, from 1 to 999999. The value does not change with it. The command then prints the next step of the change. |
| `--out <path>` | Writes the value to a new file with mode 0600, and prints no value. The command refuses a path that exists. It needs `--version` or `--operator`. |
| `--operator` | Makes an operator secret, and prints its SHA-256 as `secretHash: <hex>` for the `secretHash` of an entry of `operator.secrets`. Do not give it with `--version`. |
| `--write-env <path>` | Writes the value into the `AUTH_SECRET` line of an env file with mode 0600, and prints no value. [The env file](#the-env-file) gives the rules. Do not give it with `--out`, `--version`, or `--operator`. |
| `--json` | Prints the document of [The JSON](#the-json). `exit`: the exit code of the run. `stopped`: the reason of a stop or a usage error, or null. |
| `-h`, `--help` | Prints the complete help. The command ignores every other argument. |

| Exit code | What it means |
| --- | --- |
| 0 | The command printed or wrote the value. |
| 2 | A usage error, a path that exists, or a stop: an env file that the command refuses, or the random source gave three weak values. |

Without `--out` or `--write-env`, the value is the one stdout line, and the hints go to stderr. With either flag, no line holds the value: the file holds it, and stderr names the file.

## The JSON

| Key | What it holds |
| --- | --- |
| `kind` | `app` or `operator`. |
| `value` | The secret, or null with `--out` or `--write-env`: the file holds it. |
| `version` | The number of `--version`, or null. |
| `bytes` | The bytes of the random draw: 32. |
| `estimateBits` | The estimate of core for the value, rounded down. A value under 120 is drawn again. |
| `out` | The absolute path of the file of `--out` or `--write-env`, or null. |
| `secretHash` | The SHA-256 of the value as 64 hex characters, with `--operator` only; else null. |
| `exit` | The exit code of the run. |
| `stopped` | The reason of a stop or a usage error, or null. |

The document of a stop or a usage error holds `kind: "app"`, each other key empty, `exit: 2`, and the reason in `stopped`. [The output](/docs/reference/cli/#the-output) gives the rule for every command.

## Secrets

- The value comes from the Web Crypto source of the runtime: 32 bytes as 43 characters of base64url. A draw that core would warn on is drawn again, and three weak draws stop the command.
- The value goes out once: as the one stdout line, or into one new file with mode 0600. Never both, and never on stderr. After that write, the scrub of the CLI hides the value from every later line.
- The command uses no clipboard and writes no log. It keeps no copy: a lost value is a new value.
- With `--out`, the command replaces no file and follows no link. A path that exists stops it with no byte changed, because a replaced app secret locks out each second-factor user.

## The env file

`--write-env` is the secret step that [authtempo init](/docs/reference/cli/init/) prints. The name is not `--env-file`, because Node reads that flag itself and stops on a missing file.

The command writes only when git proves that the file is safe. A git work tree must hold the folder, git must not track the file, and git must ignore the file and its temp file. An outer repository can take the files of a nested one. So each work tree around that one must also not track the file, and `git status` there must list neither file. With no git or no work tree, use `--out` and copy the value by hand.

The command asks git with one path: the real path of the folder, with each name as the disk holds it. The temp file is on the disk while git answers. A bare repository above the folder, a mount point, or a `.git` file with a missing `gitdir` does not stop the check of the repositories above it. The command takes no index lock, so it runs while another git command runs.

A tracked path that a disk which ignores case or Unicode form reads as the file stops the command, also when only a folder name differs. After the write, the command runs `git status` in each repository again, and a new change puts the file back as it was and stops the command.

Each git call runs with no `GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, or ceiling key of your env, and with `core.fsmonitor=false`. It also runs with no `GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_*`, `GIT_CONFIG_VALUE_*`, `GIT_CONFIG_PARAMETERS`, or `GIT_CONFIG_NOSYSTEM`. It keeps `GIT_CONFIG_GLOBAL` and `GIT_CONFIG_SYSTEM`, because they name the config files that your own `git add` reads. The ignore rules can come from `.gitignore`, `.git/info/exclude`, or the global excludes file of your git config.

- The command fills an `AUTH_SECRET` line with no value: `AUTH_SECRET=`, `AUTH_SECRET=""`, `export AUTH_SECRET=`, `AUTH_SECRET:`, or `AUTH_SECRET :`.
- It writes the line as `AUTH_SECRET=<value>`, with the indent and the `export` word of the old line. Node 24 and 26 read no colon form, but dotenv, Node, and Bun each read this form.
- It keeps each other line. A file with no such line gets a new last line. A missing file becomes a new file with the one line.
- It writes the new text into `<file>.authtempo-tmp` first, with mode 0600, and renames it over the file. The file then has mode 0600.
- The temp file is also the lock. A second run at the same time stops, and so does a run after a killed run, until you remove the temp file.

Each check runs before the draw. A refusal draws no value, changes no byte of the file, removes the temp file, and exits 2.

| Refusal | What the command says |
| --- | --- |
| No git work tree holds the folder | `no git work tree holds <dir>, so git cannot prove that it ignores <name>` |
| git cannot answer, such as for a repository of another owner | `git could not answer for <dir>: <the first line of git>` |
| git is not installed | `git is not installed, so the command cannot prove that git ignores <name>` |
| git tracks the file | `git tracks <file>, so a commit takes the secret` |
| git does not ignore the file | `git does not ignore <file>, so a commit could take the secret` |
| git does not ignore the temp file | `git does not ignore <file>.authtempo-tmp, the file that the command writes first` |
| The temp file exists | `<file>.authtempo-tmp exists: another run writes <file> now, or a run stopped before its end` |
| A work tree around it tracks the file, or would add it or its temp file | `git of <outer> tracks <file>`, or `git of <outer> would add <file>` |
| A work tree around it ignores a new file and its temp file in two ways | `git of <outer> ignores <file> and its temp file <file>.authtempo-tmp in two ways` |
| The name has another case or Unicode form than on the disk | `<file> is <name on the disk> on the disk` |
| git tracks a path that equals the path under case folding or Unicode form | `git tracks <path>, and a disk that ignores case or Unicode form reads it as <file>: run git rm --cached <path>, then run the command again` |
| The folder is in a submodule that is not checked out | `<dir> is in the submodule <name> of <top>, which is not checked out` |
| git status cannot run before the write | `git status could not run in <top>: <the first line of git>. Nothing was written` |
| git status sees a new change after the write; the file is back as it was | `git sees a change after the write: <entry>. The command put <file> back as it was` |
| A link, a missing folder, or a name that ends in `.example` | `is a link`, `the folder <dir> does not exist`, or a usage error |
| A file that starts with a byte order mark | `<file> starts with a byte order mark, and Node does not read its first line` |
| A line with a value, also `AUTH_SECRET: <value>` or `AUTH_SECRET : <value>` | `<file> gives AUTH_SECRET a value: the command replaces no secret` |
| A comment on the empty line | `<file> has a comment on the AUTH_SECRET line` |
| A quoted value over more than one line | `<file> has a quoted value over more than one line at line <n>` |
| Two `AUTH_SECRET` lines | `<file> has 2 AUTH_SECRET lines: keep one` |

## Next

- [Secrets](/docs/operations/secrets/)
- [authtempo secret status](/docs/reference/cli/secret-status/)
- [authtempo secret rewrap](/docs/reference/cli/secret-rewrap/)

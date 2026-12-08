---
layout: ../../layouts/DocsLayout.astro
title: update
description: Select the discovered licences and write a policy to your Gleam configuration.
---

Use `update` to create or change a policy. It reads the licence metadata of
the locked dependencies, and writes your choices to `[tools.licence_audit]`
in the selected TOML file. Without edit flags, it opens an interactive
picker with the current `allow` and `deny` entries preselected.

```sh
licence_audit update
```

## Non-interactive edits

Use `--allow` or `--deny` to change the policy from a script or a CI job.
These flags do not open the picker, so they do not need a terminal.

```sh
licence_audit update --allow=MIT,Apache-2.0 --deny=GPL-3.0-only
```

A flag replaces its list, and `update` keeps the list that you do not give.
Use an empty value to clear a list:

```sh
# Replace allow and keep deny.
licence_audit update --allow=MIT,ISC
# Clear deny and keep allow.
licence_audit update --deny=
```

Each comma-separated entry must be a valid SPDX expression. The command
removes spaces around entries. A value that contains only whitespace, or an
empty entry in a non-empty list, such as `--allow=MIT,,ISC`, exits `2`
without a write. If the existing configuration is invalid, `update` exits
`2` before discovery. The edit flags do not repair it.

The output shows the discovered licences, the licences that are in neither
list, and the proposed `allow` and `deny` arrays. Licences in neither list do
not stop the write, and the command still exits `0`. Use
[`check`](/docs/check) to enforce the policy.

## Preview without writing

Use `--dry-run` to discover licences and show the proposed edit, without a
change to the policy file. It does not need a terminal.

```sh
# Preview the current lists.
licence_audit update --dry-run
# Preview a new allow list and an empty deny list.
licence_audit update --dry-run --allow=MIT,Apache-2.0 --deny=
```

A dry run uses the same validation and list rules. It also validates the
TOML edit and checks for policy changes by other processes. It does not
create a temporary file or replace the target. The preview shows the two
policy arrays, but not unrelated settings or exceptions. Discovery can use
the metadata cache: add `--no-cache` to skip it.

## Update process

`update` writes to the [write target](/docs/configuration#update-write-target):
the file from `--config`, or the `gleam.toml` beside the manifest.

1. Without edit flags or `--dry-run`, `update` checks that stdin and stdout
   are interactive terminals. If they are not, it writes one error to stderr
   and exits `2`. It does this before it reads the configuration or the
   manifest, opens the cache, or makes network requests.
2. It validates the TOML, the policy, and the exceptions of the target.
3. It resolves the dependency tree and reads the licence declarations from
   the [locked Hex archives](/docs#licence-data). If the metadata is not
   available or not valid, it exits `2` before the picker or the write.
4. It applies the edit flags. In interactive mode, it shows the licences,
   with the current `allow` and `deny` entries preselected. If both lists
   match an entry, `deny` takes precedence. Equivalent SPDX spellings share
   one choice. Custom references with different case stay separate. If you
   cancel the picker, `update` exits `130`.
5. It reads and validates the target again. If the `allow` or `deny` list
   changed during discovery or selection, it exits `2` with a conflict
   message, and keeps the newer file. Run `update` again to review the
   rules.
6. It writes the result to the target, or prints the dry-run preview. It
   keeps comments, formatting, and unrelated settings.

If you accept the selection without changes, `update` keeps the original
lists, including overlaps, so no verdict changes. To start a new selection,
clear or change the preselected entries.

A successful write exits `0`. Metadata discovery, configuration, TOML edit,
and file read or write failures exit `2`.

### Invalid licence labels

If a label is not a valid SPDX expression, `update` shows the raw text and
an explanation, above the picker or in the non-interactive output. It does
not offer the label as an `allow` or `deny` entry, also with the
bulk-selection keys. The command does not convert informal labels, such as
`Apache 2.0`, into SPDX identifiers. To accept a reviewed label, add an
[`invalid-licence-expression` exception](/docs/check#invalid-upstream-licence-labels)
for the exact package, version, and raw text. Valid expressions with CRLF
whitespace between tokens stay selectable.

### Exceptions

`update` keeps [scoped policy exceptions](/docs/check#scoped-policy-exceptions)
and their comments. It does not create, renew, or remove them. Malformed
exceptions cause exit code `2` before the picker or the write. To find stale
entries, read the exception summary of a report, and then remove the entries
from the configuration.

### Empty allow list

`update` saves an empty `allow` list, for example for a deny-only policy.
It then warns that you must add `allow` rules before you run `check` or
`check --checks=all`, because licence checks need a non-empty `allow` list.
`check --checks=vulns` and reports work without one. `--quiet` hides the
warning together with the other progress output.

## File safety

`update` writes a complete temporary file in the configuration directory,
and then replaces the original file in one atomic operation. It keeps the
file permissions and owner. If the write fails, the original file does not
change. If the process is stopped by force, a `*.licence-audit-*.tmp` file
can stay beside the original file.

On macOS, `update` cannot copy access control lists (ACLs). If the target
has an ACL, or if the ACL check fails, `update` exits `2` and does not
replace the file.

On Windows, `update` replaces the file atomically through Windows
PowerShell. The temporary file gets the owner, group, and access rules of
the existing file before the command writes content to it. A new policy
file gives access only to the current user.

The escript needs Erlang/OTP 28 or later for all commands. See
[install](/docs#install).

## Flags

<!-- cli-reference -->
Review discovered licences and update [tools.licence_audit]. Use --allow or --deny for non-interactive edits, or --dry-run to preview without writing. With none of these flags, use the interactive picker.

**Usage:**

```
licence_audit update [--flags]
```

**Flags:**

| Name | Type | Default | Description |
|------|------|---------|-------------|
| `--allow=<SPDX,...>` | `SPDX,...` |  | Replace the allow list with comma-separated SPDX expressions; an empty value clears it, omission preserves it |
| `--cache-dir=<DIR>` | `DIR` |  | Use DIR as the application cache root for all cache families |
| `--color=<auto\|always\|never>` | `auto\|always\|never` | `auto` | Colour mode (default auto; alias: --colour) |
| `--config=<PATH>` | `PATH` |  | Read configuration from PATH |
| `--deny=<SPDX,...>` | `SPDX,...` |  | Replace the deny list with comma-separated SPDX expressions; an empty value clears it, omission preserves it |
| `--dry-run` | `BOOL` | `false` | Print discovered licences and the proposed policy edit without writing; no terminal required |
| `--manifest=<PATH>` | `PATH` |  | Read manifest from PATH |
| `--no-cache` | `BOOL` | `false` | Bypass the on-disk caches |
| `--quiet` | `BOOL` | `false` | Suppress progress output (alias: -q) |
| `--verbose` | `BOOL` | `false` | Show detailed progress output (alias: -v) |
<!-- cli-referencestop -->

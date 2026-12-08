---
layout: ../../layouts/DocsLayout.astro
title: Upgrading to 1.0
description: Update scripts, CI jobs, and configuration written for licence_audit 0.x.
---

Version 1.0 removes some flags and changes some exit codes. This page tells
you what to change. Each removed flag is a usage error (exit `2`), also in
its `=true` and `=false` forms. Its error message names the replacement.

## Removed flags

| Removed | Use instead |
|---|---|
| `--allow`, `--deny` on reports and `check` | A policy in a TOML file. See [policy flags](#policy-flags). |
| `--prod-only` | `--scope=prod` |
| `--prod-only=false` | `--scope=all` (the default) |
| `notices --include-dev` | `notices --scope=all` |
| `notices --include-dev=false` | `notices --scope=prod` (the default) |
| `check --vulns` | `check --checks=all` |
| `--cache-path=.hex-cache/hex-v2` | `--cache-dir=.hex-cache` |
| `update --ignore-config` | No replacement. See [`update`](#update). |

`sbom` and `update` do not accept `--scope`. See
[dependency scope](/docs/configuration#dependency-scope).

### Policy flags

Reports and `check` do not accept `--allow` or `--deny`, also with empty
values. You cannot add rules to the configured policy for one run. Move the
entries into `[tools.licence_audit]` in a TOML file, and then select that
file:

```toml
[tools.licence_audit]
allow = ["MIT", "Apache-2.0"]
deny = ["GPL-3.0-only"]
```

```sh
licence_audit check --config=policies/release.toml
licence_audit report --config=policies/release.toml
```

Put the complete policy in the file. Its lists replace the lists in the
default file. Keep the file in version control so that people can review
it. To change the lists, edit the file or use
[`update --allow` and `update --deny`](/docs/update#non-interactive-edits).

### Vulnerability gate

Replace `check --vulns` with `check --checks=all` to keep the combined
licence and vulnerability gate. Use `check --checks=vulns` for a gate on
vulnerabilities only. The `vulns` command still reports without a gate, and
`sbom --vulns` still adds advisories to the SBOM.

### `update`

`update` does not accept `--ignore-config`. To start a new selection, clear
the preselected entries in the picker, or use `--allow=` and `--deny=` to
clear both lists without a terminal. To add a policy to a file that has no
policy section, use `update --config=PATH`. Read-only commands still accept
`--ignore-config`.

## Allow list required

Licence checks (`check` and `check --checks=all`) need a non-empty `allow`
list. A deny-only policy exits `2` and asks you to add `allow`.
`check --checks=vulns` does not need a licence policy.

## Exit codes

Exit `1` now means only that an enforced check failed. Exit `2` means an
error. These cases changed:

| Case | Before 1.0 | 1.0 |
|---|---|---|
| Unknown flags or commands, invalid flag values, conflicting flags, positional arguments | `1` | `2` |
| The `update` picker without a terminal | `1` | `2` |
| Licence report with unavailable or invalid required metadata | `0` | `2` |
| `update` TOML edit or file write failure | `1` | `2` |

Cancelling `update` still exits `130`.

## Conflicting flags

These pairs now cause a usage error. Remove one flag of each pair:

- `--config` with `--ignore-config`: to read the file, remove
  `--ignore-config`. To ignore the configuration, remove `--config`.
- `--cache-dir` with `--no-cache`: to use the cache root, remove
  `--no-cache`. To skip the cache, remove `--cache-dir`.

`--ignore-config=false` and `--no-cache=false` do not cause a conflict.

## Cache

Replace `--cache-path=.hex-cache/hex-v2` with `--cache-dir=.hex-cache`.
`--cache-dir` selects the root for all cache families. Compatible entries in
the versioned directories stay usable. Pinned SPDX entries in `notices-v3/`
are copied into `spdx-v1/` when the CLI uses them. Other old layouts are
cache misses. You do not have to repair or delete them.

The CLI does not read or change old `.dets` or `.sqlite3` cache files. You
can delete them.

## Offline SBOMs

`sbom --offline` now blocks all network access. Before 1.0, it skipped
optional metadata. Before an offline run, run the same command online with
the same `--cache-dir` to fill the cache. With `--offline`, `--licence-text`
uses cached pinned text, and missing text exits `2`. A reproducible offline
run fails when required locked metadata is missing.

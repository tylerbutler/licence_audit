---
layout: ../../layouts/DocsLayout.astro
title: Licence reports
description: Inspect locked licences and preview policy findings without enforcing them.
---

Run a licence report for the locked dependencies of your Gleam project:

```sh
licence_audit
licence_audit report
licence_audit report --manifest=apps/server/manifest.toml
```

The bare command and `report` give the same report and accept the same
options. There is no `audit` alias. The report shows the dependency tree,
licence declarations, policy findings, scoped exceptions, and skipped
non-Hex sources. It reads the licences from the
[locked Hex archives](/docs#licence-data).

A completed report returns `0`, also when it finds policy violations. It
returns `2` if a manifest or configuration file is missing or invalid, or if
required metadata is unavailable. Use [`check`](/docs/check) to enforce a
policy.

You can run a report without a policy. To read the policy from another file,
use `--config`. To ignore the policy, use `--ignore-config`. See
[configuration](/docs/configuration#explicit-configuration-files). Reports
include all dependencies by default. To include only production
dependencies, use `--scope=prod`. See
[dependency scope](/docs/configuration#dependency-scope).

## Totals

The totals line follows the dependency tree:

```text
34 packages: 30 allowed, 0 denied, 4 unknown, 0 excepted, 0 skipped
```

The totals count each locked package name one time in the selected scope.
Licence declarations, findings, and paths do not add to the package count.
The categories add up to the total:

| Category | Meaning |
|---|---|
| `allowed` | The package passes the licence policy without an exception. |
| `denied` | The package has an unaccepted deny finding. |
| `unknown` | The package has another unaccepted finding, its metadata is unavailable, or there is no policy. |
| `excepted` | Active exceptions accept all the findings that stop the package from passing. |
| `skipped` | The package is not from Hex, so the command does not audit it. |

An unaccepted deny finding takes priority over other findings. A package with
an accepted deny finding and another unaccepted finding counts as `unknown`,
not `excepted`. Without a licence policy, all Hex packages count as
`unknown`. Packages with failed metadata requests also count as `unknown`,
and the command exits `2`. The `Skipped non-Hex packages` line lists the
names of the skipped packages.

## JSON output

Use `licence_audit report --format=json` to get one
[schema-1 JSON document](/docs/json-reports) on stdout. It includes all rows
in the selected scope, counts, exception decisions, and dependency paths.
The bare command does not accept `--format`.

## CLI reference

<!-- cli-reference -->
Report Hex package licences without enforcing policy findings. Operational failures exit 2. Use `check` to enforce a licence policy.

**Usage:**

```
licence_audit report [--flags]
```

**Flags:**

| Name | Type | Default | Description |
|------|------|---------|-------------|
| `--cache-dir=<DIR>` | `DIR` |  | Use DIR as the application cache root for all cache families |
| `--color=<auto\|always\|never>` | `auto\|always\|never` | `auto` | Colour mode (default auto; alias: --colour) |
| `--config=<PATH>` | `PATH` |  | Read configuration from PATH |
| `--format=<text\|json>` | `text\|json` | `text` | Output format (default text) |
| `--ignore-config` | `BOOL` | `false` | Ignore configuration files |
| `--manifest=<PATH>` | `PATH` |  | Read manifest from PATH |
| `--no-cache` | `BOOL` | `false` | Bypass the on-disk caches |
| `--quiet` | `BOOL` | `false` | Suppress progress output (alias: -q) |
| `--scope=<prod\|all>` | `prod\|all` | `all` | Dependencies to include: production only, or all (default all) |
| `--verbose` | `BOOL` | `false` | Show detailed progress output (alias: -v) |
<!-- cli-referencestop -->

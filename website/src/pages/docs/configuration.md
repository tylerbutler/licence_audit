---
layout: ../../layouts/DocsLayout.astro
title: Configuration
description: Select the project, the configuration file, and the dependency scope.
---

## Discovery

The directory that contains the manifest is the project root. Without
`--manifest`, `licence_audit` reads `manifest.toml` in the current directory.
`--manifest=PATH` reads that file, and `--manifest=DIR` reads
`DIR/manifest.toml`. Relative paths start from the current directory.

The default configuration file is `gleam.toml` in the project root.
`licence_audit` does not search parent directories for the manifest or the
configuration file.

```sh
# Read apps/server/manifest.toml and apps/server/gleam.toml
licence_audit check --manifest=apps/server/manifest.toml
# Equivalent directory form
licence_audit check --manifest=apps/server
```

If the manifest is missing, the error names the directory. Run
`gleam deps download` in the project root to create the manifest, or select
another manifest with `--manifest`.

All commands use the same project root, but they read different settings:

| Command | Configuration use |
|---|---|
| Bare invocation or `report` | Read `[tools.licence_audit]` for a policy preview. |
| `check` | Read `[tools.licence_audit]` and enforce the policy. |
| `update` | Read the policy, then select, replace, or preview its lists. |
| `vulns` | Read the exceptions for the advisory report. Do not enforce licence rules. |
| `notices` | Read the `[tools.licence_audit.notices]` dependency filters. Do not enforce licence rules. |
| `sbom` | Read project metadata for the root component. Do not read the licence policy. |

## Missing and invalid configuration

If there is no configuration file or no `[tools.licence_audit]` section,
reports run without a policy. Licence checks (`check` and
`check --checks=all`) need a non-empty `allow` list, and exit `2` without
one. Vulnerability-only checks and `vulns` do not need a licence policy.
`update` can create the policy section.

Invalid configuration always causes exit code `2`. If an `allow` or `deny`
entry is not a valid SPDX expression, the error names the field and shows
the entry as parsed, including whitespace. To accept an invalid label from a
dependency, see
[invalid upstream licence labels](/docs/check#invalid-upstream-licence-labels).

## Explicit configuration files

Use `--config` to read a different file instead of the default `gleam.toml`:

```sh
licence_audit check --manifest=apps/server/manifest.toml --config=policies/server.toml
```

```toml
[tools.licence_audit]
allow = ["MIT", "Apache-2.0"]
deny = ["GPL-3.0-only"]
```

The rules for an explicit file depend on the command:

- **Reports and licence checks:** the file must contain
  `[tools.licence_audit]`. If it does not, the command exits `2`, and the
  error names the file and the missing section. An empty section is valid,
  but a licence check also needs a non-empty `allow` list.
- **`vulns` and `check --checks=vulns`:** a valid TOML file without the
  section gives the default vulnerability settings and no exceptions.
- **`notices`:** reads only `[tools.licence_audit.notices]`. Without that
  table, no filters apply.
- **`update`:** can add the section to the file, or create the file. See
  [update write target](#update-write-target).
- **`sbom`:** does not accept `--config`.

A missing or malformed explicit file always causes exit code `2`. Each
command validates all the `[tools.licence_audit]` settings that the file
contains, also the settings that it does not use.

The selected file replaces the default file. Its rules do not add to the
rules in `gleam.toml`. The project root does not change: dependency scope and
project metadata still come from the `gleam.toml` beside the manifest.

To change the `allow` and `deny` lists, edit the file or use
[`update`](/docs/update). See [define a policy](/docs/check#define-a-policy)
for how the lists work.

## Ignore configuration

On read-only commands, `--ignore-config` skips the tool settings, including
exceptions and notices filters. It does not skip project metadata or the
[dependency scope](#dependency-scope) checks.

```sh
licence_audit --ignore-config
```

This gives a licence report without policy findings. A licence check with
`--ignore-config` exits `2`, because it has no policy to enforce. A
vulnerability-only check works and uses only the values from the CLI flags.

You cannot use `--ignore-config` with `--config`: the command exits `2`.
`--ignore-config=false` is permitted with `--config`.

## Dependency scope

`--scope=prod` selects the production dependencies. These are the packages
that you can reach from `[dependencies]` in the `gleam.toml` beside the
manifest, including shared transitive packages. `--scope=all` adds the
development dependencies. A package that you can reach from both sets is a
production dependency.

| Command | Default scope |
|---|---|
| Bare invocation, `report`, `check`, `vulns` | `all` |
| `notices` | `prod` |
| `sbom`, `update` | No `--scope` flag. `sbom` includes all locked dependencies and records the scope of each one. |

Use `--scope=prod` when a check must ignore findings in tooling-only
packages:

```sh
licence_audit check --checks=all --scope=prod
```

These rules apply to the `gleam.toml` beside the manifest:

- A valid file without a `[dependencies]` table, or with an empty table, has
  no production dependencies. With `--scope=prod`, there is nothing to audit.
- If the file is missing, all direct dependencies in the lockfile are
  production dependencies.
- If the file cannot be read, is not valid TOML, or has a `dependencies`
  value that is not a table, the command exits `2`. This also occurs with
  `--ignore-config`.

## Update write target

`update` writes to the file selected by `--config`, or to the `gleam.toml`
beside the manifest. It adds a missing policy section to either file. It
creates a missing file if the parent directory exists.

Before it gets metadata or opens the picker, `update` validates the target
path, and the TOML, the policy, and the exceptions in the target. If they
are not valid, for example if a part of the path is a file and not a
directory, it exits `2` and does not change the file. It keeps unrelated settings,
comments, exceptions, and file permissions. See [update](/docs/update) for
the full process.

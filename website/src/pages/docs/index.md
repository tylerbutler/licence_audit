---
layout: ../../layouts/DocsLayout.astro
title: Quick start
description: Install licence_audit, inspect your locked dependencies, create a policy, and enforce it.
---

`licence_audit` is a small CLI that checks the locked dependencies of a Gleam
project. It reads `manifest.toml`, downloads each locked Hex archive, verifies
its checksum, and reads its declared licences. From that scan, it can:

- report and enforce a licence policy,
- create CycloneDX or SPDX SBOMs and a third-party notices file,
- find known vulnerabilities through OSV.dev.

This page takes you from installation to a CI gate. The command pages give
the full details of each step.

## Install

Download the archive for your platform from the [releases][releases] page.
Extract it and put `licence_audit` on your `PATH`. The executable includes
the Erlang runtime, so you do not have to install Erlang/OTP.

With [mise][mise], install from the `github:` backend:

```sh
mise use -g github:tylerbutler/licence_audit@latest
```

mise selects the archive for your operating system and architecture. To pin
a version, replace `latest` with a release tag (`vX.Y.Z`) from the
[latest published release][latest-release].

The release also includes an escript for systems that already have Erlang.
**The escript needs Erlang/OTP 28 or later.** On OTP 27, the VM can fail to
load it with `corrupt atom table` and exit `127` before any command runs.
This failure is outside the [exit-code contract](/docs/usage#exit-codes).
For CI, use the self-contained executable. To build from source, refer to
[DEV.md][dev].

## Standard workflow

The workflow has three steps. First, look at your dependencies. Next, decide
which licences you accept. Then let CI enforce your decision.

```sh
# 1. Create manifest.toml and report the dependency tree
gleam deps download
licence_audit report

# 2. Select the licences to allow or deny
licence_audit update

# 3. Return a failure if the policy has a violation
licence_audit check
```

`report` shows policy findings but does not enforce them, so you can run it
at any time. It returns `0` when the scan completes, and `2` when it cannot
get valid metadata for a package. `check` runs the same scan and also returns
`1` when it finds a policy violation. A bare `licence_audit` runs the same
report as `licence_audit report`.

By default, `report`, `check`, and `vulns` include all locked dependencies,
and `notices` includes only production dependencies. Use `--scope=prod` or
`--scope=all` to change this:

```sh
licence_audit check --scope=prod
```

See [dependency scope](/docs/configuration#dependency-scope) for the rules,
and [configuration discovery](/docs/configuration#discovery) to audit a
project in another directory.

## Run in GitHub Actions

Use mise to install the same self-contained executable in CI. The
`setup-gleam` action installs Gleam and downloads the dependencies, so
`manifest.toml` exists before the audit runs.

Replace `vX.Y.Z` with the tag of the [latest published release][latest-release].
Keep an exact tag in CI, and change it after you test a newer release. The
mise [GitHub backend](https://mise.jdx.dev/dev-tools/backends/github.html#verification)
checks release digests or published checksums. It also verifies GitHub
artifact attestations when a release has them.

```yaml
name: licence audit

on:
  pull_request:
  push:
    branches: [main]

jobs:
  licence-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
      - uses: tylerbutler/actions/setup-gleam@v1
      - uses: jdx/mise-action@v3
        with:
          install: false
      - run: mise exec github:tylerbutler/licence_audit@vX.Y.Z -- licence_audit check
        env:
          MISE_GITHUB_TOKEN: ${{ github.token }}
```

## Commands

| Command | What it does |
|---|---|
| [`check`](/docs/check) | Report metadata and enforce the licence policy. Returns `1` for violations. |
| [`notices`](/docs/notices) | Create a third-party licence notices file for a release. Does not evaluate policy. |
| [`report`](/docs/report) | Report licences and policy findings without enforcing them. The bare command runs the same report. |
| [`sbom`](/docs/sbom) | Create a CycloneDX 1.6 or SPDX 2.3 JSON SBOM. Does not evaluate policy. |
| [`update`](/docs/update) | Select licences and write a policy to `gleam.toml`. |
| [`vulns`](/docs/vulns) | Report known vulnerabilities from OSV.dev. Does not evaluate policy. |

For flag syntax, output streams, status symbols, colour, and exit codes, see
[usage and output](/docs/usage). For retry limits and cache setup, see
[network and caching](/docs/network-and-caching). From version 1.0.0, the CLI
and configuration follow the [compatibility policy](/docs/compatibility). To
move scripts from 0.x, see [upgrading to 1.0](/docs/upgrading).

## Set up with an AI agent

Install the setup skill with [APM][apm]:

```sh
apm install tylerbutler/licence_audit/.apm/skills/setup-licence-audit
```

This installs the setup skill only, not the executable or the repository
development skills. Ask your agent:

> Set up licence_audit for local licence and vulnerability checks in this
> project. Preserve the existing policy and tool versions. Do not change CI.

To include CI, add:

> Also enforce the same licence policy and vulnerability threshold in CI.

You make the licence approval decisions.

## Licence data

Licence audits cover locked Hex packages. Packages from other sources stay in
the tree and show as skipped. Reports, checks, and `update` read the
`licenses` field in the `metadata.config` file of each locked archive. The
archive checksum must match `outer_checksum` in `manifest.toml`. These
commands never use the licences from the Hex API instead.

The command exits `2` if the checksum is missing, invalid, or different, if
the archive cannot be read, or if the required metadata is missing or
invalid. An empty licence list is valid metadata: the policy decides its
result. Run `gleam deps download` to create a lockfile with checksums. The
`vulns` command needs only package names and versions, not checksums.

These declarations describe the locked release. They do not replace a legal
review or a check of the licence text in the source files.

## Troubleshooting

- **Manifest not found:** run `gleam deps download` in the project root to
  create `manifest.toml`.
- **Hex request fails:** run the command again. Do not use `--no-cache`, so
  that the command can use cached metadata. If required metadata is still
  unavailable, the report is incomplete and the command exits `2`.
- **SBOM rejects a source:** `sbom` supports Hex, GitHub, and local path
  sources. Local packages need valid metadata and publication evidence, also
  with `--offline`. See [supported sources](/docs/sbom#supported-sources).
- **OSV.dev unavailable:** vulnerability commands need access to
  `api.osv.dev`. licence_audit does not cache advisories.
- **No colour in CI logs:** use `--color=always` to force colour, or
  `--color=never` for plain text.

## Root usage and flags

This section is generated from the CLI. Run `licence_audit --help` for the
options in your installed version.

<!-- cli-reference -->
Report locked dependency licences by default, or select a command. Use --help (alias: -h) for help.


Report Hex package licences without enforcing policy findings. Operational failures exit 2. Use `check` to enforce a licence policy.

**Usage:**

```
licence_audit (check | notices | report | sbom | update | vulns) [--flags]
```

**Flags:**

| Name | Type | Default | Description |
|------|------|---------|-------------|
| `--cache-dir=<DIR>` | `DIR` |  | Use DIR as the application cache root for all cache families |
| `--color=<auto\|always\|never>` | `auto\|always\|never` | `auto` | Colour mode (default auto; alias: --colour) |
| `--config=<PATH>` | `PATH` |  | Read configuration from PATH |
| `--ignore-config` | `BOOL` | `false` | Ignore configuration files |
| `--manifest=<PATH>` | `PATH` |  | Read manifest from PATH |
| `--no-cache` | `BOOL` | `false` | Bypass the on-disk caches |
| `--quiet` | `BOOL` | `false` | Suppress progress output (alias: -q) |
| `--scope=<prod\|all>` | `prod\|all` | `all` | Dependencies to include: production only, or all (default all) |
| `--verbose` | `BOOL` | `false` | Show detailed progress output (alias: -v) |
| `--version` | `BOOL` | `false` | Print the installed version (alias: -V) |
<!-- cli-referencestop -->

[releases]: https://github.com/tylerbutler/licence_audit/releases
[latest-release]: https://github.com/tylerbutler/licence_audit/releases/latest
[mise]: https://mise.jdx.dev/
[dev]: https://github.com/tylerbutler/licence_audit/blob/main/DEV.md
[apm]: https://github.com/microsoft/apm

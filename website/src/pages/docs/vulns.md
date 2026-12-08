---
layout: ../../layouts/DocsLayout.astro
title: vulns
description: Report known vulnerabilities for your locked dependencies using the OSV.dev database. Does not evaluate licence policy.
---

`vulns` queries [OSV.dev][osv] for your locked dependencies. For each
affected package, it lists the OSV, GHSA, or CVE identifiers, a severity,
and a one-line summary. It does **not** evaluate the licence policy, and it
does not fail when it finds a vulnerability.

```sh
licence_audit vulns
```

To fail a build on vulnerabilities, use
[`check --checks=vulns`](/docs/check#fail-on-vulnerabilities).

## Report contents

The severity is `critical`, `high`, `medium`, `low`, `none`, or `unknown`.
The command first uses the OSV scores for the queried package and its
locked version. It matches explicit versions and SemVer ranges. For other
range types, it needs the versions that OSV lists: it does not get Git
ancestry from commit hashes. Scores for a different package or version do
not apply.

Without matching package scores, the command uses the
`database_specific.severity` of the advisory, if it recognises the value.
If not, it uses the top-level CVSS vectors of the advisory. In all cases,
if OSV gives more than one vector, the highest known severity applies.

A valid CVSS score of `0.0` has severity `none`, not `low` or `unknown`. The
advisory stays in the report, but it never fails a vulnerability check, also
with `--vuln-block-unknown`.

The report ends with the numbers of checked, affected, and clean packages,
and lists the skipped sources.

## Exit codes and failures

- `0`: the scan completed, with or without findings.
- `2`: an input, configuration, or manifest error, or a failed or invalid
  OSV batch response.

If the request for one advisory fails, the report shows the advisory ID with
unknown severity, and the command writes a warning. The command still exits
`0`, but the severity information is incomplete. Network errors include the
request URL and the cause, such as a DNS, connection, TLS, or timeout
error.

## Queries

The command queries Hex and GitHub dependencies. It skips other sources and
lists them at the end of the report. It gets advisories through HTTPS and
does **not** cache them, so it does not accept `--no-cache` or
`--cache-dir`.

Each OSV batch request contains at most 1,000 queries. The CLI keeps the
order of the input and follows the pagination of each result, up to 32 pages
for each query. If a later batch or page fails, the command exits `2` and
does not report partial coverage. OSV requests use the shared
[retry limits](/docs/network-and-caching#retries).

A Hex query gives the package and its locked version. A GitHub query sends
the locked commit in the OSV `commit` field. Reports, exceptions, and SBOMs
keep the full GitHub purl, including a `#subpath`, but the query does not
include the subpath. `check --checks=vulns`, `check --checks=all`, and
`sbom --vulns` use the same queries.

`vulns` includes development dependencies by default. Use `--scope=prod` to
include only production dependencies. If the project has no production
dependencies, `--scope=prod` makes no OSV requests. See
[dependency scope](/docs/configuration#dependency-scope).

## JSON output

Use `licence_audit vulns --format=json` to get one
[schema-1 JSON document](/docs/json-reports) on stdout. The rows include the
package purl, advisory ID, aliases, severity, exception decision, and detail
errors. If the details of an advisory are unavailable, the severity and
aliases are null, not `unknown`. A failed detail request keeps exit `0` but
sets `complete: false`.

## Reviewed advisory exceptions

`vulns` reads the exceptions from the
[configuration file](/docs/configuration#discovery). It shows the matching
advisory exceptions with their reasons and expiry dates, but keeps the
advisories in the count of affected packages. An exception does not mean
that the vulnerability is fixed.

The command does not need a licence policy, and it reports licence
exceptions as `not evaluated`. Use `--config` to read another file, or
`--ignore-config` to ignore the configuration. See
[explicit configuration files](/docs/configuration#explicit-configuration-files).

The exception summary lists expired and unused entries. An expired entry
does not make `vulns` fail. Malformed or overlapping exceptions cause exit
code `2`. If an advisory detail request fails, the report shows the advisory
as unavailable, and an exception cannot accept it.

See [scoped policy exceptions](/docs/check#scoped-policy-exceptions) for the
TOML format, version and commit matching, subpaths, advisory aliases, and
expiry.

## Fail a build on vulnerabilities

`vulns` only reports. To fail when an advisory has a threshold severity or
higher, use `check`:

```sh
licence_audit check --checks=vulns --vuln-severity=medium
licence_audit check --checks=all
```

`--checks=vulns` queries OSV.dev without licence metadata requests or
licence enforcement, so it works without a licence policy. `--checks=all`
also runs the licence check. The check evaluates severity and exceptions for
each occurrence of an advisory in a package. Its advisory counts include an
advisory one time, even when it affects packages with different severities.
See [fail on vulnerabilities](/docs/check#fail-on-vulnerabilities) for the
threshold and configuration rules.

## Flags

<!-- cli-reference -->
Report known vulnerabilities for locked dependencies using the OSV.dev database. Does not evaluate licence policy. Includes dev dependencies unless --scope=prod is set. Queries OSV directly and uses no on-disk cache.

**Usage:**

```
licence_audit vulns [--flags]
```

**Flags:**

| Name | Type | Default | Description |
|------|------|---------|-------------|
| `--color=<auto\|always\|never>` | `auto\|always\|never` | `auto` | Colour mode (default auto; alias: --colour) |
| `--config=<PATH>` | `PATH` |  | Read configuration from PATH |
| `--format=<text\|json>` | `text\|json` | `text` | Output format (default text) |
| `--ignore-config` | `BOOL` | `false` | Ignore configuration files |
| `--manifest=<PATH>` | `PATH` |  | Read manifest from PATH |
| `--quiet` | `BOOL` | `false` | Suppress progress output (alias: -q) |
| `--scope=<prod\|all>` | `prod\|all` | `all` | Dependencies to include: production only, or all (default all) |
| `--verbose` | `BOOL` | `false` | Show detailed progress output (alias: -v) |
<!-- cli-referencestop -->

[osv]: https://osv.dev/

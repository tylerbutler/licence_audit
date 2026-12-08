---
layout: ../../layouts/DocsLayout.astro
title: check
description: Select licence checks, vulnerability checks, or both. Return a nonzero exit code for violations.
---

Use `check` in CI to enforce your policy. Select the checks with
`--checks=licences|vulns|all`. The default is `licences`. A licence check
runs the same scan as [`report`](/docs/report) and then enforces the policy.
A violation returns exit code `1`.

```sh
licence_audit check
licence_audit check --checks=vulns
licence_audit check --checks=all
```

| Selection | Licence policy | Network requests |
|---|---|---|
| `licences` (default) | Needs a non-empty `allow` list | Licence metadata only |
| `vulns` | Not used | OSV only |
| `all` | Needs a non-empty `allow` list | Licence metadata and OSV |

Only `--checks` selects the checks. A licence policy or vulnerability
settings in the configuration do not add a check.

The licence verdict uses the declarations in the checksum-verified locked
archive, also if the Hex API shows different licences for a later release.
See [licence data](/docs#licence-data).

## Define a policy

Add the policy to `[tools.licence_audit]` in `gleam.toml`. See
[configuration discovery](/docs/configuration#discovery) to use a different
file.

```toml
[tools.licence_audit]
allow = ["Apache-2.0", "MIT"]
deny  = ["GPL-3.0-only"]
```

An `allow` list permits only the licences in it. A `deny` list rejects the
licences in it. If both lists match a licence, `deny` wins. Licence checks
need a non-empty `allow` list: a deny-only policy exits `2` and asks you to
add `allow`. `check --checks=vulns` does not use a licence policy.

To create the policy, use [`licence_audit update`](/docs/update). It gets
the metadata, preselects the current entries, asks you to confirm the
selection, and writes the result. It keeps the comments in `gleam.toml`.

To use a policy from another file, select it with `--config`:

```sh
licence_audit check --config=policies/release.toml
```

The selected file replaces the default file. Its rules do not add to the
rules in `gleam.toml`. See
[explicit configuration files](/docs/configuration#explicit-configuration-files)
for the rules of each command.

### Configuration validation

Unknown keys in `[tools.licence_audit]` or its `notices` table cause exit
code `2`, and the error names the key. The policy keys are `allow`, `deny`,
`vuln_severity`, `vuln_block_unknown`, `exceptions`, and `notices`. The
notices keys are `include` and `exclude`. Thus an older executable rejects
keys from a newer release, and does not ignore them silently.

Each `allow` and `deny` entry must be a valid SPDX expression. Empty entries
and malformed expressions, such as `MIT/Apache-2.0` or `Apache 2.0`, cause
exit code `2`. Validation does not change the entry text.

### SPDX expressions

The CLI checks only the syntax of an expression. It does not check that an
identifier is in the SPDX License List, so custom identifiers and
`LicenseRef-` and `DocumentRef-` references are valid. It does not treat
different identifiers as equivalent.

- `AND` needs both terms to pass. `OR` needs one alternative to pass. With
  the policy above, `MIT AND GPL-3.0-only` fails, but `MIT OR GPL-3.0-only`
  passes through `MIT`. One alternative must pass both the `allow` and the
  `deny` rules.
- Operators must be uppercase. `WITH` binds first, then `AND`, then `OR`.
  Parentheses change the grouping.
- `deny` matches exact terms. Matching does not normalise deprecated
  identifiers, a trailing `+`, `-or-later` identifiers, or `WITH` terms. For
  example, `GPL-2.0-only WITH Classpath-exception-2.0` is one term, and a
  rule for `GPL-2.0-only` does not match it. Put the complete term in your
  policy.
- SPDX identifiers match in any case. `LicenseRef-` and `DocumentRef-`
  references are case-sensitive. Whitespace between tokens does not change a
  match.
- If a package declares more than one licence string, each string must pass.
- A full expression in `allow` accepts its terms, but it does not override a
  `deny` rule for one of them. A full expression in `deny` rejects that
  declaration.

A malformed expression fails the licence check. To protect against
untrusted metadata, the parser limits each expression to 64 KiB, 1024
tokens, and 64 levels of nested parentheses. An expression above these
limits fails the check.

## Report output

A licence check prints the [package totals](/docs/report#totals) on stdout.
The totals include all packages in the selected scope, also the passing
trees that a failed check does not show.

If the licence check passes, the output ends with `Licence check passed.`
If it fails, the output lists each package with an unaccepted finding one
time under `Packages with findings:`, after the tree and before the verdict.
Each row shows the name, version, declared licences, and reason. The list
also includes packages whose required metadata is unavailable.

## Exit codes

A completed licence check exits `0` if the policy passes, and `1` if it
finds a violation. If package metadata is unavailable or invalid, the check
exits `2`, also when other packages violate the policy.

An incomplete check exits `2` and does not print the pass verdict. This
includes a combined check with failed OSV requests. A completed combined
check can pass the licence check and fail the vulnerability check. Then its
vulnerability verdict shows the failure, and it exits `1`.
`--checks=vulns` prints no licence totals, findings list, or licence
verdict.

## JSON output

Use `licence_audit check --checks=all --format=json` to get one
[schema-1 JSON document](/docs/json-reports) on stdout. It includes the
selected checks, the counts for all packages in scope, the exception
coverage, and the gate verdict. Examine the exit code and the `complete`
field as well as the verdict. See
[completion and verdicts](/docs/json-reports#completion-and-verdicts).

## Fail on vulnerabilities

Select `--checks=all` to run the licence check and also query OSV.dev. Use
`--checks=vulns` to query OSV.dev only, without licence metadata requests or
licence enforcement. The check fails when an advisory has the threshold
severity or a higher severity:

```sh
licence_audit check --checks=all
licence_audit check --checks=all --vuln-severity=medium
licence_audit check --checks=vulns --vuln-block-unknown
```

The threshold is `low`, `medium`, `high` (the default), or `critical`. An
advisory with severity `none` (a valid CVSS score of `0.0`) never causes a
failure, also with `--vuln-block-unknown`. `none` is not a threshold. By
default, advisories with unknown severity do not cause a failure. Use
`--vuln-block-unknown` to make them fail the check. If an OSV batch request
or an advisory detail request fails, the check cannot complete and exits
`2`.

You can also set these values in the configuration:

```toml
[tools.licence_audit]
vuln_severity = "high"
vuln_block_unknown = true
```

The flags `--vuln-severity` and `--vuln-block-unknown` need `--checks=vulns`
or `--checks=all`. With `--checks=licences`, they cause a usage error
(exit `2`), also `--vuln-block-unknown=false`. The configuration keys are
valid with all selections, and apply only when a vulnerability check runs.

A flag value overrides the configuration value:

- `--vuln-severity=low|medium|high|critical` overrides `vuln_severity`.
  Without the flag, the check uses the configured value, or `high`.
- `--vuln-block-unknown` and `--vuln-block-unknown=true` turn on blocking.
  `--vuln-block-unknown=false` turns it off, also when the configuration
  sets `vuln_block_unknown = true`. Without the flag, the check uses the
  configured value, or `false`.

For example, these commands keep the configured threshold, but do not fail
on unknown severity:

```sh
licence_audit check --checks=vulns --vuln-block-unknown=false
licence_audit check --checks=all --vuln-block-unknown=false
```

The first command does not enforce the licence policy or get licence
metadata. The second command also enforces the licence policy.

## Scoped policy exceptions

Record an exception to accept one finding for one locked version. Keep the
entry in version control, so that reviewers can read the reason.

```toml
[[tools.licence_audit.exceptions]]
purl = "pkg:hex/example@1.2.3"
finding = "denied-licence"
licence = "GPL-3.0-only"
reason = "Approved for this release while we replace the dependency."
expires = "2026-12-31"

[[tools.licence_audit.exceptions]]
purl = "pkg:hex/example@1.2.3"
finding = "advisory"
advisory = "CVE-2026-12345"
reason = "Reviewed the affected feature; this application does not use it."
expires = "2026-12-31"
```

Put the global settings, such as `allow`, `deny`, and `vuln_severity`, in
`[tools.licence_audit]` before the exception tables. Each exception needs
`purl`, `finding`, and a non-empty `reason`.

| `finding` | Additional field | What it accepts |
|---|---|---|
| `denied-licence` | `licence = "GPL-3.0-only"` | A declared licence that `deny` rejects. |
| `unallowed-licence` | `licence = "Apache-2.0"` | A declared licence that is not in a non-empty `allow` list. |
| `invalid-licence-expression` | `licence = "Apache 2.0"` | An exact raw declaration that is not a valid SPDX expression. |
| `no-licences-declared` | None | Metadata with an empty licence list. |
| `advisory` | `advisory = "CVE-2026-12345"` | An OSV advisory ID, or a direct alias in the fetched record. |

For `denied-licence` and `unallowed-licence`, use the licence term from the
finding in the report, not the full declared expression. These fields use
the same matching as `allow` and `deny` (see
[SPDX expressions](#spdx-expressions)). For example, `gpl-3.0-only` matches
`GPL-3.0-only`. Parentheses and licence variants stay different.

If a term is both denied and not allowed, the finding is `denied-licence`.
An exception accepts only its own finding. It cannot accept a different
finding, another term that the package also needs, or another advisory. For
`OR`, one accepted alternative is sufficient. The report prefers an
alternative that passes the global policy to one that needs an exception.

### Invalid upstream licence labels

For an upstream label such as `Apache 2.0`, record a reviewed
`invalid-licence-expression` exception:

```toml
[[tools.licence_audit.exceptions]]
purl = "pkg:hex/example@1.2.3"
finding = "invalid-licence-expression"
licence = "Apache 2.0"
reason = "Reviewed the licence files in this locked release."
```

Copy the exact raw label from the locked archive, including case and
whitespace. `Apache 2.0`, `apache 2.0`, and ` Apache 2.0 ` need different
exceptions. This finding matches only labels that are not valid SPDX
expressions. It cannot accept a valid expression that the policy denies or
does not allow, another declaration of the same package, or another
package or version.

`allow` and `deny` entries must still be valid SPDX expressions. The CLI
does not convert informal labels into SPDX identifiers. Whitespace that SPDX
permits between tokens, including CRLF line endings, does not make an
expression invalid. `update` explains invalid labels above the picker and
does not offer them as rules.

### Exact package scope

Licence exceptions need `pkg:hex/<name>@<exact-version>`. Advisory
exceptions also accept `pkg:github/<owner>/<repo>@<full-commit>`, for
example:

```toml
[[tools.licence_audit.exceptions]]
purl = "pkg:github/owner/repo@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
finding = "advisory"
advisory = "GHSA-xxxx-yyyy-zzzz"
reason = "Reviewed the affected code at this commit."
```

Copy the full locked commit, not a branch, tag, or short hash. Use lowercase
package identities and full hexadecimal Git object IDs (40 or 64
characters). Commit matching ignores the case of hexadecimal letters. Hex
versions can include exact prerelease and build suffixes.

For a GitHub dependency in a subdirectory, copy the full purl from `sbom`,
including its normalised `#subpath`. For example:
`pkg:github/owner/repo@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa#packages/My%20Package`.
Subpaths are case-sensitive, use `/` between directories, and percent-encode
each directory name. Empty segments, `.` and `..`, absolute paths, and
encoded path separators are not supported. An exception for one subpath
does not apply to the repository root or to another subpath.

Wildcards, version ranges, purl qualifiers, and other sources are not
supported. A new version, commit, or subpath does not get the old exception.

Advisory IDs are case-sensitive. An exception matches only the primary ID of
the record or one of its `aliases`. Related IDs, mentions in the text, and
alias chains do not match. The same advisory on another package still goes
through the normal check.

If two entries select the same finding, the configuration is invalid. This
includes licence entries that differ only in identifier case or whitespace,
and advisory entries that overlap through aliases. Remove one of the entries.

### Precedence and expiry

The check applies the global rules first, and then each matching exception.
An active exception can accept a finding from an explicit `deny` rule. It
does not change the global lists or the declared metadata. Exceptions do not
replace the licence policy that a licence check needs. A vulnerability-only
check uses advisory exceptions, and reports licence exceptions as
`not evaluated`. `--ignore-config` ignores exceptions together with all
other settings.

Set `expires = "YYYY-MM-DD"` for a temporary exception. The value must be a
valid, quoted calendar date. An exception dated `2026-12-31` applies through
that UTC date and stops at `2027-01-01T00:00:00Z`. The check reads the
system clock one time for each run. Reproducible-build timestamps do not
change expiry. Omit `expires` for a permanent decision.

### Review report and stale entries

The report keeps each accepted finding and marks it `excepted`, with its
reason and expiry. A package with an accepted finding and a blocking finding
still fails. Accepted findings stay visible when another dependency tree
fails, and when you use `--quiet`.

The exception summary shows `expired` entries, which no longer apply. It
shows `unused` entries when a completed scan finds no matching package or
finding. Remove these entries after a dependency update, a resolved
advisory, or a change to the global policy. Expired and unused entries do
not cause a failure. A finding that matches an expired entry follows the
normal policy and severity rules.

An entry is `not evaluated` if its check does not run, if `--scope=prod`
excludes the package, or if the evidence is unavailable. These entries are
not stale. Licence-only checks do not evaluate advisory exceptions.
[`report`](/docs/report) shows licence exceptions without enforcing them,
and [`vulns`](/docs/vulns) shows advisory exceptions without a gate.

Exceptions cannot accept failed network requests, malformed metadata,
missing advisory details, or unsupported sources. They do not change SBOM
evidence, remove notice content, or remove licence text and attribution
requirements. `update` keeps exception entries and their comments.

## Flags

<!-- cli-reference -->
Enforce selected checks: licences (default), vulns, or all. Licence checks require a licence policy. Vulnerability-only checks do not evaluate licence policy or fetch licence metadata.

**Usage:**

```
licence_audit check [--flags]
```

**Flags:**

| Name | Type | Default | Description |
|------|------|---------|-------------|
| `--cache-dir=<DIR>` | `DIR` |  | Use DIR as the application cache root for all cache families |
| `--checks=<licences\|vulns\|all>` | `licences\|vulns\|all` | `licences` | Checks to run (default licences); licences and all require a licence policy |
| `--color=<auto\|always\|never>` | `auto\|always\|never` | `auto` | Colour mode (default auto; alias: --colour) |
| `--config=<PATH>` | `PATH` |  | Read configuration from PATH |
| `--format=<text\|json>` | `text\|json` | `text` | Output format (default text) |
| `--ignore-config` | `BOOL` | `false` | Ignore configuration files |
| `--manifest=<PATH>` | `PATH` |  | Read manifest from PATH |
| `--no-cache` | `BOOL` | `false` | Bypass the on-disk caches |
| `--quiet` | `BOOL` | `false` | Suppress progress output (alias: -q) |
| `--scope=<prod\|all>` | `prod\|all` | `all` | Dependencies to include: production only, or all (default all) |
| `--verbose` | `BOOL` | `false` | Show detailed progress output (alias: -v) |
| `--vuln-block-unknown` | `BOOL` |  | Fail on advisories with unknown severity (default false; true or false overrides config; requires --checks=vulns or --checks=all) |
| `--vuln-severity=<low\|medium\|high\|critical>` | `low\|medium\|high\|critical` |  | Minimum severity that fails the check (default high; overrides config; requires --checks=vulns or --checks=all) |
<!-- cli-referencestop -->

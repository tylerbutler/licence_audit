---
layout: ../../layouts/DocsLayout.astro
title: JSON reports
description: Schema 1 for licence and vulnerability reports, gate results, and partial failures.
---

Use `--format=json` (or `--format json`) on the `report`, `check`, or
`vulns` command:

```sh
licence_audit report --format=json
licence_audit check --checks=all --format json
licence_audit vulns --format=json
```

Text is the default. The bare command does not accept `--format`, and
`--help` always prints text. This schema has no relation to the SBOM formats
of `sbom`.

## Compatibility

Within schema 1, we keep the field names, types, nullability, required
fields, and meanings on this page. The value sets on this page are closed:
before we add values to a set, we document that it can grow. Field order and
whitespace can change. Ignore fields that you do not recognise.

An incompatible change needs a new schema version. Within a major CLI
version, we keep the old schema as the default, and you must opt in to the
new schema.

## Document

Each JSON command writes one schema-1 JSON object to stdout. This includes
usage errors that it recognises, and input, configuration, network, and
runtime failures. Progress and logs go to stderr. The exit codes are the same
as for text output: `0`, `1`, or `2`.

All fields on this page are required. A nullable field contains JSON `null`;
the serialiser never omits it.

| Field | Type | Meaning |
| --- | --- | --- |
| `schema_version` | integer | `1`. |
| `command` | string | `report`, `check`, or `vulns`. |
| `exit_code` | integer | The exit code of the command: `0`, `1`, or `2`. |
| `complete` | boolean | Whether the command completed the work that you requested. |
| `licences` | result object or null | The available licence results. Null means that the licence check did not start. |
| `vulnerabilities` | result object or null | The available vulnerability results. Null means that the vulnerability check did not start. |
| `summary` | object | Counts, check selection, gate verdict, skipped sources, and exception coverage. |
| `errors` | array of error objects | The final command failure, or an empty array for exit `0`. |

Each result object has `complete` (boolean) and `rows` (array). An
incomplete result keeps the rows that are available. A complete result with
an empty `rows` array is a completed scan with no rows.

## Completion and verdicts

The gate verdict, completion, and exit code are separate values. One
document can contain blocking findings, `gate_verdict: "failed"`,
`complete: false`, and exit code `2`. A report-only command can exit `0` and
still contain errors for optional advisory details in its rows.

Always examine both the findings and the completion fields. An empty
`errors` array does not mean that a gate passed. An operational failure does
not remove the findings that are available. The serialiser keeps row errors
together with the final command error.

## Licence rows

| Field | Type | Meaning |
| --- | --- | --- |
| `package`, `version` | string | Locked package identity. |
| `scope` | string | `prod` or `dev`. |
| `licences` | array of strings | Licence declarations from package metadata. |
| `status` | string | `not_checked`, `allowed`, `denied`, `unallowed`, `invalid_licence_expression`, `no_licences_declared`, `reviewed`, `failed`, or `skipped`. |
| `findings` | array of objects | Each object has `finding` and `exception_decision`. |
| `dependency_path` | array of strings | Path from the root to the package, including non-Hex intermediate packages. |
| `error` | error object or null | Metadata failure with code `metadata_unavailable`; null for other states. |
| `source` | string or null | Dependency source for a skipped row; null for other states. |

A `reviewed` row can contain accepted and unaccepted findings. Examine each
decision. An empty `findings` array on a `failed` or `not_checked` row does
not show compliance.

Each finding object has `kind` (string) and `value` (string or null). The
kinds are `denied_licence`, `unallowed_licence`, `invalid_licence_expression`,
`no_licences_declared`, and `advisory`. The value is the licence expression
or advisory ID, without changes. `no_licences_declared` has a null value.

Each decision object has `status` and `exception`. The status is
`unaccepted`, `excepted`, or `expired`. The exception is null for
`unaccepted`. For the other states, it is the matched exception object.

An exception object has `number` (integer), `purl` (string), `finding`
(finding object), `reason` (string), and `expires` (string or null).
`number` identifies the configured exception entry. `expires` is a UTC
`YYYY-MM-DD` date; null means no expiry.

## Vulnerability rows

| Field | Type | Meaning |
| --- | --- | --- |
| `package`, `version`, `purl` | string | Locked package identity and the purl used for the vulnerability query. |
| `advisory_id` | string | Advisory ID, also when the detail lookup fails. |
| `aliases` | array of strings or null | Advisory aliases; null if the details are unavailable. |
| `severity` | string or null | `none`, `low`, `medium`, `high`, `critical`, or `unknown`; null if the details are unavailable. |
| `blocking` | boolean or null | The gate decision after exceptions; null if the gate did not evaluate this occurrence. |
| `exception_decision` | decision object or null | The exception decision; null if the details are unavailable or the exception review is incomplete. |
| `error` | error object or null | Detail lookup or exception review failure; null after a completed review. |

Each row is one occurrence of an advisory for one package. The same advisory
can occur for many packages. Severity `unknown` means that the CLI fetched
the advisory but found no known severity. A null severity means that the
details are unavailable. If the exception review fails, the row keeps the
fetched severity and aliases, has null `exception_decision` and `blocking`
fields, and records the review error.

## Summary

`checks_requested` and `checks_run` are arrays that contain `licences`,
`vulns`, or both. The requested checks come from the command and the
`--checks` selection. A check is in `checks_run` when its result object is
present, also if the result is incomplete. A configuration error can stop
all requested checks before they run.

`gate_verdict` is `not_enforced`, `passed`, `failed`, or `undetermined`.
`failed` records a known gate failure, even if another part of the command
is incomplete. `undetermined` means that an enforced gate has no verdict.

`counts` has `licences` and `vulnerabilities`. Each can be null:

- Licence counts have the integer fields `total`, `allowed`, `denied`,
  `unknown`, `excepted`, and `skipped`. The counts include all packages in
  the selected scope, before any display filter.
- Vulnerability counts have the integer fields `queried_packages`,
  `occurrences`, `blocking`, `excepted`, and `unavailable`.
  `queried_packages` counts the packages in the completed OSV batch
  response. `occurrences` counts the rows, including rows with unavailable
  details. `blocking` counts known blocking occurrences, and `excepted`
  counts occurrences that an exception accepts.

`skipped_sources` has the nullable arrays `licences` and `vulnerabilities`.
Each entry has the string fields `package` and `source`. Null means that the
check did not start. An empty array means that the check skipped no sources.

`exception_coverage` has `licences`, `vulnerabilities`, and `entries`. The
coverage object of each check has the boolean `evaluated`, the nullable
string `reason`, the integer array `matched`, and the array `unavailable`.
Each `unavailable` entry has the string fields `purl` and `reason`.
`matched` includes expired matches. `evaluated: true` can occur together
with unavailable package identities.

Each entry in `entries` has `exception` (exception object), `status`
(`matched`, `unused`, or `not_evaluated`), `reason` (string or null), and
`expired` (boolean). A matched entry takes precedence over unavailable
coverage for the same purl. Examine the expiry as well as the coverage: an
expired exception that matches does not accept a finding.

## Errors

Each error object has the string fields `code` and `message`. Use codes and
exit codes for decisions. The message text can change.

The command error codes are `audit_failed`, `missing_policy`, `usage`,
`runtime_startup`, `runtime_exception`, `config`, `input`, `hex`, `decode`,
`osv`, and `notices`. The same code set also contains the SBOM error codes
`unsupported_source_for_sbom`, `sbom_metadata_failed`,
`sbom_publication_failed`, `sbom_serial_number_failed`, and
`sbom_write_failed`. A successful command has no command error.

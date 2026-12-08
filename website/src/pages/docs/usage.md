---
layout: ../../layouts/DocsLayout.astro
title: Usage and output
description: Flag syntax, output streams, status symbols, colour, and exit codes for all commands.
---

## Flags and values

Give a value with `--flag=value` or `--flag value`. In the second form, the
next argument is always the value, even if it starts with `-`. For example,
`licence_audit sbom --output -v` writes to a file named `-v`; it does not
turn on verbose output. A value can contain `=`, so `--output=--colour`
writes to a file named `--colour`.

Help shows value names such as `--output=<PATH>` and permitted values such
as `--scope=<prod|all>`. Replace the placeholder with your value, without the
angle brackets.

Boolean flags accept `=true` and `=false`. A boolean flag without a value
switches the current value: one `--quiet` turns quiet output on, and a second
`--quiet` turns it off again.

These short aliases are available:

| Alias | Flag |
|---|---|
| `-h` | `--help` |
| `-q` | `--quiet` |
| `-v` | `--verbose` |
| `-V` | `--version` (root command only) |
| `-o` | `--output` (`sbom` and `notices`) |

`--colour` is an alias for `--color`, and `--license-text` is an alias for
`--licence-text`. An alias that you give as a flag value stays literal text.
Commands do not accept positional arguments or a `--` separator.

Use `--help` or `-h` with any command, for example `licence_audit sbom -h`.
Help does not read project files, open caches, or make network calls.
`--version` works only on the root command: use `licence_audit --version`,
not `licence_audit sbom --version`. `help` and `version` are not commands.

## Output streams

Reports, check verdicts, and generated files go to stdout. When a command
writes a file with `--output`, stdout stays empty. Progress, warnings, and
errors go to stderr. Erlang runtime reports, such as native-library load
errors, also go to stderr.

`--quiet` hides INFO and WARN messages. It never hides errors, reports, or
verdicts.

A report stays on stdout when a check fails or when the report is
incomplete. A completed `check` that fails prints its verdict after the
report and exits `1`, with no extra error on stderr. An operational failure,
such as a failed OSV request, writes its error to stderr and exits `2`. The
available report stays on stdout.

Usage errors start with `Error:` and use at most three lines on stderr. They
name the cause and point to the `--help` of the command. They do not print
the full help, and stdout stays empty. An unknown command is an error, also
when you add `--help`.

For machine-readable reports, use `--format=json` and read
[JSON reports](/docs/json-reports). Use exit codes and JSON fields to decide
what happened. Do not parse diagnostic messages.

## Status symbols

Each row of a licence report starts with a status symbol. Rows use
indentation to show the dependency tree.

| Symbol | Meaning |
|---|---|
| `✓` | The policy permits the licences of the package. |
| `✗` | The policy denies a licence, or the licence list is empty or is not a valid SPDX expression. |
| `?` | The `allow` list does not include the licence, the metadata is unavailable, or there is no policy. |
| `~` | A [scoped exception](/docs/check#scoped-policy-exceptions) accepts the findings. |
| `·` | The package is not from Hex, so the command skips it. |

If the configuration has no `allow` or `deny` rules, every Hex package shows
`?`. The [totals line](/docs/report#totals) counts each status.

## Colour

Use `--color` (or `--colour`) with `auto`, `always`, or `never`. The default
is `auto`, which examines the environment and whether each stream is a
terminal. See [colour selection](/docs/environment#colour-selection) for the
rules. The setting applies to reports, help, progress messages, warnings,
and errors on all commands.

SBOM JSON and notices files never contain colour codes, also with
`--color=always`.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | The command completed. Report-only commands return `0` also when they find policy violations or vulnerabilities. |
| `1` | An enforced check failed. |
| `2` | The command could not complete because of invalid usage, or an input, configuration, manifest, network, decode, or output error. |
| `130` | You cancelled the `update` picker. |

These codes apply after the CLI starts on a supported runtime. An escript on
an unsupported OTP version can fail before that, for example with exit `127`.
See [install](/docs#install).

Some data is optional. If the details of one advisory or optional SBOM
metadata are unavailable, the command writes a warning and can still exit
`0`. If required package metadata or an OSV batch request fails, the command
exits `2`. If a fetch worker crashes or stops, the command also exits `2`,
even for optional data. The [`vulns`](/docs/vulns#report-contents) and
[`sbom`](/docs/sbom#completion-and-optional-enrichment) pages give the rules
for each command.

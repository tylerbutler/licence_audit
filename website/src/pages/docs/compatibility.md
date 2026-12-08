---
layout: ../../layouts/DocsLayout.astro
title: Compatibility policy
description: CLI and configuration compatibility guarantees from licence_audit 1.0.0 onward.
---

This policy tells what `licence_audit` keeps compatible from version 1.0.0.
Before 1.0.0, minor releases can include breaking changes, so read the
release notes before you upgrade. To update scripts and configuration from
0.x, see [upgrading to 1.0](/docs/upgrading).

The CLI is the only supported interface. There is no supported Gleam library
API.

## Documentation

This website is the reference for the behaviour of the CLI and its
configuration. The usage and flag tables are generated from the CLI
definitions. The README and the files in `docs/` link to these pages. They,
the release notes, and the design records do not add guarantees.

The website describes the latest release, so it can include options that an
older release does not have. For an older installation, use the website
sources at the tag of that release, and its `--help` output.

## Versioning

We use [Semantic Versioning](https://semver.org/):

- Patch releases fix defects. They do not change the supported interface on
  purpose, except for the [correctness and security fixes](#audit-results-and-correctness-fixes)
  below.
- Minor releases can add compatible commands, options, and configuration.
- Major releases can change or remove supported interfaces.

Within `1.x`, documented CLI and configuration behaviour does not change.
New settings have defaults that keep the current behaviour. A deliberate
change to policy semantics or enforcement defaults needs an opt-in during
`1.x`, or a new major release.

We document deprecations and migration steps in the release notes.
Deprecated interfaces stay usable until the next major release.

## Guarantees from 1.0

Within a major version, documented commands, flags, aliases, and valid
argument forms stay available. Their meanings and defaults do not change.
This includes the [environment-variable controls](/docs/environment).

Valid configuration stays valid, with the same meaning. This includes
configuration discovery, the precedence of CLI flags over configuration, and
the merge rules. We can reject invalid input that an earlier version
accepted because of a defect.

Compatibility applies in the upgrade direction. An older release does not
have to accept options or configuration from a newer release.

## Exit codes and output streams

We keep the [exit-code categories](/docs/usage#exit-codes) and the
[output stream rules](/docs/usage#output-streams). Use exit codes, not
diagnostic messages, to find the result of a command.

The exit codes apply after the CLI starts on a supported runtime. If an
unsupported runtime fails while it loads the program, the result is outside
this contract. See [install](/docs#install).

## Human-readable output

Within a major version, we can change report wording, table layout, order,
colours, progress messages, and interactive presentation. Do not parse them.

The layout of the notices document can also change. We can improve how the
command selects licence material and handles attribution, without keeping
the previous text byte for byte.

## Structured output

For SBOMs, we keep support for CycloneDX 1.6 JSON (the default) and SPDX 2.3
JSON (`--format=spdx-json`) within `1.x`. The output stays valid against
the schema of the selected format. See the [SBOM guide](/docs/sbom) for the
contents and limits of each format.

We can add fields that the schema permits, and improve the metadata. We do
not promise a fixed JSON layout, field order, or identical bytes from
different tool releases. A change to the default SBOM format or schema
version needs a major release. A minor release can offer another format or
schema version as an opt-in.

The `report`, `check`, and `vulns` commands support `--format=json` with
[report schema 1](/docs/json-reports). That page gives the
[schema compatibility rules](/docs/json-reports#compatibility).

## Audit results and correctness fixes

A stable interface does not guarantee the same audit result on later runs.
Package maintainers can update metadata, and advisory databases can add or
correct vulnerabilities. Network availability and cache freshness can also
change a result.

We can ship correctness and security fixes in patch releases, even when they
change a verdict or a generated artifact. For example, a fix can correct a
severity calculation, find an advisory that we did not find before, or
reject malformed data that we accepted before. The release notes identify
these changes and their effects. This exception does not permit unrelated
policy changes or new enforcement defaults in a patch release.

`sbom --reproducible` gives the same bytes only for the same tool version
and inputs. See [reproducible output](/docs/sbom#reproducible-output) for the
inputs.

## Internal details

We can change Gleam modules and functions, dependencies, build internals,
and on-disk cache formats without a major release. Do not import internal
modules or read cache files as an integration interface.

A cache format change never needs a manual repair. The CLI migrates
incompatible entries or treats them as misses, which can cause new network
requests.

This policy does not add support for dependency sources or platforms. See
the documentation for your release for these limits.

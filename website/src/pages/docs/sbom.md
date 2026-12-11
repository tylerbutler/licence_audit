---
layout: ../../layouts/DocsLayout.astro
title: sbom
description: Create a CycloneDX 1.6 or SPDX 2.3 JSON SBOM from your locked dependency tree. Does not evaluate licence policy.
---

`sbom` creates a [CycloneDX 1.6][cyclonedx] document by default, or an
[SPDX 2.3 JSON][spdx] document with `--format=spdx-json`. Both formats
describe all locked dependencies. The command does **not** evaluate the
licence policy. It writes pretty-printed JSON to stdout, or to a file with
`--output`.

```sh
licence_audit sbom                     # write to stdout
licence_audit sbom --output=sbom.json  # write to a file
licence_audit sbom --offline           # no network; read files and caches
licence_audit sbom --reproducible      # reproducible output
licence_audit sbom --vulns             # add OSV vulnerabilities
licence_audit sbom --licence-text      # add canonical SPDX licence text
licence_audit sbom --format=spdx-json  # SPDX 2.3 instead of CycloneDX
```

## CycloneDX document contents

`sbom` creates one component for each locked dependency. A component has:

- a package URL (purl) for published sources: `pkg:hex/...` for Hex, and
  `pkg:github/owner/repo@<commit>` for GitHub Git dependencies,
- a SHA-256 hash for Hex packages,
- the package description and declared licences,
- external references to the tarball, source, home page, and documentation,
  where they are available.

The [project configuration](/docs/configuration#discovery) supplies the
root component. A `dependencies` graph shows the dependency tree. The
`metadata.tools` entry names licence_audit, its version, and its vendor. The
document has no `metadata.authors`, because the tool does not know who made
the BOM.

For a Git dependency with a manifest `path`, the purl includes the encoded
package subpath, for example
`pkg:github/example/beryl@<commit>#packages/beryl_protocol`. In this case,
`path` selects a package in the repository; it is not a local filesystem
dependency. `--reproducible` reads `gleam.toml` only from that package
subdirectory. Missing package metadata is an error: the command does not use
the metadata at the repository root instead. The metadata cache key
includes the package path.

The document includes all locked dependencies. Components that you can reach
from `[dependencies]` in the `gleam.toml` of the project have scope
`required`. Development-only components have scope `optional`. See
[dependency scope](/docs/configuration#dependency-scope) for the rules.

### Licences

For Hex dependencies, default SBOMs use optional metadata from the unversioned
Hex package API. Its licence data can change without a lockfile change.
`--reproducible` reads the declared licences from checksum-verified locked
archives instead.

Each licence has `acknowledgement: "declared"`, because the data comes from
the package metadata, not from a source scan. A recognised SPDX licence ID
becomes a `license.id` entry. A valid compound SPDX expression with `AND`,
`OR`, or `WITH` becomes an `expression` entry. In an expression, each
licence must be a recognised SPDX licence ID or a valid `LicenseRef-*` or
`DocumentRef-*` reference. The identifier after `WITH` must be a recognised
SPDX exception ID. The case of custom references does not change. Custom
names, malformed expressions, and expressions with unrecognised or misplaced
identifiers become `license.name` entries. These rules apply only to the SBOM
output. They do not change the licence policy.

If a package declares more than one licence, `sbom` creates one `license`
entry for each declaration. Hex does not say whether the declarations are
related by `AND` or `OR`, so `sbom` does not combine them. Expression parsing
has the same limits as the [licence check](/docs/check#spdx-expressions).
Declarations above these limits become names.

These are **declared** licences, not licences **concluded** from a source
scan. `licence_audit` does not examine dependency source to find licences or
copyright holders. Use a source scanner when you need that evidence.

## SPDX format

`--format=spdx-json` uses the same locked package graph and licence
metadata. It includes package URLs, locked Hex SHA-256 checksums, a root
package, and `DESCRIBES` and `DEPENDS_ON` relationships. It does not add
file analysis, copyright evidence, or licence conclusions from source files.

Local packages use the same metadata and
[publication verification](#publication-verification) as in CycloneDX. Their
normalised paths go in `comment`, and `downloadLocation` is `NOASSERTION`.

One recognised SPDX licence ID becomes `licenseDeclared`. For missing
declarations, custom names, expressions, and multiple declarations,
`licenseDeclared` is `NOASSERTION`. In these cases, `licenseComments` keeps
the original declarations. The tool does not guess `AND` or `OR`, or make up
custom licence text. `licenseConcluded` is always `NOASSERTION`.

`--vulns` and `--licence-text` work only with CycloneDX. With
`--format=spdx-json`, they cause exit code `2` before any network request or
file write. SPDX tag-value and SPDX 3 are not supported.

## Embedded licence text

`--licence-text` adds the canonical text from the SPDX License List for
recognised licence IDs, on dependencies and on the root component.
`--license-text` is an alias.

```json
{"license":{"id":"Apache-2.0","text":{"contentType":"text/plain","content":"..."},"acknowledgement":"declared"}}
```

The text comes from the same fixed SPDX revision and shared cache as
[`notices`](/docs/notices), not from the package source. It is reference
text, not copyright or attribution evidence for the package. The default
output does not include it.

IDs match in any case. Each declared ID gets its own text. Expression
entries, `name` entries, custom `LicenseRef-*` references, and unknown names
get no text. The command does not select an alternative of an expression or
combine texts. A dependency without licence metadata gets no text.

The flag works with `--reproducible`, because the SPDX revision is fixed. It
works with `--offline` when the cache contains the pinned text. A failed
text request, an invalid SPDX response, or missing text for a recognised ID
exits `2` before the command writes the SBOM. The command never leaves out
text that you request.

## Supported sources

`sbom` supports `hex`, GitHub `git`, and local path sources
(`source = "local"`, or the older `"path"`). Other Git hosts and unknown
sources cause exit code `2`. `--offline` does not skip the validation of
sources or local metadata.

Repository metadata is separate from dependency source support. The root
project and local path packages can declare GitHub, GitLab, Bitbucket,
Sourcehut, or Codeberg repositories in `gleam.toml`. These declarations add
source links; they do not enable Git dependencies from additional hosts or
change the repository download rules for `notices`.

### Local workspace components

Local components have `type: "library"`, a locked version, declared
metadata, and the same scope rules as other components. Their `bom-ref` is
`local:<deterministic UUID>`. The UUID comes from the package name, the
version, and the normalised path relative to the manifest directory. These
properties identify the local source:

```json
[
  {"name": "licence_audit:source", "value": "local"},
  {"name": "licence_audit:local_path", "value": "../local_package"}
]
```

The reference identifies a component in the document. It does not verify
the local source files. Local components have no archive hash, registry
supplier, tarball reference, or signature. A declared repository gives a
source link, but it does not prove a Hex publication.

### Publication verification

For each local package, `sbom` asks the Hex release endpoint about the
locked name and version. If the release exists, the component gets the purl
`pkg:hex/<name>@<version>`. It keeps its local `bom-ref`, source properties,
metadata, and graph edges. This check proves that the name and version are
published. It does not prove that your files are the same as the release
archive, and it does not add a source hash.

Only an HTTP `404` from the release endpoint shows that a package is
unpublished. That component has no purl. Network, rate-limit, server,
decode, and identity mismatch errors do not prove that a package is
unpublished. If there is no usable cached result, these errors cause exit
code `2` before the command writes output.

The `publication-v1/` cache family stores these results below the
[cache root](/docs/network-and-caching#caching). A result that shows a
published package does not expire. A result that shows an unpublished
package expires after 24 hours; then an online run must check again.
Offline runs reject expired, missing, or invalid results.

`--no-cache` skips this cache but does not delete it. Online runs must still
check the publication. An offline run with local components and
`--no-cache` exits `2`, even if the disk has earlier results.

### Paths and metadata

Lockfile paths are relative to the directory of the manifest. Paths in
nested local dependency declarations are relative to the directory of the
package that declares them. Parent-relative paths are supported. Absolute
paths must be on the same filesystem volume as the manifest, and the output
shows them as relative paths. Normalisation is lexical: the command
removes `.` and `..` before it reads files. It does not resolve symbolic
links, so declarations must use the same normalised path as the lockfile.

Each local package must have a readable, valid `gleam.toml`. Its name and
semantic version must agree with the lockfile. Production dependency names
must agree with the locked requirements, and nested local paths must agree
with the locked targets. The local declarations of the root project must
agree with the locked targets and the names of direct dependencies. Local
packages in the root `[dev_dependencies]` have scope `optional`.

The root lockfile gives the complete graph. Workspace members do not need
their own manifests, and the development dependencies of members are not
added. Each root and package dependency must have a locked target, also in
graphs with only Hex packages.

These errors cause exit code `2` before the command writes output: missing
paths or metadata, malformed metadata fields, identities or edges that do
not agree with the lockfile, duplicate locked names, cycles that include
local components, missing locked targets, and malformed Hex SHA-256
checksums. Run `gleam deps download` to refresh an old lockfile.

The command reads the description, licence, link, and repository metadata of
local packages on each run, also with `--reproducible --offline`. It does not
cache this metadata.

## Completion and optional enrichment

By default, `sbom` exits `0` when optional metadata for a Hex or local Git
dependency is unavailable. It writes a warning and leaves out the missing
fields. This is different from a licence report, which exits `2` when
required metadata is unavailable.

These items are required. If one fails, the command exits `2`:

- the root metadata,
- valid Hex SHA-256 checksums and a complete locked dependency graph,
- valid purls for supported sources,
- valid local paths, package metadata, and dependency relationships,
- usable publication results for local packages,
- locked Hex and Git metadata, with `--reproducible`,
- pinned SPDX text, with `--licence-text`,
- SBOM generation and the file write.

`--offline` makes no network requests. It reads local files and usable
cached data. Without `--reproducible`, it leaves out optional metadata that
is not in the cache. It does not relax the requirements above.

To prepare an offline reproducible run, first run `sbom --reproducible`
online with the same `--cache-dir`. Add `--licence-text` to that run if you
need licence text offline. Keep the cache root between runs or CI jobs.

## Embedded vulnerabilities

`--vulns` queries OSV.dev and adds the results to the CycloneDX
`vulnerabilities` array. Each advisory has an `id`, an `OSV` source link,
ratings, and an `affects` list. The list refers to the affected components
by `bom-ref`, including the local references of verified, published local
packages. These advisories describe the published release; they do not
examine changes in your local source. Tools such as
[Dependency-Track][dt] can read this VEX-style document. Advisory data
changes over time, so you cannot use `--vulns` with `--offline` or
`--reproducible`.

A failed OSV batch request exits `2`. If one advisory detail request fails,
the command writes a warning, keeps the advisory ID with unknown severity,
and exits `0`.

Ratings use the [severity for each queried package and version](/docs/vulns#report-contents),
including `none` for a valid CVSS score of `0.0`. Each advisory occurs one
time, with the different ratings of its selected components. Ratings for
other packages or versions are not included. The document keeps the raw
vectors and their CVSS methods.

## Reproducible output

By default, `sbom` uses a random `serialNumber` and the current time for
`timestamp`, so the output of two runs is different. With `--reproducible`,
the command:

- reads Hex metadata from each checksum-verified package archive, and Git
  metadata from the archive at the locked commit, or from their cache
  entries,
- leaves out the mutable Hex publisher data,
- uses a content hash for `serialNumber`,
- gets the timestamp from [`SOURCE_DATE_EPOCH`](/docs/environment), which
  follows the [reproducible-builds convention][sde].

The timestamp is part of the hash, so a different timestamp gives a
different `serialNumber`. SPDX uses `documentNamespace` and
`creationInfo.created` in the same way.

The output is byte-identical when these inputs are the same: the tool
version, the project files, the lockfile, the options, the relevant
environment values, and the publication results for local packages. Online
and offline runs give the same output when the cache has the same data.
Reproducibility does not extend across tool versions.

Local references do not change when you move the same workspace layout to a
different directory. Changes to local metadata, paths, versions, or edges
change the output. The command does not scan or hash local source files, so
unchanged output does **not** prove unchanged source code. Use separate
source or build attestations when you need that evidence.

The output for a local package can change over time with no change to the
lockfile. When an unpublished result expires, a new check can find a new
publication and add a purl. This changes the output and the serial number,
but not the local reference.

Locked source archives have the same [size limits as in `notices`](/docs/notices#source-archive-limits).
An archive that is too large, or not valid, causes exit code `2` when the
command needs its locked metadata. Locked archive metadata uses the shared
[metadata cache](/docs/network-and-caching#caching).

## Flags

<!-- cli-reference -->
Generate a CycloneDX 1.6 or SPDX 2.3 JSON SBOM from manifest.toml. Does not evaluate licence policy. Includes all dependencies; CycloneDX records their scope. JSON output never contains colour codes.

**Usage:**

```
licence_audit sbom [--flags]
```

**Flags:**

| Name | Type | Default | Description |
|------|------|---------|-------------|
| `--cache-dir=<DIR>` | `DIR` |  | Use DIR as the application cache root for all cache families |
| `--color=<auto\|always\|never>` | `auto\|always\|never` | `auto` | Colour mode (default auto; alias: --colour) |
| `--format=<cyclonedx-json\|spdx-json>` | `cyclonedx-json\|spdx-json` | `cyclonedx-json` | Output format (default cyclonedx-json) |
| `--licence-text` | `BOOL` | `false` | Embed canonical SPDX text (alias: --license-text); CycloneDX only, offline requires usable pinned text in the cache |
| `--manifest=<PATH>` | `PATH` |  | Read manifest from PATH |
| `--no-cache` | `BOOL` | `false` | Bypass the on-disk caches |
| `--offline` | `BOOL` | `false` | Prohibit network access; use local files and usable cached evidence. Required metadata, publication verification, and requested SPDX text must remain available |
| `--output=<PATH>` | `PATH` |  | Write SBOM to PATH instead of stdout (alias: -o) |
| `--quiet` | `BOOL` | `false` | Suppress progress output (alias: -q) |
| `--reproducible` | `BOOL` | `false` | Reproducible output from locked metadata, current local metadata, and publication evidence; serialNumber is a content hash and timestamp comes from SOURCE_DATE_EPOCH (default 1970-01-01T00:00:00Z) |
| `--verbose` | `BOOL` | `false` | Show detailed progress output (alias: -v) |
| `--vulns` | `BOOL` | `false` | Query OSV.dev and embed a CycloneDX vulnerabilities array (requires network; conflicts with --offline and --reproducible) |
<!-- cli-referencestop -->

[cyclonedx]: https://cyclonedx.org/
[spdx]: https://spdx.github.io/spdx-spec/v2.3/
[dt]: https://dependencytrack.org/
[sde]: https://reproducible-builds.org/docs/source-date-epoch/

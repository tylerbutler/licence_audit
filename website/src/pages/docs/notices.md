---
layout: ../../layouts/DocsLayout.astro
title: notices
description: Create a third-party licence notices file from your locked dependencies. Use fallback sources when a package contains no licence text.
---

`notices` creates a plain-text third-party licence file for a release. It
lists each locked dependency, and includes its licence text and its
package-specific `NOTICE` attribution. Use [`sbom`](/docs/sbom) to create
the related machine-readable data.

```sh
licence_audit notices                              # to stdout
licence_audit notices --output=THIRD_PARTY_LICENSES.txt
licence_audit notices --scope=all
```

`notices` includes only production dependencies by default. Use
`--scope=all` to add development dependencies. See
[dependency scope](/docs/configuration#dependency-scope) for the rules.
`notices` also validates the `gleam.toml` beside the manifest with
`--scope=all`.

## Dependency filters

Set filters in the file that
[configuration discovery](/docs/configuration#discovery) selects:

```toml
[tools.licence_audit.notices]
include = ["package_a", "package_b"]
exclude = ["package_b"]
```

The table supports only `include` and `exclude`. An unknown key or a
malformed setting causes exit code `2`, and the error names the unknown key.
The command also validates the licence policy in `[tools.licence_audit]`,
including the SPDX syntax of its `allow` and `deny` entries.

If `include` is absent or empty, the command selects all eligible locked
dependencies. A non-empty `include` selects only the packages in it.
`exclude` takes precedence, so the example above selects only `package_a`.

Use exact locked package names, including transitive dependencies. An
unknown name in either list causes an error, even if a scope rule or the
other list removes it. Development-only dependencies are valid names, but
`include` cannot add them under `--scope=prod`. Use `--scope=all` to make
them eligible.

Filters apply to Hex, Git, and path dependencies after the scope selection.
The command does no metadata, source, or cache work for filtered
dependencies. If no packages remain, it writes a file with only the header
and does not open the caches. Filters do not change other commands.

**Compliance risk:** If you exclude a dependency, its licence and
attribution obligations stay. If you distribute the dependency, an
`exclude` entry or an incomplete `include` list can cause a licence
violation. Review the licences and the contents of your release before you
use these filters.

## File contents

The file starts with a header that identifies the source `manifest.toml`.
Two types of sections follow:

- **Licence groups.** Packages with identical licence text share one copy
  of the text, followed by the list of these packages.
- **Notice sections.** Each package-specific `NOTICE` or attribution file is
  copied without changes into its own section.

## Licence text sources

The declared licences come from the locked source: `metadata.config` in the
checksum-verified Hex archive, or `gleam.toml` in the Git package directory
at the locked commit. A newer Hex release or an old `build/packages/`
checkout cannot supply the declaration.

The command downloads each locked Hex or Git package one time, and uses the
download for both the metadata and the notice files, also with `--no-cache`.

`notices` looks for licence text in these sources, in this order. It uses a
later source only when the earlier sources give no licence text.

1. **Source archive** (highest priority). The command uses each `LICENSE`,
   `LICENCE`, or `COPYING` file in the package archive without changes. It
   also keeps each `NOTICE` file. Empty files, and files that contain only
   whitespace, are not licence text, so the command continues to the next
   source.
2. **Declared repository** (Hex packages only). The command follows a
   declared repository link to `github.com`, `codeberg.org`, or
   `gitlab.com`. It finds the version tag, first `v<version>` and then
   `<version>`, and gets the commit SHA of that tag. Annotated tags give
   their underlying commit. A branch with the same name is not a tag. The
   command gets the archive for that commit, not a branch or `HEAD`. It uses
   only the licence text from the repository, not its `NOTICE` files.
3. **Canonical SPDX text.** The command converts declared SPDX identifiers
   and expressions to canonical text from a fixed revision of the SPDX
   License List. It labels these entries with synthetic
   `SPDX-License-List/<id>.txt` paths. It supports expressions with `AND`,
   `OR`, `WITH`, parentheses, or a final `+`. For `OR`, the file includes
   each alternative.

The SPDX fallback uses the same expression syntax as
[`check`](/docs/check#spdx-expressions). Invalid expressions and custom
`LicenseRef-` or `DocumentRef-` references cannot supply canonical text. The
command can still use licence text from the source archive or the
repository for them.

If a temporary error occurs during the repository fallback, `notices`
writes a warning and continues to the SPDX fallback.

For local path dependencies (`source = "local"` in the manifest, or the
older `source = "path"`), `notices` reads the licence files and the declared
licences from the local package. Relative paths start from the directory of
the manifest. The search does not include the generated `build/` directory
of the local package, but it includes intentional source paths such as
`legal/LICENSE`. It skips symbolic links and other files that are not
regular files, also on Windows.

For a Git dependency with a manifest `path`, the command searches only the
selected package subdirectory at the locked commit. Notice files at the root
of the package take precedence over nested files. The command does not
include licence files from the repository root or from sibling packages. If
the package has no licence text, the command uses the SPDX fallback. The
output shows the manifest path. An empty path or `.` selects the repository
root. Absolute paths and paths with `..` components cause an error.

## Failure conditions

`notices` exits `2` if it cannot create a complete file. This occurs when:

- a selected dependency has no licence text after all fallbacks, for example
  a custom `LicenseRef-` licence without canonical text,
- `notices` does not support the source of a dependency,
- a network, archive, checksum, SPDX, or output write error occurs.

Before it uses a Hex tarball, `notices` compares it with its
`outer_checksum`. If the download is corrupt or has changed, the command
stops.

### Source archive limits

The command accepts at most **64 MiB (67,108,864 bytes)** for each archive
download, and **256 MiB (268,435,456 bytes)** of tar data for each
extraction. It accepts an archive at a limit, and rejects an archive that is
one byte larger. These limits apply to Git archives, repository fallback
archives, and Hex archives, including the inner `contents.tar.gz`. All tar
members count towards the limit, also when the command reads only the
licence files. The limits apply to archive sizes, not to total memory use.

The command checks `Content-Length` before it reads the body, and counts the
bytes that it receives. It stops gzip decompression at the tar limit. A
source download has a total deadline of 30 seconds, including connection
setup. The command does not follow redirects for archives.

A download size error shows the byte limit. An oversized, corrupt, or
truncated gzip archive gives an `invalid archive` error. A package source
failure stops the command. A repository fallback failure gives a warning,
and the command continues to the SPDX text.

## Caching

In addition to the shared metadata cache, `notices` keeps the licence
materials that it finds in `notices-v3/` below the
[cache root](/docs/network-and-caching#caching). The pinned SPDX texts and
indexes are in `spdx-v1/`. These caches prevent repeated downloads and
fallback work. `--cache-dir` and `--no-cache` apply to all of them. The
command reads local path dependencies on each run and does not cache them.

A tag lookup expires 24 hours after the command makes it. A read does not
extend this time. After expiry, the command looks up the tag again. If the
tag moved, the command uses the licence text from the new commit. If not, it
reuses the cached licence files for that commit, and does not download the
repository archive again.

Source materials, repository archives for a commit, and pinned SPDX texts
do not expire. A cached result for a package with a repository fallback is
used only if it agrees with the licence files of the checksum-verified
source. If not, the command builds the result again from its cached parts.

If a tag lookup fails, the command writes a warning and uses the declared
SPDX licences. It does not use expired results from the repository, and it
does not cache this reduced result. A later run tries the repository again.
Corrupt cache entries count as misses. The command never caches a failed
network request as a success.

## Flags

<!-- cli-reference -->
Generate a `THIRD_PARTY_NOTICES`-style file for a release from locked dependencies. The file includes the licence text and NOTICE attribution of each package, and writes shared licence text once. Licence text comes from the package source archive, then the declared GitHub, Codeberg, or GitLab repository at the release tag, then the SPDX License List. Configuration supplies only the notices include and exclude filters.

**Usage:**

```
licence_audit notices [--flags]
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
| `--output=<PATH>` | `PATH` |  | Write notices to PATH instead of stdout (alias: -o) |
| `--quiet` | `BOOL` | `false` | Suppress progress output (alias: -q) |
| `--scope=<prod\|all>` | `prod\|all` | `prod` | Dependencies to include: production only, or all (default prod) |
| `--verbose` | `BOOL` | `false` | Show detailed progress output (alias: -v) |
<!-- cli-referencestop -->

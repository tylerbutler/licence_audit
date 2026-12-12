---
layout: ../../layouts/DocsLayout.astro
title: Network and caching
description: Timeouts and retry limits for Hex and OSV.dev requests, and the shared cache that lets later scans skip downloads.
---

Each scan needs package data from Hex and, for vulnerability checks, from
OSV.dev. This page tells how the CLI handles failed requests, and how it
keeps results so that later scans do not download them again.

## Network requests

Each Hex API request attempt times out after 5 seconds. Each archive
download has a total deadline of 30 seconds, including connection setup.
Network errors include the request URL and the available DNS, connection,
or TLS details for IPv4 and IPv6.

### Retries

The CLI retries a failed Hex API or publication request one time. It retries
a failed OSV batch or advisory request up to two times. It retries only after
rate limits, temporary server errors, timeouts, and known connection
failures. It does not retry after TLS verification, invalid input, or decode
errors. Archive downloads do not use these retry limits.

Each request can wait for a total of 30 seconds between attempts. This limit
does not include the timeout of each attempt. The CLI obeys usable
`Retry-After` values (seconds or HTTP dates) and `x-ratelimit-reset`
deadlines. If a deadline is later than the remaining wait time, the request
fails without an early retry. Without a usable deadline, the CLI waits one
second, then two seconds.

After three requests in a row fail all their attempts with a timeout or a
connection failure, the CLI stops sending new requests to that service for
the rest of the command. A successful response resets the count. A rate
limit does not add to it. Hex package and publication requests share one
count, and OSV batch and advisory requests share another. Each command
starts with new counts.

If a required request fails, the result is incomplete and the command exits
`2`. Some data is optional; see [exit codes](/docs/usage#exit-codes).

## Caching

`licence_audit` keeps all its caches below one root directory. See
[cache selection](/docs/environment#cache-selection) for the default
location. Use `--cache-dir=DIR` to select a different root.

Use `--no-cache` to skip cache reads and writes. It does not delete stored
entries, and licence scans still verify checksums. You cannot use
`--no-cache` with `--cache-dir`: the command exits `2`. `--no-cache=false`
is permitted with `--cache-dir`.

All projects and commands share the cache, and concurrent commands can use
it at the same time. In CI, save and restore the cache directory between
jobs, for example with `actions/cache`, `--cache-dir=.hex-cache`, and
`.hex-cache/` as the path to save. Use `--verbose` to see cache hits and
misses.

### Cache contents

The root contains one versioned directory for each cache family:

- `hex-v2/`: Hex API metadata, and metadata from locked sources, keyed by
  checksum or commit.
- `notices-v3/`: licence materials for [`notices`](/docs/notices#caching),
  including repository tag lookups.
- `spdx-v1/`: pinned SPDX indexes, and licence and exception texts.
- `publication-v1/`: Hex [publication checks](/docs/sbom#publication-verification)
  for local SBOM components.

These directory names are internal and can change.

Licence reports, licence checks, `update`, and `sbom --reproducible` share the
metadata from locked archives. Each key includes the package name, the
locked version, and the archive checksum, so these entries do not expire.
The first scan downloads each locked archive, which is larger than an API
response. Later scans reuse the verified metadata.

Default SBOMs use optional metadata from the unversioned Hex package API.
These entries use `name@version` keys and expire after 7 days. Their licence
data can change without a lockfile change. Notices read locked sources
instead. API licences do not change the results of licence reports, licence
checks, `update`, or `notices`.

Repository tag lookups for notices, and checks that find a local package
unpublished, expire after 24 hours. Other entries do not expire.
`licence_audit` does not cache OSV advisories.

### Failures

Each entry is one JSON file. A command writes the entry to a temporary file
and then renames it, so other commands never read a partial entry. You can
copy the cache directory at any time. To clear the cache, delete the
directory.

The CLI saves each successful lookup when it completes. It never saves a
failed lookup. If a later lookup fails, the earlier entries stay, and the
audit continues with the other packages. A corrupt entry counts as a miss.

If a cache operation fails, the command writes a warning to stderr and
continues without that cache. `--quiet` hides the warning. If `--cache-dir`
points to a file, the command warns and runs without a cache.

A failed archive download, checksum verification, or metadata decode cannot
use API licences instead. Optional API metadata can use an older entry if a
refresh fails.

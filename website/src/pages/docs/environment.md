---
layout: ../../layouts/DocsLayout.astro
title: Environment variables
description: Environment controls for the cache location, reproducible timestamps, and colour.
---

This table lists the environment variables that the CLI reads. **Unset**
means that the variable does not exist. **Empty** means that it exists with
the value `""`. The two states are different for `FORCE_COLOR` and `CI`.

| Variable | Effect | Unset, empty, or other values |
|---|---|---|
| `XDG_CACHE_HOME` | If caching is on and `--cache-dir` is not set, a non-empty value selects `<value>/licence_audit/` on all platforms. | Unset or empty: the CLI tries `HOME`. The path does not have to be absolute, and the CLI does not trim whitespace. If the selected path is not usable, the CLI warns and does not try another root. |
| `HOME` | If `XDG_CACHE_HOME` is unset or empty, a non-empty value selects `<value>/.cache/licence_audit/`, also on macOS and Windows. | Unset or empty: Windows uses its user cache directory (see below). Other platforms warn and run without a cache. The path rules are the same as for `XDG_CACHE_HOME`. |
| `LOCALAPPDATA` | Windows only, if no earlier setting selects a root. If `LOCALAPPDATA` and `APPDATA` are both non-empty, Erlang/OTP selects `<LOCALAPPDATA>/licence_audit/Cache/`. | If only `APPDATA` is non-empty: `<APPDATA>/licence_audit/Cache/`. If `APPDATA` is unset or empty, OTP uses `Local/licence_audit/Cache/` below the home directory, even if `LOCALAPPDATA` is set. If the root is not absolute or not available, the CLI warns. |
| `SOURCE_DATE_EPOCH` | With `sbom --reproducible`, a non-negative integer gives the timestamp, in seconds since the Unix epoch (UTC). The timestamp is also part of the content-derived `serialNumber`. | The CLI trims surrounding whitespace. An unset, empty, non-integer, or negative value gives `1970-01-01T00:00:00Z`, with no warning or error. Without `--reproducible`, the CLI ignores this variable and uses the current time. |
| `NO_COLOR` | Any non-empty value turns colour off. This includes `"0"`, `"false"`, and `" "` (the CLI does not trim whitespace). | Unset or empty: no effect. |
| `FORCE_COLOR` | A set value overrides terminal detection, also for pipes. `"0"` or `"false"` (any case) turns colour off. `"2"` and `"3"` request 256-colour and truecolour support. | Unset: no effect. Empty, `"1"`, `"true"`, and all other values turn on basic colour. The CLI does not trim whitespace or reject unknown values. |
| `TERM` | Terminals only. Exactly `"dumb"` turns colour off. A value that contains `"256"` turns colour on. Matching is case-sensitive. | Other values, such as `"xterm"`, have no effect. |
| `COLORTERM` | Terminals only. `"truecolor"` or `"24bit"` (any case) turns colour on. | Other values have no effect. The CLI does not trim whitespace. |
| `CI` | Terminals only. Any set value turns on basic colour, including empty, `"0"`, and `"false"`. | Unset: colour stays off. `CI` cannot turn colour off. |

## Cache selection

The CLI selects the cache root in this order:

1. `--cache-dir=DIR`, which uses `DIR` itself, without `licence_audit/`.
   A relative path starts from the current directory.
2. `XDG_CACHE_HOME`.
3. `HOME`.
4. On Windows, the user cache directory from `LOCALAPPDATA` or `APPDATA`.

Each cache family uses a versioned subdirectory below the root. See
[caching](/docs/network-and-caching#caching) for the cache families,
`--no-cache`, and expiry rules.

On Windows, the last step uses Erlang/OTP's
[`filename:basedir(user_cache, "licence_audit")`](https://www.erlang.org/doc/apps/stdlib/filename.html#basedir/2).
The table gives its behaviour in
[OTP 28](https://github.com/erlang/otp/blob/OTP-28.0/lib/stdlib/src/filename.erl)
and in the pinned
[OTP 29.1.2](https://github.com/erlang/otp/blob/OTP-29.1.2/lib/stdlib/src/filename.erl).
Other OTP versions can select a different path.

## Colour selection

`--color` and its alias `--colour` accept `auto`, `always`, and `never`, in
any case. `always` turns colour on and `never` turns it off. Both override
all the variables in the table.

For `auto`, the CLI uses the first of these checks that gives a result:

1. A non-empty `NO_COLOR`.
2. A set `FORCE_COLOR`.
3. If the stream is not a terminal, no colour. If terminal detection fails,
   the CLI treats the stream as not a terminal.
4. `TERM=dumb`.
5. `COLORTERM`.
6. `TERM` that contains `"256"`.
7. A set `CI`.

If no check gives a result, colour stays off.

The CLI makes this decision separately for stdout and stderr. Reports and
help go to stdout. Help after a usage error, progress messages, and warnings
go to stderr. If you redirect one stream, the colour of the other stream
does not change. `FORCE_COLOR=2` or `3` turns colour on, but the reports can
still use only basic colours.

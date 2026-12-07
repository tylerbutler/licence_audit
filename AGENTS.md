# Copilot instructions for `licence_audit`

## Build, test, and lint commands

- Use `just` recipes for development and CI. Keep shared build, test, website, and release-tool commands in the justfile, not duplicated in workflow steps. Runner installation and GitHub-specific orchestration can stay in workflows.
- Recipes use `mise exec --` with the pinned toolchain by default. CI jobs with separate tool versions install `just` separately and set `LICENCE_AUDIT_TOOLCHAIN=""` for the shared recipes so they use tools already on `PATH`. Preserve minimum-OTP coverage and the website and PR-title jobs' separate Node versions.
- Install deps: `just deps`
- Build CLI escript: `just build` (outputs `./licence_audit`)
- Strict CI-style build: `just build-strict`
- Type-check: `just check`
- Run full tests: `just test`
- Format: `just format`
- Format check: `just format-check`
- Lint: `just glint` (glinter; configured under `[tools.glinter]` in `gleam.toml`, fails only on error-level rules). `just lint` runs format-check + glint.
- Full local CI pass: `just ci`
- Run a single test module: `just test-ffi && mise exec -- gleam test --target erlang -- <module_name>_test`
- Validate the generated SBOM: `just sbom-validate` runs three validators — `cyclonedx-cli`, `sbom-utility`, and cdxgen's `cdx-validate` (runs in CI). `just sbom-score` adds local-only quality scores from `sbom-tools` (CycloneDX 1.6-aware) and `sbomqs`; `just sbom-check` runs both. SBOM tooling is pinned in `.mise.toml` via the `github:` backend (cdxgen ships ~10 binaries, so its entry uses per-platform `asset_pattern` to select `cdx-validate`).

## High-level architecture

- **CLI parsing and action dispatch** is split between `src/licence_audit/cli.gleam` (glint command definitions -> `CliAction`) and `src/licence_audit.gleam` (top-level orchestration in `main`, `execute_action`, and per-action handlers).
- **Audit/check pipeline** (`run_options_with_clients` in `src/licence_audit.gleam`) is:
  1. load+merge policy/config (`config.gleam`, `policy.gleam`)
  2. parse lockfile (`manifest.gleam`)
  3. resolve dependency paths for tree rendering (`manifest.dep_paths`)
  4. fetch Hex metadata (wrapped by `cache.gleam`)
  5. evaluate policy per package + render report tree (`report.gleam`)
  6. run the OSV vulnerability gate for `check --checks=all` (`osv.gleam`); `check --checks=vulns` uses a separate flow without licence metadata or enforcement
- **Subcommand-specific flows**:
  - `update`: `src/licence_audit/update.gleam` discovers licenses and writes `[tools.licence_audit]` via `toml_port.gleam` (`tomlet`-based, comment-preserving edits).
  - `sbom`: `src/licence_audit/sbom.gleam` + `sbom_json.gleam` generate CycloneDX JSON and enforce supported purl sources.
  - `vulns`: `src/licence_audit.gleam` + `osv.gleam` query OSV batch + per-advisory details and render a separate vulnerability report.
- **HTTP clients** for metadata requests use `httpc_adaptive.gleam` over Gun with its internal retries disabled; Gleam owns the retry policy. Archive downloads use a separate Gun transport and share the command's family selection. The IPv6 probe is bounded to one second per unverified host, and IPv4 fallback is sticky for the rest of the command. Do not remove this behavior: removing the adaptive client in #61 reintroduced the repeated IPv6 timeouts fixed by #43. TLS certificate and hostname verification remain enabled.

## Key repository conventions

- Library entry points (`run` and `run_configured`) validate user arguments, then disable caching on the parsed action; on-disk cache behavior is intended for CLI runs, not embedded/library calls.
- `manifest.gleam` keeps non-Hex dependencies in graph data for tree/path context, but license auditing only applies to Hex packages.
- Unsupported sources are handled differently by command:
  - `sbom` fails for unsupported dependency sources (to avoid invalid purls).
  - `vulns` skips unsupported sources and reports the skipped package names.
- Cache failures are non-fatal by design (`cache.gleam`): audits continue, and warnings are deferred/surfaced via progress reporting.
- Progress/log output is managed through `progress.gleam`; user report output is printed first, then deferred progress events are flushed.
- Error mapping and exit semantics are centralized in `error.gleam` (`0` success, `1` enforced gate failure, `2` usage/input/config/network/decode/runtime error classes).
- Add a Trellis changelog fragment (`just change <kind> "<body>"`) only for
  product code changes or user-visible behavior changes. Do not add one for
  documentation, tests, CI, or other internal process changes.
- PR titles use Conventional Commits and are validated in
  `.github/workflows/pr.yml` and `.commitlintrc.json`.
- There is no supported public API — the CLI is the only supported interface.
  Breaking changes to Gleam functions/modules are not considered breaking.
- Bare `licence_audit` runs the non-enforcing licence report by design;
  `licence_audit report` is an optional explicit form with the same options.
  Preserve root scan flags and use `--help` or `-h` for root help.
  Do not flag default scanning or missing-project errors on bare invocation
  as UX defects, or propose help-only root behavior, without a new maintainer
  decision. See `docs/adr/default-report-decision.md` for the accepted ADR.

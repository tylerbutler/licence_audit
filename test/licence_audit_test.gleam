import gleam/list
import gleam/string
import gleeunit
import licence_audit
import licence_audit/cli
import licence_audit/version
import tty

pub fn main() -> Nil {
  gleeunit.main()
}

pub fn help_path_returns_usage_text_test() {
  let licence_audit.RunResult(exit_code, output) = licence_audit.run(["--help"])

  assert exit_code == 0
  assert string.contains(output, "licence_audit")
  assert string.contains(output, "USAGE:")
}

pub fn short_help_path_returns_usage_text_test() {
  let licence_audit.RunResult(exit_code, output) = licence_audit.run(["-h"])

  assert exit_code == 0
  assert string.contains(output, "licence_audit")
  assert string.contains(output, "USAGE:")
}

pub fn version_path_returns_build_version_test() {
  let assert Ok(build_version) = version.build_version()
  let licence_audit.RunResult(exit_code, output) =
    licence_audit.run(["--version"])

  assert exit_code == 0
  assert output == build_version <> "\n"
}

pub fn unknown_option_returns_usage_error_test() {
  let licence_audit.RunResult(exit_code, output) = licence_audit.run(["--wat"])

  assert exit_code == 2
  assert string.contains(output, "wat")
  assert string.contains(output, "Run 'licence_audit --help' for usage.")
}

pub fn quiet_and_verbose_path_returns_usage_error_test() {
  let licence_audit.RunResult(exit_code, output) =
    licence_audit.run(["report", "--quiet", "--verbose"])

  assert exit_code == 2
  assert string.contains(output, "--quiet")
  assert string.contains(output, "--verbose")
}

pub fn usage_error_classes_exit_two_in_embedded_runner_test() {
  use args <- list.each([
    ["unknown-command"],
    ["check", "unexpected"],
    ["check", "--scope=invalid"],
    ["report", "--color=invalid"],
    ["report", "--config=policy.toml", "--ignore-config=true"],
    ["sbom", "--cache-dir=cache", "--no-cache=true"],
  ])
  let result = licence_audit.run(args)
  assert result.exit_code == 2
  assert result.output != ""
}

pub fn missing_path_value_is_not_filled_by_library_cache_override_test() {
  use command <- list.each([[], ["report"]])
  let licence_audit.RunResult(exit_code, output) =
    licence_audit.run(list.append(command, ["--manifest"]))
  assert exit_code == 2
  assert string.contains(output, "manifest")
  assert string.contains(output, "requires a value")
}

pub fn embedded_text_usage_errors_match_cli_diagnostics_test() {
  use args <- list.each([
    ["--wat"],
    ["-x", "check"],
    ["check", "--manifest"],
    ["report", "--quiet", "--verbose"],
    ["vulns", "--color=RaInBoW"],
    ["sbom", "--format=spdx-json", "--license-text"],
    ["report", "--config=policy.toml", "--ignore-config"],
  ])
  let assert Error(message) = cli.execute(args, tty.NoColor, tty.NoColor)
  let result = licence_audit.run(args)
  assert result.exit_code == 2
  assert result.output == message <> "\n"
}

pub fn manifest_value_that_looks_like_help_is_not_help_test() {
  use command <- list.each([[], ["report"]])
  let licence_audit.RunResult(exit_code, output) =
    licence_audit.run(
      list.append(command, ["--manifest", "-h", "--ignore-config"]),
    )
  assert exit_code == 2
  assert string.contains(output, "-h")
  assert !string.contains(output, "USAGE:")
}

import gleam/int
import licence_audit/config
import licence_audit/exception
import licence_audit/hex
import licence_audit/manifest
import licence_audit/osv
import licence_audit/policy
import simplifile

pub type Error {
  Success
  AuditFailed
  MissingPolicy
  Usage(String)
  RuntimeStartup(String)
  RuntimeException(String)
  Config(String)
  Input(String)
  Hex(String)
  Decode(String)
  UnsupportedSourceForSbom(package: String, source: String, detail: String)
  SbomMetadataFailed(package: String, reason: String)
  SbomPublicationFailed(package: String, reason: String)
  SbomSerialNumberFailed
  SbomWriteFailed(path: String, reason: String)
  Osv(String)
  Notices(String)
}

pub fn exit_code(error: Error) -> Int {
  case error {
    Success -> 0
    AuditFailed -> 1
    MissingPolicy -> 2
    Usage(_) -> 2
    RuntimeStartup(_) -> 2
    RuntimeException(_) -> 2
    Config(_) -> 2
    Input(_) -> 2
    Hex(_) -> 2
    Decode(_) -> 2
    UnsupportedSourceForSbom(..) -> 2
    SbomMetadataFailed(..) -> 2
    SbomPublicationFailed(..) -> 2
    SbomSerialNumberFailed -> 2
    SbomWriteFailed(..) -> 2
    Osv(_) -> 2
    Notices(_) -> 2
  }
}

pub fn message(error: Error) -> String {
  case error {
    Success -> ""
    AuditFailed ->
      "Dependency licence audit failed. Review the report above and update the dependency or policy."
    MissingPolicy ->
      "The `check` subcommand requires a non-empty allow list for --checks=licences (default) and --checks=all. Add allow to [tools.licence_audit] in gleam.toml or select a policy file with --config."
    Usage(message) -> message
    RuntimeStartup(reason) -> "Could not start runtime applications: " <> reason
    RuntimeException(reason) -> "Unexpected Erlang exception: " <> reason
    Config(message) -> message
    Input(message) -> message
    Hex(message) -> message
    Decode(message) -> message
    UnsupportedSourceForSbom(package, source, detail) ->
      "Cannot generate purl for package `"
      <> package
      <> "` (source: "
      <> source
      <> ", "
      <> detail
      <> "). SBOM generation supports Hex, GitHub git, and validated local path sources."
    SbomMetadataFailed(package, reason) ->
      "Failed to read reproducible SBOM metadata for "
      <> package
      <> ": "
      <> reason
    SbomPublicationFailed(package, reason) ->
      "Failed to verify Hex publication for local package "
      <> package
      <> ": "
      <> reason
    SbomSerialNumberFailed -> "Failed to generate the SBOM serial number"
    SbomWriteFailed(path, reason) ->
      "Failed to write SBOM to " <> path <> ": " <> reason
    Osv(message) -> message
    Notices(message) -> message
  }
}

pub fn from_osv_error(error: osv.Error) -> Error {
  case error {
    osv.InvalidJson(message) -> Decode(message)
    osv.InvalidResponse(message) -> Decode(message)
    osv.NotFound -> Osv("OSV resource not found")
    osv.RateLimited -> Osv("OSV rate limit exceeded")
    osv.UnexpectedResponse(status) ->
      Osv("OSV returned " <> int.to_string(status))
    osv.NetworkFailure(reason) -> Osv("OSV request failed: " <> reason)
  }
}

pub fn from_policy_error(error: policy.Error) -> Error {
  let policy.MissingPolicy = error
  MissingPolicy
}

pub fn from_exception_error(error: exception.Error) -> Error {
  Config(exception.describe_error(error))
}

pub fn from_config_error(error: config.Error) -> Error {
  case error {
    config.MissingPolicy -> MissingPolicy
    config.MissingPolicySection(path) ->
      Config("Config file " <> path <> " is missing [tools.licence_audit]")
    config.InvalidToml(message) -> Config(message)
    config.InvalidField(field, expected) ->
      Config("Invalid config field " <> field <> ": expected " <> expected)
    config.UnknownField(field) -> Config("Unknown config field " <> field)
    config.InvalidLicenceIdentifier(field, value) ->
      Config(
        "Invalid config field "
        <> field
        <> " entry `"
        <> value
        <> "`: Allow and deny entries must be valid SPDX expressions",
      )
    config.InvalidException(message) -> Config("Invalid config " <> message)
    config.FileReadError(path) -> Input("Could not read " <> path)
  }
}

pub fn from_manifest_error(error: manifest.Error) -> Error {
  case error {
    manifest.InvalidToml(message) -> Decode(message)
    manifest.MissingPackages -> Decode("Manifest is missing packages")
    manifest.MissingDependency(package, dependency) ->
      Input(
        "Invalid manifest package `"
        <> package
        <> "`: dependency "
        <> dependency
        <> " is not locked",
      )
    manifest.InvalidPackageField(package, field, expected) ->
      Decode(
        "Invalid manifest package "
        <> package
        <> " field "
        <> field
        <> ": expected "
        <> expected,
      )
    manifest.FileReadError(path) -> Input("Could not read " <> path)
    manifest.InvalidProductionConfiguration(path) ->
      Config(
        "Invalid production dependency configuration in "
        <> path
        <> ": expected valid TOML with a dependencies table when present",
      )
    manifest.ProductionConfigurationReadFailed(path, reason) ->
      Input(
        "Could not read production dependency configuration from "
        <> path
        <> ": "
        <> simplifile.describe_error(reason),
      )
    manifest.ManifestNotFound(directory, filename) ->
      Input(
        filename
        <> " not found in "
        <> directory
        <> "\nRun 'gleam deps download', or use --manifest=PATH.",
      )
  }
}

pub fn from_hex_error(error: hex.Error) -> Error {
  case error {
    hex.InvalidJson(message) -> Decode(message)
    hex.InvalidMetadata(message) -> Decode(message)
    hex.NotFound -> Hex("Hex package not found")
    hex.RateLimited -> Hex("Hex.pm rate limit exceeded")
    hex.UnexpectedResponse(status) ->
      Hex("Hex.pm returned " <> int.to_string(status))
    hex.NetworkFailure(reason) -> Hex("Hex.pm request failed: " <> reason)
  }
}

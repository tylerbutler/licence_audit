import gleam/dict
import gleam/list
import gleam/option
import gleam/result
import gleam/string
import gleeunit/should
import licence_audit/manifest
import simplifile

const manifest_fixture =
  "# Minimal Gleam lockfile fixture for licence audit manifest parsing.\npackages = [\n  { name = \"gleam_stdlib\", version = \"1.0.0\", build_tools = [\"gleam\"], requirements = [], otp_app = \"gleam_stdlib\", source = \"hex\", outer_checksum = \"AAAA\" },\n  { name = \"argv\", version = \"1.1.0\", build_tools = [\"gleam\"], requirements = [], otp_app = \"argv\", source = \"hex\", outer_checksum = \"BBBB\" },\n  { name = \"local_dep\", version = \"0.1.0\", build_tools = [\"gleam\"], requirements = [], source = \"path\", path = \"../local_dep\" },\n  { name = \"git_dep\", version = \"2.0.0\", build_tools = [\"gleam\"], requirements = [], source = \"git\", repo = \"https://example.invalid/git_dep\" },\n]\n\n[requirements]\ngleam_stdlib = { version = \">= 1.0.0 and < 2.0.0\" }\n"

fn audit_fixture(input: String) -> String {
  input
  |> string.replace("AAAA", string.repeat("A", 64))
  |> string.replace("BBBB", string.repeat("B", 64))
  |> string.replace(
    "source = \"hex\", requirements",
    "source = \"hex\", outer_checksum = \""
      <> string.repeat("A", 64)
      <> "\", requirements",
  )
}

pub fn parse_returns_only_hex_packages_and_skipped_packages_test() {
  let assert Ok(parsed) = manifest.parse(audit_fixture(manifest_fixture))

  should.equal(parsed.packages, [
    manifest.Package(
      name: "gleam_stdlib",
      version: "1.0.0",
      requirements: [],
      outer_checksum: string.repeat("A", 64),
    ),
    manifest.Package(
      name: "argv",
      version: "1.1.0",
      requirements: [],
      outer_checksum: string.repeat("B", 64),
    ),
  ])
  should.equal(list.length(parsed.skipped_packages), 2)
  should.equal(parsed.direct_names, ["gleam_stdlib"])
}

pub fn parse_errors_when_packages_is_missing_test() {
  let assert Error(error) = manifest.parse("[requirements]\n")

  should.equal(error, manifest.MissingPackages)
}

pub fn audit_and_vulnerability_loaders_reject_missing_graph_targets_test() {
  let root = "build/manifest-missing-target-test"
  let file = root <> "/manifest.toml"
  let assert Ok(_) = simplifile.create_directory_all(root)
  list.each(
    [
      #(
        "packages = []\n[requirements]\nmissing_root = \"1.0.0\"\n",
        manifest.MissingDependency("root", "missing_root"),
      ),
      #(
        "packages = [{name = \"context\", version = \"1.0.0\", source = \"path\", requirements = [\"missing_leaf\"]}]\n[requirements]\ncontext = \"1.0.0\"\n",
        manifest.MissingDependency("context", "missing_leaf"),
      ),
    ],
    fn(example) {
      let assert Ok(_) = simplifile.write(file, example.0)
      should.equal(manifest.parse(example.0), Error(example.1))
      should.equal(manifest.load_vulns(file), Error(example.1))
    },
  )
  let assert Ok(_) = simplifile.delete(file)
  let assert Ok(_) = simplifile.delete(root)
}

pub fn all_loaders_accept_genuinely_empty_graphs_test() {
  let root = "build/manifest-empty-graph-test"
  let file = root <> "/manifest.toml"
  let assert Ok(_) = simplifile.create_directory_all(root)
  let assert Ok(_) = simplifile.write(file, "packages = []\n[requirements]\n")
  list.each(load_results(file), should.equal(_, Ok(Nil)))
  let assert Ok(_) = simplifile.delete(file)
  let assert Ok(_) = simplifile.delete(root)
}

pub fn parse_errors_on_malformed_toml_test() {
  let assert Error(error) = manifest.parse("packages = [")

  case error {
    manifest.InvalidToml(_) -> Nil
    _ -> panic as "expected InvalidToml"
  }
}

pub fn parse_errors_when_package_field_has_wrong_type_test() {
  let input =
    "packages = [{ name = 42, version = \"1.0.0\", source = \"hex\" }]\n"
  let assert Error(error) = manifest.parse(input)

  case error {
    manifest.InvalidPackageField(
      package: "<unknown>",
      field: "name",
      expected: "String",
    ) -> Nil
    _ -> panic as "expected InvalidPackageField for package name"
  }
}

pub fn load_reads_manifest_from_file_test() {
  let assert Ok(parsed) = manifest.load("test/fixtures/manifest.toml")

  should.equal(list.length(parsed.skipped_packages), 2)
}

pub fn directory_and_file_inputs_share_all_manifest_loaders_test() -> Nil {
  use directory <- list.each([
    "test/fixtures/config_discovery/project",
    "test/fixtures/config_discovery/project/",
    "test/fixtures/config_discovery/project/.",
  ])
  let file = "test/fixtures/config_discovery/project/manifest.toml"
  let assert Ok(_) = manifest.load(file)
  let assert Ok(_) = manifest.load_sbom(file)
  let assert Ok(_) = manifest.load_vulns(file)
  should.equal(manifest.load(directory), manifest.load(file))
  should.equal(manifest.load_sbom(directory), manifest.load_sbom(file))
  should.equal(manifest.load_vulns(directory), manifest.load_vulns(file))
}

pub fn missing_manifest_names_directory_without_parent_search_test() -> Nil {
  let root = "build/manifest-missing-directory"
  let directory = root <> "/child"
  let assert Ok(_) = simplifile.create_directory_all(directory)
  let assert Ok(_) = simplifile.write(root <> "/manifest.toml", "packages = []")
  list.each([directory, directory <> "/manifest.toml"], fn(input) {
    let expected = Error(manifest.ManifestNotFound(directory, "manifest.toml"))
    list.each(load_results(input), should.equal(_, expected))
  })
  let assert Ok(_) = simplifile.delete(root <> "/manifest.toml")
  let assert Ok(_) = simplifile.delete(directory)
  let assert Ok(_) = simplifile.delete(root)
  Nil
}

pub fn missing_explicit_manifest_names_its_directory_test() -> Nil {
  let input = "test/fixtures/absent-manifest-directory/custom.toml"
  let expected =
    Error(manifest.ManifestNotFound(
      "test/fixtures/absent-manifest-directory",
      "custom.toml",
    ))
  list.each(load_results(input), should.equal(_, expected))
}

pub fn non_directory_ancestor_is_not_a_missing_manifest_test() -> Nil {
  let input = "test/fixtures/manifest.toml/manifest.toml"
  let expected = Error(manifest.FileReadError(input))
  list.each(load_results(input), should.equal(_, expected))
}

pub fn unreadable_manifest_is_not_a_missing_manifest_test() -> Nil {
  let directory = "build/manifest-unreadable-directory"
  let file = directory <> "/manifest.toml"
  let assert Ok(_) = simplifile.create_directory_all(directory)
  let assert Ok(_) = simplifile.write(file, "packages = []")
  let assert Ok(_) = simplifile.set_permissions_octal(file, 0o000)
  let probe = simplifile.read(file)
  let results = load_results(directory)
  let assert Ok(_) = simplifile.set_permissions_octal(file, 0o600)
  let assert Ok(_) = simplifile.delete(file)
  let assert Ok(_) = simplifile.delete(directory)
  case probe {
    Ok(_) -> Nil
    Error(_) -> {
      let expected = Error(manifest.FileReadError(file))
      list.each(results, should.equal(_, expected))
    }
  }
}

pub fn malformed_directory_manifest_keeps_decode_error_test() -> Nil {
  let directory = "build/manifest-invalid-directory"
  let file = directory <> "/manifest.toml"
  let assert Ok(_) = simplifile.create_directory_all(directory)
  let assert Ok(_) = simplifile.write(file, "packages = [")
  let expected = Error(manifest.InvalidToml("Invalid TOML"))
  list.each(load_results(directory), should.equal(_, expected))
  let assert Ok(_) = simplifile.delete(file)
  let assert Ok(_) = simplifile.delete(directory)
  Nil
}

fn load_results(input: String) -> List(Result(Nil, manifest.Error)) {
  [
    manifest.load(input) |> result.replace(Nil),
    manifest.load_sbom(input) |> result.replace(Nil),
    manifest.load_vulns(input) |> result.replace(Nil),
  ]
}

pub fn audit_requires_hex_checksum_but_not_skipped_source_fields_test() {
  let input =
    "packages = [
  { name = \"hex_dep\", version = \"1.0.0\", source = \"hex\" },
  { name = \"git_dep\", version = \"2.0.0\", source = \"git\" },
]"
  should.equal(
    manifest.parse(input),
    Error(manifest.InvalidPackageField("hex_dep", "outer_checksum", "String")),
  )
  let assert Ok(parsed) =
    manifest.parse(string.replace(
      input,
      "source = \"hex\"",
      "source = \"hex\", outer_checksum = \"" <> string.repeat("a", 64) <> "\"",
    ))
  should.equal(list.length(parsed.packages), 1)
  should.equal(parsed.skipped_packages, [
    manifest.SkippedPackage(
      name: "git_dep",
      version: "2.0.0",
      source: "git",
      requirements: [],
    ),
  ])
}

pub fn sbom_requires_source_specific_fields_test() {
  let hex_input =
    "packages = [{ name = \"hex_dep\", version = \"1.0.0\", source = \"hex\" }]"
  let git_input =
    "packages = [{ name = \"git_dep\", version = \"2.0.0\", source = \"git\", repo = \"https://example.invalid/git_dep\" }]"
  should.equal(
    manifest.sbom_entries(hex_input),
    Error(manifest.InvalidPackageField("hex_dep", "outer_checksum", "String")),
  )
  should.equal(
    manifest.sbom_entries(git_input),
    Error(manifest.InvalidPackageField("git_dep", "commit", "String")),
  )
}

pub fn sbom_local_fixture_preserves_path_provenance_test() {
  let assert Ok(parsed) =
    manifest.load_sbom("test/fixtures/manifest_path_dep.toml")
  let assert [_, local] = parsed.entries
  should.equal(
    local,
    manifest.SbomEntry(
      name: "local_dep",
      version: "0.1.0",
      requirements: [],
      provenance: manifest.PathProvenance("../local_dep"),
    ),
  )
  should.equal(parsed.root_requirements, ["gleam_stdlib", "local_dep"])
}

pub fn local_and_path_alias_share_provenance_and_field_errors_test() {
  list.each(["local", "path"], fn(source) {
    let prefix =
      "packages = [{ name = \"local_dep\", version = \"0.1.0\", source = \""
      <> source
      <> "\", requirements = [\"hex_dep\"]"
    let assert Ok(parsed) =
      manifest.sbom_entries(prefix <> ", path = \"../local dep\" }]")
    let assert [entry] = parsed.entries
    should.equal(entry.requirements, ["hex_dep"])
    should.equal(entry.provenance, manifest.PathProvenance("../local dep"))
    list.each(["", ", path = 42"], fn(path_field) {
      should.equal(
        manifest.sbom_entries(prefix <> path_field <> " }]"),
        Error(manifest.InvalidPackageField("local_dep", "path", "String")),
      )
    })
  })
}

pub fn local_dependencies_remain_in_audit_graph_and_skipped_summary_test() {
  let assert Ok(parsed) = manifest.load("test/fixtures/manifest_path_dep.toml")
  should.equal(parsed.skipped_packages, [
    manifest.SkippedPackage("local_dep", "0.1.0", "local", []),
  ])
  should.equal(
    dict.get(manifest.dep_paths(parsed), "local_dep"),
    Ok([
      "local_dep",
    ]),
  )
  let assert Ok(vulns) =
    manifest.load_vulns("test/fixtures/manifest_path_dep.toml")
  let assert [_, local] = vulns.entries
  should.equal(local.provenance, manifest.PathProvenance("../local_dep"))
}

pub fn audit_and_sbom_share_common_field_errors_test() {
  let input =
    "packages = [{ name = \"hex_dep\", version = \"1.0.0\", source = \"hex\", requirements = [42] }]"
  let expected =
    manifest.InvalidPackageField("hex_dep", "requirements", "String")
  let assert Error(audit_error) = manifest.parse(input)
  let assert Error(sbom_error) = manifest.sbom_entries(input)
  should.equal(audit_error, expected)
  should.equal(sbom_error, expected)
}

const path_fixture =
  "packages = [
  { name = \"app_a\", version = \"1.0.0\", source = \"hex\", requirements = [\"lib_b\", \"git_dep\"] },
  { name = \"lib_b\", version = \"2.0.0\", source = \"hex\", requirements = [\"lib_c\"] },
  { name = \"lib_c\", version = \"3.0.0\", source = \"hex\", requirements = [] },
  { name = \"git_dep\", version = \"0.1.0\", source = \"git\", requirements = [\"lib_c\"] },
  { name = \"orphan\", version = \"0.0.1\", source = \"hex\", requirements = [] },
]

[requirements]
app_a = { version = \">= 1.0.0\" }
"

pub fn dep_paths_reconstructs_direct_and_transitive_chains_test() {
  let assert Ok(parsed) = manifest.parse(audit_fixture(path_fixture))
  let paths = manifest.dep_paths(parsed)

  should.equal(dict.get(paths, "app_a"), Ok(["app_a"]))
  should.equal(dict.get(paths, "lib_b"), Ok(["app_a", "lib_b"]))
  should.equal(dict.get(paths, "lib_c"), Ok(["app_a", "lib_b", "lib_c"]))
  should.equal(dict.get(paths, "git_dep"), Ok(["app_a", "git_dep"]))
  // Orphan packages (unreachable from any direct dep) are omitted.
  should.equal(dict.get(paths, "orphan"), Error(Nil))
}

pub fn parse_preserves_direct_requirements_and_package_edges_test() {
  let assert Ok(parsed) = manifest.parse(audit_fixture(path_fixture))
  should.equal(parsed.direct_names, ["app_a"])
  let assert Ok(app) = list.find(parsed.packages, fn(p) { p.name == "app_a" })
  let assert Ok(lib) = list.find(parsed.packages, fn(p) { p.name == "lib_b" })
  should.equal(app.requirements, ["lib_b", "git_dep"])
  should.equal(lib.requirements, ["lib_c"])
}

pub fn sbom_entries_returns_hex_provenance_test() {
  let assert Ok(contents) =
    simplifile.read("test/fixtures/manifest_github_git.toml")
  let assert Ok(parsed) = manifest.sbom_entries(contents)

  let assert [first, _] = parsed.entries
  should.equal(first.name, "gleam_stdlib")
  should.equal(first.version, "1.0.0")
  should.equal(first.requirements, [])
  should.equal(
    first.provenance,
    manifest.HexProvenance(
      outer_checksum: "0C5506589DF4C63DF5D6FFBB834562D6865C6C2AEE0019D7B37886BD6D128141",
      inner_checksum: option.None,
    ),
  )
}

pub fn sbom_entries_captures_optional_inner_checksum_test() {
  let input =
    "packages = [
  { name = \"foo\", version = \"1.0.0\", source = \"hex\", outer_checksum = \"AAAA\", inner_checksum = \"BBBB\" },
]

[requirements]
foo = { version = \">= 1.0.0\" }
"
  let assert Ok(parsed) = manifest.sbom_entries(audit_fixture(input))
  let assert [entry] = parsed.entries
  should.equal(
    entry.provenance,
    manifest.HexProvenance(
      outer_checksum: string.repeat("A", 64),
      inner_checksum: option.Some(string.repeat("B", 64)),
    ),
  )
}

pub fn sbom_rejects_malformed_hex_checksums_test() {
  list.each(["outer_checksum", "inner_checksum"], fn(field) {
    list.each(
      ["\"oops\"", "\"\"", "\"" <> string.repeat("g", 64) <> "\"", "42"],
      fn(value) {
        let input =
          "packages = [{ name = \"widget\", version = \"1.0.0\", source = \"hex\", "
          <> case field {
            "inner_checksum" ->
              "outer_checksum = \"" <> string.repeat("a", 64) <> "\", "
            _ -> ""
          }
          <> field
          <> " = "
          <> value
          <> " }]"
        let assert Error(manifest.InvalidPackageField(package, actual_field, _)) =
          manifest.sbom_entries(input)
        should.equal(#(package, actual_field), #("widget", field))
      },
    )
  })
}

pub fn sbom_entries_returns_git_provenance_test() {
  let assert Ok(contents) =
    simplifile.read("test/fixtures/manifest_github_git.toml")
  let assert Ok(parsed) = manifest.sbom_entries(contents)

  let assert [_, second] = parsed.entries
  should.equal(second.name, "gluegun")
  should.equal(second.version, "0.1.0")
  should.equal(second.requirements, ["gleam_stdlib"])
  should.equal(
    second.provenance,
    manifest.GitProvenance(
      repo: "https://github.com/tylerbutler/gluegun",
      commit: "fa4c8ee919138fc8ffddd2642165a89654e61999",
      path: option.None,
    ),
  )
}

pub fn sbom_entries_exposes_root_requirements_test() {
  let assert Ok(contents) =
    simplifile.read("test/fixtures/manifest_github_git.toml")
  let assert Ok(parsed) = manifest.sbom_entries(contents)

  should.equal(parsed.root_requirements, ["gleam_stdlib", "gluegun"])
}

pub fn git_path_preserves_manifest_spelling_test() {
  let assert Ok(contents) =
    simplifile.read("test/fixtures/manifest_git_subdirectories.toml")
  let assert Ok(parsed) = manifest.sbom_entries(contents)
  let assert [entry, _] = parsed.entries
  should.equal(
    entry.provenance,
    manifest.GitProvenance(
      "https://github.com/example/beryl",
      "abcdef",
      option.Some("./packages/beryl_protocol/"),
    ),
  )
  should.equal(
    manifest.git_subdirectory(option.Some("./packages/beryl_protocol/")),
    Ok("packages/beryl_protocol"),
  )
}

pub fn git_path_rejects_wrong_type_and_unsafe_directories_test() {
  list.each(
    [
      "123",
      "\"../outside\"",
      "\"packages/../sibling\"",
      "\"/absolute\"",
      "\"C:/absolute\"",
      "\"packages\\\\\\\\dep\"",
    ],
    fn(path) {
      let input =
        "packages = [{ name = \"dep\", version = \"1.0.0\", source = \"git\", repo = \"https://github.com/example/dep\", commit = \"abc\", path = "
        <> path
        <> " }]"
      let assert Error(manifest.InvalidPackageField("dep", "path", _)) =
        manifest.sbom_entries(input)
    },
  )
}

pub fn git_root_directory_spellings_test() {
  list.each(
    [option.None, option.Some(""), option.Some("."), option.Some("./")],
    fn(path) { should.equal(manifest.git_subdirectory(path), Ok("")) },
  )
}

pub fn git_cache_identity_includes_original_subdirectory_test() {
  let root = manifest.git_source_identity("repo", "commit", option.None)
  let protocol =
    manifest.git_source_identity(
      "repo",
      "commit",
      option.Some("packages/beryl_protocol"),
    )
  let sibling =
    manifest.git_source_identity(
      "repo",
      "commit",
      option.Some("packages/beryl_sibling"),
    )
  should.equal(root, "git:repo@commit")
  assert root != protocol
  assert protocol != sibling
  assert string.contains(protocol, "\"packages/beryl_protocol\"")
}

pub fn immutable_metadata_keys_separate_locked_sources_test() {
  let entry =
    manifest.SbomEntry(
      "dep",
      "1.0.0",
      [],
      manifest.HexProvenance(string.repeat("a", 64), option.None),
    )
  let assert Ok(key) = manifest.immutable_metadata_key(entry)
  should.equal(
    manifest.immutable_metadata_key(
      manifest.SbomEntry(
        ..entry,
        provenance: manifest.HexProvenance(string.repeat("A", 64), option.None),
      ),
    ),
    Ok(key),
  )
  let assert Ok(next_version_key) =
    manifest.immutable_metadata_key(
      manifest.SbomEntry(..entry, version: "2.0.0"),
    )
  assert next_version_key != key
  let git =
    manifest.SbomEntry(
      ..entry,
      provenance: manifest.GitProvenance("repo", "commit", option.None),
    )
  let assert Ok(git_key) = manifest.immutable_metadata_key(git)
  assert git_key != key
  let assert Ok(subdirectory_key) =
    manifest.immutable_metadata_key(
      manifest.SbomEntry(
        ..git,
        provenance: manifest.GitProvenance(
          "repo",
          "commit",
          option.Some("packages/dep"),
        ),
      ),
    )
  assert subdirectory_key != git_key
  should.equal(
    manifest.immutable_metadata_key(
      manifest.SbomEntry(..entry, provenance: manifest.PathProvenance("local")),
    ),
    Error(Nil),
  )
}

const scope_fixture =
  "packages = [
  { name = \"app_a\", version = \"1.0.0\", source = \"hex\", requirements = [\"lib_b\"] },
  { name = \"lib_b\", version = \"2.0.0\", source = \"hex\", requirements = [\"shared\"] },
  { name = \"test_helper\", version = \"1.0.0\", source = \"hex\", requirements = [\"shared\"] },
  { name = \"shared\", version = \"3.0.0\", source = \"hex\", requirements = [] },
]

[requirements]
app_a = { version = \">= 1.0.0\" }
test_helper = { version = \">= 1.0.0\" }
"

pub fn prod_direct_names_reads_dependencies_table_test() {
  let input =
    "[dependencies]\napp_a = \">= 1.0.0\"\n\n[dev_dependencies]\ntest_helper = \">= 1.0.0\"\n"
  should.equal(manifest.prod_direct_names(input), Ok(["app_a"]))
}

pub fn prod_direct_names_missing_table_is_empty_test() {
  should.equal(manifest.prod_direct_names("name = \"x\"\n"), Ok([]))
}

pub fn prod_direct_names_empty_table_is_empty_test() {
  should.equal(manifest.prod_direct_names("[dependencies]\n"), Ok([]))
}

pub fn prod_direct_names_non_table_is_error_test() {
  should.equal(manifest.prod_direct_names("dependencies = []\n"), Error(Nil))
}

pub fn prod_direct_names_malformed_is_error_test() {
  should.equal(manifest.prod_direct_names("packages = ["), Error(Nil))
}

pub fn production_seed_loads_names_and_falls_back_only_for_missing_file_test() {
  let root = "build/manifest-production-seed-test"
  let assert Ok(_) = simplifile.create_directory_all(root)
  let assert Ok(_) =
    simplifile.write(
      "[dependencies]\napp_a = \"1.0.0\"\n[dev-dependencies]\ntest_helper = \"1.0.0\"",
      to: root <> "/gleam.toml",
    )
  should.equal(manifest.resolve_prod_seed(root, ["test_helper"]), Ok(["app_a"]))
  let assert Ok(_) =
    simplifile.write("name = \"app\"", to: root <> "/gleam.toml")
  should.equal(manifest.resolve_prod_seed(root, ["test_helper"]), Ok([]))
  let assert Ok(_) = simplifile.delete(root <> "/gleam.toml")
  should.equal(
    manifest.resolve_prod_seed(root, ["app_a", "test_helper"]),
    Ok(["app_a", "test_helper"]),
  )
  let assert Ok(_) = simplifile.delete(root)
}

pub fn production_seed_rejects_invalid_and_unreadable_files_test() {
  let root = "build/manifest-production-seed-error-test"
  let path = root <> "/gleam.toml"
  let assert Ok(_) = simplifile.create_directory_all(root)
  list.each(["dependencies = []", "packages = ["], fn(contents) {
    let assert Ok(_) = simplifile.write(contents, to: path)
    should.equal(
      manifest.resolve_prod_seed(root, ["app_a"]),
      Error(manifest.InvalidProductionConfiguration(path)),
    )
  })
  let assert Ok(_) = simplifile.delete(path)
  let assert Ok(_) = simplifile.create_directory_all(path)
  let assert Error(reason) = simplifile.read(path)
  should.equal(
    manifest.resolve_prod_seed(root, ["app_a"]),
    Error(manifest.ProductionConfigurationReadFailed(path, reason)),
  )
  let assert Ok(_) = simplifile.delete(root)
}

pub fn dep_scopes_classifies_prod_wins_test() {
  let assert Ok(locked) = manifest.parse(audit_fixture(scope_fixture))
  let scopes = manifest.dep_scopes(locked, ["app_a"])

  should.equal(dict.get(scopes, "app_a"), Ok(manifest.Prod))
  should.equal(dict.get(scopes, "lib_b"), Ok(manifest.Prod))
  should.equal(dict.get(scopes, "shared"), Ok(manifest.Prod))
  should.equal(dict.get(scopes, "test_helper"), Ok(manifest.Dev))
}

pub fn production_paths_ignore_shorter_development_paths_test() {
  let assert Ok(locked) = manifest.parse(audit_fixture(scope_fixture))
  let paths = manifest.dep_paths_from(locked, ["app_a"])
  should.equal(dict.get(paths, "app_a"), Ok(["app_a"]))
  should.equal(dict.get(paths, "lib_b"), Ok(["app_a", "lib_b"]))
  should.equal(dict.get(paths, "shared"), Ok(["app_a", "lib_b", "shared"]))
  should.equal(dict.get(paths, "test_helper"), Error(Nil))
  should.equal(
    dict.get(manifest.dep_paths(locked), "shared"),
    Ok(["test_helper", "shared"]),
  )
  should.equal(manifest.dep_paths_from(locked, []), dict.new())
}

pub fn production_paths_keep_non_hex_and_transitive_direct_dependencies_test() {
  let input =
    "packages = [
  { name = \"app_a\", version = \"1.0.0\", source = \"hex\", requirements = [\"lib_b\"] },
  { name = \"lib_b\", version = \"2.0.0\", source = \"path\", requirements = [\"test_helper\"] },
  { name = \"test_helper\", version = \"1.0.0\", source = \"hex\", requirements = [\"shared\"] },
  { name = \"shared\", version = \"3.0.0\", source = \"hex\", requirements = [] },
]

[requirements]
app_a = \"1.0.0\"
test_helper = \"1.0.0\"
"
  let assert Ok(locked) = manifest.parse(audit_fixture(input))
  let paths = manifest.dep_paths_from(locked, ["app_a", "missing"])
  should.equal(dict.get(paths, "lib_b"), Ok(["app_a", "lib_b"]))
  should.equal(
    dict.get(paths, "shared"),
    Ok(["app_a", "lib_b", "test_helper", "shared"]),
  )
  should.equal(dict.get(paths, "missing"), Error(Nil))
  should.equal(
    dict.get(manifest.dep_paths(locked), "shared"),
    Ok(["test_helper", "shared"]),
  )
}

pub fn dep_scopes_all_prod_fallback_test() {
  let assert Ok(locked) = manifest.parse(audit_fixture(scope_fixture))
  let scopes = manifest.dep_scopes(locked, locked.direct_names)

  should.equal(dict.get(scopes, "app_a"), Ok(manifest.Prod))
  should.equal(dict.get(scopes, "test_helper"), Ok(manifest.Prod))
  should.equal(dict.get(scopes, "shared"), Ok(manifest.Prod))
}

pub fn scope_label_test() {
  should.equal(manifest.scope_label(manifest.Prod), "prod")
  should.equal(manifest.scope_label(manifest.Dev), "dev")
}

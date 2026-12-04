import gleam/dynamic/decode
import gleam/json
import gleam/list
import gleam/string
import gleeunit/should
import licence_audit
import licence_audit/hex
import licence_audit/notice
import licence_audit/osv
import licence_audit/progress
import licence_audit/source_archive
import licence_audit/source_archive_test
import licence_audit/test_policy
import simplifile

const project_header = "name = \"scope_fixture\"\nversion = \"1.0.0\"\n"

const dev_dependencies = "[dev-dependencies]\ndev_dep = \"1.0.0\"\n"

fn archive() -> BitArray {
  let assert Ok(bytes) =
    simplifile.read_bits("test/fixtures/notices/archive_fixture/hex.tar")
  bytes
}

fn write_project(name: String, project: String, mixed: Bool) -> String {
  let packages = [
    #("dev_dep", ["dev_leaf", "shared"]),
    #("dev_leaf", []),
    #("shared", []),
  ]
  let packages = case mixed {
    False -> packages
    True -> [#("prod_dep", ["shared"]), ..packages]
  }
  let direct_names = case mixed {
    False -> ["dev_dep"]
    True -> ["dev_dep", "prod_dep"]
  }
  write_graph_project(name, project, packages, direct_names, fn(_) { archive() })
}

fn write_graph_project(
  name: String,
  project: String,
  packages: List(#(String, List(String))),
  direct_names: List(String),
  archive_for: fn(String) -> BitArray,
) -> String {
  let root = "build/tmp/scope-185-" <> name
  let assert Ok(_) = simplifile.create_directory_all(root)
  let assert Ok(_) =
    simplifile.write(root <> "/gleam.toml", project_header <> project)
  let entries =
    list.map(packages, fn(package) {
      let assert Ok(checksum) =
        source_archive.sha256_hex(archive_for(package.0))
      "{ name = \""
      <> package.0
      <> "\", version = \"1.0.0\", source = \"hex\", outer_checksum = \""
      <> checksum
      <> "\", requirements = ["
      <> string.join(
        list.map(package.1, fn(name) { "\"" <> name <> "\"" }),
        ",",
      )
      <> "] }"
    })
  let requirements =
    list.map(direct_names, fn(name) { name <> " = \"1.0.0\"\n" })
    |> string.concat
  let manifest_path = root <> "/manifest.toml"
  let assert Ok(_) =
    simplifile.write(
      manifest_path,
      "packages = ["
        <> string.join(entries, ",")
        <> "]\n[requirements]\n"
        <> requirements,
    )
  manifest_path
}

fn cleanup(manifest_path: String) -> Nil {
  let assert Ok(_) =
    simplifile.delete(string.replace(manifest_path, "/manifest.toml", ""))
  Nil
}

fn no_clients() -> licence_audit.Clients {
  licence_audit.Clients(
    fetcher: fn(_) { panic as "excluded packages must not fetch metadata" },
    publication_fetcher: fn(_, _) {
      panic as "scope commands must not verify local publication"
    },
    osv_batch_fetcher: fn(_) { panic as "excluded packages must not query OSV" },
    osv_detail_fetcher: fn(_) {
      panic as "excluded packages must not fetch advisories"
    },
    notice_clients: notice.Clients(
      fetch_hex_tarball: fn(_, _) {
        panic as "excluded packages must not fetch archives"
      },
      fetch_git_archive: fn(_, _) {
        panic as "excluded packages must not fetch Git archives"
      },
      resolve_commit: fn(_, _) {
        panic as "excluded packages must not resolve tags"
      },
      fetch_repo_archive: fn(_, _) {
        panic as "excluded packages must not fetch repositories"
      },
      fetch_spdx_index: fn(_) {
        panic as "excluded packages must not fetch SPDX indexes"
      },
      fetch_spdx: fn(_) { panic as "excluded packages must not fetch SPDX text" },
    ),
  )
}

fn selected_clients(names: List(String)) -> licence_audit.Clients {
  licence_audit.Clients(
    publication_fetcher: no_clients().publication_fetcher,
    fetcher: fn(name) {
      assert list.contains(names, name)
      Ok(hex.licences_only(["Apache-2.0"]))
    },
    osv_batch_fetcher: fn(purls) {
      should.equal(
        purls,
        list.map(names, fn(name) { "pkg:hex/" <> name <> "@1.0.0" }),
      )
      Ok(
        list.map(purls, fn(purl) {
          osv.BatchEntry(purl: purl, vuln_ids: ["CVE-SCOPE"])
        }),
      )
    },
    osv_detail_fetcher: fn(id) {
      should.equal(id, "CVE-SCOPE")
      Ok(
        osv.Vulnerability(
          aliases: [],
          id: id,
          summary: "scope fixture advisory",
          severity: osv.High,
          scores: [],
          affected: [],
        ),
      )
    },
    notice_clients: notice.Clients(
      ..no_clients().notice_clients,
      fetch_hex_tarball: fn(name, _) {
        assert list.contains(names, name)
        Ok(archive())
      },
    ),
  )
}

fn run(
  manifest_path: String,
  args: List(String),
  clients: licence_audit.Clients,
) -> licence_audit.RunResult {
  licence_audit.run_configured(
    list.append(args, ["--manifest=" <> manifest_path]),
    clients,
    progress.disabled(),
  ).0
}

fn component_scopes(output: String) -> List(#(String, String)) {
  let component = {
    use name <- decode.field("name", decode.string)
    use scope <- decode.field("scope", decode.string)
    decode.success(#(name, scope))
  }
  let components_decoder = {
    use components <- decode.field("components", decode.list(component))
    decode.success(components)
  }
  let assert Ok(components) = json.parse(output, components_decoder)
  components
}

pub fn dev_only_and_empty_production_tables_filter_all_commands_test() {
  use #(name, project) <- list.each([
    #("dev-only", dev_dependencies),
    #("empty-table", "[dependencies]\n" <> dev_dependencies),
  ])
  let manifest_path = write_project(name, project, False)
  list.each(
    [
      ["--ignore-config", "--scope=prod"],
      ["report", "--ignore-config", "--scope=prod"],
      ["check", test_policy.flag(["MIT"], []), "--scope=prod"],
      [
        "check",
        test_policy.flag(["MIT"], []),
        "--scope=prod",
        "--checks=all",
      ],
      ["check", "--ignore-config", "--checks=vulns", "--scope=prod"],
      ["vulns", "--ignore-config", "--scope=prod"],
      ["notices", "--ignore-config"],
      ["notices", "--ignore-config", "--scope=prod"],
    ],
    fn(args) {
      let result = run(manifest_path, args, no_clients())
      should.equal(result.exit_code, 0)
      assert !string.contains(result.output, "dev_dep")
      assert !string.contains(result.output, "dev_leaf")
      assert !string.contains(result.output, "shared")
    },
  )
  let sbom = run(manifest_path, ["sbom", "--offline"], no_clients())
  should.equal(sbom.exit_code, 0)
  should.equal(component_scopes(sbom.output), [
    #("dev_dep", "optional"),
    #("dev_leaf", "optional"),
    #("shared", "optional"),
  ])
  cleanup(manifest_path)
}

pub fn dev_only_project_preserves_command_defaults_and_all_scope_test() {
  let manifest_path = write_project("defaults", dev_dependencies, False)
  let clients = selected_clients(["dev_dep", "dev_leaf", "shared"])
  let audit = run(manifest_path, ["report", "--ignore-config"], clients)
  should.equal(run(manifest_path, ["--ignore-config"], clients), audit)
  should.equal(audit.exit_code, 0)
  assert string.contains(audit.output, "dev_dep")
  assert string.contains(audit.output, "dev_leaf")
  let check =
    run(manifest_path, ["check", test_policy.flag(["MIT"], [])], clients)
  should.equal(check.exit_code, 1)
  assert string.contains(check.output, "dev_dep")
  assert string.contains(check.output, "dev_leaf")
  let combined =
    run(
      manifest_path,
      ["check", test_policy.flag(["Apache-2.0"], []), "--checks=all"],
      clients,
    )
  should.equal(combined.exit_code, 1)
  assert string.contains(combined.output, "CVE-SCOPE")
  assert string.contains(combined.output, "Licence check passed.")
  assert string.contains(combined.output, "Vulnerability check failed:")
  let vulns = run(manifest_path, ["vulns", "--ignore-config"], clients)
  should.equal(vulns.exit_code, 0)
  assert string.contains(vulns.output, "dev_dep 1.0.0  [dev]")
  assert string.contains(vulns.output, "dev_leaf 1.0.0  [dev]")
  assert string.contains(vulns.output, "shared 1.0.0  [dev]")
  let notices =
    run(manifest_path, ["notices", "--ignore-config", "--scope=all"], clients)
  should.equal(notices.exit_code, 0)
  assert string.contains(notices.output, "dev_dep")
  assert string.contains(notices.output, "dev_leaf")
  assert string.contains(notices.output, "shared")
  list.each(
    [
      ["--ignore-config"],
      ["report", "--ignore-config"],
      ["check", test_policy.flag(["MIT"], [])],
      ["check", test_policy.flag(["Apache-2.0"], []), "--checks=all"],
      ["check", "--ignore-config", "--checks=vulns"],
      ["vulns", "--ignore-config"],
    ],
    fn(args) {
      should.equal(
        run(manifest_path, list.append(args, ["--scope=all"]), clients),
        run(manifest_path, args, clients),
      )
    },
  )
  cleanup(manifest_path)
}

pub fn mixed_project_keeps_shared_transitive_production_dependencies_test() {
  let manifest_path =
    write_project(
      "mixed",
      "[dependencies]\nprod_dep = \"1.0.0\"\n" <> dev_dependencies,
      True,
    )
  let clients = selected_clients(["prod_dep", "shared"])
  list.each(
    [
      ["--ignore-config", "--scope=prod"],
      ["report", "--ignore-config", "--scope=prod"],
      ["check", test_policy.flag(["Apache-2.0"], []), "--scope=prod"],
      [
        "check",
        test_policy.flag(["Apache-2.0"], []),
        "--scope=prod",
        "--checks=all",
      ],
      ["check", "--ignore-config", "--checks=vulns", "--scope=prod"],
      ["notices", "--ignore-config"],
      ["notices", "--ignore-config", "--scope=prod"],
      ["vulns", "--ignore-config", "--scope=prod"],
    ],
    fn(args) {
      let clients = case list.contains(args, "--checks=vulns") {
        True ->
          licence_audit.Clients(
            ..clients,
            fetcher: no_clients().fetcher,
            notice_clients: no_clients().notice_clients,
          )
        False -> clients
      }
      let result = run(manifest_path, args, clients)
      should.equal(
        result.exit_code,
        case
          list.contains(args, "--checks=all")
          || list.contains(args, "--checks=vulns")
        {
          True -> 1
          False -> 0
        },
      )
      assert string.contains(result.output, "prod_dep")
      assert string.contains(result.output, "shared")
      assert !string.contains(result.output, "dev_dep")
      assert !string.contains(result.output, "dev_leaf")
    },
  )
  let sbom = run(manifest_path, ["sbom", "--offline"], no_clients())
  should.equal(sbom.exit_code, 0)
  should.equal(component_scopes(sbom.output), [
    #("dev_dep", "optional"),
    #("dev_leaf", "optional"),
    #("prod_dep", "required"),
    #("shared", "required"),
  ])
  cleanup(manifest_path)
}

pub fn production_reports_keep_full_chain_when_development_path_is_shorter_test() {
  let manifest_path =
    write_graph_project(
      "shorter-dev-path",
      "[dependencies]\napp = \"1.0.0\"\n[dev-dependencies]\ndevtool = \"1.0.0\"\n",
      [
        #("app", ["middle"]),
        #("middle", ["shared"]),
        #("shared", []),
        #("devtool", ["shared"]),
      ],
      ["app", "devtool"],
      fn(_) { archive() },
    )
  let clients = selected_clients(["app", "middle", "shared"])
  list.each(
    [
      #(["--ignore-config"], 0, "?"),
      #(["report", "--ignore-config"], 0, "?"),
      #(["check", test_policy.flag(["Apache-2.0"], [])], 0, "✓"),
      #(["check", test_policy.flag(["MIT"], [])], 1, "?"),
      #(["check", test_policy.flag(["MIT"], ["Apache-2.0"])], 1, "✗"),
      #(
        [
          "check",
          test_policy.flag(["Apache-2.0"], []),
          "--checks=all",
        ],
        1,
        "✓",
      ),
    ],
    fn(command) {
      let result =
        run(manifest_path, list.append(command.0, ["--scope=prod"]), clients)
      should.equal(result.exit_code, command.1)
      let assert [tree, ..] =
        string.split(result.output, "Packages with findings:\n")
      let rows =
        tree
        |> string.split("\n")
        |> list.filter(fn(line) {
          string.contains(line, "1.0.0") && string.contains(line, "Apache-2.0")
        })
        |> list.map(fn(line) {
          let assert [name, ..] = string.split(line, "  1.0.0")
          string.trim_end(name)
        })
      should.equal(rows, [
        command.2 <> " app",
        "└─ " <> command.2 <> " middle",
        "   └─ " <> command.2 <> " shared",
      ])
      assert !string.contains(result.output, "devtool")
    },
  )
  let all_clients = selected_clients(["app", "middle", "shared", "devtool"])
  let all = run(manifest_path, ["report", "--ignore-config"], all_clients)
  should.equal(
    run(
      manifest_path,
      ["report", "--ignore-config", "--scope=all"],
      all_clients,
    ),
    all,
  )
  should.equal(all.exit_code, 0)
  assert string.contains(all.output, "└─ ? middle")
  assert string.contains(all.output, "   └─ ? shared")
  assert !string.contains(all.output, "\n? shared")
  assert string.contains(all.output, "DEVELOPMENT DEPENDENCIES")
  assert string.contains(all.output, "? devtool")
  cleanup(manifest_path)
}

pub fn all_scope_keeps_production_paths_and_failing_trees_test() -> Nil {
  let passing_archive = source_archive_test.metadata_archive(["MIT"])
  let failing_archive = archive()
  let archive_for = fn(name) {
    case name {
      "shared" -> failing_archive
      _ -> passing_archive
    }
  }
  use #(name, production_requirements, production_path, non_hex) <- list.each([
    #("shorter", ["middle"], ["zapp", "middle", "shared"], False),
    #("equal", ["shared"], ["zapp", "shared"], False),
    #("non-hex", ["middle"], ["zapp", "middle", "shared"], True),
  ])
  let packages = [
    #("zapp", production_requirements),
    #("shared", []),
    #("adevtool", ["shared", "dev_leaf"]),
    #("dev_leaf", []),
  ]
  let packages = case production_requirements {
    ["middle"] -> [#("middle", ["shared"]), ..packages]
    _ -> packages
  }
  let manifest_path =
    write_graph_project(
      "all-paths-" <> name,
      "[dependencies]\nzapp = \"1.0.0\"\n[dev-dependencies]\nadevtool = \"1.0.0\"\n",
      packages,
      ["adevtool", "zapp"],
      archive_for,
    )
  case non_hex {
    False -> Nil
    True -> {
      let assert Ok(contents) = simplifile.read(manifest_path)
      let assert Ok(_) =
        simplifile.write(
          manifest_path,
          string.replace(
            contents,
            "name = \"middle\", version = \"1.0.0\", source = \"hex\"",
            "name = \"middle\", version = \"1.0.0\", source = \"git\"",
          ),
        )
      Nil
    }
  }
  let clients =
    licence_audit.Clients(
      ..no_clients(),
      notice_clients: notice.Clients(
        ..no_clients().notice_clients,
        fetch_hex_tarball: fn(name, _) {
          assert !non_hex || name != "middle"
          assert list.any(packages, fn(package) { package.0 == name })
          Ok(archive_for(name))
        },
      ),
    )
  let report_args = ["report", "--ignore-config", "--scope=all"]
  let text = run(manifest_path, report_args, clients)
  should.equal(text.exit_code, 0)
  let assert [production, development] =
    string.split(text.output, "DEVELOPMENT DEPENDENCIES")
  assert string.contains(production, "? zapp")
  assert !string.contains(production, "\n? shared")
  assert string.contains(development, "? adevtool")
  assert string.contains(development, "└─ ? dev_leaf")
  let shared_prefix = case production_path {
    [_, _, _] -> "   └─ "
    _ -> "└─ "
  }
  assert string.contains(production, shared_prefix <> "? shared")

  let document =
    run(manifest_path, list.append(report_args, ["--format=json"]), clients)
  should.equal(document.exit_code, 0)
  let row_decoder = {
    use package <- decode.field("package", decode.string)
    use scope <- decode.field("scope", decode.string)
    use path <- decode.field("dependency_path", decode.list(decode.string))
    decode.success(#(package, scope, path))
  }
  let rows_decoder =
    decode.field("licences", decode.field("rows", decode.list(row_decoder)))
  let assert Ok(rows) = json.parse(document.output, rows_decoder)
  should.equal(
    list.find(rows, fn(row) { row.0 == "shared" }),
    Ok(#("shared", "prod", production_path)),
  )
  should.equal(
    list.find(rows, fn(row) { row.0 == "dev_leaf" }),
    Ok(#("dev_leaf", "dev", ["adevtool", "dev_leaf"])),
  )
  case non_hex {
    False -> Nil
    True ->
      should.equal(
        list.find(rows, fn(row) { row.0 == "middle" }),
        Ok(#("middle", "prod", ["zapp", "middle"])),
      )
  }

  let check =
    run(
      manifest_path,
      ["check", test_policy.flag(["MIT"], ["Apache-2.0"]), "--scope=all"],
      clients,
    )
  should.equal(check.exit_code, 1)
  let assert [tree, findings] =
    string.split(check.output, "Packages with findings:\n")
  assert string.contains(tree, "✓ zapp")
  assert string.contains(tree, shared_prefix <> "✗ shared")
  assert !string.contains(tree, "adevtool")
  assert !string.contains(tree, "dev_leaf")
  assert !string.contains(tree, "DEVELOPMENT DEPENDENCIES")
  assert string.contains(findings, "✗ shared")
  cleanup(manifest_path)
}

pub fn missing_project_file_keeps_direct_dependency_fallback_test() {
  let manifest_path = write_project("missing", "", False)
  let assert Ok(_) =
    simplifile.delete_file(string.replace(
      manifest_path,
      "manifest.toml",
      "gleam.toml",
    ))
  let clients = selected_clients(["dev_dep", "dev_leaf", "shared"])
  list.each(
    [
      ["--ignore-config", "--scope=prod"],
      ["report", "--ignore-config", "--scope=prod"],
      ["check", test_policy.flag(["Apache-2.0"], []), "--scope=prod"],
      ["vulns", "--ignore-config", "--scope=prod"],
      ["notices", "--ignore-config"],
    ],
    fn(args) {
      let result = run(manifest_path, args, clients)
      should.equal(result.exit_code, 0)
      assert string.contains(result.output, "dev_dep")
      assert string.contains(result.output, "dev_leaf")
    },
  )
  let sbom = run(manifest_path, ["sbom", "--offline"], no_clients())
  should.equal(sbom.exit_code, 2)
  assert string.contains(sbom.output, "Could not read SBOM root metadata")
  cleanup(manifest_path)
}

pub fn invalid_project_configuration_fails_even_with_ignore_config_test() {
  use #(name, project) <- list.each([
    #("malformed", "name = ["),
    #("non-table", "dependencies = []\n"),
  ])
  let manifest_path = write_project(name, project, False)
  list.each(
    [
      ["check", test_policy.flag(["MIT"], [])],
      ["--ignore-config", "--scope=prod"],
      ["--ignore-config", "--scope=all"],
      ["report", "--ignore-config", "--scope=prod"],
      ["report", "--ignore-config", "--scope=all"],
      ["check", test_policy.flag(["MIT"], []), "--scope=prod"],
      [
        "check",
        test_policy.flag(["MIT"], []),
        "--scope=prod",
        "--checks=all",
      ],
      ["check", "--ignore-config", "--checks=vulns", "--scope=prod"],
      ["vulns", "--ignore-config", "--scope=prod"],
      ["vulns", "--ignore-config"],
      ["notices", "--ignore-config"],
      ["notices", "--ignore-config", "--scope=all"],
      ["sbom"],
    ],
    fn(args) {
      let result = run(manifest_path, args, no_clients())
      should.equal(result.exit_code, 2)
      let message = case args, name {
        ["sbom"], "malformed" -> "Could not parse SBOM root metadata"
        _, _ -> "Invalid production dependency configuration"
      }
      assert string.contains(result.output, message)
      assert string.contains(result.output, "/gleam.toml")
    },
  )
  cleanup(manifest_path)
}

pub fn unreadable_project_configuration_fails_in_scoped_commands_test() {
  let manifest_path = write_project("unreadable", "", False)
  let project_path =
    string.replace(manifest_path, "manifest.toml", "gleam.toml")
  let assert Ok(_) = simplifile.delete_file(project_path)
  let assert Ok(_) = simplifile.create_directory_all(project_path)
  list.each(
    [
      ["--ignore-config", "--scope=prod"],
      ["report", "--ignore-config", "--scope=prod"],
      ["check", test_policy.flag(["MIT"], []), "--scope=prod"],
      ["check", "--ignore-config", "--checks=vulns", "--scope=prod"],
      ["vulns", "--ignore-config", "--scope=prod"],
      ["notices", "--ignore-config"],
      ["sbom"],
    ],
    fn(args) {
      let result = run(manifest_path, args, no_clients())
      should.equal(result.exit_code, 2)
      let message = case args {
        ["sbom"] -> "Could not read SBOM root metadata"
        _ -> "Could not read production dependency configuration"
      }
      assert string.contains(result.output, message)
      assert string.contains(result.output, "/gleam.toml")
    },
  )
  cleanup(manifest_path)
}

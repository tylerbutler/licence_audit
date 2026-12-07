import gleam/bit_array
import gleam/http/request
import gleam/list
import gleam/option.{None, Some}
import gleam/string
import gleeunit/should
import licence_audit
import licence_audit/cli
import licence_audit/color
import licence_audit/error
import licence_audit/network
import licence_audit/notice
import licence_audit/notice_command
import licence_audit/progress
import licence_audit/source_archive
import licence_audit/source_archive_test
import simplifile

fn no_network_clients() -> notice.Clients {
  notice.Clients(
    fetch_hex_tarball: fn(_, _) { panic as "Unexpected Hex archive request" },
    fetch_git_archive: fn(_, _) { panic as "Unexpected git archive request" },
    resolve_commit: fn(_, _) { panic as "Unexpected repository request" },
    fetch_repo_archive: fn(_, _) { panic as "Unexpected repository archive" },
    fetch_spdx_index: fn(_) { panic as "Unexpected SPDX index request" },
    fetch_spdx: fn(_) { panic as "Unexpected SPDX request" },
  )
}

fn project(name: String, configuration: String) -> cli.NoticesOptions {
  let root = "build/notice-command-test/" <> name
  let assert Ok(_) = simplifile.create_directory_all(root)
  let assert Ok(_) =
    simplifile.write(
      "[dependencies]\ndep = { path = \"local\" }\n" <> configuration,
      to: root <> "/gleam.toml",
    )
  let assert Ok(_) =
    simplifile.write(
      "packages = [{ name = \"dep\", version = \"1.0.0\", source = \"local\", path = \"local\" }]\n[requirements]\ndep = { path = \"local\" }",
      to: root <> "/manifest.toml",
    )
  cli.NoticesOptions(
    manifest_path: Some(root <> "/manifest.toml"),
    config_path: None,
    ignore_config: False,
    verbosity: progress.Verbose,
    color: color.Never,
    output: None,
    scope: cli.Prod,
    no_cache: True,
    cache_dir: None,
  )
}

pub fn empty_selection_skips_source_reads_and_matches_root_test() -> Nil {
  let options =
    project("empty", "[tools.licence_audit.notices]\nexclude = [\"dep\"]")
  let assert Some(manifest_path) = options.manifest_path
  let clients = no_network_clients()
  let reporter = progress.capturing(progress.Verbose, "notices")
  let #(result, events) =
    network.with_command(fn() {
      let #(result, reporter) = notice_command.run(options, clients, reporter)
      #(result, progress.events(reporter))
    })
  let #(root_result, root_events) =
    licence_audit.run_configured(
      ["notices", "--manifest=" <> manifest_path],
      licence_audit.Clients(
        ..licence_audit.default_clients(),
        notice_clients: clients,
      ),
      reporter,
    )
  should.equal(result, Ok(notice.render([], manifest_path:)))
  should.equal(result, Ok(root_result.output))
  should.equal(root_result.exit_code, 0)
  should.equal(events, root_events)
}

pub fn local_notice_document_matches_root_bytes_and_events_test() -> Nil {
  let options = project("document", "")
  let root = "build/notice-command-test/document"
  let assert Ok(_) = simplifile.create_directory_all(root <> "/local")
  let assert Ok(_) =
    simplifile.write("Local licence text", to: root <> "/local/LICENSE")
  let assert Ok(_) =
    simplifile.write(
      "name = \"dep\"\nversion = \"1.0.0\"\nlicences = [\"MIT\"]",
      to: root <> "/local/gleam.toml",
    )
  let clients = no_network_clients()
  let reporter = progress.capturing(progress.Verbose, "notices")
  let #(result, domain_reporter) =
    network.with_command(fn() { notice_command.run(options, clients, reporter) })
  let #(root_result, root_events) =
    licence_audit.run_configured(
      ["notices", "--manifest=" <> root <> "/manifest.toml"],
      licence_audit.Clients(
        ..licence_audit.default_clients(),
        notice_clients: clients,
      ),
      reporter,
    )
  let assert Ok(text) = result
  should.equal(root_result.exit_code, 0)
  should.equal(text, root_result.output)
  should.equal(progress.events(domain_reporter), root_events)
  let output = root <> "/NOTICES.txt"
  let #(written, _) =
    network.with_command(fn() {
      notice_command.run(
        cli.NoticesOptions(..options, output: Some(output)),
        clients,
        reporter,
      )
    })
  should.equal(written, Ok(""))
  should.equal(simplifile.read(output), Ok(text))
}

pub fn missing_materials_match_root_diagnostic_test() -> Nil {
  let options = project("missing-materials", "")
  let root = "build/notice-command-test/missing-materials"
  let assert Ok(_) = simplifile.create_directory_all(root <> "/local")
  let clients = no_network_clients()
  let reporter = progress.disabled()
  let #(result, _) =
    network.with_command(fn() { notice_command.run(options, clients, reporter) })
  let assert Error(failure) = result
  should.equal(
    failure,
    error.Notices(notice.describe_error(notice.MissingLicenceText(["dep"]))),
  )
  let root_result =
    licence_audit.run_configured(
      ["notices", "--manifest=" <> root <> "/manifest.toml"],
      licence_audit.Clients(
        ..licence_audit.default_clients(),
        notice_clients: clients,
      ),
      reporter,
    ).0
  should.equal(error.exit_code(failure), root_result.exit_code)
  should.equal("Error: " <> error.message(failure) <> "\n", root_result.output)
}

pub fn output_write_failure_matches_root_diagnostic_test() -> Nil {
  let options =
    project(
      "write-failure",
      "[tools.licence_audit.notices]\nexclude = [\"dep\"]",
    )
  let root = "build/notice-command-test/write-failure"
  let options = cli.NoticesOptions(..options, output: Some(root))
  let clients = no_network_clients()
  let reporter = progress.disabled()
  let #(result, _) =
    network.with_command(fn() { notice_command.run(options, clients, reporter) })
  let assert Error(failure) = result
  let root_result =
    licence_audit.run_configured(
      [
        "notices",
        "--manifest=" <> root <> "/manifest.toml",
        "--output=" <> root,
      ],
      licence_audit.Clients(
        ..licence_audit.default_clients(),
        notice_clients: clients,
      ),
      reporter,
    ).0
  should.equal(error.exit_code(failure), 2)
  should.equal(root_result.exit_code, 2)
  should.equal("Error: " <> error.message(failure) <> "\n", root_result.output)
}

pub fn manifest_directory_uses_project_configuration_and_matches_root_test() -> Nil {
  let options =
    project("directory", "[tools.licence_audit.notices]\nexclude = [\"dep\"]")
  let root = "build/notice-command-test/directory"
  let options = cli.NoticesOptions(..options, manifest_path: Some(root))
  let clients = no_network_clients()
  let reporter = progress.capturing(progress.Verbose, "notices")
  let #(result, domain_reporter) =
    network.with_command(fn() { notice_command.run(options, clients, reporter) })
  let #(root_result, root_events) =
    licence_audit.run_configured(
      ["notices", "--manifest=" <> root],
      licence_audit.Clients(
        ..licence_audit.default_clients(),
        notice_clients: clients,
      ),
      reporter,
    )
  should.equal(
    result,
    Ok(notice.render([], manifest_path: root <> "/manifest.toml")),
  )
  should.equal(result, Ok(root_result.output))
  should.equal(root_result.exit_code, 0)
  should.equal(progress.events(domain_reporter), root_events)
}

pub fn missing_manifest_keeps_canonical_remedy_and_matches_root_test() -> Nil {
  let options = project("missing-manifest", "")
  let manifest_path = "build/notice-command-test/missing-manifest/custom.lock"
  let options =
    cli.NoticesOptions(..options, manifest_path: Some(manifest_path))
  let clients = no_network_clients()
  let reporter = progress.capturing(progress.Verbose, "notices")
  let #(result, domain_reporter) =
    network.with_command(fn() { notice_command.run(options, clients, reporter) })
  let assert Error(failure) = result
  should.equal(
    failure,
    error.Input(
      "custom.lock not found in build/notice-command-test/missing-manifest\nRun 'gleam deps download', or use --manifest=PATH.",
    ),
  )
  let #(root_result, root_events) =
    licence_audit.run_configured(
      ["notices", "--manifest=" <> manifest_path],
      licence_audit.Clients(
        ..licence_audit.default_clients(),
        notice_clients: clients,
      ),
      reporter,
    )
  should.equal(error.exit_code(failure), 2)
  should.equal(root_result.exit_code, 2)
  should.equal("Error: " <> error.message(failure) <> "\n", root_result.output)
  should.equal(progress.events(domain_reporter), root_events)
}

fn remote_project(
  name: String,
  entries: String,
  requirements: String,
  no_cache: Bool,
) -> cli.NoticesOptions {
  let options = project(name, "")
  let root = "build/notice-command-test/" <> name
  let assert Ok(_) =
    simplifile.write(
      "[dependencies]\n" <> requirements,
      to: root <> "/gleam.toml",
    )
  let assert Ok(_) =
    simplifile.write(
      "packages = [" <> entries <> "]\n[requirements]\n" <> requirements,
      to: root <> "/manifest.toml",
    )
  let cache_path = root <> "/cache"
  case simplifile.is_directory(cache_path) {
    Ok(True) -> {
      let assert Ok(_) = simplifile.delete(cache_path)
      Nil
    }
    _ -> Nil
  }
  cli.NoticesOptions(..options, no_cache:, cache_dir: Some(cache_path))
}

fn hex_entry(name: String, bytes: BitArray) -> String {
  let assert Ok(checksum) = source_archive.sha256_hex(bytes)
  "{ name = \""
  <> name
  <> "\", version = \"1.0.0\", source = \"hex\", outer_checksum = \""
  <> checksum
  <> "\" }"
}

pub fn cold_hex_download_is_reused_with_and_without_disk_cache_test() -> Nil {
  let assert Ok([metadata]) =
    source_archive.extract_tar(source_archive_test.metadata_archive(["MIT"]))
  use contents <- source_archive_test.with_tar_gz([
    #("LICENSE", <<"Source licence":utf8>>),
    #("NOTICE", <<"Source attribution":utf8>>),
    #("src/main.gleam", <<"unrelated":utf8>>),
  ])
  use bytes <- source_archive_test.with_tar([
    #("metadata.config", metadata.contents),
    #("contents.tar.gz", contents),
  ])
  list.each([True, False], fn(no_cache) {
    let name = case no_cache {
      True -> "hex-no-cache"
      False -> "hex-cold-cache"
    }
    let options =
      remote_project(name, hex_entry("dep", bytes), "dep = \"*\"", no_cache)
    let #(texts, downloads) =
      source_archive_test.with_download_count(fn() { Ok(bytes) }, fn(fetch) {
        let clients =
          notice.Clients(
            ..no_network_clients(),
            fetch_hex_tarball: fn(name, version) {
              should.equal(#(name, version), #("dep", "1.0.0"))
              fetch()
            },
          )
        list.map([1, 2], fn(_) {
          let #(result, _) =
            network.with_command(fn() {
              notice_command.run(options, clients, progress.disabled())
            })
          let assert Ok(text) = result
          assert string.contains(text, "Source licence")
          assert string.contains(text, "Source attribution")
          text
        })
      })
    should.equal(downloads, case no_cache {
      True -> 2
      False -> 1
    })
    let assert [first, second] = texts
    should.equal(first, second)
  })
}

pub fn cold_git_download_is_reused_for_selected_package_test() -> Nil {
  use bytes <- source_archive_test.with_beryl_archive
  list.each([True, False], fn(no_cache) {
    let name = case no_cache {
      True -> "git-no-cache"
      False -> "git-cold-cache"
    }
    let options =
      remote_project(
        name,
        "{ name = \"dep\", version = \"1.0.0\", source = \"git\", repo = \"https://github.com/example/beryl\", commit = \"abcdef\", path = \"packages/beryl_protocol\" }",
        "dep = { git = \"https://github.com/example/beryl\", ref = \"abcdef\", path = \"packages/beryl_protocol\" }",
        no_cache,
      )
    let #(texts, downloads) =
      source_archive_test.with_download_count(fn() { Ok(bytes) }, fn(fetch) {
        let clients =
          notice.Clients(
            ..no_network_clients(),
            fetch_git_archive: fn(_, commit) {
              should.equal(commit, "abcdef")
              fetch()
            },
          )
        list.map([1, 2], fn(_) {
          let #(result, _) =
            network.with_command(fn() {
              notice_command.run(options, clients, progress.disabled())
            })
          let assert Ok(text) = result
          assert string.contains(text, "Declared licences: MIT")
          assert string.contains(text, "Protocol licence")
          assert string.contains(text, "Protocol attribution")
          assert !string.contains(text, "Sibling licence")
          assert !string.contains(text, "Repository root licence")
          text
        })
      })
    should.equal(downloads, case no_cache {
      True -> 2
      False -> 1
    })
    let assert [first, second] = texts
    should.equal(first, second)
  })
}

pub fn deferred_notice_error_does_not_replace_later_metadata_error_test() -> Nil {
  let hex_bytes = source_archive_test.metadata_archive(["MIT"])
  use git_bytes <- source_archive_test.with_tar_gz([
    #("repo/gleam.toml", <<"invalid TOML = [":utf8>>),
  ])
  let options =
    remote_project(
      "metadata-error-order",
      hex_entry("dep", hex_bytes)
        <> ", { name = \"git_dep\", version = \"1.0.0\", source = \"git\", repo = \"https://github.com/example/dep\", commit = \"abcdef\" }",
      "dep = \"*\"\ngit_dep = { git = \"https://github.com/example/dep\", ref = \"abcdef\" }",
      True,
    )
  let clients =
    notice.Clients(
      ..no_network_clients(),
      fetch_hex_tarball: fn(_, _) { Ok(hex_bytes) },
      fetch_git_archive: fn(_, _) { Ok(git_bytes) },
    )
  let #(result, _) =
    network.with_command(fn() {
      notice_command.run(options, clients, progress.disabled())
    })
  should.equal(
    result,
    Error(
      error.Notices(
        notice.describe_error(notice.MetadataFailed(
          "git_dep",
          "locked Git archive has an invalid gleam.toml",
        )),
      ),
    ),
  )
}

pub fn reused_hex_download_keeps_spdx_fallback_and_cache_warning_test() -> Nil {
  let bytes = source_archive_test.notice_archive(["MIT"])
  let options =
    remote_project(
      "reuse-fallback",
      hex_entry("dep", bytes),
      "dep = \"*\"",
      False,
    )
  let blocker = "build/notice-command-test/reuse-fallback/blocker"
  let assert Ok(_) = simplifile.write("not a directory", to: blocker)
  let options =
    cli.NoticesOptions(..options, cache_dir: Some(blocker <> "/cache"))
  let #(#(result, reporter), downloads) =
    source_archive_test.with_download_count(fn() { Ok(bytes) }, fn(fetch) {
      let clients =
        notice.Clients(
          ..no_network_clients(),
          fetch_hex_tarball: fn(_, _) { fetch() },
          fetch_spdx_index: fn(_) { Ok(["MIT"]) },
          fetch_spdx: fn(_) { Ok(Some("Canonical MIT text")) },
        )
      network.with_command(fn() {
        notice_command.run(
          options,
          clients,
          progress.capturing(progress.Verbose, "notices"),
        )
      })
    })
  should.equal(downloads, 1)
  let assert Ok(text) = result
  assert string.contains(text, "Package attribution")
  assert string.contains(text, "Canonical MIT text")
  assert string.contains(text, "SPDX-License-List/MIT.txt")
  should.be_true(
    list.any(progress.events(reporter), fn(event) {
      event.kind == progress.Warning
    }),
  )
}

pub fn cold_hex_and_git_commands_download_once_over_http_test() -> Nil {
  let assert Ok([metadata]) =
    source_archive.extract_tar(source_archive_test.metadata_archive(["MIT"]))
  use contents <- source_archive_test.with_tar_gz([
    #("LICENSE", <<"Source licence":utf8>>),
  ])
  use hex_bytes <- source_archive_test.with_tar([
    #("metadata.config", metadata.contents),
    #("contents.tar.gz", contents),
  ])
  use git_bytes <- source_archive_test.with_beryl_archive
  list.each(
    [
      #(
        "real-hex-download",
        hex_bytes,
        hex_entry("dep", hex_bytes),
        "dep = \"*\"",
        "Source licence",
      ),
      #(
        "real-git-download",
        git_bytes,
        "{ name = \"dep\", version = \"1.0.0\", source = \"git\", repo = \"https://github.com/example/beryl\", commit = \"abcdef\", path = \"packages/beryl_protocol\" }",
        "dep = { git = \"https://github.com/example/beryl\", ref = \"abcdef\", path = \"packages/beryl_protocol\" }",
        "Protocol licence",
      ),
    ],
    fn(input) {
      let #(name, bytes, entry, requirements, licence_text) = input
      let options = remote_project(name, entry, requirements, True)
      let #(result, downloads) =
        source_archive_test.with_archive_downloads(bytes, fn(url) {
          let assert Ok(source_request) = request.to(url)
          let source_request =
            request.map(source_request, bit_array.from_string)
          let clients =
            notice.Clients(
              ..no_network_clients(),
              fetch_hex_tarball: fn(_, _) {
                notice.fetch_tarball(source_request)
              },
              fetch_git_archive: fn(_, _) {
                notice.fetch_tarball(source_request)
              },
            )
          network.with_command(fn() {
            notice_command.run(options, clients, progress.disabled()).0
          })
        })
      should.equal(downloads, 1)
      let assert Ok(text) = result
      assert string.contains(text, licence_text)
      assert string.contains(text, "Declared licences: MIT")
    },
  )
}

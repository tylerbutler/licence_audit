import gleam/bit_array
import gleam/dict
import gleam/http/request
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/string
import gleam/uri
import gleeunit/should
import licence_audit/hex
import licence_audit/httpc_adaptive_test
import licence_audit/manifest
import licence_audit/notice
import licence_audit/repository
import licence_audit/source_archive
import licence_audit/source_archive_test
import licence_audit/spdx
import simplifile

const archive_fixture_dir = "test/fixtures/notices/archive_fixture"

pub fn hex_tarball_requests_encode_literal_name_and_version_once_test() -> Nil {
  use #(name, version, path) <- list.each([
    #("gleam_stdlib", "1.0.0", "/tarballs/gleam_stdlib-1.0.0.tar"),
    #(
      "pkg/with space?#%",
      "1.0.0+build/1?#%",
      "/tarballs/pkg%2Fwith%20space%3F%23%25-1.0.0+build%2F1%3F%23%25.tar",
    ),
    #("pkg%2Fname", "1%2F2", "/tarballs/pkg%252Fname-1%252F2.tar"),
    #("caf\u{E9}", "1+\u{E9}", "/tarballs/caf%C3%A9-1+%C3%A9.tar"),
  ])
  let req = notice.hex_tarball_request(name, version)
  should.equal(req.path, path)
  should.equal(
    req |> request.to_uri |> uri.to_string,
    "https://repo.hex.pm" <> path,
  )
}

pub fn git_notices_select_only_package_local_files_test() {
  source_archive_test.with_beryl_archive(fn(bytes) {
    let clients =
      notice.Clients(
        ..notice.default_clients(),
        fetch_git_archive: fn(_repo, _commit) { Ok(bytes) },
      )
    list.each(
      [
        #(Some("./packages/beryl_protocol/"), [
          notice.NoticeFile("LICENSE", "Protocol licence"),
          notice.NoticeFile("NOTICE", "Protocol attribution"),
        ]),
        #(Some("packages/beryl_sibling"), [
          notice.NoticeFile("LICENSE", "Sibling licence"),
        ]),
        #(Some("packages/notice_only"), [
          notice.NoticeFile("NOTICE", "Only package attribution"),
        ]),
        #(Some("packages/nested_only"), [
          notice.NoticeFile("legal/LICENSE", "Nested package licence"),
        ]),
        #(Some("packages/blank_root"), [
          notice.NoticeFile("NOTICE", "Blank-root package attribution"),
          notice.NoticeFile("legal/COPYING", "Nested copying text"),
        ]),
        #(Some("packages/missing"), []),
        #(Some("."), [notice.NoticeFile("LICENSE", "Repository root licence")]),
        #(None, [notice.NoticeFile("LICENSE", "Repository root licence")]),
      ],
      fn(pair) {
        let package =
          package(
            "beryl_protocol",
            notice.GitPackage(
              repository.Repository(repository.GitHub, "example", "beryl"),
              "https://github.com/example/beryl",
              "abcdef",
              pair.0,
            ),
          )
        should.equal(notice.read_source_notices(package, clients), Ok(pair.1))
      },
    )
  })
}

pub fn git_notice_source_preserves_package_subdirectory_test() {
  let entry =
    manifest_entry(
      "beryl_protocol",
      "1.0.0",
      manifest.GitProvenance(
        "https://github.com/example/beryl",
        "abcdef",
        Some("./packages/beryl_protocol/"),
      ),
      [],
    )
  let assert Ok(source) = notice.package_source(entry)
  let assert notice.GitPackage(_, _, _, path) = source
  should.equal(path, Some("./packages/beryl_protocol/"))
  let rendered =
    notice.render(
      [
        notice.NoticeEntry(package("beryl_protocol", source), [
          notice.NoticeFile("LICENSE", "Package licence"),
        ]),
      ],
      manifest_path: "manifest.toml",
    )
  assert string.contains(rendered, "(path: ./packages/beryl_protocol/)")
}

const tmp_dir = "build/tmp/notices_test"

@external(erlang, "notice_test_ffi", "with_unreadable_file")
fn with_unreadable_file(path: String, check: fn() -> a) -> Option(a)

@external(erlang, "notice_test_ffi", "with_unreadable_directory")
fn with_unreadable_directory(path: String, check: fn() -> a) -> Option(a)

pub fn root_path_notices_do_not_traverse_unreadable_directories_test() {
  let root = fresh_dir("root_priority_unreadable_directory")
  let assert Ok(_) = simplifile.write("licence", to: root <> "/LICENSE")
  let unrelated = root <> "/unrelated"
  let assert Ok(_) = simplifile.create_directory(unrelated)
  let _ =
    with_unreadable_directory(unrelated, fn() {
      should.equal(
        notice.read_source_notices(
          package("local", notice.PathPackage(root)),
          notice.default_clients(),
        ),
        Ok([notice.NoticeFile("LICENSE", "licence")]),
      )
    })
  let assert Ok(_) = simplifile.delete(root)
}

pub fn selected_path_notices_ignore_unreadable_unrelated_file_test() {
  let root = fresh_dir("selected_path_unrelated")
  let assert Ok(_) = simplifile.write("licence", to: root <> "/LICENSE")
  let irrelevant = root <> "/unrelated.bin"
  let assert Ok(_) = simplifile.write_bits(<<0, 255>>, to: irrelevant)
  let _ =
    with_unreadable_file(irrelevant, fn() {
      should.equal(
        notice.read_source_notices(
          package("local", notice.PathPackage(root)),
          notice.default_clients(),
        ),
        Ok([notice.NoticeFile("LICENSE", "licence")]),
      )
    })
  let assert Ok(_) = simplifile.delete(root)
}

pub fn selected_path_notices_report_unreadable_licence_test() {
  let root = fresh_dir("selected_path_unreadable_licence")
  let licence = root <> "/LICENSE"
  let assert Ok(_) = simplifile.write("licence", to: licence)
  let _ =
    with_unreadable_file(licence, fn() {
      let assert Error(notice.PathReadFailed("local", failed_path, _)) =
        notice.read_source_notices(
          package("local", notice.PathPackage(root)),
          notice.default_clients(),
        )
      should.equal(failed_path, licence)
    })
  let assert Ok(_) = simplifile.delete(root)
}

@external(erlang, "notice_test_ffi", "assert_native_symlink")
fn assert_native_symlink(path: String) -> Nil

@external(erlang, "notice_test_ffi", "windows_symlink_type")
fn windows_symlink_type() -> Result(simplifile.FileType, simplifile.FileError)

@external(erlang, "notice_ffi", "link_type")
fn native_link_type(
  path: String,
) -> Result(simplifile.FileType, simplifile.FileError)

@external(erlang, "notice_test_ffi", "invalid_filename_link_type")
fn invalid_filename_link_type() -> Result(
  simplifile.FileType,
  simplifile.FileError,
)

@external(erlang, "notice_test_ffi", "returned_nonposix_errors")
fn returned_nonposix_errors() -> List(
  #(List(String), Result(simplifile.FileType, simplifile.FileError)),
)

@external(erlang, "notice_test_ffi", "assert_posix_errors_preserved")
fn assert_posix_errors_preserved() -> Nil

pub fn native_link_type_invalid_filename_returns_describable_error_test() {
  // Exercise actual file:read_link_info/1, not the injected callback seam.
  let assert Error(error) = invalid_filename_link_type()
  should.equal(simplifile.describe_error(error), "Unknown error: badarg")
  should.equal(error, simplifile.Unknown("badarg"))
}

pub fn native_link_type_returned_nonposix_errors_keep_details_test() {
  list.each(returned_nonposix_errors(), fn(fixture) {
    let assert Error(error) = fixture.1
    let description = simplifile.describe_error(error)
    let assert simplifile.Unknown(detail) = error
    assert string.starts_with(description, "Unknown error: ")
    list.each(fixture.0, fn(fragment) {
      assert string.contains(detail, fragment)
      assert string.contains(description, fragment)
    })
  })
}

pub fn native_link_type_preserves_all_posix_errors_test() {
  assert_posix_errors_preserved()
}

pub fn native_link_type_reads_actual_files_and_directories_test() {
  let root = fresh_dir("native_link_type")
  let path = root <> "/LICENSE"
  let assert Ok(_) = simplifile.write("licence", to: path)
  should.equal(native_link_type(path), Ok(simplifile.File))
  should.equal(native_link_type(root), Ok(simplifile.Directory))
  should.equal(native_link_type(root <> "/missing"), Error(simplifile.Enoent))
  let assert Ok(_) = simplifile.delete(root)
}

pub fn native_symlink_type_overrides_windows_regular_file_mode_test() {
  should.equal(windows_symlink_type(), Ok(simplifile.Symlink))
}

pub fn selected_path_notices_skip_symlinks_test() {
  let root = fresh_dir("selected_path_symlinks")
  let outside = fresh_dir("selected_path_symlinks_outside")
  let assert Ok(_) = simplifile.write("licence", to: root <> "/LICENSE")
  let assert Ok(_) = simplifile.write("outside", to: outside <> "/LICENSE")
  let assert Ok(cwd) = simplifile.current_directory()
  let assert Ok(_) =
    simplifile.create_symlink(
      to: cwd <> "/" <> outside <> "/LICENSE",
      from: root <> "/LICENSE-MIT",
    )
  assert_native_symlink(root <> "/LICENSE-MIT")
  should.equal(
    notice.read_source_notices(
      package("local", notice.PathPackage(root)),
      notice.default_clients(),
    ),
    Ok([notice.NoticeFile("LICENSE", "licence")]),
  )
  let assert Ok(_) = simplifile.delete(root)
  let assert Ok(_) = simplifile.delete(outside)
}

pub fn local_build_output_cannot_supply_a_package_licence_test() {
  let root = fresh_dir("generated_build")
  let local = package("local", notice.PathPackage(root))
  let clients = notice.default_clients()
  should.equal(notice.read_source_notices(local, clients), Ok([]))
  let assert Ok(_) =
    simplifile.create_directory_all(root <> "/build/packages/third_party")
  let assert Ok(_) =
    simplifile.write(
      "Wrong dependency licence",
      to: root <> "/build/packages/third_party/LICENSE",
    )
  should.equal(notice.read_source_notices(local, clients), Ok([]))
  let assert Ok(_) = simplifile.create_directory_all(root <> "/legal")
  let assert Ok(_) =
    simplifile.write("Local licence", to: root <> "/legal/LICENSE")
  should.equal(
    notice.read_source_notices(local, clients),
    Ok([notice.NoticeFile("legal/LICENSE", "Local licence")]),
  )
  let assert Ok(_) = simplifile.delete(root)
}

pub fn notice_transports_return_network_failure_on_disconnect_test() {
  httpc_adaptive_test.with_http_response(<<>>, fn(url) {
    let assert Ok(req) = request.to(url)
    should.equal(notice.fetch_json(req), Error(notice.FetchNetworkFailure))
  })
  httpc_adaptive_test.with_http_response(<<>>, fn(url) {
    let assert Ok(req) = request.to(url)
    should.equal(
      notice.fetch_tarball(request.map(req, fn(_) { <<>> })),
      Error(notice.FetchNetworkFailure),
    )
  })
}

pub fn notice_transport_keeps_redirects_disabled_test() {
  httpc_adaptive_test.with_http_response(
    <<
      "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/redirected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n":utf8,
    >>,
    fn(url) {
      let assert Ok(req) = request.to(url)
      should.equal(notice.fetch_json(req), Ok(#(302, "")))
    },
  )
}

fn file(path: String, contents: String) -> source_archive.ArchiveFile {
  source_archive.ArchiveFile(
    path: path,
    contents: bit_array.from_string(contents),
  )
}

fn binary_file(path: String, contents: BitArray) -> source_archive.ArchiveFile {
  source_archive.ArchiveFile(path: path, contents: contents)
}

fn fresh_dir(name: String) -> String {
  let _ = simplifile.create_directory_all(tmp_dir)
  let path = tmp_dir <> "/" <> name
  let _ = simplifile.delete(path)
  let assert Ok(Nil) = simplifile.create_directory_all(path)
  path
}

fn package(name: String, source: notice.PackageSource) -> notice.NoticePackage {
  notice.NoticePackage(
    name: name,
    version: "1.0.0",
    declared_licences: ["MIT"],
    repo_links: [],
    source: source,
    scope: manifest.Prod,
  )
}

fn manifest_entry(
  name: String,
  version: String,
  provenance: manifest.Provenance,
  requirements: List(String),
) -> manifest.SbomEntry {
  manifest.SbomEntry(
    name: name,
    version: version,
    requirements: requirements,
    provenance: provenance,
  )
}

pub fn package_metadata_uses_only_repository_links_test() {
  let entry =
    manifest_entry("dep", "1.0.0", manifest.HexProvenance("AAAA", None), [])
  let metadata =
    hex.PackageMetadata(
      licences: ["MIT"],
      description: None,
      links: [
        #("Sponsor", "https://github.com/sponsors/example"),
        #("Repository", "https://github.com/example/dep"),
      ],
      publisher: None,
    )

  let assert #(Ok([package]), None) =
    notice.packages_from_entries([entry], dict.new(), fn(_entry) {
      #(Ok(metadata), None)
    })
  should.equal(package.repo_links, ["https://github.com/example/dep"])
}

pub fn package_metadata_preserves_mixed_scopes_order_and_warning_test() {
  let names = ["dev_first", "prod_second", "missing", "dev_last", "prod_last"]
  let entries =
    list.map(names, fn(name) {
      manifest_entry(name, "1.0.0", manifest.HexProvenance("AAAA", None), [])
    })
  let scopes =
    dict.from_list([
      #("dev_first", manifest.Dev),
      #("prod_second", manifest.Prod),
      #("dev_last", manifest.Dev),
      #("prod_last", manifest.Prod),
    ])
  let assert #(Ok(packages), warning) =
    notice.packages_from_entries(entries, scopes, fn(entry) {
      #(
        Ok(hex.licences_only([entry.name])),
        Some("cache warning for " <> entry.name),
      )
    })
  should.equal(
    list.map(packages, fn(package) {
      #(package.name, package.scope, package.declared_licences)
    }),
    [
      #("dev_first", manifest.Dev, ["dev_first"]),
      #("prod_second", manifest.Prod, ["prod_second"]),
      #("missing", manifest.Prod, ["missing"]),
      #("dev_last", manifest.Dev, ["dev_last"]),
      #("prod_last", manifest.Prod, ["prod_last"]),
    ],
  )
  should.equal(warning, Some("cache warning for dev_first"))
}

pub fn read_hex_source_rejects_checksum_mismatch_test() {
  let pkg = package("hex_dep", notice.HexPackage(outer_checksum: "AAAA"))
  let fetch_hex = fn(_name, _version) {
    Ok(bit_array.from_string("not the expected bytes"))
  }
  let fetch_git = fn(_repo, _commit) { Ok(bit_array.from_string("unused")) }

  let assert Error(notice.ChecksumMismatch("hex_dep", "AAAA", _actual)) =
    notice.read_remote_source(pkg, fetch_hex, fetch_git)
}

pub fn fetch_error_description_is_human_readable_test() {
  should.equal(
    notice.describe_fetch_error(notice.FetchNetworkFailure),
    "network failure",
  )
  should.equal(
    notice.describe_fetch_error(notice.FetchUnexpectedResponse(500)),
    "unexpected HTTP response 500",
  )
  should.equal(
    notice.describe_fetch_error(notice.FetchTimeout),
    "timed out after 30s",
  )
  should.equal(
    notice.describe_fetch_error(notice.FetchTimeoutAfter(10)),
    "timed out after 10s",
  )
}

pub fn read_path_source_returns_relative_binary_archive_files_test() {
  let root = fresh_dir("path_source")
  let assert Ok(Nil) = simplifile.create_directory_all(root <> "/src")
  let assert Ok(Nil) =
    simplifile.write(to: root <> "/LICENSE", contents: "Local licence\n")
  let assert Ok(Nil) =
    simplifile.write_bits(to: root <> "/src/image.bin", bits: <<0, 255>>)
  let pkg = package("local_dep", notice.PathPackage(path: root))

  let assert Ok(files) =
    notice.read_remote_source(
      pkg,
      fn(_name, _version) { Error(notice.FetchNetworkFailure) },
      fn(_repo, _commit) { Error(notice.FetchNetworkFailure) },
    )

  should.equal(
    list.map(files, fn(file) { file.path }) |> list.sort(string.compare),
    ["LICENSE", "src/image.bin"],
  )
  let assert [binary] =
    list.filter(files, fn(file) { file.path == "src/image.bin" })
  should.equal(binary.contents, <<0, 255>>)
}

pub fn read_path_source_skips_symlink_targets_outside_root_test() {
  let root = fresh_dir("path_source_symlink_root")
  let outside_dir = fresh_dir("path_source_symlink_outside")
  let outside_contents = "Outside secret/license text\n"
  let assert Ok(Nil) =
    simplifile.write(to: root <> "/LICENSE", contents: "Local licence\n")
  let assert Ok(Nil) =
    simplifile.write(
      to: outside_dir <> "/outside.txt",
      contents: outside_contents,
    )
  let assert Ok(cwd) = simplifile.current_directory()
  let assert Ok(Nil) =
    simplifile.create_symlink(
      to: cwd <> "/" <> outside_dir <> "/outside.txt",
      from: root <> "/LINKED_LICENSE",
    )
  assert_native_symlink(root <> "/LINKED_LICENSE")
  let pkg = package("local_dep", notice.PathPackage(path: root))

  let assert Ok(files) =
    notice.read_remote_source(
      pkg,
      fn(_name, _version) { Error(notice.FetchNetworkFailure) },
      fn(_repo, _commit) { Error(notice.FetchNetworkFailure) },
    )

  let paths = list.map(files, fn(file) { file.path })
  assert list.contains(paths, "LICENSE")
  assert !list.contains(paths, "LINKED_LICENSE")
  assert !list.any(files, fn(file) {
    case bit_array.to_string(file.contents) {
      Ok(contents) -> string.contains(contents, outside_contents)
      Error(_) -> False
    }
  })
}

pub fn read_git_source_uses_fetcher_and_extracts_archive_test() {
  let assert Ok(bits) =
    simplifile.read_bits(archive_fixture_dir <> "/contents.tar.gz")
  let repo = repository.Repository(repository.GitHub, "example", "git_dep")
  let pkg =
    package(
      "git_dep",
      notice.GitPackage(
        repository: repo,
        url: "https://github.com/example/git_dep.git",
        commit: "abc123",
        path: None,
      ),
    )
  let fetch_git = fn(fetched_repo, commit) {
    should.equal(fetched_repo, repo)
    should.equal(commit, "abc123")
    Ok(bits)
  }

  let assert Ok(files) =
    notice.read_remote_source(
      pkg,
      fn(_name, _version) { Error(notice.FetchNetworkFailure) },
      fetch_git,
    )

  let paths = list.map(files, fn(file) { file.path })
  assert list.contains(paths, "./LICENSE")
  assert list.contains(paths, "./NOTICE.txt")
}

pub fn read_hex_source_verifies_checksum_and_extracts_contents_test() {
  let assert Ok(bits) = simplifile.read_bits(archive_fixture_dir <> "/hex.tar")
  let assert Ok(checksum) = source_archive.sha256_hex(bits)
  let pkg = package("hex_dep", notice.HexPackage(outer_checksum: checksum))
  let fetch_hex = fn(name, version) {
    should.equal(name, "hex_dep")
    should.equal(version, "1.0.0")
    Ok(bits)
  }

  let assert Ok(files) =
    notice.read_remote_source(pkg, fetch_hex, fn(_repo, _commit) {
      Error(notice.FetchNetworkFailure)
    })

  let paths = list.map(files, fn(file) { file.path })
  assert list.contains(paths, "./LICENSE")
  assert list.contains(paths, "./NOTICE.txt")
}

pub fn licence_file_candidates_include_all_root_matches_test() {
  let files = [
    file("./README.md", "readme"),
    file("./LICENSE", "license"),
    file("./NOTICE.txt", "notice"),
    file("./src/COPYING.md", "copying"),
  ]

  let assert Ok(matches) = notice.licence_files(files)

  should.equal(list.map(matches, fn(match) { match.path }), [
    "./LICENSE",
    "./NOTICE.txt",
  ])
}

pub fn blank_licence_files_do_not_hide_usable_text_test() {
  list.each(["", " \t\r\n", "\u{00A0}\u{2003}"], fn(blank) {
    let files = [
      notice.NoticeFile("LICENSE", blank),
      notice.NoticeFile("NOTICE", "attribution"),
    ]
    assert !notice.has_licence_file(files)
    should.equal(notice.licence_files_only(files), [])
    should.equal(
      notice.licence_files([
        file("LICENSE", blank),
        file("COPYING", "usable licence"),
      ]),
      Ok([notice.NoticeFile("COPYING", "usable licence")]),
    )
  })
}

pub fn blank_root_licence_does_not_hide_nested_text_test() {
  let files = [
    file("repo/LICENSE", " \t\r\n"),
    file("repo/NOTICE", "attribution"),
    file("repo/legal/COPYING", "usable licence"),
  ]
  let expected = [
    notice.NoticeFile("NOTICE", "attribution"),
    notice.NoticeFile("legal/COPYING", "usable licence"),
  ]
  should.equal(notice.licence_files(files), Ok(expected))
  source_archive_test.with_tar_gz(
    list.map(files, fn(file) { #(file.path, file.contents) }),
    fn(bytes) {
      should.equal(
        notice.repo_licence_files("dep", bytes),
        Ok([notice.NoticeFile("legal/COPYING", "usable licence")]),
      )
      let clients =
        notice.Clients(
          ..notice.default_clients(),
          fetch_git_archive: fn(_repo, _commit) { Ok(bytes) },
        )
      should.equal(
        notice.read_source_notices(
          package(
            "dep",
            notice.GitPackage(
              repository.Repository(repository.GitHub, "owner", "dep"),
              "https://github.com/owner/dep",
              "commit",
              None,
            ),
          ),
          clients,
        ),
        Ok(expected),
      )
    },
  )

  let root = fresh_dir("blank_root_nested")
  let assert Ok(_) = simplifile.create_directory(root <> "/legal")
  let assert Ok(_) = simplifile.write(" \t\r\n", to: root <> "/LICENSE")
  let assert Ok(_) = simplifile.write("attribution", to: root <> "/NOTICE")
  let assert Ok(_) =
    simplifile.write("usable licence", to: root <> "/legal/COPYING")
  should.equal(
    notice.read_source_notices(
      package("dep", notice.PathPackage(root)),
      notice.default_clients(),
    ),
    Ok(expected),
  )
  let assert Ok(_) = simplifile.delete(root)
}

pub fn blank_root_notice_does_not_hide_nested_licence_test() {
  list.each(["", " \t\r\n", "\u{00A0}\u{2003}"], fn(blank) {
    let files = [
      file("repo/NOTICE", blank),
      file("repo/README.md", "readme"),
      file("repo/legal/LICENSE", "usable licence"),
    ]
    let expected = [notice.NoticeFile("legal/LICENSE", "usable licence")]
    should.equal(notice.licence_files(files), Ok(expected))
    should.equal(
      notice.licence_files([file("repo/COPYING", "root licence"), ..files]),
      Ok([notice.NoticeFile("COPYING", "root licence")]),
    )
    source_archive_test.with_tar_gz(
      list.map(files, fn(file) { #(file.path, file.contents) }),
      fn(bytes) {
        should.equal(notice.repo_licence_files("dep", bytes), Ok(expected))
        should.equal(
          notice.read_source_notices(
            package(
              "dep",
              notice.GitPackage(
                repository.Repository(repository.GitHub, "owner", "dep"),
                "https://github.com/owner/dep",
                "commit",
                None,
              ),
            ),
            notice.Clients(
              ..notice.default_clients(),
              fetch_git_archive: fn(_, _) { Ok(bytes) },
            ),
          ),
          Ok(expected),
        )
      },
    )
    let root = fresh_dir("blank_notice_nested")
    let assert Ok(_) = simplifile.create_directory(root <> "/legal")
    let assert Ok(_) = simplifile.write(blank, to: root <> "/NOTICE")
    let assert Ok(_) = simplifile.write("readme", to: root <> "/README.md")
    let assert Ok(_) =
      simplifile.write("usable licence", to: root <> "/legal/LICENSE")
    should.equal(
      notice.read_source_notices(
        package("dep", notice.PathPackage(root)),
        notice.default_clients(),
      ),
      Ok(expected),
    )
    let assert Ok(_) = simplifile.write("root licence", to: root <> "/COPYING")
    should.equal(
      notice.read_source_notices(
        package("dep", notice.PathPackage(root)),
        notice.default_clients(),
      ),
      Ok([notice.NoticeFile("COPYING", "root licence")]),
    )
    let assert Ok(_) = simplifile.delete(root)
  })
}

pub fn root_notice_does_not_hide_nested_archive_licence_test() {
  let files = [
    file("NOTICE", "attribution"),
    file("README.md", "readme"),
    file("legal/LICENSE", "usable licence"),
  ]
  let expected = [
    notice.NoticeFile("NOTICE", "attribution"),
    notice.NoticeFile("legal/LICENSE", "usable licence"),
  ]
  should.equal(notice.licence_files(files), Ok(expected))
  list.each(
    [#(None, "repo/"), #(Some("packages/dep"), "repo/packages/dep/")],
    fn(location) {
      source_archive_test.with_tar_gz(
        list.map(files, fn(file) { #(location.1 <> file.path, file.contents) }),
        fn(bytes) {
          should.equal(
            notice.read_source_notices(
              package(
                "dep",
                notice.GitPackage(
                  repository.Repository(repository.GitHub, "owner", "dep"),
                  "https://github.com/owner/dep",
                  "commit",
                  location.0,
                ),
              ),
              notice.Clients(
                ..notice.default_clients(),
                fetch_git_archive: fn(_, _) { Ok(bytes) },
              ),
            ),
            Ok(expected),
          )
        },
      )
    },
  )
}

pub fn root_notice_does_not_hide_nested_path_licence_test() {
  let root = fresh_dir("root_notice_nested")
  let assert Ok(_) = simplifile.create_directory(root <> "/legal")
  let assert Ok(_) = simplifile.write("attribution", to: root <> "/NOTICE")
  let assert Ok(_) =
    simplifile.write("usable licence", to: root <> "/legal/LICENSE")
  should.equal(
    notice.read_source_notices(
      package("dep", notice.PathPackage(root)),
      notice.default_clients(),
    ),
    Ok([
      notice.NoticeFile("NOTICE", "attribution"),
      notice.NoticeFile("legal/LICENSE", "usable licence"),
    ]),
  )
  let assert Ok(_) = simplifile.delete(root)
}

pub fn dual_licence_root_files_beat_nested_vendored_licence_test() {
  let files = [
    file("./LICENSE-MIT", "mit"),
    file("./LICENSE-APACHE", "apache"),
    file("./.claude/skills/vendored/LICENSE", "vendored"),
  ]

  let assert Ok(matches) = notice.licence_files(files)

  should.equal(list.map(matches, fn(match) { match.path }), [
    "./LICENSE-APACHE",
    "./LICENSE-MIT",
  ])
}

pub fn licence_file_candidates_strip_common_archive_root_test() {
  let files = [
    file("repo-sha/README.md", "readme"),
    file("repo-sha/vendor/LICENSE", "nested"),
    file("repo-sha/LICENSE", "root"),
  ]

  let assert Ok(matches) = notice.licence_files(files)

  should.equal(matches, [
    notice.NoticeFile(path: "LICENSE", contents: "root"),
  ])
}

pub fn nested_fallback_strips_common_archive_root_test() {
  let files = [
    file("repo-sha/README.md", "readme"),
    file("repo-sha/vendor/LICENSE", "nested"),
  ]

  let assert Ok(matches) = notice.licence_files(files)

  should.equal(matches, [
    notice.NoticeFile(path: "vendor/LICENSE", contents: "nested"),
  ])
}

pub fn licence_file_candidates_fall_back_to_nested_paths_test() {
  let files = [
    file("./README.md", "readme"),
    file("./src/NOTICE", "nested notice"),
    file("./priv/LICENSE.md", "nested license"),
    file("./docs/copying.adoc", "nested copying"),
  ]

  let assert Ok(matches) = notice.licence_files(files)

  should.equal(list.map(matches, fn(match) { match.path }), [
    "./docs/copying.adoc",
    "./priv/LICENSE.md",
    "./src/NOTICE",
  ])
}

pub fn licence_file_matching_is_case_insensitive_test() {
  let files = [file("./licence.MD", "licence")]

  let assert Ok(matches) = notice.licence_files(files)

  should.equal(list.map(matches, fn(match) { match.path }), ["./licence.MD"])
}

pub fn licence_file_matching_decodes_only_matched_files_test() {
  let files = [
    binary_file("./image.bin", <<255>>),
    file("./LICENSE", "license"),
  ]

  let assert Ok(matches) = notice.licence_files(files)

  should.equal(matches, [
    notice.NoticeFile(path: "./LICENSE", contents: "license"),
  ])
}

pub fn licence_file_matching_returns_matched_decode_errors_test() {
  let files = [
    binary_file("./LICENSE", <<255>>),
    file("./NOTICE", "notice"),
  ]

  should.equal(
    notice.licence_files(files),
    Error(source_archive.InvalidText("./LICENSE")),
  )
}

pub fn selected_packages_default_to_prod_scope_test() {
  let manifest_value =
    manifest.SbomManifest(
      entries: [
        manifest_entry(
          "prod_dep",
          "1.0.0",
          manifest.HexProvenance("AAAA", None),
          ["shared"],
        ),
        manifest_entry(
          "dev_dep",
          "1.0.0",
          manifest.HexProvenance("BBBB", None),
          [],
        ),
        manifest_entry(
          "shared",
          "1.0.0",
          manifest.HexProvenance("CCCC", None),
          [],
        ),
      ],
      root_requirements: ["prod_dep", "dev_dep"],
    )
  let scopes =
    dict.from_list([
      #("prod_dep", manifest.Prod),
      #("shared", manifest.Prod),
      #("dev_dep", manifest.Dev),
    ])

  let selected =
    notice.selected_entries(manifest_value, scopes, include_dev: False)

  should.equal(list.map(selected, fn(entry) { entry.name }), [
    "prod_dep",
    "shared",
  ])
}

pub fn selected_packages_include_dev_when_requested_test() {
  let manifest_value =
    manifest.SbomManifest(
      entries: [
        manifest_entry(
          "prod_dep",
          "1.0.0",
          manifest.HexProvenance("AAAA", None),
          [],
        ),
        manifest_entry(
          "dev_dep",
          "1.0.0",
          manifest.HexProvenance("BBBB", None),
          [],
        ),
      ],
      root_requirements: ["prod_dep", "dev_dep"],
    )
  let scopes =
    dict.from_list([
      #("prod_dep", manifest.Prod),
      #("dev_dep", manifest.Dev),
    ])

  let selected =
    notice.selected_entries(manifest_value, scopes, include_dev: True)

  should.equal(list.map(selected, fn(entry) { entry.name }), [
    "prod_dep",
    "dev_dep",
  ])
}

pub fn selected_packages_treat_missing_scope_as_prod_test() {
  let manifest_value =
    manifest.SbomManifest(
      entries: [
        manifest_entry(
          "missing_scope",
          "1.0.0",
          manifest.HexProvenance("AAAA", None),
          [],
        ),
      ],
      root_requirements: ["missing_scope"],
    )

  let selected =
    notice.selected_entries(manifest_value, dict.new(), include_dev: False)

  should.equal(list.map(selected, fn(entry) { entry.name }), ["missing_scope"])
}

pub fn git_source_rejects_unsupported_repo_test() {
  // An arbitrary host is not one of the supported git providers.
  let unsupported =
    manifest_entry(
      "git_dep",
      "1.0.0",
      manifest.GitProvenance(
        repo: "https://example.com/example/git_dep",
        commit: "abc",
        path: None,
      ),
      [],
    )
  let assert Error(notice.UnsupportedSource("git_dep", "git", _)) =
    notice.package_source(unsupported)

  // A non-HTTPS / SCP-style git URL is rejected outright.
  let scp =
    manifest_entry(
      "git_dep",
      "1.0.0",
      manifest.GitProvenance(
        repo: "git@github.com:example/git_dep.git",
        commit: "abc",
        path: None,
      ),
      [],
    )
  let assert Error(notice.UnsupportedSource("git_dep", "git", _)) =
    notice.package_source(scp)
}

pub fn git_source_accepts_github_repo_test() {
  let entry =
    manifest_entry(
      "git_dep",
      "1.0.0",
      manifest.GitProvenance(
        repo: "https://github.com/example/git_dep.git",
        commit: "abc",
        path: None,
      ),
      [],
    )

  let assert Ok(notice.GitPackage(repo, url, commit, None)) =
    notice.package_source(entry)
  should.equal(
    repo,
    repository.Repository(repository.GitHub, "example", "git_dep"),
  )
  should.equal(url, "https://github.com/example/git_dep.git")
  should.equal(commit, "abc")
}

pub fn git_source_accepts_gitlab_repo_test() {
  let entry =
    manifest_entry(
      "git_dep",
      "1.0.0",
      manifest.GitProvenance(
        repo: "https://gitlab.com/example/git_dep",
        commit: "def",
        path: None,
      ),
      [],
    )

  let assert Ok(notice.GitPackage(repo, url, commit, None)) =
    notice.package_source(entry)
  should.equal(
    repo,
    repository.Repository(repository.GitLab, "example", "git_dep"),
  )
  should.equal(url, "https://gitlab.com/example/git_dep")
  should.equal(commit, "def")
}

pub fn git_source_accepts_codeberg_repo_test() {
  let entry =
    manifest_entry(
      "git_dep",
      "1.0.0",
      manifest.GitProvenance(
        repo: "https://codeberg.org/example/git_dep.git",
        commit: "ghi",
        path: None,
      ),
      [],
    )

  let assert Ok(notice.GitPackage(repo, url, commit, None)) =
    notice.package_source(entry)
  should.equal(
    repo,
    repository.Repository(repository.Codeberg, "example", "git_dep"),
  )
  should.equal(url, "https://codeberg.org/example/git_dep.git")
  should.equal(commit, "ghi")
}

pub fn path_source_returns_path_package_test() {
  let entry =
    manifest_entry(
      "local_dep",
      "1.0.0",
      manifest.PathProvenance(path: "../local_dep"),
      [],
    )

  should.equal(
    notice.package_source(entry),
    Ok(notice.PathPackage(path: "../local_dep")),
  )
}

pub fn unknown_source_returns_unsupported_source_test() {
  let entry =
    manifest_entry(
      "weird",
      "1.0.0",
      manifest.UnknownProvenance(source: "rebar3"),
      [],
    )

  should.equal(
    notice.package_source(entry),
    Error(notice.UnsupportedSource(
      package: "weird",
      source: "rebar3",
      detail: "unsupported source",
    )),
  )
}

pub fn render_notice_entries_is_deterministic_test() {
  let entries = [
    notice.NoticeEntry(
      package: package("beta", notice.HexPackage(outer_checksum: "BBBB")),
      files: [notice.NoticeFile(path: "./LICENSE", contents: "Beta text\n")],
    ),
    notice.NoticeEntry(
      package: package(
        "alpha",
        notice.GitPackage(
          repository: repository.Repository(
            repository.GitHub,
            "example",
            "alpha",
          ),
          url: "https://github.com/example/alpha",
          commit: "abc123",
          path: None,
        ),
      ),
      files: [
        notice.NoticeFile(path: "./NOTICE.txt", contents: "Alpha notice\n"),
        notice.NoticeFile(path: "./LICENSE", contents: "Alpha license\n"),
      ],
    ),
  ]
  let equals = string.repeat("=", times: 80)
  let dashes = string.repeat("-", times: 80)
  let expected =
    "Third-party licences\n"
    <> "Generated by licence_audit notices from manifest.toml.\n\n"
    <> equals
    <> "\n"
    <> "Products using this licence:\n"
    <> "  alpha 1.0.0\n"
    <> "    Source: git https://github.com/example/alpha @ abc123\n"
    <> "    Declared licences: MIT\n"
    <> "    Licence files: ./LICENSE\n"
    <> dashes
    <> "\n"
    <> "Alpha license\n"
    <> "\n"
    <> equals
    <> "\n"
    <> "Products using this licence:\n"
    <> "  beta 1.0.0\n"
    <> "    Source: hex\n"
    <> "    Declared licences: MIT\n"
    <> "    Licence files: ./LICENSE\n"
    <> dashes
    <> "\n"
    <> "Beta text\n"
    <> "\n"
    <> equals
    <> "\n"
    <> "Additional notices for alpha 1.0.0\n"
    <> "Source: git https://github.com/example/alpha @ abc123\n"
    <> "Declared licences: MIT\n"
    <> "Notice files: ./NOTICE.txt\n"
    <> dashes
    <> "\n"
    <> "Alpha notice\n"

  should.equal(notice.render(entries, manifest_path: "manifest.toml"), expected)
}

pub fn render_groups_products_with_identical_licence_text_test() {
  let entries = [
    notice.NoticeEntry(
      package: package("beta", notice.HexPackage(outer_checksum: "BBBB")),
      files: [
        notice.NoticeFile(path: "./LICENSE", contents: "Shared text\r\n"),
        notice.NoticeFile(path: "./NOTICE", contents: "Beta notice\n"),
      ],
    ),
    notice.NoticeEntry(
      package: package("alpha", notice.HexPackage(outer_checksum: "AAAA")),
      files: [
        notice.NoticeFile(path: "./COPYING", contents: "Shared text\n"),
        notice.NoticeFile(path: "./LICENSE", contents: "Shared text"),
      ],
    ),
  ]

  let output = notice.render(entries, manifest_path: "manifest.toml")

  should.equal(list.length(string.split(output, on: "Shared text\n")), 2)
  should.equal(
    list.length(string.split(output, on: "Products using this licence:\n")),
    2,
  )
  assert string.contains(output, "  alpha 1.0.0\n")
  assert string.contains(output, "    Licence files: ./COPYING, ./LICENSE\n")
  assert string.contains(output, "  beta 1.0.0\n")
  assert string.contains(output, "Additional notices for beta 1.0.0\n")
  assert string.contains(output, "Beta notice\n")
}

pub fn render_groups_identical_spdx_fallback_text_test() {
  let entries = [
    notice.NoticeEntry(
      package: package("beta", notice.HexPackage(outer_checksum: "BBBB")),
      files: [
        notice.spdx_file(
          spdx.LicenseRequirement("Apache-2.0"),
          "Canonical Apache text\n",
        ),
        notice.NoticeFile(path: "./NOTICE.txt", contents: "Beta notice\n"),
      ],
    ),
    notice.NoticeEntry(
      package: package("alpha", notice.HexPackage(outer_checksum: "AAAA")),
      files: [
        notice.spdx_file(
          spdx.LicenseRequirement("Apache-2.0"),
          "Canonical Apache text",
        ),
      ],
    ),
  ]

  let output = notice.render(entries, manifest_path: "manifest.toml")

  should.equal(
    list.length(string.split(output, on: "Canonical Apache text\n")),
    2,
  )
  should.equal(
    list.length(string.split(output, on: "Products using this licence:\n")),
    2,
  )
  assert string.contains(
    output,
    "Licence files: SPDX-License-List/Apache-2.0.txt",
  )
  assert !string.contains(output, "Additional notices for alpha")
  assert string.contains(output, "Additional notices for beta 1.0.0")
  assert string.contains(output, "Notice files: ./NOTICE.txt")
}

pub fn render_unknown_declared_licences_test() {
  let entry =
    notice.NoticeEntry(
      package: notice.NoticePackage(
        name: "local_dep",
        version: "0.1.0",
        declared_licences: [],
        repo_links: [],
        source: notice.PathPackage(path: "../local_dep"),
        scope: manifest.Prod,
      ),
      files: [notice.NoticeFile(path: "LICENSE", contents: "Local text")],
    )

  let output = notice.render([entry], manifest_path: "manifest.toml")

  assert string.contains(output, "Declared licences: unknown")
  assert string.contains(output, "Source: path ../local_dep")
  assert string.ends_with(output, "\n")
}

pub fn has_licence_file_detects_licence_type_files_test() {
  assert notice.has_licence_file([notice.NoticeFile("./LICENSE", "x")])
  assert notice.has_licence_file([notice.NoticeFile("COPYING", "x")])
  assert notice.has_licence_file([notice.NoticeFile("licence.md", "x")])
  // A NOTICE-only set does not count as having a licence.
  assert !notice.has_licence_file([notice.NoticeFile("./NOTICE.txt", "x")])
  assert !notice.has_licence_file([notice.NoticeFile("README.md", "x")])
  assert !notice.has_licence_file([
    notice.NoticeFile("SPDX-License-List/NOTICE", "attribution"),
  ])
}

pub fn licence_files_only_drops_ancillary_notice_test() {
  let files = [
    notice.NoticeFile("LICENSE", "lic"),
    notice.NoticeFile("NOTICE.txt", "notice"),
    notice.NoticeFile("COPYING", "copying"),
    notice.NoticeFile("SPDX-License-List/NOTICE", "attribution"),
  ]
  should.equal(notice.licence_files_only(files), [
    notice.NoticeFile("LICENSE", "lic"),
    notice.NoticeFile("COPYING", "copying"),
  ])
}

pub fn spdx_file_labels_synthetic_origin_test() {
  should.equal(
    notice.spdx_file(spdx.LicenseRequirement("Apache-2.0"), "text"),
    notice.NoticeFile("SPDX-License-List/Apache-2.0.txt", "text"),
  )
}

pub fn describe_error_formats_all_variants_test() {
  should.equal(
    notice.describe_error(notice.MissingLicenceText(["beta", "alpha"])),
    "Missing licence text for packages: alpha, beta",
  )
  should.equal(
    notice.describe_error(notice.MetadataFailed(
      package: "gleam_stdlib",
      reason: "package not found on Hex",
    )),
    "Failed to resolve licence metadata for gleam_stdlib: package not found on Hex",
  )
  should.equal(
    notice.describe_error(notice.UnsupportedSource(
      package: "git_dep",
      source: "git",
      detail: "not a github.com repository",
    )),
    "Cannot generate notices for package `git_dep` (source: git, not a github.com repository)",
  )
  should.equal(
    notice.describe_error(notice.FetchFailed(
      package: "gleam_stdlib",
      reason: "network failure",
    )),
    "Failed to fetch source archive for gleam_stdlib: network failure",
  )
  should.equal(
    notice.describe_error(notice.ArchiveFailed(
      package: "gleam_stdlib",
      reason: "invalid archive",
    )),
    "Failed to extract source archive for gleam_stdlib: invalid archive",
  )
  should.equal(
    notice.describe_error(notice.ChecksumMismatch(
      package: "gleam_stdlib",
      expected: "aaaa",
      actual: "bbbb",
    )),
    "Checksum mismatch for gleam_stdlib: expected AAAA, got BBBB",
  )
  should.equal(
    notice.describe_error(notice.PathReadFailed(
      package: "local_dep",
      path: "../local_dep",
      reason: "enoent",
    )),
    "Failed to read path dependency local_dep at ../local_dep: enoent",
  )
  should.equal(
    notice.describe_error(notice.SpdxFetchFailed(
      package: "gleam_stdlib",
      id: "Apache-2.0",
      reason: "network failure",
    )),
    "Failed to fetch canonical SPDX text for gleam_stdlib (Apache-2.0): network failure",
  )
  should.equal(
    notice.describe_error(notice.OutputWriteFailed(
      path: "THIRD_PARTY_LICENSES.txt",
      reason: "eperm",
    )),
    "Failed to write notices to THIRD_PARTY_LICENSES.txt: eperm",
  )
}

// --- Pure HTTP status → outcome mapping (network-free) -----------------------

pub fn commit_response_maps_404_to_not_found_test() {
  let repo = repository.Repository(repository.GitHub, "o", "r")
  should.equal(notice.commit_response(repo, 404, ""), Ok(None))
}

pub fn commit_response_maps_github_422_to_not_found_test() {
  let repo = repository.Repository(repository.GitHub, "o", "r")
  should.equal(notice.commit_response(repo, 422, ""), Ok(None))
}

pub fn commit_response_decodes_sha_on_2xx_test() {
  let repo = repository.Repository(repository.GitHub, "o", "r")
  should.equal(
    notice.commit_response(
      repo,
      200,
      "{\"object\":{\"type\":\"commit\",\"sha\":\"abc123\"}}",
    ),
    Ok(option.Some("abc123")),
  )
  // A 2xx body missing the provider's SHA field is treated as "not found".
  should.equal(notice.commit_response(repo, 200, "{}"), Ok(None))
}

pub fn annotated_github_tags_are_peeled_to_commits_test() {
  let repo = repository.Repository(repository.GitHub, "o", "r")
  should.equal(
    notice.resolve_tag(repo, "v1.0.0", fn(req) {
      case req.path {
        "/repos/o/r/git/ref/tags/v1.0.0" ->
          Ok(#(200, "{\"object\":{\"type\":\"tag\",\"sha\":\"outer-tag\"}}"))
        "/repos/o/r/git/tags/outer-tag" ->
          Ok(#(200, "{\"object\":{\"type\":\"tag\",\"sha\":\"inner-tag\"}}"))
        "/repos/o/r/git/tags/inner-tag" ->
          Ok(#(
            200,
            "{\"object\":{\"type\":\"commit\",\"sha\":\"locked-commit\"}}",
          ))
        _ -> panic as "unexpected tag request"
      }
    }),
    Ok(Some("locked-commit")),
  )
}

pub fn cyclic_annotated_tags_fail_without_unbounded_requests_test() {
  let repo = repository.Repository(repository.GitHub, "o", "r")
  should.equal(
    notice.resolve_tag(repo, "v1.0.0", fn(_) {
      Ok(#(200, "{\"object\":{\"type\":\"tag\",\"sha\":\"cycle\"}}"))
    }),
    Error(notice.FetchInvalidTag),
  )
}

pub fn commit_response_maps_other_status_to_transient_test() {
  let repo = repository.Repository(repository.GitLab, "o", "r")
  should.equal(
    notice.commit_response(repo, 500, ""),
    Error(notice.FetchUnexpectedResponse(500)),
  )
}

pub fn spdx_response_maps_404_to_unknown_test() {
  let requirement = spdx.LicenseRequirement("MIT")
  should.equal(notice.spdx_response(requirement, 404, ""), Ok(None))
}

pub fn spdx_response_decodes_text_on_2xx_test() {
  let requirement = spdx.LicenseRequirement("MIT")
  should.equal(
    notice.spdx_response(requirement, 200, "{\"licenseText\":\"MIT text\"}"),
    Ok(option.Some("MIT text")),
  )
  should.equal(notice.spdx_response(requirement, 200, "{}"), Ok(None))
}

pub fn spdx_response_maps_other_status_to_transient_test() {
  let requirement = spdx.ExceptionRequirement("LLVM-exception")
  should.equal(
    notice.spdx_response(requirement, 503, ""),
    Error(notice.FetchUnexpectedResponse(503)),
  )
}

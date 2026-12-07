import gleam/bit_array
import gleam/http/request
import gleam/json
import gleam/list
import gleam/option.{None}
import gleam/result
import gleam/string
import gleeunit/should
import licence_audit/hex
import licence_audit/manifest
import licence_audit/network
import licence_audit/notice
import licence_audit/source_archive
import simplifile

const fixture_dir = "test/fixtures/notices/archive_fixture"

pub fn with_tar(
  entries: List(#(String, BitArray)),
  check: fn(BitArray) -> a,
) -> a {
  with_tar_gz(entries, fn(bytes) { check(gunzip(bytes)) })
}

pub fn metadata_archive(licences: List(String)) -> BitArray {
  let metadata =
    "{<<\"licenses\">>, ["
    <> string.join(
      list.map(licences, fn(licence) {
        "<<" <> json.to_string(json.string(licence)) <> "/utf8>>"
      }),
      ",",
    )
    <> "]}.\n"
  with_tar([#("metadata.config", <<metadata:utf8>>)], fn(bytes) { bytes })
}

pub fn metadata_clients(
  fetcher: fn(String) -> Result(hex.PackageMetadata, hex.Error),
) -> notice.Clients {
  notice.Clients(..notice.default_clients(), fetch_hex_tarball: fn(name, _) {
    case fetcher(name) {
      Ok(metadata) -> Ok(metadata_archive(metadata.licences))
      Error(_) -> Error(notice.FetchNetworkFailure)
    }
  })
}

pub fn notice_archive(licences: List(String)) -> BitArray {
  let assert Ok([metadata]) =
    source_archive.extract_tar(metadata_archive(licences))
  with_tar_gz(
    [
      #("NOTICE.txt", <<"Package attribution":utf8>>),
      #("README.md", <<"Readme":utf8>>),
    ],
    fn(contents) {
      with_tar(
        [
          #("metadata.config", metadata.contents),
          #("contents.tar.gz", contents),
        ],
        fn(bytes) { bytes },
      )
    },
  )
}

pub fn with_beryl_archive(check: fn(BitArray) -> a) -> a {
  with_tar_gz(
    [
      #("beryl-abcdef/gleam.toml", <<
        "name = \"beryl\"\nversion = \"1.0.0\"\nlicences = [\"BSD-3-Clause\"]\ndescription = \"Repository root metadata\"\n":utf8,
      >>),
      #("beryl-abcdef/LICENSE", <<"Repository root licence":utf8>>),
      #("beryl-abcdef/packages/beryl_protocol/gleam.toml", <<
        "name = \"beryl_protocol\"\nversion = \"1.0.0\"\nlicences = [\"MIT\"]\ndescription = \"Selected protocol metadata\"\n":utf8,
      >>),
      #("beryl-abcdef/packages/beryl_protocol/LICENSE", <<
        "Protocol licence":utf8,
      >>),
      #("beryl-abcdef/packages/beryl_protocol/NOTICE", <<
        "Protocol attribution":utf8,
      >>),
      #("beryl-abcdef/packages/beryl_protocol/vendor/LICENSE", <<
        "Vendored licence":utf8,
      >>),
      #("beryl-abcdef/packages/beryl_sibling/gleam.toml", <<
        "name = \"beryl_sibling\"\nversion = \"1.0.0\"\nlicences = [\"Apache-2.0\"]\ndescription = \"Sibling package metadata\"\n":utf8,
      >>),
      #("beryl-abcdef/packages/beryl_sibling/LICENSE", <<
        "Sibling licence":utf8,
      >>),
      #("beryl-abcdef/packages/beryl_protocol_extra/LICENSE", <<
        "Prefix sibling licence":utf8,
      >>),
      #("beryl-abcdef/packages/notice_only/NOTICE", <<
        "Only package attribution":utf8,
      >>),
      #("beryl-abcdef/packages/nested_only/legal/LICENSE", <<
        "Nested package licence":utf8,
      >>),
      #("beryl-abcdef/packages/blank_root/LICENSE", <<" \t\n":utf8>>),
      #("beryl-abcdef/packages/blank_root/NOTICE", <<
        "Blank-root package attribution":utf8,
      >>),
      #("beryl-abcdef/packages/blank_root/legal/COPYING", <<
        "Nested copying text":utf8,
      >>),
    ],
    check,
  )
}

pub fn package_metadata_lookup_respects_subdirectory_test() {
  with_beryl_archive(fn(bytes) {
    let assert Ok(contents) =
      source_archive.extract_package_file_tar_gz(
        bytes,
        "packages/beryl_protocol",
        "gleam.toml",
      )
    let assert Ok(text) = bit_array.to_string(contents)
    assert string.contains(text, "Selected protocol metadata")
    should.equal(
      source_archive.extract_package_file_tar_gz(
        bytes,
        "packages/notice_only",
        "gleam.toml",
      ),
      Error(source_archive.MissingRootFile),
    )
    should.equal(
      source_archive.extract_package_file_tar_gz(
        bytes,
        "packages/beryl",
        "gleam.toml",
      ),
      Error(source_archive.MissingRootFile),
    )
  })
}

pub fn package_paths_preserve_package_relative_directories_test() {
  should.equal(
    source_archive.package_paths(
      ["./repo/packages/dep/legal/LICENSE", "./repo/packages/dep_extra/LICENSE"],
      "packages/dep",
    ),
    [#("./repo/packages/dep/legal/LICENSE", "legal/LICENSE")],
  )
  should.equal(
    source_archive.package_paths(
      ["README.md", "packages/dep/LICENSE"],
      "packages/dep",
    ),
    [#("packages/dep/LICENSE", "LICENSE")],
  )
}

pub fn package_metadata_does_not_require_repository_root_metadata_test() {
  let metadata = <<"name = \"beryl_protocol\"\nlicences = [\"MIT\"]\n":utf8>>
  with_tar_gz(
    [
      #("beryl-abcdef/README.md", <<"Monorepo readme":utf8>>),
      #("beryl-abcdef/packages/beryl_protocol/gleam.toml", metadata),
      #("beryl-abcdef/packages/beryl_sibling/LICENSE", <<
        "Sibling licence":utf8,
      >>),
    ],
    fn(bytes) {
      should.equal(
        source_archive.extract_package_file_tar_gz(
          bytes,
          "packages/beryl_protocol",
          "gleam.toml",
        ),
        Ok(metadata),
      )
    },
  )
}

@external(erlang, "source_archive_test_ffi", "with_tar_gz")
pub fn with_tar_gz(
  entries: List(#(String, BitArray)),
  check: fn(BitArray) -> a,
) -> a

type NonRegularEntry {
  Directory
  Symlink
}

@external(erlang, "source_archive_test_ffi", "with_non_regular_tar_gz")
fn with_non_regular_tar_gz(
  name: String,
  kind: NonRegularEntry,
  entries: List(#(String, BitArray)),
  check: fn(BitArray) -> a,
) -> a

@external(erlang, "source_archive_test_ffi", "large_binary")
fn large_binary() -> BitArray

@external(erlang, "source_archive_test_ffi", "with_inflation_count")
fn with_inflation_count(check: fn() -> a) -> #(a, Int)

@external(erlang, "source_archive_test_ffi", "gunzip")
fn gunzip(bytes: BitArray) -> BitArray

@external(erlang, "source_archive_test_ffi", "gzip")
fn gzip(bytes: BitArray) -> BitArray

@external(erlang, "source_archive_test_ffi", "corrupt_crc")
fn corrupt_crc(bytes: BitArray) -> BitArray

@external(erlang, "source_archive_test_ffi", "incompressible_binary")
fn incompressible_binary() -> BitArray

type SparseEncoding {
  GnuSparse
  GnuSparseExtended
  PaxSparse(key: String)
  GlobalPaxSparse(key: String)
}

@external(erlang, "source_archive_test_ffi", "sparse_tar")
fn sparse_tar(encoding: SparseEncoding) -> BitArray

@external(erlang, "source_archive_test_ffi", "with_tar_read_count")
fn with_tar_read_count(check: fn() -> a) -> #(a, Int)

/// Count attempted downloads across workers. The check must join all workers
/// before returning and must not retain the counted callback.
@external(erlang, "source_archive_test_ffi", "with_download_count")
pub fn with_download_count(
  fetch: fn() -> Result(BitArray, notice.FetchError),
  check: fn(fn() -> Result(BitArray, notice.FetchError)) -> a,
) -> #(a, Int)

/// Serve bytes over loopback HTTP and count actual completed responses.
/// The check must join all network workers before returning. Up to 64 GETs
/// and 128 connections are supported; headers and socket operations are bounded.
@external(erlang, "source_archive_test_ffi", "with_archive_downloads")
pub fn with_archive_downloads(
  bytes: BitArray,
  check: fn(String) -> a,
) -> #(a, Int)

@external(erlang, "source_archive_test_ffi", "with_tar_extractions")
fn with_tar_extractions(
  check: fn() -> a,
) -> #(a, List(Result(List(#(String, Int)), String)))

@external(erlang, "source_archive_test_ffi", "global_pax_tar")
fn global_pax_tar(record: BitArray) -> BitArray

@external(erlang, "source_archive_ffi", "extract_tar")
fn extract_tar_with_limit(
  bytes: BitArray,
  limit: Int,
) -> Result(List(#(String, BitArray)), source_archive.ArchiveError)

@external(erlang, "source_archive_ffi", "extract_tar_gz")
fn extract_tar_gz_with_limit(
  bytes: BitArray,
  limit: Int,
) -> Result(List(#(String, BitArray)), source_archive.ArchiveError)

@external(erlang, "source_archive_ffi", "extract_tar_selected")
fn extract_tar_selected_with_limit(
  bytes: BitArray,
  select: fn(List(String)) -> List(#(String, String)),
  limit: Int,
) -> Result(List(#(String, BitArray)), source_archive.ArchiveError)

@external(erlang, "source_archive_ffi", "extract_tar_gz_selected")
fn extract_tar_gz_selected_with_limit(
  bytes: BitArray,
  select: fn(List(String)) -> List(#(String, String)),
  limit: Int,
) -> Result(List(#(String, BitArray)), source_archive.ArchiveError)

@external(erlang, "source_archive_ffi", "extract_root_file_tar_gz")
fn extract_root_with_limit(
  bytes: BitArray,
  filename: String,
  limit: Int,
) -> Result(BitArray, source_archive.ArchiveError)

@external(erlang, "source_archive_ffi", "prepare_tar")
fn prepare_tar(
  bytes: BitArray,
  limit: Int,
) -> Result(BitArray, source_archive.ArchiveError)

@external(erlang, "source_archive_test_ffi", "with_inflate_stats")
fn with_inflate_stats(check: fn() -> a) -> #(a, Int, Int)

pub fn plain_tar_selected_uses_inventory_and_remaps_output_test() {
  with_tar(
    [
      #("metadata.config", <<"metadata":utf8>>),
      #("contents.tar.gz", large_binary()),
      #("other.bin", <<"other":utf8>>),
    ],
    fn(bytes) {
      let #(outcome, extractions) =
        with_tar_extractions(fn() {
          source_archive.extract_tar_selected(bytes, fn(paths) {
            should.equal(paths, [
              "metadata.config",
              "contents.tar.gz",
              "other.bin",
            ])
            [#("metadata.config", "selected.config")]
          })
        })
      should.equal(
        outcome,
        Ok([source_archive.ArchiveFile("selected.config", <<"metadata":utf8>>)]),
      )
      should.equal(extractions, [Ok([#("metadata.config", 8)])])
      should.equal(
        source_archive.extract_tar_selected(bytes, fn(_) { [] }),
        Ok([]),
      )
    },
  )
  should.equal(
    source_archive.extract_tar_selected(<<"not a tar":utf8>>, fn(_) {
      panic as "invalid archives must not invoke the selector"
    }),
    Error(source_archive.InvalidArchive),
  )
}

pub fn locked_hex_metadata_extracts_only_exact_metadata_member_test() {
  let assert Ok([metadata]) =
    source_archive.extract_tar(metadata_archive(["MIT"]))
  let large = large_binary()
  with_tar(
    [
      #("contents.tar.gz", large),
      #("nested/metadata.config", large),
      #("metadata.config.bak", large),
      #("METADATA.config", large),
      #("metadata.config", metadata.contents),
      #("other-large.bin", large),
    ],
    fn(bytes) {
      let assert Ok(checksum) = source_archive.sha256_hex(bytes)
      let #(outcome, extractions) =
        with_tar_extractions(fn() {
          notice.hex_metadata_from_locked_source(
            "example",
            "1.0.0",
            checksum,
            fn(_, _) { Ok(bytes) },
          )
        })
      should.equal(outcome, Ok(hex.licences_only(["MIT"])))
      // This is erl_tar's result, before any Gleam filtering. A full outer
      // extraction followed by filtering would include all the large members.
      should.equal(extractions, [
        Ok([#("metadata.config", bit_array.byte_size(metadata.contents))]),
      ])
    },
  )
}

pub fn locked_hex_metadata_does_not_extract_near_match_members_test() {
  with_tar(
    [
      #("contents.tar.gz", large_binary()),
      #("nested/metadata.config", <<"not root metadata":utf8>>),
      #("metadata.config.bak", <<"not root metadata":utf8>>),
    ],
    fn(bytes) {
      let assert Ok(checksum) = source_archive.sha256_hex(bytes)
      let #(outcome, extractions) =
        with_tar_extractions(fn() {
          notice.hex_metadata_from_locked_source(
            "example",
            "1.0.0",
            checksum,
            fn(_, _) { Ok(bytes) },
          )
        })
      should.equal(
        outcome,
        Error(notice.MetadataFailed(
          "example",
          "locked Hex archive has no metadata.config",
        )),
      )
      should.equal(extractions, [Ok([])])
    },
  )
}

pub fn locked_git_metadata_and_notices_share_one_inflation_test() -> Nil {
  let entry =
    manifest.SbomEntry(
      name: "dep",
      version: "1.0.0",
      requirements: [],
      provenance: manifest.GitProvenance(
        repo: "https://github.com/example/dep",
        commit: "abcdef",
        path: None,
      ),
    )
  list.each(
    [
      #("root licence", [
        notice.NoticeFile("LICENSE", "root licence"),
        notice.NoticeFile("NOTICE", "attribution"),
      ]),
      #(" \t\r\n", [
        notice.NoticeFile("NOTICE", "attribution"),
        notice.NoticeFile("legal/COPYING", "nested licence"),
      ]),
    ],
    fn(test_case) {
      let #(root_licence, expected) = test_case
      with_tar_gz(
        [
          #("dep-abcdef/gleam.toml", <<
            "name = \"dep\"\nversion = \"1.0.0\"\nlicences = [\"MIT\"]\n":utf8,
          >>),
          #("dep-abcdef/LICENSE", bit_array.from_string(root_licence)),
          #("dep-abcdef/NOTICE", <<"attribution":utf8>>),
          #("dep-abcdef/legal/COPYING", <<"nested licence":utf8>>),
        ],
        fn(bytes) {
          let clients =
            notice.Clients(
              ..notice.default_clients(),
              fetch_git_archive: fn(_, _) { Ok(bytes) },
            )
          // Count real zlib initialisations across metadata and both notice
          // passes, not just the initial archive preparation or fetch calls.
          let #(outcome, inflations) =
            with_inflation_count(fn() {
              notice.locked_metadata_and_notices(entry, clients)
            })
          let assert Ok(#(metadata, notices)) = outcome
          should.equal(metadata.licences, ["MIT"])
          should.equal(notices, Ok(expected))
          should.equal(inflations, 1)
          Nil
        },
      )
    },
  )
}

pub fn archive_download_fixture_counts_repeated_worker_requests_test() -> Nil {
  let bytes = <<"archive":utf8>>
  list.each([0, 1, 2], fn(expected_count) {
    let #(_, count) =
      with_archive_downloads(bytes, fn(url) {
        let assert Ok(archive_request) = request.to(url)
        let inputs = list.take(["first", "second"], expected_count)
        let outcomes =
          network.fetch(inputs, fn(input) { input }, fn(_) {
            notice.fetch_tarball(request.map(
              archive_request,
              bit_array.from_string,
            ))
          })
        should.equal(outcomes, list.map(inputs, fn(_) { Ok(Ok(bytes)) }))
        Nil
      })
    should.equal(count, expected_count)
    Nil
  })
}

pub fn tar_preparation_enforces_exact_byte_limit_test() {
  list.each([63, 64, 65], fn(size) {
    let bytes = bit_array.from_string(string.repeat("x", size))
    let expected = case size > 64 {
      True -> Error(source_archive.InvalidArchive)
      False -> Ok(bytes)
    }
    should.equal(prepare_tar(bytes, 64), expected)
    should.equal(prepare_tar(gzip(bytes), 64), expected)
  })
}

pub fn gzip_bomb_stops_inflation_and_closes_resource_test() {
  let bytes = gzip(large_binary())
  let #(outcome, calls, closes) =
    with_inflate_stats(fn() { prepare_tar(bytes, 64) })
  should.equal(outcome, Error(source_archive.InvalidArchive))
  should.equal(calls, 1)
  should.equal(closes, 1)
}

pub fn concatenated_gzip_members_share_output_limit_test() {
  let first = bit_array.from_string(string.repeat("x", 63))
  let first_gzip = gzip(first)
  list.each([0, 1, 2], fn(extra) {
    let second = bit_array.from_string(string.repeat("y", extra))
    let gzip = bit_array.concat([first_gzip, gzip(second)])
    let expected = case extra > 1 {
      True -> Error(source_archive.InvalidArchive)
      False -> Ok(bit_array.concat([first, second]))
    }
    should.equal(prepare_tar(gzip, 64), expected)
  })
  let later = gzip(<<"second member":utf8>>)
  let assert Ok(truncated) =
    bit_array.slice(later, 0, bit_array.byte_size(later) - 1)
  list.each([corrupt_crc(later), truncated], fn(later) {
    let #(outcome, _, closes) =
      with_inflate_stats(fn() {
        prepare_tar(bit_array.concat([first_gzip, later]), 100)
      })
    should.equal(outcome, Error(source_archive.InvalidArchive))
    should.equal(closes, 1)
  })
}

pub fn concatenated_members_support_all_tar_and_hex_paths_test() {
  with_tar_gz(
    [
      #("gleam.toml", <<"metadata":utf8>>),
      #("LICENSE", <<"licence":utf8>>),
      #("assets/random.bin", incompressible_binary()),
    ],
    fn(bytes) {
      let plain = gunzip(bytes)
      let size = bit_array.byte_size(plain)
      list.each([512, 16_384], fn(split) {
        let assert Ok(first) = bit_array.slice(plain, 0, split)
        let assert Ok(rest) = bit_array.slice(plain, split, size - split)
        let members = bit_array.concat([gzip(first), gzip(rest)])
        assert bit_array.byte_size(members) > 16_384
        should.equal(prepare_tar(members, size), Ok(plain))
        should.equal(
          prepare_tar(members, size - 1),
          Error(source_archive.InvalidArchive),
        )
        should.equal(
          source_archive.extract_tar_gz(members),
          source_archive.extract_tar(plain),
        )
        should.equal(
          source_archive.extract_tar_gz_selected(
            members,
            notice.selected_notice_paths,
          ),
          Ok([source_archive.ArchiveFile("LICENSE", <<"licence":utf8>>)]),
        )
        should.equal(
          source_archive.extract_root_file_tar_gz(members, "gleam.toml"),
          Ok(<<"metadata":utf8>>),
        )
        with_tar_gz([#("contents.tar.gz", members)], fn(outer) {
          should.equal(
            source_archive.extract_hex_contents(gunzip(outer)),
            source_archive.extract_tar(plain),
          )
          should.equal(
            source_archive.extract_hex_contents_selected(
              gunzip(outer),
              notice.selected_notice_paths,
            ),
            Ok([source_archive.ArchiveFile("LICENSE", <<"licence":utf8>>)]),
          )
        })
      })
    },
  )
}

pub fn corrupt_and_truncated_gzip_close_resource_test() {
  let bytes = gzip(<<"licence":utf8>>)
  let assert Ok(truncated) =
    bit_array.slice(bytes, 0, bit_array.byte_size(bytes) - 1)
  list.each([truncated, corrupt_crc(bytes), <<31, 139, 0>>], fn(bytes) {
    let #(outcome, _, closes) =
      with_inflate_stats(fn() { prepare_tar(bytes, 64) })
    should.equal(outcome, Error(source_archive.InvalidArchive))
    should.equal(closes, 1)
    should.equal(
      source_archive.extract_tar_gz(bytes),
      Error(source_archive.InvalidArchive),
    )
    should.equal(
      source_archive.extract_tar_gz_selected(
        bytes,
        notice.selected_notice_paths,
      ),
      Error(source_archive.InvalidArchive),
    )
    should.equal(
      source_archive.extract_root_file_tar_gz(bytes, "gleam.toml"),
      Error(source_archive.InvalidArchive),
    )
  })
}

pub fn extraction_limits_include_unselected_members_test() {
  should.equal(source_archive.max_decompressed_bytes, 268_435_456)
  with_tar_gz(
    [
      #("gleam.toml", <<"metadata":utf8>>),
      #("LICENSE", <<"licence":utf8>>),
      #(
        "assets/irrelevant.bin",
        bit_array.from_string(string.repeat("x", 32_768)),
      ),
    ],
    fn(bytes) {
      let plain = gunzip(bytes)
      let size = bit_array.byte_size(plain)
      list.each([size - 1, size, size + 1], fn(limit) {
        let expected = case limit < size {
          True -> Error(source_archive.InvalidArchive)
          False -> Ok([#("LICENSE", <<"licence":utf8>>)])
        }
        let expected_full = result.replace(expected, Nil)
        should.equal(
          extract_tar_with_limit(plain, limit) |> result.replace(Nil),
          expected_full,
        )
        should.equal(
          extract_tar_selected_with_limit(
            plain,
            notice.selected_notice_paths,
            limit,
          ),
          expected,
        )
        list.each([bytes, plain], fn(data) {
          should.equal(
            extract_tar_gz_selected_with_limit(
              data,
              notice.selected_notice_paths,
              limit,
            ),
            expected,
          )
          let expected_root = case limit < size {
            True -> Error(source_archive.InvalidArchive)
            False -> Ok(<<"metadata":utf8>>)
          }
          should.equal(
            extract_root_with_limit(data, "gleam.toml", limit),
            expected_root,
          )
          should.equal(
            extract_tar_gz_with_limit(data, limit) |> result.replace(Nil),
            expected_full,
          )
        })
      })
    },
  )
}

pub fn sparse_members_are_rejected_before_any_otp_tar_read_test() {
  let keys = [
    "GNU.sparse.size",
    "GNU.sparse.realsize",
    "GNU.sparse.numblocks",
    "GNU.sparse.offset",
    "GNU.sparse.numbytes",
    "GNU.sparse.map",
    "GNU.sparse.major",
    "GNU.sparse.minor",
    "GNU.sparse.name",
  ]
  let encodings =
    list.append(
      [GnuSparse, GnuSparseExtended],
      list.append(list.map(keys, PaxSparse), list.map(keys, GlobalPaxSparse)),
    )
  list.each(encodings, fn(encoding) {
    let plain = sparse_tar(encoding)
    // Physical bytes fit comfortably; the logical sparse size is only 32 KiB.
    let limit = 8192
    assert bit_array.byte_size(plain) < limit
    let assert Ok(first) = bit_array.slice(plain, 0, 512)
    let assert Ok(rest) =
      bit_array.slice(plain, 512, bit_array.byte_size(plain) - 512)
    let concatenated = bit_array.concat([gzip(first), gzip(rest)])
    let #(_, reads) =
      with_tar_read_count(fn() {
        should.equal(
          extract_tar_with_limit(plain, limit),
          Error(source_archive.InvalidArchive),
        )
        should.equal(
          extract_tar_selected_with_limit(
            plain,
            notice.selected_notice_paths,
            limit,
          ),
          Error(source_archive.InvalidArchive),
        )
        list.each([plain, gzip(plain), concatenated], fn(data) {
          should.equal(
            prepare_tar(data, limit),
            Error(source_archive.InvalidArchive),
          )
          should.equal(
            extract_tar_gz_with_limit(data, limit),
            Error(source_archive.InvalidArchive),
          )
          should.equal(
            extract_tar_gz_selected_with_limit(
              data,
              fn(_) { panic as "selection must not run for sparse archives" },
              limit,
            ),
            Error(source_archive.InvalidArchive),
          )
          should.equal(
            extract_root_with_limit(data, "gleam.toml", limit),
            Error(source_archive.InvalidArchive),
          )
        })
      })
    should.equal(reads, 0)
  })
}

pub fn global_pax_deletion_and_multiline_records_allow_extraction_test() {
  list.each(
    [<<"12 comment=\n":utf8>>, <<"15 comment=a\nb\n":utf8>>],
    fn(record) {
      let plain = global_pax_tar(record)
      let limit = 8192
      assert bit_array.byte_size(plain) < limit
      let expected =
        Ok([
          #("gleam.toml", <<"metadata":utf8>>),
          #("LICENSE", <<"licence":utf8>>),
        ])
      should.equal(extract_tar_with_limit(plain, limit), expected)
      list.each([plain, gzip(plain)], fn(data) {
        should.equal(prepare_tar(data, limit), Ok(plain))
        should.equal(extract_tar_gz_with_limit(data, limit), expected)
        should.equal(
          extract_tar_gz_selected_with_limit(
            data,
            notice.selected_notice_paths,
            limit,
          ),
          Ok([#("LICENSE", <<"licence":utf8>>)]),
        )
        should.equal(
          extract_root_with_limit(data, "gleam.toml", limit),
          Ok(<<"metadata":utf8>>),
        )
      })
    },
  )
}

pub fn global_pax_sparse_values_after_multiline_are_rejected_before_otp_test() {
  list.each(
    [
      <<"20 GNU.sparse.size=\n":utf8>>,
      <<"15 comment=a\nb\n20 GNU.sparse.size=\n":utf8>>,
      <<"15 comment=a\nb\n25 GNU.sparse.size=32768\n":utf8>>,
    ],
    fn(record) {
      let plain = global_pax_tar(record)
      let limit = 8192
      assert bit_array.byte_size(plain) < limit
      let #(_, reads) =
        with_tar_read_count(fn() {
          should.equal(
            extract_tar_with_limit(plain, limit),
            Error(source_archive.InvalidArchive),
          )
          should.equal(
            extract_tar_selected_with_limit(
              plain,
              notice.selected_notice_paths,
              limit,
            ),
            Error(source_archive.InvalidArchive),
          )
          list.each([plain, gzip(plain)], fn(data) {
            should.equal(
              prepare_tar(data, limit),
              Error(source_archive.InvalidArchive),
            )
            should.equal(
              extract_tar_gz_with_limit(data, limit),
              Error(source_archive.InvalidArchive),
            )
            should.equal(
              extract_tar_gz_selected_with_limit(
                data,
                notice.selected_notice_paths,
                limit,
              ),
              Error(source_archive.InvalidArchive),
            )
            should.equal(
              extract_root_with_limit(data, "gleam.toml", limit),
              Error(source_archive.InvalidArchive),
            )
          })
        })
      should.equal(reads, 0)
    },
  )
}

pub fn global_pax_malformed_lengths_are_bounded_test() {
  list.each(
    [
      <<"999999999999999999999999999999999999 comment=a\n":utf8>>,
      <<"0 comment=a\n":utf8>>,
      <<"3 comment=a\n":utf8>>,
      <<"x comment=a\n":utf8>>,
      <<"15 comment=a\n":utf8>>,
      <<"15 comment=a\nb!":utf8>>,
    ],
    fn(record) {
      let plain = global_pax_tar(record)
      list.each([plain, gzip(plain)], fn(data) {
        should.equal(
          prepare_tar(data, 8192),
          Error(source_archive.InvalidArchive),
        )
      })
    },
  )
}

pub fn sparse_markers_in_regular_payloads_are_not_headers_test() {
  with_tar_gz(
    [
      #("gleam.toml", <<"metadata":utf8>>),
      #("LICENSE", <<"licence":utf8>>),
      #("assets/embedded.tar", sparse_tar(GnuSparse)),
      #("assets/pax.txt", <<"26 GNU.sparse.size=32768\n":utf8>>),
    ],
    fn(bytes) {
      let plain = gunzip(bytes)
      let limit = bit_array.byte_size(plain)
      list.each([plain, bytes], fn(data) {
        should.equal(prepare_tar(data, limit), Ok(plain))
        should.equal(
          extract_tar_gz_selected_with_limit(
            data,
            notice.selected_notice_paths,
            limit,
          ),
          Ok([#("LICENSE", <<"licence":utf8>>)]),
        )
        should.equal(
          extract_root_with_limit(data, "gleam.toml", limit),
          Ok(<<"metadata":utf8>>),
        )
      })
    },
  )
}

pub fn hex_outer_and_inner_tar_limits_test() {
  let assert Ok(outer) = simplifile.read_bits(fixture_dir <> "/hex.tar")
  let outer_size = bit_array.byte_size(outer)
  should.equal(
    extract_tar_with_limit(outer, outer_size - 1),
    Error(source_archive.InvalidArchive),
  )
  should.equal(
    extract_tar_selected_with_limit(
      outer,
      fn(_) { [#("contents.tar.gz", "contents.tar.gz")] },
      outer_size - 1,
    ),
    Error(source_archive.InvalidArchive),
  )
  let assert Ok(files) =
    extract_tar_selected_with_limit(
      outer,
      fn(_) { [#("contents.tar.gz", "contents.tar.gz")] },
      outer_size,
    )
  let assert Ok(contents) = list.key_find(files, "contents.tar.gz")
  let inner_size = bit_array.byte_size(gunzip(contents))
  should.equal(
    extract_tar_gz_with_limit(contents, inner_size - 1),
    Error(source_archive.InvalidArchive),
  )
  should.equal(
    extract_tar_gz_selected_with_limit(
      contents,
      notice.selected_notice_paths,
      inner_size - 1,
    ),
    Error(source_archive.InvalidArchive),
  )
  let assert Ok(_) =
    extract_tar_gz_selected_with_limit(
      contents,
      notice.selected_notice_paths,
      inner_size,
    )
}

pub fn all_archive_paths_share_checked_preparation_test() {
  with_tar_gz([#("gleam.toml", <<"name = \"fixture\"":utf8>>)], fn(bytes) {
    let plain = gunzip(bytes)
    let #(full, count) =
      with_inflation_count(fn() { source_archive.extract_tar_gz(bytes) })
    should.equal(count, 1)
    should.equal(full, source_archive.extract_tar(plain))
    let #(root, count) =
      with_inflation_count(fn() {
        source_archive.extract_root_file_tar_gz(bytes, "gleam.toml")
      })
    should.equal(count, 1)
    should.equal(root, Ok(<<"name = \"fixture\"":utf8>>))
    should.equal(
      source_archive.extract_root_file_tar_gz(plain, "gleam.toml"),
      root,
    )
  })
  let assert Ok(outer) = simplifile.read_bits(fixture_dir <> "/hex.tar")
  let #(full, count) =
    with_inflation_count(fn() { source_archive.extract_hex_contents(outer) })
  should.equal(count, 1)
  let assert Ok(_) = full
  let #(selected, count) =
    with_inflation_count(fn() {
      source_archive.extract_hex_contents_selected(
        outer,
        notice.selected_notice_paths,
      )
    })
  should.equal(count, 1)
  let assert Ok(_) = selected
}

pub fn selected_extraction_omits_large_unrelated_member_test() {
  with_tar_gz(
    [
      #("repo/LICENSE", <<"Licence text":utf8>>),
      #("repo/assets/large.bin", large_binary()),
      #("repo/vendor/LICENSE", <<"Vendored licence":utf8>>),
    ],
    fn(bytes) {
      let #(extracted, inflations) =
        with_inflation_count(fn() {
          source_archive.extract_tar_gz_selected(
            bytes,
            notice.selected_notice_paths,
          )
        })
      should.equal(inflations, 1)
      let assert Ok(files) = extracted
      should.equal(files, [
        source_archive.ArchiveFile("LICENSE", <<"Licence text":utf8>>),
      ])
      should.equal(
        list.fold(files, 0, fn(total, file) {
          total + bit_array.byte_size(file.contents)
        }),
        12,
      )
    },
  )
}

pub fn selected_extraction_preserves_full_inventory_root_test() {
  with_tar_gz(
    [
      #("repo/README.md", <<"readme":utf8>>),
      #("repo/vendor/LICENSE", <<"licence":utf8>>),
    ],
    fn(bytes) {
      should.equal(
        source_archive.extract_tar_gz_selected(
          bytes,
          notice.selected_notice_paths,
        ),
        Ok([source_archive.ArchiveFile("vendor/LICENSE", <<"licence":utf8>>)]),
      )
    },
  )
}

pub fn selected_extraction_does_not_infer_root_from_selected_subset_test() {
  with_tar_gz(
    [
      #("README.md", <<"readme":utf8>>),
      #("vendor/LICENSE", <<"licence":utf8>>),
    ],
    fn(bytes) {
      should.equal(
        source_archive.extract_tar_gz_selected(
          bytes,
          notice.selected_notice_paths,
        ),
        Ok([source_archive.ArchiveFile("vendor/LICENSE", <<"licence":utf8>>)]),
      )
    },
  )
}

pub fn selected_extraction_handles_no_matches_test() {
  with_tar_gz([#("repo/README.md", <<"readme":utf8>>)], fn(bytes) {
    let #(extracted, inflations) =
      with_inflation_count(fn() {
        source_archive.extract_tar_gz_selected(
          bytes,
          notice.selected_notice_paths,
        )
      })
    should.equal(extracted, Ok([]))
    should.equal(inflations, 1)
  })
  should.equal(
    source_archive.extract_tar_gz_selected(
      <<1:size(1)>>,
      notice.selected_notice_paths,
    ),
    Error(source_archive.InvalidArchive),
  )
}

pub fn selected_extraction_accepts_uncompressed_tar_like_otp_test() {
  with_tar_gz([#("repo/LICENSE", <<"licence":utf8>>)], fn(bytes) {
    should.equal(
      source_archive.extract_tar_gz_selected(
        gunzip(bytes),
        notice.selected_notice_paths,
      ),
      source_archive.extract_tar_gz_selected(
        bytes,
        notice.selected_notice_paths,
      ),
    )
  })
}

pub fn selected_extraction_reports_invalid_gzip_test() {
  should.equal(
    source_archive.extract_tar_gz_selected(
      <<31, 139, 0>>,
      notice.selected_notice_paths,
    ),
    Error(source_archive.InvalidArchive),
  )
}

pub fn selected_extraction_preserves_unicode_names_test() {
  with_tar_gz(
    [
      #("repo/README.md", <<"readme":utf8>>),
      #("repo/LICENCE-\u{00F1}", <<"licence":utf8>>),
    ],
    fn(bytes) {
      should.equal(
        source_archive.extract_tar_gz_selected(
          bytes,
          notice.selected_notice_paths,
        ),
        Ok([source_archive.ArchiveFile("LICENCE-\u{00F1}", <<"licence":utf8>>)]),
      )
    },
  )
}

pub fn sha256_hex_is_uppercase_test() {
  let assert Ok(bits) = simplifile.read_bits(fixture_dir <> "/hex.tar")

  let assert Ok(digest) = source_archive.sha256_hex(bits)

  should.equal(string.uppercase(digest), digest)
  should.equal(string.length(digest), 64)
}

pub fn sha256_hex_rejects_non_byte_aligned_bits_test() {
  should.equal(
    source_archive.sha256_hex(<<1:size(1)>>),
    Error(source_archive.InvalidArchive),
  )
}

pub fn text_contents_decodes_valid_utf8_test() {
  let file =
    source_archive.ArchiveFile(
      path: "./LICENSE",
      contents: bit_array.from_string("Fixture licence text\n"),
    )

  should.equal(source_archive.text_contents(file), Ok("Fixture licence text\n"))
}

pub fn text_contents_rejects_invalid_utf8_test() {
  let file = source_archive.ArchiveFile(path: "./image.bin", contents: <<255>>)

  should.equal(
    source_archive.text_contents(file),
    Error(source_archive.InvalidText("./image.bin")),
  )
}

pub fn extract_tar_gz_returns_text_files_test() {
  let assert Ok(bits) = simplifile.read_bits(fixture_dir <> "/contents.tar.gz")

  let assert Ok(files) = source_archive.extract_tar_gz(bits)

  let paths = list.map(files, fn(file) { file.path })
  assert list.contains(paths, "./LICENSE")
  assert list.contains(paths, "./NOTICE.txt")
  let assert [licence] =
    list.filter(files, fn(file) { file.path == "./LICENSE" })
  should.equal(
    source_archive.text_contents(licence),
    Ok("Fixture licence text\n"),
  )
}

pub fn extract_tar_gz_allows_binary_non_license_members_test() {
  let assert Ok(bits) =
    simplifile.read_bits(fixture_dir <> "/contents_with_binary.tar.gz")

  let assert Ok(files) = source_archive.extract_tar_gz(bits)

  let paths = list.map(files, fn(file) { file.path })
  assert list.contains(paths, "./LICENSE")
  assert list.contains(paths, "./image.bin")
  let assert [licence] =
    list.filter(files, fn(file) { file.path == "./LICENSE" })
  should.equal(
    source_archive.text_contents(licence),
    Ok("Fixture licence text\n"),
  )
}

pub fn extract_hex_contents_reads_inner_contents_tarball_test() {
  let assert Ok(bits) = simplifile.read_bits(fixture_dir <> "/hex.tar")

  let assert Ok(files) = source_archive.extract_hex_contents(bits)

  let paths = list.map(files, fn(file) { file.path })
  assert list.contains(paths, "./LICENSE")
  assert list.contains(paths, "./NOTICE.txt")
}

pub fn extract_root_file_tar_gz_reads_only_root_metadata_test() {
  let assert Ok(bits) =
    simplifile.read_bits("test/fixtures/sbom_metadata/git.tar.gz")
  let assert Ok(contents) =
    source_archive.extract_root_file_tar_gz(bits, "gleam.toml")
  let assert Ok(text) = bit_array.to_string(contents)

  assert string.contains(text, "Metadata from the locked Git archive")
  should.equal(
    source_archive.extract_root_file_tar_gz(bits, "missing.toml"),
    Error(source_archive.MissingRootFile),
  )
}

pub fn root_metadata_distinguishes_flat_and_wrapped_archives_test() {
  list.each(["", "./", "././"], fn(prefix) {
    list.each(["", "repo/"], fn(wrapper) {
      with_tar_gz(
        [
          #(prefix <> wrapper <> "gleam.toml", <<"root":utf8>>),
          #(wrapper <> "examples/gleam.toml", <<"example":utf8>>),
          #("././" <> wrapper <> "src/main.gleam", <<"source":utf8>>),
        ],
        fn(bytes) {
          list.each([bytes, gunzip(bytes)], fn(data) {
            should.equal(
              source_archive.extract_root_file_tar_gz(data, "gleam.toml"),
              Ok(<<"root":utf8>>),
            )
          })
        },
      )
    })
  })
}

pub fn root_metadata_uses_the_full_regular_file_inventory_test() {
  list.each(
    [
      [],
      [#("README.md", <<"readme":utf8>>)],
      [
        #("README.md", <<"readme":utf8>>),
        #("examples/gleam.toml", <<"not root":utf8>>),
      ],
      [
        #("repo/gleam.toml", <<"not a common root":utf8>>),
        #("other/README.md", <<"readme":utf8>>),
      ],
      [#("repo/examples/gleam.toml", <<"nested":utf8>>)],
      [
        #("gleam.toml", <<"first":utf8>>),
        #("././gleam.toml", <<"duplicate":utf8>>),
      ],
      [
        #("repo/gleam.toml", <<"first":utf8>>),
        #("./repo/gleam.toml", <<"duplicate":utf8>>),
      ],
      [
        #("gleam.toml", <<"first":utf8>>),
        #("gleam.toml", <<"duplicate":utf8>>),
      ],
    ],
    fn(entries) {
      with_tar_gz(entries, fn(bytes) {
        should.equal(
          source_archive.extract_root_file_tar_gz(bytes, "gleam.toml"),
          Error(source_archive.MissingRootFile),
        )
      })
    },
  )
}

pub fn root_metadata_ignores_directory_and_symlink_collisions_test() {
  list.each([Directory, Symlink], fn(kind) {
    list.each(["", "repo/"], fn(wrapper) {
      // An identically named non-regular member is not a duplicate file.
      with_non_regular_tar_gz(
        wrapper <> "gleam.toml",
        kind,
        [#(wrapper <> "gleam.toml", <<"root":utf8>>)],
        fn(bytes) {
          should.equal(
            source_archive.extract_root_file_tar_gz(bytes, "gleam.toml"),
            Ok(<<"root":utf8>>),
          )
        },
      )
      // Non-regular entries neither supply metadata nor determine the wrapper.
      with_non_regular_tar_gz(
        "gleam.toml",
        kind,
        [#("repo/gleam.toml", <<"root":utf8>>)],
        fn(bytes) {
          should.equal(
            source_archive.extract_root_file_tar_gz(bytes, "gleam.toml"),
            Ok(<<"root":utf8>>),
          )
        },
      )
    })
    with_non_regular_tar_gz("gleam.toml", kind, [], fn(bytes) {
      should.equal(
        source_archive.extract_root_file_tar_gz(bytes, "gleam.toml"),
        Error(source_archive.MissingRootFile),
      )
    })
  })
}

pub fn root_metadata_does_not_accept_absolute_or_parent_paths_test() {
  list.each(
    [
      "/gleam.toml",
      "../gleam.toml",
      "repo/../gleam.toml",
    ],
    fn(path) {
      with_tar_gz([#(path, <<"not root":utf8>>)], fn(bytes) {
        should.equal(
          source_archive.extract_root_file_tar_gz(bytes, "gleam.toml"),
          Error(source_archive.MissingRootFile),
        )
      })
    },
  )
  should.equal(
    source_archive.extract_root_file_tar_gz(<<1:size(1)>>, "gleam.toml"),
    Error(source_archive.InvalidArchive),
  )
}

pub fn prefixed_root_metadata_preserves_exact_archive_byte_limit_test() {
  with_tar_gz(
    [
      #("././repo/gleam.toml", <<"root":utf8>>),
      #("repo/assets/unused.bin", <<"unselected":utf8>>),
    ],
    fn(bytes) {
      let plain = gunzip(bytes)
      let size = bit_array.byte_size(plain)
      list.each([bytes, plain], fn(data) {
        should.equal(
          extract_root_with_limit(data, "gleam.toml", size),
          Ok(<<"root":utf8>>),
        )
        should.equal(
          extract_root_with_limit(data, "gleam.toml", size - 1),
          Error(source_archive.InvalidArchive),
        )
      })
    },
  )
}

pub fn extract_tar_rejects_invalid_archive_test() {
  let result = source_archive.extract_tar(<<"not a tar":utf8>>)

  should.equal(result, Error(source_archive.InvalidArchive))
}

pub fn extract_tar_rejects_non_byte_aligned_bits_test() {
  let result = source_archive.extract_tar(<<1:size(1)>>)

  should.equal(result, Error(source_archive.InvalidArchive))
}

pub fn extract_tar_gz_rejects_non_byte_aligned_bits_test() {
  let result = source_archive.extract_tar_gz(<<1:size(1)>>)

  should.equal(result, Error(source_archive.InvalidArchive))
}

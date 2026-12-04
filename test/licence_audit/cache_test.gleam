import gleam/int
import gleam/list
import gleam/option.{None, Some}
import gleam/string
import gleam/time/timestamp
import gleeunit/should
import licence_audit/cache
import licence_audit/cache_dir
import licence_audit/cache_support
import licence_audit/hex
import licence_audit/manifest
import licence_audit/notice
import licence_audit/progress
import licence_audit/source_archive
import licence_audit/source_archive_test
import simplifile

const tmp_dir = "build/tmp/cache_test"

type ConcurrentWriteError

@external(erlang, "cache_process_test_ffi", "concurrent_writes")
fn concurrent_writes(
  cache_path: String,
  first_key: String,
  first_value: String,
  second_key: String,
  second_value: String,
) -> Result(Nil, ConcurrentWriteError)

@external(erlang, "cache_process_test_ffi", "with_locked_entry")
fn with_locked_entry(path: String, run: fn() -> Nil) -> Nil

fn fresh_path(name: String) -> String {
  let _ = simplifile.create_directory_all(tmp_dir)
  let path = tmp_dir <> "/" <> name
  let _ = simplifile.delete(path)
  path
}

fn pkg(name: String, version: String) -> manifest.Package {
  manifest.Package(
    name: name,
    version: version,
    requirements: [],
    outer_checksum: "",
  )
}

fn reporter() -> progress.Reporter {
  progress.capturing(progress.Verbose, "report")
}

fn metadata_with_publisher(publisher: String) -> hex.PackageMetadata {
  hex.PackageMetadata(
    licences: ["MIT"],
    description: Some("Package metadata"),
    links: [#("HexDocs", "https://hexdocs.pm/example")],
    publisher: Some(publisher),
  )
}

fn write_cache_entry_without_timestamp(
  path: String,
  key: String,
  metadata: hex.PackageMetadata,
) {
  let assert Ok(table) = cache_dir.open_table(Some(path), "hex-v2", "test")
  let assert Ok(_) =
    cache_dir.insert(table, key, hex.encode_cache_entry(metadata))
  Nil
}

fn detail_messages(rep: progress.Reporter) -> List(String) {
  progress.events(rep)
  |> list.filter_map(fn(event) {
    case event {
      progress.Event(progress.Detail, message) -> Ok(message)
      _ -> Error(Nil)
    }
  })
}

fn any_contains(values: List(String), needle: String) -> Bool {
  list.any(values, fn(value) { string.contains(value, needle) })
}

fn warning_messages(rep: progress.Reporter) -> List(String) {
  progress.events(rep)
  |> list.filter_map(fn(event) {
    case event {
      progress.Event(progress.Warning, message) -> Ok(message)
      _ -> Error(Nil)
    }
  })
}

pub fn immutable_cache_ignores_incomplete_legacy_metadata_test() {
  let path = fresh_path("immutable_legacy")
  let key = "example@1.0.0@hex:ABC"
  write_cache_entry_without_timestamp(
    path,
    "$immutable:" <> key,
    hex.licences_only([]),
  )
  let handle = cache.open(cache.Enabled(Some(path)))
  let metadata = hex.licences_only(["MIT"])
  let assert #(Ok(fetched), None) =
    cache.fetch_immutable(handle, key, fn() { Ok(metadata) })
  should.equal(fetched, metadata)
  let assert None = cache.close(handle)
}

pub fn immutable_git_metadata_cache_isolates_package_subdirectories_test() {
  let handle =
    cache.open(cache.Enabled(Some(fresh_path("immutable_git_paths"))))
  list.each(
    [
      #(None, "BSD-3-Clause"),
      #(Some("packages/beryl_protocol"), "MIT"),
      #(Some("packages/beryl_sibling"), "Apache-2.0"),
    ],
    fn(pair) {
      let key =
        "dep@1.0.0@"
        <> manifest.git_source_identity(
          "https://github.com/example/beryl",
          "abcdef",
          pair.0,
        )
      let expected = hex.licences_only([pair.1])
      should.equal(cache.fetch_immutable(handle, key, fn() { Ok(expected) }), #(
        Ok(expected),
        None,
      ))
      should.equal(
        cache.fetch_immutable(handle, key, fn() {
          panic as "immutable metadata must be cached per package subdirectory"
        }),
        #(Ok(expected), None),
      )
    },
  )
  let assert None = cache.close(handle)
}

pub fn disabled_cache_bypasses_storage_test() {
  let handle = cache.open(cache.Disabled)
  let warning = cache.close(handle)

  should.equal(warning, None)
}

pub fn open_failure_preserves_licence_warning_test() {
  let _ = simplifile.create_directory_all(tmp_dir)
  let blocker = tmp_dir <> "/open-blocker"
  let _ = simplifile.write("data", to: blocker)
  let path = blocker <> "/cache"
  let handle = cache.open(cache.Enabled(path: Some(path)))
  let assert Some(warning) = cache.close(handle)
  should.be_true(string.starts_with(
    warning,
    "Unable to open licence cache at " <> path <> "/hex-v2: ",
  ))
}

pub fn write_failure_preserves_licence_warning_test() {
  let path = fresh_path("write_failure")
  let handle = cache.open(cache.Enabled(path: Some(path)))
  let fetcher = fn(_name) { Ok(hex.licences_only(["MIT"])) }
  cache_support.break_store(path <> "/hex-v2")
  let #(result, rep) =
    cache.wrap(handle, fetcher)(pkg("gleam_stdlib", "1.0.0"), reporter())
  let assert Ok(_) = result
  should.be_true(
    list.any(rep.deferred, fn(event) {
      event.kind == progress.Warning
      && string.starts_with(
        event.message,
        "Failed to access licence cache: write gleam_stdlib@1.0.0:",
      )
    }),
  )
  let assert None = cache.close(handle)
}

pub fn disabled_cache_logs_passthrough_test() {
  let handle = cache.open(cache.Disabled)
  let fetcher = fn(_name) { Ok(hex.licences_only(["MIT"])) }
  let #(result, rep) =
    cache.wrap(handle, fetcher)(pkg("gleam_stdlib", "1.0.0"), reporter())
  let assert Ok(metadata) = result
  should.equal(metadata.licences, ["MIT"])
  let assert True = any_contains(detail_messages(rep), "Cache disabled")
  let assert None = cache.close(handle)
}

pub fn quiet_read_warning_survives_successful_refetch_test() {
  let path = fresh_path("quiet_read_warning")
  let handle = cache.open(cache.Enabled(Some(path)))
  let assert Ok(Nil) =
    cache_support.corrupt_entry(path <> "/hex-v2", "example@1.0.0")
  let fetcher = fn(_name) { Ok(hex.licences_only(["MIT"])) }
  let assert #(Ok(metadata), Some(warning)) =
    cache.fetch_cached_quiet(handle, "example", "1.0.0", fetcher)
  should.equal(metadata.licences, ["MIT"])
  should.be_true(string.contains(warning, "read example@1.0.0:"))
  let assert #(Ok(_), None) =
    cache.fetch_cached_quiet(handle, "example", "1.0.0", fn(_) {
      panic as "the repaired entry must be cached"
    })
  let assert None = cache.close(handle)
}

pub fn explicit_metadata_warnings_preserve_fetch_results_test() {
  let path = fresh_path("explicit_metadata_warnings")
  let handle = cache.open(cache.Enabled(Some(path)))
  cache_support.break_store(path <> "/hex-v2")
  let assert #(Ok(metadata), Some(write_warning)) =
    cache.fetch_immutable(handle, "locked", fn() {
      Ok(hex.licences_only(["MIT"]))
    })
  should.equal(metadata.licences, ["MIT"])
  should.be_true(string.contains(write_warning, "write $immutable:v2:locked:"))
  let assert #(Error(hex.NotFound), Some(read_warning)) =
    cache.fetch_cached_quiet(handle, "missing", "1.0.0", fn(_) {
      Error(hex.NotFound)
    })
  should.be_true(string.contains(read_warning, "read missing@1.0.0:"))
  let assert None = cache.close(handle)
}

pub fn cache_round_trip_persists_metadata_test() {
  let path = fresh_path("round_trip")

  // First run: cache miss writes through to disk.
  let handle = cache.open(cache.Enabled(path: Some(path)))
  let fetcher = fn(_name) { Ok(hex.licences_only(["MIT"])) }
  let #(result, rep1) =
    cache.wrap(handle, fetcher)(pkg("gleam_stdlib", "1.0.0"), reporter())
  let assert Ok(metadata) = result
  should.equal(metadata.licences, ["MIT"])
  let messages = detail_messages(rep1)
  let assert True = any_contains(messages, "Cache miss")
  let assert True = any_contains(messages, "Cached licence metadata")
  let assert None = cache.close(handle)

  // Second run: hit — fetcher must not be called.
  let handle = cache.open(cache.Enabled(path: Some(path)))
  let exploding = fn(_name) {
    panic as "fetcher must not be called on cache hit"
  }

  let #(result, rep2) =
    cache.wrap(handle, exploding)(pkg("gleam_stdlib", "1.0.0"), reporter())
  let assert Ok(cached) = result
  should.equal(cached.licences, ["MIT"])
  let assert True = any_contains(detail_messages(rep2), "Cache hit")
  let assert None = cache.close(handle)
}

pub fn separate_vms_keep_distinct_successful_writes() {
  let path = fresh_path("separate_vms")
  let assert Ok(store) = cache_dir.open_table(Some(path), "", "test")
  let assert Ok(Nil) =
    concurrent_writes(
      path,
      "first-key",
      "first-value",
      "second-key",
      "second-value",
    )
  should.equal(cache_dir.lookup(store, "first-key"), Ok("first-value"))
  should.equal(cache_dir.lookup(store, "second-key"), Ok("second-value"))
}

pub fn bound_values_round_trip_test() {
  let path = fresh_path("bound_values")
  let key = "key\"/../\\ \u{03BB}"
  let value = "quoted '\u{0000}\u{00E9}\u{4E2D}"
  let assert Ok(store) = cache_dir.open_table(Some(path), "", "test")
  should.equal(cache_dir.insert_at(store, key, value, Some(0)), Ok(Nil))
  should.equal(
    cache_dir.lookup_entry(store, key),
    Ok(cache_dir.Entry(value, Some(0))),
  )
  should.equal(cache_dir.insert(store, key, value), Ok(Nil))
  should.equal(
    cache_dir.lookup_entry(store, key),
    Ok(cache_dir.Entry(value, None)),
  )
  should.equal(simplifile.read_directory(path), Ok([entry_name(path, key)]))
}

fn entry_name(path: String, key: String) -> String {
  string.drop_start(
    cache_support.entry_path(path, key),
    string.length(path) + 1,
  )
}

pub fn immutable_cache_entries_do_not_expire_test() {
  let path = fresh_path("immutable")
  let key = "example@1.0.0@hex:ABC"

  let handle = cache.open(cache.Enabled(path: Some(path)))
  let assert #(Ok(metadata), None) =
    cache.fetch_immutable(handle, key, fn() {
      Ok(metadata_with_publisher("archived"))
    })
  should.equal(metadata.publisher, Some("archived"))
  let assert None = cache.close(handle)

  let handle = cache.open(cache.Enabled(path: Some(path)))
  let assert #(Ok(cached), None) =
    cache.fetch_immutable(handle, key, fn() {
      panic as "immutable fetcher must not run on a cache hit"
    })
  should.equal(cached.publisher, Some("archived"))
  let assert None = cache.close(handle)
}

pub fn locked_licence_cache_reuses_sbom_evidence_and_isolates_checksums_test() {
  let path = fresh_path("locked_licences")
  let archive = source_archive_test.metadata_archive(["Apache-2.0"])
  let assert Ok(checksum) = source_archive.sha256_hex(archive)
  let package = manifest.Package("example", "1.0.0", [], checksum)
  let handle = cache.open(cache.Enabled(Some(path)))
  let key = "example@1.0.0@hex:" <> checksum
  let assert #(Ok(metadata), None) =
    cache.fetch_immutable(handle, key, fn() {
      notice.hex_metadata_from_locked_source(
        package.name,
        package.version,
        checksum,
        fn(_, _) { Ok(archive) },
      )
    })
  let assert None = cache.close(handle)
  // Mutable API cache entries cannot replace checksum-verified declarations.
  write_cache_entry_without_timestamp(
    path,
    "example@1.0.0",
    hex.licences_only(["MIT"]),
  )
  let handle = cache.open(cache.Enabled(Some(path)))
  let #(cached, _) =
    cache.wrap_locked(handle, fn(_, _, _) {
      panic as "verified SBOM metadata must be reused without downloading"
    })(
      manifest.Package(..package, outer_checksum: string.lowercase(checksum)),
      reporter(),
    )
  should.equal(cached, Ok(metadata))
  let other_archive = source_archive_test.metadata_archive(["MIT"])
  let assert Ok(other_checksum) = source_archive.sha256_hex(other_archive)
  let #(changed, _) =
    cache.wrap_locked(handle, fn(name, version, expected) {
      should.equal(expected, other_checksum)
      notice.hex_metadata_from_locked_source(name, version, expected, fn(_, _) {
        Ok(other_archive)
      })
    })(manifest.Package(..package, outer_checksum: other_checksum), reporter())
  should.equal(changed, Ok(hex.licences_only(["MIT"])))
  let assert None = cache.close(handle)
}

pub fn cache_key_includes_version_test() {
  let path = fresh_path("version_key")

  let handle = cache.open(cache.Enabled(path: Some(path)))
  let v1 = fn(_name) { Ok(hex.licences_only(["MIT"])) }
  let _ = cache.wrap(handle, v1)(pkg("foo", "1.0.0"), reporter())
  let assert None = cache.close(handle)

  // Different version → different key → fetcher must be re-invoked.
  let handle = cache.open(cache.Enabled(path: Some(path)))
  let v2 = fn(_name) { Ok(hex.licences_only(["Apache-2.0"])) }
  let #(result, _) = cache.wrap(handle, v2)(pkg("foo", "2.0.0"), reporter())
  let assert Ok(metadata) = result
  should.equal(metadata.licences, ["Apache-2.0"])
  let assert None = cache.close(handle)
}

pub fn cache_reuses_metadata_for_seven_days_test() {
  let now = 1_000_000
  list.each([-1, 0, 172_800, 604_799, 604_800, 604_801], fn(age_seconds) {
    let path = fresh_path("ttl_" <> int.to_string(age_seconds))
    let assert Ok(table) = cache_dir.open_table(Some(path), "hex-v2", "test")
    list.each(["reported", "quiet"], fn(name) {
      let key = name <> "@1.0.0"
      let assert Ok(_) =
        cache_dir.insert_at(
          table,
          key,
          hex.encode_cache_entry(metadata_with_publisher("cached")),
          Some(now - age_seconds),
        )
    })

    let handle =
      cache.open(cache.Enabled(path: Some(path)))
      |> cache.with_clock(fn() { now })
    let expired = age_seconds < 0 || age_seconds >= 604_800
    let fetcher = fn(_name) {
      should.be_true(expired)
      Ok(metadata_with_publisher("fresh"))
    }
    let expected = case expired {
      True -> Some("fresh")
      False -> Some("cached")
    }
    let #(result, _) =
      cache.wrap(handle, fetcher)(pkg("reported", "1.0.0"), reporter())
    let assert Ok(metadata) = result
    should.equal(metadata.publisher, expected)
    let assert #(Ok(quiet_metadata), None) =
      cache.fetch_cached_quiet(handle, "quiet", "1.0.0", fetcher)
    should.equal(quiet_metadata.publisher, expected)
    list.each(["reported", "quiet"], fn(name) {
      let assert Ok(entry) = cache_dir.lookup_entry(table, name <> "@1.0.0")
      should.equal(
        entry.cached_at,
        Some(case expired {
          True -> now
          False -> now - age_seconds
        }),
      )
    })
    let assert None = cache.close(handle)
  })
}

pub fn cache_refetches_legacy_enriched_entry_instead_of_stale_publisher_test() {
  let path = fresh_path("legacy_enriched_refetch")
  write_cache_entry_without_timestamp(
    path,
    "example@1.0.0",
    metadata_with_publisher("old-owner"),
  )

  let handle = cache.open(cache.Enabled(path: Some(path)))
  let fetcher = fn(_name) { Ok(metadata_with_publisher("new-owner")) }
  let #(result, rep) =
    cache.wrap(handle, fetcher)(pkg("example", "1.0.0"), reporter())

  let assert Ok(metadata) = result
  should.equal(metadata.publisher, Some("new-owner"))
  let assert True = any_contains(detail_messages(rep), "Cache miss")
  let assert None = cache.close(handle)
}

pub fn corrupt_cache_entry_is_refetched_test() {
  let path = fresh_path("corrupt")
  let assert Ok(table) = cache_dir.open_table(Some(path), "hex-v2", "test")
  let assert Ok(_) =
    cache_dir.insert_at(
      table,
      "example@1.0.0",
      "not valid json",
      Some(now_seconds()),
    )

  let handle = cache.open(cache.Enabled(path: Some(path)))
  let fetcher = fn(_name) { Ok(metadata_with_publisher("refetched")) }
  let #(result, rep) =
    cache.wrap(handle, fetcher)(pkg("example", "1.0.0"), reporter())
  let assert Ok(metadata) = result
  should.equal(metadata.publisher, Some("refetched"))
  let assert True = any_contains(detail_messages(rep), "Cache miss")
  let assert None = cache.close(handle)
}

pub fn fetcher_errors_are_not_cached_test() {
  let path = fresh_path("errors_not_cached")

  let handle = cache.open(cache.Enabled(path: Some(path)))
  let failing = fn(_name) { Error(hex.NotFound) }
  let #(result, _) =
    cache.wrap(handle, failing)(pkg("missing", "1.0.0"), reporter())
  let assert Error(hex.NotFound) = result
  let assert None = cache.close(handle)

  let handle = cache.open(cache.Enabled(path: Some(path)))
  let succeeding = fn(_name) { Ok(hex.licences_only(["MIT"])) }
  let #(result, _) =
    cache.wrap(handle, succeeding)(pkg("missing", "1.0.0"), reporter())
  let assert Ok(metadata) = result
  should.equal(metadata.licences, ["MIT"])
  let assert None = cache.close(handle)
}

fn now_seconds() -> Int {
  let #(seconds, _) =
    timestamp.system_time()
    |> timestamp.to_unix_seconds_and_nanoseconds
  seconds
}

pub fn lookup_failure_keeps_other_successful_entries_test() {
  let path = fresh_path("partial_failure")
  let handle = cache.open(cache.Enabled(path: Some(path)))
  let fetcher = fn(name) {
    case name {
      "missing" -> Error(hex.NetworkFailure("connection refused"))
      _ -> Ok(hex.licences_only(["MIT"]))
    }
  }
  list.each(["before", "missing", "after"], fn(name) {
    let #(result, _) =
      cache.wrap(handle, fetcher)(pkg(name, "1.0.0"), reporter())
    should.equal(result, fetcher(name))
  })
  let assert None = cache.close(handle)

  let handle = cache.open(cache.Enabled(path: Some(path)))
  let retry = fn(name) {
    should.equal(name, "missing")
    Ok(hex.licences_only(["Apache-2.0"]))
  }
  list.each(["before", "missing", "after"], fn(name) {
    let #(result, _) = cache.wrap(handle, retry)(pkg(name, "1.0.0"), reporter())
    let expected = case name {
      "missing" -> ["Apache-2.0"]
      _ -> ["MIT"]
    }
    should.equal(result, Ok(hex.licences_only(expected)))
  })
  let assert None = cache.close(handle)
}

pub fn fetch_failure_falls_back_to_stale_entry_test() {
  let path = fresh_path("stale_fallback")
  // A legacy entry has no `cached_at` marker, so it is treated as expired
  // (a miss) and forces a refetch.
  write_cache_entry_without_timestamp(
    path,
    "example@1.0.0",
    metadata_with_publisher("cached-owner"),
  )

  let handle = cache.open(cache.Enabled(path: Some(path)))
  let failing = fn(_name) { Error(hex.NetworkFailure("connection refused")) }
  let #(result, rep) =
    cache.wrap(handle, failing)(pkg("example", "1.0.0"), reporter())

  // The stale cached metadata is returned instead of dropping enrichment.
  let assert Ok(metadata) = result
  should.equal(metadata.publisher, Some("cached-owner"))
  let assert True = any_contains(warning_messages(rep), "stale cached metadata")
  let assert True = any_contains(warning_messages(rep), "connection refused")
  let assert None = cache.close(handle)
}

pub fn fetch_failure_keeps_expired_timestamp_entries_test() {
  let now = 1_000_000
  list.each([-1, 604_800], fn(age_seconds) {
    let path = fresh_path("timestamp_fallback_" <> int.to_string(age_seconds))
    let assert Ok(table) = cache_dir.open_table(Some(path), "hex-v2", "test")
    let cached = metadata_with_publisher("cached-owner")
    let assert Ok(Nil) =
      cache_dir.insert_at(
        table,
        "example@1.0.0",
        hex.encode_cache_entry(cached),
        Some(now - age_seconds),
      )
    let handle =
      cache.open(cache.Enabled(Some(path)))
      |> cache.with_clock(fn() { now })
    let failing = fn(_name) { Error(hex.NetworkFailure("connection refused")) }
    let #(result, rep) =
      cache.wrap(handle, failing)(pkg("example", "1.0.0"), reporter())
    should.equal(result, Ok(cached))
    should.be_true(any_contains(detail_messages(rep), "Cache miss"))
    should.be_true(any_contains(warning_messages(rep), "stale cached metadata"))
    let assert #(Ok(quiet), None) =
      cache.fetch_cached_quiet(handle, "example", "1.0.0", failing)
    should.equal(quiet, cached)
    let assert None = cache.close(handle)
  })
}

pub fn fetch_failure_without_cache_entry_propagates_error_test() {
  let path = fresh_path("no_stale_entry")

  let handle = cache.open(cache.Enabled(path: Some(path)))
  let failing = fn(_name) { Error(hex.NotFound) }
  let #(result, rep) =
    cache.wrap(handle, failing)(pkg("missing", "1.0.0"), reporter())

  // No stale entry exists, so the original error surfaces with no fallback
  // warning (the caller is responsible for warning about absent metadata).
  let assert Error(hex.NotFound) = result
  should.equal(warning_messages(rep), [])
  let assert None = cache.close(handle)
}

pub fn unwritable_path_returns_warning_test() {
  let _ = simplifile.create_directory_all(tmp_dir)
  let blocker = tmp_dir <> "/blocker.file"
  let _ = simplifile.write("data", to: blocker)
  let bad_path = blocker <> "/nested/hex"

  let handle = cache.open(cache.Enabled(path: Some(bad_path)))
  let fetcher = fn(_name) { Ok(hex.licences_only(["MIT"])) }
  let #(result, _) =
    cache.wrap(handle, fetcher)(pkg("gleam_stdlib", "1.0.0"), reporter())
  let assert Ok(metadata) = result
  should.equal(metadata.licences, ["MIT"])

  let warning = cache.close(handle)
  let assert Some(_) = warning
}

pub fn same_key_writers_leave_one_complete_value() {
  let path = fresh_path("same_key_vms")
  let assert Ok(store) = cache_dir.open_table(Some(path), "", "test")
  let first = string.repeat("a", 65_536)
  let second = string.repeat("b", 65_536)
  let assert Ok(Nil) = concurrent_writes(path, "key", first, "key", second)
  let assert Ok(value) = cache_dir.lookup(store, "key")
  should.be_true(value == first || value == second)
  should.equal(simplifile.read_directory(path), Ok([entry_name(path, "key")]))
}

pub fn missing_cache_directories_remain_quiet_test() {
  let path = fresh_path("missing_directory")
  let assert Ok(store) =
    cache_dir.open_table(Some(path), "nested/cache", "test")
  let assert Ok(Nil) = simplifile.delete(path)
  let assert Error(error) = cache_dir.lookup(store, "key")
  should.equal(cache_dir.access_warning(error, "test"), None)
}

pub fn blocked_cache_ancestor_returns_read_warning_test() {
  let path = fresh_path("blocked_ancestor")
  let assert Ok(store) =
    cache_dir.open_table(Some(path), "nested/cache", "test")
  cache_support.break_store(path)
  let assert Error(error) = cache_dir.lookup(store, "key")
  let assert Some(warning) = cache_dir.access_warning(error, "test")
  should.be_true(string.starts_with(
    warning,
    "Failed to access test cache: read key:",
  ))
}

pub fn entry_for_another_key_is_rejected_test() {
  let path = fresh_path("key_mismatch")
  let assert Ok(store) = cache_dir.open_table(Some(path), "", "test")
  should.equal(cache_dir.insert(store, "first", "value"), Ok(Nil))
  let assert Ok(Nil) =
    simplifile.rename(
      at: cache_support.entry_path(path, "first"),
      to: cache_support.entry_path(path, "second"),
    )
  let assert Error(error) = cache_dir.lookup(store, "second")
  should.be_true(string.contains(
    cache_dir.describe_error(error),
    "belongs to a different key",
  ))
}

pub fn invalid_entry_file_is_warned_and_refetched_test() {
  let path = fresh_path("invalid_entry_file")
  let handle = cache.open(cache.Enabled(Some(path)))
  let assert Ok(Nil) =
    simplifile.write(
      "{\"key\":\"example@1.0.0\",\"value\":",
      to: cache_support.entry_path(path <> "/hex-v2", "example@1.0.0"),
    )
  let fetcher = fn(_name) { Ok(hex.licences_only(["MIT"])) }
  let assert #(Ok(_), Some(warning)) =
    cache.fetch_cached_quiet(handle, "example", "1.0.0", fetcher)
  should.be_true(string.contains(warning, "Invalid cached value or timestamp"))
  let assert #(Ok(_), None) =
    cache.fetch_cached_quiet(handle, "example", "1.0.0", fn(_) {
      panic as "the repaired entry must be cached"
    })
  let assert None = cache.close(handle)
}

pub fn leftover_temporary_file_is_ignored_test() {
  let path = fresh_path("leftover_temporary")
  let assert Ok(store) = cache_dir.open_table(Some(path), "", "test")
  let leftover = cache_support.entry_path(path, "key") <> ".abandoned.tmp"
  let assert Ok(Nil) = simplifile.write("{\"key\":", to: leftover)
  let assert Error(error) = cache_dir.lookup(store, "key")
  should.equal(cache_dir.access_warning(error, "test"), None)
  should.equal(cache_dir.insert(store, "key", "value"), Ok(Nil))
  should.equal(cache_dir.lookup(store, "key"), Ok("value"))
}

pub fn legacy_cache_file_is_not_modified_test() {
  let path = fresh_path("legacy_file")
  let assert Ok(Nil) = simplifile.create_directory_all(tmp_dir)
  let assert Ok(_) = simplifile.write("legacy cache", to: path)
  let handle = cache.open(cache.Enabled(Some(path)))
  let assert Some(warning) = cache.close(handle)
  should.be_true(string.starts_with(
    warning,
    "Unable to open licence cache at " <> path <> "/hex-v2: ",
  ))
  should.equal(simplifile.read(path), Ok("legacy cache"))
}

pub fn repeated_writes_leave_no_temporary_files_test() {
  let path = fresh_path("no_temporary_files")
  let assert Ok(store) = cache_dir.open_table(Some(path), "", "test")
  int.range(from: 1, to: 26, with: Nil, run: fn(_, version) {
    let value = int.to_string(version)
    should.equal(
      cache_dir.insert_at(store, "key", value, Some(version)),
      Ok(Nil),
    )
    should.equal(
      cache_dir.lookup_entry(store, "key"),
      Ok(cache_dir.Entry(value, Some(version))),
    )
  })
  should.equal(simplifile.read_directory(path), Ok([entry_name(path, "key")]))
}

pub fn failed_write_over_existing_entry_returns_error_test() {
  // An aborted earlier run can leave the directory read-only.
  let _ = simplifile.set_permissions_octal(tmp_dir <> "/read_only_store", 0o755)
  let path = fresh_path("read_only_store")
  let assert Ok(store) = cache_dir.open_table(Some(path), "", "test")
  should.equal(cache_dir.insert(store, "key", "old"), Ok(Nil))
  let assert Ok(Nil) = simplifile.set_permissions_octal(path, 0o555)
  // Root and Windows ignore the directory mode, so the test cannot fail a write.
  let probe = path <> "/probe"
  case simplifile.write(to: probe, contents: "") {
    Ok(Nil) -> Nil
    Error(_) -> {
      let assert Error(error) = cache_dir.insert(store, "key", "new")
      should.be_true(string.starts_with(
        cache_dir.describe_error(error),
        "write key:",
      ))
    }
  }
  let assert Ok(Nil) = simplifile.set_permissions_octal(path, 0o755)
  should.equal(cache_dir.lookup(store, "key"), Ok("old"))
}

// The native EUnit wrapper runs this regression only on macOS.
pub fn failed_stale_replacement_keeps_live_result() -> Nil {
  let path = fresh_path("locked_stale_entry")
  let key = "example@1.0.0"
  let directory = path <> "/hex-v2"
  let assert Ok(store) = cache_dir.open_table(Some(path), "hex-v2", "test")
  let stale =
    cache_dir.Entry(
      hex.encode_cache_entry(metadata_with_publisher("stale")),
      Some(now_seconds() - 604_860),
    )
  let assert Ok(Nil) =
    cache_dir.insert_at(store, key, stale.value, stale.cached_at)
  let handle = cache.open(cache.Enabled(Some(path)))
  let fresh = metadata_with_publisher("fresh")
  use <- with_locked_entry(cache_support.entry_path(directory, key))
  let assert Error(error) =
    cache_dir.insert_at(
      store,
      key,
      hex.encode_cache_entry(fresh),
      Some(now_seconds()),
    )
  should.be_true(string.starts_with(
    cache_dir.describe_error(error),
    "write " <> key <> ":",
  ))
  let #(result, rep) =
    cache.wrap(handle, fn(_) { Ok(fresh) })(pkg("example", "1.0.0"), reporter())
  should.equal(result, Ok(fresh))
  should.be_true(any_contains(
    warning_messages(rep),
    "Failed to access licence cache: write " <> key <> ":",
  ))
  should.be_false(any_contains(detail_messages(rep), "Cached licence metadata"))
  let assert #(Ok(quiet), Some(warning)) =
    cache.fetch_cached_quiet(handle, "example", "1.0.0", fn(_) { Ok(fresh) })
  should.equal(quiet, fresh)
  should.be_true(string.starts_with(
    warning,
    "Failed to access licence cache: write " <> key <> ":",
  ))
  should.equal(cache_dir.lookup_entry(store, key), Ok(stale))
  should.equal(
    simplifile.read_directory(directory),
    Ok([entry_name(directory, key)]),
  )
  let assert None = cache.close(handle)
  Nil
}

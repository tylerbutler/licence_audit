import gleam/dynamic/decode
import gleam/int
import gleam/json
import gleam/list
import gleam/option.{None}
import gleam/string
import gleeunit/should
import licence_audit
import licence_audit/config
import licence_audit/hex
import licence_audit/osv
import licence_audit/progress
import licence_audit/source_archive
import licence_audit/source_archive_test
import licence_audit/toml
import simplifile

const manifest =
  "packages = [
{ name = \"first\", version = \"1.0.0\", source = \"hex\", outer_checksum = \"AAAA\", requirements = [] },
{ name = \"second\", version = \"2.0.0\", source = \"hex\", outer_checksum = \"BBBB\", requirements = [] },
{ name = \"git_dep\", version = \"0.1.0\", source = \"git\", repo = \"https://github.com/owner/repo\", commit = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\", requirements = [] },
{ name = \"local_dep\", version = \"0.1.0\", source = \"path\", path = \"local\", requirements = [] }
]
[requirements]
first = { version = \"1.0.0\" }
second = { version = \"2.0.0\" }
git_dep = { git = \"https://github.com/owner/repo\", ref = \"main\" }
"

const licence_rules =
  "[tools.licence_audit]\nallow = [\"MIT\"]\ndeny = [\"GPL-3.0-only\"]\n"

fn waiver(purl: String, selector: String, extra: String) -> String {
  "\n[[tools.licence_audit.exceptions]]\npurl = \""
  <> purl
  <> "\"\nfinding = \""
  <> selector
  <> "\"\nreason = \"Reviewed scope\"\n"
  <> extra
  <> "\n"
}

fn licence_waiver(extra: String) -> String {
  waiver(
    "pkg:hex/first@1.0.0",
    "denied-licence",
    "licence = \"GPL-3.0-only\"\n" <> extra,
  )
}

fn advisory_waiver(purl: String, id: String, extra: String) -> String {
  waiver(purl, "advisory", "advisory = \"" <> id <> "\"\n" <> extra)
}

fn project(name: String, policy: String) -> String {
  let root = "build/tmp/exception_tests/" <> name
  let assert Ok(_) = simplifile.create_directory_all(root)
  let assert Ok(_) =
    simplifile.write(contents: manifest, to: root <> "/manifest.toml")
  let assert Ok(_) =
    simplifile.write(
      contents: "name = \"fixture\"\nversion = \"1.0.0\"\nlicences = [\"MIT\"]\n"
        <> "[dependencies]\nfirst = \"1.0.0\"\n"
        <> "[dev-dependencies]\nsecond = \"2.0.0\"\n"
        <> policy,
      to: root <> "/gleam.toml",
    )
  root
}

fn licences(name: String) -> Result(hex.PackageMetadata, hex.Error) {
  Ok(
    hex.licences_only(case name {
      "first" -> ["GPL-3.0-only"]
      _ -> ["MIT"]
    }),
  )
}

fn clean_licences(_name: String) -> Result(hex.PackageMetadata, hex.Error) {
  Ok(hex.licences_only(["MIT"]))
}

fn batch(purls: List(String)) -> Result(List(osv.BatchEntry), osv.Error) {
  Ok(
    list.map(purls, fn(purl) { osv.BatchEntry(purl:, vuln_ids: ["OSV-lookup"]) }),
  )
}

fn first_batch(purls: List(String)) -> Result(List(osv.BatchEntry), osv.Error) {
  Ok(
    list.map(purls, fn(purl) {
      osv.BatchEntry(purl:, vuln_ids: case purl == "pkg:hex/first@1.0.0" {
        True -> ["OSV-lookup"]
        False -> []
      })
    }),
  )
}

fn detail(_id: String) -> Result(osv.Vulnerability, osv.Error) {
  Ok(
    osv.Vulnerability(
      id: "GHSA-canonical",
      aliases: ["CVE-2026-12345"],
      summary: "Affected feature",
      severity: osv.High,
      scores: [],
      affected: [],
    ),
  )
}

fn checksummed_manifest_line(
  line: String,
  fetch: fn(String) -> Result(hex.PackageMetadata, hex.Error),
) -> String {
  case string.contains(line, "source = \"hex\"") {
    False -> line
    True -> {
      let assert Ok(document) =
        toml.parse("package = " <> string.replace(line, "},", "}"))
      let assert Ok(name) = toml.get_string(document, ["package", "name"])
      let assert Ok(old_checksum) =
        toml.get_string(document, ["package", "outer_checksum"])
      let licences = case fetch(name) {
        Ok(metadata) -> metadata.licences
        Error(_) -> []
      }
      let assert Ok(checksum) =
        source_archive.sha256_hex(source_archive_test.metadata_archive(licences))
      string.replace(line, old_checksum, checksum)
    }
  }
}

fn run(
  root: String,
  args: List(String),
  fetch: fn(String) -> Result(hex.PackageMetadata, hex.Error),
  query: fn(List(String)) -> Result(List(osv.BatchEntry), osv.Error),
  details: fn(String) -> Result(osv.Vulnerability, osv.Error),
) -> licence_audit.RunResult {
  let assert Ok(project_text) = simplifile.read(root <> "/gleam.toml")
  case
    config.parse(project_text),
    { list.contains(args, "vulns") && !list.contains(args, "check") }
    || list.contains(args, "--checks=vulns")
  {
    Error(_), _ | Ok(_), True -> Nil
    Ok(_), False -> {
      let assert Ok(contents) = simplifile.read(root <> "/manifest.toml")
      let lines = string.split(contents, "\n")
      let lines = list.map(lines, checksummed_manifest_line(_, fetch))
      let assert Ok(_) =
        simplifile.write(root <> "/manifest.toml", string.join(lines, "\n"))
      Nil
    }
  }
  licence_audit.run_configured(
    list.append(args, [
      "--manifest=" <> root <> "/manifest.toml",
      "--color=never",
      "--quiet",
    ]),
    licence_audit.Clients(
      fetcher: fn(_) {
        panic as "licence commands must use locked source metadata"
      },
      publication_fetcher: fn(_, _) {
        panic as "non-SBOM commands must not verify local publication"
      },
      notice_clients: source_archive_test.metadata_clients(fetch),
      osv_batch_fetcher: query,
      osv_detail_fetcher: details,
    ),
    progress.disabled(),
  ).0
}

pub fn matching_licence_exception_overrides_deny_without_changing_evidence_test() {
  let root =
    project(
      "licence_match",
      licence_rules
        <> string.replace(licence_waiver(""), "GPL-3.0-only", "gpl-3.0-only"),
    )
  let result = run(root, ["check"], licences, batch, detail)
  should.equal(result.exit_code, 0)
  assert string.contains(result.output, "denied: GPL-3.0-only [excepted #1")
  assert string.contains(result.output, "Reviewed scope (no expiry)")
  assert string.contains(result.output, "Policy exceptions:")
  assert !string.contains(result.output, "unused #1")
  assert string.contains(result.output, "local_dep")
  assert string.contains(
    result.output,
    "4 packages: 1 allowed, 0 denied, 0 unknown, 1 excepted, 2 skipped",
  )
  assert string.ends_with(result.output, "Licence check passed.\n")
  assert !string.contains(result.output, "Packages with findings:")
  let preview = run(root, ["report"], licences, batch, detail)
  should.equal(preview.exit_code, 0)
  assert string.contains(preview.output, "excepted #1")
  let ignored = run(root, ["check", "--ignore-config"], licences, batch, detail)
  should.equal(ignored.exit_code, 2)
  assert string.contains(ignored.output, "requires a non-empty allow list")
  assert !string.contains(ignored.output, "Policy exceptions:")
  let ignored_preview = run(root, ["--ignore-config"], licences, batch, detail)
  should.equal(ignored_preview.exit_code, 0)
  assert !string.contains(ignored_preview.output, "excepted #1")
  assert !string.contains(ignored_preview.output, "Policy exceptions:")
}

pub fn whole_expression_exception_ignores_token_whitespace_test() {
  let root =
    project(
      "normalized_expression",
      "[tools.licence_audit]\nallow = [\"MIT\"]\ndeny = [\"MIT OR Apache-2.0\"]\n"
        <> waiver(
        "pkg:hex/first@1.0.0",
        "denied-licence",
        "licence = \" mit  OR  apache-2.0 \"",
      ),
    )
  let result =
    run(
      root,
      ["check"],
      fn(name) {
        Ok(
          hex.licences_only(case name {
            "first" -> ["MIT\tOR\nApache-2.0"]
            _ -> ["MIT"]
          }),
        )
      },
      batch,
      detail,
    )
  should.equal(result.exit_code, 0)
  assert string.contains(
    result.output,
    "denied: MIT\tOR\nApache-2.0 [excepted #1",
  )
  assert !string.contains(result.output, "unused #1")
}

pub fn invalid_label_exception_matches_only_exact_locked_evidence_test() {
  use #(name, purl, label, expected) <- list.each([
    #("exact", "pkg:hex/first@1.0.0", "Apache 2.0", 0),
    #("package", "pkg:hex/second@1.0.0", "Apache 2.0", 1),
    #("version", "pkg:hex/first@1.0.1", "Apache 2.0", 1),
    #("case", "pkg:hex/first@1.0.0", "apache 2.0", 1),
    #("whitespace", "pkg:hex/first@1.0.0", " Apache 2.0 ", 1),
    #("spdx", "pkg:hex/first@1.0.0", "Apache-2.0", 1),
  ])
  let root =
    project(
      "invalid_label_" <> name,
      licence_rules
        <> waiver(
        purl,
        "invalid-licence-expression",
        "licence = \"" <> label <> "\"",
      ),
    )
  let fetch = fn(name) {
    Ok(
      hex.licences_only(case name {
        "first" -> ["Apache 2.0"]
        _ -> ["MIT"]
      }),
    )
  }
  let result = run(root, ["check"], fetch, batch, detail)
  should.equal(result.exit_code, expected)
  assert string.contains(result.output, "invalid SPDX expression: Apache 2.0")
  case expected {
    0 -> {
      assert string.contains(
        result.output,
        "invalid SPDX expression: Apache 2.0 [excepted #1",
      )
      assert string.contains(result.output, "Reviewed scope")
      let preview = run(root, ["report"], fetch, batch, detail)
      should.equal(preview.exit_code, 0)
      assert string.contains(preview.output, "excepted #1")
    }
    _ -> {
      assert string.contains(result.output, "unused #1")
      assert !string.contains(result.output, "excepted #1")
    }
  }
}

pub fn invalid_label_exception_cannot_accept_other_required_declarations_test() {
  let root =
    project(
      "mixed_invalid_labels",
      licence_rules
        <> waiver(
        "pkg:hex/first@1.0.0",
        "invalid-licence-expression",
        "licence = \"Apache 2.0\"",
      ),
    )
  use #(labels, finding) <- list.each([
    #(["Apache 2.0", "GPL-3.0-only"], "denied: GPL-3.0-only"),
    #(["Apache 2.0", "Apache-2.0"], "unknown: Apache-2.0"),
    #(["Apache 2.0", "BSD 3 Clause"], "invalid SPDX expression: BSD 3 Clause"),
  ])
  let result =
    run(
      root,
      ["check"],
      fn(name) {
        Ok(
          hex.licences_only(case name {
            "first" -> labels
            _ -> ["MIT"]
          }),
        )
      },
      batch,
      detail,
    )
  should.equal(result.exit_code, 1)
  assert string.contains(
    result.output,
    "invalid SPDX expression: Apache 2.0 [excepted #1",
  )
  assert string.contains(result.output, finding)
}

pub fn invalid_label_exception_does_not_relax_allow_or_deny_validation_test() {
  use field <- list.each(["allow", "deny"])
  let root =
    project(
      "invalid_rule_" <> field,
      "[tools.licence_audit]\n"
        <> field
        <> " = [\"Apache 2.0\"]\n"
        <> waiver(
        "pkg:hex/first@1.0.0",
        "invalid-licence-expression",
        "licence = \"Apache 2.0\"",
      ),
    )
  let result =
    run(
      root,
      ["check"],
      fn(_) {
        panic as "invalid rules must fail before locked metadata is fetched"
      },
      batch,
      detail,
    )
  should.equal(result.exit_code, 2)
  assert string.contains(result.output, "Apache 2.0")
}

pub fn crlf_expression_is_not_an_invalid_label_finding_test() {
  let root =
    project(
      "crlf_classification",
      licence_rules
        <> waiver(
        "pkg:hex/first@1.0.0",
        "invalid-licence-expression",
        "licence = \"DocumentRef-Project:LicenseRef-a\\r\\nWITH\\r\\nException-Z\"",
      ),
    )
  let result =
    run(
      root,
      ["check"],
      fn(name) {
        Ok(
          hex.licences_only(case name {
            "first" -> [
              "DocumentRef-Project:LicenseRef-a\r\nWITH\r\nException-Z",
            ]
            _ -> ["MIT"]
          }),
        )
      },
      batch,
      detail,
    )
  should.equal(result.exit_code, 1)
  assert string.contains(
    result.output,
    "unknown: DocumentRef-Project:LicenseRef-a WITH Exception-Z",
  )
  let assert [report, _summary] =
    string.split(result.output, "Policy exceptions:")
  assert !string.contains(report, "invalid SPDX expression:")
  assert string.contains(result.output, "unused #1")
}

pub fn normalized_duplicate_licence_exceptions_fail_before_fetching_test() {
  let root =
    project(
      "normalized_duplicates",
      licence_rules
        <> licence_waiver("")
        <> string.replace(licence_waiver(""), "GPL-3.0-only", " gpl-3.0-only "),
    )
  let result =
    run(
      root,
      ["check"],
      fn(_) { panic as "must reject duplicates before fetching" },
      batch,
      detail,
    )
  should.equal(result.exit_code, 2)
  assert string.contains(result.output, "exceptions[1] and exceptions[2]")
}

pub fn accepted_licence_cannot_hide_a_second_finding_or_tree_test() {
  let root = project("multiple_findings", licence_rules <> licence_waiver(""))
  let fetch = fn(_name) {
    Ok(hex.licences_only(["GPL-3.0-only", "Apache-2.0"]))
  }
  let result = run(root, ["check"], fetch, batch, detail)
  should.equal(result.exit_code, 1)
  assert string.contains(result.output, "denied: GPL-3.0-only [excepted #1")
  assert string.contains(result.output, "unknown: Apache-2.0")
  assert string.contains(result.output, "second")
  assert string.contains(
    result.output,
    "4 packages: 0 allowed, 1 denied, 1 unknown, 0 excepted, 2 skipped",
  )
  let assert [_, footer] =
    string.split(result.output, "Packages with findings:\n")
  let assert [packages, _] = string.split(footer, "Policy exceptions:")
  should.equal(list.length(string.split(packages, "first")), 2)
  should.equal(list.length(string.split(packages, "second")), 2)
  let fetch = fn(name) {
    Ok(
      hex.licences_only(case name {
        "first" -> ["GPL-3.0-only"]
        _ -> ["Apache-2.0"]
      }),
    )
  }
  let result = run(root, ["check"], fetch, batch, detail)
  should.equal(result.exit_code, 1)
  assert string.contains(result.output, "first")
  assert string.contains(result.output, "excepted #1")
}

pub fn expression_exceptions_follow_and_or_without_hiding_findings_test() {
  let root =
    project("expression_decisions", licence_rules <> licence_waiver(""))
  [
    #("GPL-3.0-only AND Apache-2.0", 1),
    #("GPL-3.0-only OR Apache-2.0", 0),
    #("GPL-3.0-only AND", 1),
  ]
  |> list.each(fn(test_case) {
    let #(expression, expected_exit) = test_case
    let result =
      run(
        root,
        ["check"],
        fn(name) {
          Ok(
            hex.licences_only(case name {
              "first" -> [expression]
              _ -> ["MIT"]
            }),
          )
        },
        batch,
        detail,
      )
    should.equal(result.exit_code, expected_exit)
    case expression {
      "GPL-3.0-only AND" -> {
        assert string.contains(result.output, "invalid SPDX expression:")
      }
      _ -> {
        assert string.contains(
          result.output,
          "denied: GPL-3.0-only [excepted #1",
        )
      }
    }
    case expected_exit, expression {
      1, "GPL-3.0-only AND Apache-2.0" -> {
        assert string.contains(result.output, "unknown: Apache-2.0")
      }
      _, _ -> Nil
    }
  })
}

pub fn custom_reference_exception_casing_cannot_bypass_deny_test() {
  let root =
    project(
      "custom_reference_casing",
      "[tools.licence_audit]\nallow = [\"MIT\", \"LicenseRef-Custom WITH Classpath-exception-2.0\"]\ndeny = [\"LicenseRef-Custom WITH Classpath-exception-2.0\"]\n",
    )
  let result =
    run(
      root,
      ["check"],
      fn(name) {
        Ok(
          hex.licences_only(case name {
            "first" -> ["LicenseRef-Custom WITH classpath-exception-2.0"]
            _ -> ["MIT"]
          }),
        )
      },
      batch,
      detail,
    )
  should.equal(result.exit_code, 1)
  assert string.contains(
    result.output,
    "denied: LicenseRef-Custom WITH classpath-exception-2.0",
  )
}

pub fn expired_and_updated_scope_do_not_accept_findings_test() {
  let root =
    project(
      "expired",
      licence_rules <> licence_waiver("expires = \"2000-01-01\""),
    )
  let result = run(root, ["check"], licences, batch, detail)
  should.equal(result.exit_code, 1)
  assert string.contains(result.output, "expired; matched")
  let root =
    project(
      "updated",
      licence_rules
        <> string.replace(licence_waiver(""), "first@1.0.0", "first@0.9.0"),
    )
  let result = run(root, ["check"], licences, batch, detail)
  should.equal(result.exit_code, 1)
  assert string.contains(result.output, "unused #1")
  let result = run(root, ["check"], clean_licences, batch, detail)
  should.equal(result.exit_code, 0)
  assert string.contains(result.output, "unused #1")
}

pub fn missing_metadata_exception_never_accepts_fetch_errors_test() {
  let root =
    project(
      "missing_metadata",
      licence_rules <> waiver("pkg:hex/first@1.0.0", "no-licences-declared", ""),
    )
  let result =
    run(
      root,
      ["check"],
      fn(name) {
        case name {
          "first" -> Ok(hex.licences_only([]))
          _ -> clean_licences(name)
        }
      },
      batch,
      detail,
    )
  should.equal(result.exit_code, 0)
  let result =
    run(
      root,
      ["check"],
      fn(name) {
        case name {
          "first" -> Error(hex.InvalidMetadata("invalid licence data"))
          _ -> clean_licences(name)
        }
      },
      batch,
      detail,
    )
  should.equal(result.exit_code, 2)
  assert string.contains(
    result.output,
    "not evaluated: licence metadata unavailable",
  )
  assert !string.contains(result.output, "excepted #1")
  assert string.contains(
    result.output,
    "4 packages: 1 allowed, 0 denied, 1 unknown, 0 excepted, 2 skipped",
  )
  assert !string.contains(result.output, "Licence check passed.")
}

pub fn advisory_alias_accepts_only_one_package_occurrence_test() {
  let root =
    project(
      "one_advisory",
      licence_rules
        <> advisory_waiver("pkg:hex/first@1.0.0", "CVE-2026-12345", ""),
    )
  let result =
    run(root, ["check", "--checks=all"], clean_licences, first_batch, detail)
  should.equal(result.exit_code, 0)
  assert string.contains(
    result.output,
    "GHSA-canonical  first@1.0.0 [excepted #1",
  )
  let result =
    run(root, ["check", "--checks=all"], clean_licences, batch, detail)
  should.equal(result.exit_code, 1)
  assert string.contains(result.output, "1 blocking advisory/advisories")
  assert string.contains(result.output, "second@2.0.0")
  assert string.contains(
    result.output,
    "Skipped 1 unsupported source(s): local_dep",
  )
}

pub fn vulnerability_only_scoped_exceptions_do_not_evaluate_licences_test() {
  use policy <- list.each(["", licence_rules])
  let root =
    project(
      "vulnerability_only_exceptions",
      policy
        <> advisory_waiver("pkg:hex/first@1.0.0", "CVE-2026-12345", "")
        <> licence_waiver(""),
    )
  let no_licences = fn(_) {
    panic as "vulnerability-only must not fetch licences"
  }
  let accepted =
    run(root, ["check", "--checks=vulns"], no_licences, first_batch, detail)
  should.equal(accepted.exit_code, 0)
  assert string.contains(accepted.output, "excepted #1")
  assert string.contains(
    accepted.output,
    "not evaluated: licence scan disabled",
  )
  assert !string.contains(accepted.output, "Dependency licence audit failed")
  assert !string.contains(accepted.output, "Licence check passed.")
  assert !string.contains(accepted.output, "packages:")
  assert !string.contains(accepted.output, "Packages with findings:")
  let scoped =
    run(root, ["check", "--checks=vulns"], no_licences, batch, detail)
  should.equal(scoped.exit_code, 1)
  assert string.contains(scoped.output, "second@2.0.0")
  let excluded =
    run(
      root,
      ["check", "--checks=vulns", "--scope=prod"],
      no_licences,
      fn(purls) {
        assert !list.contains(purls, "pkg:hex/second@2.0.0")
        batch(purls)
      },
      detail,
    )
  should.equal(excluded.exit_code, 0)
  assert !string.contains(excluded.output, "second@2.0.0")
}

pub fn expired_and_unrelated_advisories_follow_normal_gate_test() {
  let root =
    project(
      "expired_advisory",
      licence_rules
        <> advisory_waiver(
        "pkg:hex/first@1.0.0",
        "CVE-2026-12345",
        "expires = \"2000-01-01\"",
      ),
    )
  let result =
    run(root, ["check", "--checks=all"], clean_licences, first_batch, detail)
  should.equal(result.exit_code, 1)
  assert string.contains(result.output, "expired; matched")
  let result =
    run(
      root,
      ["check", "--checks=all", "--vuln-severity=critical"],
      clean_licences,
      first_batch,
      detail,
    )
  should.equal(result.exit_code, 0)
  let root =
    project(
      "unrelated_advisory",
      licence_rules
        <> advisory_waiver("pkg:hex/first@1.0.0", "CVE-2026-99999", ""),
    )
  let result =
    run(root, ["check", "--checks=all"], clean_licences, first_batch, detail)
  should.equal(result.exit_code, 1)
  assert string.contains(result.output, "unused #1")
}

pub fn all_scoped_advisories_can_be_accepted_including_github_test() {
  let root =
    project(
      "all_advisories",
      licence_rules
        <> advisory_waiver("pkg:hex/first@1.0.0", "GHSA-canonical", "")
        <> advisory_waiver("pkg:hex/second@2.0.0", "CVE-2026-12345", "")
        <> advisory_waiver(
        "pkg:github/owner/repo@" <> string.repeat("a", 40),
        "GHSA-canonical",
        "",
      ),
    )
  let result =
    run(root, ["check", "--checks=all"], clean_licences, batch, detail)
  should.equal(result.exit_code, 0)
  assert string.contains(result.output, "3 excepted finding(s)")
  let assert Ok(contents) = simplifile.read(root <> "/manifest.toml")
  let assert Ok(_) =
    simplifile.write(
      contents: string.replace(
        contents,
        string.repeat("a", 40),
        string.repeat("b", 40),
      ),
      to: root <> "/manifest.toml",
    )
  let result =
    run(root, ["check", "--checks=all"], clean_licences, batch, detail)
  should.equal(result.exit_code, 1)
  assert string.contains(result.output, "unused #3")
}

pub fn advisory_overlap_is_a_config_error_in_both_commands_test() {
  let root =
    project(
      "overlap",
      licence_rules
        <> advisory_waiver("pkg:hex/first@1.0.0", "GHSA-canonical", "")
        <> advisory_waiver("pkg:hex/first@1.0.0", "CVE-2026-12345", ""),
    )
  [["check", "--checks=all"], ["vulns"]]
  |> list.each(fn(args) {
    let result = run(root, args, clean_licences, first_batch, detail)
    should.equal(result.exit_code, 2)
    assert string.contains(result.output, "exceptions[1] and exceptions[2]")
  })
}

pub fn github_subpath_and_uppercase_commit_exceptions_match_in_both_commands_test() {
  use #(name, commit, directory, fragment) <- list.each([
    #("uppercase", string.repeat("AB12", 10), "", ""),
    #(
      "subpath",
      string.repeat("aB12", 16),
      ", path = \"./packages//My Package/./\"",
      "#packages/My%20Package",
    ),
  ])
  let purl = "pkg:github/owner/repo@" <> commit <> fragment
  let configured = string.replace(purl, commit, string.lowercase(commit))
  let root =
    project(
      "github_identity_" <> name,
      advisory_waiver(configured, "CVE-2026-12345", ""),
    )
  let assert Ok(_) =
    simplifile.write(
      to: root <> "/manifest.toml",
      contents: manifest
        |> string.replace(string.repeat("a", 40), commit)
        |> string.replace(
          "commit = \"" <> commit <> "\"",
          "commit = \"" <> commit <> "\"" <> directory,
        ),
    )
  let query = fn(purls) {
    assert list.contains(purls, purl)
    Ok(
      list.map(purls, fn(identity) {
        osv.BatchEntry(purl: identity, vuln_ids: case identity == purl {
          True -> ["OSV-lookup"]
          False -> []
        })
      }),
    )
  }
  use command <- list.each([["check", "--checks=vulns"], ["vulns"]])
  let result = run(root, command, clean_licences, query, detail)
  should.equal(result.exit_code, 0)
  assert string.contains(result.output, "excepted #1")
  assert !string.contains(result.output, "unused #1")
  let result =
    run(
      root,
      list.append(command, ["--format=json"]),
      clean_licences,
      query,
      detail,
    )
  should.equal(result.exit_code, 0)
  let decoder = {
    use schema <- decode.field("schema_version", decode.int)
    use rows <- decode.subfield(
      ["vulnerabilities", "rows"],
      decode.list({
        use identity <- decode.field("purl", decode.string)
        use decision <- decode.subfield(
          ["exception_decision", "status"],
          decode.string,
        )
        decode.success(#(identity, decision))
      }),
    )
    decode.success(#(schema, rows))
  }
  should.equal(
    json.parse(result.output, decoder),
    Ok(#(1, [#(purl, "excepted")])),
  )
}

pub fn github_commit_case_preserves_unavailable_coverage_in_text_and_json_test() {
  let commit = string.repeat("AB12", 10)
  let purl = "pkg:github/owner/repo@" <> string.lowercase(commit)
  let root =
    project("github_unavailable", advisory_waiver(purl, "CVE-2026-12345", ""))
  let assert Ok(_) =
    simplifile.write(
      to: root <> "/manifest.toml",
      contents: string.replace(manifest, string.repeat("a", 40), commit),
    )
  let query = fn(_) { Error(osv.NetworkFailure("connection refused")) }
  use command <- list.each([["check", "--checks=vulns"], ["vulns"]])
  let result = run(root, command, clean_licences, query, detail)
  should.equal(result.exit_code, 2)
  assert string.contains(result.output, "not evaluated: OSV request failed")
  assert !string.contains(result.output, "unused #1")
  let result =
    run(
      root,
      list.append(command, ["--format=json"]),
      clean_licences,
      query,
      detail,
    )
  should.equal(result.exit_code, 2)
  let decoder =
    decode.at(
      ["summary", "exception_coverage", "entries"],
      decode.list({
        use status <- decode.field("status", decode.string)
        use reason <- decode.field("reason", decode.string)
        use identity <- decode.subfield(["exception", "purl"], decode.string)
        decode.success(#(status, reason, identity))
      }),
    )
  should.equal(
    json.parse(result.output, decoder),
    Ok([#("not_evaluated", "OSV request failed", purl)]),
  )
}

pub fn ambiguous_locked_identity_is_rejected_before_osv_query_test() {
  let root =
    project(
      "ambiguous_identity",
      licence_rules
        <> advisory_waiver(
        "pkg:github/owner/repo@" <> string.repeat("a", 40),
        "CVE-2026-12345",
        "",
      ),
    )
  let duplicate =
    "{ name = \"another_git\", version = \"0.1.0\", source = \"git\", repo = \"https://github.com/owner/repo\", commit = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\", requirements = [] },"
  let assert Ok(_) =
    simplifile.write(
      to: root <> "/manifest.toml",
      contents: string.replace(
        manifest,
        "packages = [",
        "packages = [\n" <> duplicate,
      ),
    )
  [["check", "--checks=all"], ["check", "--checks=vulns"], ["vulns"]]
  |> list.each(fn(args) {
    let result =
      run(
        root,
        args,
        clean_licences,
        fn(_) { panic as "must not query ambiguous identity" },
        detail,
      )
    should.equal(result.exit_code, 2)
    assert string.contains(
      result.output,
      "purl matches multiple locked packages",
    )
  })
  let result =
    run(
      root,
      ["check", "--checks=all", "--format=json"],
      clean_licences,
      fn(_) { panic as "must not query ambiguous identity" },
      fn(_) { panic as "must not fetch details for ambiguous identity" },
    )
  should.equal(result.exit_code, 2)
  let decoder = {
    use complete <- decode.field("complete", decode.bool)
    use errors <- decode.field(
      "errors",
      decode.list(decode.at(["code"], decode.string)),
    )
    use checks <- decode.subfield(
      ["summary", "checks_run"],
      decode.list(decode.string),
    )
    use licences <- decode.subfield(
      ["licences", "rows"],
      decode.list({
        use package <- decode.field("package", decode.string)
        use licences <- decode.field("licences", decode.list(decode.string))
        use status <- decode.field("status", decode.string)
        decode.success(#(package, licences, status))
      }),
    )
    use vulnerabilities <- decode.field(
      "vulnerabilities",
      decode.optional(decode.at(
        ["rows"],
        decode.list(decode.at(["package"], decode.string)),
      )),
    )
    decode.success(#(complete, errors, checks, licences, vulnerabilities))
  }
  let assert Ok(#(complete, errors, checks, licences, vulnerabilities)) =
    json.parse(result.output, decoder)
  should.equal(complete, False)
  should.equal(errors, ["config"])
  should.equal(checks, ["licences"])
  should.equal(vulnerabilities, None)
  should.equal(list.length(licences), 5)
  assert list.contains(licences, #("first", ["MIT"], "allowed"))
  assert list.contains(licences, #("second", ["MIT"], "allowed"))
}

pub fn accepted_advisory_cannot_hide_another_advisory_or_licence_test() {
  let root =
    project(
      "isolated_advisory",
      licence_rules
        <> advisory_waiver("pkg:hex/first@1.0.0", "CVE-2026-12345", ""),
    )
  let result =
    run(root, ["check", "--checks=all"], licences, first_batch, detail)
  should.equal(result.exit_code, 1)
  assert string.contains(result.output, "denied: GPL-3.0-only")
  let query = fn(purls) {
    Ok(
      list.map(purls, fn(purl) {
        osv.BatchEntry(purl:, vuln_ids: ["OSV-lookup", "OSV-other"])
      }),
    )
  }
  let details = fn(id) {
    case id {
      "OSV-other" ->
        Ok(
          osv.Vulnerability(
            id:,
            aliases: [],
            summary: "",
            severity: osv.Critical,
            scores: [],
            affected: [],
          ),
        )
      _ -> detail(id)
    }
  }
  let result =
    run(root, ["check", "--checks=all"], clean_licences, query, details)
  should.equal(result.exit_code, 1)
  assert string.contains(result.output, "OSV-other")
}

pub fn failed_osv_evidence_is_never_excepted_test() {
  let root =
    project(
      "osv_failure",
      licence_rules <> advisory_waiver("pkg:hex/first@1.0.0", "OSV-lookup", ""),
    )
  let result =
    run(
      root,
      ["check", "--checks=all"],
      clean_licences,
      fn(_) { Error(osv.NetworkFailure("connection refused")) },
      detail,
    )
  should.equal(result.exit_code, 2)
  assert string.contains(result.output, "not evaluated: OSV request failed")
  assert !string.contains(result.output, "Licence check passed.")
  let failed = fn(_) { Error(osv.InvalidJson("Invalid response")) }
  let result =
    run(root, ["check", "--checks=all"], clean_licences, first_batch, failed)
  should.equal(result.exit_code, 2)
  assert string.contains(
    result.output,
    "not evaluated: OSV advisory details unavailable",
  )
  let result = run(root, ["vulns"], clean_licences, first_batch, failed)
  should.equal(result.exit_code, 0)
  assert string.contains(result.output, "(details unavailable)")
  assert !string.contains(result.output, "excepted #1")
}

pub fn standalone_vulns_loads_config_and_reports_without_enforcement_test() {
  let root =
    project(
      "standalone",
      licence_rules
        <> advisory_waiver("pkg:hex/first@1.0.0", "CVE-2026-12345", "")
        <> licence_waiver(""),
    )
  let result = run(root, ["vulns"], clean_licences, batch, detail)
  should.equal(result.exit_code, 0)
  assert string.contains(result.output, "3 with vulnerabilities, 0 clean")
  assert string.contains(result.output, "1 excepted finding(s)")
  assert string.contains(result.output, "not evaluated: licence scan disabled")
  let ignored =
    run(root, ["vulns", "--ignore-config"], clean_licences, batch, detail)
  should.equal(ignored.exit_code, 0)
  assert !string.contains(ignored.output, "Policy exceptions:")
  let alternate = root <> "/other.toml"
  let assert Ok(_) =
    simplifile.write(
      contents: licence_rules
        <> advisory_waiver(
        "pkg:hex/first@1.0.0",
        "CVE-2026-12345",
        "expires = \"2000-01-01\"",
      ),
      to: alternate,
    )
  let result =
    run(
      root,
      ["vulns", "--config=" <> alternate],
      clean_licences,
      first_batch,
      detail,
    )
  should.equal(result.exit_code, 0)
  assert string.contains(result.output, "expired; matched")
}

pub fn disabled_and_production_filtered_scans_are_not_unused_test() {
  let root =
    project(
      "filtered",
      licence_rules
        <> advisory_waiver("pkg:hex/second@2.0.0", "CVE-2026-12345", "")
        <> string.replace(licence_waiver(""), "first@1.0.0", "second@2.0.0"),
    )
  let result = run(root, ["check"], clean_licences, batch, detail)
  assert string.contains(
    result.output,
    "not evaluated: vulnerability scan disabled",
  )
  let result =
    run(
      root,
      ["check", "--checks=all", "--scope=prod"],
      clean_licences,
      first_batch,
      detail,
    )
  should.equal(result.exit_code, 1)
  assert string.contains(
    result.output,
    "not evaluated: excluded by --scope=prod #1",
  )
  assert string.contains(
    result.output,
    "not evaluated: excluded by --scope=prod #2",
  )
}

pub fn standalone_vulns_prod_scope_filters_queries_and_exception_coverage_test() {
  use #(command, expected_exit) <- list.each([
    #(["vulns"], 0),
    #(["check", "--checks=vulns"], 1),
  ])
  let root =
    project(
      "standalone-prod",
      licence_rules
        <> advisory_waiver("pkg:hex/second@2.0.0", "CVE-2026-12345", ""),
    )
  let query = fn(purls) {
    should.equal(list.contains(purls, "pkg:hex/second@2.0.0"), False)
    assert list.contains(purls, "pkg:hex/first@1.0.0")
    first_batch(purls)
  }
  let result =
    run(
      root,
      list.append(command, ["--scope=prod"]),
      clean_licences,
      query,
      detail,
    )
  should.equal(result.exit_code, expected_exit)
  assert string.contains(
    result.output,
    "not evaluated: excluded by --scope=prod",
  )
  assert !string.contains(result.output, "second 2.0.0")
  assert !string.contains(result.output, "unused")
}

pub fn standalone_vulns_prod_scope_skips_all_dev_sources_without_query_test() {
  let root = project("standalone-all-dev", "")
  let assert Ok(_) =
    simplifile.write(
      "[dev-dependencies]\nfirst = \"1.0.0\"\nsecond = \"2.0.0\"\ngit_dep = \"0.1.0\"\nlocal_dep = { path = \"local\" }\n"
        <> advisory_waiver("pkg:hex/second@2.0.0", "CVE-2026-12345", ""),
      to: root <> "/gleam.toml",
    )
  let query = fn(_) { panic as "No production packages should reach OSV" }
  let result =
    run(root, ["vulns", "--scope=prod"], clean_licences, query, detail)
  should.equal(result.exit_code, 0)
  assert !string.contains(result.output, "local_dep")
  assert !string.contains(result.output, "git_dep")
  assert string.contains(
    result.output,
    "not evaluated: excluded by --scope=prod",
  )
  assert !string.contains(result.output, "unused")
}

pub fn production_scope_excludes_ambiguous_dev_exception_identities_test() {
  use production <- list.each(["", "first = \"1.0.0\"\n"])
  let root = project("ambiguous-dev-scope", "")
  let duplicate =
    "{ name = \"another_git\", version = \"0.1.0\", source = \"git\", repo = \"https://github.com/owner/repo\", commit = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\", requirements = [] },"
  let assert Ok(_) =
    simplifile.write(
      to: root <> "/manifest.toml",
      contents: string.replace(
        manifest,
        "packages = [",
        "packages = [\n" <> duplicate,
      ),
    )
  let assert Ok(_) =
    simplifile.write(
      to: root <> "/gleam.toml",
      contents: "name = \"fixture\"\nversion = \"1.0.0\"\n"
        <> "[dependencies]\n"
        <> production
        <> "[dev-dependencies]\nsecond = \"2.0.0\"\ngit_dep = \"0.1.0\"\nanother_git = \"0.1.0\"\n"
        <> licence_rules
        <> advisory_waiver(
        "pkg:github/owner/repo@" <> string.repeat("a", 40),
        "CVE-2026-12345",
        "",
      ),
    )
  let query = fn(purls) {
    assert production != ""
    should.equal(purls, ["pkg:hex/first@1.0.0"])
    Ok([osv.BatchEntry(purl: "pkg:hex/first@1.0.0", vuln_ids: [])])
  }
  use command <- list.each([
    ["check", "--checks=all"],
    ["check", "--checks=vulns"],
    ["vulns"],
  ])
  let args = list.append(command, ["--scope=prod"])
  let result = run(root, args, clean_licences, query, detail)
  should.equal(result.exit_code, 0)
  assert string.contains(
    result.output,
    "not evaluated: excluded by --scope=prod",
  )
  let result =
    run(
      root,
      list.append(args, ["--format=json"]),
      clean_licences,
      query,
      detail,
    )
  should.equal(result.exit_code, 0)
  let decoder = {
    use complete <- decode.field("complete", decode.bool)
    use errors <- decode.field(
      "errors",
      decode.list(decode.at(["code"], decode.string)),
    )
    use coverage <- decode.subfield(
      ["summary", "exception_coverage", "entries"],
      decode.list({
        use status <- decode.field("status", decode.string)
        use reason <- decode.field("reason", decode.string)
        decode.success(#(status, reason))
      }),
    )
    decode.success(#(complete, errors, coverage))
  }
  should.equal(
    json.parse(result.output, decoder),
    Ok(#(True, [], [#("not_evaluated", "excluded by --scope=prod")])),
  )
}

pub fn standalone_vulns_prod_scope_keeps_shared_production_dependencies_test() {
  let root = project("standalone-shared", "")
  let assert Ok(_) =
    simplifile.write(
      string.replace(
        manifest,
        "outer_checksum = \"AAAA\", requirements = []",
        "outer_checksum = \"AAAA\", requirements = [\"second\"]",
      ),
      to: root <> "/manifest.toml",
    )
  let query = fn(purls) {
    assert list.contains(purls, "pkg:hex/first@1.0.0")
    assert list.contains(purls, "pkg:hex/second@2.0.0")
    first_batch(purls)
  }
  should.equal(
    run(root, ["vulns", "--scope=prod"], clean_licences, query, detail).exit_code,
    0,
  )
}

pub fn standalone_vulns_rejects_explicit_removed_cache_flag_test() {
  let root = project("standalone-no-cache", "")
  let result = run(root, ["vulns", "--no-cache"], clean_licences, batch, detail)
  should.equal(result.exit_code, 2)
  assert string.contains(result.output, "no-cache")
}

pub fn standalone_vulns_accepts_flags_before_command_without_cache_injection_test() {
  let root = project("standalone-leading-flags", "")
  let expected =
    run(
      root,
      ["vulns", "--scope=prod", "-q"],
      clean_licences,
      first_batch,
      detail,
    )
  use quiet <- list.each(["--quiet", "-q"])
  let actual =
    run(
      root,
      [quiet, "vulns", "--scope=prod"],
      clean_licences,
      first_batch,
      detail,
    )
  should.equal(actual.exit_code, 0)
  should.equal(actual, expected)
  let explicit =
    run(root, [quiet, "vulns", "--no-cache"], clean_licences, batch, detail)
  should.equal(explicit.exit_code, 2)
}

pub fn unknown_severity_obeys_exception_and_existing_threshold_rules_test() {
  let root =
    project(
      "unknown",
      licence_rules
        <> advisory_waiver("pkg:hex/first@1.0.0", "CVE-2026-12345", ""),
    )
  let details = fn(id) {
    let assert Ok(vuln) = detail(id)
    Ok(osv.Vulnerability(..vuln, severity: osv.UnknownSeverity))
  }
  let result =
    run(
      root,
      ["check", "--checks=all", "--vuln-block-unknown"],
      clean_licences,
      first_batch,
      details,
    )
  should.equal(result.exit_code, 0)
  let result =
    run(
      root,
      ["check", "--checks=all", "--vuln-block-unknown"],
      clean_licences,
      batch,
      details,
    )
  should.equal(result.exit_code, 1)
  assert string.contains(result.output, "unknown-severity blocking rule")
}

pub fn malformed_exceptions_fail_before_fetching_test() {
  let root = project("invalid", licence_rules <> licence_waiver("typo = true"))
  [["check"], ["vulns"]]
  |> list.each(fn(args) {
    let result =
      run(
        root,
        args,
        fn(_) { panic as "must not fetch" },
        fn(_) { panic as "must not query" },
        detail,
      )
    should.equal(result.exit_code, 2)
    assert string.contains(result.output, "exceptions[1]")
  })
}

pub fn no_exception_output_is_unchanged_test() {
  let root = project("empty", licence_rules)
  let first =
    run(root, ["check", "--checks=all"], clean_licences, first_batch, detail)
  let assert Ok(contents) = simplifile.read(root <> "/gleam.toml")
  let assert Ok(_) =
    simplifile.write(
      contents: contents <> "\nexceptions = []\n",
      to: root <> "/gleam.toml",
    )
  let second =
    run(root, ["check", "--checks=all"], clean_licences, first_batch, detail)
  should.equal(second, first)
}

pub fn unused_expired_entries_do_not_fail_on_their_own_test() {
  [0, 1]
  |> list.each(fn(index) {
    let root =
      project(
        "unused_expired_" <> int.to_string(index),
        licence_rules
          <> advisory_waiver(
          "pkg:hex/absent@1.0.0",
          "CVE-2026-12345",
          "expires = \"2000-01-01\"",
        ),
      )
    let query = fn(purls) {
      Ok(list.map(purls, fn(purl) { osv.BatchEntry(purl:, vuln_ids: []) }))
    }
    let result =
      run(
        root,
        case index {
          0 -> ["check", "--checks=all"]
          _ -> ["vulns"]
        },
        clean_licences,
        query,
        detail,
      )
    should.equal(result.exit_code, 0)
    assert string.contains(result.output, "expired; unused")
  })
}

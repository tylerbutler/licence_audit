import gleam/dynamic/decode
import gleam/json
import gleam/list
import gleam/string
import gleeunit/should
import licence_audit/sbom_uuid

fn serial_number() -> String {
  let assert Ok(serial) = sbom_uuid.serial_number()
  serial
}

pub fn generate_serial_number_returns_urn_v4_test() {
  let serial = serial_number()

  string.starts_with(serial, "urn:uuid:") |> should.equal(True)
  string.length(serial) |> should.equal(45)
  uuid_body_is_lower_hex(serial) |> should.equal(True)
  string.slice(serial, 17, 1) |> should.equal("-")
  string.slice(serial, 22, 1) |> should.equal("-")
  string.slice(serial, 23, 1) |> should.equal("4")
  string.slice(serial, 27, 1) |> should.equal("-")
  string.slice(serial, 32, 1) |> should.equal("-")
  let variant = string.slice(serial, 28, 1)
  { variant == "8" || variant == "9" || variant == "a" || variant == "b" }
  |> should.equal(True)
}

fn uuid_body_is_lower_hex(serial: String) -> Bool {
  string.drop_start(serial, string.length("urn:uuid:"))
  |> string.replace("-", "")
  |> string.to_graphemes
  |> list.all(fn(char) { string.contains("0123456789abcdef", char) })
}

pub fn serial_number_two_calls_differ_test() {
  let first = serial_number()
  let second = serial_number()
  let assert False = first == second
}

pub fn timestamp_rfc3339_z_suffix_test() {
  let ts = sbom_uuid.timestamp_now()
  let assert True = string.ends_with(ts, "Z")
  should.equal(string.length(ts), 20)
}

import gleam/option.{None, Some}
import licence_audit/error
import licence_audit/hex
import licence_audit/manifest
import licence_audit/osv
import licence_audit/sbom
import simplifile

pub fn purl_for_hex_test() {
  let entry =
    manifest.SbomEntry(
      name: "birch",
      version: "0.2.1",
      requirements: [],
      provenance: manifest.HexProvenance(
        outer_checksum: "DEADBEEF",
        inner_checksum: None,
      ),
    )
  should.equal(sbom.purl_for(entry), Ok("pkg:hex/birch@0.2.1"))
}

pub fn purl_for_hex_lowercases_name_segment_only_test() {
  let entry =
    manifest.SbomEntry(
      name: "Birch",
      version: "0.2.1",
      requirements: [],
      provenance: manifest.HexProvenance(
        outer_checksum: "DEADBEEF",
        inner_checksum: None,
      ),
    )
  should.equal(sbom.purl_for(entry), Ok("pkg:hex/birch@0.2.1"))
}

pub fn purl_for_github_git_https_test() {
  let entry = github_git_entry("https://github.com/tylerbutler/gluegun")
  should.equal(
    sbom.purl_for(entry),
    Ok(
      "pkg:github/tylerbutler/gluegun@fa4c8ee919138fc8ffddd2642165a89654e61999",
    ),
  )
}

pub fn purl_for_github_lowercases_owner_and_repo_segments_only_test() {
  let entry = github_git_entry("https://github.com/TylerButler/GlueGun")
  should.equal(
    sbom.purl_for(entry),
    Ok(
      "pkg:github/tylerbutler/gluegun@fa4c8ee919138fc8ffddd2642165a89654e61999",
    ),
  )
}

pub fn purl_for_github_git_with_dot_git_suffix_test() {
  let entry = github_git_entry("https://github.com/tylerbutler/gluegun.git")
  should.equal(
    sbom.purl_for(entry),
    Ok(
      "pkg:github/tylerbutler/gluegun@fa4c8ee919138fc8ffddd2642165a89654e61999",
    ),
  )
}

pub fn purl_for_github_git_http_test() {
  let entry = github_git_entry("http://github.com/tylerbutler/gluegun")
  should.equal(
    sbom.purl_for(entry),
    Ok(
      "pkg:github/tylerbutler/gluegun@fa4c8ee919138fc8ffddd2642165a89654e61999",
    ),
  )
}

pub fn purl_for_github_git_ssh_colon_test() {
  let entry = github_git_entry("git@github.com:tylerbutler/gluegun")
  should.equal(
    sbom.purl_for(entry),
    Ok(
      "pkg:github/tylerbutler/gluegun@fa4c8ee919138fc8ffddd2642165a89654e61999",
    ),
  )
}

pub fn purl_for_github_git_ssh_slash_test() {
  let entry = github_git_entry("git@github.com/tylerbutler/gluegun")
  should.equal(
    sbom.purl_for(entry),
    Ok(
      "pkg:github/tylerbutler/gluegun@fa4c8ee919138fc8ffddd2642165a89654e61999",
    ),
  )
}

pub fn purl_for_github_git_with_trailing_slash_test() {
  let entry = github_git_entry("https://github.com/tylerbutler/gluegun/")
  should.equal(
    sbom.purl_for(entry),
    Ok(
      "pkg:github/tylerbutler/gluegun@fa4c8ee919138fc8ffddd2642165a89654e61999",
    ),
  )
}

pub fn purl_for_github_git_with_dot_git_and_trailing_slash_test() {
  let entry = github_git_entry("https://github.com/tylerbutler/gluegun.git/")
  should.equal(
    sbom.purl_for(entry),
    Ok(
      "pkg:github/tylerbutler/gluegun@fa4c8ee919138fc8ffddd2642165a89654e61999",
    ),
  )
}

pub fn purl_for_non_github_git_errors_test() {
  let entry =
    manifest.SbomEntry(
      name: "foo",
      version: "1.0.0",
      requirements: [],
      provenance: manifest.GitProvenance(
        repo: "https://gitlab.com/x/foo",
        commit: "abc",
        path: None,
      ),
    )
  let assert Error(err) = sbom.purl_for(entry)
  let assert error.UnsupportedSourceForSbom(package, source, _) = err
  should.equal(package, "foo")
  should.equal(source, "git")
}

pub fn git_purl_includes_encoded_package_subpath_test() {
  let entry = github_git_entry("https://github.com/example/beryl")
  list.each(
    [
      #(Some("./packages/beryl_protocol/"), "#packages/beryl_protocol"),
      #(
        Some("packages/with space#%/中文"),
        "#packages/with%20space%23%25/%E4%B8%AD%E6%96%87",
      ),
      #(Some("."), ""),
      #(None, ""),
    ],
    fn(pair) {
      let entry =
        manifest.SbomEntry(
          ..entry,
          provenance: manifest.GitProvenance(
            "https://github.com/example/beryl",
            "abcdef",
            pair.0,
          ),
        )
      should.equal(
        sbom.purl_for(entry),
        Ok("pkg:github/example/beryl@abcdef" <> pair.1),
      )
    },
  )
}

pub fn purl_for_path_dep_errors_test() {
  let entry =
    manifest.SbomEntry(
      name: "local_dep",
      version: "0.1.0",
      requirements: [],
      provenance: manifest.PathProvenance(path: "../local_dep"),
    )
  let assert Error(err) = sbom.purl_for(entry)
  let assert error.UnsupportedSourceForSbom(package, source, _) = err
  should.equal(package, "local_dep")
  should.equal(source, "path")
}

pub fn purl_for_unknown_source_errors_test() {
  let entry =
    manifest.SbomEntry(
      name: "weird",
      version: "1.0.0",
      requirements: [],
      provenance: manifest.UnknownProvenance(source: "rebar3"),
    )
  let assert Error(err) = sbom.purl_for(entry)
  let assert error.UnsupportedSourceForSbom(_, source, _) = err
  should.equal(source, "rebar3")
}

fn github_git_entry(repo: String) -> manifest.SbomEntry {
  manifest.SbomEntry(
    name: "gluegun",
    version: "0.1.0",
    requirements: [],
    provenance: manifest.GitProvenance(
      repo: repo,
      commit: "fa4c8ee919138fc8ffddd2642165a89654e61999",
      path: None,
    ),
  )
}

pub fn license_entries_maps_known_spdx_to_id_test() {
  let entries = sbom.license_entries(["Apache-2.0", "MIT"])
  should.equal(entries, [sbom.LicenseId("Apache-2.0"), sbom.LicenseId("MIT")])
}

pub fn license_entries_case_insensitive_spdx_match_test() {
  let entries = sbom.license_entries(["apache-2.0"])
  should.equal(entries, [sbom.LicenseId("Apache-2.0")])
}

pub fn license_entries_maps_common_spdx_ids_beyond_original_allowlist_test() {
  let entries =
    sbom.license_entries([
      "postgresql", "blueoak-1.0.0", "bsd-4-clause", "lgpl-2.0-or-later",
    ])
  should.equal(entries, [
    sbom.LicenseId("PostgreSQL"),
    sbom.LicenseId("BlueOak-1.0.0"),
    sbom.LicenseId("BSD-4-Clause"),
    sbom.LicenseId("LGPL-2.0-or-later"),
  ])
}

pub fn license_entries_deduplicates_declared_licences_test() {
  let entries = sbom.license_entries(["MIT", "mit", "Apache-2.0", "apache-2.0"])
  should.equal(entries, [sbom.LicenseId("MIT"), sbom.LicenseId("Apache-2.0")])
}

pub fn license_entries_unknown_string_becomes_name_test() {
  let entries = sbom.license_entries(["Custom Corporate Licence"])
  should.equal(entries, [sbom.LicenseName("Custom Corporate Licence")])
}

pub fn license_entries_treats_spdx_ids_outside_cdx16_as_names_test() {
  let entries =
    sbom.license_entries(["Brian-Gladman-3-Clause-no-conversion", "MVT-1.1"])

  should.equal(entries, [
    sbom.LicenseName("Brian-Gladman-3-Clause-no-conversion"),
    sbom.LicenseName("MVT-1.1"),
  ])
}

pub fn license_entries_empty_list_test() {
  should.equal(sbom.license_entries([]), [])
}

import gleam/dict

fn render(input: sbom.SbomInput) -> String {
  let assert Ok(rendered) = sbom.try_render(input)
  rendered
}

pub fn render_includes_required_top_level_fields_test() {
  let json_str = render(minimal_input())
  let assert True = string.contains(json_str, "\"bomFormat\":\"CycloneDX\"")
  let assert True = string.contains(json_str, "\"specVersion\":\"1.6\"")
  let assert True =
    string.contains(
      json_str,
      "\"serialNumber\":\"urn:uuid:00000000-0000-4000-8000-000000000001\"",
    )
  let assert True =
    string.contains(json_str, "\"timestamp\":\"2026-05-24T22:51:00Z\"")
}

pub fn render_includes_cyclonedx_schema_uri_test() {
  let assert Ok(schema) =
    json.parse(render(minimal_input()), decode.at(["$schema"], decode.string))

  should.equal(schema, "https://cyclonedx.org/schema/bom-1.6.schema.json")
}

pub fn render_emits_root_metadata_component_test() {
  let json_str = render(minimal_input())
  let assert True = string.contains(json_str, "\"name\":\"licence_audit\"")
  let assert True = string.contains(json_str, "\"version\":\"0.1.0\"")
  let assert True = string.contains(json_str, "\"bom-ref\":\"root\"")
}

pub fn render_root_metadata_omits_unknown_supplier_and_emits_unversioned_purl_test() {
  let json_str = render(minimal_input())
  let assert Ok(metadata_supplier) =
    json.parse(
      json_str,
      decode.optionally_at(
        ["metadata", "supplier", "name"],
        "__missing__",
        decode.string,
      ),
    )
  let assert Ok(component_supplier) =
    json.parse(
      json_str,
      decode.optionally_at(
        ["metadata", "component", "supplier", "name"],
        "__missing__",
        decode.string,
      ),
    )
  let assert Ok(purl) =
    json.parse(
      json_str,
      decode.at(["metadata", "component", "purl"], decode.string),
    )

  should.equal(metadata_supplier, "__missing__")
  should.equal(component_supplier, "__missing__")
  should.equal(purl, "pkg:github/tylerbutler/licence_audit")
}

pub fn render_root_metadata_component_omits_purl_without_repository_test() {
  let root = sbom.RootComponent(..minimal_input().root, repository: None)
  let json_str = render(sbom.SbomInput(..minimal_input(), root: root))
  let assert Ok(purl) =
    json.parse(
      json_str,
      decode.optionally_at(
        ["metadata", "component", "purl"],
        "__missing__",
        decode.string,
      ),
    )

  should.equal(purl, "__missing__")
}

pub fn render_root_metadata_component_emits_purl_when_version_empty_test() {
  let root = sbom.RootComponent(..minimal_input().root, version: "")
  let json_str = render(sbom.SbomInput(..minimal_input(), root: root))
  let assert Ok(purl) =
    json.parse(
      json_str,
      decode.at(["metadata", "component", "purl"], decode.string),
    )

  should.equal(purl, "pkg:github/tylerbutler/licence_audit")
}

pub fn render_emits_provenance_metadata_test() {
  let json_str = render(minimal_input())
  let assert False = string.contains(json_str, "\"authors\":")
  let assert True = string.contains(json_str, "\"vendor\":\"tylerbutler\"")
  let assert True = string.contains(json_str, "\"supplier\":")
  let assert True = string.contains(json_str, "\"lifecycles\":")
  let assert True = string.contains(json_str, "\"phase\":\"build\"")
}

pub fn render_declares_complete_composition_test() {
  let json_str = render(minimal_input())
  let assert True = string.contains(json_str, "\"compositions\":")
  let assert True = string.contains(json_str, "\"aggregate\":\"complete\"")
}

pub fn render_enriches_root_component_test() {
  let json_str = render(minimal_input())
  let assert True =
    string.contains(
      json_str,
      "\"description\":\"Audit licences of locked Hex dependencies\"",
    )
  // Root licence appears as an SPDX id, and the repo as a vcs reference.
  let assert True = string.contains(json_str, "\"id\":\"Apache-2.0\"")
  let assert True =
    string.contains(
      json_str,
      "\"url\":\"https://github.com/tylerbutler/licence_audit\"",
    )
}

pub fn render_emits_hex_component_with_hash_and_license_test() {
  let json_str = render(minimal_input())
  let assert True =
    string.contains(json_str, "\"purl\":\"pkg:hex/birch@0.2.1\"")
  let assert True = string.contains(json_str, "\"alg\":\"SHA-256\"")
  let assert True = string.contains(json_str, "\"content\":\"deadbeef\"")
  let assert True = string.contains(json_str, "\"id\":\"Apache-2.0\"")
  // CycloneDX 1.6: licences are flagged as declared (vs concluded).
  let assert True =
    string.contains(json_str, "\"acknowledgement\":\"declared\"")
}

pub fn render_emits_dependency_graph_test() {
  let json_str = render(minimal_input())
  let assert True = string.contains(json_str, "\"dependencies\":")
  let assert True = string.contains(json_str, "\"ref\":\"root\"")
  let assert True =
    string.contains(json_str, "\"dependsOn\":[\"pkg:hex/birch@0.2.1\"]")
}

pub fn render_rejects_unresolved_root_and_package_edges_test() {
  let input = minimal_input()
  let assert [entry] = input.manifest.entries
  list.each(
    [
      #(
        manifest.SbomManifest([entry], ["birch", "missing_root"]),
        "root",
        "missing_root",
      ),
      #(
        manifest.SbomManifest(
          [manifest.SbomEntry(..entry, requirements: ["missing_leaf"])],
          ["birch"],
        ),
        "birch",
        "missing_leaf",
      ),
    ],
    fn(example) {
      let assert Error(failure) =
        sbom.try_render(sbom.SbomInput(..input, manifest: example.0))
      should.equal(error.exit_code(failure), 2)
      assert string.contains(error.message(failure), example.1)
      assert string.contains(error.message(failure), example.2)
    },
  )
}

pub fn duplicate_locked_names_are_rejected_without_local_dependencies_test() -> Nil {
  let input = minimal_input()
  use version <- list.each(["0.2.1", "2.0.0"])
  let locked =
    manifest.SbomManifest(
      [hex_entry("birch", "0.2.1"), hex_entry("birch", version)],
      ["birch"],
    )
  let expected =
    error.Input(
      "Invalid local SBOM package `birch`: duplicate locked package name",
    )
  should.equal(sbom.validate_graph(locked), Error(expected))
  should.equal(
    sbom.resolve_local(locked, "unused-project-root"),
    Error(expected),
  )
  should.equal(
    sbom.try_render(sbom.SbomInput(..input, manifest: locked)),
    Error(expected),
  )
}

pub fn local_bitbucket_repository_links_use_org_domain_test() -> Nil {
  let root = "build/tmp/sbom-bitbucket-links"
  let assert Ok(_) = simplifile.create_directory_all(root <> "/local_dep")
  let assert Ok(_) =
    simplifile.write(
      root <> "/gleam.toml",
      "name = \"app\"\nversion = \"1.0.0\"\n[dependencies]\nlocal_dep = { path = \"local_dep\" }\n",
    )
  let assert Ok(_) =
    simplifile.write(
      root <> "/local_dep/gleam.toml",
      "name = \"local_dep\"\nversion = \"1.0.0\"\nrepository = { type = \"bitbucket\", user = \"example\", repo = \"local_dep\" }\n",
    )
  let locked =
    manifest.SbomManifest(
      [
        manifest.SbomEntry(
          "local_dep",
          "1.0.0",
          [],
          manifest.PathProvenance("local_dep"),
        ),
      ],
      ["local_dep"],
    )
  let assert Ok(#(locked, metadata)) = sbom.resolve_local(locked, root)
  let assert Ok(package) = dict.get(metadata, "local_dep")
  should.equal(package.links, [
    #("Repository", "https://bitbucket.org/example/local_dep"),
  ])
  let output =
    render(
      sbom.SbomInput(
        ..minimal_input(),
        manifest: locked,
        package_metadata: metadata,
        publications: dict.from_list([#("local_dep", hex.Unpublished)]),
      ),
    )
  let assert Ok([references]) =
    json.parse(
      output,
      decode.at(
        ["components"],
        decode.list(decode.at(
          ["externalReferences"],
          decode.list(decode.at(["url"], decode.string)),
        )),
      ),
    )
  should.equal(references, ["https://bitbucket.org/example/local_dep"])
  let assert Ok(_) = simplifile.delete(root)
  Nil
}

pub fn render_offline_omits_licenses_test() {
  // No package metadata (offline) and a root without its own licences, so no
  // component should declare a licence.
  let bare_root =
    sbom.RootComponent(
      name: "x",
      version: "0.0.0",
      description: None,
      licences: [],
      repository: None,
    )
  let input =
    sbom.SbomInput(
      ..minimal_input(),
      package_metadata: dict.new(),
      root: bare_root,
    )
  let json_str = render(input)
  let assert False = string.contains(json_str, "\"licenses\":")
}

pub fn render_emits_component_description_test() {
  let json_str = render(minimal_input())
  let assert True =
    string.contains(json_str, "\"description\":\"A logging library for Gleam\"")
}

pub fn render_emits_component_external_references_test() {
  let json_str = render(minimal_input())
  // Hex tarball distribution reference is added for every Hex component.
  let assert True = string.contains(json_str, "\"type\":\"distribution\"")
  let assert True =
    string.contains(json_str, "https://repo.hex.pm/tarballs/birch-0.2.1.tar")
  // meta.links are mapped to typed references, label preserved as comment.
  let assert True = string.contains(json_str, "\"type\":\"vcs\"")
  let assert True =
    string.contains(json_str, "https://github.com/tylerbutler/birch")
}

pub fn render_offline_still_emits_distribution_reference_test() {
  // The tarball URL is derived from provenance, so it survives offline mode
  // even though licences and descriptions (which need a Hex fetch) do not.
  let input = sbom.SbomInput(..minimal_input(), package_metadata: dict.new())
  let json_str = render(input)
  let assert True =
    string.contains(json_str, "https://repo.hex.pm/tarballs/birch-0.2.1.tar")
}

pub fn render_errors_on_unsupported_source_test() {
  let bad_entry =
    manifest.SbomEntry(
      name: "foo",
      version: "1.0.0",
      requirements: [],
      provenance: manifest.UnknownProvenance("unsupported"),
    )
  let input =
    sbom.SbomInput(
      ..minimal_input(),
      manifest: manifest.SbomManifest(entries: [bad_entry], root_requirements: [
        "foo",
      ]),
    )
  let assert Error(err) = sbom.try_render(input)
  let assert error.UnsupportedSourceForSbom(_, _, _) = err
}

pub fn render_local_identity_and_graph_without_published_provenance_test() {
  let local =
    manifest.SbomEntry(
      "local_dep",
      "1.0.0",
      ["birch"],
      manifest.PathProvenance("../local dir"),
    )
  let assert Ok(ref) = sbom.component_ref(local)
  assert string.starts_with(ref, "local:")
  let input = minimal_input()
  let output =
    render(
      sbom.SbomInput(
        ..input,
        manifest: manifest.SbomManifest([local, ..input.manifest.entries], [
          "local_dep",
        ]),
        scopes: dict.from_list([#("local_dep", manifest.Dev)]),
        publications: dict.from_list([#("local_dep", hex.Unpublished)]),
        package_metadata: dict.insert(
          input.package_metadata,
          "local_dep",
          hex.licences_only(["MIT"]),
        ),
      ),
    )
  let assert Ok(components) =
    json.parse(
      output,
      decode.at(
        ["components"],
        decode.list({
          use name <- decode.field("name", decode.string)
          use ref <- decode.field("bom-ref", decode.string)
          use scope <- decode.field("scope", decode.string)
          use purl <- decode.optional_field("purl", "", decode.string)
          use hashes <- decode.optional_field(
            "hashes",
            [],
            decode.list(decode.dynamic),
          )
          use supplier <- decode.optional_field(
            "supplier",
            "",
            decode.at(["name"], decode.string),
          )
          decode.success(#(
            name,
            ref,
            scope,
            purl,
            list.length(hashes),
            supplier,
          ))
        }),
      ),
    )
  should.equal(components, [
    #("local_dep", ref, "optional", "", 0, ""),
    #(
      "birch",
      "pkg:hex/birch@0.2.1",
      "required",
      "pkg:hex/birch@0.2.1",
      1,
      "Hex",
    ),
  ])
  let assert Ok(dependencies) =
    json.parse(
      output,
      decode.at(
        ["dependencies"],
        decode.list({
          use ref <- decode.field("ref", decode.string)
          use children <- decode.field("dependsOn", decode.list(decode.string))
          decode.success(#(ref, children))
        }),
      ),
    )
  should.equal(dependencies, [
    #("root", [ref]),
    #(ref, ["pkg:hex/birch@0.2.1"]),
    #("pkg:hex/birch@0.2.1", []),
  ])
  assert string.contains(output, "\"licence_audit:local_path\"")
  assert !string.contains(output, "pkg:hex/local_dep")
  assert !string.contains(output, "tarballs/local_dep")
}

pub fn render_requires_publication_evidence_for_local_components_test() {
  let local =
    manifest.SbomEntry(
      "local_dep",
      "1.0.0",
      [],
      manifest.PathProvenance("../local_dep"),
    )
  let input =
    sbom.SbomInput(
      ..minimal_input(),
      manifest: manifest.SbomManifest([local], ["local_dep"]),
    )
  let assert Error(error.SbomPublicationFailed(_, _)) = sbom.try_render(input)
}

pub fn reproducible_serial_is_byte_stable_test() {
  // Same input + content-derived serial => byte-identical output (issue #9).
  let input =
    sbom.SbomInput(..minimal_input(), serial_number: sbom.ContentDerivedSerial)
  render(input) |> should.equal(render(input))
}

pub fn reproducible_serial_changes_with_timestamp_test() {
  let first =
    sbom.SbomInput(..minimal_input(), serial_number: sbom.ContentDerivedSerial)
  let second = sbom.SbomInput(..first, timestamp: "2026-05-24T22:51:01Z")
  assert serial_of(render(first)) != serial_of(render(second))
  assert render(first) != render(second)
  should.equal(render(second), render(second))
}

pub fn render_single_spdx_expression_for_root_and_dependency_test() {
  list.each(
    [
      "MIT OR Apache-2.0",
      "MIT AND Apache-2.0",
      "GPL-2.0-only WITH Classpath-exception-2.0",
      "(MIT OR Apache-2.0) AND BSD-3-Clause",
      "mit OR LicenseRef-CustomCase",
      "LicenseRef-CustomCase WITH classpath-exception-2.0",
      "MIT AND DocumentRef-ProjectCase:LicenseRef-CustomCase",
      "GPL-2.0+ WITH Classpath-exception-2.0",
    ],
    fn(expression) {
      let input = minimal_input()
      let output =
        render(
          sbom.SbomInput(
            ..input,
            root: sbom.RootComponent(..input.root, licences: [expression]),
            package_metadata: dict.from_list([
              #("birch", hex.licences_only([expression])),
            ]),
            license_texts: dict.from_list([#(expression, "must not embed")]),
          ),
        )
      let choices =
        decode.at(
          ["licenses"],
          decode.list(decode.dict(decode.string, decode.string)),
        )
      let expected = [
        dict.from_list([
          #("expression", expression),
          #("acknowledgement", "declared"),
        ]),
      ]
      should.equal(
        json.parse(output, decode.at(["metadata", "component"], choices)),
        Ok(expected),
      )
      should.equal(
        json.parse(output, decode.at(["components"], decode.list(choices))),
        Ok([expected]),
      )
    },
  )
}

pub fn render_custom_and_malformed_declarations_as_names_test() {
  list.each(
    [
      "Custom Corporate Licence",
      "LicenseRef-Local",
      "Unknown",
      "MIT OR",
      "MIT and Apache-2.0",
      "(MIT OR Apache-2.0",
      "MIT WITH",
      "MIT WITH MIT",
      "MIT WITH Unknown-exception",
      "MIT WITH LicenseRef-CustomCase",
      "Classpath-exception-2.0 WITH Classpath-exception-2.0",
      "Unknown-1.0 OR MIT",
      "MIT AND (Apache-2.0 OR Unknown-1.0)",
      "MIT OR (GPL-2.0-only WITH MIT)",
      "Unknown-1.0+ AND MIT",
      string.repeat("(", 65) <> "MIT" <> string.repeat(")", 65),
      string.repeat("MIT OR ", 512) <> "MIT",
      string.repeat("a", 65_537),
    ],
    fn(name) {
      let input = minimal_input()
      let output =
        render(
          sbom.SbomInput(
            ..input,
            root: sbom.RootComponent(..input.root, licences: [name]),
            package_metadata: dict.from_list([
              #("birch", hex.licences_only([name])),
            ]),
          ),
        )
      let names =
        decode.at(
          ["licenses"],
          decode.list(decode.at(["license", "name"], decode.string)),
        )
      should.equal(
        json.parse(output, decode.at(["metadata", "component"], names)),
        Ok([name]),
      )
      should.equal(
        json.parse(output, decode.at(["components"], decode.list(names))),
        Ok([[name]]),
      )
    },
  )
}

pub fn render_multiple_declarations_as_independent_license_entries_test() {
  let input = minimal_input()
  let declarations = ["MIT", "Apache-2.0", "MIT OR Apache-2.0"]
  let output =
    render(
      sbom.SbomInput(
        ..input,
        root: sbom.RootComponent(..input.root, licences: declarations),
        package_metadata: dict.from_list([
          #("birch", hex.licences_only(declarations)),
        ]),
      ),
    )
  let licenses =
    decode.at(
      ["licenses"],
      decode.list(decode.at(
        ["license"],
        decode.dict(decode.string, decode.string),
      )),
    )
  let expected =
    list.map(
      [#("id", "MIT"), #("id", "Apache-2.0"), #("name", "MIT OR Apache-2.0")],
      fn(declaration) {
        dict.from_list([declaration, #("acknowledgement", "declared")])
      },
    )
  should.equal(
    json.parse(output, decode.at(["metadata", "component"], licenses)),
    Ok(expected),
  )
  should.equal(
    json.parse(output, decode.at(["components"], decode.list(licenses))),
    Ok([expected]),
  )
}

pub fn reproducible_serial_includes_embedded_root_license_text_test() {
  let input =
    sbom.SbomInput(
      ..minimal_input(),
      serial_number: sbom.ContentDerivedSerial,
      package_metadata: dict.new(),
    )
  let enriched =
    sbom.SbomInput(
      ..input,
      license_texts: dict.from_list([#("Apache-2.0", "canonical")]),
    )
  should.equal(render(enriched), render(enriched))
  assert serial_of(render(input)) != serial_of(render(enriched))
}

pub fn reproducible_serial_is_a_content_derived_urn_uuid_test() {
  let input =
    sbom.SbomInput(..minimal_input(), serial_number: sbom.ContentDerivedSerial)
  let serial = serial_of(render(input))
  string.starts_with(serial, "urn:uuid:") |> should.equal(True)
  string.length(serial) |> should.equal(45)
}

pub fn reproducible_serial_changes_with_dependency_set_test() {
  let one =
    sbom.SbomInput(..minimal_input(), serial_number: sbom.ContentDerivedSerial)
  let extra =
    manifest.SbomEntry(
      name: "gleam_stdlib",
      version: "1.0.0",
      requirements: [],
      provenance: manifest.HexProvenance(
        outer_checksum: "ABCD",
        inner_checksum: None,
      ),
    )
  let two =
    sbom.SbomInput(
      ..one,
      manifest: manifest.SbomManifest(
        entries: [hex_entry("birch", "0.2.1"), extra],
        root_requirements: ["birch"],
      ),
    )
  { serial_of(render(one)) == serial_of(render(two)) }
  |> should.equal(False)
}

pub fn components_are_emitted_sorted_by_purl_test() {
  // Entries supplied out of order are emitted sorted by purl.
  let input =
    sbom.SbomInput(
      ..minimal_input(),
      manifest: manifest.SbomManifest(
        entries: [hex_entry("zeta", "1.0.0"), hex_entry("alpha", "1.0.0")],
        root_requirements: [],
      ),
    )
  let rendered = render(input)
  let assert Ok(#(before, _)) =
    string.split_once(rendered, on: "pkg:hex/zeta@1.0.0")
  string.contains(before, "pkg:hex/alpha@1.0.0") |> should.equal(True)
}

pub fn render_omits_component_version_when_empty_test() {
  let entry =
    manifest.SbomEntry(
      name: "GlueGun",
      version: "",
      requirements: [],
      provenance: manifest.GitProvenance(
        repo: "https://github.com/TylerButler/GlueGun",
        commit: "fa4c8ee919138fc8ffddd2642165a89654e61999",
        path: None,
      ),
    )
  let input =
    sbom.SbomInput(
      ..minimal_input(),
      manifest: manifest.SbomManifest(entries: [entry], root_requirements: [
        "GlueGun",
      ]),
      package_metadata: dict.new(),
    )
  let json_str = render(input)
  let assert Ok(versions) =
    json.parse(
      json_str,
      decode.field(
        "components",
        decode.list(component_version_or_missing_decoder()),
        decode.success,
      ),
    )
  let assert Ok(purls) =
    json.parse(
      json_str,
      decode.field(
        "components",
        decode.list(component_purl_decoder()),
        decode.success,
      ),
    )

  should.equal(versions, ["__missing__"])
  should.equal(purls, [
    "pkg:github/tylerbutler/gluegun@fa4c8ee919138fc8ffddd2642165a89654e61999",
  ])
}

fn component_version_or_missing_decoder() {
  use version <- decode.optional_field("version", "__missing__", decode.string)
  decode.success(version)
}

fn component_purl_decoder() {
  use purl <- decode.field("purl", decode.string)
  decode.success(purl)
}

fn serial_of(rendered: String) -> String {
  let assert Ok(#(_, after)) =
    string.split_once(rendered, on: "\"serialNumber\":\"")
  let assert Ok(#(serial, _)) = string.split_once(after, on: "\"")
  serial
}

fn hex_entry(name: String, version: String) -> manifest.SbomEntry {
  manifest.SbomEntry(
    name: name,
    version: version,
    requirements: [],
    provenance: manifest.HexProvenance(
      outer_checksum: "DEADBEEF",
      inner_checksum: None,
    ),
  )
}

fn minimal_input() -> sbom.SbomInput {
  let entry =
    manifest.SbomEntry(
      name: "birch",
      version: "0.2.1",
      requirements: [],
      provenance: manifest.HexProvenance(
        outer_checksum: "DEADBEEF",
        inner_checksum: None,
      ),
    )
  let manifest_value =
    manifest.SbomManifest(entries: [entry], root_requirements: ["birch"])
  let package_metadata =
    dict.new()
    |> dict.insert(
      "birch",
      hex.PackageMetadata(
        licences: ["Apache-2.0"],
        description: Some("A logging library for Gleam"),
        links: [#("GitHub", "https://github.com/tylerbutler/birch")],
        publisher: Some("birch_owner"),
      ),
    )
  sbom.SbomInput(
    manifest: manifest_value,
    root: sbom.RootComponent(
      name: "licence_audit",
      version: "0.1.0",
      description: Some("Audit licences of locked Hex dependencies"),
      licences: ["Apache-2.0"],
      repository: Some("https://github.com/tylerbutler/licence_audit"),
    ),
    tool_version: "0.1.0",
    serial_number: sbom.FixedSerial(
      "urn:uuid:00000000-0000-4000-8000-000000000001",
    ),
    timestamp: "2026-05-24T22:51:00Z",
    package_metadata: package_metadata,
    publications: dict.new(),
    scopes: dict.new(),
    vulnerabilities: [],
    license_texts: dict.new(),
  )
}

pub fn render_omits_vulnerabilities_when_absent_test() {
  // A plain SBOM (no embedded vulns) must keep its existing shape.
  let assert False =
    string.contains(render(minimal_input()), "\"vulnerabilities\":")
}

pub fn render_license_text_enriches_root_and_dependency_without_changing_default_test() {
  let input = minimal_input()
  let text = "Copyright \"holder\"\nCanonical licence text\n"
  let enriched =
    render(
      sbom.SbomInput(
        ..input,
        license_texts: dict.from_list([#("Apache-2.0", text)]),
      ),
    )
  let text_decoder =
    decode.at(
      ["licenses"],
      decode.list(decode.at(["license", "text", "content"], decode.string)),
    )
  should.equal(
    json.parse(enriched, decode.at(["metadata", "component"], text_decoder)),
    Ok([text]),
  )
  should.equal(
    json.parse(enriched, decode.at(["components"], decode.list(text_decoder))),
    Ok([[text]]),
  )
  assert string.contains(enriched, "\"contentType\":\"text/plain\"")
  assert string.contains(enriched, "\"acknowledgement\":\"declared\"")
  assert !string.contains(render(input), "\"text\":")
}

pub fn render_license_text_preserves_expressions_and_unknown_names_test() {
  let input = minimal_input()
  let declarations = [
    "apache-2.0", "MIT OR Apache-2.0",
    "GPL-2.0-only WITH Classpath-exception-2.0", "LicenseRef-Local", "Unknown",
  ]
  let rendered =
    render(
      sbom.SbomInput(
        ..input,
        root: sbom.RootComponent(..input.root, licences: declarations),
        package_metadata: dict.new(),
        license_texts: dict.from_list(
            list.map(declarations, fn(id) { #(id, "must not embed for names") }),
          )
          |> dict.insert("Apache-2.0", "canonical"),
      ),
    )
  let assert Ok(licenses) =
    json.parse(
      rendered,
      decode.at(
        ["metadata", "component", "licenses"],
        decode.list(
          decode.at(["license"], {
            use id <- decode.optional_field("id", "", decode.string)
            use text <- decode.optional_field(
              "text",
              "",
              decode.at(["content"], decode.string),
            )
            decode.success(#(id, text))
          }),
        ),
      ),
    )
  should.equal(licenses, [
    #("Apache-2.0", "canonical"),
    #("", ""),
    #("", ""),
    #("", ""),
    #("", ""),
  ])
  assert string.contains(rendered, "\"name\":\"MIT OR Apache-2.0\"")
}

pub fn render_embeds_vulnerabilities_with_ratings_and_affects_test() {
  let vuln =
    osv.Vulnerability(
      aliases: [],
      id: "GHSA-aaaa-bbbb-cccc",
      summary: "Cross-site scripting in example",
      severity: osv.High,
      affected: [],
      scores: [
        osv.Score(
          kind: "CVSS_V3",
          vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ),
      ],
    )
  let input =
    sbom.SbomInput(..minimal_input(), vulnerabilities: [
      sbom.EmbeddedVulnerability(
        vuln: vuln,
        affects: ["pkg:hex/birch@0.2.1"],
        purls: ["pkg:hex/birch@0.2.1"],
      ),
    ])
  let out = render(input)

  assert string.contains(out, "\"vulnerabilities\":")
  assert string.contains(out, "\"id\":\"GHSA-aaaa-bbbb-cccc\"")
  // source points at the OSV advisory page.
  assert string.contains(
    out,
    "\"url\":\"https://osv.dev/vulnerability/GHSA-aaaa-bbbb-cccc\"",
  )
  // The raw CVSS vector and mapped method are preserved in ratings.
  assert string.contains(out, "\"method\":\"CVSSv31\"")
  assert string.contains(out, "\"vector\":\"CVSS:3.1/AV:N")
  should.equal(rendered_ratings(vuln, ["pkg:hex/birch@0.2.1"]), [
    #("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "critical", "CVSSv31", ""),
    #("", "high", "", "OSV advisory severity differs from CVSS vectors"),
  ])
  // affects references the component bom-ref (purl).
  assert string.contains(out, "\"affects\":[{\"ref\":\"pkg:hex/birch@0.2.1\"}]")
  assert string.contains(
    out,
    "\"description\":\"Cross-site scripting in example\"",
  )
}

pub fn render_embeds_vulnerability_without_cvss_vector_test() {
  // When OSV reports no machine-readable vector, ratings contain only the
  // severity bucket (no method/vector keys).
  let vuln =
    osv.Vulnerability(
      aliases: [],
      id: "CVE-2024-0002",
      summary: "",
      severity: osv.Medium,
      scores: [],
      affected: [],
    )
  let input =
    sbom.SbomInput(..minimal_input(), vulnerabilities: [
      sbom.EmbeddedVulnerability(
        vuln: vuln,
        affects: ["pkg:hex/birch@0.2.1"],
        purls: ["pkg:hex/birch@0.2.1"],
      ),
    ])
  let out = render(input)

  assert string.contains(out, "\"id\":\"CVE-2024-0002\"")
  assert string.contains(out, "\"severity\":\"medium\"")
  assert !string.contains(out, "\"method\":")
  should.equal(rendered_ratings(vuln, ["pkg:hex/birch@0.2.1"]), [
    #("", "medium", "", ""),
  ])
}

fn rendered_ratings(
  vuln: osv.Vulnerability,
  purls: List(String),
) -> List(#(String, String, String, String)) {
  let output =
    render(
      sbom.SbomInput(..minimal_input(), vulnerabilities: [
        sbom.EmbeddedVulnerability(vuln, ["pkg:hex/birch@0.2.1"], purls),
      ]),
    )
  let assert Ok([ratings]) =
    json.parse(
      output,
      decode.at(
        ["vulnerabilities"],
        decode.list(decode.at(
          ["ratings"],
          decode.list({
            use source <- decode.field(
              "source",
              decode.at(["name"], decode.string),
            )
            use vector <- decode.optional_field("vector", "", decode.string)
            use severity <- decode.field("severity", decode.string)
            use method <- decode.optional_field("method", "", decode.string)
            use justification <- decode.optional_field(
              "justification",
              "",
              decode.string,
            )
            should.equal(source, "OSV")
            decode.success(#(vector, severity, method, justification))
          }),
        )),
      ),
    )
  ratings
}

pub fn render_rates_each_selected_package_vector_without_changing_highest_severity_test() -> Nil {
  let low = "CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N"
  let critical = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
  use vectors <- list.each([[low, critical], [critical, low]])
  let scores =
    json.array(vectors, fn(vector) {
      json.object([
        #("type", json.string("CVSS_V3")),
        #("score", json.string(vector)),
      ])
    })
  let assert Ok(vuln) =
    osv.decode_vuln_body(
      json.to_string(
        json.object([
          #(
            "affected",
            json.preprocessed_array([
              json.object([
                #(
                  "package",
                  json.object([
                    #("purl", json.string("pkg:hex/birch")),
                  ]),
                ),
                #("versions", json.array(["0.2.1"], json.string)),
                #("severity", scores),
              ]),
            ]),
          ),
        ]),
      ),
      "OSV-multiple-vectors",
    )
  let scoped = osv.for_package(vuln, "pkg:hex/birch@0.2.1")
  should.equal(scoped.severity, osv.Critical)
  let expected =
    list.map(vectors, fn(vector) {
      #(
        vector,
        case vector == low {
          True -> "low"
          False -> "critical"
        },
        "CVSSv31",
        "",
      )
    })
  should.equal(rendered_ratings(vuln, ["pkg:hex/birch@0.2.1"]), expected)
  should.equal(rendered_ratings(scoped, []), expected)
}

pub fn render_keeps_advisory_override_separate_from_zero_and_unknown_vectors_test() -> Nil {
  let zero = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"
  let assert Ok(vuln) =
    osv.decode_vuln_body(
      json.to_string(
        json.object([
          #(
            "database_specific",
            json.object([
              #("severity", json.string("HIGH")),
            ]),
          ),
          #(
            "severity",
            json.array([zero, "invalid"], fn(vector) {
              json.object([
                #("type", json.string("CVSS_V3")),
                #("score", json.string(vector)),
              ])
            }),
          ),
        ]),
      ),
      "OSV-override",
    )
  should.equal(vuln.severity, osv.High)
  should.equal(rendered_ratings(vuln, ["pkg:hex/birch@0.2.1"]), [
    #(zero, "none", "CVSSv31", ""),
    #("invalid", "unknown", "CVSSv3", ""),
    #("", "high", "", "OSV advisory severity differs from CVSS vectors"),
  ])
}

pub fn render_none_rating_without_vector_test() -> Nil {
  let vuln =
    osv.Vulnerability(
      id: "OSV-none",
      aliases: [],
      summary: "",
      severity: osv.NoSeverity,
      scores: [],
      affected: [],
    )
  let output =
    render(
      sbom.SbomInput(..minimal_input(), vulnerabilities: [
        sbom.EmbeddedVulnerability(vuln, ["pkg:hex/birch@0.2.1"], [
          "pkg:hex/birch@0.2.1",
        ]),
      ]),
    )
  let assert Ok(ratings) =
    json.parse(
      output,
      decode.at(
        ["vulnerabilities"],
        decode.list(decode.at(
          ["ratings"],
          decode.list(decode.at(["severity"], decode.string)),
        )),
      ),
    )
  should.equal(ratings, [["none"]])
  assert !string.contains(output, "\"method\":")
}

pub fn render_emits_optional_scope_for_dev_dependencies_test() {
  let input =
    sbom.SbomInput(
      ..minimal_input(),
      scopes: dict.from_list([#("birch", manifest.Dev)]),
    )
  let output = render(input)

  assert string.contains(output, "\"scope\":\"optional\"")
  assert !string.contains(output, "licence_audit:scope")
}

pub fn render_defaults_scope_to_required_test() {
  // minimal_input has no scopes entry for birch, so it falls back to Prod.
  let output = render(minimal_input())

  assert string.contains(output, "\"scope\":\"required\"")
  assert !string.contains(output, "licence_audit:scope")
}

pub fn render_emits_publisher_when_metadata_has_one_test() {
  // The minimal input fixture sets the birch publisher to "birch_owner".
  let output = render(minimal_input())

  assert string.contains(output, "\"publisher\":\"birch_owner\"")
}

pub fn render_emits_supplier_for_every_hex_component_test() {
  // Every Hex component has the same supplier object so SBOM consumers
  // can identify the registry the artefact was supplied from.
  let output = render(minimal_input())

  assert string.contains(
    output,
    "\"supplier\":{\"name\":\"Hex\",\"url\":[\"https://hex.pm/packages/birch\"]}",
  )
}

pub fn render_emits_supplier_even_when_publisher_absent_test() {
  // Supplier identifies *where* the artefact came from (the Hex registry),
  // not who authored it, so it must be emitted regardless of whether Hex
  // exposes owner / maintainer information.
  let metadata =
    dict.from_list([
      #(
        "birch",
        hex.PackageMetadata(
          licences: ["Apache-2.0"],
          description: None,
          links: [],
          publisher: None,
        ),
      ),
    ])
  let output =
    render(sbom.SbomInput(..minimal_input(), package_metadata: metadata))

  assert string.contains(
    output,
    "\"supplier\":{\"name\":\"Hex\",\"url\":[\"https://hex.pm/packages/birch\"]}",
  )
  assert !string.contains(output, "\"publisher\":")
}

pub fn render_omits_publisher_when_metadata_has_none_test() {
  let metadata =
    dict.from_list([
      #(
        "birch",
        hex.PackageMetadata(
          licences: ["Apache-2.0"],
          description: None,
          links: [],
          publisher: None,
        ),
      ),
    ])
  let output =
    render(sbom.SbomInput(..minimal_input(), package_metadata: metadata))

  assert !string.contains(output, "\"publisher\":")
}

pub fn render_emits_inner_checksum_property_when_present_test() {
  let entry =
    manifest.SbomEntry(
      name: "birch",
      version: "0.2.1",
      requirements: [],
      provenance: manifest.HexProvenance(
        outer_checksum: "DEADBEEF",
        inner_checksum: Some("CAFEBABE"),
      ),
    )
  let input =
    sbom.SbomInput(
      ..minimal_input(),
      manifest: manifest.SbomManifest(entries: [entry], root_requirements: [
        "birch",
      ]),
    )
  let output = render(input)

  // Outer hash still surfaces in the standard `hashes` block...
  assert string.contains(output, "\"content\":\"deadbeef\"")
  // ...and the inner checksum is labelled as a property so consumers can tell
  // the two SHA-256 hashes apart (CycloneDX `hashes` has no scope/label).
  assert string.contains(output, "licence_audit:hex_inner_checksum")
  assert string.contains(output, "\"value\":\"cafebabe\"")
}

pub fn render_omits_properties_when_no_inner_checksum_test() {
  // With the scope surfaced as a native field, the inner checksum is the only
  // remaining custom property; without it the array is omitted entirely.
  let output = render(minimal_input())

  assert !string.contains(output, "licence_audit:hex_inner_checksum")
  assert !string.contains(output, "\"properties\":")
}

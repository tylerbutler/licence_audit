import gleam/list
import gleam/string
import gleeunit/should
import licence_audit/spdx

pub fn single_identifier_test() {
  should.equal(
    spdx.identifiers_of("Apache-2.0"),
    Ok([
      spdx.LicenseRequirement("Apache-2.0"),
    ]),
  )
}

pub fn trailing_plus_is_stripped_test() {
  should.equal(
    spdx.identifiers_of("GPL-2.0+"),
    Ok([
      spdx.LicenseRequirement("GPL-2.0"),
    ]),
  )
}

pub fn and_includes_all_operands_test() {
  should.equal(
    spdx.identifiers_of("MIT AND Apache-2.0"),
    Ok([
      spdx.LicenseRequirement("MIT"),
      spdx.LicenseRequirement("Apache-2.0"),
    ]),
  )
}

pub fn or_includes_all_alternatives_test() {
  should.equal(
    spdx.identifiers_of("(MIT OR Apache-2.0)"),
    Ok([
      spdx.LicenseRequirement("MIT"),
      spdx.LicenseRequirement("Apache-2.0"),
    ]),
  )
}

pub fn with_exception_is_classified_test() {
  should.equal(
    spdx.identifiers_of("Apache-2.0 WITH LLVM-exception"),
    Ok([
      spdx.LicenseRequirement("Apache-2.0"),
      spdx.ExceptionRequirement("LLVM-exception"),
    ]),
  )
}

pub fn nested_expression_collects_all_ids_test() {
  should.equal(
    spdx.identifiers_of("(MIT OR Apache-2.0) AND BSD-3-Clause"),
    Ok([
      spdx.LicenseRequirement("MIT"),
      spdx.LicenseRequirement("Apache-2.0"),
      spdx.LicenseRequirement("BSD-3-Clause"),
    ]),
  )
}

pub fn shared_syntax_preserves_identifier_case_and_order_test() {
  should.equal(
    spdx.identifiers_of(
      "\t(mit\tOR\nApache-2.0)\rAND(GPL-2.0+ WITH llvm-exception) ",
    ),
    Ok([
      spdx.LicenseRequirement("mit"),
      spdx.LicenseRequirement("Apache-2.0"),
      spdx.LicenseRequirement("GPL-2.0"),
      spdx.ExceptionRequirement("llvm-exception"),
    ]),
  )
  should.equal(
    spdx.identifiers_of("Unknown-1.0"),
    Ok([spdx.LicenseRequirement("Unknown-1.0")]),
  )
}

pub fn shared_syntax_rejects_malformed_declarations_test() {
  [
    "", " \t\r\n", "MIT or Apache-2.0", "MIT and Apache-2.0",
    "MIT with LLVM-exception", "MIT AND", "OR MIT", "MIT Apache-2.0", "(MIT",
    "MIT)", "()", "MIT OR OR Apache-2.0", "MIT WITH", "MIT WITH AND",
    "(MIT OR Apache-2.0) WITH LLVM-exception", "GPL-2.0++",
    "(MIT OR Apache-2.0) AND BSD:3- Clause",
  ]
  |> list.each(fn(expression) {
    should.equal(spdx.identifiers_of(expression), Error(Nil))
    should.equal(spdx.required_identifiers(["MIT", expression]), Error(Nil))
  })
}

pub fn shared_syntax_limits_apply_to_notices_test() {
  [
    string.repeat("a", 65_537),
    string.repeat("MIT OR ", 512) <> "MIT",
    string.repeat("(", 65) <> "MIT" <> string.repeat(")", 65),
  ]
  |> list.each(fn(expression) {
    should.equal(spdx.identifiers_of(expression), Error(Nil))
  })
  let assert Ok(requirements) =
    spdx.identifiers_of(string.repeat("MIT OR ", 511) <> "MIT")
  should.equal(list.length(requirements), 512)
}

pub fn license_ref_is_unresolvable_test() {
  should.equal(spdx.identifiers_of("LicenseRef-My-Custom"), Error(Nil))
  should.equal(spdx.identifiers_of("MIT OR LicenseRef-X"), Error(Nil))
  should.equal(
    spdx.identifiers_of("DocumentRef-project:LicenseRef-Custom"),
    Error(Nil),
  )
  should.equal(
    spdx.identifiers_of("LicenseRef-Custom WITH LLVM-exception"),
    Error(Nil),
  )
}

pub fn required_identifiers_unions_and_dedupes_test() {
  should.equal(
    spdx.required_identifiers(["Apache-2.0", "MIT OR Apache-2.0"]),
    Ok([
      spdx.LicenseRequirement("Apache-2.0"),
      spdx.LicenseRequirement("MIT"),
    ]),
  )
}

pub fn required_identifiers_fails_on_any_ref_test() {
  [
    "LicenseRef-Custom",
    "LicenseRef-custom",
    "DocumentRef-project:LicenseRef-Custom",
    "DocumentRef-Project:LicenseRef-custom",
  ]
  |> list.each(fn(reference) {
    should.equal(spdx.required_identifiers(["MIT", reference]), Error(Nil))
  })
}

pub fn required_identifiers_dedupes_standard_case_preserving_order_test() {
  should.equal(
    spdx.required_identifiers([
      "mit", "MIT", "Apache-2.0 OR MIT", "apache-2.0 AND GPL-2.0+",
      "gpl-2.0 OR mit",
    ]),
    Ok([
      spdx.LicenseRequirement("mit"),
      spdx.LicenseRequirement("Apache-2.0"),
      spdx.LicenseRequirement("GPL-2.0"),
    ]),
  )
}

pub fn required_identifiers_dedupes_exceptions_without_merging_roles_test() {
  should.equal(
    spdx.required_identifiers([
      "MIT WITH llvm-exception",
      "apache-2.0 WITH LLVM-exception",
      "LLVM-exception",
    ]),
    Ok([
      spdx.LicenseRequirement("MIT"),
      spdx.ExceptionRequirement("llvm-exception"),
      spdx.LicenseRequirement("apache-2.0"),
      spdx.LicenseRequirement("LLVM-exception"),
    ]),
  )
}

pub fn required_identifiers_preserves_custom_reference_case_test() {
  should.equal(
    spdx.required_identifiers([
      "MIT WITH LicenseRef-Custom",
      "MIT WITH LicenseRef-custom",
      "MIT WITH LicenseRef-Custom",
      "MIT WITH DocumentRef-Project",
      "MIT WITH DocumentRef-project",
      "MIT WITH DocumentRef-Project",
    ]),
    Ok([
      spdx.LicenseRequirement("MIT"),
      spdx.ExceptionRequirement("LicenseRef-Custom"),
      spdx.ExceptionRequirement("LicenseRef-custom"),
      spdx.ExceptionRequirement("DocumentRef-Project"),
      spdx.ExceptionRequirement("DocumentRef-project"),
    ]),
  )
}

pub fn detail_request_is_pinned_to_commit_test() {
  let request = spdx.detail_request(spdx.LicenseRequirement("Apache-2.0"))
  should.equal(request.host, "raw.githubusercontent.com")
  should.equal(
    request.path,
    "/spdx/license-list-data/"
      <> spdx.license_list_commit
      <> "/json/details/Apache-2.0.json",
  )
}

pub fn exception_detail_request_uses_exceptions_path_test() {
  let request = spdx.detail_request(spdx.ExceptionRequirement("LLVM-exception"))
  should.equal(
    request.path,
    "/spdx/license-list-data/"
      <> spdx.license_list_commit
      <> "/json/exceptions/LLVM-exception.json",
  )
}

pub fn index_requests_are_pinned_test() {
  should.equal(
    spdx.index_request(spdx.LicenceIndex).path,
    "/spdx/license-list-data/"
      <> spdx.license_list_commit
      <> "/json/licenses.json",
  )
  should.equal(
    spdx.index_request(spdx.ExceptionIndex).path,
    "/spdx/license-list-data/"
      <> spdx.license_list_commit
      <> "/json/exceptions.json",
  )
}

pub fn indexes_decode_and_canonicalize_ids_test() {
  let body =
    "{\"licenses\":[{\"licenseId\":\"Apache-2.0\"},{\"licenseId\":\"MIT\"}]}"
  let assert Ok(ids) = spdx.decode_index(spdx.LicenceIndex, body)
  should.equal(
    spdx.canonical_requirement(spdx.LicenseRequirement("mit"), ids),
    Ok(spdx.LicenseRequirement("MIT")),
  )
  should.equal(
    spdx.canonical_requirement(spdx.LicenseRequirement("unknown"), ids),
    Error(Nil),
  )
  should.equal(spdx.decode_cached_index(spdx.encode_index(ids)), Ok(ids))
}

pub fn decode_text_reads_license_text_test() {
  let body = "{\"licenseText\":\"Canonical Apache text\"}"
  should.equal(
    spdx.decode_text(spdx.LicenseRequirement("Apache-2.0"), body),
    Ok("Canonical Apache text"),
  )
}

pub fn decode_text_reads_exception_text_test() {
  let body = "{\"licenseExceptionText\":\"Canonical exception text\"}"
  should.equal(
    spdx.decode_text(spdx.ExceptionRequirement("LLVM-exception"), body),
    Ok("Canonical exception text"),
  )
}

pub fn decode_text_missing_field_is_error_test() {
  should.equal(
    spdx.decode_text(spdx.LicenseRequirement("Apache-2.0"), "{\"name\":\"x\"}"),
    Error(Nil),
  )
}

pub fn synthetic_path_labels_origin_test() {
  should.equal(
    spdx.synthetic_path(spdx.LicenseRequirement("Apache-2.0")),
    "SPDX-License-List/Apache-2.0.txt",
  )
  should.equal(
    spdx.synthetic_path(spdx.ExceptionRequirement("LLVM-exception")),
    "SPDX-License-List/exceptions/LLVM-exception.txt",
  )
}

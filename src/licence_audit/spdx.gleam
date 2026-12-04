//// Resolution of declared SPDX licence identifiers and expressions to their
//// canonical licence text.
////
//// The canonical text is fetched from a pinned, immutable revision of the SPDX
//// License List data repository so results are reproducible: the same
//// identifier always yields byte-identical text regardless of when the fetch
//// happens. Detail records are served as JSON from `raw.githubusercontent.com`
//// at the pinned commit; the `licenseText` (for licences) and
//// `licenseExceptionText` (for `WITH` exceptions) fields contain the text
//// verbatim.
////
//// A declared licence may be a bare identifier (`Apache-2.0`) or a compound
//// expression (`MIT OR Apache-2.0 WITH LLVM-exception`). Expressions are
//// reduced to the *set* of identifiers they reference: for an `OR` all
//// alternatives are included (we never try to pick a "best" one), and `AND`
//// obviously needs all operands. `LicenseRef-*`/`DocumentRef-*` custom
//// references have no canonical text and make an expression unresolvable.

import gleam/bool
import gleam/dynamic/decode
import gleam/http.{Get, Https}
import gleam/http/request.{type Request, Request}
import gleam/json
import gleam/list
import gleam/option.{None}
import gleam/result
import gleam/set
import gleam/string
import licence_audit/spdx_expression

/// Immutable commit in `spdx/license-list-data`, pinned to the v3.28.0
/// release. Pinning to a commit (not a tag) guarantees the fetched text can
/// never drift.
pub const license_list_commit = "c4a7237ec8f4654e867546f9f409749300f1bf4c"

/// An identifier referenced by a declared licence expression.
pub type Requirement {
  /// An SPDX licence identifier, e.g. `Apache-2.0` (any trailing `+` stripped).
  LicenseRequirement(id: String)
  /// An SPDX licence exception identifier appearing after `WITH`.
  ExceptionRequirement(id: String)
}

pub type IndexKind {
  LicenceIndex
  ExceptionIndex
}

/// Reduce a list of declared licence strings (each a bare identifier or an
/// expression) to the deduplicated set of SPDX identifiers whose canonical text
/// is required, preserving the first spelling and order. Standard identifiers
/// match case-insensitively; licences and exceptions remain distinct.
/// Returns `Error(Nil)` for invalid syntax or a
/// `LicenseRef-`/`DocumentRef-` custom licence with no canonical text.
pub fn required_identifiers(
  declared: List(String),
) -> Result(List(Requirement), Nil) {
  use nested <- result.try(list.try_map(declared, identifiers_of))
  let #(_, requirements) =
    list.fold(list.flatten(nested), #(set.new(), []), fn(acc, requirement) {
      let #(seen, requirements) = acc
      let key = #(
        index_kind(requirement),
        spdx_expression.matching_tokens(requirement_id(requirement)),
      )
      case set.contains(seen, key) {
        True -> acc
        False -> #(set.insert(seen, key), [requirement, ..requirements])
      }
    })
  Ok(list.reverse(requirements))
}

/// Reduce a single declared licence string to its required identifiers.
pub fn identifiers_of(expression: String) -> Result(List(Requirement), Nil) {
  use parsed <- result.try(
    spdx_expression.parse(expression) |> result.replace_error(Nil),
  )
  collect_identifiers(parsed, [])
}

fn collect_identifiers(
  expression: spdx_expression.Expression,
  acc: List(Requirement),
) -> Result(List(Requirement), Nil) {
  case expression {
    spdx_expression.Licence(id) -> collect_licence(id, acc)
    spdx_expression.With(licence, exception) ->
      collect_licence(licence, [ExceptionRequirement(exception), ..acc])
    spdx_expression.And(left, right) | spdx_expression.Or(left, right) -> {
      use acc <- result.try(collect_identifiers(right, acc))
      collect_identifiers(left, acc)
    }
  }
}

fn collect_licence(
  id: String,
  acc: List(Requirement),
) -> Result(List(Requirement), Nil) {
  use <- bool.guard(
    when: string.starts_with(id, "LicenseRef-")
      || string.starts_with(id, "DocumentRef-"),
    return: Error(Nil),
  )
  Ok([LicenseRequirement(drop_trailing_plus(id)), ..acc])
}

fn drop_trailing_plus(id: String) -> String {
  use <- bool.guard(when: !string.ends_with(id, "+"), return: id)
  string.drop_end(id, 1)
}

/// Synthetic archive path a resolved SPDX record is rendered under, clearly
/// labelling it as canonical text synthesized from the SPDX License List rather
/// than material shipped in the package source.
pub fn synthetic_path(requirement: Requirement) -> String {
  case requirement {
    LicenseRequirement(id) -> "SPDX-License-List/" <> id <> ".txt"
    ExceptionRequirement(id) -> "SPDX-License-List/exceptions/" <> id <> ".txt"
  }
}

/// Build the request that fetches the JSON detail record for a requirement from
/// the pinned SPDX License List revision.
pub fn detail_request(requirement: Requirement) -> Request(String) {
  let path = case requirement {
    LicenseRequirement(id) -> "json/details/" <> id <> ".json"
    ExceptionRequirement(id) -> "json/exceptions/" <> id <> ".json"
  }
  Request(
    method: Get,
    headers: [#("accept", "application/json")],
    body: "",
    scheme: Https,
    host: "raw.githubusercontent.com",
    port: None,
    path: "/spdx/license-list-data/" <> license_list_commit <> "/" <> path,
    query: None,
  )
}

/// Build the request for the pinned SPDX licence or exception index. The index
/// supplies canonical identifier casing before detail records are requested.
pub fn index_request(kind: IndexKind) -> Request(String) {
  let path = case kind {
    LicenceIndex -> "json/licenses.json"
    ExceptionIndex -> "json/exceptions.json"
  }
  Request(
    method: Get,
    headers: [#("accept", "application/json")],
    body: "",
    scheme: Https,
    host: "raw.githubusercontent.com",
    port: None,
    path: "/spdx/license-list-data/" <> license_list_commit <> "/" <> path,
    query: None,
  )
}

pub fn index_kind(requirement: Requirement) -> IndexKind {
  case requirement {
    LicenseRequirement(_) -> LicenceIndex
    ExceptionRequirement(_) -> ExceptionIndex
  }
}

pub fn index_slug(kind: IndexKind) -> String {
  case kind {
    LicenceIndex -> "licenses"
    ExceptionIndex -> "exceptions"
  }
}

/// Decode the canonical identifiers from a pinned SPDX index response.
pub fn decode_index(
  kind: IndexKind,
  body: String,
) -> Result(List(String), Nil) {
  let decoder = case kind {
    LicenceIndex ->
      decode.field(
        "licenses",
        decode.list(decode.field("licenseId", decode.string, decode.success)),
        decode.success,
      )
    ExceptionIndex ->
      decode.field(
        "exceptions",
        decode.list(decode.field(
          "licenseExceptionId",
          decode.string,
          decode.success,
        )),
        decode.success,
      )
  }
  json.parse(body, decoder)
  |> result.replace_error(Nil)
}

pub fn encode_index(ids: List(String)) -> String {
  json.to_string(json.array(ids, json.string))
}

pub fn decode_cached_index(encoded: String) -> Result(List(String), Nil) {
  json.parse(encoded, decode.list(decode.string))
  |> result.replace_error(Nil)
}

/// Normalize an identifier to the exact casing used by the pinned SPDX list.
/// SPDX identifiers are case-insensitive, while the raw GitHub paths are not.
pub fn canonical_requirement(
  requirement: Requirement,
  canonical_ids: List(String),
) -> Result(Requirement, Nil) {
  let requested = requirement_id(requirement)
  use canonical <- result.try(
    list.find(canonical_ids, fn(id) {
      string.lowercase(id) == string.lowercase(requested)
    }),
  )
  Ok(case requirement {
    LicenseRequirement(_) -> LicenseRequirement(canonical)
    ExceptionRequirement(_) -> ExceptionRequirement(canonical)
  })
}

fn requirement_id(requirement: Requirement) -> String {
  case requirement {
    LicenseRequirement(id) | ExceptionRequirement(id) -> id
  }
}

/// Extract the canonical text from a fetched detail-record body. Uses
/// `licenseText` for licences and `licenseExceptionText` for exceptions.
/// Returns `Error(Nil)` when the field is absent (e.g. an unknown identifier's
/// 404 body).
pub fn decode_text(
  requirement: Requirement,
  body: String,
) -> Result(String, Nil) {
  let field = case requirement {
    LicenseRequirement(_) -> "licenseText"
    ExceptionRequirement(_) -> "licenseExceptionText"
  }
  json.parse(body, decode.field(field, decode.string, decode.success))
  |> result.replace_error(Nil)
  |> result.try(fn(text) {
    case text {
      "" -> Error(Nil)
      _ -> Ok(text)
    }
  })
}

import gleam/dict
import gleam/dynamic/decode
import gleam/http.{Get, Https}
import gleam/http/request.{type Request, Request}
import gleam/http/response.{type Response}
import gleam/int
import gleam/json
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import gleam/uri
import licence_audit/hex_metadata
import licence_audit/httpc_adaptive

const request_timeout_ms = 5000

pub type PackageMetadata {
  PackageMetadata(
    licences: List(String),
    /// Short package summary from Hex `meta.description`, when present.
    description: Option(String),
    /// `meta.links` as `#(label, url)` pairs, sorted by label for
    /// deterministic output (e.g. `#("GitHub", "https://...")`).
    links: List(#(String, String)),
    /// Display name of who published the package, derived best-effort from
    /// Hex `owners` (preferred) or `meta.maintainers` (fallback). Multiple
    /// names are joined with `", "` in stable, alphabetical order. `None`
    /// when Hex exposes neither for the package (a common case).
    publisher: Option(String),
  )
}

/// Construct metadata that contains only licences, with no description, links, or
/// publisher. Used where only licence policy matters (the `check`/`update`
/// paths) and by tests that don't exercise SBOM enrichment.
pub fn licences_only(licences: List(String)) -> PackageMetadata {
  PackageMetadata(licences:, description: None, links: [], publisher: None)
}

pub type Error {
  InvalidJson(String)
  InvalidMetadata(String)
  NotFound
  RateLimited
  UnexpectedResponse(status: Int)
  NetworkFailure(reason: String)
}

/// Publication of a name/version, not verification of local source contents.
pub type Publication {
  Published
  Unpublished
}

pub fn fetch_publication_from_hex(
  name: String,
  version: String,
) -> Result(Publication, Error) {
  fetch_publication(name, version, send)
}

/// Only a release-endpoint 404 proves absence. Validate successful responses
/// against the requested identity; never use archive hashes as local evidence.
pub fn fetch_publication(
  name: String,
  version: String,
  client: fn(Request(String)) -> Result(Response(String), Error),
) -> Result(Publication, Error) {
  let req =
    package_request(uri.percent_encode(name))
    |> request.set_path(
      "/api/packages/"
      <> uri.percent_encode(name)
      <> "/releases/"
      <> uri.percent_encode(version),
    )
  use response <- result.try(client(req))
  case response.status {
    404 -> Ok(Unpublished)
    429 -> Error(RateLimited)
    200 -> {
      let decoder = {
        use release_version <- decode.field("version", decode.string)
        use package_url <- decode.field("package_url", decode.string)
        decode.success(#(release_version, package_url))
      }
      case json.parse(response.body, decoder) {
        Ok(#(release_version, package_url))
          if release_version == version
          && package_url == "https://hex.pm/api/packages/" <> name
        -> Ok(Published)
        Ok(_) | Error(json.UnableToDecode(_)) ->
          Error(InvalidMetadata(
            "release identity does not match " <> name <> "@" <> version,
          ))
        Error(_) -> Error(InvalidJson("Invalid Hex release JSON"))
      }
    }
    status -> Error(UnexpectedResponse(status))
  }
}

/// Decode the immutable `metadata.config` stored in a Hex package tarball.
/// Accept byte strings, quoted `/utf8` strings, decimal byte segments, and
/// mixtures of these binary segments. Reject unsupported literals or malformed
/// fields instead of omitting metadata. Input is limited to 1 MiB and 64 nested
/// containers; atoms are never interned.
pub fn package_metadata_from_archive(
  input: BitArray,
) -> Result(PackageMetadata, Nil) {
  use #(licences, description, links) <- result.try(hex_metadata.decode(input))
  Ok(PackageMetadata(
    licences:,
    description:,
    links: sorted_links(links),
    publisher: None,
  ))
}

/// Short, human-readable description of a fetch error, for surfacing in
/// progress warnings (e.g. when a fetch fails and the cache falls back to a
/// stale entry).
pub fn describe_error(error: Error) -> String {
  case error {
    InvalidJson(message) -> "invalid JSON from Hex: " <> message
    InvalidMetadata(message) -> "invalid Hex metadata: " <> message
    NotFound -> "package not found on Hex"
    RateLimited -> "Hex.pm rate limit exceeded"
    UnexpectedResponse(status) ->
      "Hex.pm returned HTTP " <> int.to_string(status)
    NetworkFailure(reason) -> "Hex.pm request failed: " <> reason
  }
}

pub fn decode_package(input: String) -> Result(PackageMetadata, Error) {
  case json.parse(input, using: package_decoder()) {
    Ok(metadata) -> Ok(metadata)
    Error(json.UnableToDecode(_)) ->
      Error(InvalidMetadata("Invalid Hex package metadata"))
    Error(_) -> Error(InvalidJson("Invalid JSON"))
  }
}

pub fn fetch_package_metadata(
  name: String,
  client: fn(Request(String)) -> Result(Response(String), Error),
) -> Result(PackageMetadata, Error) {
  let request = package_request(name)

  case client(request) {
    Error(error) -> Error(error)
    Ok(response) -> decode_response(response)
  }
}

pub fn fetch_package_metadata_from_hex(
  name: String,
) -> Result(PackageMetadata, Error) {
  fetch_package_metadata(name, send)
}

/// Default HTTP client with one retry, verified TLS and a shared host cutoff.
fn send(req: Request(String)) -> Result(Response(String), Error) {
  let req = request.set_header(req, "user-agent", "licence_audit")
  case httpc_adaptive.dispatch_retry(req, request_timeout_ms, retries: 1) {
    Ok(response) -> Ok(response)
    Error(error) -> Error(from_http_error(req, error))
  }
}

pub fn from_http_error(
  req: Request(String),
  error: httpc_adaptive.Error,
) -> Error {
  NetworkFailure(
    "GET "
    <> uri.to_string(request.to_uri(req))
    <> ": "
    <> httpc_adaptive.describe_error(error, request_timeout_ms),
  )
}

fn package_request(name: String) -> Request(String) {
  Request(
    method: Get,
    headers: [],
    body: "",
    scheme: Https,
    host: "hex.pm",
    port: None,
    path: "/api/packages/" <> name,
    query: None,
  )
}

fn decode_response(
  response: Response(String),
) -> Result(PackageMetadata, Error) {
  case response.status {
    404 -> Error(NotFound)
    429 -> Error(RateLimited)
    status if status >= 200 && status < 300 -> decode_package(response.body)
    status -> Error(UnexpectedResponse(status: status))
  }
}

fn package_decoder() -> decode.Decoder(PackageMetadata) {
  use metadata <- decode.optional_field(
    "meta",
    licences_only([]),
    package_metadata_decoder(),
  )
  use owners <- decode.optional_field(
    "owners",
    [],
    decode.list(owner_decoder()),
  )

  // Hex `owners` (top-level) is the authoritative list of people allowed to
  // publish the package; prefer it over `meta.maintainers` (which is often
  // empty or out of date). Fall back to maintainers when owners is absent so
  // we still surface something when Hex hides owners (e.g. for organisations).
  let publisher = case owners {
    [] -> metadata.publisher
    _ -> publisher_from_names(owners)
  }

  decode.success(PackageMetadata(..metadata, publisher: publisher))
}

fn owner_decoder() -> decode.Decoder(String) {
  use username <- decode.field("username", decode.string)
  decode.success(username)
}

/// Join a list of publisher display names into a stable, comma-separated
/// string, dropping blanks and sorting alphabetically so the rendered SBOM
/// is order-independent.
fn publisher_from_names(names: List(String)) -> Option(String) {
  let cleaned =
    names
    |> list.map(string.trim)
    |> list.filter(fn(name) { name != "" })
    |> list.sort(string.compare)
  case cleaned {
    [] -> None
    _ -> Some(string.join(cleaned, ", "))
  }
}

fn package_metadata_decoder() -> decode.Decoder(PackageMetadata) {
  use upstream_licences <- decode.optional_field(
    "licenses",
    [],
    decode.map(
      decode.optional(decode.list(of: decode.string)),
      option.unwrap(_, []),
    ),
  )
  use licences <- decode.optional_field(
    "licences",
    [],
    decode.map(
      decode.optional(decode.list(of: decode.string)),
      option.unwrap(_, []),
    ),
  )
  use description <- decode.optional_field(
    "description",
    None,
    decode.optional(decode.string),
  )
  use links <- decode.optional_field(
    "links",
    dict.new(),
    decode.map(
      decode.optional(decode.dict(decode.string, decode.string)),
      option.unwrap(_, dict.new()),
    ),
  )
  use maintainers <- decode.optional_field(
    "maintainers",
    [],
    decode.map(
      decode.optional(decode.list(decode.string)),
      option.unwrap(_, []),
    ),
  )

  let licences = case upstream_licences {
    [] -> licences
    _ -> upstream_licences
  }

  decode.success(PackageMetadata(
    licences:,
    description:,
    links: sorted_links(dict.to_list(links)),
    publisher: publisher_from_names(maintainers),
  ))
}

fn sorted_links(links: List(#(String, String))) -> List(#(String, String)) {
  links
  |> list.sort(fn(a, b) { string.compare(a.0, b.0) })
}

/// Serialise metadata for the on-disk cache as a compact JSON object. The
/// cache format is independent of the Hex API shape so it can evolve without
/// reparsing upstream responses; bump the cache filename when it changes.
pub fn encode_cache_entry(metadata: PackageMetadata) -> String {
  let base = [
    #("licences", json.array(metadata.licences, json.string)),
    #(
      "links",
      json.array(metadata.links, fn(pair) {
        json.object([
          #("name", json.string(pair.0)),
          #("url", json.string(pair.1)),
        ])
      }),
    ),
  ]
  let with_description = case metadata.description {
    Some(description) -> [#("description", json.string(description)), ..base]
    None -> base
  }
  let fields = case metadata.publisher {
    Some(publisher) -> [
      #("publisher", json.string(publisher)),
      ..with_description
    ]
    None -> with_description
  }
  json.to_string(json.object(fields))
}

/// Parse a cache entry written by `encode_cache_entry`. Returns `Error(Nil)`
/// on any malformed entry so the caller can treat it as a cache miss.
pub fn decode_cache_entry(encoded: String) -> Result(PackageMetadata, Nil) {
  json.parse(encoded, cache_entry_decoder())
  |> result.replace_error(Nil)
}

fn cache_entry_decoder() -> decode.Decoder(PackageMetadata) {
  use licences <- decode.field("licences", decode.list(decode.string))
  use description <- decode.optional_field(
    "description",
    None,
    decode.map(decode.string, Some),
  )
  use links <- decode.field("links", decode.list(link_decoder()))
  use publisher <- decode.optional_field(
    "publisher",
    None,
    decode.map(decode.string, Some),
  )
  decode.success(PackageMetadata(licences:, description:, links:, publisher:))
}

fn link_decoder() -> decode.Decoder(#(String, String)) {
  use name <- decode.field("name", decode.string)
  use url <- decode.field("url", decode.string)
  decode.success(#(name, url))
}

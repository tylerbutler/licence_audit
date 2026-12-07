import gleam/bit_array
import gleam/http.{Get}
import gleam/http/request
import gleam/http/response.{Response}
import gleam/list
import gleam/option.{None, Some}
import gleam/string
import gleam/time/duration
import gleam/time/timestamp
import gleam/uri
import gleeunit/should
import licence_audit/env
import licence_audit/hex
import licence_audit/httpc_adaptive
import simplifile

const british_licences_json =
  "{\"name\":\"example\",\"meta\":{\"licences\":[\"BSD-3-Clause\"]}}"

const missing_licences_json =
  "{\"name\":\"example\",\"meta\":{\"description\":\"Example package\"}}"

const invalid_metadata_json =
  "{\"name\":\"example\",\"meta\":{\"licences\":\"MIT\"}}"

fn package_fixture() -> String {
  let assert Ok(contents) =
    simplifile.read(from: "test/fixtures/hex_package.json")
  contents
}

pub fn decode_package_response_with_upstream_licences_test() {
  let assert Ok(metadata) = hex.decode_package(package_fixture())

  should.equal(
    metadata,
    hex.PackageMetadata(
      licences: ["Apache-2.0", "MIT"],
      description: Some("Example package"),
      links: [#("HexDocs", "https://hexdocs.pm/example/")],
      publisher: Some("alice, bob"),
    ),
  )
}

pub fn decode_package_response_falls_back_to_maintainers_test() {
  let json =
    "{\"meta\":{\"licences\":[\"MIT\"],\"maintainers\":[\"Carol\",\"Dan\"]}}"
  let assert Ok(metadata) = hex.decode_package(json)

  should.equal(metadata.publisher, Some("Carol, Dan"))
}

pub fn decode_package_response_publisher_none_when_unavailable_test() {
  let json = "{\"meta\":{\"licences\":[\"MIT\"]}}"
  let assert Ok(metadata) = hex.decode_package(json)

  should.equal(metadata.publisher, None)
}

pub fn decode_package_nullable_metadata_matches_missing_fields_test() -> Nil {
  use field <- list.each([
    "licenses", "licences", "description", "links", "maintainers",
  ])
  should.equal(
    hex.decode_package("{\"meta\":{\"" <> field <> "\":null}}"),
    hex.decode_package("{\"meta\":{}}"),
  )
}

pub fn decode_package_null_metadata_preserves_licence_and_publisher_fallbacks_test() -> Nil {
  should.equal(
    hex.decode_package(
      "{\"meta\":{\"licenses\":null,\"licences\":[\"MIT\"],\"description\":null,\"links\":null,\"maintainers\":null},\"owners\":[{\"username\":\"alice\"}]}",
    ),
    Ok(hex.PackageMetadata(
      licences: ["MIT"],
      description: None,
      links: [],
      publisher: Some("alice"),
    )),
  )
}

pub fn decode_package_rejects_malformed_nonnull_metadata_test() -> Nil {
  use fields <- list.each([
    "\"licenses\":\"MIT\"",
    "\"licences\":[null]",
    "\"description\":42",
    "\"links\":{\"Repository\":null}",
    "\"maintainers\":[42]",
  ])
  let assert Error(hex.InvalidMetadata(_)) =
    hex.decode_package("{\"meta\":{" <> fields <> "}}")
  Nil
}

pub fn decode_package_keeps_required_owner_usernames_strict_test() -> Nil {
  use owner <- list.each(["{}", "{\"username\":null}", "{\"username\":42}"])
  let assert Error(hex.InvalidMetadata(_)) =
    hex.decode_package("{\"owners\":[" <> owner <> "]}")
  Nil
}

pub fn decode_archive_metadata_uses_immutable_fields_test() {
  let assert Ok(contents) =
    simplifile.read_bits("test/fixtures/sbom_metadata/hex/metadata.config")
  let assert Ok(metadata) = hex.package_metadata_from_archive(contents)

  should.equal(metadata.licences, ["Apache-2.0"])
  should.equal(
    metadata.description,
    Some("Metadata from the locked Hex archive 中文"),
  )
  should.equal(metadata.links, [
    #("Documentation", "https://hexdocs.pm/hex_dep"),
    #("Repository", "https://github.com/example/hex_dep"),
  ])
  should.equal(metadata.publisher, None)
}

pub fn decode_archive_metadata_rejects_invalid_terms_test() {
  list.each([<<"not erlang terms":utf8>>, <<1:size(1)>>], fn(input) {
    should.equal(hex.package_metadata_from_archive(input), Error(Nil))
  })
}

pub fn decode_archive_metadata_sorts_links_by_label_test() {
  let input =
    "{<<\"licenses\">>, [<<\"MIT\">>]}.\n"
    <> "{<<\"links\">>, ["
    <> "{<<\"Website\">>, <<\"https://example.com\">>},"
    <> "{<<\"Repository\">>, <<\"https://github.com/example/package\">>}"
    <> "]}.\n"
  let assert Ok(metadata) =
    hex.package_metadata_from_archive(bit_array.from_string(input))

  should.equal(metadata.links, [
    #("Repository", "https://github.com/example/package"),
    #("Website", "https://example.com"),
  ])
}

pub fn decode_archive_metadata_converts_latin1_strings_test() {
  let input = <<
    "{<<\"description\">>, <<\"Caf\\351\">>}.\n{<<\"licenses\">>, []}.\n":utf8,
  >>
  let assert Ok(metadata) = hex.package_metadata_from_archive(input)
  let assert Some(description) = metadata.description

  should.equal(bit_array.from_string(description), <<67, 97, 102, 195, 169>>)
}

pub fn decode_archive_metadata_preserves_binary_literals_test() {
  list.each(
    [
      #("<<\"\\x{4E2D}\\x{6587}\"/utf8>>", "中文"),
      #("<<\"中文\"/utf8>>", "中文"),
      #("<<228,184,173,230,150,135>>", "中文"),
      #("<<\"M\",73,\"T\">>", "MIT"),
      #("<<67,97,102,233>>", "Café"),
      #("<<\"Caf\\351\"/utf8>>", "Café"),
      #("<<\"\\x4D\\111\\^T\">>", "MI\u{14}"),
      #(
        "<<\"\\b\\d\\e\\f\\n\\r\\s\\t\\v\">>",
        "\u{8}\u{7F}\u{1B}\u{C}\n\r \t\u{B}",
      ),
      #("<<\"\\^@\\^a\\^Z\\^?\">>", "\u{0}\u{1}\u{1A}\u{7F}"),
      #("<<\"\\a\\8\\\\\">>", "a8\\"),
      #("<<195,169,233>>", "Ã©é"),
      #("<<>>", ""),
      #("<<\"a]}.b,\\\"c\">>", "a]}.b,\"c"),
    ],
    fn(test_case) {
      let #(literal, expected) = test_case
      let input =
        "{<<\"licenses\">>, ["
        <> literal
        <> "]}.\n"
        <> "{<<\"description\">>, "
        <> literal
        <> "}.\n"
        <> "{<<\"links\">>, [{"
        <> literal
        <> ", "
        <> literal
        <> "}]}.\n"
      let assert Ok(metadata) =
        hex.package_metadata_from_archive(bit_array.from_string(input))
      should.equal(metadata.licences, [expected])
      should.equal(metadata.description, Some(expected))
      should.equal(metadata.links, [#(expected, expected)])
    },
  )
}

pub fn decode_archive_metadata_rejects_unsupported_binary_forms_test() {
  list.each(
    [
      "<<256>>",
      "<<1:16>>",
      "<<65/integer>>",
      "<<65/utf8>>",
      "<<\"MIT\"/utf16>>",
      "<<\"\\x{4E2D}\">>",
      "<<\"\\x{D800}\"/utf8>>",
      "<<\"\\x{FFFE}\"/utf8>>",
      "<<\"\\x{FFFF}\"/utf8>>",
      "<<\"\\x{110000}\"/utf8>>",
      "<<\"\\x{}\"/utf8>>",
      "<<\"\\x4\"/utf8>>",
      "<<\"\\xGG\"/utf8>>",
      "<<\"\\^1\">>",
      "<<\"\\^`\">>",
      "<<\"\\400\">>",
      "<<\"MIT\",>>",
      "<<16#4D,16#49,16#54>>",
      "<<unknown_atom>>",
      "not_a_binary",
    ],
    fn(literal) {
      list.each(["licenses", "description", "links"], fn(field) {
        let value = case field {
          "licenses" -> "[" <> literal <> "]"
          "links" -> "[{<<\"Repository\">>, " <> literal <> "}]"
          _ -> literal
        }
        let input = case field {
          "licenses" -> ""
          _ -> "{<<\"licenses\">>, [<<\"MIT\">>]}.\n"
        }
        should.equal(
          hex.package_metadata_from_archive(bit_array.from_string(
            input <> "{<<\"" <> field <> "\">>, " <> value <> "}.\n",
          )),
          Error(Nil),
        )
      })
    },
  )
}

pub fn decode_archive_metadata_validates_unused_terms_and_comments_test() {
  let input =
    "% before fields
{<<\"licenses\">>, [% before licence
<<\"MIT\">>]}.
{<<\"description\">>, <<\"not % a comment\">>}.
{<<\"unused\">>, [an_atom@host, 123, {[], \"\\777\"}]}.
% final comment without a newline"
  should.equal(
    hex.package_metadata_from_archive(bit_array.from_string(input)),
    Ok(hex.PackageMetadata(
      licences: ["MIT"],
      description: Some("not % a comment"),
      links: [],
      publisher: None,
    )),
  )
  list.each(["[1,]", "\"\\x{D800}\"", "-1", "1.5", "'quoted_atom'"], fn(value) {
    should.equal(
      hex.package_metadata_from_archive(bit_array.from_string(
        "{<<\"licenses\">>, []}.{<<\"unused\">>, " <> value <> "}.",
      )),
      Error(Nil),
    )
  })
}

pub fn decode_archive_metadata_enforces_resource_limits_test() {
  let fields = "{<<\"licenses\">>, []}.\n"
  should.equal(
    hex.package_metadata_from_archive(bit_array.from_string(
      fields <> string.repeat(" ", 1_048_576 - string.byte_size(fields)),
    )),
    Ok(hex.licences_only([])),
  )
  should.equal(
    hex.package_metadata_from_archive(bit_array.from_string(
      fields
      <> "{<<\"nested\">>, "
      <> string.repeat("[", 64)
      <> string.repeat("]", 64)
      <> "}.\n",
    )),
    Ok(hex.licences_only([])),
  )
  list.each(
    [
      fields <> string.repeat(" ", 1_048_577 - string.byte_size(fields)),
      "{<<\"licenses\">>, []}.\n{<<\"nested\">>, "
        <> string.repeat("[", 65)
        <> string.repeat("]", 65)
        <> "}.\n",
    ],
    fn(input) {
      should.equal(
        hex.package_metadata_from_archive(bit_array.from_string(input)),
        Error(Nil),
      )
    },
  )
}

pub fn decode_archive_metadata_does_not_extract_partial_fields_test() {
  list.each(
    [
      "{<<\"licenses\">>, [<<\"MIT\">>, unsupported]}.\n",
      "{<<\"licenses\">>, [<<\"MIT\">>,]}.\n",
      "{<<\"licenses\">>, []}.\n{<<\"description\">>, <<\"ok\">>, extra}.\n",
      "{<<\"licenses\">>, []}.\n{<<\"links\">>, [{<<\"ok\">>, <<\"url\">>}, unsupported]}.\n",
      "{<<\"licenses\">>, []}.\n{<<\"licenses\">>, [<<\"MIT\">>]}.\n",
      "{<<\"licenses\">>, []}. trailing",
      "{<<\"licenses\">>, []}",
      "{<<\"licenses\">>, []}.{<<\"links\">>, [{<<\"url\">>}]}.\n",
      "{<<\"licenses\">>, []}.{<<\"description\">>, \"not a binary\"}.\n",
      "{<<\"licenses\">>, []}.{<<\"links\">>, {}}.\n",
      "{<<\"licenses\">>, []}.{\"not a binary key\", []}.\n",
    ],
    fn(input) {
      should.equal(
        hex.package_metadata_from_archive(bit_array.from_string(input)),
        Error(Nil),
      )
    },
  )
}

pub fn cache_entry_round_trips_full_metadata_test() {
  let metadata =
    hex.PackageMetadata(
      licences: ["MIT", "Apache-2.0"],
      description: Some("A package"),
      links: [#("GitHub", "https://github.com/x/y")],
      publisher: Some("alice, bob"),
    )

  let assert Ok(decoded) =
    hex.decode_cache_entry(hex.encode_cache_entry(metadata))

  should.equal(decoded, metadata)
}

pub fn cache_entry_round_trips_licences_only_test() {
  let metadata = hex.licences_only(["MIT"])

  let assert Ok(decoded) =
    hex.decode_cache_entry(hex.encode_cache_entry(metadata))

  should.equal(decoded, metadata)
}

pub fn decode_cache_entry_rejects_garbage_test() {
  should.equal(hex.decode_cache_entry("not json"), Error(Nil))
}

pub fn decode_package_response_with_licences_test() {
  let assert Ok(metadata) = hex.decode_package(british_licences_json)

  should.equal(metadata.licences, ["BSD-3-Clause"])
}

pub fn decode_package_response_missing_licences_as_empty_list_test() {
  let assert Ok(metadata) = hex.decode_package(missing_licences_json)

  should.equal(metadata.licences, [])
}

pub fn decode_package_response_invalid_json_returns_typed_error_test() {
  let assert Error(error) = hex.decode_package("{")

  case error {
    hex.InvalidJson(_) -> Nil
    _ -> panic as "expected InvalidJson"
  }
}

pub fn decode_package_response_invalid_metadata_returns_typed_error_test() {
  let assert Error(error) = hex.decode_package(invalid_metadata_json)

  case error {
    hex.InvalidMetadata(_) -> Nil
    _ -> panic as "expected InvalidMetadata"
  }
}

pub fn injected_http_success_fetches_hex_package_url_and_decodes_metadata_test() {
  let client = fn(req: request.Request(String)) {
    should.equal(req.method, Get)
    should.equal(
      req |> request.to_uri |> uri.to_string,
      "https://hex.pm/api/packages/example",
    )
    Ok(Response(status: 200, headers: [], body: package_fixture()))
  }

  let assert Ok(metadata) = hex.fetch_package_metadata("example", client)

  should.equal(metadata.licences, ["Apache-2.0", "MIT"])
}

pub fn package_requests_encode_literal_names_once_test() -> Nil {
  use #(name, encoded) <- list.each([
    #("gleam_stdlib", "gleam_stdlib"),
    #("pkg/with space?#%", "pkg%2Fwith%20space%3F%23%25"),
    #("pkg%2Fname", "pkg%252Fname"),
    #("caf\u{E9}", "caf%C3%A9"),
  ])
  should.equal(
    hex.fetch_package_metadata(name, fn(req) {
      should.equal(req.path, "/api/packages/" <> encoded)
      should.equal(
        req |> request.to_uri |> uri.to_string,
        "https://hex.pm/api/packages/" <> encoded,
      )
      Ok(Response(404, [], ""))
    }),
    Error(hex.NotFound),
  )
  should.equal(
    hex.fetch_publication(name, "1.2.3+build/1?#%", fn(req) {
      should.equal(
        req |> request.to_uri |> uri.to_string,
        "https://hex.pm/api/packages/"
          <> encoded
          <> "/releases/1.2.3+build%2F1%3F%23%25",
      )
      Ok(Response(404, [], ""))
    }),
    Ok(hex.Unpublished),
  )
}

pub fn http_404_maps_to_not_found_test() {
  let client = fn(_req) { Ok(Response(status: 404, headers: [], body: "")) }

  let assert Error(error) = hex.fetch_package_metadata("missing", client)

  should.equal(error, hex.NotFound)
}

pub fn http_429_maps_to_rate_limited_test() {
  let client = fn(_req) { Ok(Response(status: 429, headers: [], body: "")) }

  let assert Error(error) = hex.fetch_package_metadata("example", client)

  should.equal(error, hex.RateLimited)
}

pub fn unexpected_http_status_preserves_status_test() {
  let client = fn(_req) { Ok(Response(status: 500, headers: [], body: "oops")) }

  let assert Error(error) = hex.fetch_package_metadata("example", client)

  should.equal(error, hex.UnexpectedResponse(status: 500))
}

pub fn injected_network_failure_maps_to_network_failure_test() {
  let client = fn(_req) { Error(hex.NetworkFailure("connection refused")) }

  let assert Error(error) = hex.fetch_package_metadata("example", client)

  should.equal(error, hex.NetworkFailure("connection refused"))
}

pub fn publication_lookup_checks_the_requested_release_identity_test() {
  let client = fn(req: request.Request(String)) {
    should.equal(req.method, Get)
    should.equal(
      req |> request.to_uri |> uri.to_string,
      "https://hex.pm/api/packages/example/releases/1.2.3",
    )
    Ok(Response(
      status: 200,
      headers: [],
      body: "{\"version\":\"1.2.3\",\"package_url\":\"https://hex.pm/api/packages/example\",\"checksum\":\"not-local-evidence\"}",
    ))
  }
  should.equal(
    hex.fetch_publication("example", "1.2.3", client),
    Ok(hex.Published),
  )
  list.each(
    [
      "{\"version\":\"9.9.9\",\"package_url\":\"https://hex.pm/api/packages/example\"}",
      "{\"version\":\"1.2.3\",\"package_url\":\"https://hex.pm/api/packages/other\"}",
      "{\"version\":\"1.2.3\"}",
      "{}",
      "not json",
    ],
    fn(body) {
      let assert Error(_) =
        hex.fetch_publication("example", "1.2.3", fn(_) {
          Ok(Response(200, [], body))
        })
    },
  )
}

pub fn publication_lookup_only_treats_a_release_404_as_unpublished_test() {
  list.each(
    [
      #(404, Ok(hex.Unpublished)),
      #(429, Error(hex.RateLimited)),
      #(500, Error(hex.UnexpectedResponse(500))),
      #(302, Error(hex.UnexpectedResponse(302))),
      #(204, Error(hex.UnexpectedResponse(204))),
    ],
    fn(example) {
      should.equal(
        hex.fetch_publication("example", "1.2.3", fn(_) {
          Ok(Response(example.0, [], ""))
        }),
        example.1,
      )
    },
  )
  should.equal(
    hex.fetch_publication("example", "1.2.3", fn(_) {
      Error(hex.NetworkFailure("TLS verification failed"))
    }),
    Error(hex.NetworkFailure("TLS verification failed")),
  )
}

pub fn http_failures_include_request_and_connection_details_test() {
  let assert Ok(req) = request.to("https://hex.pm/api/packages/example")
  list.each(
    [
      #(
        httpc_adaptive.ResponseTimeout,
        "HTTP request timed out after 5000 ms (HTTP client did not report which stage timed out)",
      ),
      #(httpc_adaptive.InvalidUtf8Response, "response body was not valid UTF-8"),
      #(httpc_adaptive.NoIpv6Address, "IPv6 DNS lookup found no address"),
      #(
        httpc_adaptive.RequestFailed("socket_closed_remotely"),
        "HTTP request failed: socket_closed_remotely",
      ),
      #(
        httpc_adaptive.FailedToConnect("IPv4: DNS lookup failed (nxdomain)"),
        "connection setup failed: IPv4: DNS lookup failed (nxdomain)",
      ),
      #(
        httpc_adaptive.FailedToConnect(
          "IPv4: TCP connection refused (econnrefused)",
        ),
        "connection setup failed: IPv4: TCP connection refused (econnrefused)",
      ),
      #(
        httpc_adaptive.FailedToConnect(
          "IPv4: connection setup timed out (timeout; HTTP client did not report the DNS/TCP/TLS stage)",
        ),
        "connection setup failed: IPv4: connection setup timed out (timeout; HTTP client did not report the DNS/TCP/TLS stage)",
      ),
      #(
        httpc_adaptive.FailedToConnect(
          "IPv4: TLS handshake failed: unknown_ca (certificate not trusted)",
        ),
        "connection setup failed: IPv4: TLS handshake failed: unknown_ca (certificate not trusted)",
      ),
    ],
    fn(test_case) {
      let #(error, detail) = test_case
      should.equal(
        hex.from_http_error(req, error),
        hex.NetworkFailure(
          "GET https://hex.pm/api/packages/example: " <> detail,
        ),
      )
    },
  )
}

pub fn hex_metadata_fetch_returns_without_ipv6_fallback_delay_test() {
  case env.get("LICENCE_AUDIT_NET_TESTS") {
    Ok(value) if value != "" -> {
      let started = timestamp.system_time()

      list.each(["collie", "gleam_stdlib"], fn(name) {
        let assert Ok(metadata) = hex.fetch_package_metadata_from_hex(name)
        assert metadata.licences != []
      })
      assert timestamp.difference(started, timestamp.system_time())
        |> duration.to_milliseconds
        < 5000
    }
    _ -> Nil
  }
}

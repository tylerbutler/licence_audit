import gleam/http.{Post}
import gleam/http/request
import gleam/http/response.{Response}
import gleam/int
import gleam/json
import gleam/list
import gleam/result
import gleam/string
import gleam/uri
import gleeunit/should
import licence_audit/error
import licence_audit/httpc_adaptive
import licence_audit/network_retry_test
import licence_audit/osv
import simplifile

fn read_fixture(name: String) -> String {
  let assert Ok(contents) = simplifile.read(from: "test/fixtures/" <> name)
  contents
}

pub fn advisory_requests_encode_literal_ids_once_test() -> Nil {
  use #(id, encoded) <- list.each([
    #("GHSA-aaaa-bbbb-cccc", "GHSA-aaaa-bbbb-cccc"),
    #("OSV/with space?#%", "OSV%2Fwith%20space%3F%23%25"),
    #("OSV%2Fid", "OSV%252Fid"),
    #("OSV-\u{E9}", "OSV-%C3%A9"),
  ])
  let req = osv.vuln_request(id)
  should.equal(req.path, "/v1/vulns/" <> encoded)
  should.equal(
    req |> request.to_uri |> uri.to_string,
    "https://api.osv.dev/v1/vulns/" <> encoded,
  )
}

fn sent_purls(req: request.Request(String)) -> List(String) {
  let decoder = {
    use queries <- decode.field(
      "queries",
      decode.list({
        use package <- decode.field("package", {
          use purl <- decode.field("purl", decode.string)
          decode.success(purl)
        })
        decode.success(package)
      }),
    )
    decode.success(queries)
  }
  let assert Ok(purls) = json.parse(req.body, decoder)
  purls
}

fn chunk_purls(count: Int) -> List(String) {
  list.repeat(Nil, count)
  |> list.index_map(fn(_, index) {
    "pkg:hex/package" <> int.to_string(index + 1) <> "@1.0.0"
  })
}

pub fn initial_batches_are_at_most_1000_and_keep_order_and_duplicates_test() {
  use count <- list.each([999, 1000, 1001])
  let purls =
    list.append(list.take(chunk_purls(count), count - 1), [
      "pkg:hex/package1@1.0.0",
    ])
  network_retry_test.with_script([], fn() {
    let result =
      osv.query_batch(purls, fn(req) {
        network_retry_test.record_request(req)
        let sent = sent_purls(req)
        assert list.length(sent) <= 1000
        Ok(Response(
          200,
          [],
          json.to_string(
            json.object([
              #(
                "results",
                json.array(sent, fn(purl) {
                  json.object([
                    #(
                      "vulns",
                      json.array([purl], fn(id) {
                        json.object([#("id", json.string(id))])
                      }),
                    ),
                  ])
                }),
              ),
            ]),
          ),
        ))
      })
    should.equal(
      result,
      Ok(list.map(purls, fn(purl) { osv.BatchEntry(purl, [purl]) })),
    )
    should.equal(
      network_retry_test.requests()
        |> list.map(fn(req) { list.length(sent_purls(req)) }),
      case count {
        1001 -> [1000, 1]
        _ -> [count]
      },
    )
  })
}

pub fn pagination_after_later_chunk_error_never_returns_partial_results_test() {
  network_retry_test.with_script([], fn() {
    let result =
      osv.query_batch(chunk_purls(1001), fn(req) {
        network_retry_test.record_request(req)
        let sent = sent_purls(req)
        case string.contains(req.body, "page_token") {
          True -> Ok(Response(503, [], "unavailable"))
          False ->
            Ok(Response(
              200,
              [],
              json.to_string(
                json.object([
                  #(
                    "results",
                    json.array(sent, fn(purl) {
                      case purl {
                        "pkg:hex/package1001@1.0.0" ->
                          json.object([
                            #("next_page_token", json.string("late")),
                          ])
                        _ -> json.object([])
                      }
                    }),
                  ),
                ]),
              ),
            ))
        }
      })
    should.equal(result, Error(osv.UnexpectedResponse(503)))
    should.equal(
      network_retry_test.requests()
        |> list.map(fn(req) { list.length(sent_purls(req)) }),
      [1000, 1, 1],
    )
  })
}

pub fn later_chunk_cardinality_mismatch_is_an_error_test() {
  network_retry_test.with_script([], fn() {
    let result =
      osv.query_batch(chunk_purls(1001), fn(req) {
        network_retry_test.record_request(req)
        let sent = sent_purls(req)
        let results = case list.length(sent) {
          1 -> []
          _ -> list.map(sent, fn(_) { json.object([]) })
        }
        Ok(Response(
          200,
          [],
          json.to_string(
            json.object([
              #("results", json.preprocessed_array(results)),
            ]),
          ),
        ))
      })
    let assert Error(osv.InvalidResponse(message)) = result
    assert string.contains(message, "length (0)")
    should.equal(list.length(network_retry_test.requests()), 2)
  })
}

pub fn encode_batch_body_emits_querybatch_shape_test() {
  let body = osv.encode_batch_body(["pkg:hex/foo@1.0.0", "pkg:hex/bar@2.0.0"])

  // We don't pin the exact whitespace, just the structural pieces.
  assert string.contains(body, "queries")
  assert string.contains(body, "pkg:hex/foo@1.0.0")
  assert string.contains(body, "pkg:hex/bar@2.0.0")
  assert string.contains(body, "purl")
}

pub fn git_commit_queries_preserve_mixed_batch_order_and_pagination_test() {
  let commit = "6879efc2c1596d11a6a6ad296f80063b558d5e0f"
  let github = "pkg:github/harfbuzz/harfbuzz@" <> commit
  let client = fn(req: request.Request(String)) {
    let body = case string.contains(req.body, "page_token") {
      False -> {
        should.equal(
          req.body,
          "{\"queries\":[{\"package\":{\"purl\":\"pkg:hex/first@1.0.0\"}},"
            <> "{\"commit\":\""
            <> commit
            <> "\"},{\"package\":{\"purl\":\"pkg:hex/last@2.0.0\"}}]}",
        )
        "{\"results\":[{},{\"vulns\":[{\"id\":\"OSV-1\"}],\"next_page_token\":\"next\"},{\"vulns\":[{\"id\":\"OSV-hex\"}]}]}"
      }
      True -> {
        should.equal(
          req.body,
          "{\"queries\":[{\"page_token\":\"next\",\"commit\":\""
            <> commit
            <> "\"}]}",
        )
        "{\"results\":[{\"vulns\":[{\"id\":\"OSV-2\"}]}]}"
      }
    }
    Ok(Response(status: 200, headers: [], body:))
  }
  should.equal(
    osv.query_batch(
      ["pkg:hex/first@1.0.0", github, "pkg:hex/last@2.0.0"],
      client,
    ),
    Ok([
      osv.BatchEntry("pkg:hex/first@1.0.0", []),
      osv.BatchEntry(github, ["OSV-1", "OSV-2"]),
      osv.BatchEntry("pkg:hex/last@2.0.0", ["OSV-hex"]),
    ]),
  )
}

pub fn empty_purls_short_circuits_without_calling_client_test() {
  let client = fn(_req) {
    panic as "client should not be invoked for empty purls"
  }
  let assert Ok(entries) = osv.query_batch([], client)
  should.equal(entries, [])
}

pub fn git_subpaths_keep_distinct_results_across_pages_test() -> Nil {
  let commit = "0123456789abcdef0123456789abcdef01234567"
  let first = "pkg:github/example/mono@" <> commit <> "#packages/first"
  let second = "pkg:github/example/mono@" <> commit <> "#packages/second"
  let client = fn(req: request.Request(String)) {
    assert !string.contains(req.body, "#")
    let body = case string.contains(req.body, "page_token") {
      False -> {
        should.equal(
          req.body,
          "{\"queries\":[{\"commit\":\""
            <> commit
            <> "\"},{\"commit\":\""
            <> commit
            <> "\"}]}",
        )
        "{\"results\":[{\"vulns\":[{\"id\":\"OSV-first\"}],\"next_page_token\":\"first-next\"},{\"vulns\":[{\"id\":\"OSV-second\"}],\"next_page_token\":\"second-next\"}]}"
      }
      True -> {
        assert string.contains(req.body, "\"commit\":\"" <> commit <> "\"")
        case string.contains(req.body, "first-next") {
          True -> "{\"results\":[{\"vulns\":[{\"id\":\"OSV-first-page\"}]}]}"
          False -> {
            assert string.contains(req.body, "second-next")
            "{\"results\":[{\"vulns\":[{\"id\":\"OSV-second-page\"}]}]}"
          }
        }
      }
    }
    Ok(Response(status: 200, headers: [], body:))
  }
  should.equal(
    osv.query_batch([first, second], client),
    Ok([
      osv.BatchEntry(first, ["OSV-first", "OSV-first-page"]),
      osv.BatchEntry(second, ["OSV-second", "OSV-second-page"]),
    ]),
  )
}

pub fn batch_response_zips_with_input_purls_test() {
  let purls = [
    "pkg:hex/affected@1.0.0",
    "pkg:hex/empty@1.0.0",
    "pkg:hex/explicit_empty@1.0.0",
  ]

  let client = fn(req: request.Request(String)) {
    should.equal(req.method, Post)
    should.equal(
      req |> request.to_uri |> uri.to_string,
      "https://api.osv.dev/v1/querybatch",
    )
    Ok(Response(
      status: 200,
      headers: [],
      body: read_fixture("osv_querybatch.json"),
    ))
  }

  let assert Ok(entries) = osv.query_batch(purls, client)
  should.equal(list.length(entries), 3)

  let assert [first, second, third] = entries
  should.equal(first.purl, "pkg:hex/affected@1.0.0")
  should.equal(first.vuln_ids, ["GHSA-aaaa-bbbb-cccc", "CVE-2024-0001"])
  should.equal(second.vuln_ids, [])
  should.equal(third.vuln_ids, [])
}

pub fn batch_nullable_fields_match_missing_defaults_test() -> Nil {
  use entry <- list.each([
    "{}",
    "{\"vulns\":null}",
    "{\"next_page_token\":null}",
    "{\"vulns\":[{\"id\":\"OSV-1\"}],\"next_page_token\":null}",
  ])
  let expected = case string.contains(entry, "OSV-1") {
    True -> ["OSV-1"]
    False -> []
  }
  should.equal(
    osv.query_batch(["pkg:hex/example@1"], fn(_) {
      Ok(Response(200, [], "{\"results\":[" <> entry <> "]}"))
    }),
    Ok([osv.BatchEntry("pkg:hex/example@1", expected)]),
  )
}

pub fn batch_null_results_still_rejects_incomplete_coverage_test() -> Nil {
  let assert Error(osv.InvalidResponse(message)) =
    osv.query_batch(["pkg:hex/example@1"], fn(_) {
      Ok(Response(200, [], "{\"results\":null}"))
    })
  assert string.contains(message, "length (0)")
}

pub fn batch_rejects_malformed_values_and_required_ids_test() -> Nil {
  use entry <- list.each([
    "{\"vulns\":{}}",
    "{\"vulns\":[null]}",
    "{\"vulns\":[{}]}",
    "{\"vulns\":[{\"id\":null}]}",
    "{\"vulns\":[{\"id\":42}]}",
    "{\"next_page_token\":42}",
  ])
  let assert Error(osv.InvalidResponse(_)) =
    osv.query_batch(["pkg:hex/example@1"], fn(_) {
      Ok(Response(200, [], "{\"results\":[" <> entry <> "]}"))
    })
  Nil
}

pub fn batch_response_follows_next_page_token_for_truncated_result_test() {
  let purls = ["pkg:hex/affected@1.0.0"]

  let client = fn(req: request.Request(String)) {
    should.equal(req.method, Post)
    should.equal(
      req |> request.to_uri |> uri.to_string,
      "https://api.osv.dev/v1/querybatch",
    )

    case string.contains(req.body, "page_token") {
      False ->
        Ok(Response(
          status: 200,
          headers: [],
          body: "{\"results\":[{\"vulns\":[{\"id\":\"OSV-1\"}],\"next_page_token\":\"page-2\"}]}",
        ))
      True -> {
        let assert True = string.contains(req.body, "\"page_token\":\"page-2\"")
        Ok(Response(
          status: 200,
          headers: [],
          body: "{\"results\":[{\"vulns\":[{\"id\":\"OSV-2\"}]}]}",
        ))
      }
    }
  }

  let assert Ok(entries) = osv.query_batch(purls, client)

  let assert [entry] = entries
  should.equal(entry.purl, "pkg:hex/affected@1.0.0")
  should.equal(entry.vuln_ids, ["OSV-1", "OSV-2"])
}

pub fn paginated_entries_stop_at_first_error_test() {
  let client = fn(req: request.Request(String)) {
    case string.contains(req.body, "page_token") {
      False ->
        Ok(Response(
          status: 200,
          headers: [],
          body: "{\"results\":[{\"next_page_token\":\"first\"},{\"next_page_token\":\"second\"}]}",
        ))
      True -> {
        assert string.contains(req.body, "\"page_token\":\"first\"")
        Ok(Response(status: 500, headers: [], body: "failure"))
      }
    }
  }
  should.equal(
    osv.query_batch(["pkg:hex/a@1", "pkg:hex/b@1"], client),
    Error(osv.UnexpectedResponse(500)),
  )
}

pub fn batch_response_rejects_excessive_pagination_test() {
  let client = fn(req: request.Request(String)) {
    let page = request_page(req)
    let next = page + 1
    let body = case page < 40 {
      True ->
        "{\"results\":[{\"vulns\":[{\"id\":\"OSV-"
        <> int.to_string(page)
        <> "\"}],\"next_page_token\":\"page-"
        <> int.to_string(next)
        <> "\"}]}"
      False -> "{\"results\":[{\"vulns\":[{\"id\":\"OSV-final\"}]}]}"
    }
    Ok(Response(status: 200, headers: [], body: body))
  }

  let assert Error(error) = osv.query_batch(["pkg:hex/affected@1.0.0"], client)
  case error {
    osv.InvalidResponse(_) -> Nil
    _ -> panic as "expected InvalidResponse"
  }
}

fn request_page(req: request.Request(String)) -> Int {
  case string.split(req.body, on: "\"page_token\":\"page-") {
    [_, rest] ->
      case string.split(rest, on: "\"") {
        [raw, ..] -> result.unwrap(int.parse(raw), 0)
        _ -> 0
      }
    _ -> 0
  }
}

pub fn batch_response_length_mismatch_returns_typed_error_test() {
  // Server returns 1 result but we asked about 2 purls — refuse to align.
  let client = fn(_req) {
    Ok(Response(
      status: 200,
      headers: [],
      body: "{\"results\":[{\"vulns\":[]}]}",
    ))
  }

  let assert Error(error) =
    osv.query_batch(["pkg:hex/a@1", "pkg:hex/b@1"], client)
  case error {
    osv.InvalidResponse(_) -> Nil
    _ -> panic as "expected InvalidResponse"
  }
}

pub fn batch_http_429_maps_to_rate_limited_test() {
  let client = fn(_req) { Ok(Response(status: 429, headers: [], body: "")) }
  let assert Error(err) = osv.query_batch(["pkg:hex/a@1"], client)
  should.equal(err, osv.RateLimited)
}

pub fn batch_unexpected_status_preserves_status_test() {
  let client = fn(_req) { Ok(Response(status: 500, headers: [], body: "boom")) }
  let assert Error(err) = osv.query_batch(["pkg:hex/a@1"], client)
  should.equal(err, osv.UnexpectedResponse(status: 500))
}

pub fn decode_vuln_response_extracts_severity_from_database_specific_test() {
  let assert Ok(vuln) =
    osv.decode_vuln_body(
      read_fixture("osv_vuln_high.json"),
      "GHSA-aaaa-bbbb-cccc",
    )
  should.equal(vuln.id, "GHSA-aaaa-bbbb-cccc")
  should.equal(vuln.severity, osv.High)
  assert string.contains(vuln.summary, "Cross-site scripting")
}

pub fn decode_vuln_response_retains_cvss_scores_test() {
  let assert Ok(vuln) =
    osv.decode_vuln_body(
      read_fixture("osv_vuln_high.json"),
      "GHSA-aaaa-bbbb-cccc",
    )
  should.equal(vuln.scores, [
    osv.Score(
      kind: "CVSS_V3",
      vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    ),
  ])
}

pub fn decode_vuln_response_falls_back_to_details_for_summary_test() {
  let assert Ok(vuln) =
    osv.decode_vuln_body(read_fixture("osv_vuln_medium.json"), "CVE-2024-0001")
  should.equal(vuln.id, "CVE-2024-0001")
  // database_specific absent, so severity is calculated from the CVSS vector.
  should.equal(vuln.severity, osv.Low)
  assert string.contains(vuln.summary, "Memory corruption")
}

pub fn decode_vuln_nullable_fields_match_missing_defaults_test() -> Nil {
  use fields <- list.each([
    "\"aliases\":null",
    "\"summary\":null",
    "\"details\":null",
    "\"severity\":null",
    "\"database_specific\":null",
    "\"database_specific\":{\"severity\":null}",
    "\"affected\":null",
    "\"aliases\":null,\"summary\":null,\"details\":null,\"severity\":null,\"database_specific\":null,\"affected\":null",
  ])
  should.equal(
    osv.decode_vuln_body("{" <> fields <> "}", "OSV-requested"),
    osv.decode_vuln_body("{}", "OSV-requested"),
  )
}

pub fn decode_vuln_null_summary_uses_details_and_null_database_uses_scores_test() -> Nil {
  let assert Ok(vuln) =
    osv.decode_vuln_body(
      "{\"summary\":null,\"details\":\"Advisory details\",\"database_specific\":null,\"severity\":[{\"type\":\"CVSS_V3\",\"score\":\"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H\"}]}",
      "OSV-requested",
    )
  should.equal(vuln.summary, "Advisory details")
  should.equal(vuln.severity, osv.Critical)
}

pub fn decode_vuln_nullable_affected_lists_match_missing_defaults_test() -> Nil {
  use field <- list.each(["versions", "ranges", "severity"])
  should.equal(
    osv.decode_vuln_body(
      "{\"affected\":[{\"package\":{\"purl\":\"pkg:hex/example\"},\""
        <> field
        <> "\":null}]}",
      "OSV-requested",
    ),
    osv.decode_vuln_body(
      "{\"affected\":[{\"package\":{\"purl\":\"pkg:hex/example\"}}]}",
      "OSV-requested",
    ),
  )
}

pub fn decode_vuln_rejects_malformed_nonnull_fields_and_null_id_test() -> Nil {
  use fields <- list.each([
    "\"id\":null",
    "\"aliases\":\"CVE-1\"",
    "\"aliases\":[null]",
    "\"summary\":42",
    "\"details\":[]",
    "\"severity\":{}",
    "\"severity\":[null]",
    "\"severity\":[{\"type\":null}]",
    "\"severity\":[{\"score\":null}]",
    "\"database_specific\":[]",
    "\"database_specific\":{\"severity\":42}",
    "\"affected\":{}",
    "\"affected\":[null]",
    "\"affected\":[{\"versions\":[null]}]",
    "\"affected\":[{\"ranges\":[{\"type\":null,\"events\":[]}]}]",
    "\"affected\":[{\"ranges\":[{\"type\":\"SEMVER\",\"events\":null}]}]",
    "\"affected\":[{\"severity\":[{\"score\":42}]}]",
  ])
  let assert Error(osv.InvalidResponse(_)) =
    osv.decode_vuln_body("{" <> fields <> "}", "OSV-requested")
  Nil
}

pub fn decode_vuln_response_uses_score_type_for_bare_cvss_v2_vector_test() {
  let assert Ok(vuln) =
    osv.decode_vuln_body(
      "{\"id\":\"CVE-2024-0002\",\"severity\":[{\"type\":\"CVSS_V2\",\"score\":\"AV:N/AC:L/Au:N/C:P/I:P/A:P\"}]}",
      "CVE-2024-0002",
    )

  should.equal(vuln.severity, osv.High)
}

pub fn decode_vuln_response_uses_highest_score_regardless_of_order_test() {
  let scores = [
    "{\"type\":\"CVSS_V3\",\"score\":\"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N\"}",
    "{\"type\":\"CVSS_V3\",\"score\":\"CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N\"}",
    "{\"type\":\"CVSS_V3\",\"score\":\"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H\"}",
    "{\"type\":\"UNKNOWN\",\"score\":\"invalid\"}",
  ]
  list.each([scores, list.reverse(scores)], fn(scores) {
    let assert Ok(vuln) =
      osv.decode_vuln_body(
        "{\"id\":\"OSV-max\",\"severity\":[" <> string.join(scores, ",") <> "]}",
        "OSV-max",
      )
    should.equal(vuln.severity, osv.Critical)
  })
}

pub fn severity_rank_orders_unknown_below_known_severities_test() {
  should.equal(
    list.map(
      [
        osv.UnknownSeverity, osv.NoSeverity, osv.Low, osv.Medium, osv.High,
        osv.Critical,
      ],
      osv.severity_rank,
    ),
    [-1, 0, 1, 2, 3, 4],
  )
}

pub fn parse_severity_label_recognises_common_labels_test() {
  should.equal(osv.parse_severity_label(" None "), osv.NoSeverity)
  should.equal(osv.parse_severity_label("LOW"), osv.Low)
  should.equal(osv.parse_severity_label("Moderate"), osv.Medium)
  should.equal(osv.parse_severity_label("medium"), osv.Medium)
  should.equal(osv.parse_severity_label("HIGH"), osv.High)
  should.equal(osv.parse_severity_label("Critical"), osv.Critical)
  should.equal(osv.parse_severity_label("unknown"), osv.UnknownSeverity)
  should.equal(osv.parse_severity_label(""), osv.UnknownSeverity)
}

pub fn severity_from_cvss_vector_supports_osv_versions_test() {
  should.equal(
    osv.severity_from_cvss_vector(
      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    ),
    osv.Critical,
  )
  should.equal(
    osv.severity_from_cvss_vector(
      "CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N",
    ),
    osv.Low,
  )
  should.equal(
    osv.severity_from_cvss_vector(
      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    ),
    osv.Critical,
  )
  should.equal(
    osv.severity_from_cvss_vector(
      "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    ),
    osv.Critical,
  )
  should.equal(
    osv.severity_from_cvss_vector("AV:N/AC:L/Au:N/C:C/I:C/A:C"),
    osv.Critical,
  )
  should.equal(
    osv.severity_from_cvss_vector("CVSS:2.0/AV:N/AC:L/Au:N/C:C/I:C/A:C"),
    osv.Critical,
  )
}

pub fn severity_from_cvss_vector_boundary_scores_test() {
  let cases = [
    // 3.9, 4.0, 6.9, 7.0, 8.9, and 9.0 exercise every rating boundary.
    #("CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L", osv.Low),
    #("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:N/I:N/A:L", osv.Medium),
    #("CVSS:3.1/AV:N/AC:L/PR:H/UI:R/S:C/C:N/I:L/A:H", osv.Medium),
    #("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:H", osv.High),
    #("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:H/A:H", osv.High),
    #("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:H", osv.Critical),
  ]

  list.each(cases, fn(test_case) {
    let #(vector, expected) = test_case
    should.equal(osv.severity_from_cvss_vector(vector), expected)
  })
}

pub fn zero_cvss_vectors_have_no_severity_test() -> Nil {
  list.each(
    [
      "AV:N/AC:L/Au:N/C:N/I:N/A:N",
      "CVSS:2.0/AV:N/AC:L/Au:N/C:N/I:N/A:N",
      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
      "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N",
    ],
    fn(vector) {
      should.equal(osv.severity_from_cvss_vector(vector), osv.NoSeverity)
      let assert Ok(vuln) =
        osv.decode_vuln_body(
          "{\"severity\":[{\"type\":\"CVSS_V2\",\"score\":\""
            <> vector
            <> "\"}]}",
          "fallback",
        )
      should.equal(vuln.severity, osv.NoSeverity)
    },
  )
}

pub fn decode_zero_score_is_known_and_database_severity_is_authoritative_test() -> Nil {
  let body = read_fixture("osv_vuln_none.json")
  let assert Ok(vuln) = osv.decode_vuln_body(body, "fallback")
  should.equal(vuln.severity, osv.NoSeverity)
  list.each([#("HIGH", osv.High), #("none", osv.NoSeverity)], fn(test_case) {
    let #(label, expected) = test_case
    let body = case label {
      "none" -> string.replace(body, "C:N/I:N/A:N", "C:H/I:H/A:H")
      _ -> body
    }
    let assert Ok(vuln) =
      osv.decode_vuln_body(
        string.replace(
          body,
          "\"summary\":",
          "\"database_specific\":{\"severity\":\""
            <> label
            <> "\"},\"summary\":",
        ),
        "fallback",
      )
    should.equal(vuln.severity, expected)
  })
}

pub fn decode_zero_and_low_scores_ignore_unknown_vectors_in_either_order_test() -> Nil {
  let zero =
    "{\"type\":\"CVSS_V3\",\"score\":\"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N\"}"
  let low =
    "{\"type\":\"CVSS_V3\",\"score\":\"CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N\"}"
  let unknown = "{\"type\":\"UNKNOWN\",\"score\":\"invalid\"}"
  list.each(
    [#([zero, unknown], osv.NoSeverity), #([zero, low, unknown], osv.Low)],
    fn(test_case) {
      let #(scores, expected) = test_case
      list.each([scores, list.reverse(scores)], fn(scores) {
        let assert Ok(vuln) =
          osv.decode_vuln_body(
            "{\"severity\":[" <> string.join(scores, ",") <> "]}",
            "fallback",
          )
        should.equal(vuln.severity, expected)
      })
    },
  )
}

pub fn severity_from_cvss_vector_rejects_malformed_or_unsupported_test() {
  should.equal(osv.severity_from_cvss_vector(""), osv.UnknownSeverity)
  should.equal(
    osv.severity_from_cvss_vector("CVSS:3.1/AV:N/AC:L"),
    osv.UnknownSeverity,
  )
  should.equal(
    osv.severity_from_cvss_vector(
      "CVSS:5.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    ),
    osv.UnknownSeverity,
  )
  should.equal(
    osv.severity_from_cvss_vector("AV:R/AC:L/Au:NR/C:C/I:C/A:C"),
    osv.UnknownSeverity,
  )
}

pub fn severity_to_string_round_trip_test() {
  should.equal(osv.severity_to_string(osv.NoSeverity), "none")
  should.equal(osv.severity_to_string(osv.Critical), "critical")
  should.equal(osv.severity_to_string(osv.High), "high")
  should.equal(osv.severity_to_string(osv.Medium), "medium")
  should.equal(osv.severity_to_string(osv.Low), "low")
  should.equal(osv.severity_to_string(osv.UnknownSeverity), "unknown")
}

pub fn package_ratings_match_purl_or_ecosystem_and_keep_global_fallback_test() -> Nil {
  let low = "CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N"
  let body =
    "{\"database_specific\":{\"severity\":\"HIGH\"},\"affected\":["
    <> "{\"package\":{\"ecosystem\":\"Hex\",\"name\":\"first\"},\"versions\":[\"1.0.0\"],\"severity\":[{\"type\":\"CVSS_V3\",\"score\":\""
    <> low
    <> "\"}]},"
    <> "{\"package\":{\"purl\":\"pkg:hex/second\"},\"versions\":[\"2.0.0\"],\"severity\":[{\"type\":\"CVSS_V3\",\"score\":\""
    <> low
    <> "\"}]},"
    <> "{\"package\":{\"ecosystem\":\"npm\",\"name\":\"third\"},\"severity\":[{\"type\":\"CVSS_V3\",\"score\":\""
    <> low
    <> "\"}]}]}"
  let assert Ok(vuln) = osv.decode_vuln_body(body, "OSV-scoped")
  use #(purl, severity) <- list.each([
    #("pkg:hex/first@1.0.0", osv.Low),
    #("pkg:hex/second@2.0.0", osv.Low),
    #("pkg:hex/first@2.0.0", osv.High),
    #("pkg:hex/second@1.0.0", osv.High),
    #("pkg:hex/third@1.0.0", osv.High),
  ])
  let scoped = osv.for_package(vuln, purl)
  should.equal(scoped.severity, severity)
  should.equal(scoped.scores, case severity {
    osv.Low -> [osv.Score("CVSS_V3", low)]
    osv.NoSeverity
    | osv.Medium
    | osv.High
    | osv.Critical
    | osv.UnknownSeverity -> []
  })
}

pub fn affected_version_ranges_select_only_applicable_scores_test() -> Nil {
  let critical = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
  use #(events, affected, unaffected) <- list.each([
    #(
      "[{\"fixed\":\"1.0.0\"},{\"introduced\":\"0\"},{\"introduced\":\"2.0.0\"}]",
      ["0.9.9", "2.0.0"],
      ["1.0.0", "1.9.9"],
    ),
    #(
      "[{\"limit\":\"1.*\"},{\"introduced\":\"1.0.0\"},{\"limit\":\"2.0.0\"}]",
      ["1.0.0", "3.0.0"],
      ["0.9.9"],
    ),
    #(
      "[{\"introduced\":\"0\"},{\"fixed\":\"1.0.0\"}]",
      ["0.9.9", "1.0.0-rc.1"],
      ["1.0.0", "1.0.1"],
    ),
    #(
      "[{\"introduced\":\"1.0.0\"},{\"last_affected\":\"1.2.0\"}]",
      ["1.0.0", "1.2.0+build"],
      ["0.9.0", "1.2.1"],
    ),
    #(
      "[{\"introduced\":\"1.0.0\"},{\"limit\":\"2.0.0\"}]",
      ["1.10.0", "2.0.0-alpha"],
      ["0.9.0", "2.0.0"],
    ),
    #(
      "[{\"introduced\":\"0\"},{\"fixed\":\"1.0.0\"},{\"introduced\":\"2.0.0\"}]",
      ["0.1.0", "2.0.0", "3.0.0"],
      ["1.0.0", "1.9.9"],
    ),
  ])
  let assert Ok(vuln) =
    osv.decode_vuln_body(
      "{\"affected\":[{\"package\":{\"purl\":\"pkg:hex/example\"},\"ranges\":[{\"type\":\"SEMVER\",\"events\":"
        <> events
        <> "}],\"severity\":[{\"type\":\"CVSS_V3\",\"score\":\""
        <> critical
        <> "\"}]}]}",
      "OSV-ranges",
    )
  list.each(affected, fn(version) {
    should.equal(
      osv.for_package(vuln, "pkg:hex/example@" <> version).severity,
      osv.Critical,
    )
  })
  list.each(unaffected, fn(version) {
    should.equal(
      osv.for_package(vuln, "pkg:hex/example@" <> version).severity,
      osv.UnknownSeverity,
    )
  })
}

pub fn equal_version_range_events_are_independent_of_input_order_test() -> Nil {
  let introduced = "{\"introduced\":\"1.0.0\"}"
  let fixed = "{\"fixed\":\"1.0.0+build\"}"
  let last_affected = "{\"last_affected\":\"1.0.0\"}"
  let introduced_zero = "{\"introduced\":\"0\"}"
  use #(first, second, third, at_bound, after_bound) <- list.each([
    #(introduced_zero, fixed, introduced, False, False),
    #(introduced_zero, last_affected, introduced, True, False),
    #(introduced, fixed, last_affected, False, False),
    #(introduced_zero, fixed, last_affected, False, False),
    #(introduced_zero, "{\"limit\":\"1.0.0\"}", introduced, False, False),
  ])
  use events <- list.each([
    [first, second, third],
    [second, third, first],
    [third, first, second],
  ])
  use events <- list.each([events, list.reverse(events)])
  let assert Ok(vuln) =
    osv.decode_vuln_body(
      "{\"affected\":[{\"package\":{\"purl\":\"pkg:hex/example\"},\"ranges\":[{\"type\":\"SEMVER\",\"events\":["
        <> string.join(events, ",")
        <> "]}],\"severity\":[{\"type\":\"CVSS_V3\",\"score\":\"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H\"}]}]}",
      "OSV-equal-bounds",
    )
  use #(version, affected) <- list.each([
    #("1.0.0", at_bound),
    #("1.0.0+other", at_bound),
    #("1.0.1", after_bound),
  ])
  should.equal(
    osv.for_package(vuln, "pkg:hex/example@" <> version).severity,
    case affected {
      True -> osv.Critical
      False -> osv.UnknownSeverity
    },
  )
}

pub fn git_package_scores_do_not_cross_subpaths_or_order_commit_hashes_test() -> Nil {
  let commit = "0123456789abcdef0123456789abcdef01234567"
  let assert Ok(vuln) =
    osv.decode_vuln_body(
      "{\"affected\":[{\"package\":{\"purl\":\"pkg:github/example/mono#packages/first\"},\"versions\":[\""
        <> commit
        <> "\"],\"severity\":[{\"type\":\"CVSS_V3\",\"score\":\"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H\"}]}]}",
      "OSV-git",
    )
  should.equal(
    osv.for_package(
      vuln,
      "pkg:github/example/mono@" <> commit <> "#packages/first",
    ).severity,
    osv.Critical,
  )
  should.equal(
    osv.for_package(
      vuln,
      "pkg:github/example/mono@" <> commit <> "#packages/second",
    ).severity,
    osv.UnknownSeverity,
  )
  should.equal(
    osv.for_package(vuln, "pkg:github/example/mono@other#packages/first").severity,
    osv.UnknownSeverity,
  )
}

pub fn osv_transport_failures_keep_request_and_actual_reason_test() -> Nil {
  let assert Ok(req) = request.to("https://api.osv.dev/v1/querybatch")
  let req = request.set_method(req, Post)
  use #(transport_error, reason) <- list.each([
    #(httpc_adaptive.ResponseTimeout, "HTTP request timed out after 8000 ms"),
    #(httpc_adaptive.NoIpv6Address, "IPv6 DNS lookup found no address"),
    #(httpc_adaptive.InvalidUtf8Response, "response body was not valid UTF-8"),
    #(
      httpc_adaptive.FailedToConnect("DNS lookup failed (nxdomain)"),
      "connection setup failed: DNS lookup failed (nxdomain)",
    ),
    #(
      httpc_adaptive.FailedToConnect("TCP connection refused (econnrefused)"),
      "connection setup failed: TCP connection refused (econnrefused)",
    ),
    #(
      httpc_adaptive.FailedToConnect("TLS handshake failed: unknown_ca"),
      "connection setup failed: TLS handshake failed: unknown_ca",
    ),
    #(
      httpc_adaptive.RequestFailed("socket_closed_remotely"),
      "HTTP request failed: socket_closed_remotely",
    ),
  ])
  let failure = osv.from_http_error(req, transport_error)
  let message = error.message(error.from_osv_error(failure))
  assert string.contains(
    message,
    "POST https://api.osv.dev/v1/querybatch: " <> reason,
  )
  should.equal(
    osv.query_batch(["pkg:hex/example@1.0.0"], fn(_) { Error(failure) }),
    Error(failure),
  )
}

import gleam/dynamic/decode

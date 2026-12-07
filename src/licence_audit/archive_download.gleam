import gleam/bit_array
import gleam/bool
import gleam/http
import gleam/http/request as http_request
import gleam/http/response.{type Response, Response}
import gleam/int
import gleam/list
import gleam/option
import gleam/result
import gleam/string
import gluegun/connection
import gluegun/error
import gluegun/fin
import gluegun/message
import gluegun/request
import licence_audit/httpc_adaptive

pub const max_download_bytes = 67_108_864

pub type Error {
  NetworkFailure(reason: error.GluegunError)
  Timeout
  NoIpv6Address
  ConnectionFailure(reason: httpc_adaptive.ConnectionReason, detail: String)
  TlsFailure(detail: String)
  UnexpectedResponse(status: Int)
  DownloadTooLarge(limit: Int)
}

type TimeUnit {
  Millisecond
}

@external(erlang, "erlang", "monotonic_time")
fn monotonic_time(unit: TimeUnit) -> Int

@external(erlang, "archive_download_ffi", "await_up")
fn await_up(
  socket: connection.Connection,
  timeout: connection.Timeout,
  family: httpc_adaptive.IpFamily,
) -> Result(connection.Protocol, Error)

@external(erlang, "archive_download_ffi", "open")
fn open(
  host: String,
  port: Int,
  options: List(connection.ConnectOption),
  deadline: Int,
) -> Result(connection.Connection, Error)

@external(erlang, "archive_download_ffi", "before_close")
fn before_close(socket: connection.Connection) -> Nil

pub fn fetch(
  request: http_request.Request(BitArray),
  timeout_ms: Int,
) -> Result(BitArray, Error) {
  fetch_with_limit(request, timeout_ms, max_download_bytes)
}

/// Small limits let loopback tests exercise the same byte checks and teardown.
pub fn fetch_with_limit(
  request: http_request.Request(BitArray),
  timeout_ms: Int,
  limit: Int,
) -> Result(BitArray, Error) {
  fetch_with(request, timeout_ms, limit, send)
}

/// Inject the archive transport to test its probe diagnostics without DNS.
@internal
pub fn fetch_with(
  request: http_request.Request(BitArray),
  timeout_ms: Int,
  limit: Int,
  client: fn(http_request.Request(BitArray), Int, httpc_adaptive.IpFamily, Int) ->
    Result(Response(BitArray), Error),
) -> Result(BitArray, Error) {
  use remaining_ms <- result.try(
    httpc_adaptive.admit_with_budget(request.host, 30_000)
    |> result.map_error(fn(reason) {
      NetworkFailure(
        error.ConnectionError(httpc_adaptive.describe_error(reason, timeout_ms)),
      )
    }),
  )
  let deadline = monotonic_time(Millisecond) + timeout_ms
  use family <- result.try(
    httpc_adaptive.select_family_with(request, fn(probe, probe_timeout, family) {
      client(
        probe,
        int.min(deadline, monotonic_time(Millisecond) + probe_timeout),
        family,
        limit,
      )
      |> result.map_error(fn(error) {
        case error {
          Timeout -> httpc_adaptive.ResponseTimeout
          NoIpv6Address -> httpc_adaptive.NoIpv6Address
          ConnectionFailure(reason, detail) ->
            httpc_adaptive.ConnectionFailure(reason, detail)
          TlsFailure(detail) -> httpc_adaptive.TlsFailure(detail)
          NetworkFailure(reason) -> probe_error(reason)
          UnexpectedResponse(status) ->
            httpc_adaptive.RequestFailed(
              "unexpected HTTP response " <> int.to_string(status),
            )
          DownloadTooLarge(limit) ->
            httpc_adaptive.RequestFailed(
              "archive exceeds " <> int.to_string(limit) <> " bytes",
            )
        }
      })
    })
    |> result.map_error(fn(reason) {
      case reason {
        httpc_adaptive.TlsFailure(detail) -> TlsFailure(detail)
        reason ->
          NetworkFailure(
            error.ConnectionError(httpc_adaptive.describe_error(
              reason,
              timeout_ms,
            )),
          )
      }
    }),
  )
  use _ <- result.try(admit_after_probe(
    request.host,
    deadline,
    remaining_ms,
    timeout_ms,
  ))
  use _ <- result.try(remaining_timeout(deadline))
  let outcome =
    client(request, deadline, httpc_adaptive.effective_family(family), limit)
  case outcome {
    Ok(_) -> httpc_adaptive.clear_host_failures(request.host)
    Error(Timeout) | Error(ConnectionFailure(_, _)) ->
      httpc_adaptive.record_host_failure(request.host)
    Error(NetworkFailure(_))
    | Error(NoIpv6Address)
    | Error(TlsFailure(_))
    | Error(UnexpectedResponse(_))
    | Error(DownloadTooLarge(_)) -> Nil
  }
  result.map(outcome, fn(response) { response.body })
}

@internal
pub fn admit_after_probe(
  host: String,
  deadline: Int,
  remaining_ms: Int,
  timeout_ms: Int,
) -> Result(Int, Error) {
  let request_remaining = deadline - monotonic_time(Millisecond)
  use <- bool.guard(when: request_remaining <= 0, return: Error(Timeout))
  let admission_budget = int.min(remaining_ms, request_remaining)
  httpc_adaptive.admit_with_budget(host, admission_budget)
  |> result.map_error(fn(reason) {
    case reason {
      httpc_adaptive.RetryWaitExceeded(wait, remaining) -> {
        let retry_remaining = remaining_ms - admission_budget + remaining
        case wait > retry_remaining {
          True ->
            NetworkFailure(
              error.ConnectionError(httpc_adaptive.describe_error(
                httpc_adaptive.RetryWaitExceeded(wait, retry_remaining),
                timeout_ms,
              )),
            )
          False -> Timeout
        }
      }
      reason ->
        NetworkFailure(
          error.ConnectionError(httpc_adaptive.describe_error(
            reason,
            timeout_ms,
          )),
        )
    }
  })
}

fn probe_error(reason: error.GluegunError) -> httpc_adaptive.Error {
  case reason {
    error.Timeout -> httpc_adaptive.ResponseTimeout
    error.ConnectionDown(reason) | error.ConnectionError(reason) ->
      httpc_adaptive.FailedToConnect(reason)
    error.StreamError(reason)
    | error.InvalidOptions(reason)
    | error.InvalidMessage(reason)
    | error.UnsupportedFeature(reason)
    | error.ErlangError(reason)
    | error.DecodeError(reason) -> httpc_adaptive.RequestFailed(reason)
  }
}

fn remaining_timeout(deadline: Int) -> Result(connection.Timeout, Error) {
  let remaining = deadline - monotonic_time(Millisecond)
  use <- bool.guard(when: remaining <= 0, return: Error(Timeout))
  connection.milliseconds(remaining)
  |> result.map_error(NetworkFailure)
}

fn send(
  request: http_request.Request(BitArray),
  deadline: Int,
  family: httpc_adaptive.IpFamily,
  limit: Int,
) -> Result(Response(BitArray), Error) {
  use timeout <- result.try(remaining_timeout(deadline))
  use retries <- result.try(
    connection.retry_count(0) |> result.map_error(NetworkFailure),
  )
  let transport = case request.scheme {
    http.Http -> connection.Tcp
    http.Https -> connection.Tls
  }
  let address_family = case family {
    httpc_adaptive.Ipv4 -> connection.Ipv4
    httpc_adaptive.Ipv6 -> connection.Ipv6
  }
  let port =
    option.unwrap(request.port, case request.scheme {
      http.Http -> 80
      http.Https -> 443
    })
  use socket <- result.try(
    connection.options()
    |> connection.with_transport(transport)
    |> connection.with_protocols([connection.Http1])
    |> connection.with_address_family(address_family)
    |> connection.with_retry(retries)
    |> connection.with_domain_lookup_timeout(timeout)
    |> connection.with_connect_timeout(timeout)
    |> connection.with_tls_handshake_timeout(timeout)
    |> connection.options_to_ffi
    |> open(request.host, port, _, deadline),
  )
  let outcome =
    receive_response(socket, request, deadline, family, limit)
    |> result.try(fn(response) {
      remaining_timeout(deadline) |> result.replace(response)
    })
  before_close(socket)
  let closed = case outcome {
    Ok(_) -> connection.close(socket)
    Error(_) -> Ok(Nil)
  }
  // Stop the sender before flushing, including on header/body rejection.
  let terminated = connection.terminate(socket)
  case closed, terminated {
    Ok(_), Ok(_) -> outcome
    Error(reason), _ | _, Error(reason) -> Error(NetworkFailure(reason))
  }
}

fn receive_response(
  socket: connection.Connection,
  request: http_request.Request(BitArray),
  deadline: Int,
  family: httpc_adaptive.IpFamily,
  limit: Int,
) -> Result(Response(BitArray), Error) {
  use timeout <- result.try(remaining_timeout(deadline))
  use _protocol <- result.try(await_up(socket, timeout, family))
  use _ <- result.try(remaining_timeout(deadline))
  use options <- result.try(
    request.options()
    |> request.with_initial_flow(1)
    |> result.map_error(NetworkFailure),
  )
  let path = case request.path {
    "" -> "/"
    path -> path
  }
  let path = case request.query {
    option.None -> path
    option.Some(query) -> path <> "?" <> query
  }
  use stream <- result.try(
    request.request(
      socket,
      request.method,
      path,
      request.headers,
      request.body,
      options,
    )
    |> result.map_error(transport_error),
  )
  use #(finished, status, headers) <- result.try(receive_headers(
    socket,
    stream,
    deadline,
  ))
  // HEAD probes check connectivity only and cannot collect response bodies.
  case request.method {
    http.Head -> Ok(Response(status: status, headers: headers, body: <<>>))
    _ -> {
      use <- bool.guard(
        when: status < 200 || status >= 300,
        return: Error(UnexpectedResponse(status)),
      )
      use _ <- result.try(check_content_length(headers, limit))
      use body <- result.try(case finished {
        fin.Fin -> Ok(<<>>)
        fin.NoFin -> receive_body(socket, stream, deadline, limit, 0, [])
      })
      Ok(Response(status: status, headers: headers, body: body))
    }
  }
}

fn await(
  socket: connection.Connection,
  stream: request.Stream,
  deadline: Int,
) -> Result(message.Message, Error) {
  use timeout <- result.try(remaining_timeout(deadline))
  use event <- result.try(
    message.await(socket, stream, timeout)
    |> result.map_error(transport_error),
  )
  remaining_timeout(deadline) |> result.replace(event)
}

fn receive_headers(
  socket: connection.Connection,
  stream: request.Stream,
  deadline: Int,
) -> Result(#(fin.Fin, Int, List(request.Header)), Error) {
  use event <- result.try(await(socket, stream, deadline))
  case event {
    message.Inform(_, _) -> receive_headers(socket, stream, deadline)
    message.Response(finished, status, headers) ->
      Ok(#(finished, status, headers))
    message.Data(_, _)
    | message.Trailers(_)
    | message.Push(_, _, _, _)
    | message.Upgrade(_, _)
    | message.WebSocket(_) ->
      Error(NetworkFailure(error.InvalidMessage("expected response headers")))
  }
}

fn check_content_length(
  headers: List(request.Header),
  limit: Int,
) -> Result(Nil, Error) {
  use _, header <- list.try_fold(headers, Nil)
  let #(name, value) = header
  case string.lowercase(name) {
    "content-length" ->
      case int.parse(string.trim(value)) {
        Ok(size) if size > limit -> Error(DownloadTooLarge(limit))
        Ok(_) | Error(_) -> Ok(Nil)
      }
    _ -> Ok(Nil)
  }
}

fn receive_body(
  socket: connection.Connection,
  stream: request.Stream,
  deadline: Int,
  limit: Int,
  received: Int,
  chunks: List(BitArray),
) -> Result(BitArray, Error) {
  use event <- result.try(await(socket, stream, deadline))
  case event {
    message.Data(finished, data) -> {
      let received = received + bit_array.byte_size(data)
      use <- bool.guard(
        when: received > limit,
        return: Error(DownloadTooLarge(limit)),
      )
      let chunks = [data, ..chunks]
      case finished {
        fin.Fin -> Ok(bit_array.concat(list.reverse(chunks)))
        fin.NoFin -> {
          use _ <- result.try(
            request.update_flow(socket, stream, 1)
            |> result.map_error(transport_error),
          )
          receive_body(socket, stream, deadline, limit, received, chunks)
        }
      }
    }
    message.Trailers(_) -> Ok(bit_array.concat(list.reverse(chunks)))
    message.Inform(_, _)
    | message.Response(_, _, _)
    | message.Push(_, _, _, _)
    | message.Upgrade(_, _)
    | message.WebSocket(_) ->
      Error(NetworkFailure(error.InvalidMessage("expected response body")))
  }
}

fn transport_error(reason: error.GluegunError) -> Error {
  case reason {
    error.Timeout -> Timeout
    error.ConnectionDown(_)
    | error.ConnectionError(_)
    | error.StreamError(_)
    | error.InvalidOptions(_)
    | error.InvalidMessage(_)
    | error.UnsupportedFeature(_)
    | error.ErlangError(_)
    | error.DecodeError(_) -> NetworkFailure(reason)
  }
}

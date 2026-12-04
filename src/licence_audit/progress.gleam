import gleam/bool
import gleam/int
import gleam/io
import gleam/json
import gleam/list
import gleam/string
import licence_audit/color
import spruce
import spruce/message as spruce_message
import spruce/style
import tty

pub type Verbosity {
  Quiet
  Normal
  Verbose
}

pub type EventKind {
  Phase
  Detail
  PackageCount
  Success
  Failure
  Warning
  Error
}

pub type Event {
  Event(kind: EventKind, message: String)
}

pub type Level {
  DebugLevel
  InfoLevel
  WarnLevel
  ErrorLevel
  FatalLevel
}

pub type LogEntry {
  LogEntry(
    level: Level,
    logger_name: String,
    message: String,
    metadata: List(#(String, String)),
  )
}

pub type Reporter {
  Reporter(
    enabled: Bool,
    verbosity: Verbosity,
    emit: Bool,
    events: List(Event),
    deferred: List(Event),
    pending: List(Event),
    command: String,
    color: color.Mode,
  )
}

pub fn enabled(
  verbosity: Verbosity,
  command: String,
  color: color.Mode,
) -> Reporter {
  Reporter(
    enabled: True,
    verbosity: verbosity,
    emit: True,
    events: [],
    deferred: [],
    pending: [],
    command: command,
    color: color,
  )
}

pub fn capturing(verbosity: Verbosity, command: String) -> Reporter {
  Reporter(
    enabled: True,
    verbosity: verbosity,
    emit: False,
    events: [],
    deferred: [],
    pending: [],
    command: command,
    color: color.Auto,
  )
}

pub fn disabled() -> Reporter {
  Reporter(
    enabled: False,
    verbosity: Quiet,
    emit: False,
    events: [],
    deferred: [],
    pending: [],
    command: "",
    color: color.Never,
  )
}

pub fn events(reporter: Reporter) -> List(Event) {
  list.reverse(reporter.events)
}

/// Workers collect their own events; only the caller writes to stderr.
pub fn fork(reporter: Reporter) -> Reporter {
  Reporter(..reporter, emit: False, events: [], deferred: [], pending: [])
}

pub fn merge(reporter: Reporter, captured: Reporter) -> Reporter {
  case reporter.emit {
    True -> list.each(list.reverse(captured.pending), emit_event(reporter, _))
    False -> Nil
  }
  Reporter(
    ..reporter,
    events: list.append(captured.events, reporter.events),
    deferred: list.append(captured.deferred, reporter.deferred),
    pending: case reporter.emit {
      True -> reporter.pending
      False -> list.append(captured.pending, reporter.pending)
    },
  )
}

pub fn stderr_color_enabled(mode: color.Mode, level: tty.ColorLevel) -> Bool {
  color.resolve_with_color_level(mode, level).enabled
}

pub fn format_level(level: Level, _use_color: Bool) -> String {
  case level {
    InfoLevel -> ""
    DebugLevel -> "debug"
    WarnLevel -> "⚠ warn"
    ErrorLevel -> "✖ error"
    FatalLevel -> "✖ fatal"
  }
}

pub fn format_tty_record(record: LogEntry, use_color: Bool) -> String {
  let metadata = format_metadata_visible(record.metadata, use_color)
  let metadata_suffix = case metadata {
    "" -> ""
    value -> " " <> value
  }

  format_tty_message(record.level, record.message, use_color) <> metadata_suffix
}

pub fn format_standard_record(record: LogEntry, use_color: Bool) -> String {
  let level = format_standard_level(record.level, use_color)
  let metadata = format_metadata_visible(record.metadata, use_color)
  let metadata_suffix = case metadata {
    "" -> ""
    value -> " | " <> value
  }

  level
  <> " | "
  <> record.logger_name
  <> " | "
  <> record.message
  <> metadata_suffix
}

fn paint(use_color: Bool, color: style.Color, text: String) -> String {
  style.render(spruce_context(use_color), style.fg(style.new(), color), text)
}

fn spruce_context(use_color: Bool) -> spruce.Spruce {
  case use_color {
    True -> spruce.with_color_level(spruce.Basic)
    False -> spruce.no_color()
  }
}

fn format_tty_message(level: Level, text: String, use_color: Bool) -> String {
  let sp = spruce_context(use_color)
  case level {
    InfoLevel -> text
    WarnLevel -> spruce_message.warn(sp, text)
    ErrorLevel -> spruce_message.error(sp, text)
    _ -> {
      let label = format_level(level, use_color)
      case label {
        "" -> text
        _ -> label <> " " <> text
      }
    }
  }
}

fn format_standard_level(level: Level, use_color: Bool) -> String {
  let label = case level {
    DebugLevel -> "DEBUG"
    InfoLevel -> "INFO"
    WarnLevel -> "WARN"
    ErrorLevel -> "ERROR"
    FatalLevel -> "FATAL"
  }
  let color = case level {
    DebugLevel -> style.Blue
    InfoLevel -> style.Cyan
    WarnLevel -> style.Yellow
    ErrorLevel -> style.Red
    FatalLevel -> style.Red
  }
  let colored = paint(use_color, color, label)
  pad_to_width(colored, label, 5)
}

fn pad_to_width(text: String, plain_text: String, width: Int) -> String {
  text
  <> string.repeat(" ", times: int.max(width - string.length(plain_text), 0))
}

fn format_metadata_visible(
  metadata: List(#(String, String)),
  use_color: Bool,
) -> String {
  metadata
  |> list.filter(fn(pair) { !string.starts_with(pair.0, "_") })
  |> list.map(fn(pair) {
    let formatted = pair.0 <> "=" <> escape_metadata_value(pair.1)
    paint(use_color, style.Cyan, formatted)
  })
  |> string.join(" ")
}

fn escape_metadata_value(value: String) -> String {
  let needs_quotes =
    value == ""
    || list.any(
      [
        " ", "=", "\"", "\\", "\t", "\n", "\r", "\u{b}", "\u{c}", "\u{85}",
        "\u{2028}", "\u{2029}",
      ],
      string.contains(value, _),
    )
  use <- bool.guard(when: !needs_quotes, return: value)
  value
  |> json.string
  |> json.to_string
  |> string.replace("\u{85}", "\\u0085")
  |> string.replace("\u{2028}", "\\u2028")
  |> string.replace("\u{2029}", "\\u2029")
}

pub fn phase(reporter: Reporter, message: String) -> Reporter {
  log(reporter, InfoLevel, Phase, message, [])
}

pub fn detail(reporter: Reporter, message: String) -> Reporter {
  case reporter.enabled, reporter.verbosity {
    True, Verbose -> {
      case reporter.emit {
        True -> emit(reporter, DebugLevel, message, [])
        False -> Nil
      }
      record(reporter, Detail, message)
    }
    _, _ -> reporter
  }
}

pub fn package_count(reporter: Reporter, count: Int) -> Reporter {
  let message = "Checking Hex package metadata"
  log(reporter, InfoLevel, PackageCount, message, [
    #("packages", int.to_string(count)),
  ])
}

pub fn success(reporter: Reporter, message: String) -> Reporter {
  log(reporter, InfoLevel, Success, message, [])
}

pub fn fail(reporter: Reporter, message: String) -> Reporter {
  log(reporter, WarnLevel, Failure, message, [])
}

pub fn warn(reporter: Reporter, message: String) -> Reporter {
  log(reporter, WarnLevel, Warning, message, [])
}

fn log(
  reporter: Reporter,
  level: Level,
  kind: EventKind,
  message: String,
  metadata: List(#(String, String)),
) -> Reporter {
  use <- bool.guard(when: !should_log(reporter), return: reporter)
  case reporter.emit {
    True -> emit(reporter, level, message, metadata)
    False -> Nil
  }
  record(reporter, kind, message)
}

fn record(reporter: Reporter, kind: EventKind, message: String) -> Reporter {
  let event = Event(kind, message)
  Reporter(
    ..reporter,
    events: [event, ..reporter.events],
    pending: case reporter.emit {
      True -> reporter.pending
      False -> [event, ..reporter.pending]
    },
  )
}

/// Record a success event and queue its log emission until `flush` is called.
/// Use this for end-of-run status messages that should appear after report
/// output has been printed to stdout.
pub fn defer_success(reporter: Reporter, message: String) -> Reporter {
  use <- bool.guard(when: !should_log(reporter), return: reporter)
  queue(record(reporter, Success, message), Success, message)
}

/// Record a warning event and queue its log emission until `flush` is called.
pub fn defer_warn(reporter: Reporter, message: String) -> Reporter {
  use <- bool.guard(when: !should_log(reporter), return: reporter)
  queue(record(reporter, Warning, message), Warning, message)
}

/// Record a fatal audit error and queue its log emission until `flush` is
/// called. Mirrors `error` in that it records even when verbosity is Quiet.
pub fn defer_error(reporter: Reporter, message: String) -> Reporter {
  use <- bool.guard(when: !reporter.enabled, return: reporter)
  queue(record(reporter, Error, message), Error, message)
}

/// Emit any deferred log entries (in the order they were deferred) and clear
/// the deferred queue. Safe to call on capturing or disabled reporters.
pub fn flush(reporter: Reporter) -> Reporter {
  case reporter.emit {
    True -> {
      list.each(list.reverse(reporter.deferred), fn(event) {
        emit_event(reporter, event)
      })
    }
    False -> Nil
  }
  Reporter(..reporter, deferred: [])
}

fn queue(reporter: Reporter, kind: EventKind, message: String) -> Reporter {
  Reporter(
    ..reporter,
    deferred: [Event(kind, message), ..reporter.deferred],
    pending: case reporter.emit, reporter.pending {
      False, [_, ..rest] -> rest
      True, _ | False, [] -> reporter.pending
    },
  )
}

fn emit(
  reporter: Reporter,
  level: Level,
  message: String,
  metadata: List(#(String, String)),
) -> Nil {
  let entry =
    LogEntry(
      level: level,
      logger_name: reporter.command,
      message: message,
      metadata: metadata,
    )
  let use_color =
    stderr_color_enabled(reporter.color, tty.detect_color_level(tty.Stderr))
  case tty.is_tty(tty.Stderr) {
    True -> format_tty_record(entry, use_color)
    False -> format_standard_record(entry, use_color)
  }
  |> io.println_error
}

fn emit_event(reporter: Reporter, event: Event) -> Nil {
  case event.kind {
    Error -> emit(reporter, ErrorLevel, event.message, [])
    Warning -> emit(reporter, WarnLevel, event.message, [])
    Failure -> emit(reporter, WarnLevel, event.message, [])
    Success -> emit(reporter, InfoLevel, event.message, [])
    Phase -> emit(reporter, InfoLevel, event.message, [])
    PackageCount -> emit(reporter, InfoLevel, event.message, [])
    Detail -> emit(reporter, DebugLevel, event.message, [])
  }
}

fn should_log(reporter: Reporter) -> Bool {
  case reporter.enabled, reporter.verbosity {
    True, Quiet -> False
    True, _ -> True
    False, _ -> False
  }
}

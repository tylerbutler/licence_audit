import gleam/list
import gleam/string
import gleeunit/should
import licence_audit/color
import licence_audit/progress
import tty

pub fn worker_merge_distinguishes_identical_immediate_and_deferred_warnings_test() {
  let parent = progress.capturing(progress.Verbose, "report")
  let captured =
    progress.fork(parent)
    |> progress.defer_warn("same warning")
    |> progress.detail("between warnings")
    |> progress.warn("same warning")
  let merged = progress.merge(parent, captured)
  should.equal(merged.pending, [
    progress.Event(progress.Warning, "same warning"),
    progress.Event(progress.Detail, "between warnings"),
  ])
  should.equal(merged.deferred, [
    progress.Event(progress.Warning, "same warning"),
  ])
  should.equal(progress.events(merged), [
    progress.Event(progress.Warning, "same warning"),
    progress.Event(progress.Detail, "between warnings"),
    progress.Event(progress.Warning, "same warning"),
  ])
}

pub fn stderr_color_enabled_rejects_no_color_test() {
  should.equal(progress.stderr_color_enabled(color.Auto, tty.NoColor), False)
}

pub fn stderr_color_enabled_accepts_any_color_level_test() {
  should.equal(progress.stderr_color_enabled(color.Auto, tty.Basic), True)
  should.equal(progress.stderr_color_enabled(color.Auto, tty.Ansi256), True)
  should.equal(progress.stderr_color_enabled(color.Auto, tty.TrueColor), True)
}

pub fn stderr_color_mode_overrides_detected_level_test() {
  should.equal(progress.stderr_color_enabled(color.Never, tty.TrueColor), False)
  should.equal(progress.stderr_color_enabled(color.Always, tty.NoColor), True)
}

pub fn deferred_events_keep_reporter_color_and_order_test() {
  let reporter = progress.capturing(progress.Normal, "check")
  let reporter =
    progress.Reporter(..reporter, color: color.Never)
    |> progress.warn("Immediate warning")
    |> progress.defer_warn("Deferred warning")
    |> progress.defer_error("Deferred error")
    |> progress.flush

  should.equal(reporter.color, color.Never)
  should.equal(reporter.deferred, [])
  should.equal(progress.events(reporter), [
    progress.Event(progress.Warning, "Immediate warning"),
    progress.Event(progress.Warning, "Deferred warning"),
    progress.Event(progress.Error, "Deferred error"),
  ])
}

pub fn minimal_level_formatter_is_plain_for_non_error_levels_test() {
  should.equal(progress.format_level(progress.InfoLevel, True), "")
  should.equal(progress.format_level(progress.InfoLevel, False), "")
  should.equal(progress.format_level(progress.DebugLevel, False), "debug")
}

pub fn minimal_level_formatter_keeps_icons_for_warn_and_error_test() {
  should.equal(progress.format_level(progress.WarnLevel, False), "⚠ warn")
  should.equal(progress.format_level(progress.ErrorLevel, False), "✖ error")
  should.equal(progress.format_level(progress.FatalLevel, False), "✖ fatal")
}

pub fn format_tty_record_hides_source_and_vertical_bars_test() {
  let entry =
    progress.LogEntry(
      level: progress.WarnLevel,
      logger_name: "check",
      message: "Audit warning",
      metadata: [],
    )
  let line = progress.format_tty_record(entry, False)

  should.equal(string.contains(line, "|"), False)
  should.equal(string.contains(line, "check"), False)
  should.equal(line, "⚠ warn Audit warning")
}

pub fn format_tty_info_record_keeps_message_without_level_prefix_test() {
  let entry =
    progress.LogEntry(
      level: progress.InfoLevel,
      logger_name: "check",
      message: "Starting licence audit",
      metadata: [],
    )
  let line = progress.format_tty_record(entry, False)

  should.equal(line, "Starting licence audit")
}

pub fn format_tty_warning_record_uses_colored_semantic_rendering_test() {
  let entry =
    progress.LogEntry(
      level: progress.WarnLevel,
      logger_name: "check",
      message: "Audit warning",
      metadata: [],
    )
  let line = progress.format_tty_record(entry, True)

  should.equal(string.contains(line, "Audit warning"), True)
  should.equal(string.contains(line, "\u{1b}["), True)
}

pub fn format_standard_record_keeps_category_and_level_test() {
  let entry =
    progress.LogEntry(
      level: progress.InfoLevel,
      logger_name: "report",
      message: "Audit complete",
      metadata: [],
    )
  let line = progress.format_standard_record(entry, False)

  should.equal(string.contains(line, "|"), True)
  should.equal(string.contains(line, "report"), True)
  should.equal(line, "INFO  | report | Audit complete")
  should.equal(string.starts_with(line, "INFO"), True)
}

pub fn metadata_values_are_unambiguous_in_both_record_formats_test() {
  list.each(
    [
      #("token", "token"),
      #("3", "3"),
      #("café", "café"),
      #("", "\"\""),
      #("two words", "\"two words\""),
      #("a=b", "\"a=b\""),
      #("say \"hello\"", "\"say \\\"hello\\\"\""),
      #("\"", "\"\\\"\""),
      #("\\", "\"\\\\\""),
      #("C:\\cache\\", "\"C:\\\\cache\\\\\""),
      #("a\\\" b=c", "\"a\\\\\\\" b=c\""),
      #("literal\\n", "\"literal\\\\n\""),
      #("line\nbreak", "\"line\\nbreak\""),
      #("line\r\nbreak", "\"line\\r\\nbreak\""),
      #("tab\tvalue", "\"tab\\tvalue\""),
      #("\u{b}\u{c}", "\"\\u000B\\f\""),
      #("\u{85}\u{2028}\u{2029}", "\"\\u0085\\u2028\\u2029\""),
    ],
    fn(pair) {
      let entry =
        progress.LogEntry(
          level: progress.InfoLevel,
          logger_name: "check",
          message: "Checking",
          metadata: [
            #("value", pair.0),
            #("_hidden", "not shown"),
            #("next", "ok"),
          ],
        )
      let metadata = "value=" <> pair.1 <> " next=ok"

      should.equal(
        progress.format_tty_record(entry, False),
        "Checking " <> metadata,
      )
      should.equal(
        progress.format_standard_record(entry, False),
        "INFO  | check | Checking | " <> metadata,
      )
    },
  )
}

pub fn capturing_reporter_records_standard_log_events_test() {
  let reporter =
    progress.capturing(progress.Normal, "check")
    |> progress.phase("Starting licence audit")
    |> progress.package_count(3)
    |> progress.success("Audit complete")
    |> progress.fail("Audit failed")
    |> progress.warn("Cache unavailable")

  should.equal(progress.events(reporter), [
    progress.Event(progress.Phase, "Starting licence audit"),
    progress.Event(progress.PackageCount, "Checking Hex package metadata"),
    progress.Event(progress.Success, "Audit complete"),
    progress.Event(progress.Failure, "Audit failed"),
    progress.Event(progress.Warning, "Cache unavailable"),
  ])
}

pub fn quiet_reporter_skips_standard_log_events_test() {
  let reporter =
    progress.capturing(progress.Quiet, "check")
    |> progress.phase("Starting licence audit")
    |> progress.package_count(3)
    |> progress.success("Audit complete")
    |> progress.fail("Audit failed")
    |> progress.warn("Cache unavailable")

  should.equal(progress.events(reporter), [])
}

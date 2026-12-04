import gleam/bit_array
import gleam/list
import licence_audit/cli
import licence_audit/error
import licence_audit/internal/vendor/glint
import tty

@external(erlang, "args_test_ffi", "arguments")
fn arguments(
  plain: List(BitArray),
  is_escript: Bool,
) -> Result(List(String), error.Error)

@external(erlang, "args_test_ffi", "charlist_arguments")
fn charlist_arguments(
  plain: List(String),
  is_escript: Bool,
) -> Result(List(String), error.Error)

pub fn valid_unicode_is_preserved_test() {
  // Include non-BMP and decomposed text: argv must not normalize user paths.
  let plain = ["report", "--manifest=日本語/🦊/cafe\u{301}.toml", ""]
  assert arguments(list.map(plain, bit_array.from_string), False) == Ok(plain)
  assert charlist_arguments(plain, False) == Ok(plain)
}

pub fn invalid_utf8_is_a_typed_usage_error_test() {
  use invalid <- list.each([<<255>>, <<192, 175>>, <<237, 160, 128>>])
  let assert Error(failure) = arguments([invalid], False)
  assert failure == error.Usage("Command-line argument contains invalid UTF-8")
  assert error.exit_code(failure) == 2
}

pub fn incomplete_utf8_is_a_typed_usage_error_test() {
  use incomplete <- list.each([<<194>>, <<226, 130>>, <<240, 159, 166>>])
  let assert Error(failure) = arguments([incomplete], False)
  assert failure
    == error.Usage("Command-line argument contains incomplete UTF-8")
  assert error.exit_code(failure) == 2
}

pub fn malformed_argument_never_returns_partial_success_test() {
  use is_escript <- list.each([False, True])
  use malformed <- list.each([<<255>>, <<226, 130>>])
  // A valid prefix (including a help flag) must not bypass validation.
  let assert Error(error.Usage(_)) =
    arguments(
      [
        <<"licence_audit":utf8>>,
        <<"--help":utf8>>,
        malformed,
        <<"report":utf8>>,
      ],
      is_escript,
    )
  // Nor may an invalid suffix within one argument be silently truncated.
  let assert Error(error.Usage(_)) =
    arguments([<<"valid":utf8, malformed:bits>>], is_escript)
}

pub fn escript_filters_only_its_program_name_test() {
  let plain = ["日本語/🦊", "report", "--manifest=café.toml"]
  let expected = Ok(["report", "--manifest=café.toml"])
  assert arguments(list.map(plain, bit_array.from_string), True) == expected
  assert charlist_arguments(plain, True) == expected
  assert arguments([<<"licence_audit":utf8>>], True) == Ok([])
  // Preserve validation of the program name too, as in the original path.
  let assert Error(error.Usage(_)) =
    arguments([<<255>>, <<"--help":utf8>>], True)
}

pub fn native_keeps_its_first_argument_test() {
  use plain <- list.each([
    ["report", "--manifest=café.toml"],
    ["--help"],
    ["--manifest=café.toml"],
    [""],
  ])
  assert arguments(list.map(plain, bit_array.from_string), False) == Ok(plain)
}

pub fn empty_native_and_escript_arguments_keep_bare_report_test() {
  use is_escript <- list.each([False, True])
  let assert Ok(args) = arguments([], is_escript)
  assert args == []
  let assert Ok(glint.Out(cli.RunReport(_))) =
    cli.execute(args, tty.NoColor, tty.NoColor)
}

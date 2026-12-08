import gleam/bool
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import licence_audit/exception
import licence_audit/path
import licence_audit/spdx_expression
import licence_audit/toml
import simplifile

pub type Policy {
  Policy(
    allow: List(String),
    deny: List(String),
    vuln_severity: Option(String),
    vuln_block_unknown: Bool,
    exceptions: List(exception.Exception),
  )
}

pub type Notices {
  Notices(include: List(String), exclude: List(String))
}

pub fn load_notices(
  project_root: String,
  config_path: Option(String),
  ignore_config: Bool,
) -> Result(Notices, Error) {
  use <- bool.guard(
    when: ignore_config,
    return: Ok(Notices(include: [], exclude: [])),
  )
  use contents <- result.try(case config_path {
    Some(path) -> read_required(path) |> result.map(Some)
    None -> read_optional(path.join(project_root, "gleam.toml"))
  })
  case contents {
    None -> Ok(Notices(include: [], exclude: []))
    Some(input) -> parse_notices(input)
  }
}

pub fn parse_notices(input: String) -> Result(Notices, Error) {
  use document <- result.try(
    toml.parse(input) |> result.replace_error(InvalidToml("Invalid TOML")),
  )
  use notices <- result.try(validate_configuration(document))
  use _ <- result.try(
    case toml.get_table(document, ["tools", "licence_audit"]) {
      Ok(section) -> parse_policy_section(section, document)
      Error(toml.TableLookupMissing) -> parse_policy_section([], document)
      Error(toml.TableLookupNotTable) ->
        Error(InvalidField("tools.licence_audit", "Table"))
    },
  )
  Ok(notices)
}

fn validate_configuration(document: toml.Document) -> Result(Notices, Error) {
  use headers <- result.try(
    toml.table_headers(document)
    |> result.replace_error(InvalidToml("Invalid TOML table header")),
  )
  use _ <- result.try(
    list.try_each(headers, fn(path) {
      case path {
        ["tools", "licence_audit", "notices", "include" as field, ..]
        | ["tools", "licence_audit", "notices", "exclude" as field, ..] ->
          Error(InvalidField("notices." <> field, "List(String)"))
        ["tools", "licence_audit", ..fields] -> validate_key_path(fields)
        _ -> Ok(Nil)
      }
    }),
  )
  use _ <- result.try(
    case toml.get_table(document, ["tools", "licence_audit"]) {
      Error(toml.TableLookupNotTable) ->
        Error(InvalidField("tools.licence_audit", "Table"))
      Error(toml.TableLookupMissing) -> Ok(Nil)
      Ok(section) ->
        list.try_each(section, fn(field) { validate_key_path(field.0) })
    },
  )
  use _ <- result.try(
    case toml.get_table(document, ["tools", "licence_audit", "notices"]) {
      Error(toml.TableLookupMissing) -> Ok(Nil)
      Error(toml.TableLookupNotTable) -> Error(InvalidField("notices", "Table"))
      Ok(section) ->
        list.try_each(section, fn(field) {
          validate_key_path(["notices", ..field.0])
        })
    },
  )
  use include <- result.try(notices_string_list(document, "include"))
  use exclude <- result.try(notices_string_list(document, "exclude"))
  Ok(Notices(include:, exclude:))
}

fn validate_key_path(path: List(String)) -> Result(Nil, Error) {
  case path {
    ["notices", field, ..rest] ->
      case field {
        "include" | "exclude" ->
          case rest {
            [] -> Ok(Nil)
            _ -> Error(InvalidField("notices." <> field, "List(String)"))
          }
        _ -> Error(UnknownField("notices." <> field))
      }
    [field, ..] ->
      case
        list.contains(
          [
            "allow", "deny", "vuln_severity", "vuln_block_unknown", "exceptions",
            "notices",
          ],
          field,
        )
      {
        True -> Ok(Nil)
        False -> Error(UnknownField(field))
      }
    [] -> Ok(Nil)
  }
}

fn notices_string_list(
  document: toml.Document,
  field: String,
) -> Result(List(String), Error) {
  case toml.get(document, ["tools", "licence_audit", "notices", field]) {
    Error(_) -> Ok([])
    Ok(value) ->
      optional_string_list([#([field], value)], field)
      |> result.replace_error(InvalidField("notices." <> field, "List(String)"))
  }
}

pub type LoadOptions {
  LoadOptions(
    config_path: Option(String),
    project_root: String,
    allow_licences: List(String),
    deny_licences: List(String),
    vuln_severity: Option(String),
    vuln_block_unknown: Option(Bool),
    ignore_config: Bool,
    check: Bool,
  )
}

pub type Error {
  InvalidToml(String)
  MissingPolicy
  MissingPolicySection(path: String)
  InvalidField(field: String, expected: String)
  UnknownField(String)
  InvalidLicenceIdentifier(field: String, value: String)
  InvalidException(String)
  FileReadError(String)
}

pub fn load(options: LoadOptions) -> Result(Policy, Error) {
  let cli_policy =
    Policy(
      allow: options.allow_licences,
      deny: options.deny_licences,
      vuln_severity: options.vuln_severity,
      vuln_block_unknown: option.unwrap(options.vuln_block_unknown, False),
      exceptions: [],
    )

  use <- bool.guard(when: options.ignore_config, return: validate(cli_policy))

  case load_file_policy(options) {
    Error(error) -> Error(error)
    Ok(Some(file_policy)) -> merge(file_policy, options)
    Ok(None) ->
      case options.check && is_empty(cli_policy) {
        True -> Error(MissingPolicy)
        False -> validate(cli_policy)
      }
  }
}

/// Vulnerability gates accept valid configuration without a licence section,
/// including an explicitly selected file. All supplied settings are validated.
pub fn load_vulns(options: LoadOptions) -> Result(Policy, Error) {
  case load(LoadOptions(..options, check: False)) {
    Error(MissingPolicySection(_)) ->
      load(LoadOptions(..options, check: False, ignore_config: True))
    Ok(loaded) -> Ok(loaded)
    Error(error) -> Error(error)
  }
}

pub fn parse(input: String) -> Result(Policy, Error) {
  case toml.parse(input) {
    Error(_) -> Error(InvalidToml("Invalid TOML"))
    Ok(document) -> {
      use _ <- result.try(validate_configuration(document))
      case toml.get_table(document, ["tools", "licence_audit"]) {
        Error(toml.TableLookupMissing) ->
          // An empty child table may not appear in Tomlet's parent lookup.
          case parse_policy_section([], document) {
            Error(error) -> Error(error)
            Ok(_) -> Error(MissingPolicy)
          }
        Error(toml.TableLookupNotTable) ->
          Error(InvalidField(field: "tools.licence_audit", expected: "Table"))
        Ok(section) -> parse_policy_section(section, document)
      }
    }
  }
}

fn validate_policy_headers(headers: List(List(String))) -> Result(Nil, Error) {
  list.try_each(headers, fn(path) {
    case path {
      ["tools", "licence_audit", "allow" as field, ..]
      | ["tools", "licence_audit", "deny" as field, ..] ->
        Error(InvalidField(field: field, expected: "List(String)"))
      ["tools", "licence_audit", "vuln_severity", ..] ->
        Error(InvalidField(field: "vuln_severity", expected: "String"))
      ["tools", "licence_audit", "vuln_block_unknown", ..] ->
        Error(InvalidField(field: "vuln_block_unknown", expected: "Bool"))
      ["tools", "licence_audit", "exceptions", _, ..] ->
        Error(InvalidException(
          string.join(list.drop(path, 2), ".")
          <> ": nested exception fields are not supported",
        ))
      _ -> Ok(Nil)
    }
  })
}

pub fn merge(
  file_policy: Policy,
  options: LoadOptions,
) -> Result(Policy, Error) {
  // CLI vuln_severity overrides config when present.
  let resolved_severity = case options.vuln_severity {
    Some(_) -> options.vuln_severity
    None -> file_policy.vuln_severity
  }

  Policy(
    allow: list.unique(list.append(file_policy.allow, options.allow_licences)),
    deny: list.unique(list.append(file_policy.deny, options.deny_licences)),
    vuln_severity: resolved_severity,
    vuln_block_unknown: option.unwrap(
      options.vuln_block_unknown,
      file_policy.vuln_block_unknown,
    ),
    exceptions: file_policy.exceptions,
  )
  |> validate
}

fn load_file_policy(options: LoadOptions) -> Result(Option(Policy), Error) {
  case options.config_path {
    None -> load_project_policy(options.project_root)
    Some(path) -> {
      use contents <- result.try(read_required(path))
      case parse(contents) {
        Ok(policy) -> Ok(Some(policy))
        Error(MissingPolicy) -> Error(MissingPolicySection(path))
        Error(error) -> Error(error)
      }
    }
  }
}

fn load_project_policy(project_root: String) -> Result(Option(Policy), Error) {
  let gleam_toml_path = path.join(project_root, "gleam.toml")

  case read_optional(gleam_toml_path) {
    Error(error) -> Error(error)
    Ok(None) -> Ok(None)
    Ok(Some(contents)) -> {
      case parse(contents) {
        Ok(policy) -> Ok(Some(policy))
        Error(MissingPolicy) -> Ok(None)
        Error(error) -> Error(error)
      }
    }
  }
}

fn read_required(path: String) -> Result(String, Error) {
  case simplifile.read(from: path) {
    Ok(contents) -> Ok(contents)
    Error(_) -> Error(FileReadError(path))
  }
}

fn read_optional(path: String) -> Result(Option(String), Error) {
  case simplifile.is_file(path) {
    Ok(True) -> {
      case read_required(path) {
        Ok(contents) -> Ok(Some(contents))
        Error(error) -> Error(error)
      }
    }
    Ok(False) -> Ok(None)
    Error(_) -> Error(FileReadError(path))
  }
}

fn parse_policy_section(
  section: toml.Entry,
  document: toml.Document,
) -> Result(Policy, Error) {
  // Tomlet exposes subtable fields in the parent, not in array-of-table items.
  use _ <- result.try(
    list.try_each(section, fn(field) {
      case field.0 {
        ["exceptions", _, _, ..] ->
          Error(InvalidException(
            string.join(field.0, ".")
            <> ": nested exception fields are not supported",
          ))
        _ -> Ok(Nil)
      }
    }),
  )
  use headers <- result.try(
    toml.table_headers(document)
    |> result.replace_error(InvalidToml("Invalid TOML table header")),
  )
  use _ <- result.try(validate_policy_headers(headers))
  // Resolve reserved values by document path, not flattened parent entry keys.
  let section =
    list.filter_map(
      ["allow", "deny", "vuln_severity", "vuln_block_unknown"],
      fn(field) {
        toml.get(document, ["tools", "licence_audit", field])
        |> result.map(fn(value) { #([field], value) })
      },
    )
  use allow <- result.try(optional_string_list(section, "allow"))
  use deny <- result.try(optional_string_list(section, "deny"))
  use severity <- result.try(optional_string(section, "vuln_severity"))
  use block_unknown <- result.try(optional_bool(section, "vuln_block_unknown"))
  use exceptions <- result.try(parse_exceptions(document))
  validate(Policy(
    allow: allow,
    deny: deny,
    vuln_severity: severity,
    vuln_block_unknown: block_unknown,
    exceptions: exceptions,
  ))
}

fn parse_exceptions(
  document: toml.Document,
) -> Result(List(exception.Exception), Error) {
  case toml.get_array(document, ["tools", "licence_audit", "exceptions"]) {
    Error(toml.ArrayMissing) -> Ok([])
    Error(toml.ArrayNotArray) ->
      Error(InvalidException("exceptions must be an array of tables"))
    Ok(values) -> {
      list.index_map(values, fn(value, index) { #(value, index + 1) })
      |> list.try_map(fn(pair) {
        let #(value, number) = pair
        use table <- result.try(
          toml.as_table(value)
          |> result.replace_error(InvalidException(
            "exceptions[" <> int.to_string(number) <> "] must be a table",
          )),
        )
        exception.parse(table, number)
        |> result.map_error(fn(exception_error) {
          InvalidException(
            "exceptions["
            <> int.to_string(number)
            <> "]: "
            <> exception.describe_error(exception_error),
          )
        })
      })
    }
  }
}

fn optional_bool(section: toml.Entry, field: String) -> Result(Bool, Error) {
  case toml.field(section, field) {
    Error(_) -> Ok(False)
    Ok(value) ->
      case toml.as_bool(value) {
        Error(_) -> Error(InvalidField(field: field, expected: "Bool"))
        Ok(value) -> Ok(value)
      }
  }
}

fn optional_string(
  section: toml.Entry,
  field: String,
) -> Result(Option(String), Error) {
  case toml.field(section, field) {
    Error(_) -> Ok(None)
    Ok(value) ->
      case toml.as_string(value) {
        Error(_) -> Error(InvalidField(field: field, expected: "String"))
        Ok(s) -> Ok(Some(s))
      }
  }
}

fn optional_string_list(
  section: toml.Entry,
  field: String,
) -> Result(List(String), Error) {
  case toml.field(section, field) {
    Error(_) -> Ok([])
    Ok(value) -> {
      case toml.as_array(value) {
        Error(_) -> Error(InvalidField(field: field, expected: "List(String)"))
        Ok(values) ->
          list.try_map(values, fn(value) {
            toml.as_string(value)
            |> result.replace_error(InvalidField(
              field: field,
              expected: "List(String)",
            ))
          })
      }
    }
  }
}

pub fn validate(policy: Policy) -> Result(Policy, Error) {
  use _ <- result.try(
    exception.validate_unique(policy.exceptions)
    |> result.map_error(exception.describe_error)
    |> result.map_error(InvalidException),
  )
  use _ <- result.try(
    list.try_each([#("allow", policy.allow), #("deny", policy.deny)], fn(entry) {
      let #(field, licences) = entry
      validate_licence_list(field, licences) |> result.map(fn(_) { Nil })
    }),
  )
  validate_vuln_severity(policy)
}

pub fn validate_licence_list(
  field: String,
  licences: List(String),
) -> Result(List(String), Error) {
  use _ <- result.try(
    list.try_each(licences, fn(licence) {
      spdx_expression.parse(licence)
      |> result.replace_error(InvalidLicenceIdentifier(field, licence))
      |> result.map(fn(_) { Nil })
    }),
  )
  Ok(licences)
}

fn validate_vuln_severity(policy: Policy) -> Result(Policy, Error) {
  case policy.vuln_severity {
    None -> Ok(policy)
    Some(value) -> {
      case list.contains(["low", "medium", "high", "critical"], value) {
        True -> Ok(policy)
        False ->
          Error(InvalidField(
            field: "vuln_severity",
            expected: "low|medium|high|critical",
          ))
      }
    }
  }
}

fn is_empty(policy: Policy) -> Bool {
  policy.allow == []
  && policy.deny == []
  && policy.vuln_severity == None
  && !policy.vuln_block_unknown
}

import filepath
import gleam/dict.{type Dict}
import gleam/json
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import licence_audit/path
import licence_audit/toml.{type Document, type Value}
import simplifile

/// Whether a package is part of the production dependency tree (`Prod`) or only
/// reachable through development dependencies (`Dev`). Prod wins: a package
/// reachable from any production direct dependency is `Prod`.
pub type Scope {
  Prod
  Dev
}

pub type Package {
  Package(
    name: String,
    version: String,
    requirements: List(String),
    outer_checksum: String,
  )
}

/// A node in the full dependency graph. Includes non-Hex packages so that
/// dependency paths can render correctly through git/path deps even though
/// those packages are not audited for licences.
pub type GraphNode {
  GraphNode(name: String, requirements: List(String))
}

pub type LockedPackages {
  LockedPackages(
    packages: List(Package),
    skipped_packages: List(SkippedPackage),
    direct_names: List(String),
    graph: List(GraphNode),
  )
}

/// A package present in the lockfile but excluded from licence auditing
/// because it isn't sourced from Hex (e.g. git or path deps). Still surfaced
/// in the dependency tree so the structure of the graph is visible.
pub type SkippedPackage {
  SkippedPackage(
    name: String,
    version: String,
    source: String,
    requirements: List(String),
  )
}

pub type Error {
  InvalidToml(String)
  MissingPackages
  InvalidPackageField(package: String, field: String, expected: String)
  MissingDependency(package: String, dependency: String)
  FileReadError(String)
  InvalidProductionConfiguration(path: String)
  ProductionConfigurationReadFailed(path: String, reason: simplifile.FileError)
  ManifestNotFound(directory: String, filename: String)
}

pub type Provenance {
  /// Hex lockfile entry. `outer_checksum` is the SHA-256 of the tarball as
  /// shipped by Hex. `inner_checksum`, when present, is the SHA-256 of the
  /// contents inside the tarball: Gleam's current `manifest.toml` does not
  /// record it, but the field is accepted for forward compatibility with
  /// future lockfile formats so the SBOM can surface both checksums.
  HexProvenance(outer_checksum: String, inner_checksum: Option(String))
  GitProvenance(repo: String, commit: String, path: Option(String))
  PathProvenance(path: String)
  UnknownProvenance(source: String)
}

pub type SbomEntry {
  SbomEntry(
    name: String,
    version: String,
    requirements: List(String),
    provenance: Provenance,
  )
}

pub type SbomManifest {
  SbomManifest(entries: List(SbomEntry), root_requirements: List(String))
}

pub fn sbom_entries(input: String) -> Result(SbomManifest, Error) {
  parse_entries(input, decode_sbom_entry)
}

fn parse_entries(
  input: String,
  decode_entry: fn(Value) -> Result(SbomEntry, Error),
) -> Result(SbomManifest, Error) {
  case toml.parse(input) {
    Error(_) -> Error(InvalidToml("Invalid TOML"))
    Ok(document) -> sbom_entries_from_document(document, decode_entry)
  }
}

fn sbom_entries_from_document(
  document: Document,
  decode_entry: fn(Value) -> Result(SbomEntry, Error),
) -> Result(SbomManifest, Error) {
  case toml.get_array(document, ["packages"]) {
    Error(toml.ArrayMissing) -> Error(MissingPackages)
    Error(toml.ArrayNotArray) ->
      Error(InvalidPackageField("<manifest>", "packages", "Array"))
    Ok(packages) -> {
      let direct_names = decode_direct_names(document)
      use entries <- result.try(list.try_map(packages, decode_entry))
      Ok(SbomManifest(entries: entries, root_requirements: direct_names))
    }
  }
}

pub fn load_sbom(path: String) -> Result(SbomManifest, Error) {
  use contents <- result.try(read_manifest(path))
  sbom_entries(contents)
}

/// Load vulnerability identities without requiring archive checksums. Missing
/// source fields affect only that entry, not valid provenance elsewhere.
/// Reject missing dependency targets before callers select a scope.
pub fn load_vulns(path: String) -> Result(SbomManifest, Error) {
  use contents <- result.try(read_manifest(path))
  use locked <- result.try(parse_entries(contents, decode_vuln_entry))
  use _ <- result.try(validate_graph(
    list.map(locked.entries, fn(entry) {
      GraphNode(entry.name, entry.requirements)
    }),
    locked.root_requirements,
  ))
  Ok(locked)
}

/// Require every root and package dependency target in the full locked graph.
pub fn validate_graph(
  graph: List(GraphNode),
  direct_names: List(String),
) -> Result(Nil, Error) {
  let names = dict.from_list(list.map(graph, fn(node) { #(node.name, Nil) }))
  use _ <- result.try(validate_requirements("root", direct_names, names))
  list.try_each(graph, fn(node) {
    validate_requirements(node.name, node.requirements, names)
  })
}

fn validate_requirements(
  package: String,
  requirements: List(String),
  names: Dict(String, Nil),
) -> Result(Nil, Error) {
  list.try_each(requirements, fn(name) {
    dict.get(names, name)
    |> result.replace_error(MissingDependency(package, name))
  })
}

/// Resolve directory inputs before deriving the project root or configuration.
pub fn resolve_path(input: String) -> String {
  case simplifile.file_info(input) {
    Ok(info) ->
      case simplifile.file_info_type(info) {
        simplifile.Directory -> path.join(input, "manifest.toml")
        simplifile.File | simplifile.Symlink | simplifile.Other -> input
      }
    // The subsequent read is authoritative for missing and unreadable inputs.
    Error(_) -> input
  }
}

fn read_manifest(input: String) -> Result(String, Error) {
  let manifest_path = resolve_path(input)
  case simplifile.read(from: manifest_path) {
    Ok(contents) -> Ok(contents)
    Error(simplifile.Enoent) ->
      case has_directory_ancestor(path.dirname(manifest_path)) {
        True ->
          Error(ManifestNotFound(
            path.dirname(manifest_path),
            manifest_path
              |> filepath.split
              |> list.last
              |> result.unwrap(manifest_path),
          ))
        False -> Error(FileReadError(manifest_path))
      }
    Error(_) -> Error(FileReadError(manifest_path))
  }
}

fn has_directory_ancestor(directory: String) -> Bool {
  case simplifile.file_info(directory) {
    Ok(info) -> simplifile.file_info_type(info) == simplifile.Directory
    // Windows can report Enoent for a file used as an ancestor directory.
    Error(simplifile.Enoent) -> {
      let parent = path.dirname(directory)
      case parent == directory {
        True -> False
        False -> has_directory_ancestor(parent)
      }
    }
    Error(_) -> False
  }
}

fn decode_vuln_entry(package: Value) -> Result(SbomEntry, Error) {
  use #(raw, table) <- result.try(decode_package(package))
  let provenance = case decode_provenance(raw.source, table, raw.name) {
    Ok(provenance) -> provenance
    Error(_) ->
      case raw.source {
        "hex" -> HexProvenance(outer_checksum: "", inner_checksum: None)
        other -> UnknownProvenance(source: other)
      }
  }
  Ok(SbomEntry(
    name: raw.name,
    version: raw.version,
    requirements: raw.requirements,
    provenance: provenance,
  ))
}

fn decode_sbom_entry(package: Value) -> Result(SbomEntry, Error) {
  use #(raw, table) <- result.try(decode_package(package))
  use provenance <- result.try(decode_provenance(raw.source, table, raw.name))
  Ok(SbomEntry(
    name: raw.name,
    version: raw.version,
    requirements: raw.requirements,
    provenance: provenance,
  ))
}

fn decode_provenance(
  source: String,
  table: toml.Entry,
  package_name: String,
) -> Result(Provenance, Error) {
  case source {
    "hex" -> {
      use checksum <- result.try(required_checksum(
        table,
        "outer_checksum",
        package_name,
      ))
      use inner <- result.try(case toml.field(table, "inner_checksum") {
        Ok(_) ->
          required_checksum(table, "inner_checksum", package_name)
          |> result.map(Some)
        Error(_) -> Ok(None)
      })
      Ok(HexProvenance(outer_checksum: checksum, inner_checksum: inner))
    }
    "git" -> {
      use repo <- result.try(required_string(table, "repo", package_name))
      use commit <- result.try(required_string(table, "commit", package_name))
      use path <- result.try(git_path(table, package_name))
      Ok(GitProvenance(repo: repo, commit: commit, path: path))
    }
    "local" | "path" -> {
      use path <- result.try(required_string(table, "path", package_name))
      Ok(PathProvenance(path: path))
    }
    other -> Ok(UnknownProvenance(source: other))
  }
}

fn git_path(
  table: toml.Entry,
  package_name: String,
) -> Result(Option(String), Error) {
  use path <- result.try(case toml.field(table, "path") {
    Error(_) -> Ok(None)
    Ok(value) ->
      toml.as_string(value)
      |> result.map(Some)
      |> result.replace_error(InvalidPackageField(
        package_name,
        "path",
        "String",
      ))
  })
  use _ <- result.try(
    git_subdirectory(path)
    |> result.replace_error(InvalidPackageField(
      package_name,
      "path",
      "relative package directory without parent traversal",
    )),
  )
  Ok(path)
}

/// Normalize only for lookup; Git provenance retains the manifest spelling.
pub fn git_subdirectory(path: Option(String)) -> Result(String, Nil) {
  case path {
    None -> Ok("")
    Some(path) -> {
      let parts = string.split(path, "/")
      case
        string.starts_with(path, "/")
        || string.contains(path, "\\")
        || string.contains(path, ":")
        || list.contains(parts, "..")
      {
        True -> Error(Nil)
        False ->
          Ok(
            parts
            |> list.filter(fn(part) { part != "" && part != "." })
            |> string.join("/"),
          )
      }
    }
  }
}

pub fn git_source_identity(
  repo: String,
  commit: String,
  path: Option(String),
) -> String {
  let directory = case path {
    None -> ""
    Some(path) -> ":path:" <> json.to_string(json.string(path))
  }
  "git:" <> repo <> "@" <> commit <> directory
}

pub fn immutable_metadata_key(entry: SbomEntry) -> Result(String, Nil) {
  case entry.provenance {
    HexProvenance(checksum, _) ->
      Ok(
        entry.name
        <> "@"
        <> entry.version
        <> "@hex:"
        <> string.uppercase(checksum),
      )
    GitProvenance(repo, commit, path) ->
      Ok(
        entry.name
        <> "@"
        <> entry.version
        <> "@"
        <> git_source_identity(repo, commit, path),
      )
    PathProvenance(_) | UnknownProvenance(_) -> Error(Nil)
  }
}

type RawPackage {
  RawPackage(
    name: String,
    version: String,
    source: String,
    requirements: List(String),
    outer_checksum: String,
  )
}

pub fn load(path: String) -> Result(LockedPackages, Error) {
  use contents <- result.try(read_manifest(path))
  parse(contents)
}

pub fn parse(input: String) -> Result(LockedPackages, Error) {
  case toml.parse(input) {
    Error(_) -> Error(InvalidToml("Invalid TOML"))
    Ok(document) -> {
      case toml.get_array(document, ["packages"]) {
        Error(toml.ArrayMissing) -> Error(MissingPackages)
        Error(toml.ArrayNotArray) ->
          Error(InvalidPackageField("<manifest>", "packages", "Array"))
        Ok(packages) -> {
          use raw_packages <- result.try(list.try_map(
            packages,
            decode_audit_package,
          ))
          let direct_names = decode_direct_names(document)
          let locked = build_locked(raw_packages, direct_names)
          use _ <- result.try(validate_graph(locked.graph, direct_names))
          Ok(locked)
        }
      }
    }
  }
}

fn build_locked(
  raw_packages: List(RawPackage),
  direct_names: List(String),
) -> LockedPackages {
  let #(hex_packages, skipped_pkgs, graph) =
    list.fold(raw_packages, #([], [], []), fn(acc, raw) {
      let #(hex_acc, skipped_pkgs_acc, graph_acc) = acc
      let node = GraphNode(name: raw.name, requirements: raw.requirements)
      case raw.source {
        "hex" -> {
          let package =
            Package(
              name: raw.name,
              version: raw.version,
              requirements: raw.requirements,
              outer_checksum: raw.outer_checksum,
            )
          #([package, ..hex_acc], skipped_pkgs_acc, [node, ..graph_acc])
        }
        _ -> {
          let skipped_pkg =
            SkippedPackage(
              name: raw.name,
              version: raw.version,
              source: raw.source,
              requirements: raw.requirements,
            )
          #(hex_acc, [skipped_pkg, ..skipped_pkgs_acc], [node, ..graph_acc])
        }
      }
    })

  LockedPackages(
    packages: list.reverse(hex_packages),
    skipped_packages: list.reverse(skipped_pkgs),
    direct_names: direct_names,
    graph: list.reverse(graph),
  )
}

/// Compute the shortest dependency path from any direct dependency to every
/// reachable package in the locked graph.
///
/// The path is inclusive of both endpoints: for a direct dependency `A`, the
/// path is `["A"]`; for a transitive `C` reached via `A -> B -> C`, the path
/// is `["A", "B", "C"]`. Multi-source BFS from all direct deps guarantees
/// shortest length. Equal-length ties follow direct dependency order
/// (alphabetical for parsed manifests), then each node's requirements order.
///
/// Packages with no incoming edges from a direct dep (orphans, which a
/// well-formed lockfile should not contain) are omitted.
pub fn dep_paths(locked: LockedPackages) -> Dict(String, List(String)) {
  dep_paths_from(locked, locked.direct_names)
}

/// Compute shortest paths from the given direct dependency roots, retaining
/// non-Hex nodes in the graph.
pub fn dep_paths_from(
  locked: LockedPackages,
  direct_names: List(String),
) -> Dict(String, List(String)) {
  let edges =
    list.fold(locked.graph, dict.new(), fn(acc, node) {
      dict.insert(acc, node.name, node.requirements)
    })

  let nodes =
    list.fold(locked.graph, dict.new(), fn(acc, node) {
      dict.insert(acc, node.name, Nil)
    })

  let sources =
    list.filter(direct_names, fn(name) { dict.has_key(nodes, name) })

  let visited =
    list.fold(sources, dict.new(), fn(acc, name) { dict.insert(acc, name, Nil) })

  let #(visited, parents) = bfs_loop(sources, edges, visited, dict.new())

  dict.keys(visited)
  |> list.fold(dict.new(), fn(acc, name) {
    dict.insert(acc, name, reconstruct_path(name, parents, []))
  })
}

/// Parse the names of direct production dependencies from `gleam.toml` source:
/// the keys of the `[dependencies]` table, or an empty list if it is absent.
/// Return `Error(Nil)` for invalid TOML or a dependencies value that is not a
/// table.
pub fn prod_direct_names(gleam_toml: String) -> Result(List(String), Nil) {
  use document <- result.try(toml.parse(gleam_toml))
  case toml.get_table(document, ["dependencies"]) {
    Error(toml.TableLookupMissing) -> Ok([])
    Error(toml.TableLookupNotTable) -> Error(Nil)
    Ok(_) -> toml.table_keys(document, ["dependencies"])
  }
}

/// Use all direct dependencies only when the project's gleam.toml is missing.
pub fn resolve_prod_seed(
  project_root: String,
  all_direct: List(String),
) -> Result(List(String), Error) {
  let path = path.join(project_root, "gleam.toml")
  case simplifile.read(from: path) {
    Ok(contents) ->
      prod_direct_names(contents)
      |> result.replace_error(InvalidProductionConfiguration(path))
    Error(simplifile.Enoent) -> Ok(all_direct)
    Error(reason) -> Error(ProductionConfigurationReadFailed(path, reason))
  }
}

/// Classify every package in the locked graph as `Prod` or `Dev`, seeded from
/// the production direct dependency names.
pub fn dep_scopes(
  locked: LockedPackages,
  prod_direct_names: List(String),
) -> Dict(String, Scope) {
  scope_map(graph_pairs(locked.graph), prod_direct_names)
}

/// Classify every entry in an SBOM manifest graph (used by `sbom` and `vulns`).
pub fn sbom_scopes(
  manifest: SbomManifest,
  prod_direct_names: List(String),
) -> Dict(String, Scope) {
  let pairs =
    list.map(manifest.entries, fn(entry) { #(entry.name, entry.requirements) })
  scope_map(pairs, prod_direct_names)
}

/// String label for a scope, used in SBOM properties and CLI output.
pub fn scope_label(scope: Scope) -> String {
  case scope {
    Prod -> "prod"
    Dev -> "dev"
  }
}

fn graph_pairs(graph: List(GraphNode)) -> List(#(String, List(String))) {
  list.map(graph, fn(node) { #(node.name, node.requirements) })
}

/// Multi-source BFS over `pairs` from the production sources; every reachable
/// node is `Prod`, every other node is `Dev`.
fn scope_map(
  pairs: List(#(String, List(String))),
  prod_direct_names: List(String),
) -> Dict(String, Scope) {
  let edges =
    list.fold(pairs, dict.new(), fn(acc, pair) {
      dict.insert(acc, pair.0, pair.1)
    })
  let nodes =
    list.fold(pairs, dict.new(), fn(acc, pair) { dict.insert(acc, pair.0, Nil) })
  let sources =
    list.filter(prod_direct_names, fn(name) { dict.has_key(nodes, name) })
  let visited =
    list.fold(sources, dict.new(), fn(acc, name) { dict.insert(acc, name, Nil) })
  let #(prod_set, _parents) = bfs_loop(sources, edges, visited, dict.new())
  list.fold(pairs, dict.new(), fn(acc, pair) {
    let scope = case dict.has_key(prod_set, pair.0) {
      True -> Prod
      False -> Dev
    }
    dict.insert(acc, pair.0, scope)
  })
}

fn bfs_loop(
  frontier: List(String),
  edges: Dict(String, List(String)),
  visited: Dict(String, Nil),
  parents: Dict(String, String),
) -> #(Dict(String, Nil), Dict(String, String)) {
  case frontier {
    [] -> #(visited, parents)
    _ -> {
      let #(next_rev, visited, parents) =
        list.fold(frontier, #([], visited, parents), fn(acc, node) {
          let #(next, visited, parents) = acc
          let children = case dict.get(edges, node) {
            Ok(reqs) -> reqs
            Error(_) -> []
          }
          visit_children(node, children, #(next, visited, parents))
        })
      bfs_loop(list.reverse(next_rev), edges, visited, parents)
    }
  }
}

/// Visit each child of `node`, queueing and recording any not yet seen.
/// Threads the BFS accumulator `#(next_frontier, visited, parents)`.
fn visit_children(
  node: String,
  children: List(String),
  acc: #(List(String), Dict(String, Nil), Dict(String, String)),
) -> #(List(String), Dict(String, Nil), Dict(String, String)) {
  list.fold(children, acc, fn(inner, child) {
    let #(next, visited, parents) = inner
    case dict.has_key(visited, child) {
      True -> #(next, visited, parents)
      False -> #(
        [child, ..next],
        dict.insert(visited, child, Nil),
        dict.insert(parents, child, node),
      )
    }
  })
}

fn reconstruct_path(
  name: String,
  parents: Dict(String, String),
  acc: List(String),
) -> List(String) {
  case dict.get(parents, name) {
    Error(_) -> [name, ..acc]
    Ok(parent) -> reconstruct_path(parent, parents, [name, ..acc])
  }
}

fn decode_direct_names(document: Document) -> List(String) {
  case toml.table_keys(document, ["requirements"]) {
    Ok(keys) -> list.sort(keys, by: string.compare)
    Error(_) -> []
  }
}

fn decode_package(package: Value) -> Result(#(RawPackage, toml.Entry), Error) {
  case toml.as_table(package) {
    Error(_) ->
      Error(InvalidPackageField(
        package: "<unknown>",
        field: "package",
        expected: "Table",
      ))

    Ok(package) -> {
      use source <- result.try(required_string(package, "source", "<unknown>"))
      use name <- result.try(required_string(package, "name", "<unknown>"))
      use version <- result.try(required_string(package, "version", name))
      use requirements <- result.try(optional_string_list(
        package,
        "requirements",
        name,
      ))
      Ok(#(
        RawPackage(
          name: name,
          version: version,
          source: source,
          requirements: requirements,
          outer_checksum: "",
        ),
        package,
      ))
    }
  }
}

fn decode_audit_package(package: Value) -> Result(RawPackage, Error) {
  use #(raw, table) <- result.try(decode_package(package))
  case raw.source {
    "hex" -> {
      use checksum <- result.try(required_checksum(
        table,
        "outer_checksum",
        raw.name,
      ))
      Ok(RawPackage(..raw, outer_checksum: checksum))
    }
    _ -> Ok(raw)
  }
}

fn optional_string_list(
  package: toml.Entry,
  field: String,
  package_name: String,
) -> Result(List(String), Error) {
  case toml.field(package, field) {
    Error(_) -> Ok([])
    Ok(value) ->
      case toml.as_array(value) {
        Error(_) ->
          Error(InvalidPackageField(
            package: package_name,
            field: field,
            expected: "Array",
          ))
        Ok(items) ->
          list.try_map(items, fn(item) {
            toml.as_string(item)
            |> result.replace_error(InvalidPackageField(
              package: package_name,
              field: field,
              expected: "String",
            ))
          })
      }
  }
}

fn required_checksum(
  package: toml.Entry,
  field: String,
  package_name: String,
) -> Result(String, Error) {
  use checksum <- result.try(required_string(package, field, package_name))
  case
    string.length(checksum) == 64
    && list.all(string.to_graphemes(string.lowercase(checksum)), fn(character) {
      string.contains("0123456789abcdef", character)
    })
  {
    True -> Ok(checksum)
    False ->
      Error(InvalidPackageField(
        package_name,
        field,
        "SHA-256 checksum (64 hexadecimal characters)",
      ))
  }
}

fn required_string(
  package: toml.Entry,
  field: String,
  package_name: String,
) -> Result(String, Error) {
  case toml.field(package, field) {
    Error(_) ->
      Error(InvalidPackageField(
        package: package_name,
        field: field,
        expected: "String",
      ))

    Ok(value) -> {
      case toml.as_string(value) {
        Ok(value) -> Ok(value)
        Error(_) ->
          Error(InvalidPackageField(
            package: package_name,
            field: field,
            expected: "String",
          ))
      }
    }
  }
}

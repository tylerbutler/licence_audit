"""Stage and publish only the reviewed rc.4 Hex package and documentation."""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import tarfile
import time
import tomllib
import urllib.error
import urllib.request
import zipfile


REPO = "tylerbutler/licence_audit"
NAME = "licence_audit"
VERSION = "1.0.0-rc.4"
TAG = "v" + VERSION
SHA = "e658c1386a1c4b07a0e59e4d81111dfde5b2c2d8"
TAG_OBJECT = "954afa094b677b105d211367e8b89b7257efb86c"
WORKFLOW = ".github/workflows/recover-hex.yml"
API = f"https://hex.pm/api/packages/{NAME}/releases/{VERSION}"
PACKAGE_URL = f"https://repo.hex.pm/tarballs/{NAME}-{VERSION}.tar"
DOCS_URL = f"https://repo.hex.pm/docs/{NAME}-{VERSION}.tar.gz"
FILES = {"package.tar", "docs.tar.gz", "candidate.json"}
LIMIT = 64 * 1024 * 1024


class PendingState(RuntimeError):
    """Registry and distribution have not yet reached the same state."""


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def sha256(value):
    require(re.fullmatch(r"[0-9a-f]{64}", value or ""), "Invalid SHA-256")
    return value


def positive_id(value):
    require(re.fullmatch(r"[1-9][0-9]*", str(value or "")), "Invalid Actions ID")
    return int(value)


def identity(tag, source_sha, workflow_sha):
    require(tag == TAG and source_sha == SHA, "Only the original rc.4 release is supported")
    require(re.fullmatch(r"[0-9a-f]{40}", workflow_sha or ""), "Missing recovery workflow SHA")


def gh(path, binary=False):
    result = subprocess.run(
        ["gh", "api", f"repos/{REPO}/{path}"], capture_output=True, check=False
    )
    require(result.returncode == 0, f"GitHub read failed: {path}")
    require(len(result.stdout) <= LIMIT, "GitHub response exceeds size limit")
    return result.stdout if binary else json.loads(result.stdout)


def release_snapshot():
    tag = gh(f"git/ref/tags/{TAG}")["object"]
    require(tag["sha"] == TAG_OBJECT and tag["type"] == "tag",
            "The original annotated release tag changed")
    target = gh(f"git/tags/{TAG_OBJECT}")["object"]
    require(target["sha"] == SHA and target["type"] == "commit", "Release SHA changed")
    release = gh(f"releases/tags/{TAG}")
    require(not release["draft"] and release["prerelease"], "Release channel changed")
    assets = sorted(
        [{key: asset[key] for key in ("id", "name", "size", "digest")}
         for asset in release["assets"]],
        key=lambda asset: asset["name"],
    )
    require(len(assets) == 15 and all(asset["digest"] for asset in assets),
            "Expected complete GitHub release assets")
    return {"release_id": release["id"], "assets": assets, "tag_object": TAG_OBJECT}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


def http(url, data=None, docs=False):
    headers = {"User-Agent": "licence_audit-hex-recovery", "Accept": "application/json"}
    if data is not None:
        require(url in ("https://hex.pm/api/publish?replace=false", API + "/docs"),
                "Invalid upload endpoint")
        key = os.environ.get("HEXPM_API_KEY")
        require(bool(key), "HEXPM_API_KEY is required for the approved upload")
        headers.update({"Authorization": key, "Content-Type": "application/x-tar"})
        if docs:
            headers["Content-Encoding"] = "x-gzip"
    request = urllib.request.Request(url, data=data, headers=headers)
    try:
        with urllib.request.build_opener(NoRedirect()).open(request, timeout=30) as response:
            body = response.read(LIMIT + 1)
            require(len(body) <= LIMIT, "Hex response exceeds size limit")
            if data is not None:
                require(response.status in ((201,) if docs else (200, 201)),
                        "Upload returned an unexpected success status; reconcile Hex")
            return body
    except urllib.error.HTTPError as error:
        code = error.code
        error.close()
        if data is None and code == 404:
            return None
        raise RuntimeError(
            f"Hex {'upload' if data is not None else 'read'} returned HTTP {code}; "
            "reconcile state before retrying"
        ) from None
    except (urllib.error.URLError, TimeoutError, OSError):
        raise RuntimeError(
            "Hex request could not be confirmed; reconcile state before retrying"
        ) from None


def registry_state(package=None, docs=None):
    listing = json.loads(http(f"https://hex.pm/api/packages/{NAME}"))
    require(isinstance(listing["releases"], list), "Unexpected Hex package listing")
    listed = any(release["version"] == VERSION for release in listing["releases"])
    response = http(API)
    release = json.loads(response) if response is not None else None
    package_bytes = http(PACKAGE_URL)
    docs_bytes = http(DOCS_URL)
    if listed != (release is not None) or (release is None) != (package_bytes is None):
        raise PendingState("Hex API and package distribution disagree; reconcile state")
    if release is not None:
        require(release["version"] == VERSION and release["retirement"] is None,
                "Unexpected or retired Hex release")
        if bool(release["has_docs"]) != (docs_bytes is not None):
            raise PendingState("Hex API and docs distribution disagree; reconcile state")
    else:
        require(docs_bytes is None, "Documentation exists without a confirmed package")
    if package_bytes is not None and package is not None:
        require(digest(package_bytes) == digest(package), "Existing Hex package bytes differ")
    if docs_bytes is not None and docs is not None:
        require(digest(docs_bytes) == digest(docs), "Existing Hex documentation bytes differ")
    return {"package": release is not None, "docs": docs_bytes is not None}


def archive_files(data):
    result = {}
    total = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as archive:
        for member in archive:
            path = PurePosixPath(member.name)
            require(member.isfile() and not path.is_absolute()
                    and ".." not in path.parts and "\\" not in member.name
                    and str(path) == member.name and member.name not in result,
                    f"Unsafe or duplicate archive entry: {member.name}")
            total += member.size
            require(0 <= member.size <= LIMIT and total <= LIMIT, "Archive exceeds size limit")
            result[member.name] = archive.extractfile(member).read()
    return result


def inspect(package, docs, source=None):
    outer = archive_files(package)
    require(set(outer) == {"VERSION", "CHECKSUM", "metadata.config", "contents.tar.gz"},
            "Unexpected Hex package envelope")
    inner = digest(outer["VERSION"] + outer["metadata.config"] + outer["contents.tar.gz"])
    require(outer["VERSION"] == b"3"
            and outer["CHECKSUM"].decode().lower() == inner, "Invalid Hex inner checksum")
    metadata = outer["metadata.config"]
    for key, value in (("name", NAME), ("version", VERSION)):
        pattern = rb'\{<<"' + key.encode() + rb'">>,\s*<<"' + re.escape(value.encode())
        require(re.search(pattern + rb'"(?:/utf8)?>>\}\.', metadata), "Hex metadata identity differs")
    contents = archive_files(outer["contents.tar.gz"])
    config = tomllib.loads(contents["gleam.toml"].decode())
    require(config["name"] == NAME and config["version"] == VERSION, "Package identity differs")
    require("LICENSE" in contents and "NOTICE" in contents, "Package notices missing")
    for name in contents:
        require(not name.startswith(("test/", "dev/", "native/"))
                and not PurePosixPath(name).stem.endswith("_test_ffi"),
                "Test helper appears in package")
    if source is not None:
        tracked = subprocess.check_output(["git", "-C", str(source), "ls-files", "-z"])
        original_files = {name: source / name for name in tracked.decode().split("\0")
                          if name and (name.startswith("src/") or name in contents)}
        require(all(path.is_file() and not path.is_symlink() for path in original_files.values()),
                "Original source file missing or replaced by a symlink")
        modules = {name.removeprefix("src/").removesuffix(".gleam").replace("/", "@")
                   for name in original_files if name.startswith("src/") and name.endswith(".gleam")}
        generated = {f"src/{module}.erl" for module in modules} | {f"src/{NAME}.app.src"}
        for name, data in contents.items():
            if name in original_files:
                require(data == original_files[name].read_bytes(), f"Source bytes changed: {name}")
            else:
                require(name in generated or
                        (name.startswith("include/") and name.endswith(".hrl")
                         and any(PurePosixPath(name).stem.startswith(module + "_")
                                 for module in modules)),
                        f"Unexpected generated package file: {name}")
        expected = {name for name in original_files if name.startswith("src/")
                    and Path(name).suffix in (".gleam", ".erl", ".hrl")}
        require(expected <= contents.keys(), "Original runtime sources missing")
        helpers = {path.stem for path in (source / "native/test").rglob("*.erl")}
        app = contents[f"src/{NAME}.app.src"].decode()
        require(not helpers.intersection(re.findall(r"[\w@]+", app)),
                "Test helper appears in package application metadata")
    documentation = archive_files(docs)
    require("index.html" in documentation and any(name.endswith(".html") and name != "index.html"
                                                for name in documentation), "Docs pages missing")
    return {"inner_sha256": inner,
            "package_files": {name: digest(data) for name, data in sorted(contents.items())},
            "docs_files": {name: digest(data) for name, data in sorted(documentation.items())}}


def source_identity(source):
    def git(*args):
        return subprocess.check_output(["git", "-C", str(source), *args], text=True).strip()
    require(git("rev-parse", "HEAD") == SHA, "Source checkout is not the original release")
    require(not git("status", "--porcelain", "--untracked-files=no"), "Tracked source inputs changed")
    return {name: digest((source / name).read_bytes())
            for name in ("gleam.toml", "manifest.toml", ".mise.toml", "mise.lock")}


def prepare(args):
    require(not os.environ.get("HEXPM_API_KEY"), "Preparation must not receive HEXPM_API_KEY")
    require(not any((args.candidate_run_id, args.candidate_artifact_id,
                     args.candidate_artifact_sha256)), "Prepare received publish arguments")
    run_id = positive_id(os.environ.get("GITHUB_RUN_ID"))
    run_attempt = positive_id(os.environ.get("GITHUB_RUN_ATTEMPT"))
    source = args.source.resolve()
    inputs = source_identity(source)
    snapshot = release_snapshot()
    registry_state()
    require(shutil.disk_usage(source).free >= 512 * 1024 * 1024,
            "Insufficient disk headroom for candidate build")
    subprocess.run(["just", "hex-recovery-build", str(source)], check=True)
    require(source_identity(source) == inputs, "Source inputs changed during preparation")
    package = (source / f"build/{NAME}-{VERSION}.tar").read_bytes()
    docs_dir = source / f"build/dev/docs/{NAME}"
    docs_buffer = io.BytesIO()
    with tarfile.open(fileobj=docs_buffer, mode="w:gz") as archive:
        for path in sorted(docs_dir.rglob("*")):
            require(not path.is_symlink(), "Symlink in generated documentation")
            if path.is_file():
                archive.add(path, arcname=str(path.relative_to(docs_dir)), recursive=False)
    docs = docs_buffer.getvalue()
    inspection = inspect(package, docs, source)
    state = registry_state(package, docs)
    require(release_snapshot() == snapshot, "GitHub release changed during preparation")
    versions = {
        tool: subprocess.check_output(command, text=True).strip()
        for tool, command in {
            "gleam": ["gleam", "--version"], "just": ["just", "--version"],
            "rebar3": ["rebar3", "version"],
            "erlang": ["erl", "-noshell", "-eval",
                       'io:format("~s~n", [erlang:system_info(system_version)]), halt().'],
        }.items()
    }
    manifest = {
        "schema": 1, "repository": REPO, "workflow": WORKFLOW,
        "workflow_sha": args.workflow_sha, "release_tag": TAG, "release_sha": SHA,
        "producer_run_id": run_id, "producer_run_attempt": run_attempt,
        "source_inputs": inputs, "tools": versions,
        "github_release": snapshot, "observed_hex": state,
        "package_sha256": digest(package), "docs_sha256": digest(docs),
        "package_size": len(package), "docs_size": len(docs),
        "docs_context": "local-build", **inspection,
    }
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "package.tar").write_bytes(package)
    (args.output / "docs.tar.gz").write_bytes(docs)
    (args.output / "candidate.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps(manifest, indent=2))


def candidate(args):
    run_id = positive_id(args.candidate_run_id)
    artifact_id = positive_id(args.candidate_artifact_id)
    approved_digest = sha256(args.candidate_artifact_sha256)
    run = gh(f"actions/runs/{run_id}")
    require(run["event"] == "workflow_dispatch" and run["path"] == WORKFLOW
            and run["status"] == "completed" and run["conclusion"] == "success"
            and run["head_sha"] == args.workflow_sha, "Candidate producer is not the reviewed workflow")
    artifact = gh(f"actions/artifacts/{artifact_id}")
    require(not artifact["expired"] and artifact["size_in_bytes"] <= LIMIT
            and artifact["workflow_run"]["id"] == run_id
            and artifact["workflow_run"]["head_sha"] == args.workflow_sha
            and artifact["digest"] == "sha256:" + approved_digest
            and artifact["name"] == f"hex-candidate-{run_id}-{run['run_attempt']}",
            "Candidate artifact identity differs")
    zipped = gh(f"actions/artifacts/{artifact_id}/zip", binary=True)
    require(digest(zipped) == approved_digest, "Downloaded candidate ZIP digest differs")
    with zipfile.ZipFile(io.BytesIO(zipped)) as archive:
        entries = archive.infolist()
        require(len(entries) == 3 and {entry.filename for entry in entries} == FILES
                and all(entry.file_size <= LIMIT and not entry.is_dir()
                        and not stat.S_ISLNK(entry.external_attr >> 16) for entry in entries)
                and sum(entry.file_size for entry in entries) <= LIMIT, "Unsafe candidate ZIP")
        files = {entry.filename: archive.read(entry) for entry in entries}
    manifest = json.loads(files["candidate.json"])
    require(manifest["schema"] == 1 and manifest["repository"] == REPO
            and manifest["workflow"] == WORKFLOW and manifest["workflow_sha"] == args.workflow_sha
            and manifest["release_tag"] == TAG and manifest["release_sha"] == SHA
            and manifest["producer_run_id"] == run_id
            and manifest["producer_run_attempt"] == run["run_attempt"]
            and manifest["docs_context"] == "local-build", "Candidate manifest identity differs")
    package, docs = files["package.tar"], files["docs.tar.gz"]
    require(digest(package) == sha256(manifest["package_sha256"])
            and digest(docs) == sha256(manifest["docs_sha256"])
            and len(package) == manifest["package_size"] and len(docs) == manifest["docs_size"],
            "Candidate tarball bytes differ")
    require(all(manifest[key] == value for key, value in inspect(package, docs).items()),
            "Candidate inspection differs")
    require(release_snapshot() == manifest["github_release"], "GitHub release changed since preparation")
    return package, docs


def confirm(package, docs, need_docs):
    for attempt in range(6):
        try:
            state = registry_state(package, docs)
            if state["package"] and (state["docs"] or not need_docs):
                return
        except PendingState:
            pass
        if attempt < 5:
            time.sleep(5)
    raise RuntimeError("Upload distribution is unconfirmed; reconcile Hex before retrying")


def publish(package, docs):
    state = registry_state(package, docs)
    if not state["package"]:
        http("https://hex.pm/api/publish?replace=false", package)
        confirm(package, docs, need_docs=False)
        print("Exact package bytes confirmed on Hex; package will not be uploaded again.")
    try:
        if not registry_state(package, docs)["docs"]:
            http(API + "/docs", docs, docs=True)
            confirm(package, docs, need_docs=True)
    except (RuntimeError, ValueError) as error:
        raise RuntimeError(f"Package confirmed; documentation incomplete: {error}") from None
    print(f"Approved package and docs bytes confirmed: {digest(package)} / {digest(docs)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("prepare", "verify", "publish"))
    parser.add_argument("--source", type=Path, default=Path("release-source"))
    parser.add_argument("--output", type=Path, default=Path("candidate"))
    args = parser.parse_args()
    args.tag = os.environ.get("HEX_RECOVERY_TAG")
    args.source_sha = os.environ.get("HEX_RECOVERY_SHA")
    args.workflow_sha = os.environ.get("HEX_RECOVERY_WORKFLOW_SHA")
    args.candidate_run_id = os.environ.get("HEX_RECOVERY_RUN_ID")
    args.candidate_artifact_id = os.environ.get("HEX_RECOVERY_ARTIFACT_ID")
    args.candidate_artifact_sha256 = os.environ.get("HEX_RECOVERY_ARTIFACT_SHA256")
    try:
        identity(args.tag, args.source_sha, args.workflow_sha)
        if args.operation == "prepare":
            prepare(args)
        else:
            package, docs = candidate(args)
            state = registry_state(package, docs)
            print("Verified approved candidate:", json.dumps(state))
            if args.operation == "publish":
                publish(package, docs)
    except (ValueError, RuntimeError, KeyError, TypeError, OSError, subprocess.CalledProcessError,
            tarfile.TarError, zipfile.BadZipFile) as error:
        message = str(error)
        key = os.environ.get("HEXPM_API_KEY")
        if key:
            message = message.replace(key, "[redacted]")
        raise SystemExit(f"Hex recovery incomplete: {message}") from None


if __name__ == "__main__":
    main()

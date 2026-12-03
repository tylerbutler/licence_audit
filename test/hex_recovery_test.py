import argparse
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest import mock
import urllib.error
import zipfile


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("hex_recovery", ROOT / "scripts/hex_recovery.py")
recovery = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(recovery)


def archive(files):
    result = io.BytesIO()
    with tarfile.open(fileobj=result, mode="w:gz") as output:
        for name, data in files.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            output.addfile(entry, io.BytesIO(data))
    return result.getvalue()


def package(extra=None):
    files = {
        "gleam.toml": f'name = "{recovery.NAME}"\nversion = "{recovery.VERSION}"\n'.encode(),
        "LICENSE": b"Apache license", "NOTICE": b"Reviewed notices",
        "src/licence_audit.gleam": b"pub fn main() { Nil }",
    }
    files.update(extra or {})
    contents = archive(files)
    metadata = (f'{{<<"name">>, <<"{recovery.NAME}"/utf8>>}}.\n'
                f'{{<<"version">>, <<"{recovery.VERSION}"/utf8>>}}.\n').encode()
    checksum = hashlib.sha256(b"3" + metadata + contents).hexdigest().upper().encode()
    return archive({"VERSION": b"3", "CHECKSUM": checksum,
                    "metadata.config": metadata, "contents.tar.gz": contents})


class HexRecoveryTest(unittest.TestCase):
    def setUp(self):
        output = mock.patch("builtins.print")
        output.start()
        self.addCleanup(output.stop)
        self.package = package()
        self.docs = archive({"index.html": b"Overview", "licence_audit.html": b"Module"})

    def test_original_source_and_workflow_identity_required(self):
        recovery.identity(recovery.TAG, recovery.SHA, "a" * 40)
        for tag, source, workflow in [
            ("v1.0.0", recovery.SHA, "a" * 40),
            (recovery.TAG, "b" * 40, "a" * 40),
            (recovery.TAG, recovery.SHA, ""),
        ]:
            with self.subTest(tag=tag, source=source, workflow=workflow):
                with self.assertRaises(ValueError):
                    recovery.identity(tag, source, workflow)

    def test_package_inner_checksum_and_test_helpers_checked(self):
        inspected = recovery.inspect(self.package, self.docs)
        self.assertIn("src/licence_audit.gleam", inspected["package_files"])
        outer = recovery.archive_files(self.package)
        outer["CHECKSUM"] = b"0" * 64
        with self.assertRaisesRegex(ValueError, "inner checksum"):
            recovery.inspect(archive(outer), self.docs)
        with self.assertRaisesRegex(ValueError, "Test helper"):
            recovery.inspect(package({"src/archive_test_ffi.erl": b"test helper"}), self.docs)

    def test_archive_traversal_duplicate_and_symlink_rejected(self):
        for name in ("../secret", "/secret", "a/../secret", "a\\secret"):
            with self.subTest(name=name):
                with self.assertRaisesRegex(ValueError, "Unsafe"):
                    recovery.archive_files(archive({name: b"secret"}))
        output = io.BytesIO()
        with tarfile.open(fileobj=output, mode="w") as tar:
            for _ in range(2):
                member = tarfile.TarInfo("same")
                member.size = 1
                tar.addfile(member, io.BytesIO(b"x"))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            recovery.archive_files(output.getvalue())
        output = io.BytesIO()
        with tarfile.open(fileobj=output, mode="w") as tar:
            member = tarfile.TarInfo("link")
            member.type = tarfile.SYMTYPE
            member.linkname = "../secret"
            tar.addfile(member)
        with self.assertRaisesRegex(ValueError, "Unsafe"):
            recovery.archive_files(output.getvalue())

    def test_prepare_refuses_publisher_secret_before_any_command(self):
        with mock.patch.dict(os.environ, {"HEXPM_API_KEY": "private"}, clear=True):
            with mock.patch.object(recovery.subprocess, "run") as command:
                with self.assertRaisesRegex(ValueError, "must not receive"):
                    recovery.prepare(argparse.Namespace())
                command.assert_not_called()

    def test_registry_rejects_conflicting_bytes_and_inconsistent_presence(self):
        release = json.dumps({"version": recovery.VERSION, "retirement": None,
                              "has_docs": False}).encode()
        listing = json.dumps({"releases": [{"version": recovery.VERSION}]}).encode()
        with mock.patch.object(recovery, "http", side_effect=[listing, release, b"other package", None]):
            with self.assertRaisesRegex(ValueError, "package bytes differ"):
                recovery.registry_state(self.package, self.docs)
        with mock.patch.object(recovery, "http", side_effect=[listing, release, None, None]):
            with self.assertRaises(recovery.PendingState):
                recovery.registry_state(self.package, self.docs)
        with mock.patch.object(recovery, "http", side_effect=[b"not json"]):
            with self.assertRaises(ValueError):
                recovery.registry_state(self.package, self.docs)

    def test_existing_docs_must_match_not_be_overwritten(self):
        release = json.dumps({"version": recovery.VERSION, "retirement": None,
                              "has_docs": True}).encode()
        listing = json.dumps({"releases": [{"version": recovery.VERSION}]}).encode()
        with mock.patch.object(recovery, "http",
                               side_effect=[listing, release, self.package, b"other docs"]):
            with self.assertRaisesRegex(ValueError, "documentation bytes differ"):
                recovery.registry_state(self.package, self.docs)

    def test_only_docs_uploaded_when_package_already_matches(self):
        with mock.patch.object(recovery, "registry_state",
                               return_value={"package": True, "docs": False}):
            with mock.patch.object(recovery, "http") as upload:
                with mock.patch.object(recovery, "confirm"):
                    recovery.publish(self.package, self.docs)
        upload.assert_called_once_with(recovery.API + "/docs", self.docs, docs=True)

    def test_complete_matching_release_is_noop(self):
        with mock.patch.object(recovery, "registry_state",
                               return_value={"package": True, "docs": True}):
            with mock.patch.object(recovery, "http") as upload:
                recovery.publish(self.package, self.docs)
        upload.assert_not_called()

    def test_uncertain_package_upload_is_not_retried_or_followed_by_docs(self):
        with mock.patch.object(recovery, "registry_state",
                               return_value={"package": False, "docs": False}):
            with mock.patch.object(recovery, "http", side_effect=RuntimeError("Unconfirmed")) as upload:
                with self.assertRaisesRegex(RuntimeError, "Unconfirmed"):
                    recovery.publish(self.package, self.docs)
        upload.assert_called_once_with("https://hex.pm/api/publish?replace=false", self.package)

    def test_docs_failure_after_package_success_does_not_retry_package(self):
        states = [{"package": False, "docs": False}, {"package": True, "docs": False}]
        with mock.patch.object(recovery, "registry_state", side_effect=states):
            with mock.patch.object(recovery, "confirm"):
                with mock.patch.object(recovery, "http",
                                       side_effect=[b"", RuntimeError("Docs incomplete")]) as upload:
                    with self.assertRaisesRegex(RuntimeError, "Docs incomplete"):
                        recovery.publish(self.package, self.docs)
        self.assertEqual(upload.call_count, 2)
        self.assertEqual(upload.call_args_list[0].args[0],
                         "https://hex.pm/api/publish?replace=false")
        self.assertEqual(upload.call_args_list[1].args[0], recovery.API + "/docs")

    def test_authenticated_redirect_is_not_followed_and_error_omits_secret(self):
        response = urllib.error.HTTPError(
            "https://hex.pm/api/publish?replace=false", 302, "redirect", {}, None
        )
        opener = mock.Mock()
        opener.open.side_effect = response
        with mock.patch.dict(os.environ, {"HEXPM_API_KEY": "private-key"}, clear=True):
            with mock.patch.object(recovery.urllib.request, "build_opener", return_value=opener):
                with self.assertRaisesRegex(RuntimeError, "HTTP 302") as error:
                    recovery.http("https://hex.pm/api/publish?replace=false", self.package)
        self.assertNotIn("private-key", str(error.exception))
        self.assertIsNone(recovery.NoRedirect().redirect_request(None, None, 302, "", {}, "https://other"))

    def candidate_fixture(self):
        run = {"event": "workflow_dispatch", "path": recovery.WORKFLOW,
               "status": "completed", "conclusion": "success", "head_sha": "a" * 40,
               "run_attempt": 1}
        snapshot = {"assets": ["unchanged"]}
        manifest = {
            "schema": 1, "repository": recovery.REPO, "workflow": recovery.WORKFLOW,
            "workflow_sha": "a" * 40, "release_tag": recovery.TAG, "release_sha": recovery.SHA,
            "producer_run_id": 12, "producer_run_attempt": 1, "docs_context": "local-build",
            "github_release": snapshot,
            "package_sha256": recovery.digest(self.package), "docs_sha256": recovery.digest(self.docs),
            "package_size": len(self.package), "docs_size": len(self.docs),
            **recovery.inspect(self.package, self.docs),
        }
        zipped = io.BytesIO()
        with zipfile.ZipFile(zipped, "w") as output:
            output.writestr("candidate.json", json.dumps(manifest))
            output.writestr("package.tar", self.package)
            output.writestr("docs.tar.gz", self.docs)
        data = zipped.getvalue()
        artifact = {"expired": False, "size_in_bytes": len(data), "workflow_run":
                    {"id": 12, "head_sha": "a" * 40}, "name": "hex-candidate-12-1",
                    "digest": "sha256:" + recovery.digest(data)}
        args = argparse.Namespace(candidate_run_id="12", candidate_artifact_id="34",
                                  candidate_artifact_sha256=recovery.digest(data), workflow_sha="a" * 40)
        return args, run, artifact, data, snapshot

    def test_verified_producer_and_exact_artifact_bytes_required(self):
        args, run, artifact, data, snapshot = self.candidate_fixture()
        with mock.patch.object(recovery, "gh", side_effect=[run, artifact, data]):
            with mock.patch.object(recovery, "release_snapshot", return_value=snapshot):
                self.assertEqual(recovery.candidate(args), (self.package, self.docs))
        with mock.patch.object(recovery, "gh", side_effect=[run, artifact, data + b"changed"]):
            with self.assertRaisesRegex(ValueError, "ZIP digest differs"):
                recovery.candidate(args)
        run["path"] = ".github/workflows/publish.yml"
        with mock.patch.object(recovery, "gh", return_value=run):
            with self.assertRaisesRegex(ValueError, "producer"):
                recovery.candidate(args)

    def test_changed_github_release_aborts_even_with_valid_candidate(self):
        args, run, artifact, data, _ = self.candidate_fixture()
        with mock.patch.object(recovery, "gh", side_effect=[run, artifact, data]):
            with mock.patch.object(recovery, "release_snapshot", return_value={"assets": ["changed"]}):
                with self.assertRaisesRegex(ValueError, "GitHub release changed"):
                    recovery.candidate(args)

    def test_propagation_retries_reads_only(self):
        with mock.patch.object(recovery, "registry_state", side_effect=[
            recovery.PendingState("Propagation pending"),
            {"package": True, "docs": True},
        ]):
            with mock.patch.object(recovery.time, "sleep") as wait:
                with mock.patch.object(recovery, "http") as upload:
                    recovery.confirm(self.package, self.docs, need_docs=True)
        wait.assert_called_once_with(5)
        upload.assert_not_called()

    def test_original_source_bytes_checked_and_candidate_staged_without_credentials(self):
        (ROOT / "build").mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="hex-recovery-", dir=ROOT / "build") as directory:
            source = Path(directory) / "source"
            source.mkdir()
            contents = recovery.archive_files(recovery.archive_files(self.package)["contents.tar.gz"])
            for name, data in contents.items():
                path = source / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            built = package({"src/licence_audit.app.src": b"{modules, [licence_audit]}."})
            (source / "build").mkdir()
            (source / f"build/{recovery.NAME}-{recovery.VERSION}.tar").write_bytes(built)
            docs = source / f"build/dev/docs/{recovery.NAME}"
            docs.mkdir(parents=True)
            (docs / "index.html").write_bytes(b"Overview")
            (docs / "licence_audit.html").write_bytes(b"Module")
            args = argparse.Namespace(
                source=source, output=Path(directory) / "candidate", workflow_sha="a" * 40,
                candidate_run_id=None, candidate_artifact_id=None, candidate_artifact_sha256=None,
            )
            inputs = {"gleam.toml": recovery.digest(contents["gleam.toml"])}
            tracked = "\0".join(contents).encode()
            def command(arguments, **kwargs):
                return tracked if arguments[0] == "git" else "pinned tool version"
            with mock.patch.dict(os.environ, {"GITHUB_RUN_ID": "12", "GITHUB_RUN_ATTEMPT": "1"},
                                 clear=True):
                with mock.patch.object(recovery, "source_identity", return_value=inputs):
                    with mock.patch.object(recovery, "release_snapshot", return_value={"assets": []}):
                        with mock.patch.object(recovery, "registry_state",
                                               return_value={"package": False, "docs": False}):
                            with mock.patch.object(recovery.shutil, "disk_usage",
                                                   return_value=argparse.Namespace(free=512 * 1024**2 - 1)) as disk:
                                with mock.patch.object(recovery.subprocess, "run") as build:
                                    with mock.patch.object(recovery.subprocess, "check_output",
                                                           side_effect=command):
                                        with self.assertRaisesRegex(ValueError, "disk headroom"):
                                            recovery.prepare(args)
                                        build.assert_not_called()
                                        disk.return_value.free += 1
                                        recovery.prepare(args)
            build.assert_called_once_with(["just", "hex-recovery-build", str(source)], check=True)
            candidate = json.loads((args.output / "candidate.json").read_text())
            self.assertEqual(candidate["package_sha256"], recovery.digest(built))
            self.assertEqual((args.output / "package.tar").read_bytes(), built)
            self.assertEqual(candidate["docs_context"], "local-build")
            self.assertEqual(set(recovery.archive_files((args.output / "docs.tar.gz").read_bytes())),
                             {"index.html", "licence_audit.html"})
            (source / "src/licence_audit.gleam").write_bytes(b"changed")
            with mock.patch.object(recovery.subprocess, "check_output", return_value=tracked):
                with self.assertRaisesRegex(ValueError, "Source bytes changed"):
                    recovery.inspect(built, self.docs, source)


if __name__ == "__main__":
    unittest.main()

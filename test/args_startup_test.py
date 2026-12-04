"""Check invalid UTF-8 once per argv caller in two fresh local VMs.

Run with: just test-args-startup
Or after a build: python3 -B test/args_startup_test.py
Only arguments/0 is replaced in memory; conversion and filtering use the real
args_ffi:arguments/2. No fixture BEAM files or generated docs are written.
Each VM has a 15-second timeout and owns a fresh POSIX process group, cleaned
up even after normal exit. Stop on the first failure.
"""

import os
from pathlib import Path
import signal
import subprocess
import time
import unittest


ROOT = Path(__file__).resolve().parent.parent
EBINS = sorted(map(str, (ROOT / "build/dev/erlang").glob("*/ebin")))
EVALUATION = r"""
    {ok, Forms} = epp:parse_file("src/licence_audit/args_ffi.erl", [], []),
    Source = "arguments() -> arguments([<<\"--help\">>, <<255>>], false).",
    {ok, Tokens, _} = erl_scan:string(Source),
    {ok, Replacement} = erl_parse:parse_form(Tokens),
    Replaced = [case Form of
        {function, _, arguments, 0, _} -> Replacement;
        _ -> Form
    end || Form <- Forms],
    {ok, args_ffi, Binary} = compile:forms(Replaced, [binary]),
    {module, args_ffi} = code:load_binary(args_ffi, "args_fixture", Binary),
    ok = application:load({application, licence_audit, [
        {vsn, "test"}, {applications, [licence_audit_missing_runtime_dependency]}
    ]}),
    case os:getenv("ARGS_ENTRYPOINT") of
        "cli" -> licence_audit:main();
        "docs" -> 'licence_audit@gen_docs':main()
    end,
    halt(0).
"""


def signal_process_group(process, requested_signal):
    try:
        os.killpg(process.pid, requested_signal)
    except ProcessLookupError:
        return False
    return True


def cleanup_process_group(process):
    cancelled = []
    previous = {
        requested: signal.signal(requested, lambda signum, frame: cancelled.append(signum))
        for requested in (signal.SIGTERM, signal.SIGINT)
    }
    try:
        finish_process_group(process)
    finally:
        for requested, handler in previous.items():
            signal.signal(requested, handler)
    if cancelled:
        raise KeyboardInterrupt


def finish_process_group(process):
    try:
        if signal_process_group(process, signal.SIGTERM):
            deadline = time.monotonic() + 2
            while signal_process_group(process, 0):
                # Reap the leader while allowing remaining group members to exit.
                process.poll()
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    signal_process_group(process, signal.SIGKILL)
                    break
                time.sleep(min(0.05, remaining))
        process.wait(timeout=1)
    finally:
        process.stdout.close()
        process.stderr.close()


def interrupted(signum, frame):
    raise KeyboardInterrupt


@unittest.skipUnless(os.name == "posix", "requires POSIX process-group cleanup")
class ArgsStartupTest(unittest.TestCase):
    def run_entrypoint(self, entrypoint):
        process = subprocess.Popen(
            ["erl", "-noshell", "-pa", *EBINS, "-eval", EVALUATION],
            cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, start_new_session=True,
            env={
                **os.environ,
                "ARGS_ENTRYPOINT": entrypoint,
                "NO_COLOR": "1",
            },
        )
        try:
            stdout, stderr = process.communicate(timeout=15)
            return subprocess.CompletedProcess(
                process.args, process.returncode, stdout, stderr,
            )
        finally:
            # Also remove descendants if the VM leader already exited.
            cleanup_process_group(process)

    def assert_invalid_utf8(self, entrypoint, prefix):
        result = self.run_entrypoint(entrypoint)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(
            result.stderr,
            prefix + "Command-line argument contains invalid UTF-8\n",
        )
        self.assertNotIn("Runtime terminating", result.stderr)

    def test_main_rejects_invalid_utf8_without_crashing(self):
        self.assert_invalid_utf8("cli", "Error: ")

    def test_gen_docs_rejects_invalid_utf8_without_crashing(self):
        self.assert_invalid_utf8("docs", "gen_docs: ")


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupted)
    unittest.main(failfast=True)

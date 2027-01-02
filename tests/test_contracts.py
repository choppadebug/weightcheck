"""Source-contract simulations, never live scanner validations."""

import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from copy import deepcopy
from unittest.mock import Mock, patch

from weightcheck_core import adapters, validation
from weightcheck_core.common import Failure, digest, finalize, report
from weightcheck_core.metadata import compare

from tests.support import Workspace, call
from tests.test_acquisition import Hub


def _redact_workspace(err, tmp):
    while isinstance(err, OSError) and err.filename == tmp.name:
        err.filename = "<scanner workspace>"
        err = err.__context__


def cleanup_workspace(tmp, detail, *, windows=sys.platform == "win32"):
    """Retry only a sharing/lock violation on this scanner test's directory."""
    if not windows:
        tmp.cleanup()
        return

    start = time.monotonic()
    first = None
    cleanup_returned = False
    for attempt, delay in enumerate((0.05, 0.1, 0.2, 0.4, 0.8, None), 1):
        try:
            if not cleanup_returned:
                tmp.cleanup()
                cleanup_returned = True
        except OSError as err:
            if getattr(err, "winerror", None) not in (32, 33) or err.filename != tmp.name:
                raise
            if first is None:
                first = err
            if delay is None:
                # tempfile recovery can chain several errors with the same path.
                for failure in (first, err):
                    _redact_workspace(failure, tmp)
                first.add_note(
                    f"{detail} attempts={attempt} elapsed={time.monotonic() - start:.3f}s "
                    f"last_winerror={err.winerror}"
                )
                raise first from err
        else:
            # Windows removal can be pending. Only observe after success, never
            # delete again at a path that could have been reused.
            try:
                os.lstat(tmp.name)
            except FileNotFoundError:
                if attempt > 1:
                    print(
                        f"{detail} attempts={attempt} elapsed={time.monotonic() - start:.3f}s "
                        f"first_winerror={getattr(first, 'winerror', None)} removed=True",
                        file=sys.stderr,
                    )
                return
            if delay is None:
                raise AssertionError(
                    f"{detail} attempts={attempt} elapsed={time.monotonic() - start:.3f}s "
                    "cleanup left the directory behind"
                )
        time.sleep(delay)


class Capture(unittest.TestCase):
    def capture(self, code, **kwargs):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.cleanup, tmp)
        popen, timer = subprocess.Popen, threading.Timer

        def launch(*args, **kw):
            self.proc = popen(*args, **kw)
            return self.proc

        def watch(*args, **kw):
            self.timer = timer(*args, **kw)
            return self.timer

        wait_windows = adapters._wait_windows

        def observe(proc):
            delay = wait_windows(proc)
            if delay is not None:
                print(f"{self.id()} pid={proc.pid} native_wait_ms={delay:.6f}", file=sys.stderr)
            return delay

        with (
            patch.object(subprocess, "Popen", launch),
            patch.object(threading, "Timer", watch),
            patch.object(adapters, "_wait_windows", observe),
        ):
            return adapters.capture([sys.executable, "-I", "-S", "-c", code], tmp.name, **kwargs)

    def cleanup(self, tmp):
        if not hasattr(self, "proc"):
            tmp.cleanup()
            return
        proc = self.proc
        reaped = proc.returncode is not None
        if reaped and sys.platform == "win32":
            import _winapi

            # Check the native signal independently of Popen's cached returncode.
            reaped = _winapi.WaitForSingleObject(proc._handle, 0) == _winapi.WAIT_OBJECT_0
        alive = self.timer.is_alive()
        detail = (
            f"{self.id()} pid={proc.pid} exit={proc.returncode} reaped={reaped} "
            f"stdout_closed={proc.stdout.closed} timer_alive={alive}"
        )
        if not reaped or not proc.stdout.closed or alive:
            try:
                tmp.cleanup()
            except OSError as cleanup:
                _redact_workspace(cleanup, tmp)
                raise self.failureException(detail) from cleanup
            self.fail(detail)
        del self.proc, self.timer, proc
        cleanup_workspace(tmp, detail)

    def test_scanner_crash(self):
        self.assertEqual(self.capture("raise RuntimeError")[0], 1)

    def test_scanner_timeout(self):
        with self.assertRaises(Failure) as raised:
            self.capture("import time;time.sleep(2)", timeout=0.1)
        self.assertEqual(raised.exception.code, "TIMEOUT")

    def test_scanner_output_limit(self):
        with self.assertRaises(Failure) as raised:
            self.capture("print('x'*200)", limit=32)
        self.assertEqual(raised.exception.code, "OUTPUT_LIMIT")


class WindowsCompletion(unittest.TestCase):
    def setUp(self):
        self.api = Mock(WAIT_TIMEOUT=258, WAIT_OBJECT_0=0)
        self.enterContext(patch.object(adapters, "_winapi", self.api))
        self.wait = self.api.WaitForSingleObject
        self.proc = Mock(returncode=0, _handle=42)

    def test_signaled(self):
        self.wait.return_value = 0
        self.assertIsNone(adapters._wait_windows(self.proc))
        self.wait.assert_called_once_with(42, 0)

    def test_delayed(self):
        self.wait.side_effect = [258, 0]
        with patch.object(time, "perf_counter_ns", side_effect=[0, 3_000_000, 7_000_000]):
            self.assertEqual(adapters._wait_windows(self.proc), 7)
        self.assertEqual([c.args for c in self.wait.call_args_list], [(42, 0), (42, 1997)])

    def test_native_failures(self):
        for states in ([OSError("wait")], [0xFFFFFFFF], [258, 0xFFFFFFFF], [258, 258]):
            with self.subTest(states=states):
                self.wait.side_effect = states
                with self.assertRaises(Failure) as raised:
                    adapters._wait_windows(self.proc)
                self.assertEqual(raised.exception.code, "SCANNER_CLEANUP")

    def test_cached_exit_cannot_hide_unsignaled_process(self):
        self.proc.poll.return_value = self.proc.wait.return_value = 0
        self.proc.stdout = io.BytesIO(b"done")
        self.wait.side_effect = [258, 258]
        with (
            patch.object(subprocess, "Popen", return_value=self.proc),
            self.assertRaises(Failure) as raised,
        ):
            adapters.capture(["scanner"], ".")
        self.assertEqual(raised.exception.code, "SCANNER_CLEANUP")
        self.assertIsInstance(raised.exception.__cause__, TimeoutError)
        self.assertTrue(self.proc.stdout.closed)
        self.proc.kill.assert_not_called()

    def test_output_limit_races_natural_exit(self):
        self.proc.stdout = io.BytesIO(b"x" * 33)
        self.proc.returncode = None
        self.proc.poll.return_value = None
        self.proc.kill.side_effect = lambda: setattr(self.proc, "returncode", 0)
        self.proc.wait.side_effect = lambda **kw: self.proc.returncode
        self.wait.side_effect = [258, 0]
        with (
            patch.object(subprocess, "Popen", return_value=self.proc) as launch,
            self.assertRaises(Failure) as raised,
        ):
            adapters.capture(["scanner"], ".", limit=32)
        self.assertEqual(raised.exception.code, "OUTPUT_LIMIT")
        launch.assert_called_once()
        self.proc.kill.assert_called_once()
        self.assertEqual(self.proc.returncode, 0)
        self.assertEqual(self.wait.call_count, 2)

    def test_secondary_cleanup_preserves_failure(self):
        workspace = adapters._ScannerWorkspace()
        self.addCleanup(workspace.cleanup)
        secondary = PermissionError("locked")
        with (
            patch.object(workspace, "cleanup", side_effect=secondary),
            self.assertRaises(Failure) as raised,
            workspace,
        ):
            raise Failure("SCANNER_CLEANUP")
        self.assertIs(raised.exception.__cause__, secondary)


class WorkspaceCleanup(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.remove = self.tmp.cleanup
        self.cleanup = self.enterContext(patch.object(self.tmp, "cleanup"))
        self.sleep = self.enterContext(patch.object(time, "sleep"))

    def error(self, code):
        err = PermissionError(13, "denied", self.tmp.name)
        err.winerror = code
        return err

    def test_first_attempt(self):
        self.cleanup.side_effect = self.remove
        cleanup_workspace(self.tmp, "probe", windows=True)
        self.cleanup.assert_called_once()
        self.sleep.assert_not_called()

    def test_transient_lock(self):
        def remove():
            if self.cleanup.call_count == 1:
                raise self.error(32)
            self.remove()

        self.cleanup.side_effect = remove
        with patch.object(sys, "stderr", io.StringIO()) as log:
            cleanup_workspace(self.tmp, "probe", windows=True)
        self.assertIn("attempts=2", log.getvalue())
        self.assertNotIn(self.tmp.name, log.getvalue())
        self.assertEqual(self.cleanup.call_count, 2)
        self.sleep.assert_called_once()

    def test_delayed_exit_then_lock(self):
        api = Mock(WAIT_TIMEOUT=258, WAIT_OBJECT_0=0)
        api.WaitForSingleObject.side_effect = [258, 0]
        proc = Mock(returncode=0, stdout=io.BytesIO(b"x" * 33))
        proc.poll.return_value = 0
        with (
            patch.object(adapters, "_winapi", api),
            patch.object(subprocess, "Popen", return_value=proc),
            self.assertRaisesRegex(Failure, "OUTPUT_LIMIT"),
        ):
            adapters.capture(["scanner"], self.tmp.name, limit=32)
        self.assertEqual(api.WaitForSingleObject.call_count, 2)
        self.cleanup.side_effect = [self.error(32), None]
        self.sleep.side_effect = lambda delay: self.remove()
        with patch.object(sys, "stderr", io.StringIO()):
            cleanup_workspace(self.tmp, "delayed", windows=True)
        self.assertEqual(self.cleanup.call_count, 2)
        self.sleep.assert_called_once()

    def test_secondary_cleanup_preserves_lifecycle_assertion(self):
        case = Capture("test_scanner_output_limit")
        case.proc = Mock(returncode=None)
        case.timer = Mock()
        self.cleanup.side_effect = self.error(32)
        with self.assertRaisesRegex(AssertionError, "reaped=False") as raised:
            case.cleanup(self.tmp)
        self.assertIsInstance(raised.exception.__cause__, PermissionError)
        self.sleep.assert_not_called()

    def test_persistent_lock(self):
        errors = [self.error(32) for _ in range(6)]
        self.cleanup.side_effect = errors
        with self.assertRaises(PermissionError) as raised:
            cleanup_workspace(self.tmp, "probe", windows=True)
        self.assertIs(raised.exception, errors[0])
        self.assertEqual(self.cleanup.call_count, 6)
        self.assertEqual(self.sleep.call_count, 5)
        self.assertAlmostEqual(sum(c.args[0] for c in self.sleep.call_args_list), 1.55)

    def test_unrelated_errors(self):
        other = self.error(32)
        other.filename = "other"
        for err, windows in [
            (self.error(5), True),
            (OSError("I/O"), True),
            (other, True),
            (self.error(32), False),
        ]:
            with self.subTest(err=type(err), windows=windows):
                self.cleanup.side_effect = err
                with self.assertRaises(OSError) as raised:
                    cleanup_workspace(self.tmp, "probe", windows=windows)
                self.assertIs(raised.exception, err)
                self.sleep.assert_not_called()

    def test_live_child_fails_without_retry(self):
        case = Capture("test_scanner_crash")
        case.proc = Mock(returncode=None)
        case.proc.stdout.closed = True
        case.timer = Mock()
        case.timer.is_alive.return_value = False
        self.cleanup.side_effect = self.remove
        with self.assertRaisesRegex(AssertionError, "reaped=False"):
            case.cleanup(self.tmp)
        self.cleanup.assert_called_once()
        self.sleep.assert_not_called()

    def test_pending_removal_only_rechecks(self):
        self.remove()
        with (
            patch.object(os, "lstat", side_effect=[Mock(), FileNotFoundError()]),
            patch.object(sys, "stderr", io.StringIO()),
        ):
            cleanup_workspace(self.tmp, "probe", windows=True)
        self.cleanup.assert_called_once()
        self.sleep.assert_called_once()

    def test_cleanup_must_remove_directory(self):
        with self.assertRaisesRegex(AssertionError, "left the directory"):
            cleanup_workspace(self.tmp, "probe", windows=True)
        self.assertEqual(self.sleep.call_count, 5)


class Contracts(Workspace):
    def test_guard_summary(self):
        out = f"[SUSPECT] {self.path}\n\n=== Summary: 1 file(s), 0 HIGH alert(s), 1 MED, 0 error(s) ===\nVerdict: SUSPECT\n"
        self.assertEqual(adapters.guard(1, out, self.path, ""), ("REVIEW", False))
        for code in (0, 2, 3, 64):
            with self.assertRaises(Failure):
                adapters.guard(code, out, self.path, "")

    def test_radar(self):
        file = dict(
            target=str(self.path),
            source_type="local",
            verdict="CLEAN",
            not_checked=[],
            error=None,
            file_size=self.path.stat().st_size,
        )
        target = dict(
            target=str(self.path), verdict="CLEAN", files=[file], error=None, files_not_scanned=[]
        )
        obj = dict(
            tool="gguf-radar",
            version="0.2.8",
            authenticated=False,
            targets_scanned=1,
            results=[target],
        )
        self.assertEqual(adapters.radar(0, json.dumps(obj), self.path, ""), ("PASS", False))
        file["not_checked"] = [{}]
        self.assertEqual(adapters.radar(0, json.dumps(obj), self.path, "")[0], "INCOMPLETE")
        target["verdict"] = file["verdict"] = "MALICIOUS"
        self.assertEqual(adapters.radar(2, json.dumps(obj), self.path, "")[0], "BLOCK")

    def test_canary(self):
        sha = digest(self.path)
        obj = dict(
            tool_version="0.3.1",
            file=str(self.path),
            sha256=sha,
            findings=[],
            summary=dict(fail=0, warn=0, info=0, suppressed=0),
            coverage=[
                dict(id=k, state="examined")
                for k in ("metadata", "chat_templates", "tokenizer", "structure")
            ],
        )
        self.assertEqual(adapters.canary(0, json.dumps(obj), self.path, sha), ("PASS", False))
        obj["coverage"][1]["state"] = "skipped"
        self.assertEqual(adapters.canary(0, json.dumps(obj), self.path, sha)[0], "INCOMPLETE")
        obj["findings"].append(dict(severity="FAIL", suppressed=False))
        obj["summary"]["fail"] = 1
        self.assertEqual(adapters.canary(2, json.dumps(obj), self.path, sha)[0], "BLOCK")

    def test_malformed(self):
        for parser in (adapters.radar, adapters.canary):
            for out in ("{", "{}", '{"x":0,"x":1}', "NaN", "[]"):
                with self.assertRaises((ValueError, TypeError, KeyError, Failure)):
                    parser(0, out, self.path, "")

    def test_capture_cleanup(self):
        # Model asynchronous termination: kill requests exit, only wait reaps.
        for fault in ("overflow", "expired", "read", "start", "reap"):
            with (
                self.subTest(fault=fault),
                patch.object(adapters, "_wait_windows"),
                patch.object(adapters.subprocess, "Popen") as launch,
                patch.object(adapters.threading, "Timer") as watchdog,
            ):
                proc = launch.return_value
                proc.poll.return_value = None
                proc.stdout = io.BytesIO(b"x" * 33)
                timer = watchdog.return_value
                timer.is_alive.return_value = False
                if fault == "expired":
                    # Simulate the timer callback already running at cancellation.
                    timer.join.side_effect = lambda **kw: watchdog.call_args.args[1]()
                if fault == "read":
                    proc.stdout.read = Mock(side_effect=OSError("read"))
                if fault == "start":
                    timer.ident = None
                    timer.start.side_effect = OSError("start")
                if fault == "reap":
                    proc.wait.side_effect = subprocess.TimeoutExpired("scanner", 5)
                expected = OSError if fault in ("read", "start") else Failure
                with self.assertRaises(expected) as raised:
                    adapters.capture(["scanner"], self.root, limit=32)
                if expected is Failure:
                    reason = "SCANNER_CLEANUP" if fault == "reap" else "OUTPUT_LIMIT"
                    self.assertEqual(raised.exception.code, reason)
                timer.cancel.assert_called_once()
                if fault != "start":
                    timer.join.assert_called_once()
                proc.kill.assert_called_once()
                proc.wait.assert_called_once()
                self.assertTrue(proc.stdout.closed)

    def test_acquisition_requires_matching_complete_scan(self):
        self.approve()
        server = Hub(self.path.read_bytes())
        with patch("weightcheck_core.hub.http.build_opener", return_value=server):
            valid = call("acquire", *server.args(self.root))
        self.assertTrue(valid["acquisition_allowed"])
        self.assertTrue(validation.complete(valid))
        for bad in (
            dict(sha256="b" * 64),
            dict(partial=True),
            dict(format="card"),
            dict(verdict="ERROR"),
        ):
            with self.subTest(change=bad):
                r = deepcopy(valid)
                direct = next(c for c in r["checks"] if c["scope"] == "direct")
                direct.update(bad)
                self.assertFalse(validation.complete(r))
                self.assertFalse(finalize(r)["acquisition_allowed"])
                self.assertEqual(r["verdict"], "INCOMPLETE")

    def test_conflict(self):
        def result(name, rec, path, sha, execution):
            if name == "canary":
                execution["execution"] = "timeout"
                raise Failure("TIMEOUT")
            execution.update(execution="completed", process_exit=2 if name == "guard" else 0)
            return ("BLOCK" if name == "guard" else "PASS"), False

        records = {n: dict(enabled=True, fingerprint="0" * 64) for n in adapters.PARSERS}
        r = report("scan")
        with (
            patch.object(adapters.trust, "read", return_value=records),
            patch.object(
                adapters,
                "invoke",
                side_effect=result,
            ),
        ):
            adapters.check(r, records, self.path, "gguf", "direct", "a" * 64)
        self.assertEqual(finalize(r)["verdict"], "BLOCK")
        self.assertEqual(r["coverage"], "partial")

    def test_module_bootstrap(self):
        package = self.root / "probe"
        package.mkdir()
        (package / "__init__.py").write_text("")
        (package / "__main__.py").write_text("import sys; print(sys.argv[1:])")
        cmd = [
            sys.executable,
            "-I",
            "-S",
            "-B",
            "-X",
            "pycache_prefix=" + str(self.root / "isolated"),
            "-c",
            adapters.BOOT,
            str(self.root),
            "probe",
            "scan",
            "a b",
        ]
        self.assertEqual(adapters.capture(cmd, self.root), (0, "['scan', 'a b']\n"))

    def test_line_endings(self):
        r = report("compare")
        compare(r, "a\r\n", "a\n", "template", "direct")
        self.assertEqual(r["comparisons"][0]["result"], "line_endings")
        self.assertFalse(r["findings"])

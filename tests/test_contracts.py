"""Source-contract simulations, never live scanner validations."""

import io
import json
import subprocess
import sys
from copy import deepcopy
from unittest.mock import Mock, patch

from weightcheck_core import adapters, validation
from weightcheck_core.common import Failure, digest, finalize, report
from weightcheck_core.metadata import compare

from tests.support import Workspace, call
from tests.test_acquisition import Hub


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

    def test_crash_timeout_limit(self):
        cmd = [sys.executable, "-I", "-S", "-c"]
        self.assertEqual(adapters.capture(cmd + ["raise RuntimeError"], self.root)[0], 1)
        for code, kwargs, reason in [
            ("import time;time.sleep(2)", dict(timeout=0.1), "TIMEOUT"),
            ("print('x'*200)", dict(limit=32), "OUTPUT_LIMIT"),
        ]:
            with self.assertRaises(Failure) as raised:
                adapters.capture(cmd + [code], self.root, **kwargs)
            self.assertEqual(raised.exception.code, reason)

    def test_capture_cleanup(self):
        # Model asynchronous termination: kill requests exit, only wait reaps.
        for fault in ("overflow", "expired", "read", "start", "reap"):
            with (
                self.subTest(fault=fault),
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
            adapters.check(r, self.path, "gguf", "direct", "a" * 64)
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

"""Regression probes with inert doubles. No external operations."""

import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
from contextlib import redirect_stdout
from functools import partial
from unittest.mock import patch

from weightcheck_core import adapters, hub, trust
from weightcheck_core.common import MAX_TEXT, digest
from weightcheck_core.metadata import HEADER, SIDE

from tests.qualification import approved, positive, qualify
from tests.support import DOUBLE, SKILL, TEMPLATE, Workspace, call, fixture
from tests.test_acquisition import Hub, Response


class RemoteWorkspace(Workspace):
    def setUp(self):
        super().setUp()
        self.server = Hub(fixture())
        self.enterContext(patch.object(hub.http, "build_opener", return_value=self.server))
        self.target = self.root / "model.gguf"
        self.saved = self.root / "model.gguf.receipt.json"
        self.base = self.root / "chat_template.jinja"
        self.base.write_bytes(TEMPLATE.encode())
        self.preview_path = self.root / "preview.json"
        self.approve()

    def preview(self, *extra):
        return call("scan", *self.server.args(self.root)[:8], *extra)

    def acquire(self, *extra):
        return call("acquire", *self.server.args(self.root), *extra)

    def verify(self, *extra):
        return call(
            "verify",
            self.target,
            "--runtime",
            "llama.cpp",
            "--sha256",
            self.server.sha,
            "--receipt",
            self.saved,
            *extra,
        )


class Transfers(RemoteWorkspace):
    def test_inventory(self):
        self.server.meta["siblings"].append(dict(rfilename="README.md", size=4))
        with patch.object(trust, "read", side_effect=AssertionError):
            r = self.preview("--metadata-only")
        self.assertEqual(len(self.server.requests), 1)
        self.assertEqual(
            [x["bytes"] for x in r["transfers"]], [len(json.dumps(self.server.meta).encode())]
        )
        self.assertEqual(r["verdict"], "INCOMPLETE")
        self.assertEqual(r["findings"][0]["id"], "METADATA_ONLY")
        self.assertNotIn("prefix_bytes", r)
        self.assertEqual(self.preview("--metadata-only", "--base", self.base)["verdict"], "ERROR")
        self.assertEqual(len(self.server.requests), 1)

    def test_boundaries(self):
        for size in (HEADER - 1, HEADER, HEADER + 1):
            with self.subTest(size=size):
                body = fixture().ljust(size, b"\0")
                server = Hub(body)
                original = server.open
                ranges = []

                def read(req, timeout):
                    ranges.append(req.get_header("Range"))
                    if ranges[-1]:
                        server.requests.append(req.full_url)
                        return Response(
                            body[:HEADER], 206, {"Content-Range": f"bytes 0-{HEADER - 1}/{size}"}
                        )
                    return original(req, timeout)

                server.open = read
                with patch.object(hub.http, "build_opener", return_value=server):
                    r = self.preview()
                self.assertEqual([f["id"] for f in r["findings"]], ["LOCAL_VERIFICATION_REQUIRED"])
                self.assertEqual(ranges, [None, f"bytes=0-{HEADER - 1}" if size > HEADER else None])
                self.assertEqual(len(server.requests), 2)
                self.assertEqual(r["transfers"][1]["bytes"], min(size, HEADER))
                self.assertEqual(r["prefix_sha256"], hashlib.sha256(body[:HEADER]).hexdigest())

    def test_missing_and_changed(self):
        for size in (HEADER - 1, HEADER, HEADER + 1):
            self.server.meta["siblings"][0]["size"] = size
            self.script.write_text("# drift")
            self.assertEqual(self.preview()["findings"][0]["id"], "TRUST_CHANGED")
            call("revoke", "guard")
            self.assertEqual(self.preview()["findings"][0]["id"], "PREVIEW_SCANNER_REQUIRED")
            self.script.write_text(DOUBLE)
            self.approve()
        self.assertEqual(len(self.server.requests), 6)
        self.assertTrue(all("/api/models/" in u for u in self.server.requests))

    def test_no_range(self):
        self.server.meta["siblings"][0]["size"] = HEADER + 1
        r = self.preview()
        self.assertEqual(r["findings"][0]["id"], "RANGE_UNAVAILABLE")
        self.assertEqual(len(self.server.requests), 2)
        self.assertEqual(r["transfers"][1]["bytes"], 0)
        self.assertFalse(r["transfers"][1]["complete"])

    def test_sidecar_budget(self):
        files = {
            "README.md": b"a" * MAX_TEXT,
            "chat_template.jinja": TEMPLATE.encode(),
            "tokenizer_config.json": b"{}",
            "config.json": b"{}",
            "Modelfile": b"FROM ./model.gguf",
        }
        for n in SIDE:
            self.server.meta["siblings"].append(dict(rfilename=n, size=len(files[n])))
        original = self.server.open

        def read(req, timeout):
            name = req.full_url.split("/")[-1]
            if name in files:
                self.server.requests.append(req.full_url)
                return Response(files[name])
            return original(req, timeout)

        self.server.open = read
        r = self.preview()
        self.assertEqual(len(self.server.requests), 7)
        self.assertEqual([x["bytes"] for x in r["transfers"][2:]], [len(files[n]) for n in SIDE])
        self.assertEqual([f["id"] for f in r["findings"]], ["LOCAL_VERIFICATION_REQUIRED"])
        self.server.requests.clear()
        self.server.meta["siblings"][1]["size"] = MAX_TEXT + 1
        self.assertEqual(self.preview()["findings"][0]["id"], "SIDECAR_LIMIT")
        self.assertEqual(len(self.server.requests), 2)

    def test_actual_size(self):
        for extra in (-1, 1):
            self.server.requests.clear()
            self.server.meta["siblings"][0]["size"] = len(fixture()) + extra
            r = self.preview()
            self.assertEqual(
                r["findings"][0]["id"], "DOWNLOAD_LIMIT" if extra < 0 else "TRUNCATED_DOWNLOAD"
            )
            self.assertEqual(r["transfers"][-1]["bytes"], len(fixture()))
            self.assertEqual(len(self.server.requests), 2)
            self.assertFalse(r["transfers"][-1]["complete"])


class Placement(RemoteWorkspace):
    def test_interrupted(self):
        operation = "rename" if os.name == "nt" else "link"
        install = getattr(os, operation)

        def interrupt(source, dest):
            if dest == self.target:
                raise KeyboardInterrupt
            install(source, dest)

        with patch.object(os, operation, side_effect=interrupt):
            r = self.acquire()
        self.assertTrue(r["bytes_verified"] and r["policy_accepted"] and r["assessment_completed"])
        self.assertFalse(
            r["acquisition_allowed"] or r["placed"] or self.target.exists() or self.saved.exists()
        )
        self.assertEqual(r["verdict"], "ERROR")
        self.assertNotIn("completed", r)

    def test_collision(self):
        self.target.write_bytes(b"keep")
        r = self.acquire()
        self.assertEqual(r["findings"][0]["id"], "DESTINATION_EXISTS")
        self.assertFalse(
            r["bytes_verified"] or r["policy_accepted"] or r["placed"] or self.saved.exists()
        )
        self.assertEqual(self.target.read_bytes(), b"keep")

    def test_no_space(self):
        with patch("shutil.disk_usage") as usage:
            usage.return_value.free = 0
            self.assertEqual(self.acquire()["findings"][0]["id"], "SPACE_LIMIT")
        self.assertFalse(self.target.exists() or self.saved.exists())

    def test_absent_destination(self):
        r = call("acquire", *self.server.args(self.root / "missing"))
        self.assertEqual(r["findings"][0]["id"], "DESTINATION_MISSING")
        self.assertFalse(self.server.requests)
        self.assertNotIn(str(self.root), json.dumps(r))

    def test_upper_pins(self):
        self.server.meta["siblings"][0]["lfs"]["sha256"] = self.server.sha.upper()
        r = self.acquire(
            "--sha256", self.server.sha.upper(), "--revision", self.server.commit.upper()
        )
        self.assertTrue(
            r["placed"] and r["policy_accepted"] and r["bytes_verified"] and self.target.exists()
        )
        self.assertEqual(r, json.loads(self.saved.read_text()))
        self.assertEqual(r["artifact"]["sha256"], self.server.sha)


class Continuity(RemoteWorkspace):
    def save(self):
        r = self.preview("--base", self.base, "--upstream", "demo/original")
        self.preview_path.write_text(json.dumps(r))
        return [
            "--preview-report",
            self.preview_path,
            "--base",
            self.base,
            "--upstream",
            "demo/original",
        ]

    def test_binding(self):
        r = self.acquire(*self.save())
        self.assertTrue(r["placed"])
        self.assertEqual(r["continuity"]["revision"], self.server.commit)
        self.assertEqual(self.verify("--base", self.base)["verdict"], "PASS")
        self.assertEqual(self.verify()["findings"][-1]["id"], "HANDOFF_MISMATCH")
        self.base.write_bytes(b"\xef\xbb\xbf" + TEMPLATE.encode())
        self.assertEqual(self.verify("--base", self.base)["findings"][-1]["id"], "HANDOFF_MISMATCH")
        self.assertEqual(self.scan(path=self.target)["verdict"], "PASS")

    def test_scope(self):
        args = self.save()
        for flags in [args[:2], args[:-2], [*args, "--runtime", "lm-studio"]]:
            r = self.acquire(*flags)
            self.assertEqual(r["findings"][-1]["id"], "HANDOFF_MISMATCH")
            self.assertEqual(len(r["transfers"]), 0)
            self.assertFalse(self.target.exists())

    def test_empty_handoff_arguments(self):
        for flag in ("--preview-report", "--upstream", "--base"):
            self.assertEqual(self.acquire(flag, "")["verdict"], "ERROR")
        self.assertFalse(self.server.requests)
        result = self.scan("--receipt", "", "--sha256", digest(self.path), command="verify")
        self.assertEqual(result["findings"][0]["id"], "INVALID_ARGUMENTS")
        self.assertFalse(result["checks"])

    def test_too_many_related(self):
        r = self.scan(*(["--related", self.base] * 9))
        self.assertEqual(r["verdict"], "ERROR")
        self.assertEqual(r["findings"][0]["id"], "INVALID_ARGUMENTS")

    def test_prior_identity(self):
        self.acquire(*self.save())
        self.assertEqual(
            self.verify("--base", self.base, "--preview-report", self.preview_path)["verdict"],
            "PASS",
        )
        preview = json.loads(self.preview_path.read_text())
        preview["selection"]["file"] = preview["artifact"]["file"] = "other/model.gguf"
        self.preview_path.write_text(json.dumps(preview))
        self.assertEqual(
            self.verify("--base", self.base, "--preview-report", self.preview_path)["findings"][-1][
                "id"
            ],
            "HANDOFF_MISMATCH",
        )
        r = self.acquire(
            "--preview-report",
            self.preview_path,
            "--base",
            self.base,
            "--upstream",
            "demo/original",
        )
        self.assertFalse(r["transfers"])
        self.assertEqual(r["findings"][0]["id"], "HANDOFF_MISMATCH")

    def test_new_identity(self):
        args = self.save()
        alternate = self.root / "other.py"
        alternate.write_text(DOUBLE)
        call("trust", "guard", "--source", alternate, "--approve")
        self.assertEqual(self.acquire(*args)["findings"][-1]["id"], "HANDOFF_MISMATCH")
        self.assertEqual(self.acquire()["verdict"], "PASS")
        self.approve()
        self.assertEqual(self.verify()["findings"][-1]["id"], "HANDOFF_MISMATCH")


class Local(Workspace):
    def test_self(self):
        self.approve()
        for path in [self.path, str(self.path.parent) + os.sep + "." + os.sep + self.path.name]:
            r = self.scan("--base", path, command="compare")
            self.assertEqual(r["verdict"], "INCOMPLETE")
            self.assertEqual(r["findings"][0]["id"], "SELF_REFERENCE")
            self.assertEqual(r["comparisons"][0]["result"], "failed")

    def test_hardlink(self):
        self.approve()
        alias = self.root / "other.gguf"
        try:
            os.link(self.path, alias)
        except PermissionError:
            self.skipTest("hard link creation denied")
        r = self.scan("--base", alias, command="compare")
        self.assertEqual(r["findings"][0]["id"], "SELF_REFERENCE")

    def test_optional_required(self):
        self.approve()
        path = self.root / "tokenizer_config.json"
        for obj in ({}, {"chat_template": None}, {"chat_template": ""}, {"chat_template": " "}):
            path.write_text(json.dumps(obj))
            for flag, verdict in [("--related", "PASS"), ("--base", "INCOMPLETE")]:
                r = self.scan(flag, path)
                self.assertEqual(r["verdict"], verdict)
                self.assertEqual(r["comparisons"][0]["result"], "missing")
                self.assertIs(r["comparisons"][0]["required"], flag == "--base")
        path.write_text("{")
        self.assertEqual(self.scan("--related", path)["comparisons"][0]["result"], "failed")
        card = self.root / "README.md"
        card.write_text("demo")
        self.assertEqual(self.scan("--related", card)["comparisons"][0]["result"], "inapplicable")

    def test_differences(self):
        self.approve()
        self.path.write_bytes(fixture(TEMPLATE + "\n"))
        base = self.root / "chat_template.jinja"
        for text, result in [
            (TEMPLATE + "\n", "exact"),
            (TEMPLATE + "\r\n", "line_endings"),
            ("Hello", "different"),
            ("{{ tools }}", "suspicious_change"),
        ]:
            base.write_bytes(text.encode())
            for flag in ("--base", "--related"):
                r = self.scan(flag, base)
                self.assertEqual(r["comparisons"][0]["result"], result)
                self.assertEqual(
                    r["verdict"], "PASS" if result in ("exact", "line_endings") else "REVIEW"
                )

    def test_refused(self):
        self.approve()
        self.script.write_text("# changed")
        mod = self.root / "Modelfile"
        mod.write_text("FROM ./model.gguf")
        r = self.scan("--related", mod, runtime="ollama")
        self.assertEqual([c["execution"] for c in r["checks"]], ["refused", "refused"])
        self.assertFalse(r["related"][0]["scanner_attempted"])
        self.assertEqual(r["coverage"], "none")

    def test_launch(self):
        self.approve()
        with patch.object(subprocess, "Popen", side_effect=OSError):
            r = self.scan()
        self.assertEqual(r["checks"][0]["execution"], "launch_failed")
        self.assertIsNone(r["checks"][0]["process_exit"])
        self.assertEqual(r["verdict"], "ERROR")

    def test_timeout(self):
        self.approve()
        with patch.object(adapters, "capture", partial(adapters.capture, timeout=0.001)):
            r = self.scan()
        self.assertEqual(r["checks"][0]["execution"], "timeout")
        self.assertFalse(r["assessment_completed"])
        self.assertEqual(r["verdict"], "ERROR")

    def test_missing_source(self):
        r = call("trust", "guard", "--source", self.root / "absent", "--approve")
        self.assertEqual(r["findings"][0]["id"], "SCANNER_SOURCE_MISSING")
        self.assertIn("existing", r["findings"][0]["hint"])
        self.assertNotIn(self.root.name, json.dumps(r))

    def test_uppercase(self):
        self.approve()
        r = self.scan("--sha256", digest(self.path).upper(), command="verify")
        self.assertEqual(r["verdict"], "PASS")
        self.assertEqual(r["expected_sha256"], digest(self.path))

    def test_fail_closed_qualification(self):
        with self.assertRaises(AssertionError):
            approved(["guard"])
        with self.assertRaises(AssertionError):
            positive(self.scan(), {"guard"})
        self.approve()
        with redirect_stdout(io.StringIO()):
            qualify({"guard"})
        with (
            patch.object(adapters, "invoke", return_value=("INCOMPLETE", True)),
            self.assertRaises(AssertionError),
        ):
            qualify({"guard"})

    @staticmethod
    def shell_test(shell, path):
        env = dict(
            os.environ,
            WC_MODEL=str(path),
            WC_PY=sys.executable,
            WC_HELP=str(SKILL / "scripts/weightcheck.py"),
            LOCALAPPDATA=str(path.parent),
        )
        script = """Import-Module "$PSHOME/Modules/Microsoft.PowerShell.Utility/Microsoft.PowerShell.Utility.psd1"
        $hash=(Get-FileHash -LiteralPath $env:WC_MODEL -Algorithm SHA256).Hash
        & $env:WC_PY -I -S -B $env:WC_HELP verify $env:WC_MODEL --runtime llama.cpp --sha256 $hash --json
        exit $LASTEXITCODE"""
        return subprocess.run(
            [shell, "-NoProfile", "-NonInteractive", "-Command", script],
            env=env,
            capture_output=True,
            timeout=30,
        )

    def test_native_digest(self):
        if os.name != "nt":
            self.skipTest("Windows PowerShell hash checks require Windows")
        for shell in ["powershell.exe", "pwsh.exe"]:
            with self.subTest(shell=shell):
                exe = shutil.which(shell)
                if not exe:
                    self.skipTest(f"{shell} unavailable")
                else:
                    result = self.shell_test(exe, self.path)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertEqual(
                        json.loads(result.stdout)["expected_sha256"], digest(self.path)
                    )

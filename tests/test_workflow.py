import json
import os
import shutil
import subprocess
import sys
from unittest.mock import patch

from weightcheck_core import adapters, trust
from weightcheck_core.common import MAX_TEXT, digest

from tests.support import SKILL, TEMPLATE, Workspace, call, fixture


class PolicyTests(Workspace):
    def test_missing(self):
        self.assertEqual(call("doctor")["verdict"], "INCOMPLETE")
        self.assertEqual(self.scan()["verdict"], "INCOMPLETE")

    def test_discovery_inert(self):
        with (
            patch.dict(os.environ, PATH=str(self.root)),
            patch.object(adapters, "capture", side_effect=AssertionError),
        ):
            rec = call("scanners")["scanners"]["guard"]
            self.assertTrue(rec["discovered"])
            self.assertFalse(rec["trusted"])
            self.assertEqual(self.scan()["verdict"], "INCOMPLETE")

    def test_registration_requires_approval(self):
        self.assertEqual(call("trust", "guard", "--source", self.script)["verdict"], "ERROR")
        self.assertFalse(trust.read())

    def test_changes_and_revocation(self):
        self.approve()
        self.assertEqual(call("doctor")["verdict"], "PASS")
        self.script.write_text("# change")
        with patch.object(adapters, "capture", side_effect=AssertionError):
            self.assertEqual(self.scan()["findings"][0]["id"], "TRUST_CHANGED")
            self.assertEqual(call("doctor")["verdict"], "INCOMPLETE")
            call("revoke", "guard")
            self.assertEqual(self.scan()["verdict"], "INCOMPLETE")

    def test_package_changes(self):
        (self.root / "gguf_radar").mkdir()
        (self.root / "gguf_radar/__main__.py").write_text("")
        (self.root / "gguf_radar-0.2.8.dist-info").mkdir()
        site = self.root / "site"
        site.mkdir()
        for item in self.root.glob("gguf_radar*"):
            item.rename(site / item.name)
        trust.register("radar", site, sys.executable)
        (site / "dependency.py").write_text("# change")
        self.assertEqual(call("doctor")["scanners"]["radar"]["state"], "changed")

    def test_bad_version(self):
        self.approve()
        data = trust.read()
        data["guard"]["version"] = "0"
        trust.save(data)
        self.assertEqual(self.scan()["verdict"], "INCOMPLETE")
        self.assertEqual(
            call("trust", "radar", "--source", self.root, "--approve")["verdict"], "ERROR"
        )

    def test_benign_tool_template(self):
        self.approve()
        self.path.write_bytes(fixture("{{ tools }}" + TEMPLATE))
        r = self.scan("--sha256", digest(self.path), command="verify")
        self.assertEqual(r["verdict"], "PASS", r)
        self.assertFalse(r["acquisition_allowed"])
        self.assertEqual(self.scan("--sha256", "1" * 64, command="verify")["verdict"], "BLOCK")

    def test_guard_input_label_filtered(self):
        self.approve()
        self.path.write_bytes(fixture("INERT_TEST_LABEL"))
        r = self.scan()
        self.assertEqual(r["verdict"], "BLOCK")
        self.assertNotIn("INERT_TEST_LABEL", json.dumps(r))

    def test_missing_base(self):
        self.approve()
        self.assertEqual(
            self.scan("--base", self.root / "missing", command="compare")["verdict"], "INCOMPLETE"
        )

    def test_template_deltas(self):
        self.approve()
        path = self.root / "tokenizer_config.json"
        for text, expected in [
            (TEMPLATE, "exact"),
            ("{{ tools }}", "suspicious_change"),
            ("layout", "different"),
        ]:
            path.write_text(json.dumps({"chat_template": text}))
            r = self.scan("--base", path, command="compare")
            self.assertEqual(r["comparisons"][0]["result"], expected)
            self.assertEqual(r["verdict"], "PASS" if text == TEMPLATE else "REVIEW")

    def test_modelfile(self):
        self.approve()
        p = self.root / "Modelfile"
        p.write_text("FROM ./model.gguf")
        self.assertEqual(self.scan(runtime="ollama", path=p)["verdict"], "PASS")
        self.assertEqual(self.scan(path=p)["verdict"], "INCOMPLETE")
        p.write_text('FROM ./model.gguf\nSYSTEM "INERT"\nTEMPLATE """example"""')
        for runtime, scope in [("ollama", "direct"), ("llama.cpp", "repository")]:
            r = self.scan("--related", p, runtime=runtime)
            self.assertEqual(r["verdict"], "REVIEW")
            self.assertEqual(r["comparisons"][0]["scope"], scope)

    def test_unknown_transformers(self):
        self.approve()
        self.assertEqual(self.scan(runtime="unknown")["verdict"], "INCOMPLETE")
        p = self.root / "config.json"
        p.write_text('{"auto_map":{}}')
        self.assertEqual(self.scan(runtime="transformers", path=p)["verdict"], "INCOMPLETE")

    def test_invalid_inputs(self):
        self.approve()
        for data in [b"bad", fixture()[:58], fixture(""), fixture(duplicate=True)]:
            self.path.write_bytes(data)
            self.assertNotEqual(self.scan()["verdict"], "PASS")
        self.path.write_bytes(fixture())
        p = self.root / "config.json"
        p.write_bytes(b" " * (MAX_TEXT + 1))
        self.assertEqual(self.scan("--related", p)["verdict"], "INCOMPLETE")

    def test_dirty_output(self):
        self.approve()
        with patch.object(adapters, "capture", return_value=(0, "INERT_UNTRUSTED_DATA")):
            r = self.scan()
            self.assertEqual(r["verdict"], "ERROR")
            self.assertNotIn("INERT_UNTRUSTED_DATA", json.dumps(r))

    def test_untrusted_cwd_does_not_run(self):
        poison = self.root / "sitecustomize.py"
        poison.write_text("raise RuntimeError('INERT_TEST_LABEL')")
        with patch.dict(
            os.environ,
            PYTHONPATH=str(self.root),
            HOME=str(self.root),
            XDG_CONFIG_HOME=str(self.root),
            LOCALAPPDATA=str(self.root),
        ):
            result = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-S",
                    "-B",
                    str(SKILL / "scripts/weightcheck.py"),
                    "scanners",
                    "--json",
                ],
                cwd=self.root,
                capture_output=True,
                check=True,
            )
        self.assertNotIn(b"INERT_TEST_LABEL", result.stderr)
        self.assertEqual(json.loads(result.stdout)["command"], "scanners")

    def test_installed_layout(self):
        for base in (".agents/skills", ".config/opencode/skills", ".claude/skills"):
            copy = shutil.copytree(SKILL, self.root / base / "weightcheck")
            result = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-S",
                    "-B",
                    str(copy / "scripts/weightcheck.py"),
                    "scanners",
                    "--json",
                ],
                cwd=self.root,
                env=dict(
                    os.environ,
                    LOCALAPPDATA=str(self.root),
                    HOME=str(self.root),
                    XDG_CONFIG_HOME=str(self.root),
                ),
                capture_output=True,
                check=True,
            )
            self.assertEqual(len(json.loads(result.stdout)["scanners"]), 3)

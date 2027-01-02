"""Archive-only client layouts and subprocess handoff, with a synthetic Radar package."""

import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

from release.package_skill import MANIFEST, SKILL, build, checksum, extract, verify
from tests.scanner_fixtures import package
from tests.support import TEMPLATE, fixture
from tests.test_acquisition import Hub

RADAR = """
import sys,json,pathlib
path=pathlib.Path(sys.argv[2])
f=dict(target=str(path),source_type="local" if path.suffix==".gguf" else "local_template",verdict="CLEAN",not_checked=[],error=None,file_size=path.stat().st_size)
t=dict(target=str(path),verdict="CLEAN",files=[f],error=None,files_not_scanned=[])
print(json.dumps(dict(tool="gguf-radar",version="0.2.8",authenticated=False,targets_scanned=1,results=[t])))
"""

# Only the extracted skill and stdlib exist on this child's import path.
FIXTURE_DRIVER = """
import sys,runpy,json
from pathlib import Path
sys.path.insert(0,str(Path(sys.argv[1]).parent))
from weightcheck_core import integrity
integrity.MANIFEST = Path('fixture.json').resolve()
doc=json.loads(integrity.MANIFEST.read_bytes())
integrity.PINS["radar"]=integrity.policy_id(doc,"radar")
"""

DRIVER = """
import io,sys,json,runpy,urllib.request
from pathlib import Path
sys.argv=sys.argv[1:]
class Response(io.BytesIO):
    headers={}
    status=200
class Transport:
    def open(self,req,timeout):
        return Response(Path("metadata" if "/api/models/" in req.full_url else "local.gguf").read_bytes())
urllib.request.build_opener=lambda *args:Transport()
runpy.run_path(sys.argv[0],run_name="__main__")
"""


class Distribution(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.cwd = self.root / "unrelated"
        self.cwd.mkdir()
        self.data = build()

    def test_manifest(self):
        skill = extract(self.data, self.root)
        self.assertEqual(self.data, build(skill))
        extra = skill / "extra.md"
        extra.touch()
        with self.assertRaises(ValueError):
            build(skill)
        extra.unlink()
        (skill / "references/setup.md").unlink()
        with self.assertRaises(ValueError):
            build(skill)

    def test_installed_instructions(self):
        skill = extract(self.data, self.root)
        refs = skill / "references"
        doc = (refs / "setup.md").read_text("utf8")
        manifest = json.loads((refs / "scanner-integrity.json").read_bytes())
        registry = json.loads((refs / "scanners.json").read_bytes())
        before, review = doc.split("### 2. Review every file")
        gate, after = review.split("### 3. Install offline")
        offline, approval = after.split("### 4. Register manually")
        for name, item in manifest["scanners"].items():
            spec = item["distribution"] + "==" + registry[name]["version"]
            self.assertIn(item["filename"], before)
            self.assertIn(item["sha256"], before)
            self.assertIn(registry[name]["source"], before)
            self.assertGreaterEqual(before.count(spec), 3)
        self.assertIn("Stop on any mismatch", gate)
        self.assertIn("every dependency", gate)
        self.assertIn("unavailable evidence", gate)
        self.assertNotIn("pip --isolated install", before + gate)
        self.assertNotIn("--approve", before.split("### 1. Download")[1] + gate + offline)
        self.assertEqual(
            before.count("download --index-url https://pypi.org/simple --only-binary=:all:"), 2
        )
        self.assertEqual(offline.count("install --no-index --no-deps --only-binary=:all:"), 2)
        self.assertEqual(offline.count("pip --isolated check"), 2)
        self.assertEqual(approval.count("--approve --json"), 2)
        self.assertEqual(approval.count("doctor --json"), 2)

    def test_source_bytes(self):
        with zipfile.ZipFile(io.BytesIO(self.data)) as archive:
            self.assertEqual(archive.namelist(), ["weightcheck/" + n for n in MANIFEST])
            self.assertIn("weightcheck/references/scanner-integrity.json", archive.namelist())
            self.assertFalse(any(name.endswith(".whl") or "release/" in name for name in MANIFEST))
            for name in MANIFEST:
                self.assertEqual(archive.read("weightcheck/" + name), (SKILL / name).read_bytes())
        self.assertEqual(
            hashlib.sha256((SKILL / "SKILL.md").read_bytes()).hexdigest(),
            "a65045bb59075c46486182a4891c0192b6f4c52db9c814581ddebd0e6166b40a",
        )
        # Hash the canonical LF manifest of member digests, independent of OS and ZIP metadata.
        inventory = "".join(
            f"{hashlib.sha256((SKILL / name).read_bytes()).hexdigest()}  {name}\n"
            for name in MANIFEST
        )
        self.assertEqual(
            hashlib.sha256(inventory.encode()).hexdigest(),
            "391a0e8a929e1b06211c275df4ec853b0531cfb95adb49bf99254918f4c2ad8d",
        )

    def test_stale_instructions_with_matching_checksum(self):
        copy = extract(self.data, self.root)
        (copy / "SKILL.md").write_bytes(b"obsolete instructions")
        stale = build(copy)
        self.assertNotEqual(stale, self.data)
        archive = self.root / "stale.zip"
        archive.write_bytes(stale)
        archive.with_suffix(".zip.sha256").write_bytes(checksum(stale, archive))
        with self.assertRaisesRegex(ValueError, "Stale archive"):
            verify(archive)

    def test_wrong_archive_path(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as archive:
            for name in MANIFEST:
                archive.writestr(name, (SKILL / name).read_bytes())
        with self.assertRaisesRegex(ValueError, "Invalid archive"):
            extract(buf.getvalue(), self.root)

    def test_stale(self):
        archive = self.root / "test.zip"
        archive.write_bytes(self.data)
        archive.with_suffix(".zip.sha256").write_text("stale")
        with self.assertRaises(ValueError):
            verify(archive)

    def install(self, layout):
        profile = self.root / layout
        skill = extract(self.data, profile)
        discovered = [
            x
            for x in profile.glob("*/SKILL.md")
            if x.read_text("utf8").startswith("---\nname: weightcheck\ndescription: ")
        ]
        self.assertEqual(discovered, [skill / "SKILL.md"])
        self.script = discovered[0].parent / "scripts/weightcheck.py"
        # The platform trust directory may have the same basename as the skill.
        self.state = Path(tempfile.mkdtemp(dir=self.root))
        self.assertFalse(skill.is_relative_to(self.state) or self.state.is_relative_to(skill))
        self.env = dict(
            os.environ,
            LOCALAPPDATA=str(self.state / "local"),
            HOME=str(self.state),
            USERPROFILE=str(self.state),
            XDG_CONFIG_HOME=str(self.state / "config"),
        )

    def invoke(self, exit_code, *args, remote=False):
        cmd = [sys.executable, "-I", "-S", "-B"]
        if getattr(self, "fixture", False):
            local = "sys.argv=sys.argv[1:]\nrunpy.run_path(sys.argv[0],run_name='__main__')"
            cmd += ["-c", FIXTURE_DRIVER + (DRIVER if remote else local)]
        elif remote:
            cmd += ["-c", DRIVER]
        p = subprocess.run(
            [*cmd, str(self.script), *map(str, args), "--json"],
            cwd=self.cwd,
            env=self.env,
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(p.returncode, exit_code, (p.stderr, p.stdout))
        return json.loads(p.stdout)

    def test_layouts(self):
        (self.cwd / "local.gguf").write_bytes(fixture())
        for layout in (
            "project/.agents/skills",
            "user/.agents/skills",
            "profile/.config/opencode/skills",
            "portable",
        ):
            self.install(layout)
            self.assertEqual(self.invoke(2, "doctor")["findings"][0]["id"], "NO_TRUSTED_SCANNER")
            self.assertEqual(
                self.invoke(2, "scan", "local.gguf", "--runtime", "llama.cpp")["findings"][0]["id"],
                "MISSING_SCANNER",
            )

    def test_installed_handoff(self):
        self.install("user/.agents/skills")
        doc = json.loads(
            (self.script.parents[1] / "references/scanner-integrity.json").read_bytes()
        )
        site = package(self.root, "radar", RADAR, doc)
        main = site / "gguf_radar/__main__.py"
        rejected = self.invoke(2, "trust", "radar", "--source", site, "--approve")
        self.assertEqual(rejected["findings"][0]["id"], "TRUST_PACKAGE_MISMATCH")
        self.assertFalse(list(self.root.rglob("trust.json")))
        (self.cwd / "fixture.json").write_text(json.dumps(doc))
        self.fixture = True
        self.invoke(0, "trust", "radar", "--source", site, "--approve")
        records = list(self.root.rglob("trust.json"))
        self.assertEqual(len(records), 1)
        self.assertTrue(records[0].is_relative_to(self.state))
        self.assertEqual(build(self.script.parents[1]), self.data)
        h = Hub(fixture())
        (self.cwd / "metadata").write_text(json.dumps(h.meta))
        (self.cwd / "local.gguf").write_bytes(h.body)
        base = self.cwd / "chat_template.jinja"
        base.write_bytes(TEMPLATE.encode())
        preview = self.invoke(2, "scan", *h.args(self.root)[:8], "--base", base, remote=True)
        self.assertEqual(preview["checks"][0]["format"], "template")
        (self.cwd / "preview.json").write_text(json.dumps(preview))
        receipt = self.invoke(
            0,
            "acquire",
            *h.args(self.root),
            "--base",
            base,
            "--preview-report",
            "preview.json",
            remote=True,
        )
        self.assertTrue(receipt["placed"])
        target = self.root / "model.gguf"
        args = [
            "verify",
            target,
            "--runtime",
            "llama.cpp",
            "--sha256",
            h.sha,
            "--preview-report",
            "preview.json",
            "--receipt",
            str(target) + ".receipt.json",
        ]
        self.assertEqual(self.invoke(0, *args, "--base", base)["continuity"]["repository"], h.repo)
        self.assertEqual(self.invoke(2, *args)["findings"][-1]["id"], "HANDOFF_MISMATCH")
        main.write_text("# inert change")
        r = self.invoke(2, *args, "--base", base)
        self.assertEqual(r["findings"][0]["id"], "TRUST_PACKAGE_MISMATCH")
        self.assertEqual(r["checks"][0]["execution"], "refused")

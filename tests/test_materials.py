"""Local public material checks. No external URL fetching."""

import os
import re
import subprocess
import unittest
from pathlib import Path
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[1]


PUBLIC = frozenset(
    """\
.gitattributes
.github/ISSUE_TEMPLATE/bug.md
.github/ISSUE_TEMPLATE/integration.md
.github/pull_request_template.md
.github/workflows/test.yml
.gitignore
CHANGELOG.md
CONTRIBUTING.md
LICENSE
README.md
SECURITY.md
THIRD_PARTY.md
assets/banner.svg
benchmarks/README.md
benchmarks/run.py
docs/EVALUATION.md
docs/QUALIFICATION.md
docs/architecture.md
docs/limitations.md
docs/manual-installation.md
docs/report-schema.md
docs/scanner-integrity.md
docs/scanners.md
docs/threat-model.md
docs/trust-management.md
docs/use-cases.md
examples/demo.py
pyproject.toml
release/CHECKLIST.md
release/generate_scanner_integrity.py
release/manifest.txt
release/package_skill.py
release/scanner-sources.json
release/qualify.py
release/validate_report.py
tests/__init__.py
tests/qualification.py
tests/scanner_fixtures.py
tests/support.py
tests/test_acquisition.py
tests/test_contracts.py
tests/test_distribution.py
tests/test_enforcement.py
tests/test_gates.py
tests/test_live.py
tests/test_materials.py
tests/test_remediation.py
tests/test_reports.py
tests/test_scanner_integrity.py
tests/test_workflow.py
""".splitlines()
)


class Materials(unittest.TestCase):
    def test_public_inventory(self):
        manifest = (ROOT / "release/manifest.txt").read_text().splitlines()
        self.assertEqual(len(set(manifest)), 21)
        self.assertIn("scripts/weightcheck_core/integrity.py", manifest)
        self.assertIn("references/scanner-integrity.json", manifest)
        approved = PUBLIC | {"skills/weightcheck/" + name for name in manifest}
        for name in approved:
            path = ROOT / name
            self.assertTrue(path.is_file() and not path.is_symlink(), name)
        if os.environ.get("WEIGHTCHECK_CHECK_TRACKED") == "1":
            tracked = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT)
            self.assertEqual(set(tracked.decode().split("\0")[:-1]), approved)

    def test_release_copy(self):
        for path in ("README.md", "release/CHECKLIST.md"):
            body = (ROOT / path).read_text("utf8")
            self.assertIn("Verify before you load.", body)
            self.assertNotRegex(body, r"PROJECT_URL|OWNER/weightcheck|[Ss]ynthetic Codex demo")
        for svg in (ROOT / "assets").glob("*.svg"):
            self.assertEqual(
                ElementTree.parse(svg).getroot().tag, "{http://www.w3.org/2000/svg}svg"
            )
        self.assertIn("Verify before you load.", (ROOT / "assets/banner.svg").read_text())

    def test_installer_scope(self):
        readme = (ROOT / "README.md").read_text("utf8")
        command = "npx skills@1.12.2 add choppadebug/weightcheck"
        self.assertEqual([line for line in readme.splitlines() if "npx skills" in line], [command])
        start = readme.split("## Getting started", 1)[1].split("## Usage examples", 1)[0]
        self.assertIn(f"```sh\n{command}\n```", start.split("<details>", 1)[0])
        for anchor in (
            "manual-installation",
            "optional-cli-installation",
            "privacy-and-telemetry",
            "gguf-guard",
            "gguf-radar",
            "canary",
            "verify-your-setup",
        ):
            self.assertIn(f"docs/manual-installation.md#{anchor}", start)
        manual = (ROOT / "docs/manual-installation.md").read_text("utf8")
        first = manual.index("npx skills@")
        for phrase in ("$parent/weightcheck/scripts/weightcheck.py", "Push-Location"):
            self.assertIn(phrase, manual[:first])
        self.assertIn(command, manual)
        for phrase in (
            "DISABLE_TELEMETRY",
            "project install",
            "user-wide",
            "-a opencode",
            "--global",
        ):
            self.assertIn(phrase, manual[:first])
        self.assertIn("npx skills@1.12.2 add ./ --skill weightcheck -a codex --copy", manual)

    def test_local_links(self):
        documents = [ROOT / name for name in PUBLIC if name.endswith(".md")]
        documents.extend((ROOT / "skills/weightcheck").rglob("*.md"))
        for doc in documents:
            for target in re.findall(r"\]\(([^)]+)\)", doc.read_text("utf8")):
                if "://" in target:
                    continue
                path, _, heading = target.partition("#")
                dest = doc.parent / path if path else doc
                self.assertTrue(dest.resolve().is_relative_to(ROOT), (doc, target))
                self.assertTrue(dest.exists(), (doc, target))
                if heading:
                    titles = re.findall(r"^#+ (.*)$", dest.read_text("utf8"), re.M)
                    anchors = [
                        re.sub(r"[^\w -]", "", title.lower()).replace(" ", "-") for title in titles
                    ]
                    self.assertIn(heading, anchors, (doc, target))

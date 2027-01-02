"""Temporary test-only pins and regular scanner packages. Never shipped."""

import hashlib
import json
from unittest.mock import patch

from weightcheck_core import integrity

from tests.test_scanner_integrity import contents


def package(root, name, main, doc):
    spec = doc["scanners"][name]
    site = root / name
    files = contents(spec)
    files[spec["module"] + "/__main__.py"] = main.encode("utf8")
    spec["files"] = {}
    for rel, data in files.items():
        path = site / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        spec["files"][rel] = hashlib.sha256(data).hexdigest()
    return site


def install(case, programs):
    manifest = case.root / "fixture.json"
    doc = json.loads(integrity.MANIFEST.read_bytes())
    sites = {name: package(case.root, name, program, doc) for name, program in programs.items()}
    manifest.write_text(json.dumps(doc), encoding="utf8")
    pins = {name: integrity.policy_id(doc, name) for name in programs}
    case.enterContext(patch.object(integrity, "MANIFEST", manifest))
    case.enterContext(patch.dict(integrity.PINS, pins))
    return sites

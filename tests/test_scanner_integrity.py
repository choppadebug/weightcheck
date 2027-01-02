"""Offline release checks. Synthetic wheel digests live only in temporary test inputs."""

import base64
import hashlib
import io
import json
import stat
import tempfile
import unittest
import warnings
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

from release import generate_scanner_integrity as integrity


def contents(spec):
    module = spec["module"]
    dist = integrity.dist_info(spec)
    files = {
        module + "/__init__.py": b"",
        module + "/__main__.py": b"# inert\n",
        module + "/cli.py": b"# fixture\n",
        dist + "METADATA": (
            f"Metadata-Version: 2.4\nName: {spec['distribution']}\nVersion: {spec['version']}\n\n"
        ).encode(),
        dist + "WHEEL": b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n\n",
        dist + "top_level.txt": (module + "\n").encode(),
        dist + "entry_points.txt": b"[console_scripts]\n",
        dist + "licenses/LICENSE": b"example",
    }
    if module == "c4nary":
        files[module + "/known_templates/sample.jinja"] = b"example\r\n"
        files[module + "/rules/__init__.py"] = b""
    else:
        files[dist + "licenses/LICENSE-ASSETS"] = b"example"
    return files


def wheel(spec, files, *, duplicate=False, link=False, bad_record=False):
    record = integrity.dist_info(spec) + "RECORD"
    lines = []
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        for path, data in files.items():
            digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=")
            lines.append(f"{path},sha256={digest.decode()},{len(data)}\n")
            info = zipfile.ZipInfo(path)
            if link:
                info.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED)
        if duplicate:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                archive.writestr(next(iter(files)), b"")
        if bad_record:
            lines.pop()
        archive.writestr(record, "".join(lines) + record + ",,\n")
    return buf.getvalue()


class Manifest(unittest.TestCase):
    def setUp(self):
        self.registry = json.loads(integrity.REGISTRY.read_bytes())
        self.sources = json.loads(integrity.SOURCES.read_bytes())
        self.specs = integrity.identities(self.registry, self.sources)
        self.raw = integrity.MANIFEST.read_bytes()
        self.doc = integrity.validate(self.raw, self.sources, self.specs)

    def test_committed_policy(self):
        # Independent review checkpoints. A documentation-only refresh keeps these identities.
        expected = {
            "canary": "9a4269ad5fe36edcc35fac07eb7fb22aba6749ad60e427865243a876d1663dc4",
            "radar": "c1b708b2eeb94e8488932094f5b38b21e448ebbb42d52621a038418550783c6d",
        }
        self.assertEqual(set(self.doc["scanners"]), set(expected))
        for name, digest in expected.items():
            self.assertEqual(integrity.policy_id(self.doc, name), digest)
            self.assertIn(
                self.specs[name]["sha256"],
                (integrity.ROOT / "docs/QUALIFICATION.md").read_text("utf8"),
            )
        self.assertEqual(
            self.registry["guard"]["sha256"],
            "75215a75fa8639b55d9d16bce9f47a5e1dc4ddd0a90a5555fd8964612569595a",
        )

    def test_scope_and_categories(self):
        for name, counts in (("canary", (23, 4, 5)), ("radar", (14, 0, 6))):
            files = self.doc["scanners"][name]["files"]
            self.assertEqual(
                (
                    sum(p.endswith(".py") for p in files),
                    sum(p.endswith(".jinja") for p in files),
                    sum(".dist-info/" in p for p in files),
                ),
                counts,
            )
            self.assertEqual(len(files), sum(counts))
            self.assertFalse(any(p.endswith("/RECORD") for p in files))
        self.assertIn("dependencies", self.doc["scope"]["exclude"])

    def test_policy_identity_boundary(self):
        baseline = integrity.policy_id(self.doc, "canary")
        self.doc["review"]["canary"]["review_date"] = "2026-01-01"
        self.doc["scanners"]["radar"]["files"].clear()
        self.assertEqual(integrity.policy_id(self.doc, "canary"), baseline)
        for key in ("policy_version", "schema_version", "scope"):
            changed = deepcopy(self.doc)
            changed[key] = 2
            self.assertNotEqual(integrity.policy_id(changed, "canary"), baseline)
        self.doc["scanners"]["canary"]["files"]["c4nary/cli.py"] = "0" * 64
        self.assertNotEqual(integrity.policy_id(self.doc, "canary"), baseline)

    def test_registry_mismatch(self):
        for key, bad in (("version", "1.2.3"), ("module", "other"), ("source", "different")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                registry = deepcopy(self.registry)
                registry["canary"][key] = bad
                integrity.identities(registry, self.sources)

    def test_invalid_sources(self):
        for key, bad in (
            ("sha256", ""),
            ("url", "https://example.invalid/"),
            ("source", "main"),
            ("review_date", "today"),
            ("provenance", "unknown"),
            ("distribution", "other"),
        ):
            with self.subTest(key=key), self.assertRaises(ValueError):
                sources = deepcopy(self.sources)
                sources["radar"][key] = bad
                integrity.identities(self.registry, sources)

    def test_invalid_document(self):
        for raw in (
            b"{",
            b'{"a":1,"a":2}',
            b"[]",
            self.raw + b" ",
            integrity.encode(dict(self.doc, schema_version=2)),
            integrity.encode(dict(self.doc, policy_version=True)),
            integrity.encode(dict(self.doc, extra=1)),
            integrity.encode(dict(self.doc, scope={})),
        ):
            with self.subTest(prefix=raw[:12]), self.assertRaises(ValueError):
                integrity.validate(raw, self.sources, self.specs)
        for path, digest in (("c4nary/cli.py", "bad"), ("other/file.py", "0" * 64)):
            changed = deepcopy(self.doc)
            changed["scanners"]["canary"]["files"][path] = digest
            with self.assertRaises(ValueError):
                integrity.validate(integrity.encode(changed), self.sources, self.specs)


class Archive(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.sources = json.loads(integrity.SOURCES.read_bytes())
        self.specs = integrity.identities(json.loads(integrity.REGISTRY.read_bytes()), self.sources)
        self.spec = self.specs["canary"]
        self.dist = integrity.dist_info(self.spec)
        self.files = contents(self.spec)
        self.path = self.root / self.spec["filename"]

    def inspect(self, raw):
        self.path.write_bytes(raw)
        expected = dict(self.spec, sha256=hashlib.sha256(raw).hexdigest())
        return integrity.inspect_wheel(self.path, expected)

    def test_contents(self):
        hashes = self.inspect(wheel(self.spec, self.files))
        self.assertEqual(hashes, {p: hashlib.sha256(b).hexdigest() for p, b in self.files.items()})

    def test_wrong_digest_or_filename(self):
        raw = wheel(self.spec, self.files)
        self.path.write_bytes(raw)
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            integrity.inspect_wheel(self.path, self.spec)
        with self.assertRaisesRegex(ValueError, "filename"):
            integrity.inspect_wheel(self.path, self.specs["radar"])

    def test_missing(self):
        for path in self.files:
            if "known_templates" in path or "/rules/" in path:
                continue
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.inspect(wheel(self.spec, {p: b for p, b in self.files.items() if p != path}))

    def test_bad_metadata(self):
        for path, old, new in (
            ("METADATA", b"c4nary", b"other"),
            ("METADATA", b"0.3.1", b"0.3.2"),
            ("METADATA", b"Name:", b"Name: c4nary\nName:"),
            ("WHEEL", b"true", b"false"),
            ("WHEEL", b"py3", b"cp311"),
            ("top_level.txt", b"c4nary", b"other"),
        ):
            with self.subTest(path=path, new=new), self.assertRaises(ValueError):
                files = self.files.copy()
                files[self.dist + path] = files[self.dist + path].replace(old, new)
                self.inspect(wheel(self.spec, files))

    def test_paths_and_layouts(self):
        for path in (
            "../file.py",
            "C:/file.py",
            "/file.py",
            "c4nary/../file.py",
            "c4nary//file.py",
            "c4nary/CLI.py",
            "c4nary/dir/file.py",
            "c4nary/aux.py",
            "c4nary/bad\\name.py",
            "c4nary/rules.py",
            "c4nary/extra.pyd",
            "c4nary/__pycache__/other.pyc",
            "c4nary/known_templates/nul.jinja",
            "c4nary/é.py",
            "c4nary/extra.py.",
            "c4nary.py",
            "c4nary-1.dist-info/METADATA",
            "c4nary-0.3.1.data/scripts/tool",
            "jinja2/__init__.py",
            self.dist + "INSTALLER",
        ):
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.inspect(wheel(self.spec, {**self.files, path: b"sample"}))

    def test_archive_structure(self):
        raw = wheel(self.spec, self.files)
        for invalid in (
            raw[:10],
            raw + b" ",
            b" " + raw,
            raw[:14] + b"\0" * 12 + raw[26:],
            wheel(self.spec, self.files, duplicate=True),
            wheel(self.spec, self.files, link=True),
            wheel(self.spec, self.files, bad_record=True),
        ):
            with self.assertRaises(ValueError):
                self.inspect(invalid)

    def test_limits(self):
        raw = wheel(self.spec, self.files)
        for key in ("MAX_FILE", "MAX_TOTAL", "MAX_MEMBERS", "MAX_ARCHIVE"):
            with (
                self.subTest(key=key),
                patch.object(integrity, key, 1),
                self.assertRaisesRegex(ValueError, "limit"),
            ):
                self.inspect(raw)

    def test_generate_verify_and_refuse_overwrite(self):
        args = []
        for name, spec in self.specs.items():
            path = self.root / spec["filename"]
            raw = wheel(spec, contents(spec))
            path.write_bytes(raw)
            self.sources[name]["sha256"] = hashlib.sha256(raw).hexdigest()
            args.extend(["--" + name, str(path)])
        pins = self.root / "sources.json"
        pins.write_bytes(integrity.encode(self.sources))
        self.enterContext(patch.object(integrity, "SOURCES", pins))
        self.enterContext(redirect_stdout(io.StringIO()))
        errors = self.enterContext(redirect_stderr(io.StringIO()))
        one, two = self.root / "a.json", self.root / "b.json"
        for path in (one, two):
            self.assertEqual(
                integrity.main(["generate", *args, "--output", str(path)]), 0, errors.getvalue()
            )
        original = one.read_bytes()
        self.assertEqual(original, two.read_bytes())
        self.assertEqual(integrity.main(["generate", *args, "--output", str(one)]), 1)
        self.assertEqual(one.read_bytes(), original)
        verify = ["verify", *args, "--manifest", str(one)]
        self.assertEqual(integrity.main(verify), 0)
        for action in ("missing", "changed", "extra"):
            doc = json.loads(original)
            files = doc["scanners"]["canary"]["files"]
            resource = "c4nary/known_templates/sample.jinja"
            if action == "missing":
                del files[resource]
            elif action == "changed":
                files[resource] = "0" * 64
            else:
                files["c4nary/extra.py"] = "0" * 64
            one.write_bytes(integrity.encode(doc))
            self.assertEqual(integrity.main(verify), 1)
        self.assertEqual(errors.getvalue().count("differs from reviewed wheels"), 3)

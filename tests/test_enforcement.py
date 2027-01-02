"""Deployment integrity. Only generated distributions in private test directories."""

import hashlib
import json
import py_compile
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from weightcheck_core import adapters, hub, integrity, trust, validation
from weightcheck_core.common import SCANNERS, Failure, digest

from tests.scanner_fixtures import install
from tests.support import Workspace, call, fixture
from tests.test_acquisition import Hub
from tests.test_distribution import RADAR
from tests.test_gates import CANARY


class Package(Workspace):
    def setUp(self):
        super().setUp()
        self.site = install(self, {"canary": "# synthetic\n"})["canary"]
        self.item, self.pin = integrity.reference("canary")
        self.module = self.site / "c4nary"
        self.dist = self.site / integrity.dist_info(self.item)

    def verify(self):
        integrity.verify_site(self.site, self.item, lambda _, p: digest(p))

    def test_exact_bytes(self):
        self.verify()
        for name in self.item["files"]:
            p = self.site / name
            original = p.read_bytes()
            p.write_bytes(
                original.replace(b"\r\n", b"\n") if b"\r\n" in original else original + b" "
            )
            with self.subTest(path=name), self.assertRaisesRegex(Failure, "PACKAGE_MISMATCH"):
                self.verify()
            p.unlink()
            with self.assertRaisesRegex(Failure, "PACKAGE_MISMATCH"):
                self.verify()
            p.write_bytes(original)

    def test_layout(self):
        for rel in (
            "c4nary/extra.py",
            "c4nary/new.dat",
            "c4nary/cli.pyc",
            "c4nary.py",
            "C4NARY.pyd",
            "c4nary.cpython-312.so",
            "c4nary.egg-link",
            "__editable__.other.pth",
            "c4nary-0.3.1.dist-info/extra.py",
        ):
            p = self.site / rel
            p.write_bytes(b"fixture")
            with self.subTest(path=rel), self.assertRaisesRegex(Failure, "LAYOUT"):
                self.verify()
            p.unlink()
        for name in ("c4nary-0.3.2.dist-info", "C4nary_0.3.1.egg-info", "c4nary/other"):
            p = self.site / name
            p.mkdir()
            with self.assertRaisesRegex(Failure, "LAYOUT"):
                self.verify()
            p.rmdir()
        other = self.site / "other.dist-info"
        other.mkdir()
        (other / "METADATA").write_bytes(b"Name: c4nary\n")
        with self.assertRaisesRegex(Failure, "LAYOUT"):
            self.verify()
        self.dist.rename(self.site / "c4nary-9.9.9.dist-info")
        with self.assertRaisesRegex(Failure, "LAYOUT"):
            self.verify()

    def test_installer(self):
        for name, data in {
            "REQUESTED": b"",
            "INSTALLER": b"pip\r\n",
            "RECORD": b"untrusted list\n",
            "direct_url.json": json.dumps(
                {
                    "url": "file:///fixture.whl",
                    "archive_info": {"hashes": {"sha256": self.item["sha256"]}},
                }
            ).encode(),
        }.items():
            (self.dist / name).write_bytes(data)
        self.verify()
        for name, data in (
            ("INSTALLER", b"line\nline"),
            ("REQUESTED", b"text"),
            ("direct_url.json", b'{"dir_info":{"editable":true}}'),
            ("direct_url.json", b'{"url":"file:///fixture.whl","archive_info":{"hash":"bad"}}'),
            ("direct_url.json", b"invalid"),
        ):
            path = self.dist / name
            before = path.read_bytes()
            path.write_bytes(data)
            with self.subTest(name=name), self.assertRaisesRegex(Failure, "LAYOUT"):
                self.verify()
            path.write_bytes(before)

    def test_cache(self):
        cache = self.module / "__pycache__"
        cache.mkdir()
        data = integrity.importlib.util.MAGIC_NUMBER + b"\0" * 12
        for leaf in ("extra.py", "cli.pyc", "extra." + sys.implementation.cache_tag + ".pyc"):
            (cache / leaf).write_bytes(data)
            with self.assertRaisesRegex(Failure, "LAYOUT"):
                self.verify()
            (cache / leaf).unlink()
        valid = cache / f"cli.{sys.implementation.cache_tag}.pyc"
        valid.write_bytes(data)
        self.verify()
        valid.write_bytes(b"invalid")
        with self.assertRaisesRegex(Failure, "LAYOUT"):
            self.verify()


class Reference(unittest.TestCase):
    def test_bundled(self):
        for name in ("canary", "radar"):
            self.assertEqual(integrity.reference(name)[1], integrity.PINS[name])
        with self.assertRaisesRegex(Failure, "UNKNOWN"):
            integrity.reference("unknown")

    def test_reference_errors(self):
        doc = json.loads(integrity.MANIFEST.read_bytes())
        with patch.dict(SCANNERS["canary"], version="0"):
            with self.assertRaisesRegex(Failure, "REFERENCE_INVALID"):
                integrity.reference("canary")
        with patch.dict(integrity.PINS, canary="bad"):
            with self.assertRaisesRegex(Failure, "REFERENCE_INVALID"):
                integrity.reference("canary")
            integrity.reference("radar")
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(integrity, "MANIFEST", Path(tmp).resolve(strict=True) / "m"),
        ):
            m = integrity.MANIFEST
            with self.assertRaisesRegex(Failure, "REFERENCE_MISSING"):
                integrity.reference("canary")
            for raw in (
                b"{",
                b'{"a":1,"a":2}',
                json.dumps(dict(doc, schema_version=2)).encode(),
                json.dumps(dict(doc, policy_version=0)).encode(),
                json.dumps(doc).replace("c4nary", "other").encode(),
            ):
                m.write_bytes(raw)
                with self.assertRaisesRegex(Failure, "REFERENCE_INVALID"):
                    integrity.reference("canary")
            pin = integrity.PINS["canary"]
            doc["review"]["canary"]["review_date"] = "2026-01-01"
            m.write_text(json.dumps(doc))
            self.assertEqual(integrity.reference("canary")[1], pin)
            del doc["scanners"]["canary"]["files"]["c4nary/cli.py"]
            m.write_text(json.dumps(doc))
            with self.assertRaisesRegex(Failure, "REFERENCE_INVALID"):
                integrity.reference("canary")


class Lifecycle(Workspace):
    def setUp(self):
        super().setUp()
        self.sites = install(self, {"radar": RADAR, "canary": CANARY})
        self.store = trust.home() / "trust.json"

    def register(self, name="radar", *args):
        return call("trust", name, "--source", self.sites[name], "--approve", *args)

    def test_reparse(self):
        real = Path.lstat
        for suspect in (self.sites["radar"], self.sites["radar"] / "gguf_radar/cli.py"):

            def marked(path):
                st = real(path)
                if path == suspect:
                    return SimpleNamespace(st_mode=st.st_mode, st_file_attributes=0x400)
                return st

            with patch.object(Path, "lstat", marked):
                self.assertEqual(self.register()["findings"][0]["id"], "TRUST_LAYOUT")
            self.assertFalse(self.store.exists())

    def test_policy_handoff(self):
        self.register()
        server = Hub(fixture())
        self.enterContext(patch.object(hub.http, "build_opener", return_value=server))
        args = server.args(self.root)
        prior = self.root / "preview.json"
        receipt = self.root / "model.gguf.receipt.json"
        with (
            patch.object(integrity, "MANIFEST", self.root / "absent"),
            patch.object(adapters, "capture", side_effect=AssertionError),
        ):
            failed = call("scan", *args[:8])
            self.assertEqual(failed["findings"][0]["id"], "TRUST_REFERENCE_MISSING")
            self.assertEqual(len(server.requests), 1)
        self.assertEqual(call("doctor")["scanners"]["radar"]["state"], "verified")
        self.assertFalse(list(trust.home().glob("*.reference-lost")))
        preview = call("scan", *args[:8])
        self.assertEqual(preview["findings"][0]["id"], "LOCAL_VERIFICATION_REQUIRED")
        acquire = (*args, "--preview-report", prior)
        count = len(server.requests)
        for historical in (True, False):
            invalid = json.loads(json.dumps(preview))
            if historical:
                invalid["schema_version"] = "2.0"
                del invalid["required_scanners"]["radar"]["integrity_policy"]
                for c in invalid["checks"]:
                    del c["integrity_policy"]
            else:
                invalid["required_scanners"]["radar"]["integrity_policy"] = "a" * 64
                for c in invalid["checks"]:
                    c["integrity_policy"] = "a" * 64
            prior.write_text(json.dumps(invalid))
            self.assertEqual(call("acquire", *acquire)["findings"][0]["id"], "HANDOFF_MISMATCH")
            self.assertEqual(len(server.requests), count)
            self.assertFalse(receipt.exists())
        prior.write_text(json.dumps(preview))
        placed = call("acquire", *acquire)
        self.assertTrue(placed["placed"])
        verify = (
            "verify",
            self.root / "model.gguf",
            "--runtime",
            "llama.cpp",
            "--sha256",
            server.sha,
            "--preview-report",
            prior,
            "--receipt",
            receipt,
        )
        verified = call(*verify)
        self.assertEqual(verified["verdict"], "PASS")
        for r, code in ((preview, 2), (placed, 0), (verified, 0)):
            self.assertEqual(
                r["required_scanners"]["radar"]["integrity_policy"], integrity.PINS["radar"]
            )
            self.assertTrue(r["checks"])
            for c in r["checks"]:
                self.assertEqual(c["integrity_policy"], integrity.PINS["radar"])
                with patch.dict(c, integrity_policy=None), self.assertRaises(Failure):
                    validation.validate(r, code)
            with patch.dict(integrity.PINS, radar="a" * 64), self.assertRaises(Failure):
                validation.validate(r, code)
        for historical in (True, False):
            invalid = json.loads(json.dumps(placed))
            if historical:
                invalid["schema_version"] = "2.0"
            del invalid["required_scanners"]["radar"]["integrity_policy"]
            receipt.write_text(json.dumps(invalid))
            self.assertEqual(call(*verify)["findings"][-1]["id"], "HANDOFF_MISMATCH")

    def test_explicit_and_legacy(self):
        self.approve()
        guard = trust.read()["guard"]
        for name in self.sites:
            self.assertEqual(call("trust", name, "--source", self.sites[name])["verdict"], "ERROR")
            self.assertNotIn(name, trust.read())
            self.assertEqual(self.register(name)["integrity_policy"], integrity.PINS[name])
        records = trust.read()
        for name in self.sites:
            del records[name]["integrity_policy"]
        trust.save(records)
        before = self.store.read_bytes()
        inventory = call("doctor")
        self.assertEqual(inventory["verdict"], "INCOMPLETE")
        self.assertEqual(inventory["scanners"]["guard"]["state"], "verified")
        for name in self.sites:
            entry = inventory["scanners"][name]
            self.assertTrue(entry["registered"])
            self.assertFalse(entry["available"])
            self.assertEqual(entry["state"], "legacy")
        self.assertEqual(before, self.store.read_bytes())
        with patch.object(adapters, "capture", side_effect=AssertionError):
            for name in self.sites:
                with self.assertRaisesRegex(Failure, "TRUST_LEGACY"):
                    adapters.invoke(name, records[name], self.path, digest(self.path), {})
            self.assertEqual(call("revoke", "canary")["verdict"], "PASS")
            self.assertEqual(call("doctor")["scanners"]["canary"]["state"], "revoked")
            for name in self.sites:
                self.assertEqual(self.register(name)["verdict"], "PASS")
            self.assertEqual(call("doctor")["verdict"], "PASS")
        self.assertEqual(trust.read()["guard"], guard)
        self.assertEqual(self.scan()["verdict"], "PASS")

    def test_failure_does_not_replace(self):
        self.register()
        call("revoke", "radar")
        before = self.store.read_bytes()
        (self.sites["radar"] / "gguf_radar/cli.py").write_bytes(b"changed")
        with patch.object(adapters, "capture", side_effect=AssertionError):
            result = self.register()
            self.assertEqual(result["verdict"], "INCOMPLETE")
            self.assertEqual(result["findings"][0]["id"], "TRUST_PACKAGE_MISMATCH")
            self.assertEqual(call("doctor")["scanners"]["radar"]["state"], "revoked")
            self.assertEqual(self.scan()["verdict"], "INCOMPLETE")
        self.assertEqual(before, self.store.read_bytes())

    def test_changed_during_registration(self):
        self.approve()
        before = self.store.read_bytes()
        original = trust.observe

        def drift(*args):
            result = original(*args)
            (self.sites["radar"] / "dependency.py").write_bytes(b"# inert")
            return result

        with patch.object(trust, "observe", side_effect=drift):
            self.assertEqual(self.register()["findings"][0]["id"], "TRUST_CHANGED")
        self.assertEqual(before, self.store.read_bytes())

    def test_refusals(self):
        self.register()
        before = self.store.read_bytes()
        for policy, reason in (
            (None, "LEGACY"),
            ("bad", "POLICY_CHANGED"),
            ("a" * 64, "POLICY_CHANGED"),
        ):
            records = trust.read()
            if policy is None:
                del records["radar"]["integrity_policy"]
            else:
                records["radar"]["integrity_policy"] = policy
            trust.save(records)
            with patch.object(adapters, "capture", side_effect=AssertionError):
                r = self.scan()
                self.assertEqual(r["findings"][0]["id"], "TRUST_" + reason)
                self.assertEqual(r["verdict"], "INCOMPLETE")
                self.assertEqual(r["coverage"], "none")
                self.assertEqual(r["checks"][0]["execution"], "refused")
            self.store.write_bytes(before)
        with patch.object(adapters, "capture", side_effect=AssertionError):
            with patch.object(integrity, "MANIFEST", self.root / "absent"):
                self.assertEqual(self.scan()["findings"][0]["id"], "TRUST_REFERENCE_MISSING")
                self.assertEqual(self.register()["verdict"], "INCOMPLETE")
            self.assertEqual(before, self.store.read_bytes())
            self.assertEqual(call("doctor")["scanners"]["radar"]["state"], "verified")
            self.assertEqual(list(trust.home().iterdir()), [self.store])
            with patch.dict(integrity.PINS, canary="a" * 64):
                self.assertEqual(call("doctor")["verdict"], "PASS")
            with patch.dict(integrity.PINS, radar="a" * 64):
                self.assertEqual(self.scan()["findings"][0]["id"], "TRUST_POLICY_CHANGED")
            (self.sites["radar"] / "gguf_radar/__main__.py").write_bytes(b"changed")
            self.assertEqual(self.scan()["findings"][0]["id"], "TRUST_PACKAGE_MISMATCH")
            self.assertEqual(before, self.store.read_bytes())

    def snapshot(self):
        return {p.name: p.read_bytes() for p in trust.home().iterdir()}

    def test_fresh_profile(self):
        server = Hub(fixture())
        with patch.object(hub.http, "build_opener", return_value=server):
            for args in [
                ("doctor",),
                ("scanners",),
                ("scan", self.path, "--runtime", "llama.cpp"),
                ("scan", *server.args(self.root)[:8]),
            ]:
                result = call(*args)
                self.assertEqual(
                    result["verdict"], "PASS" if args[0] == "scanners" else "INCOMPLETE"
                )
                self.assertFalse(trust.home().exists())

    def test_read_only_reference_recovery(self):
        for name in self.sites:
            self.register(name)
        original = self.snapshot()
        server = Hub(fixture())
        self.enterContext(patch.object(hub.http, "build_opener", return_value=server))
        args = server.args(self.root)
        prior = self.root / "preview.json"
        prior.write_text(json.dumps(call("scan", *args[:8])))
        second = self.root / "second.json"
        for state in ("reference_missing", "reference_invalid"):
            if state == "reference_invalid":
                second.write_bytes(b"{")
            with (
                patch.object(integrity, "MANIFEST", second),
                patch.object(adapters, "capture", side_effect=AssertionError),
                patch.object(Path, "mkdir", side_effect=AssertionError),
                patch.object(Path, "open", autospec=True, side_effect=self.read_only),
            ):
                for cmd in ("doctor", "scanners"):
                    r = call(cmd)
                    for name in self.sites:
                        self.assertEqual(r["scanners"][name]["state"], state)
                local = self.scan()
                self.assertEqual([c["execution"] for c in local["checks"]], ["refused"] * 2)
                self.assertEqual(local["coverage"], "none")
                self.assertEqual(
                    call("scan", *args[:8])["findings"][0]["id"], "TRUST_" + state.upper()
                )
                self.assertEqual(
                    call("acquire", *args, "--preview-report", prior)["findings"][0]["id"],
                    "HANDOFF_MISMATCH",
                )
            self.assertEqual(call("doctor")["verdict"], "PASS")
            self.assertEqual(self.snapshot(), original)
        self.assertEqual(self.scan()["verdict"], "PASS")
        self.assertEqual(self.snapshot(), original)

    @staticmethod
    def read_only(path, mode="r", *args, _open=Path.open, **kwargs):
        if any(c in mode for c in "wax+"):
            raise AssertionError("Unexpected write")
        return _open(path, mode, *args, **kwargs)

    def test_legacy_and_revoked_outage(self):
        for name in self.sites:
            self.register(name)
        call("revoke", "canary")
        records = trust.read()
        del records["radar"]["integrity_policy"]
        del records["radar"]["approval_id"]
        trust.save(records)
        original = self.snapshot()
        for manifest in (self.root / "absent", integrity.MANIFEST):
            with (
                patch.object(integrity, "MANIFEST", manifest),
                patch.object(adapters, "capture", side_effect=AssertionError),
            ):
                inventory = call("doctor")["scanners"]
                self.assertEqual(inventory["radar"]["state"], "legacy")
                self.assertEqual(inventory["canary"]["state"], "revoked")
                self.assertEqual(self.scan()["findings"][0]["id"], "TRUST_LEGACY")
                self.assertEqual(original, self.snapshot())

    def test_historical_marker(self):
        self.register()
        rec = trust.read()["radar"]
        marker = trust.home() / ("radar-" + rec["approval_id"] + ".reference-lost")
        marker.touch()
        original = self.snapshot()
        with patch.object(adapters, "capture", side_effect=AssertionError):
            self.assertEqual(call("doctor")["scanners"]["radar"]["state"], "reference_lost")
            self.assertEqual(self.scan()["findings"][0]["id"], "TRUST_REFERENCE_LOST")
            with patch.object(integrity, "MANIFEST", self.root / "absent"):
                self.assertEqual(self.register()["verdict"], "INCOMPLETE")
            self.assertEqual(original, self.snapshot())
            self.assertEqual(self.register()["verdict"], "PASS")
            self.assertNotEqual(rec["approval_id"], trust.read()["radar"]["approval_id"])
            self.assertEqual(call("doctor")["verdict"], "PASS")
            self.assertEqual(marker.read_bytes(), b"")

    def test_dispatch_transitions(self):
        for name in self.sites:
            self.register(name)
        initial = self.store.read_bytes()
        selected = validation.identities(trust.read())
        for at in ("prefix", "full"):
            for action in ("add", "revoke", "replace", "renew"):
                with self.subTest(at=at, action=action):
                    self.store.write_bytes(initial)
                    server = Hub(fixture())
                    send = server.open

                    def transition(req, timeout):
                        response = send(req, timeout)
                        if len(server.requests) == (2 if at == "prefix" else 3):
                            if action == "add":
                                self.approve()
                            elif action == "revoke":
                                call("revoke", "radar")
                            else:
                                if action == "replace":
                                    (self.sites["radar"] / "dependency.py").write_bytes(
                                        b"# changed"
                                    )
                                self.assertEqual(self.register()["verdict"], "PASS")
                        return response

                    with (
                        patch.object(server, "open", transition),
                        patch.object(hub.http, "build_opener", return_value=server),
                    ):
                        args = server.args(self.root)
                        r = call("scan", *args[:8]) if at == "prefix" else call("acquire", *args)
                    self.assertEqual(r["required_scanners"], selected)
                    self.assertEqual(r["verdict"], "INCOMPLETE")
                    self.assertEqual(r["findings"][0]["id"], "TRUST_CHANGED")
                    self.assertEqual(r["coverage"], "none" if at == "prefix" else "partial")
                    self.assertEqual(
                        [(c["scanner"], c["scope"]) for c in r["checks"]],
                        [] if at == "prefix" else [("radar", "preview")],
                    )
                    self.assertFalse(
                        r["assessment_completed"]
                        or r["policy_accepted"]
                        or r["acquisition_allowed"]
                        or r["placed"]
                    )
                    self.assertFalse(list(self.root.glob("model.gguf*")))
                    (self.sites["radar"] / "dependency.py").unlink(missing_ok=True)

    def test_local_transition_after_execution(self):
        self.register()
        self.register("canary")
        invoke = adapters.invoke

        def during(*args):
            result = invoke(*args)
            self.approve()
            return result

        with patch.object(adapters, "invoke", side_effect=during):
            r = self.scan()
        self.assertEqual(r["verdict"], "INCOMPLETE")
        self.assertEqual(r["coverage"], "partial")
        self.assertEqual(r["findings"][0]["id"], "TRUST_CHANGED")
        self.assertNotIn("guard", r["required_scanners"])
        self.assertEqual(
            [(c["scanner"], c["execution"]) for c in r["checks"]], [("radar", "completed")]
        )

    def test_independent_inventory_update(self):
        for name in self.sites:
            self.register(name)
        original = trust.read()
        manifest = integrity.MANIFEST
        doc = json.loads(manifest.read_bytes())
        key = "gguf_radar/cli.py"
        data = b"# revised fixture"
        doc["scanners"]["radar"]["files"][key] = hashlib.sha256(data).hexdigest()
        manifest.write_text(json.dumps(doc))
        self.assertEqual(call("doctor")["scanners"]["radar"]["state"], "reference_invalid")
        (self.sites["radar"] / key).write_bytes(data)
        with patch.dict(integrity.PINS, radar=integrity.policy_id(doc, "radar")):
            states = call("doctor")["scanners"]
            self.assertEqual(states["radar"]["state"], "policy_changed")
            self.assertEqual(states["canary"]["state"], "verified")
            self.assertEqual(trust.read(), original)
            self.assertEqual(self.register()["verdict"], "PASS")
            self.assertEqual(call("doctor")["verdict"], "PASS")
            self.assertEqual(trust.read()["canary"], original["canary"])

    def test_interpreter_and_dependency(self):
        exe = self.root / "fixture.exe"
        exe.write_bytes(b"fixture")
        self.assertEqual(self.register("radar", "--python", exe)["verdict"], "PASS")
        with patch.object(adapters, "capture", side_effect=AssertionError):
            exe.write_bytes(b"different")
            self.assertEqual(self.scan()["findings"][0]["id"], "TRUST_CHANGED")
            self.register()
            (self.sites["radar"] / "dependency.py").write_bytes(b"# dependency")
            self.assertEqual(self.scan()["findings"][0]["id"], "TRUST_CHANGED")

    def test_non_loaded_cache(self):
        site = self.sites["radar"]
        source = site / "gguf_radar/__main__.py"
        original = source.read_bytes()
        source.write_bytes(b"print('inert cached result')\n")
        cache = Path(
            py_compile.compile(
                str(source),
                doraise=True,
                invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH,
            )
        )
        source.write_bytes(original)
        self.assertEqual(self.register()["verdict"], "PASS")
        self.assertEqual(self.scan()["verdict"], "PASS")
        cache.unlink()
        self.assertEqual(call("doctor")["scanners"]["radar"]["state"], "changed")

    def test_unknown_and_missing(self):
        self.assertEqual(call("revoke", "other")["findings"][0]["id"], "TRUST_UNKNOWN")
        self.assertEqual(call("doctor")["findings"][0]["id"], "NO_TRUSTED_SCANNER")
        self.assertFalse(self.store.exists())


class Persistence(Workspace):
    def setUp(self):
        super().setUp()
        self.approve()
        self.store = trust.home() / "trust.json"
        self.extra = trust.home() / "unrelated"
        self.extra.write_bytes(b"retain")

    def test_write_close_replace(self):
        create = tempfile.NamedTemporaryFile

        def fail_close(*args, **kwargs):
            temporary = create(*args, **kwargs)

            class RefusingClose:
                name = temporary.name

                def __enter__(self):
                    return self

                def write(self, data):
                    return temporary.write(data)

                def __exit__(self, *exc):
                    temporary.close()
                    raise PermissionError("close")

            return RefusingClose()

        def fail_write(records, stream, **kwargs):
            stream.write("partial")
            raise OSError("write")

        for cmd in ("revoke", "trust"):
            args = (
                ("revoke", "guard")
                if cmd == "revoke"
                else ("trust", "guard", "--source", self.script, "--approve")
            )
            for fault, stub in (
                (
                    "create",
                    patch.object(tempfile, "NamedTemporaryFile", side_effect=PermissionError),
                ),
                ("write", patch.object(trust.json, "dump", side_effect=fail_write)),
                ("close", patch.object(tempfile, "NamedTemporaryFile", side_effect=fail_close)),
                ("replace", patch.object(trust.os, "replace", side_effect=PermissionError)),
            ):
                with self.subTest(command=cmd, fault=fault):
                    before = self.store.read_bytes()
                    with stub:
                        r = call(*args)
                    self.assertEqual(r["verdict"], "ERROR")
                    self.assertEqual(r["findings"][0]["id"], "IO_FAILURE")
                    self.assertEqual(self.store.read_bytes(), before)
                    self.assertEqual(trust.read()["guard"]["enabled"], cmd == "revoke")
                    self.assertCountEqual(trust.home().iterdir(), [self.extra, self.store])
                    self.assertEqual(self.extra.read_bytes(), b"retain")
            self.assertEqual(call(*args)["verdict"], "PASS")
            self.assertEqual(trust.read()["guard"]["enabled"], cmd == "trust")
            self.assertCountEqual(trust.home().iterdir(), [self.extra, self.store])

    def test_cleanup_error_visible(self):
        before = self.store.read_bytes()
        with (
            patch.object(trust.os, "replace", side_effect=PermissionError),
            patch.object(Path, "unlink", side_effect=PermissionError),
        ):
            r = call("revoke", "guard")
        self.assertEqual(r["verdict"], "ERROR")
        self.assertEqual(r["findings"][0]["id"], "TRUST_CLEANUP")
        self.assertNotIn(self.root.name, json.dumps(r))
        self.assertEqual(self.store.read_bytes(), before)
        self.assertEqual(len(set(trust.home().iterdir()) - {self.store, self.extra}), 1)

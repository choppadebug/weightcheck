"""Exercise actual staging and subprocesses with a synthetic HTTP transport."""

import hashlib
import io
import json
import os
import unittest
from unittest.mock import patch
from urllib.request import Request

from weightcheck_core import hub
from weightcheck_core.common import Failure, local, safe_name

from tests.support import Workspace, call, fixture


class Response(io.BytesIO):
    def __init__(self, data, status=200, headers=None):
        super().__init__(data)
        self.headers = headers or {}
        self.status = status


class Hub:
    def __init__(self, body):
        self.body = body
        self.download = body
        self.sha = hashlib.sha256(body).hexdigest()
        self.filename = "q/model.gguf"
        self.commit = "c" * 40
        self.repo = "example/inert"
        self.meta = dict(
            id=self.repo,
            sha=self.commit,
            cardData=dict(base_model="demo/original"),
            siblings=[dict(rfilename=self.filename, size=len(body), lfs=dict(sha256=self.sha))],
        )
        self.requests = []

    def open(self, req, timeout):
        url = req.full_url
        self.requests.append(url)
        if "/api/models/" in url:
            return Response(json.dumps(self.meta).encode())
        assert f"/resolve/{self.commit}/" in url
        if url.endswith("/README.md"):
            return Response(b"demo")
        return Response(self.download if len(self.requests) >= 3 else self.body)

    def args(self, dest):
        return [
            "--repo",
            self.repo,
            "--file",
            self.filename,
            "--runtime",
            "llama.cpp",
            "--revision",
            self.commit,
            "--sha256",
            self.sha,
            "--destination",
            dest,
        ]


class Acquisition(Workspace):
    def setUp(self):
        super().setUp()
        self.server = Hub(fixture())
        self.enterContext(patch.object(hub.http, "build_opener", return_value=self.server))
        self.target = self.root / "model.gguf"

    def acquire(self, *extra):
        return call("acquire", *self.server.args(self.root), *extra)

    def test_preview(self):
        self.approve()
        r = call("scan", *self.server.args(self.root)[:6])
        self.assertEqual(r["verdict"], "INCOMPLETE")
        self.assertEqual([x["id"] for x in r["findings"]], ["LOCAL_VERIFICATION_REQUIRED"])
        self.assertFalse(r["acquisition_allowed"])

    def test_receipt(self):
        self.approve()
        self.server.meta["siblings"].append(dict(rfilename="README.md", size=4))
        r = self.acquire()
        self.assertTrue(r["acquisition_allowed"], r)
        self.assertEqual(self.target.read_bytes(), fixture())
        self.assertEqual(json.loads((self.root / "model.gguf.receipt.json").read_text()), r)
        self.assertIn("/revision/" + self.server.commit, self.server.requests[0])
        self.assertEqual(self.acquire()["verdict"], "ERROR")

    def test_unavailable(self):
        self.assertEqual(self.acquire()["verdict"], "INCOMPLETE")
        self.assertFalse(self.target.exists())
        self.assertEqual(len(self.server.requests), 1)
        self.assertIn("/api/models/", self.server.requests[0])

    def test_revision(self):
        self.approve()
        self.server.meta["sha"] = "b" * 40
        self.assertEqual(self.acquire()["verdict"], "BLOCK")
        self.assertEqual(len(self.server.requests), 1)
        self.assertFalse(self.target.exists())

    def test_corruption(self):
        self.approve()
        self.server.download = fixture()[:-1] + b"x"
        self.assertEqual(self.acquire()["verdict"], "BLOCK")
        self.assertFalse(self.target.exists())

    def test_truncation(self):
        self.approve()
        self.server.download = fixture()[:-5]
        self.assertEqual(self.acquire()["verdict"], "INCOMPLETE")
        self.assertFalse(self.target.exists())

    def test_post_scan_block(self):
        self.approve()

        def result(name, rec, path, sha, execution):
            direct = path.name == "artifact.gguf"
            execution.update(execution="completed", process_exit=2 if direct else 0)
            return ("BLOCK" if direct else "PASS"), False

        with patch("weightcheck_core.adapters.invoke", side_effect=result):
            r = self.acquire()
            self.assertEqual(r["verdict"], "BLOCK")
            self.assertEqual(r["stage"], "assessed")
            self.assertEqual(r["coverage"], "complete")
            self.assertTrue(r["bytes_verified"] and r["assessment_completed"])
            self.assertFalse(r["policy_accepted"] or r["placed"] or r["acquisition_allowed"])
        self.assertFalse(self.target.exists())
        self.assertFalse(list(self.root.glob("*.receipt.json")))

    def test_provenance(self):
        self.approve()
        result = self.acquire("--upstream", "other/original")
        self.assertIn("ORIGIN_UNCONFIRMED", [f["id"] for f in result["findings"]])
        self.assertFalse(self.target.exists())

    def test_no_digest(self):
        self.approve()
        del self.server.meta["siblings"][0]["lfs"]
        self.assertEqual(self.acquire()["verdict"], "INCOMPLETE")
        self.assertFalse(self.target.exists())

    def test_unsafe(self):
        for name in (
            "../model",
            "/bad",
            "a\\b",
            "x:y",
            "NUL.gguf",
            "x/%2e",
            "a.\n",
            "con.foo",
            "a//b",
        ):
            with self.assertRaises(Failure):
                safe_name(name)
        for url in ("http://huggingface.co", "https://bad.invalid", "https://user@huggingface.co"):
            with self.assertRaises(Failure):
                hub.Redirect().redirect_request(Request(hub.ORIGIN), None, 302, "", {}, url)

    def test_reparse_attribute_rejected(self):
        from pathlib import Path
        from types import SimpleNamespace

        attrs = SimpleNamespace(st_mode=0o100644, st_file_attributes=0x400)
        with patch.object(Path, "lstat", return_value=attrs), self.assertRaises(Failure):
            local(self.path)

    def test_symlink(self):
        link = self.root / "link"
        try:
            link.symlink_to(self.path)
        except OSError:
            self.skipTest("symlink permission unavailable")
        with self.assertRaises(Failure):
            local(link)

    def test_redirect_closes_without_reading(self):
        class RedirectBody(io.BytesIO):
            def read(self, *args):
                raise AssertionError("unbounded redirect read")

        req = Request(hub.ORIGIN + "/x", headers={"Range": "bytes=0-7"})
        handler = hub.Redirect()
        from unittest.mock import Mock

        handler.parent = Mock()
        body = RedirectBody()
        handler.http_error_302(
            req, body, 302, "", {"Location": "https://cas-bridge.xethub.hf.co/file"}
        )
        self.assertTrue(body.closed)
        redirected = handler.parent.open.call_args.args[0]
        self.assertEqual(redirected.get_header("Range"), "bytes=0-7")
        req.hops = 4
        with self.assertRaises(Failure):
            handler.http_error_302(req, RedirectBody(), 302, "", {"Location": "/x"})

    def test_range(self):
        self.server.open = lambda *a, **k: Response(b"data", 206, {"Content-Range": "bytes 0-3/10"})
        self.assertEqual(hub.transfer(hub.ORIGIN, 4, total=10), b"data")
        self.server.open = lambda *a, **k: Response(b"data")
        with self.assertRaises(Failure):
            hub.transfer(hub.ORIGIN, 4, total=10)
        with self.assertRaises(Failure):
            hub.transfer(hub.ORIGIN, 2)


@unittest.skipUnless(os.environ.get("WEIGHTCHECK_SYNTHETIC_REPO"), "opt-in synthetic Hub metadata")
class Network(unittest.TestCase):
    def test_public_metadata(self):
        repo = os.environ["WEIGHTCHECK_SYNTHETIC_REPO"]
        revision = os.environ["WEIGHTCHECK_SYNTHETIC_REVISION"]
        self.assertRegex(revision, r"^[a-f0-9]{40}$")
        artifact, _ = hub.resolve(repo, "fixture.gguf", revision)
        self.assertEqual(artifact["revision"], revision)
        self.assertEqual(artifact["repository"], repo)
        self.assertEqual(artifact["sha256"], hashlib.sha256(fixture()).hexdigest())

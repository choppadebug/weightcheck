"""Exercise release harness mechanics with inert synthetic packages and no network."""

import hashlib
import io
import itertools
import json
import struct
from contextlib import redirect_stdout
from unittest.mock import patch

from weightcheck_core import adapters, hub, trust
from weightcheck_core.common import digest
from weightcheck_core.metadata import HEADER

from tests.qualification import contracts, public_fixture, qualify
from tests.support import (
    TEMPLATE,
    TOOL_TEMPLATE,
    Workspace,
    architecture_incomplete_fixture,
    call,
    fixture,
)
from tests.test_acquisition import Hub, Response
from tests.test_distribution import RADAR

# Reconstruct the VM's relevant fields only, never raw third-party output.
MET005_FINDINGS = [
    dict(id="MET005", severity="WARN", suppressed=False),
    dict(id="MET004", severity="INFO", suppressed=False),
    dict(id="MET004", severity="INFO", suppressed=False),
]

CANARY = f"""
import sys,json,pathlib,hashlib
path=pathlib.Path(sys.argv[2])
data=path.read_bytes()
coverage=[dict(id=k,state="examined") for k in ("metadata","tokenizer","chat_templates","structure")]
findings=[] if b"llama." in data else {MET005_FINDINGS!r}
summary=dict(fail=0,warn=int(bool(findings)),info=2 if findings else 0,suppressed=0)
print(json.dumps(dict(tool_version="0.3.1",file=str(path),sha256=hashlib.sha256(data).hexdigest(),
                      findings=findings,summary=summary,coverage=coverage)))
sys.exit(summary["warn"])
"""


class GateMechanics(Workspace):
    def test_canary_met005_requires_review(self):
        body = architecture_incomplete_fixture()
        self.assertEqual(len(body), 416)
        self.assertEqual(
            hashlib.sha256(body).hexdigest(),
            "770dddd7423c745a5f9aab1238edbb498139fa25a97fa1cd4e9bec063a679db4",
        )
        self.assertNotIn(b"llama.", body)
        self.path.write_bytes(body)
        sha = digest(self.path)
        output = json.dumps(
            dict(
                tool_version="0.3.1",
                file=str(self.path),
                sha256=sha,
                findings=MET005_FINDINGS,
                summary=dict(fail=0, warn=1, info=2, suppressed=0),
                coverage=[
                    dict(id=k, state="examined")
                    for k in ("metadata", "tokenizer", "chat_templates", "structure")
                ],
            )
        )
        self.assertEqual(adapters.canary(1, output, self.path, sha), ("REVIEW", False))

    def test_clean_contract_rejects_review(self):
        def unexpected_warning(name, rec, path, sha, state):
            self.assertEqual(path.read_bytes(), fixture(qualification=True))
            state.update(execution="completed", process_exit=1)
            return "REVIEW", False

        with (
            patch.object(adapters, "invoke", side_effect=unexpected_warning),
            self.assertRaisesRegex(AssertionError, "fixture.gguf.*REVIEW"),
        ):
            contracts(self.root, {"canary": {}})

    def test_llama_metadata_and_tensor(self):
        # Decode the wire records independently of the generator's counts and tags.
        for template, qualification, large in (
            (TEMPLATE, False, False),
            ("{{ tools }}" + TEMPLATE, False, False),
            (TEMPLATE, True, False),
            (TOOL_TEMPLATE, True, False),
            (TEMPLATE, True, True),
        ):
            with self.subTest(template=template, qualification=qualification, large=large):
                body = fixture(template, qualification=qualification, large=large)
                stream = io.BytesIO(body)

                def unpack(fmt):
                    return struct.unpack("<" + fmt, stream.read(struct.calcsize("<" + fmt)))

                def string():
                    return stream.read(unpack("Q")[0]).decode()

                magic, version, tensors, entries = unpack("4sIQQ")
                self.assertEqual((magic, version, tensors), (b"GGUF", 3, 1))
                fields = {}
                for _ in range(entries):
                    key = string()
                    self.assertNotIn(key, fields)
                    (tag,) = unpack("I")
                    if tag == 8:
                        fields[key] = string()
                    elif tag == 9:
                        self.assertEqual(unpack("IQ"), (8, 4))
                        fields[key] = [string() for _ in range(4)]
                    elif key == "llama.attention.layer_norm_rms_epsilon":
                        self.assertEqual(tag, 6)
                        (fields[key],) = unpack("f")
                    else:
                        self.assertEqual(tag, 4)
                        (fields[key],) = unpack("I")
                self.assertEqual(fields["general.architecture"], "llama")
                self.assertEqual(fields["tokenizer.chat_template"], template)
                self.assertEqual(fields["llama.context_length"], 512)
                self.assertEqual(fields["llama.block_count"], 1)
                self.assertAlmostEqual(
                    fields["llama.attention.layer_norm_rms_epsilon"], 1e-5, places=10
                )
                width, heads = (2048, 32) if large else (8, 2)
                self.assertEqual(fields["llama.embedding_length"], width)
                self.assertEqual(fields["llama.feed_forward_length"], width * 2)
                self.assertEqual(fields["llama.attention.head_count"], heads)
                self.assertEqual(fields["llama.attention.head_count_kv"], heads // 2)
                self.assertEqual(fields["llama.rope.dimension_count"], width // heads)
                self.assertEqual(string(), "blk.0.ffn_up.weight")
                self.assertEqual(unpack("IQQIQ"), (2, width, width * 2, 0, 0))
                start = (stream.tell() + 31) // 32 * 32
                self.assertEqual(len(body), start + width * width * 2 * 4)
                self.assertEqual(body.count(b"\0", stream.tell()), len(body) - stream.tell())

    def test_qualification_fixture_pins(self):
        for body, size, sha in (
            (
                fixture(qualification=True),
                1216,
                "8a089d97ae08d1a9cdcb4571c0347c172934a891348d7b7c0129fe7290a15d3b",
            ),
            (
                fixture(TOOL_TEMPLATE, qualification=True),
                1280,
                "fb099d9c0422246f1812624d3a68bffeaa7b6cb6dd6ce6ea4d3add393a2d1d8e",
            ),
            (
                fixture(qualification=True, large=True),
                33555136,
                "99f27c2a257020c3b8214aabdaf7a6bc8b5824357efcf6b1b0f5f0b306f0c91c",
            ),
        ):
            self.assertEqual((len(body), hashlib.sha256(body).hexdigest()), (size, sha))

    def test_synthetic_matrix(self):
        self.approve()
        for scanner, module, version, source in (
            ("radar", "gguf_radar", "0.2.8", RADAR),
            ("canary", "c4nary", "0.3.1", CANARY),
        ):
            site = self.root / scanner
            package = site / module
            package.mkdir(parents=True)
            (package / "__init__.py").touch()
            (package / "__main__.py").write_text(source)
            (site / f"{module}-{version}.dist-info").mkdir()
            self.assertEqual(
                call("trust", scanner, "--source", site, "--approve")["verdict"], "PASS"
            )
        original = trust.read()
        # Never emit synthetic evidence as live output.
        with redirect_stdout(io.StringIO()):
            for count in range(1, 4):
                for names in itertools.combinations(original, count):
                    with self.subTest(scanners=names):
                        qualify(names)
        self.assertEqual(trust.read(), original)

    def test_ranged_hub_rehearsal(self):
        self.approve()
        body = fixture(qualification=True, large=True)
        fake = Hub(body)
        fake.filename = "fixture.gguf"
        fake.meta["siblings"][0]["rfilename"] = fake.filename
        original = fake.open

        def read(req, timeout):
            if req.get_header("Range"):
                self.assertEqual(req.get_header("Range"), f"bytes=0-{HEADER - 1}")
                fake.requests.append(req.full_url)
                return Response(
                    body[:HEADER],
                    206,
                    {
                        "Content-Range": f"bytes 0-{HEADER - 1}/{len(body)}",
                        "Content-Length": str(HEADER),
                    },
                )
            return original(req, timeout)

        fake.open = read
        with (
            patch.object(hub.http, "build_opener", return_value=fake),
            redirect_stdout(io.StringIO()),
        ):
            public_fixture(fake.repo, fake.commit)
        self.assertEqual(len(fake.requests), 6)
        self.assertTrue(all(fake.commit in url for url in fake.requests))

    def test_capability_drift(self):
        self.approve()
        records = trust.read()
        records["guard"]["capabilities"] = []
        trust.save(records)
        r = self.scan()
        self.assertEqual(r["findings"][0]["id"], "TRUST_INCOMPATIBLE")
        self.assertEqual(r["checks"][0]["execution"], "refused")

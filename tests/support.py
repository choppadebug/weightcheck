import io
import json
import struct
import tempfile
import unittest
from contextlib import redirect_stdout
from functools import cache
from importlib.util import find_spec
from pathlib import Path
from unittest.mock import patch

from weightcheck_core import cli, trust, validation
from weightcheck_core.common import EXIT, SCANNERS, digest

from tests import SKILL as SKILL

TEMPLATE = "{% for message in messages %}{{ message.content }}{% endfor %}"
TOOL_TEMPLATE = "{% if tools %}{{ tools | tojson }}{% endif %}" + TEMPLATE


def fixture(template=TEMPLATE, duplicate=False, *, qualification=False, large=False):
    """One zero-filled block tensor. No complete model or learned parameters."""
    return _gguf(template, duplicate, qualification, large, include_architecture=True)


def architecture_incomplete_fixture():
    """Exact original 416-byte Canary MET005 reproducer. Negative tests only."""
    return _gguf(TEMPLATE, False, True, False, include_architecture=False)


def _gguf(template, duplicate, qualification, large, *, include_architecture):
    def string(s):
        data = s.encode()
        return struct.pack("<Q", len(data)) + data

    def kv(k, v):
        return string(k) + struct.pack("<I", 8) + string(v)

    entries = []
    if qualification:
        entries.append(kv("tokenizer.ggml.model", "llama"))
        tokens = ("<unk>", "<s>", "</s>", "hello")
        entries.append(
            string("tokenizer.ggml.tokens")
            + struct.pack("<IIQ", 9, 8, len(tokens))
            + b"".join(map(string, tokens))
        )
    entries.append(kv("general.architecture", "llama"))
    if include_architecture:
        # Follow llama.cpp gguf-py scalar encodings (UINT32 and FLOAT32).
        # The large variant needs a full 32 MiB tensor for the range boundary.
        width, heads = (2048, 32) if large else (8, 2)
        feed_forward = 2 * width
        fields = {
            "context_length": 512,
            "embedding_length": width,
            "block_count": 1,
            "feed_forward_length": feed_forward,
            "attention.head_count": heads,
            "attention.head_count_kv": heads // 2,
            "rope.dimension_count": width // heads,
        }
        for key, value in fields.items():
            entries.append(string("llama." + key) + struct.pack("<II", 4, value))
        entries.append(
            string("llama.attention.layer_norm_rms_epsilon") + struct.pack("<If", 6, 1e-5)
        )
        tensor = string("blk.0.ffn_up.weight") + struct.pack("<IQQIQ", 2, width, feed_forward, 0, 0)
        count = width * feed_forward
    else:
        count = 8
        tensor = string("fixture.weight") + struct.pack("<IQIQ", 1, count, 0, 0)
    entries.extend([kv("tokenizer.chat_template", template)] * (1 + duplicate))
    data = struct.pack("<4sIQQ", b"GGUF", 3, 1, len(entries)) + b"".join(entries) + tensor
    return data + b"\0" * ((-len(data)) % 32 + count * 4)


# A test process with the documented output contract. No detection logic.
DOUBLE = r"""
import sys
from pathlib import Path
p=Path(sys.argv[-1])
tag="DANGER" if b"INERT_TEST_LABEL" in p.read_bytes() else "CLEAN"
high=int(tag=="DANGER")
print(f"[{tag}] {p}\n\n=== Summary: 1 file(s), {high} HIGH alert(s), 0 MED, 0 error(s) ===\nVerdict: {tag}")
sys.exit(2*high)
"""


@cache
def schema_validator():
    import jsonschema

    schema = json.loads((SKILL / "references/report.schema.json").read_text())
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())


def call(*args):
    with redirect_stdout(io.StringIO()) as out:
        code = cli.main([*map(str, args), "--json"])
    data = json.loads(out.getvalue())
    if find_spec("jsonschema"):
        schema_validator().validate(data)
    validation.validate(data, code)
    assert code == EXIT[data["verdict"]]
    return data


class Workspace(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.enterContext(patch.object(trust, "home", return_value=self.root / "private"))
        self.path = self.root / "-inert & test model.gguf"
        self.path.write_bytes(fixture())
        self.script = self.root / "gguf_guard.py"
        self.script.write_text(DOUBLE)
        self.enterContext(patch.dict(SCANNERS["guard"], sha256=digest(self.script)))

    def approve(self):
        result = call("trust", "guard", "--source", self.script, "--approve")
        self.assertEqual(result["verdict"], "PASS", result)

    def scan(self, *args, command="scan", runtime="llama.cpp", path=None):
        return call(command, path or self.path, "--runtime", runtime, *args)

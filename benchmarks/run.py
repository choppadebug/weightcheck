"""Offline wall-clock measurements for a generated input and approved installations."""

import json
import sys
import tempfile
import time
from pathlib import Path

root = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(root), str(root / "skills/weightcheck/scripts")]
from weightcheck_core import adapters, trust, validation  # noqa: E402
from weightcheck_core.common import digest, finalize, report  # noqa: E402

from tests.support import TEMPLATE, call, fixture  # noqa: E402


def main():
    inventory = trust.inventory()
    enabled = [name for name, rec in inventory.items() if rec["available"]]
    result = {"versions": {k: inventory[k]["version"] for k in enabled}, "samples": []}
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp).resolve() / "fixture.gguf"
        for label, text in [("basic", TEMPLATE), ("tools", "{{ tools }}" + TEMPLATE)]:
            path.write_bytes(fixture(text))
            sha = digest(path)
            for name in [*enabled, "combined"]:
                for _ in range(3):
                    start = time.perf_counter()
                    if name == "combined":
                        r = call("scan", path, "--runtime", "llama.cpp")
                    else:
                        r = report("scan", "llama.cpp")
                        r.update(
                            mode="local",
                            selection=dict(
                                runtime="llama.cpp",
                                related_count=0,
                                reference_required=False,
                                sha256=None,
                            ),
                            reference_required=False,
                            artifact=dict(format="gguf", size=path.stat().st_size, sha256=sha),
                            required_scanners=validation.identities({name: trust.read()[name]}),
                        )
                        adapters.check(r, path, "gguf", "direct", sha, only={name})
                        finalize(r)
                    result["samples"].append(
                        dict(
                            case=label,
                            scanner=name,
                            verdict=r["verdict"],
                            coverage=r["coverage"],
                            ms=round(1000 * (time.perf_counter() - start), 2),
                        )
                    )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

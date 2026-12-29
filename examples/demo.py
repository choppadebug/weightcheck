"""No network or real scanners. Exercise the acquisition path with inert data."""

import json
import sys
from pathlib import Path
from unittest.mock import patch

root = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(root), str(root / "skills/weightcheck/scripts")]
from weightcheck_core import hub  # noqa: E402

from tests.support import call, fixture  # noqa: E402
from tests.test_acquisition import Acquisition, Hub  # noqa: E402


def main():
    print("SYNTHETIC ONLY | Python CLI, fake Hub, test process, temporary trust and destination")
    case = Acquisition()
    try:
        case.setUp()
        case.approve()
        for candidate, body, expected in [
            ("A", fixture("INERT_TEST_LABEL"), "BLOCK"),
            ("B", fixture(), "PASS"),
        ]:
            server = Hub(body)
            with patch.object(hub.http, "build_opener", return_value=server):
                args = server.args(case.root)
                preview = call("scan", *args[:6])
                print(
                    candidate, "preview", preview["verdict"], [f["id"] for f in preview["findings"]]
                )
                if expected == "BLOCK":
                    assert preview["verdict"] == "BLOCK" and not case.target.exists()
                    continue
                assert [f["id"] for f in preview["findings"]] == ["LOCAL_VERIFICATION_REQUIRED"]
                server.requests.clear()
                saved = case.root / "preview.json"
                saved.write_text(json.dumps(preview))
                receipt = call("acquire", *args, "--preview-report", saved)
                assert receipt["acquisition_allowed"]
                verify = call(
                    "verify",
                    case.target,
                    "--runtime",
                    "llama.cpp",
                    "--sha256",
                    server.sha,
                    "--preview-report",
                    saved,
                    "--receipt",
                    str(case.target) + ".receipt.json",
                )
                assert verify["verdict"] == expected
                print(candidate, "acquired and rechecked", verify["verdict"], server.sha)
    finally:
        case.doCleanups()


if __name__ == "__main__":
    main()

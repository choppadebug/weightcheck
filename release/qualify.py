"""Explicit owner-run gate. Never installs, registers, skips or publishes."""

import argparse
import hashlib
import itertools
import json
import platform
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(root), str(root / "skills/weightcheck/scripts")]
from tests.qualification import approved, public_fixture, qualify  # noqa: E402


def candidate():
    # Bind the harness and helper sources to each manual run without logging local paths.
    names = (root / "release/manifest.txt").read_text().splitlines()
    paths = ["skills/weightcheck/" + name for name in names]
    paths.extend(["release/manifest.txt", "release/qualify.py", "release/package_skill.py"])
    paths.extend(p.relative_to(root).as_posix() for p in (root / "tests").glob("*.py"))
    return {p: hashlib.sha256((root / p).read_bytes()).hexdigest() for p in sorted(paths)}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--scanners", nargs="+", choices=["guard", "radar", "canary"])
    parser.add_argument("--contracts-only", action="store_true")
    parser.add_argument("--authorize-public-fixture", nargs=2, metavar=("REPO", "REVISION"))
    args = parser.parse_args()
    if not __debug__:
        parser.error("Optimized mode unsupported")
    print(platform.platform(), sys.version, flush=True)
    before = candidate()
    print("SOURCE SHA256", json.dumps(before), flush=True)
    run(args, parser)
    if candidate() != before:
        raise RuntimeError("Qualification sources changed during run")
    print("QUALIFICATION COMPLETE", flush=True)


def run(args, parser):
    if args.authorize_public_fixture:
        if args.scanners or args.contracts_only:
            parser.error("Run public fixture separately")
        public_fixture(*args.authorize_public_fixture)
        return
    if args.scanners:
        qualify(set(args.scanners), args.contracts_only)
        return
    names = ["guard", "radar", "canary"]
    approved(names)
    for count in range(1, 4):
        for combination in itertools.combinations(names, count):
            qualify(combination, args.contracts_only)


if __name__ == "__main__":
    main()

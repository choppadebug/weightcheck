"""Build, extract and independently verify the exact portable distribution."""

import argparse
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "skills/weightcheck"
TARGET = ROOT / "dist/weightcheck-0.1.0-alpha.1.zip"
MANIFEST = (ROOT / "release/manifest.txt").read_text().splitlines()


def build(skill=SKILL):
    files = {}
    for path in skill.rglob("*"):
        if path.is_symlink() or getattr(path.lstat(), "st_file_attributes", 0) & 0x400:
            raise ValueError("Unexpected link")
        if path.is_file() and "__pycache__" not in path.relative_to(skill).parts:
            files[path.relative_to(skill).as_posix()] = path
    if sorted(files) != sorted(MANIFEST):
        raise ValueError("Unexpected or missing skill files: " + repr(set(files) ^ set(MANIFEST)))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        for name, path in sorted(files.items()):
            info = zipfile.ZipInfo("weightcheck/" + name)
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, path.read_bytes())
    return buf.getvalue()


def extract(data, dest):
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        if archive.testzip() or sorted(archive.namelist()) != sorted(
            "weightcheck/" + x for x in MANIFEST
        ):
            raise ValueError("Invalid archive")
        archive.extractall(dest)
    return dest / "weightcheck"


def checksum(data, target):
    return (hashlib.sha256(data).hexdigest() + "  " + target.name + "\n").encode("ascii")


def verify(target=TARGET):
    data = target.read_bytes()
    if data != build() or target.with_suffix(".zip.sha256").read_bytes() != checksum(data, target):
        raise ValueError("Stale archive or checksum")
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp).resolve()
        skill = extract(data, base / "profile/.agents/skills")
        if build(skill) != data:
            raise ValueError("Non-reproducible extraction")
        cwd = base / "unrelated"
        cwd.mkdir()
        env = dict(
            os.environ,
            LOCALAPPDATA=str(base),
            XDG_CONFIG_HOME=str(base),
            HOME=str(base),
            USERPROFILE=str(base),
        )
        p = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-B",
                str(skill / "scripts/weightcheck.py"),
                "doctor",
                "--json",
            ],
            env=env,
            cwd=cwd,
            capture_output=True,
            timeout=30,
        )
        if p.returncode != 2 or json.loads(p.stdout)["findings"][0]["id"] != "NO_TRUSTED_SCANNER":
            raise ValueError("Fresh installation failed")
    print(len(MANIFEST), "entries, identical builds, extracted doctor refused as expected")
    print(checksum(data, target).decode().strip())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify existing archive and checksum without replacing them",
    )
    parser.add_argument("--output-dir", type=Path, default=TARGET.parent)
    args = parser.parse_args()
    target = args.output_dir.resolve() / TARGET.name
    if not args.check:
        data = build()
        target.parent.mkdir(exist_ok=True)
        target.write_bytes(data)
        target.with_suffix(".zip.sha256").write_bytes(checksum(data, target))
    verify(target)


if __name__ == "__main__":
    main()

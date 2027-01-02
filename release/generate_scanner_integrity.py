"""Offline maintainer checks for the two reviewed pure-Python wheel layouts."""

import argparse
import base64
import csv
import hashlib
import io
import json
import re
import stat
import struct
import sys
import zipfile
import zlib
from datetime import date
from email.parser import BytesHeaderParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills/weightcheck/scripts"))
from weightcheck_core.integrity import (  # noqa: E402
    DIGEST,
    SCOPE,
    check_paths,
    dist_info,
    policy_id,
)

REFERENCES = ROOT / "skills/weightcheck/references"
REGISTRY = REFERENCES / "scanners.json"
MANIFEST = REFERENCES / "scanner-integrity.json"
SOURCES = ROOT / "release/scanner-sources.json"
PACKAGES = ("canary", "radar")
MIB = 1024**2
MAX_MEMBERS = 128
MAX_FILE = MIB
MAX_TOTAL = 4 * MIB
MAX_ARCHIVE = 2 * MIB
MAX_JSON = 128 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_limited(path, limit):
    require(path.is_file() and not path.is_symlink(), f"Expected a regular file: {path.name}")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    require(len(data) <= limit, f"Size limit exceeded: {path.name}")
    return data


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "Duplicate JSON key")
    return result


def decode(raw):
    obj = json.loads(raw.decode("utf8"), object_pairs_hook=unique)
    require(isinstance(obj, dict), "Expected a JSON object")
    return obj


def encode(obj):
    return (json.dumps(obj, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("ascii")


def identities(registry, sources):
    """The registry owns module names and compatibility. Review inputs pin the wheels."""
    require(set(sources) == set(PACKAGES), "Expected both reviewed wheel identities")
    require(set(registry) == {*PACKAGES, "guard"}, "Unsupported registry")
    require(DIGEST.fullmatch(registry["guard"]["sha256"]), "Missing Guard script pin")
    result = {}
    for name in PACKAGES:
        spec = registry[name]
        ref = sources[name]
        require(
            set(ref)
            == {
                "distribution",
                "version",
                "sha256",
                "url",
                "source",
                "review_date",
                "source_comparison",
                "provenance",
            }
            and all(isinstance(v, str) for v in ref.values()),
            f"{name}: invalid review fields",
        )
        module = spec["module"]
        version = ref["version"]
        require(
            re.fullmatch(r"[a-z][a-z0-9_]*", module)
            and ref["distribution"] == module.replace("_", "-")
            and version == spec["version"]
            and re.fullmatch(r"\d+\.\d+\.\d+", version, re.ASCII),
            f"{name}: registry identity mismatch",
        )
        filename = f"{module}-{version}-py3-none-any.whl"
        require(DIGEST.fullmatch(ref["sha256"]), f"{name}: invalid SHA-256")
        require(
            re.fullmatch(
                r"https://files\.pythonhosted\.org/packages/[a-f0-9]{2}/[a-f0-9]{2}/"
                r"[a-f0-9]{60}/" + re.escape(filename),
                ref["url"],
            ),
            f"{name}: unexpected wheel URL or filename",
        )
        repo, _, revision = ref["source"].rpartition("/tree/")
        require(
            re.fullmatch(r"https://github\.com/[\w-]+/[\w.-]+", repo, re.ASCII)
            and re.fullmatch("[a-f0-9]{40}", revision)
            and spec["source"] in (ref["source"], f"{repo}/tree/v{version}"),
            f"{name}: unexpected upstream revision",
        )
        require(
            date.fromisoformat(ref["review_date"]).isoformat() == ref["review_date"]
            and ref["source_comparison"] in ("git_blobs_exact", "git_blobs_crlf_to_lf")
            and ref["provenance"]
            in ("pypi_publish_statement_observed", "pypi_provenance_unavailable"),
            f"{name}: invalid review evidence",
        )
        result[name] = dict(
            distribution=ref["distribution"],
            module=module,
            version=version,
            filename=filename,
            sha256=ref["sha256"],
        )
    return result


def check_record(data, record):
    rows = csv.reader(io.StringIO(data[record].decode("utf8"), newline=""), strict=True)
    seen = set()
    for path, digest, size in rows:
        require(path in data and path not in seen, "Unknown or duplicate RECORD entry")
        seen.add(path)
        if path == record:
            require(not digest and not size, "Invalid RECORD self-entry")
        else:
            sha = hashlib.sha256(data[path]).digest()
            expected = base64.urlsafe_b64encode(sha).decode("ascii").rstrip("=")
            require(
                digest == "sha256=" + expected and size == str(len(data[path])),
                "RECORD hash or size mismatch",
            )
    require(seen == data.keys(), "Incomplete RECORD")


def check_metadata(data, identity):
    dist = dist_info(identity)
    for file, headers in (
        ("METADATA", {"Name": identity["distribution"], "Version": identity["version"]}),
        ("WHEEL", {"Wheel-Version": "1.0", "Root-Is-Purelib": "true", "Tag": "py3-none-any"}),
    ):
        message = BytesHeaderParser().parsebytes(data[dist + file])
        require(not message.defects, f"Malformed {file}")
        for key, value in headers.items():
            require(message.get_all(key) == [value], f"Unexpected or duplicate {file} {key}")
    require(
        data[dist + "top_level.txt"].splitlines() == [identity["module"].encode("ascii")],
        "Unexpected top-level module",
    )


def read_members(raw):
    # Bound the central directory before ZipFile constructs objects. Reviewed wheels have
    # one disk, no ZIP64, comments, data descriptors, padding or extra fields.
    require(len(raw) >= 22, "Truncated ZIP")
    sig, disk, start, count, total, size, offset, comment = struct.unpack_from(
        "<4s4H2LH", raw, len(raw) - 22
    )
    require(
        sig == b"PK\x05\x06"
        and disk == start == comment == 0
        and count == total
        and 0 < total <= MAX_MEMBERS
        and size <= MAX_MEMBERS * (46 + 200)
        and offset + size == len(raw) - 22,
        "Unsupported ZIP structure or member limit",
    )
    data = {}
    position = expanded = 0
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        require(len(archive.infolist()) == total, "Inconsistent ZIP count")
        for item in archive.infolist():
            name = item.orig_filename
            require(
                name == item.filename
                and name.isascii()
                and len(name) <= 200
                and name not in data
                and "\\" not in name,
                "Duplicate or ambiguous member",
            )
            require(
                item.flag_bits == 0
                and not item.extra
                and not item.comment
                and not item.external_attr & 0x10
                and stat.S_IFMT(item.external_attr >> 16) in (0, stat.S_IFREG)
                and item.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED),
                "Unsupported ZIP member type or flags",
            )
            expanded += item.file_size
            require(item.file_size <= MAX_FILE and expanded <= MAX_TOTAL, "Expanded size limit")
            # zipfile verifies names and CRC. Also reject contradictory local sizes/flags.
            header = struct.unpack_from("<4s5H3L2H", raw, position)
            require(
                item.header_offset == position
                and header[0] == b"PK\x03\x04"
                and header[2:4] == (item.flag_bits, item.compress_type)
                and header[6:] == (item.CRC, item.compress_size, item.file_size, len(name), 0),
                "Inconsistent ZIP local header",
            )
            position += 30 + len(name) + item.compress_size
            data[name] = archive.read(item)
            require(len(data[name]) == item.file_size, "Truncated member")
    require(position == offset, "Unexpected ZIP data")
    return data


def inspect_wheel(path, identity):
    require(path.name == identity["filename"], "Wrong wheel filename")
    raw = read_limited(path, MAX_ARCHIVE)
    require(hashlib.sha256(raw).hexdigest() == identity["sha256"], "Wheel SHA-256 mismatch")
    data = read_members(raw)
    record = dist_info(identity) + "RECORD"
    require(record in data, "Missing RECORD")
    check_paths(identity, data.keys() - {record})
    require(data[identity["module"] + "/__main__.py"].strip(), "Empty module entry point")
    check_metadata(data, identity)
    check_record(data, record)
    return {p: hashlib.sha256(b).hexdigest() for p, b in data.items() if p != record}


def document(sources, specs, files):
    scanners = {}
    reviews = {}
    for name, spec in specs.items():
        payload = files[name]
        require(isinstance(payload, dict) and len(payload) < MAX_MEMBERS, "Invalid file map")
        check_paths(spec, payload)
        require(
            all(isinstance(h, str) and DIGEST.fullmatch(h) for h in payload.values()),
            "Invalid file digest",
        )
        scanners[name] = dict(spec, files=payload)
        reviews[name] = {k: v for k, v in sources[name].items() if k not in spec}
    return dict(schema_version=1, policy_version=1, scope=SCOPE, scanners=scanners, review=reviews)


def validate(raw, sources, specs):
    doc = decode(raw)
    require(
        doc.get("schema_version") == 1 and doc.get("policy_version") == 1,
        "Unsupported schema or policy version",
    )
    files = {name: doc["scanners"][name]["files"] for name in PACKAGES}
    require(raw == encode(document(sources, specs, files)), "Inconsistent or noncanonical manifest")
    return doc


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ("generate", "verify", "check"):
        cmd = commands.add_parser(action, allow_abbrev=False)
        if action != "check":
            for name in PACKAGES:
                cmd.add_argument("--" + name, required=True, type=Path)
        if action == "generate":
            cmd.add_argument("--output", required=True, type=Path, help="New candidate file")
        else:
            cmd.add_argument("--manifest", type=Path, default=MANIFEST)
    args = parser.parse_args(argv)
    try:
        sources = decode(read_limited(SOURCES, MAX_JSON))
        specs = identities(decode(read_limited(REGISTRY, MAX_JSON)), sources)
        if args.action != "generate":
            raw = read_limited(args.manifest, MAX_JSON)
            doc = validate(raw, sources, specs)
        if args.action != "check":
            files = {n: inspect_wheel(getattr(args, n), spec) for n, spec in specs.items()}
            doc = document(sources, specs, files)
            candidate = encode(doc)
            require(len(candidate) <= MAX_JSON, "Manifest size limit")
            if args.action == "generate":
                require(
                    args.output.resolve() != MANIFEST.resolve(), "Use a separate candidate path"
                )
                with args.output.open("xb") as stream:
                    stream.write(candidate)
                print("Candidate written. Independent review required.")
            else:
                require(candidate == raw, "Manifest differs from reviewed wheels")
                print("Manifest matches both pinned wheels.")
        else:
            print("Canonical structure and review pins checked. No wheels examined.")
        for name in PACKAGES:
            print(name, len(doc["scanners"][name]["files"]), "files, policy", policy_id(doc, name))
    except (
        OSError,
        IndexError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        RecursionError,
        csv.Error,
        struct.error,
        zipfile.BadZipFile,
        NotImplementedError,
        zlib.error,
        EOFError,
    ) as err:
        print(f"Integrity check failed: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

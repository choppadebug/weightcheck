"""Discovery never runs tools. Only user-approved source trees enter the runner."""

import hashlib
import json
import os
import re
import sys
import tempfile
from pathlib import Path

from .common import MIB, SCANNERS, Failure, digest, local, now, require, strict_json


def home() -> Path:
    if os.name == "nt":
        root = Path(os.environ["LOCALAPPDATA"]) / "WeightCheck"
    elif sys.platform == "darwin":
        root = Path.home() / "Library/Application Support/WeightCheck"
    else:
        root = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "weightcheck"
    require(root.is_absolute(), "CONFIG_LOCATION")
    return root


def initialize():
    root = home()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    local(root, True)
    if os.name != "nt":
        require(
            root.stat().st_uid == os.getuid() and not root.stat().st_mode & 0o077,
            "CONFIG_PERMISSIONS",
        )
    return root


def read():
    if not home().exists():
        return {}
    path = initialize() / "trust.json"
    if not path.exists():
        return {}
    require(local(path).stat().st_size < MIB, "CONFIG_SIZE")
    data = strict_json(path.read_text("utf8"))
    require(isinstance(data, dict) and data.keys() <= SCANNERS.keys(), "CONFIG_FORMAT")
    for rec in data.values():
        require(
            isinstance(rec, dict)
            and type(rec.get("enabled")) is bool
            and all(
                isinstance(rec.get(k), str) and Path(rec[k]).is_absolute()
                for k in ("source", "python")
            )
            and isinstance(rec.get("fingerprint"), str)
            and re.fullmatch("[0-9a-f]{64}", rec["fingerprint"]),
            "CONFIG_FORMAT",
        )
    return data


def save(records):
    root = initialize()
    with tempfile.NamedTemporaryFile("w", dir=root, delete=False) as f:
        json.dump(records, f, indent=2)
    os.replace(f.name, root / "trust.json")


def fingerprint(name: str, python: Path, source: Path):
    spec = SCANNERS[name]
    h = hashlib.sha256()

    def add(key, path):
        h.update(key.encode() + b"\0" + digest(path).encode())

    add(str(python), local(python))
    h.update(str(source).encode() + b"\0")
    if name == "guard":
        require(
            local(source).stat().st_size <= MIB and digest(source) == spec["sha256"],
            "UNSUPPORTED_BUILD",
        )
        add(str(source), source)
    else:
        local(source, True)
        module = spec["module"]
        metadata = list(source.glob(module + "-*.dist-info"))
        require(
            len(metadata) == 1
            and metadata[0].name == f"{module}-{spec['version']}.dist-info"
            and (source / module / "__main__.py").is_file(),
            "UNSUPPORTED_BUILD",
        )
        # Never import the site to determine its version. No .pth processing.
        total = count = 0
        for root, dirs, files in os.walk(source, onerror=_raise):
            dirs.sort()
            for item in dirs:
                local(Path(root) / item, True)
            for item in sorted(files):
                p = Path(root) / item
                total += local(p).stat().st_size
                count += 1
                require(total <= 1024 * MIB and count <= 30000, "INSTALLATION_LIMIT")
                add(p.relative_to(source).as_posix(), p)
    return h.hexdigest()


def _raise(error):
    raise error


def register(name, source, python):
    require(Path(source).is_absolute() and Path(python).is_absolute(), "ABSOLUTE_PATH_REQUIRED")
    try:
        exe = local(Path(python).resolve(strict=True))
    except FileNotFoundError:
        raise Failure("INTERPRETER_MISSING", "INCOMPLETE") from None
    require(
        exe.suffix.lower() not in {".cmd", ".bat"}
        and (os.name != "nt" or exe.suffix.lower() == ".exe"),
        "INTERPRETER",
    )
    try:
        path = local(source, name != "guard")
    except FileNotFoundError:
        raise Failure("SCANNER_SOURCE_MISSING", "INCOMPLETE") from None
    spec = SCANNERS[name]
    records = read()
    records[name] = dict(
        python=str(exe),
        source=str(path),
        version=spec["version"],
        enabled=True,
        fingerprint=fingerprint(name, exe, path),
        approved=now(),
        trust="user_approved",
        capabilities=spec["capabilities"],
        publisher_verified=False,
    )
    save(records)


def status(name, record):
    if not record:
        return "unregistered"
    if record.get("enabled") is not True:
        return "revoked"
    if (
        record.get("version") != SCANNERS[name]["version"]
        or record.get("trust") != "user_approved"
        or record.get("capabilities") != SCANNERS[name]["capabilities"]
    ):
        return "incompatible"
    try:
        actual = fingerprint(name, Path(record["python"]), Path(record["source"]))
        return "verified" if actual == record["fingerprint"] else "changed"
    except Failure:
        return "changed"
    except OSError:
        return "unavailable"


def discover(name):
    command = SCANNERS[name]["command"]
    for folder in os.get_exec_path():
        p = Path(folder)
        if not p.is_absolute() or p.drive.startswith("\\\\") or p == Path.cwd():
            continue
        for suffix in ("", ".exe") if os.name == "nt" else ("",):
            if (p / (command + suffix)).is_file():
                return True
    return False


def inventory():
    records = read()
    result = {}
    for name, spec in SCANNERS.items():
        rec = records.get(name)
        state = status(name, rec)
        result[name] = dict(
            **spec,
            discovered=discover(name),
            registered=bool(rec),
            state=state,
            available=state == "verified",
            trusted=state == "verified",
            installation=rec["fingerprint"] if rec else None,
            approved=rec.get("approved") if rec else None,
        )
    return result

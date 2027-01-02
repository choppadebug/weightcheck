"""Discovery never runs tools. Only user-approved source trees enter the runner."""

import hashlib
import json
import os
import re
import sys
import tempfile
from pathlib import Path

from . import integrity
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


def directory(*, create=False):
    root = home()
    if create:
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
    local(root, True)
    if os.name != "nt":
        require(
            root.stat().st_uid == os.getuid() and not root.stat().st_mode & 0o077,
            "CONFIG_PERMISSIONS",
        )
    return root


def read():
    try:
        path = local(directory() / "trust.json")
    except FileNotFoundError:
        return {}
    require(path.stat().st_size < MIB, "CONFIG_SIZE")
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


def require_current(records):
    """Stop if the original command's registrations changed, even on reapproval."""
    require(records == read(), "TRUST_CHANGED", "INCOMPLETE")


def save(records):
    root = directory(create=True)
    stream = tempfile.NamedTemporaryFile("w", dir=root, delete=False)
    try:
        with stream:
            json.dump(records, stream, indent=2)
        os.replace(stream.name, root / "trust.json")
    except BaseException:
        # Windows must close the handle before either replacement or deletion.
        try:
            Path(stream.name).unlink(missing_ok=True)
        except OSError as cleanup:
            raise Failure("TRUST_CLEANUP") from cleanup
        raise


def observe(name: str, python: Path, source: Path):
    """Return one full installation fingerprint and the applicable reviewed policy."""
    spec = SCANNERS[name]
    h = hashlib.sha256()

    def add(key, path):
        value = digest(path)
        h.update(key.encode() + b"\0" + value.encode())
        return value

    pin = None
    try:
        add(str(python), local(python))
        h.update(str(source).encode() + b"\0")
        if name == "guard":
            require(
                local(source).stat().st_size <= MIB and add(str(source), source) == spec["sha256"],
                "UNSUPPORTED_BUILD",
            )
        else:
            item, pin = integrity.reference(name)
            integrity.verify_site(local(source, True), item, add)
    except Failure as err:
        if name != "guard" and err.code == "UNSAFE_PATH":
            raise Failure("TRUST_LAYOUT", "INCOMPLETE") from None
        raise
    except (OSError, UnicodeError):
        raise Failure("TRUST_UNAVAILABLE", "INCOMPLETE") from None
    return h.hexdigest(), pin


def approved_policy(name, record):
    """Never reflect a malformed stored value into reports."""
    value = record.get("integrity_policy")
    if name != "guard" and isinstance(value, str) and integrity.DIGEST.fullmatch(value):
        return value
    return None


def register(name, source, python, *, approve):
    require(name in SCANNERS, "TRUST_UNKNOWN")
    require(approve is True, "APPROVAL_REQUIRED")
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
    except Failure as err:
        if name != "guard" and err.code == "UNSAFE_PATH":
            raise Failure("TRUST_LAYOUT", "INCOMPLETE") from None
        raise
    spec = SCANNERS[name]
    records = read()
    fingerprint, pin = observe(name, exe, path)
    record = dict(
        python=str(exe),
        source=str(path),
        version=spec["version"],
        enabled=True,
        fingerprint=fingerprint,
        approved=now(),
        trust="user_approved",
        capabilities=spec["capabilities"],
        publisher_verified=False,
    )
    if name != "guard":
        record["integrity_policy"] = pin
        # Keep 2B approval IDs for read-only compatibility with historical holds.
        record["approval_id"] = os.urandom(16).hex()
        require(observe(name, exe, path) == (fingerprint, pin), "TRUST_CHANGED", "INCOMPLETE")
    require_current(records)
    records[name] = record
    save(records)
    return pin


def historical_hold(name, record):
    approval = record.get("approval_id")
    require(
        isinstance(approval, str) and re.fullmatch("[0-9a-f]{32}", approval),
        "TRUST_POLICY_CHANGED",
        "INCOMPLETE",
    )
    return home() / f"{name}-{approval}.reference-lost"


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
    if name != "guard":
        if "integrity_policy" not in record:
            return "legacy"
        if name not in integrity.PINS:
            return "reference_invalid"
        if approved_policy(name, record) != integrity.PINS[name]:
            return "policy_changed"
    try:
        if name != "guard":
            hold = historical_hold(name, record)
            try:
                hold.lstat()
            except FileNotFoundError:
                pass
            else:
                return "reference_lost"
        actual, _ = observe(name, Path(record["python"]), Path(record["source"]))
        return "verified" if actual == record["fingerprint"] else "changed"
    except Failure as err:
        if err.code.startswith("TRUST_"):
            return err.code.removeprefix("TRUST_").lower()
        return "changed"
    except (OSError, ValueError):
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
            integrity_policy=approved_policy(name, rec) if rec else None,
            approved=rec.get("approved") if rec else None,
        )
    return result

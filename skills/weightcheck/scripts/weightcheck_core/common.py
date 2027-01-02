"""Shared contracts and fail-closed input boundaries."""

import hashlib
import json
import os
import re
import stat
from datetime import UTC, datetime
from pathlib import Path

REF = Path(__file__).resolve().parents[2] / "references"
SCANNERS = json.loads((REF / "scanners.json").read_text("utf8"))
POLICY = json.loads((REF / "policies.json").read_text("utf8"))
EXIT = POLICY["exit"]
MIB = 1024**2
MAX_MODEL = 64 * 1024 * MIB
MAX_TEXT = 1_000_000


class Failure(Exception):
    def __init__(self, code: str, verdict: str = "ERROR"):
        super().__init__(code)
        self.code = code
        self.verdict = verdict


def require(condition, code="INVALID_DATA", verdict="ERROR"):
    if not condition:
        raise Failure(code, verdict)


def now():
    return datetime.now(UTC).isoformat(timespec="seconds")


def strict_json(data):
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), "DUPLICATE_FIELD")
        return obj

    def invalid(_):
        raise Failure("INVALID_NUMBER")

    return json.loads(data, object_pairs_hook=unique, parse_constant=invalid)


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def safe_name(name: str):
    require(isinstance(name, str) and len(name) <= 220, "UNSAFE_NAME")
    for part in name.split("/"):
        require(
            re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9._-]{0,149}", part)
            and not part.endswith(".")
            and ".." not in part
            and not re.fullmatch(r"CON|PRN|AUX|NUL|COM\d|LPT\d", part.split(".")[0], re.I),
            "UNSAFE_NAME",
        )
    return name


def local(path, directory=False) -> Path:
    """Reject UNC, alternate streams, links, junctions and non-regular inputs."""
    p = Path(path)
    require(
        ".." not in p.parts
        and not p.drive.startswith("\\\\")
        and (
            os.name != "nt"
            or (":" not in str(p)[len(p.drive) :] and (not p.drive or p.is_absolute()))
        ),
        "UNSAFE_PATH",
    )
    p = p.absolute()
    for part in reversed([p, *p.parents]):
        info = part.lstat()
        require(
            not stat.S_ISLNK(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400,
            "UNSAFE_PATH",
        )
    require(p.is_dir() if directory else p.is_file(), "UNSAFE_PATH")
    return p.resolve(strict=True)


def report(command, runtime="unknown"):
    return dict(
        schema_version="2.1",
        related=[],
        transfers=[],
        bytes_verified=False,
        placed=False,
        version="0.1.0",
        policy_version=POLICY["version"],
        timestamp=now(),
        command=command,
        runtime=runtime,
        findings=[],
        checks=[],
        comparisons=[],
    )


def finding(r, code, verdict, scope="direct", **details):
    hints = {
        "TRUST_LEGACY": "Have the operator review and explicitly reapprove the installed package.",
        "TRUST_POLICY_CHANGED": "Review the new integrity policy and reapprove manually.",
        "TRUST_CHANGED": "Stop and review the interpreter and installation before reapproval.",
        "TRUST_PACKAGE_MISMATCH": "Review the scanner files against the pinned wheel. Rebuild a clean environment if needed.",
        "TRUST_LAYOUT": "Use the dedicated non-editable site-packages directory with no conflicting files.",
        "TRUST_LIMIT": "Check the scan environment size and directory layout.",
        "TRUST_REFERENCE_MISSING": "Restore the complete reviewed skill and run doctor again.",
        "TRUST_REFERENCE_LOST": "Historical hold. Review and explicitly reapprove this package.",
        "TRUST_REFERENCE_INVALID": "Check the skill and its integrity reference against a reviewed copy.",
        "TRUST_INCOMPATIBLE": "Check the supported scanner version and capabilities before reapproval.",
        "TRUST_CLEANUP": "Registry update failed. Inspect the private trust directory for a temporary copy.",
        "TRUST_UNAVAILABLE": "Check the registered paths and permissions.",
        "TRUST_UNKNOWN": "Use a scanner listed in the installed registry.",
        "TRUST_REVOKED": "Leave disabled unless the operator explicitly approves again.",
        "SCANNER_SOURCE_MISSING": "Save the reviewed script or install the dedicated package first. Supply its existing absolute path.",
        "INTERPRETER_MISSING": "Choose an existing absolute Python executable.",
        "INPUT_UNAVAILABLE": "Check the existing local input file and its permissions.",
        "DESTINATION_MISSING": "Create a private destination directory before acquisition.",
        "DESTINATION_EXISTS": "Choose an empty destination. The model and receipt must both be absent.",
        "INVALID_DIGEST": "Supply exactly 64 hexadecimal SHA-256 digits.",
        "HANDOFF_MISMATCH": "Stop and reconcile the pins, reference, policy and approved scanner set.",
    }
    if code in hints:
        details["hint"] = hints[code]
    r["findings"].append(dict(id=code, verdict=verdict, scope=scope, **details))


def finalize(r):
    findings = r["findings"]
    if (
        r["command"] in ("scan", "compare", "acquire", "verify")
        and not any(c["scope"] == "direct" for c in r["checks"])
        and not any(f["verdict"] in ("ERROR", "INCOMPLETE", "BLOCK") for f in findings)
    ):
        finding(r, "NO_COVERAGE", "INCOMPLETE")
    if r["command"] in ("scan", "compare", "verify", "acquire") and not findings:
        from .validation import complete

        if not complete(r):
            finding(
                r,
                "UNVERIFIED_ACQUISITION" if r["command"] == "acquire" else "MISSING_EVIDENCE",
                "INCOMPLETE",
            )
    verdict = max((f["verdict"] for f in findings), key=EXIT.get, default="PASS")
    r["verdict"] = verdict
    inspected = any(c.get("execution") in ("completed", "timeout", "launched") for c in r["checks"])
    gap = any(
        f["verdict"] in ("ERROR", "INCOMPLETE")
        and f["id"] not in ("PLACEMENT_FAILED", "DESTINATION_EXISTS")
        for f in findings
    )
    done = (
        inspected
        and not gap
        and not any(c["partial"] for c in r["checks"])
        and any(c["scope"] == "direct" for c in r["checks"])
    )
    r["coverage"] = "complete" if done else "partial" if inspected else "none"
    r["assessment_completed"] = done
    r["policy_accepted"] = done and all(f["id"] == "PLACEMENT_FAILED" for f in findings)
    r["acquisition_allowed"] = (
        verdict == "PASS" and r["command"] == "acquire" and r["placed"] and r["policy_accepted"]
    )
    r["recommended_action"] = {
        "PASS": "retain_record",
        "REVIEW": "human_review",
        "BLOCK": "find_alternative",
        "INCOMPLETE": "resolve_missing_checks",
        "ERROR": "resolve_error",
    }[verdict]
    return r

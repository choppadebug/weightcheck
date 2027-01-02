"""Receipt consistency checks. No report can authorize an operation."""

import re
from collections import Counter
from datetime import datetime
from pathlib import Path

from . import integrity, trust
from .common import (
    EXIT,
    MAX_MODEL,
    MAX_TEXT,
    MIB,
    POLICY,
    SCANNERS,
    Failure,
    finalize,
    local,
    require,
    safe_name,
    strict_json,
)
from .metadata import HEADER, SIDE


def identities(records):
    return {
        name: dict(
            version=SCANNERS[name]["version"],
            installation=rec["fingerprint"],
            integrity_policy=trust.approved_policy(name, rec),
            capabilities=SCANNERS[name]["capabilities"],
        )
        for name, rec in records.items()
        if rec["enabled"]
    }


def valid_hash(value):
    return isinstance(value, str) and bool(re.fullmatch("[a-f0-9]{64}", value))


def check(ok):
    require(ok, "INVALID_REPORT")


def current_policy(name):
    return None if name == "guard" else integrity.PINS[name]


def check_scanner(c, selected):
    name = c["scanner"]
    spec = SCANNERS[name]
    identity = selected[name]
    check(c["installation"] == identity["installation"] and valid_hash(c["installation"]))
    check(c["version"] == identity["version"] == spec["version"] and c["format"] in spec["formats"])
    check(identity["capabilities"] == spec["capabilities"] and valid_hash(c["sha256"]))
    check(c["integrity_policy"] == identity["integrity_policy"])
    status = c["execution"]
    if status != "refused":
        check(c["integrity_policy"] == current_policy(name))
    code = c["process_exit"]
    check(status in ("refused", "launch_failed", "launched", "completed", "timeout"))
    check(type(c["partial"]) is bool and c["verdict"] in EXIT)
    if status != "completed":
        check(c["partial"] and c["verdict"] in ("ERROR", "INCOMPLETE"))
        check(code is None or (status == "timeout" and type(code) is int))
    else:
        check(type(code) is int)
        if c["verdict"] in ("ERROR", "INCOMPLETE"):
            check(c["partial"])
        else:
            expected = {"PASS": 0, "REVIEW": 2 if name == "radar" else 1, "BLOCK": 2}
            check(code == expected[c["verdict"]] and (c["verdict"] != "PASS" or not c["partial"]))


def check_remote(r, preview):
    a = r["artifact"]
    check(
        safe_name(a["repository"]).count("/") == 1
        and a["publisher"] == a["repository"].split("/")[0]
    )
    check(
        re.fullmatch("[a-f0-9]{40}", a["revision"])
        and safe_name(a["file"]).lower().endswith(".gguf")
    )
    check(
        a["origin"] == "publisher_claim_only"
        and a.get("expected_upstream", a["claimed_upstream"]) == a["claimed_upstream"]
    )
    if a["claimed_upstream"] is not None:
        check(safe_name(a["claimed_upstream"]).count("/") == 1)
    check(
        a["format"] == "gguf"
        and valid_hash(r["prefix_sha256"])
        and valid_hash(r["template_sha256"])
    )
    check(r["prefix_bytes"] == min(a["size"], HEADER))
    if a["size"] <= HEADER:
        check(r["prefix_sha256"] == a["sha256"])
    expected = [("metadata", 4 * MIB), ("prefix", r["prefix_bytes"])]
    names = {fmt: name for name, fmt in SIDE.items()}
    for item in r["related"]:
        check(item["scope"] == "repository" and 0 < item["size"] <= MAX_TEXT)
        expected.append((names[item["format"]], item["size"]))
    if not preview:
        expected.append(("full", a["size"]))
    check(
        len(expected) == len(r["transfers"]) and len(set(k for k, _ in expected)) == len(expected)
    )
    for (purpose, limit), t in zip(expected, r["transfers"], strict=True):
        check(t["purpose"] == purpose and t["limit"] == limit and t["complete"] is True)
        check(t["ranged"] is (purpose == "prefix" and a["size"] > HEADER))
        check(1 <= t["requests"] <= 5 and 0 < t["bytes"] <= limit)
        check(purpose == "metadata" or t["bytes"] == limit)


def evidence(r, preview=False):
    a = r["artifact"]
    selected = r["required_scanners"]
    selection = r["selection"]
    check(
        selection["runtime"] == r["runtime"]
        and selection["reference_required"] is r["reference_required"]
    )
    check(selection["sha256"] == r.get("expected_sha256"))
    check(selection["related_count"] == (len(r["related"]) if r["mode"] == "local" else 0))
    if r["mode"] != "local":
        check(selection["repository"] == a["repository"] and selection["file"] == a["file"])
        check(
            selection["revision"] == a["revision"]
            or (r["command"] != "acquire" and selection["revision"] is None)
        )
        check(selection.get("upstream") == a.get("expected_upstream"))
    else:
        check("repository" not in selection and "stage" not in r)
    if "continuity" in r:
        cont = r["continuity"]
        check((r["command"], cont["previous"]) in (("verify", "acquire"), ("acquire", "preview")))
        check(
            safe_name(cont["repository"]).count("/") == 1
            and safe_name(cont["file"]).lower().endswith(".gguf")
            and re.fullmatch("[0-9a-f]{40}", cont["revision"])
        )
        if r["command"] == "acquire":
            check(all(cont[k] == a[k] for k in ("repository", "revision", "file")))
    check(selected and selected.keys() <= SCANNERS.keys())
    for name, identity in selected.items():
        check(identity["version"] == SCANNERS[name]["version"])
        check(identity["capabilities"] == SCANNERS[name]["capabilities"])
        check(valid_hash(identity["installation"]))
        pin = identity["integrity_policy"]
        check(pin is None or valid_hash(pin))
        if name == "guard":
            check(pin is None)
        elif preview or r["command"] == "acquire" or any(c["scanner"] == name for c in r["checks"]):
            check(pin == integrity.reference(name)[1])
    check(type(a["size"]) is int and 0 < a["size"] <= MAX_MODEL and valid_hash(a["sha256"]))
    check(
        r["runtime"] in ("llama.cpp", "ollama", "lm-studio")
        and a["format"] in POLICY["runtime_targets"][r["runtime"]]
    )
    check(r.get("configuration_only", False) is (a["format"] == "modelfile"))
    check(r.get("expected_sha256", a["sha256"]) == a["sha256"])
    if not preview and r["command"] in ("verify", "acquire"):
        check(r["expected_sha256"] == a["sha256"] and r["bytes_verified"] is True)
    elif not preview:
        check(r["bytes_verified"] is ("expected_sha256" in r))
    required = []

    def add(fmt, scope, sha, only=None):
        matching = [
            n for n in selected if fmt in SCANNERS[n]["formats"] and (only is None or n == only)
        ]
        check(matching or scope != "direct")
        required.extend((name, fmt, scope, sha) for name in matching)
        return bool(matching)

    if preview or r["command"] == "acquire":
        check(r["mode"] == ("staged" if r["command"] == "acquire" else "preview"))
        check_remote(r, preview)
        add("gguf", "preview", r["prefix_sha256"], "guard")
        add("template", "preview", r["template_sha256"], "radar")
        check(required)
    else:
        check(r["mode"] == "local" and not r["transfers"] and "repository" not in a)
    if not preview:
        add(a["format"], "direct", a["sha256"])
    comparisons = []
    for item in r["related"]:
        fmt = item["format"]
        scope = (
            "direct"
            if r["mode"] == "local" and fmt in POLICY["runtime_targets"][r["runtime"]]
            else "repository"
        )
        check(item["scope"] == scope and valid_hash(item["sha256"]) and fmt in SIDE.values())
        check(item["scanner_attempted"] is add(fmt, scope, item["sha256"]))
        comparisons.append((fmt, scope, item["sha256"], False))
    check(r["reference_required"] is ("reference" in r))
    check(r["command"] != "compare" or r["reference_required"])
    if r["reference_required"]:
        ref = r["reference"]
        check(
            ref["method"] == "user_selected_local"
            and valid_hash(ref["sha256"])
            and ref["format"] in ("gguf", "template", "tokenizer", "modelfile")
        )
        comparisons.append((ref["method"], "direct", ref["sha256"], True))
    for (source, scope, sha, mandatory), c in zip(comparisons, r["comparisons"], strict=True):
        check(
            c["reference"] == source
            and c["scope"] == scope
            and c["sha256"] == sha
            and c["required"] is mandatory
        )
        check(
            c["result"] in ("exact", "line_endings")
            or (not mandatory and c["result"] in ("missing", "inapplicable"))
        )
    for c in r["checks"]:
        check_scanner(c, selected)
        check(c["verdict"] == "PASS" and not c["partial"])
    check(
        Counter(required)
        == Counter((c["scanner"], c["format"], c["scope"], c["sha256"]) for c in r["checks"])
    )


INVALID = (
    Failure,
    KeyError,
    ValueError,
    TypeError,
    AttributeError,
    IndexError,
    OverflowError,
    RecursionError,
)


def complete(r, preview=False):
    try:
        evidence(r, preview)
        return True
    except INVALID:
        return False


def check_inventory(r):
    inventory = r["scanners"]
    check(inventory.keys() == SCANNERS.keys())
    for name, s in inventory.items():
        check(all(s[k] == v for k, v in SCANNERS[name].items()))
        check(s["available"] is s["trusted"] is (s["state"] == "verified"))
        check(s["registered"] is (s["state"] != "unregistered"))
        check(valid_hash(s["installation"]) if s["registered"] else s["installation"] is None)
        pin = s["integrity_policy"]
        check(pin is None or valid_hash(pin))
        if s["state"] in ("legacy", "unregistered") or name == "guard":
            check(pin is None)
        if s["trusted"]:
            check(pin == current_policy(name))


def validate(r, exit_code):
    """Validate semantics under the installed policy. Raises Failure on mismatch."""
    try:
        check(
            r["schema_version"] == "2.1"
            and r["policy_version"] == POLICY["version"]
            and r["version"] == "0.1.0"
        )
        check(
            all(
                type(r[k]) is bool
                for k in (
                    "assessment_completed",
                    "policy_accepted",
                    "acquisition_allowed",
                    "placed",
                    "bytes_verified",
                )
            )
        )
        check(type(exit_code) is int and EXIT[r["verdict"]] == exit_code)
        check(datetime.fromisoformat(r["timestamp"]).utcoffset() is not None)
        cmd = r["command"]
        assessment = cmd in ("scan", "compare", "acquire", "verify")
        check(
            assessment
            or cmd in ("init", "trust", "revoke", "doctor", "scanners", "invalid", "evidence")
        )
        check(
            r["runtime"] in POLICY["runtime_targets"] and (assessment or r["runtime"] == "unknown")
        )
        if "mode" in r:
            check(
                r["mode"]
                in {
                    "scan": ("local", "metadata", "preview"),
                    "compare": ("local", "preview"),
                    "verify": ("local",),
                    "acquire": ("staged",),
                }[cmd]
            )
        check(
            ("scanners" not in r or cmd in ("doctor", "scanners"))
            and ("scanner" not in r or cmd in ("trust", "revoke"))
            and ("integrity_policy" in r) == (cmd == "trust" and r["verdict"] == "PASS")
        )
        if "scanners" in r:
            check_inventory(r)
        for c in r["checks"]:
            check_scanner(c, r["required_scanners"])
            if c["verdict"] != "PASS":
                check(
                    any(
                        f.get("scanner") == c["scanner"]
                        and f["verdict"] == c["verdict"]
                        and f["scope"] == c["scope"]
                        for f in r["findings"]
                    )
                )
        check(all(f["verdict"] in EXIT and f["verdict"] != "PASS" for f in r["findings"]))
        if r["verdict"] != "PASS":
            check(r["findings"])
        if r["verdict"] == "PASS":
            check(not r["findings"] and cmd not in ("invalid", "evidence"))
            if assessment:
                evidence(r)
            elif cmd in ("doctor", "scanners"):
                inventory = r["scanners"]
                if cmd == "doctor":
                    check(any(s["available"] for s in inventory.values()))
                    check(
                        all(
                            s["state"] in ("verified", "revoked", "unregistered")
                            for s in inventory.values()
                        )
                    )
            elif cmd in ("trust", "revoke"):
                check(r["scanner"] in SCANNERS)
                if cmd == "trust":
                    check(r["integrity_policy"] == current_policy(r["scanner"]))
        if not assessment:
            check(
                not r["checks"]
                and not r["comparisons"]
                and not r["related"]
                and not r["transfers"]
                and not r["bytes_verified"]
                and "artifact" not in r
            )
        if r.get("mode") == "metadata":
            check(
                cmd == "scan"
                and not r["checks"]
                and all(t["purpose"] == "metadata" for t in r["transfers"])
            )
        if r.get("mode") == "preview" and [f["id"] for f in r["findings"]] == [
            "LOCAL_VERIFICATION_REQUIRED"
        ]:
            check(
                cmd in ("scan", "compare")
                and r["stage"] == "preview"
                and r["verdict"] == "INCOMPLETE"
                and not r["bytes_verified"]
            )
            evidence(r, True)
        success = cmd == "acquire" and r["verdict"] == "PASS"
        check(
            r["placed"] is success
            and ("completed" in r) == success
            and (r.get("stage") == "placed") == success
        )
        if r["policy_accepted"] and not success and cmd == "acquire":
            check(
                r["stage"] == "assessed"
                and [f["id"] for f in r["findings"]] == ["PLACEMENT_FAILED"]
            )
            evidence(r)
        if success:
            check(datetime.fromisoformat(r["completed"]) >= datetime.fromisoformat(r["timestamp"]))
        expected = finalize(dict(r, findings=list(r["findings"])))
        check(expected == r)
    except INVALID:
        raise Failure("INVALID_REPORT") from None


def prior_report(path, preview):
    try:
        source = local(path)
        check(source.stat().st_size <= MIB)
        old = strict_json(source.read_text("utf-8-sig"))
        validate(old, 2 if preview else 0)
        if preview:
            check(
                old["mode"] == "preview"
                and [f["id"] for f in old["findings"]] == ["LOCAL_VERIFICATION_REQUIRED"]
            )
        else:
            check(old["command"] == "acquire" and old["placed"])
        return old
    except (*INVALID, OSError):
        raise Failure("HANDOFF_MISMATCH", "INCOMPLETE") from None


def preflight(r, args):
    old = prior_report(args.preview_report, True)
    a = old["artifact"]
    require(
        (a["repository"], a["file"], a["revision"], a["sha256"], a.get("expected_upstream"))
        == (args.repo, args.file, args.revision, args.sha256, args.upstream)
        and all(r[k] == old[k] for k in ("required_scanners", "runtime", "reference_required")),
        "HANDOFF_MISMATCH",
        "INCOMPLETE",
    )
    return old


def handoff(r, old, previous, artifact_path=None):
    try:
        preview = previous == "preview"
        for key in (
            "runtime",
            "policy_version",
            "required_scanners",
            "reference_required",
            "reference",
        ):
            check(old.get(key) == r.get(key))
        if preview:
            for key in (
                "artifact",
                "prefix_sha256",
                "template_sha256",
                "related",
                "comparisons",
                "checks",
            ):
                current = r[key]
                if key == "checks":
                    current = [c for c in current if c["scope"] != "direct"]
                check(old[key] == current)
        else:
            check(Path(old["artifact"]["file"]).name == Path(artifact_path).name)
            for key in ("format", "size", "sha256"):
                check(old["artifact"][key] == r["artifact"][key])
            check(
                [c for c in old["checks"] if c["scope"] == "direct"]
                == [c for c in r["checks"] if c["scope"] == "direct" and c["format"] == "gguf"]
            )
            check(
                [c for c in old["comparisons"] if c["required"]]
                == [c for c in r["comparisons"] if c["required"]]
            )
        r["continuity"] = dict(
            previous=previous,
            repository=old["artifact"]["repository"],
            revision=old["artifact"]["revision"],
            file=old["artifact"]["file"],
        )
    except (*INVALID, OSError):
        raise Failure("HANDOFF_MISMATCH", "INCOMPLETE") from None

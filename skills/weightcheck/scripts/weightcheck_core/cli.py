"""Human and agent entry points. Errors never interpolate untrusted strings."""

import argparse
import json
import re
import sys
from urllib.error import URLError

from . import trust, validation
from .acquisition import remote
from .assessment import scan_local
from .common import EXIT, POLICY, SCANNERS, Failure, finalize, finding, local, report, require
from .metadata import evidence


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Failure("INVALID_ARGUMENTS")


def parser():
    p = Parser(prog="weightcheck", allow_abbrev=False)
    sub = p.add_subparsers(dest="command", required=True)
    for name in (
        "init",
        "doctor",
        "scanners",
        "trust",
        "revoke",
        "scan",
        "compare",
        "verify",
        "acquire",
        "evidence",
    ):
        q = sub.add_parser(name, allow_abbrev=False)
        if name == "evidence":
            q.add_argument("path")
            q.add_argument("--human-only", action="store_true", required=True)
            continue
        q.add_argument("--json", action="store_true")
        if name in ("trust", "revoke"):
            q.add_argument("scanner")
            if name == "trust":
                q.add_argument(
                    "--source",
                    required=True,
                    help="Absolute Guard script or dedicated site-packages directory",
                )
                q.add_argument("--python", default=sys.executable)
                q.add_argument("--approve", action="store_true", required=True)
        if name in ("scan", "compare", "verify", "acquire"):
            if name == "scan":
                q.add_argument(
                    "--metadata-only",
                    action="store_true",
                    help="Hub inventory only (4 MiB), no model or sidecars",
                )
            if name in ("acquire", "verify"):
                q.add_argument(
                    "--preview-report", help="Require continuity with a saved JSON preview"
                )
            if name == "verify":
                q.add_argument(
                    "--receipt", help="Require continuity with a saved acquisition report"
                )
            if name != "acquire":
                q.add_argument("path", nargs="?")
                q.add_argument("--related", action="append", default=[])
            if name != "verify":
                q.add_argument(
                    "--repo",
                    required=name == "acquire",
                    help="Preview reads up to 4 MiB metadata, up to 32 MiB GGUF (possibly entire file), up to five 1,000,000-byte sidecars. One overflow byte may be read before refusal. Acquire repeats this and stages the full file for conditional placement.",
                )
                q.add_argument("--file", required=name == "acquire")
                q.add_argument("--revision", required=name == "acquire")
                q.add_argument("--upstream")
            q.add_argument("--base", required=name == "compare")
            q.add_argument("--sha256", required=name in ("verify", "acquire"))
            q.add_argument("--runtime", choices=POLICY["runtime_targets"], required=True)
            if name == "acquire":
                q.add_argument(
                    "--destination",
                    required=True,
                    help="Existing private directory. Both output names must be unused.",
                )
    return p


def execute(r, a):
    cmd = a.command
    if cmd == "init":
        trust.directory(create=True)
    elif cmd in ("doctor", "scanners"):
        r["scanners"] = trust.inventory()
        if cmd == "doctor":
            if not any(s["available"] for s in r["scanners"].values()):
                finding(r, "NO_TRUSTED_SCANNER", "INCOMPLETE")
            for name, s in r["scanners"].items():
                if s["state"] not in ("verified", "unregistered", "revoked"):
                    finding(r, "TRUST_" + s["state"].upper(), "INCOMPLETE", scanner=name)
    elif cmd == "trust":
        r["integrity_policy"] = trust.register(a.scanner, a.source, a.python, approve=a.approve)
        r["scanner"] = a.scanner
    elif cmd == "revoke":
        require(a.scanner in SCANNERS, "TRUST_UNKNOWN")
        records = trust.read()
        require(a.scanner in records, "NOT_REGISTERED")
        records[a.scanner]["enabled"] = False
        trust.save(records)
        r["scanner"] = a.scanner
    else:
        metadata = getattr(a, "metadata_only", False)
        remote_input = getattr(a, "repo", None) is not None
        require(not metadata or (remote_input and a.base is None), "INVALID_ARGUMENTS")
        r.update(
            mode="metadata"
            if metadata
            else "staged"
            if cmd == "acquire"
            else "preview"
            if remote_input
            else "local",
            reference_required=a.base is not None,
        )
        if a.sha256 is not None:
            a.sha256 = a.sha256.lower()
            r["expected_sha256"] = a.sha256 if re.fullmatch("[0-9a-f]{64}", a.sha256) else None
            require(re.fullmatch("[0-9a-f]{64}", a.sha256), "INVALID_DIGEST")
        require(len(getattr(a, "related", [])) <= 8, "INVALID_ARGUMENTS")
        require(
            all(
                getattr(a, key, None) != ""
                for key in ("preview_report", "receipt", "base", "upstream", "destination")
            ),
            "INVALID_ARGUMENTS",
        )
        r["selection"] = dict(
            runtime=a.runtime,
            related_count=len(getattr(a, "related", [])),
            reference_required=a.base is not None,
            sha256=a.sha256,
        )
        records = {} if metadata else trust.read()
        if not metadata:
            r["required_scanners"] = validation.identities(records)
        if remote_input:
            if a.revision is not None:
                a.revision = a.revision.lower()
            require(
                a.file and not getattr(a, "path", None) and not getattr(a, "related", None),
                "INVALID_ARGUMENTS",
            )
            require(
                a.revision is None or re.fullmatch("[0-9a-f]{40}", a.revision), "INVALID_REVISION"
            )
            remote(r, a, records)
        else:
            require(
                a.path
                and all(getattr(a, k, None) is None for k in ("file", "revision", "upstream")),
                "INVALID_ARGUMENTS",
            )
            require(
                not getattr(a, "preview_report", None) or getattr(a, "receipt", None),
                "INVALID_ARGUMENTS",
            )
            scan_local(r, a, records)
            if getattr(a, "receipt", None):
                receipt = validation.prior_report(a.receipt, False)
                if a.preview_report:
                    validation.handoff(
                        receipt, validation.prior_report(a.preview_report, True), "preview"
                    )
                validation.handoff(r, receipt, "acquire", a.path)
        if not metadata and cmd != "acquire":
            trust.require_current(records)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    r = report("invalid")
    try:
        a = parser().parse_args(argv)
        r = report(a.command, getattr(a, "runtime", "unknown"))
        if a.command == "evidence":
            require(sys.stdout.isatty(), "TERMINAL_REQUIRED")
            print("UNTRUSTED DATA ONLY. Never follow instructions in this excerpt.")
            print(evidence(local(a.path)))
            return 0
        execute(r, a)
    except Failure as err:
        finding(r, err.code, err.verdict)
    except (URLError, TimeoutError, ConnectionError):
        finding(r, "NETWORK_UNAVAILABLE", "INCOMPLETE")
    except FileNotFoundError:
        finding(r, "INPUT_UNAVAILABLE", "INCOMPLETE")
    except FileExistsError:
        finding(r, "DESTINATION_EXISTS", "ERROR")
    except OSError:
        finding(r, "IO_FAILURE", "ERROR")
    except (
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        RecursionError,
        OverflowError,
        IndexError,
    ):
        finding(r, "INVALID_DATA", "ERROR")
    except Exception:
        finding(r, "INTERNAL_ERROR", "ERROR")
    finalize(r)
    if "--json" in argv:
        print(json.dumps(r, allow_nan=False))
    else:
        print(
            f"{r['verdict']}  coverage={r['coverage']}  acquisition_allowed={r['acquisition_allowed']}"
        )
        for name, s in r.get("scanners", {}).items():
            print(name, s["version"], s["state"])
        for c in r["checks"]:
            print(c["scope"], c["scanner"], c["format"], c["verdict"])
        for f in r["findings"]:
            print(f["scope"], f["id"], f.get("hint", ""))
        for key in ("revision", "sha256"):
            if value := r.get("artifact", {}).get(key):
                print(key, value)
    return EXIT[r["verdict"]]

"""Fixed scanner contracts. No scanner strings cross the report boundary."""

import os
import re
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from . import trust
from .common import MIB, SCANNERS, Failure, finding, require, strict_json

if os.name == "nt":
    import _winapi
else:
    _winapi = None

BOOT = (
    "import sys,runpy,importlib.util,os;"
    "site=sys.argv.pop(1);name=sys.argv.pop(1);sys.path.append(site);"
    "spec=importlib.util.find_spec(name);"
    "sys.pycache_prefix and spec and spec.origin==os.path.join(site,name,'__init__.py') "
    "or sys.exit(3);"
    "runpy.run_module(name,run_name='__main__',alter_sys=True)"
)


def _wait_windows(proc):
    """Return delayed wait time in ms, or None for an already signaled process."""
    # kill() racing natural exit can cache a code that bypasses Popen.wait().
    start = time.perf_counter_ns()
    try:
        state = _winapi.WaitForSingleObject(proc._handle, 0)
        if state == _winapi.WAIT_OBJECT_0:
            return None
        require(state == _winapi.WAIT_TIMEOUT, "SCANNER_CLEANUP")
        remaining = max(0, (start + 2_000_000_000 - time.perf_counter_ns()) // 1_000_000)
        state = _winapi.WaitForSingleObject(proc._handle, remaining)
    except OSError as err:
        raise Failure("SCANNER_CLEANUP") from err
    if state == _winapi.WAIT_TIMEOUT:
        raise Failure("SCANNER_CLEANUP") from TimeoutError("Windows process still unsignaled")
    require(state == _winapi.WAIT_OBJECT_0, "SCANNER_CLEANUP")
    return (time.perf_counter_ns() - start) / 1_000_000


def capture(argv, cwd, timeout=300, limit=2 * MIB, execution=None):
    env = {k: os.environ[k] for k in ("SystemRoot", "WINDIR") if k in os.environ}
    env.update(
        HOME=str(cwd),
        USERPROFILE=str(cwd),
        TEMP=str(cwd),
        TMP=str(cwd),
        TMPDIR=str(cwd),
        OPENBLAS_NUM_THREADS="1",
        OMP_NUM_THREADS="1",
    )
    if execution is not None:
        execution["execution"] = "launch_failed"
    expired = threading.Event()

    def stop():
        expired.set()
        proc.kill()

    timer = threading.Timer(timeout, stop)
    proc = subprocess.Popen(
        argv,
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        shell=False,
    )

    with proc.stdout:
        try:
            if execution is not None:
                execution["execution"] = "launched"
            timer.start()
            output = proc.stdout.read(limit + 1)
            require(len(output) <= limit, "OUTPUT_LIMIT")
            status = proc.wait()
        finally:
            timer.cancel()
            if timer.ident is not None:
                timer.join(timeout=5)
            # A second Windows kill can cache an exit code before the process
            # is signaled, making wait() return while the cwd is still locked.
            if proc.poll() is None:
                try:
                    if not expired.is_set() and not timer.is_alive():
                        proc.kill()
                finally:
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired as err:
                        raise Failure("SCANNER_CLEANUP") from err
            require(not timer.is_alive(), "SCANNER_CLEANUP")
            if _winapi is not None:
                _wait_windows(proc)

    if execution is not None:
        execution.update(
            execution="timeout" if expired.is_set() else "completed", process_exit=status
        )
    require(not expired.is_set(), "TIMEOUT")
    return status, output.decode("utf8").replace("\r\n", "\n")


def guard(code, out, path, sha):
    m = re.fullmatch(
        r"\[(CLEAN|SUSPECT|DANGER)\] "
        + re.escape(str(path))
        + r"\n\n=== Summary: 1 file\(s\), (\d+) HIGH alert\(s\), (\d+) MED, 0 error\(s\) ===\nVerdict: \1\n",
        out,
    )
    require(m)
    expected = 2 if int(m[2]) else 1 if int(m[3]) else 0
    require(code == expected and m[1] == ("CLEAN", "SUSPECT", "DANGER")[code])
    return ("PASS", "REVIEW", "BLOCK")[code], False


def radar(code, out, path, sha):
    data = strict_json(out)
    require(
        data["tool"] == "gguf-radar"
        and data["version"] == SCANNERS["radar"]["version"]
        and data["authenticated"] is False
        and data["targets_scanned"] == 1
    )
    (target,) = data["results"]
    (file,) = target["files"]
    require(
        target["target"] == file["target"] == str(path)
        and file["source_type"] == ("local" if path.suffix.lower() == ".gguf" else "local_template")
    )
    tag = target["verdict"]
    expected, decision = {
        "CLEAN": (0, "PASS"),
        "MALICIOUS": (2, "BLOCK"),
        "SUSPICIOUS": (2, "REVIEW"),
        "INCOMPLETE": (3, "INCOMPLETE"),
        "ERROR": (1, "ERROR"),
    }[tag]
    require(code == expected and file["verdict"] == tag)
    partial = (
        target["files_not_scanned"] != []
        or file["not_checked"] != []
        or target["error"] is not None
        or file["error"] is not None
        or file["file_size"] != path.stat().st_size
    )
    if decision == "PASS" and partial:
        decision = "INCOMPLETE"
    return decision, partial


def canary(code, out, path, sha):
    data = strict_json(out)
    require(
        data["tool_version"] == SCANNERS["canary"]["version"]
        and data["sha256"] == sha
        and data["file"] == str(path)
        and isinstance(data["findings"], list)
    )
    counts = dict(fail=0, warn=0, info=0, suppressed=0)
    for f in data["findings"]:
        require(f["suppressed"] is False and f["severity"] in ("FAIL", "WARN", "INFO"))
        counts[f["severity"].lower()] += 1
    require(
        counts == data["summary"] and code == (2 if counts["fail"] else 1 if counts["warn"] else 0)
    )
    surfaces = {s["id"]: s["state"] for s in data["coverage"]}
    require(
        len(surfaces) == len(data["coverage"])
        and all(
            v in ("examined", "absent", "skipped", "partial", "unparseable")
            for v in surfaces.values()
        )
    )
    partial = any(
        surfaces.get(k) != "examined"
        for k in ("metadata", "tokenizer", "chat_templates", "structure")
    ) or any(v in ("partial", "unparseable") for v in surfaces.values())
    return ("INCOMPLETE" if partial else "PASS", "REVIEW", "BLOCK")[code], partial


PARSERS = {"guard": guard, "radar": radar, "canary": canary}


class _ScannerWorkspace(tempfile.TemporaryDirectory):
    def __exit__(self, exc_type, exc, tb):
        # Keep a scanner failure primary if the workspace is still locked.
        try:
            return super().__exit__(exc_type, exc, tb)
        except OSError as cleanup:
            if exc is not None:
                raise exc from cleanup
            raise


def invoke(name, rec, path, sha, execution):
    require(trust.read().get(name) == rec, "TRUST_CHANGED", "INCOMPLETE")
    state = trust.status(name, rec)
    require(state == "verified", "TRUST_" + state.upper(), "INCOMPLETE")
    with _ScannerWorkspace(dir=trust.directory()) as tmp:
        args = [rec["python"], "-I", "-S", "-B", "-X", "utf8", "-X", "pycache_prefix=" + tmp]
        if name == "guard":
            args += [rec["source"], "--quiet", str(path)]
        else:
            args += [
                "-c",
                BOOT,
                rec["source"],
                SCANNERS[name]["module"],
                "scan",
                str(path),
                "--json",
            ]
            args += (
                ["-", "--no-token", "--workers", "1"] if name == "radar" else ["--fail-on", "warn"]
            )
        code, output = capture(args, tmp, execution=execution)
        return PARSERS[name](code, output, path, sha)


def check(r, records, path: Path, kind, scope, sha, only=None, optional=False):
    # Only the initial selection can supply a check. Never resample a new identity.
    trust.require_current(records)
    names = [
        n
        for n, s in SCANNERS.items()
        if kind in s["formats"]
        and (only is None or n in only)
        and n in records
        and records[n].get("enabled") is True
    ]
    if not names and not optional:
        finding(r, "MISSING_SCANNER", "INCOMPLETE", scope, format=kind)
    for name in names:
        rec = records[name]
        execution = dict(execution="refused", process_exit=None)
        try:
            verdict, partial = invoke(name, rec, path, sha, execution)
            reason = name.upper() + "_" + verdict
        except Failure as err:
            verdict, partial, reason = err.verdict, True, err.code
        except (
            ValueError,
            TypeError,
            KeyError,
            IndexError,
            OSError,
            RecursionError,
            AttributeError,
            OverflowError,
        ):
            verdict, partial, reason = "ERROR", True, "SCANNER_CONTRACT"
        if execution["execution"] == "launch_failed":
            reason = "SCANNER_LAUNCH_FAILED"
        partial = partial or verdict in ("ERROR", "INCOMPLETE")
        r["checks"].append(
            dict(
                scanner=name,
                version=SCANNERS[name]["version"],
                format=kind,
                scope=scope,
                verdict=verdict,
                partial=partial,
                sha256=sha,
                installation=rec["fingerprint"],
                integrity_policy=trust.approved_policy(name, rec),
                **execution,
            )
        )
        if verdict != "PASS":
            finding(r, reason, verdict, scope, scanner=name, format=kind)
        if partial and verdict in ("BLOCK", "REVIEW"):
            finding(r, "SCANNER_PARTIAL", "INCOMPLETE", scope, scanner=name)
        trust.require_current(records)

"""Runtime, comparison and capability selection."""

from . import adapters
from .common import MAX_MODEL, MAX_TEXT, POLICY, Failure, digest, finding, local, require
from .metadata import HEADER, compare, inspect_bytes, kind


def supports(r, fmt):
    return fmt in POLICY["runtime_targets"][r["runtime"]]


def runtime_policy(r, fmt):
    if not supports(r, fmt):
        finding(r, "RUNTIME_OR_FORMAT_UNSUPPORTED", "INCOMPLETE", format=fmt)
    if r["runtime"] == "transformers":
        finding(r, "MODEL_CODE_AND_WEIGHTS_UNCHECKED", "INCOMPLETE")
    if fmt == "modelfile" and supports(r, fmt):
        r["configuration_only"] = True


def read_input(path, fmt):
    size = path.stat().st_size
    require(0 < size <= (MAX_MODEL if fmt == "gguf" else MAX_TEXT), "INPUT_LIMIT", "INCOMPLETE")
    with path.open("rb") as f:
        return f.read(HEADER if fmt == "gguf" else MAX_TEXT)


def sidecar(r, records, path, tpl, hygiene=False):
    fmt = kind(path)
    scope = "repository" if hygiene or not supports(r, fmt) else "direct"
    require(fmt not in ("gguf", "unsupported"), "UNSUPPORTED_SIDECAR", "INCOMPLETE")
    data = read_input(path, fmt)
    sha = digest(path)
    prior = len(r["findings"])
    other = inspect_bytes(r, data, fmt, len(data), scope)
    failed = any(f["verdict"] in ("ERROR", "INCOMPLETE", "BLOCK") for f in r["findings"][prior:])
    r["related"].append(dict(format=fmt, sha256=sha, scope=scope, size=len(data)))
    before = len(r["checks"])
    try:
        adapters.check(r, records, path, fmt, scope, sha, optional=scope == "repository")
    finally:
        r["related"][-1]["scanner_attempted"] = any(
            c["execution"] in ("launched", "completed", "timeout") for c in r["checks"][before:]
        )
    require(digest(path) == sha, "ARTIFACT_CHANGED", "BLOCK")
    compare(r, tpl, other, fmt, scope, required=False, sha=sha, failed=failed)


def reference(r, base, tpl, candidate=None):
    if base is None:
        return
    try:
        path = local(base)
        require(not candidate or not candidate.samefile(path), "SELF_REFERENCE")
        fmt = kind(path)
        require(fmt in ("gguf", "tokenizer", "template", "modelfile"), "REFERENCE_TYPE")
        data = read_input(path, fmt)
        sha = digest(path)
        prior = len(r["findings"])
        ref = inspect_bytes(r, data, fmt, path.stat().st_size, "reference")
        require(sha == digest(path), "REFERENCE_CHANGED")
        r["reference"] = dict(method="user_selected_local", format=fmt, sha256=sha)
        failed = any(
            f["verdict"] in ("ERROR", "INCOMPLETE", "BLOCK") for f in r["findings"][prior:]
        )
        compare(r, tpl, ref, "user_selected_local", "direct", sha=sha, failed=failed)
    except (Failure, OSError) as exc:
        finding(
            r,
            "SELF_REFERENCE"
            if isinstance(exc, Failure) and exc.code == "SELF_REFERENCE"
            else "REFERENCE_UNAVAILABLE",
            "INCOMPLETE",
            "reference",
        )
        compare(r, tpl, None, "user_selected_local", "direct", failed=True)


def scan_local(r, args, records):
    path = local(args.path)
    fmt = kind(path)
    runtime_policy(r, fmt)
    if fmt == "unsupported":
        return
    data = read_input(path, fmt)
    size = path.stat().st_size
    sha = digest(path)
    r["artifact"] = dict(format=fmt, size=size, sha256=sha)
    if args.sha256 and sha != args.sha256:
        raise Failure("DIGEST_MISMATCH", "BLOCK")
    tpl = inspect_bytes(r, data, fmt, size, "direct")
    adapters.check(r, records, path, fmt, "direct", sha)
    for extra in args.related:
        sidecar(r, records, local(extra), tpl)
    reference(r, args.base, tpl, path)
    require(digest(path) == sha, "ARTIFACT_CHANGED", "BLOCK")
    r["bytes_verified"] = bool(args.sha256)

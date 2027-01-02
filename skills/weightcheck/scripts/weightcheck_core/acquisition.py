"""Repeat the pinned preview, verify staged bytes, then publish without replacement."""

import hashlib
import json
import os
import shutil
import tempfile
from pathlib import Path

from . import adapters, hub, trust, validation
from .assessment import reference, runtime_policy, sidecar
from .common import MAX_TEXT, MIB, SCANNERS, Failure, digest, finalize, finding, local, now, require
from .metadata import HEADER, SIDE, inspect_bytes


def preview(r, args, folder, records):
    artifact, index = hub.resolve(args.repo, args.file, args.revision, r)
    r["artifact"] = artifact
    r["selection"].update(repository=args.repo, file=args.file, revision=args.revision)
    r["stage"] = "metadata" if r["mode"] == "metadata" else "preview"
    runtime_policy(r, "gguf")
    if args.upstream:
        expected = hub.repo_id(args.upstream)
        artifact["expected_upstream"] = expected
        r["selection"]["upstream"] = expected
        if artifact["claimed_upstream"] != expected:
            finding(r, "ORIGIN_UNCONFIRMED", "REVIEW")
    if not artifact["sha256"]:
        finding(r, "NO_PUBLISHER_DIGEST", "INCOMPLETE")
    elif args.sha256 and artifact["sha256"] != args.sha256:
        finding(r, "DIGEST_MISMATCH", "BLOCK")
        return
    if r["mode"] == "metadata":
        finding(r, "METADATA_ONLY", "INCOMPLETE")
        return
    trust.require_current(records)
    names = r["required_scanners"].keys()
    if not names & {"guard", "radar"}:
        finding(r, "PREVIEW_SCANNER_REQUIRED", "INCOMPLETE")
        return
    for name in names:
        state = trust.status(name, records.get(name))
        require(state == "verified", "TRUST_" + state.upper(), "INCOMPLETE")
    size = artifact["size"]
    data = hub.transfer(
        hub.url(artifact, args.file), min(HEADER, size), total=size, report=r, purpose="prefix"
    )
    r["prefix_bytes"] = len(data)
    r["prefix_sha256"] = hashlib.sha256(data).hexdigest()
    if size <= HEADER and artifact["sha256"] and r["prefix_sha256"] != artifact["sha256"]:
        finding(r, "DIGEST_MISMATCH", "BLOCK", "preview")
        return
    tpl = inspect_bytes(r, data, "gguf", size, "direct")
    prefix = folder / "prefix.gguf"
    prefix.write_bytes(data)
    adapters.check(
        r, records, prefix, "gguf", "preview", r["prefix_sha256"], only={"guard"}, optional=True
    )
    if tpl:
        embedded = folder / "embedded"
        embedded.mkdir()
        text = embedded / "chat_template.jinja"
        text.write_bytes(tpl.encode())
        r["template_sha256"] = digest(text)
        adapters.check(
            r, records, text, "template", "preview", digest(text), only={"radar"}, optional=True
        )
    if not r["checks"]:
        finding(r, "PREVIEW_SCANNER_REQUIRED", "INCOMPLETE")
    for name in SIDE:
        if name not in index:
            continue
        length = index[name].get("size")
        require(type(length) is int and 0 < length <= MAX_TEXT, "SIDECAR_LIMIT", "INCOMPLETE")
        path = folder / name
        path.write_bytes(
            hub.transfer(hub.url(artifact, name), length, total=length, report=r, purpose=name)
        )
        sidecar(r, records, path, tpl, hygiene=True)
    reference(r, args.base, tpl)


def publish(r, path, dest):
    target = dest / Path(r["artifact"]["file"]).name
    receipt = target.with_name(target.name + ".receipt.json")
    tmp = path.parent / "record.json"
    success = finalize(dict(r, completed=now(), stage="placed", placed=True))
    require(success["acquisition_allowed"], "UNVERIFIED_ACQUISITION", "INCOMPLETE")
    tmp.write_text(json.dumps(success, indent=2, allow_nan=False) + "\n", encoding="utf8")
    # Publish the receipt first. The model name appears only after both writes succeed.
    # POSIX rename can overwrite. Windows rename fails on collision.
    install = os.rename if os.name == "nt" else os.link
    identity = tmp.stat()
    install(tmp, receipt)
    try:
        install(path, target)
    except (OSError, KeyboardInterrupt):
        if os.path.samestat(identity, receipt.lstat()):
            receipt.unlink()
        raise
    r.update(success)


def remote(r, args, entries):
    acquire = r["command"] == "acquire"
    if r["mode"] == "metadata":
        preview(r, args, None, entries)
        return
    try:
        dest = (
            local(args.destination, True) if acquire else (trust.directory() if entries else None)
        )
    except FileNotFoundError:
        raise Failure("DESTINATION_MISSING", "INCOMPLETE") from None
    prior = validation.preflight(r, args) if acquire and args.preview_report else None
    with tempfile.TemporaryDirectory(dir=dest, prefix=".weightcheck-") as tmp:
        folder = Path(tmp)
        preview(r, args, folder, entries)
        if not acquire or r["findings"]:
            finding(r, "LOCAL_VERIFICATION_REQUIRED", "INCOMPLETE")
            return
        require(validation.complete(r, preview=True), "MISSING_EVIDENCE", "INCOMPLETE")
        if prior:
            validation.handoff(r, prior, "preview")
        artifact = r["artifact"]
        trust.require_current(entries)
        for name, rec in entries.items():
            if rec["enabled"] and "gguf" in SCANNERS[name]["formats"]:
                state = trust.status(name, rec)
                require(state == "verified", "TRUST_" + state.upper(), "INCOMPLETE")
        target = dest / Path(args.file).name
        require(
            not os.path.lexists(target) and not os.path.lexists(str(target) + ".receipt.json"),
            "DESTINATION_EXISTS",
        )
        size = artifact["size"]
        require(shutil.disk_usage(dest).free > size + 8 * MIB, "SPACE_LIMIT")
        path = folder / "artifact.gguf"
        r["stage"] = "staging"
        with path.open("xb") as f:
            hub.transfer(
                hub.url(artifact, args.file), size, f, total=size, report=r, purpose="full"
            )
            f.flush()
            os.fsync(f.fileno())
        require(path.stat().st_size == size, "SIZE_MISMATCH", "BLOCK")
        require(digest(path) == args.sha256 == artifact["sha256"], "DIGEST_MISMATCH", "BLOCK")
        with path.open("rb") as f:
            data = f.read(HEADER)
        require(hashlib.sha256(data).hexdigest() == r["prefix_sha256"], "PREFIX_MISMATCH", "BLOCK")
        r.update(stage="assessing", bytes_verified=True)
        inspect_bytes(r, data, "gguf", size, "direct")
        adapters.check(r, entries, path, "gguf", "direct", args.sha256)
        if digest(path) != args.sha256:
            r["bytes_verified"] = False
            raise Failure("ARTIFACT_CHANGED", "BLOCK")
        trust.require_current(entries)
        r["stage"] = "assessed"
        if finalize(r)["policy_accepted"]:
            try:
                publish(r, path, dest)
            except (OSError, KeyboardInterrupt):
                finding(r, "PLACEMENT_FAILED", "ERROR")

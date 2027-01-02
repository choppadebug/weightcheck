"""Reviewed wheel references and read-only checks for dedicated scanner sites."""

import hashlib
import importlib.util
import json
import os
import re
import sys
import unicodedata
from functools import lru_cache
from pathlib import Path

from .common import MIB, REF, SCANNERS, Failure, local, strict_json

MANIFEST = REF / "scanner-integrity.json"
# Independently frozen at review. Changes to a single inventory require explicit adoption.
PINS = {
    "canary": "9a4269ad5fe36edcc35fac07eb7fb22aba6749ad60e427865243a876d1663dc4",
    "radar": "c1b708b2eeb94e8488932094f5b38b21e448ebbb42d52621a038418550783c6d",
}
DIGEST = re.compile(r"[0-9a-f]{64}")
SCOPE = {
    "include": ["complete_regular_package", "stable_dist_info"],
    "exclude": ["dependencies", "interpreter", "external_launchers"],
    "installed_dist_info_exceptions": ["RECORD", "INSTALLER", "REQUESTED", "direct_url.json"],
    "bytecode": "only_non_loaded_cache_for_covered_sources",
    "unexpected_package_files": "reject",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def dist_info(identity):
    return f"{identity['module']}-{identity['version']}.dist-info/"


def check_paths(identity, paths):
    """Accept only the reviewed regular packages and their stable metadata."""
    module = identity["module"] + "/"
    dist = dist_info(identity)
    metadata = {"METADATA", "WHEEL", "entry_points.txt", "top_level.txt", "licenses/LICENSE"}
    if identity["module"] == "gguf_radar":
        metadata.add("licenses/LICENSE-ASSETS")
    required = {dist + p for p in metadata} | {
        module + p for p in ("__init__.py", "__main__.py", "cli.py")
    }
    require(required <= set(paths), "Missing required package or metadata files")
    seen = set()
    for path in paths:
        require(len(path) <= 200 and path.lower() not in seen, "Duplicate or ambiguous path")
        seen.add(path.lower())
        if path in required:
            continue
        require(path.startswith(module), "Unexpected distribution or top-level file")
        relative = path[len(module) :]
        require(
            not re.search(r"(^|/)(con|prn|aux|nul|com\d|lpt\d)[./]", relative),
            "Reserved package path",
        )
        if module == "c4nary/" and re.fullmatch(r"known_templates/[a-z0-9_-]+\.jinja", relative):
            continue
        require(
            re.fullmatch(r"([a-z_][a-z0-9_]*/)*[a-z_][a-z0-9_]*\.py", relative)
            and "__pycache__" not in relative,
            "Unsupported or ambiguous package path",
        )
        parts = path.split("/")
        for i in range(2, len(parts)):
            directory = "/".join(parts[:i])
            require(
                directory + "/__init__.py" in paths and directory + ".py" not in paths,
                "Namespace or ambiguous module layout",
            )


def policy_id(doc, name):
    """Per-scanner identity. Changing review notes or another scanner has no effect."""
    policy = {k: doc[k] for k in ("schema_version", "policy_version", "scope")}
    policy.update(scanner=name, reference=doc["scanners"][name])
    canonical = json.dumps(policy, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


@lru_cache(maxsize=1)
def _parse(raw):
    # Reuse JSON decoding only for identical bytes. Reopen and verify on every observation.
    return strict_json(raw.decode("utf8"))


def reference(name):
    """Check the selected policy against the installed code pin, never a site-supplied pin."""
    if name not in PINS or name not in SCANNERS:
        raise Failure("TRUST_UNKNOWN", "INCOMPLETE")
    try:
        with local(MANIFEST).open("rb") as stream:
            raw = stream.read(128 * 1024 + 1)
    except FileNotFoundError:
        raise Failure("TRUST_REFERENCE_MISSING", "INCOMPLETE") from None
    except (OSError, Failure):
        raise Failure("TRUST_REFERENCE_INVALID", "INCOMPLETE") from None
    try:
        require(len(raw) <= 128 * 1024, "Size")
        doc = _parse(raw)
        require(
            set(doc) == {"scanners", "scope", "schema_version", "policy_version", "review"}
            and type(doc["schema_version"]) is type(doc["policy_version"]) is int
            and doc["schema_version"] == doc["policy_version"] == 1
            and doc["scope"] == SCOPE
            and doc["scanners"].keys() == doc["review"].keys() == PINS.keys(),
            "Schema",
        )
        item = doc["scanners"][name]
        spec = SCANNERS[name]
        require(
            item["module"] == spec["module"]
            and item["version"] == spec["version"]
            and item["distribution"] == spec["module"].replace("_", "-")
            and item["filename"] == f"{spec['module']}-{spec['version']}-py3-none-any.whl"
            and DIGEST.fullmatch(item["sha256"]),
            "Identity",
        )
        files = item["files"]
        require(
            isinstance(files, dict)
            and 0 < len(files) < 128
            and all(DIGEST.fullmatch(h) for h in files.values()),
            "Inventory",
        )
        check_paths(item, files)
        review = doc["review"][name]
        require(
            set(review) == {"source", "review_date", "provenance", "url", "source_comparison"}
            and all(isinstance(s, str) and s for s in review.values()),
            "Review",
        )
        pin = policy_id(doc, name)
        require(pin == PINS[name], "Unreviewed policy")
        return dict(item, files=files.copy()), pin
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError, Failure):
        raise Failure("TRUST_REFERENCE_INVALID", "INCOMPLETE") from None


def enforce(ok, code="TRUST_LAYOUT"):
    if not ok:
        raise Failure(code, "INCOMPLETE")


def normalized(s):
    return re.sub(r"[-_.]+", "-", unicodedata.normalize("NFKC", s).casefold())


class Inventory:
    """Consume paths and hashes during the full installation fingerprint walk."""

    def __init__(self, item):
        self.module = item["module"]
        self.dist = dist_info(item).rstrip("/")
        self.wheel = item["sha256"]
        self.expected = item["files"]
        self.missing = set(self.expected)
        self.dirs = {p.as_posix() for f in self.expected for p in Path(f).parents}
        self.cache = set()
        for f in self.expected:
            if f.endswith(".py"):
                base = Path(f)
                folder = base.parent / "__pycache__"
                self.dirs.add(folder.as_posix())
                for suffix in ("", ".opt-1", ".opt-2"):
                    filename = f"{base.stem}.{sys.implementation.cache_tag}{suffix}.pyc"
                    self.cache.add((folder / filename).as_posix())

    def reserved(self, path):
        # Reject aliases and competing import roots even on case-sensitive filesystems.
        root = path.split("/")[0]
        if root in (self.module, self.dist):
            return True
        key = normalized(root.rstrip(" ."))
        module = normalized(self.module)
        enforce(
            not (
                key == module
                or key.startswith(module + "-")
                or key.startswith("-editable-")
                or key.endswith("-egg-link")
            )
        )
        return False

    def directory(self, path):
        if self.reserved(path):
            enforce(path in self.dirs)

    def file(self, path, source, digest):
        if not self.reserved(path):
            check_other_distribution(path, source, self.module)
            return
        enforce(source.stat().st_nlink == 1)
        if path in self.expected:
            enforce(digest == self.expected[path], "TRUST_PACKAGE_MISMATCH")
            self.missing.remove(path)
            return
        if path in self.cache:
            # The runner redirects reads to a new pycache_prefix for each process.
            with source.open("rb") as stream:
                header = stream.read(16)
            enforce(
                len(header) == 16
                and header[:4] == importlib.util.MAGIC_NUMBER
                and int.from_bytes(header[4:8], "little") in (0, 1, 3)
            )
            return
        folder, _, name = path.rpartition("/")
        enforce(folder == self.dist and name in SCOPE["installed_dist_info_exceptions"])
        size = source.stat().st_size
        if name == "RECORD":
            enforce(0 < size <= MIB)
            return  # Installer bookkeeping only. Never resolve any of its paths.
        enforce(size <= 16384)
        data = source.read_bytes()
        enforce(hashlib.sha256(data).hexdigest() == digest)
        if name == "INSTALLER":
            enforce(re.fullmatch(rb"[A-Za-z0-9._-]{1,80}(\r?\n)?", data))
        elif name == "REQUESTED":
            enforce(not data)
        else:
            self.direct_url(data)

    def direct_url(self, data):
        # Only an archive origin for this exact wheel. No editable, directory or VCS installs.
        try:
            obj = strict_json(data.decode("utf8"))
            enforce(
                set(obj) == {"url", "archive_info"}
                and isinstance(obj["url"], str)
                and obj["url"].startswith(("file:", "https://"))
            )
            info = obj["archive_info"]
            enforce(bool(info) and info.keys() <= {"hash", "hashes"})
            if "hash" in info:
                enforce(info["hash"] == "sha256=" + self.wheel)
            if "hashes" in info:
                enforce(info["hashes"] == {"sha256": self.wheel})
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError, Failure):
            raise Failure("TRUST_LAYOUT", "INCOMPLETE") from None

    def finish(self):
        enforce(not self.missing, "TRUST_PACKAGE_MISMATCH")


def check_other_distribution(path, source, module):
    """Refuse conflicting project names even under an unrelated metadata dirname."""
    parts = path.split("/")
    if len(parts) != 2 or not parts[0].lower().endswith((".dist-info", ".egg-info")):
        return
    leaf = parts[1].casefold()
    if leaf not in ("metadata", "pkg-info", "top_level.txt"):
        return
    with source.open("rb") as stream:
        raw = stream.read(MIB + 1)
    if leaf == "top_level.txt":
        enforce(len(raw) <= MIB)
        names = raw.splitlines()
    else:
        headers = raw.replace(b"\r\n", b"\n").partition(b"\n\n")[0]
        enforce(len(headers) <= MIB)
        names = re.findall(rb"(?im)^name:[ \t]*([^\n]+)", headers)
    enforce(
        all(normalized(n.strip().decode("ascii", "replace")) != normalized(module) for n in names)
    )


def verify_site(source, item, add):
    """Preserve sorted, files-before-subdirectories fingerprint order in one bounded walk."""
    inventory = Inventory(item)
    pending = [source]
    total = files = directories = 0
    while pending:
        root = pending.pop()
        dirs = []
        leaves = []
        with os.scandir(root) as entries:
            for entry in entries:
                path = root / entry.name
                if entry.is_dir(follow_symlinks=False):
                    directories += 1
                    enforce(
                        directories <= 30000 and len(path.relative_to(source).parts) <= 64,
                        "TRUST_LIMIT",
                    )
                    local(path, True)
                    inventory.directory(path.relative_to(source).as_posix())
                    dirs.append(path)
                else:
                    files += 1
                    enforce(files <= 30000, "TRUST_LIMIT")
                    leaves.append(path)
        pending.extend(sorted(dirs, key=lambda p: p.name, reverse=True))
        for path in sorted(leaves, key=lambda p: p.name):
            total += local(path).stat().st_size
            enforce(total <= 1024 * MIB, "TRUST_LIMIT")
            relative = path.relative_to(source).as_posix()
            inventory.file(relative, path, add(relative, path))
    inventory.finish()

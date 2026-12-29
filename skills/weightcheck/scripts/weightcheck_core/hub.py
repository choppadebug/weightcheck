"""Anonymous HTTPS reads. All addresses originate here, never in model metadata."""

import re
import time
import urllib.request as http
from urllib.parse import urljoin, urlsplit

from .common import MAX_MODEL, MIB, Failure, require, safe_name, strict_json

ORIGIN = "https://huggingface.co"
HOSTS = {
    "huggingface.co",
    "cdn-lfs.huggingface.co",
    "cdn-lfs.hf.co",
    "cdn-lfs-us-1.hf.co",
    "cas-bridge.xethub.hf.co",
    "us.aws.cdn.hf.co",
    "eu.aws.cdn.hf.co",
}


class Redirect(http.HTTPRedirectHandler):
    def __init__(self, record=None):
        self.record = record

    # urllib's normal redirect handler drains the entire body without a limit.
    def http_error_302(self, req, fp, code, msg, headers):
        try:
            require(headers.get("Location"), "REDIRECT_DENIED")
            newurl = urljoin(req.full_url, headers["Location"])
            new = self.redirect_request(req, fp, code, msg, headers, newurl)
            new.hops = getattr(req, "hops", 0) + 1
            require(new.hops <= 4, "REDIRECT_LIMIT")
        finally:
            fp.close()
        if self.record is not None:
            self.record["requests"] += 1
        return self.parent.open(new, timeout=20)

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        url = urlsplit(newurl)
        require(
            url.scheme == "https"
            and url.netloc in HOSTS
            and len(newurl) < 16384
            and not req.full_url.startswith(ORIGIN + "/api/models/"),
            "REDIRECT_DENIED",
        )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def transfer(url, limit, stream=None, total=None, *, report=None, purpose="metadata"):
    """Count actual bytes and validate Range before trusting a prefix."""
    headers = {"Accept-Encoding": "identity", "User-Agent": "WeightCheck/0.1.0"}
    if total is not None and limit < total:
        headers["Range"] = f"bytes=0-{limit - 1}"
    record = dict(
        purpose=purpose, limit=limit, requests=1, bytes=0, ranged="Range" in headers, complete=False
    )
    if report is not None:
        report["transfers"].append(record)
    opener = http.build_opener(http.ProxyHandler({}), Redirect(record))
    deadline = time.monotonic() + (3600 if stream else 120)
    data = bytearray()
    count = 0
    with opener.open(http.Request(url, headers=headers), timeout=20) as res:
        require(res.headers.get("Content-Encoding", "identity") == "identity", "ENCODING")
        if "Range" in headers:
            require(
                res.status == 206
                and res.headers.get("Content-Range") == f"bytes 0-{limit - 1}/{total}",
                "RANGE_UNAVAILABLE",
                "INCOMPLETE",
            )
        else:
            require(res.status == 200, "HTTP_STATUS")
        length = res.headers.get("Content-Length")
        if length:
            require(0 <= int(length) <= limit, "DOWNLOAD_LIMIT")
        while True:
            require(time.monotonic() < deadline, "DOWNLOAD_TIMEOUT")
            chunk = res.read1(min(MIB, limit + 1 - count))
            if not chunk:
                break
            count += len(chunk)
            record["bytes"] = count
            require(count <= limit, "DOWNLOAD_LIMIT")
            if stream:
                stream.write(chunk)
            else:
                data.extend(chunk)
        require(
            (length is None or count == int(length)) and (total is None or count == limit),
            "TRUNCATED_DOWNLOAD",
            "INCOMPLETE",
        )
    record["complete"] = True
    return bytes(data)


def repo_id(value):
    require(safe_name(value).count("/") == 1, "REPOSITORY_ID")
    return value


def resolve(repo, filename, revision=None, report=None):
    repo_id(repo)
    safe_name(filename)
    require(filename.lower().endswith(".gguf"), "UNSUPPORTED_FILE", "INCOMPLETE")
    if revision:
        require(re.fullmatch("[0-9a-f]{40}", revision), "INVALID_REVISION")
    url = f"{ORIGIN}/api/models/{repo}" + (f"/revision/{revision}" if revision else "")
    info = strict_json(transfer(url + "?blobs=true", 4 * MIB, report=report))
    require(isinstance(info, dict) and info.get("id") == repo, "REPOSITORY_MISMATCH", "INCOMPLETE")
    commit = info.get("sha", "").lower()
    require(re.fullmatch("[0-9a-f]{40}", commit), "NO_REVISION", "INCOMPLETE")
    require(not revision or commit == revision, "REVISION_MISMATCH", "BLOCK")
    files = info.get("siblings")
    require(isinstance(files, list) and len(files) <= 10000, "NO_INVENTORY", "INCOMPLETE")
    index = {f["rfilename"]: f for f in files}
    require(len(index) == len(files) and filename in index, "ARTIFACT_UNRESOLVED", "INCOMPLETE")
    f = index[filename]
    size = f.get("size")
    require(type(size) is int and 0 < size <= MAX_MODEL, "SIZE_UNAVAILABLE", "INCOMPLETE")
    sha = (f.get("lfs") or {}).get("sha256")
    if sha is not None:
        require(isinstance(sha, str) and re.fullmatch("[0-9A-Fa-f]{64}", sha), "INVALID_DIGEST")
        sha = sha.lower()
    base = (info.get("cardData") or {}).get("base_model")
    if isinstance(base, list) and len(base) == 1:
        base = base[0]
    try:
        claim = repo_id(base)
    except Failure:
        claim = None
    return dict(
        repository=repo,
        publisher=repo.split("/")[0],
        revision=commit,
        file=filename,
        size=size,
        format="gguf",
        sha256=sha,
        claimed_upstream=claim,
        origin="publisher_claim_only",
    ), index


def url(artifact, name):
    return f"{ORIGIN}/{artifact['repository']}/resolve/{artifact['revision']}/{safe_name(name)}"

# Reviewing scanner integrity references

**Maintainers only.** The installed [verifier](../skills/weightcheck/scripts/weightcheck_core/integrity.py) checks Radar and Canary before approval, during doctor and before launch. Keep installation, review and approval human-controlled. Guard 0.1.0 retains its existing script digest in the [registry](../skills/weightcheck/references/scanners.json). No new installer step or runtime network access is needed.

## Review inputs

The registry owns compatibility and module names. [Release inputs](../release/scanner-sources.json) pin two exact wheel identities, hashes, locations and review evidence. The [generator](../release/generate_scanner_integrity.py) checks their agreement and writes a separate candidate for the [bundled manifest](../skills/weightcheck/references/scanner-integrity.json). Only the latter joins the skill. No wheel, scanner implementation or release tool ships with it.

For each release compare the published PyPI SHA-256, GitHub release asset digest, actual download and previously reviewed evidence. Establish the expected repository and immutable commit independently. Inspect changes to ownership, build workflows, licenses, metadata, entry points, module contents, resources and dependencies. A hash binds bytes to a reviewed value. Agreement across services cannot establish who controlled the accounts. Check [publication provenance](https://docs.pypi.org/attestations/security-model/) against the expected identity and digest with independently trusted verification tooling where available. Record exactly what was verified.

| Wheel | Evidence observed 2026-12-30 |
|---|---|
| [Radar 0.2.8](https://pypi.org/pypi/gguf-radar/0.2.8/json) | [GitHub release](https://github.com/Root0ne/gguf-radar/releases/tag/v0.2.8) digest matches. GitHub marked the pinned commit verified. The [PyPI statement](https://pypi.org/integrity/gguf-radar/0.2.8/gguf_radar-0.2.8-py3-none-any.whl/provenance) and certificate metadata identify the wheel digest, release workflow, tag and commit. No independent signature or transparency-log verification was performed. |
| [Canary 0.3.1](https://pypi.org/pypi/c4nary/0.3.1/json) | [GitHub release](https://github.com/paraxaQQ/canary/releases/tag/v0.3.1) digest matches. GitHub reported an unsigned commit. The [PyPI provenance endpoint](https://pypi.org/integrity/c4nary/0.3.1/c4nary-0.3.1-py3-none-any.whl/provenance) returned 404. No publisher signature was established. |

Compare every module and resource with the complete [Radar source subtree](https://github.com/Root0ne/gguf-radar/tree/d2d693c45bf75d67695f13f76d04e2684a5b22f8/src/gguf_radar) or [Canary source subtree](https://github.com/paraxaQQ/canary/tree/b2eb66b8d2d3c737316518bb8b36afdd58e8fe85/c4nary). Use raw Git blobs, avoiding checkout newline conversion. Radar matched exactly. Canary's Python files matched after converting CRLF to LF for this comparison only. Templates and license files matched exactly. All manifest hashes use original bytes. This comparison does not reproduce the build or authenticate its publisher.

## Reproduce the current reference

From a reviewed public checkout with trusted Python 3.11+, use PowerShell. Run the first block only for a deliberate online download. Inspect the pins above first. These commands fetch only the two wheels into a fresh temporary directory. They never install or import them. For an offline review set `$review` to an existing private directory containing those exact filenames and skip the first block.

```powershell
$ErrorActionPreference = 'Stop'
$review = (New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString()))).FullName
$pins = Get-Content -Raw release/scanner-sources.json | ConvertFrom-Json
foreach ($pin in @($pins.radar, $pins.canary)) {
    $uri = [uri]$pin.url
    if ($uri.Scheme -ne 'https' -or $uri.Host -ne 'files.pythonhosted.org') { throw 'Unexpected source' }
    $file = Join-Path $review ([IO.Path]::GetFileName($uri.AbsolutePath))
    Invoke-WebRequest -UseBasicParsing -Uri $uri -MaximumRedirection 0 -OutFile $file
    if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $pin.sha256) { throw 'Digest mismatch' }
}
```

All following steps are offline. Use a new candidate filename each time. Run commands separately and stop on unexpected status.

```powershell
$tool = 'release/generate_scanner_integrity.py'
$wheels = @('--radar', (Join-Path $review 'gguf_radar-0.2.8-py3-none-any.whl'), '--canary', (Join-Path $review 'c4nary-0.3.1-py3-none-any.whl'))
$candidate = Join-Path $review 'candidate.json'
python -I -S -B $tool check
python -I -S -B $tool generate @wheels --output $candidate
python -I -S -B $tool verify @wheels --manifest $candidate
git diff --no-index -- skills/weightcheck/references/scanner-integrity.json $candidate
python -I -S -B $tool verify @wheels
python -S -B -m unittest tests.test_scanner_integrity tests.test_enforcement tests.test_distribution -v
```

`check` validates canonical structure, registry and review inputs only. It cannot confirm file digests without wheels. `generate` requires a new file and refuses the bundled path. `verify` regenerates both inventories from pinned local wheels and requires byte equality. The default comparison target is the repository manifest. Exit 0 means success, 1 means a failed check or I/O error, 2 means invalid arguments. Git diff exits 1 for differences. Inspect all additions, deletions and changed hashes, including resources, license files and distribution metadata.

## Scope of policy 1

- Each path is relative to the dedicated site-packages directory. Radar covers 14 Python files and six stable distribution files. Canary covers 23 Python files including rules, four Jinja resources and five stable distribution files. Both include METADATA, WHEEL, entry_points.txt, top_level.txt and licenses. No namespace packages, extra roots, native modules, editable layouts or relocated wheel data are supported in these two scanner payloads.
- The generator inspects a bounded ZIP in memory. It limits the archive to 2 MiB, 128 members, 1 MiB per file and 4 MiB expanded. It checks paths, types, local headers, wheel identity and the complete SHA-256 [wheel RECORD](https://packaging.python.org/en/latest/specifications/binary-distribution-format/). The [installed RECORD](https://packaging.python.org/en/latest/specifications/recording-installed-packages/) can change. It provides no independent trust anchor.
- In the expected dist-info directory only, allow regular installer records. RECORD is opaque, nonempty and at most 1 MiB. INSTALLER must be a short ASCII identifier, REQUESTED empty and direct_url.json a file or HTTPS archive reference with the pinned SHA-256. These optional files remain fingerprinted. Editable, VCS and directory origins are unsupported.
- The verifier rejects extra package paths, competing import roots, aliases, links and conflicting project metadata. It allows only tagged caches for covered Python sources under their exact `__pycache__` directories, including opt-1 and opt-2, with matching magic and supported header flags. This does not authenticate bytecode. [CPython cache redirection](https://docs.python.org/3/library/sys.html#sys.pycache_prefix) to a fresh directory keeps these caches out of import resolution. `-B` alone only prevents writes. The runner checks the package origin and cache prefix before running the module. External launchers are unused.
- Dependencies such as Jinja2, MarkupSafe and NumPy require separate human review. The existing local fingerprint covers the supplied site tree, including dependencies, generated metadata and caches, plus the interpreter executable. Changes after enrollment can be detected. Initial dependency authenticity, base libraries, native dependencies outside that tree and OS integrity remain separate trust decisions.
- The per-scanner policy ID is SHA-256 of compact, sorted-key ASCII JSON containing schema_version, policy_version, scope, scanner (ID) and reference (that scanner’s entire entry). See `policy_id` for exact serialization. Review metadata, formatting and other scanners are excluded. Increment schema for incompatible representation changes and policy for changed verification semantics.

## Change control and qualification

For a new version, review evidence before editing the release inputs and matching registry in a proposed change. Retain the immutable revision, review date and accurate evidence categories. Never auto-refresh pins. When evidence is missing or conflicting, hold adoption, document the gap and obtain an explicit maintainer decision. Never label an observed statement as a verified signature.

Generate outside the checkout. Compare candidate contents and inspect changed upstream files. Require independent human approval before replacing the bundled reference or updating the corresponding runtime `PINS` entry and frozen test hashes. Recheck adapter compatibility, licensing, [qualification](QUALIFICATION.md), package contents and the [release checklist](../release/CHECKLIST.md). Repeat for upstream changes and retire obsolete pins explicitly.

Run the offline regressions above and repeat qualification with real supported installations on Windows, Linux and macOS. Check legacy refusal, manual reapproval, generated files, cache isolation, dependency drift and failed approval without trust changes on disposable copies. Preserve original evidence.

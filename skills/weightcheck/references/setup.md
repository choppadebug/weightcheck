# Human setup

## Resolve the interpreter

From a trusted directory, locate a candidate for Python 3.11+ and the helper under this installed skill. Discovery alone cannot establish trust. Confirm the executable's absolute path, origin and version against a trusted installation before running it. Reject aliases, launchers, relative paths and untrusted targets. Stop if uncertain. Keep the same verified paths for every command.

- Windows PowerShell. Use `$py = (Get-Command python.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source`. Set `$wc` to the resolved absolute helper path. After verification run `& $py -I -S -B $wc doctor --json`.
- Unix shell. Use `py=$(command -v python3)`. Require an absolute path starting with `/` to an executable file. Set `wc_script` to the absolute helper path. After verification run `"$py" -I -S -B "$wc_script" doctor --json`.

## Interpret doctor

Use the reported fields for each scanner. Omit unsupported claims.

- **Known** means listed in the registry. **Discovered** (`discovered=true`) means a matching command file was found on the searched PATH. Neither proves installation. There is no system-wide **installed** flag.
- **Registered** (`registered=true`) means a record exists, even if revoked. **Verified** (`state=verified`) means an enabled, compatible approval matches the current fingerprint and the reviewed script or package under the current policy.
- **Available** (`available=true`) indicates eligibility for use by the helper. **Trusted** (`trusted=true`) reflects local approval with verification. Both currently require verified state. Neither proves execution or publisher identity.
- **Applicable** depends on the requested operation, input format and reported capabilities. Check actual completion separately in the assessment.

For `reference_missing` or `reference_invalid`, stop, verify and restore the complete reviewed skill, then run doctor. Diagnostics never change trust. Matching approvals work again after exact restoration. A `reference_lost` result means an earlier experimental helper left a hold. Preserve those files with the registry. Only explicit reapproval after review supersedes that hold. Legacy approvals and changed policies also need human reapproval. Revocation persists.

For drift, a package mismatch or an unsupported layout, investigate before use. Restore the exact approved environment or rebuild a fresh one from reviewed artifacts. A changed installation requires fresh approval. Revoke if compromise is suspected. Never edit trust data to bypass a refusal.

## Human approval

Only the operator may install, register or revoke. Keep one reviewed helper across clients sharing a profile. Verify the absolute helper path and installed files against the intended revision. Older helpers can read records without enforcing newer checks. Historical reports retain only the guarantees of the implementation that produced them.

For a minimal local GGUF check, use [GGUF Guard 0.1.0](https://github.com/frenchchoco/gguf-guard/tree/168f10bf03637c70d4b0ad3dc864774cf40c73b2). Save the original gguf_guard.py with LF endings. Verify its origin and exact SHA-256 against [the registry](scanners.json). Use `trust guard --source ABSOLUTE_SCRIPT --approve --json` with the verified helper, then repeat doctor.

### Radar or Canary

Choose one supported release from the [registry](scanners.json). Confirm project ownership, release, license and filenames against the linked upstream instructions and release files. The [bundled inventory](scanner-integrity.json) pins these two scanner wheels.

| Source and release files | Wheel | SHA-256 |
|---|---|---|
| [Radar](https://github.com/Root0ne/gguf-radar/tree/d2d693c45bf75d67695f13f76d04e2684a5b22f8) - [gguf-radar==0.2.8](https://pypi.org/project/gguf-radar/0.2.8/#files) | `gguf_radar-0.2.8-py3-none-any.whl` | `f7623a1d1e157893b9ea53650b56b7b2d05811f902e2f15ed562e595930dd9e2` |
| [Canary](https://github.com/paraxaQQ/canary/tree/v0.3.1) - [c4nary==0.3.1](https://pypi.org/project/c4nary/0.3.1/#files) | `c4nary-0.3.1-py3-none-any.whl` | `635ee6525b1539714e83c9b507874d05a209a0a8abc45c8959bf57f6b6e0f1bc` |

Radar adds structural and template checks. Canary adds local GGUF static analysis. Canary 0.3.1 is MIT and its development branch has different terms. Registration, doctor and launch verify exact installed scanner code, rules, resources and stable distribution metadata. They cannot authenticate the publisher or the initial dependencies. The executable and full site fingerprint only detect subsequent changes within that scope.

**Already installed?** Skip to registration only for a dedicated, unmodified environment with the same trusted CPython build, documented wheel review and expected installed files. Check version, location, dependency inventory and provenance first. Stop for editable installs, extra packages, startup hooks, links or missing evidence. If uncertain, start fresh.

### 1. Download wheels separately

Use a private working directory outside repositories and model folders. Use a new environment and empty wheel directory per scanner to avoid mixing unrelated code. Run each step separately and stop on any error. The examples default to Radar. For Canary change the first assignment to `canary`. Use a trusted [pip configuration](https://pip.pypa.io/en/stable/topics/secure-installs/) with no extra indexes. Only the download requires network access.

```powershell
$name = 'radar'
$spec = @{radar='gguf-radar==0.2.8'; canary='c4nary==0.3.1'}[$name]
$envDir = Join-Path $PWD $name
$wheels = Join-Path $PWD "$name-wheels"
New-Item -ItemType Directory -Path $envDir,$wheels -ErrorAction Stop | Out-Null
& $py -I -m venv $envDir
$pkg = Join-Path $envDir 'Scripts/python.exe'
& $pkg -I -m pip --isolated download --index-url https://pypi.org/simple --only-binary=:all: --dest $wheels $spec
Get-ChildItem -LiteralPath $wheels -Force | Get-FileHash -Algorithm SHA256
```

```sh
name=radar
case "$name" in radar) spec=gguf-radar==0.2.8 ;; canary) spec=c4nary==0.3.1 ;; esac
envdir="$PWD/$name"
wheels="$PWD/$name-wheels"
mkdir -m 700 "$envdir" "$wheels"
"$py" -I -m venv "$envdir"
pkg="$envdir/bin/python"
"$pkg" -I -m pip --isolated download --index-url https://pypi.org/simple --only-binary=:all: --dest "$wheels" "$spec"
shasum -a 256 "$wheels"/*.whl  # or sha256sum "$wheels"/*.whl
```

### 2. Review every file before installation

Compare the scanner filename and SHA-256 to the table. Check every dependency, including transitive and native wheels such as Jinja2, MarkupSafe and NumPy where applicable. Trace each requirement to the pinned release or a reviewed dependency. Verify exact project, version, platform tag and hash against independently trusted upstream release evidence or an approved internal inventory. Review signatures or attestations where available. A hash from the same download alone cannot establish origin.

**Stop on any mismatch**, missing compatible wheel, unexpected file, unclear origin or unavailable evidence. Never fall back to source builds. Retain the verified list and hashes. Disconnect networking and recheck the directory against that list before proceeding. Keep only the reviewed wheels, one version per project.

### 3. Install offline and inspect

Install all reviewed wheels explicitly, with dependency fetching disabled. Compare the installed list and bootstrap tools against your review. Check the printed site path belongs to this dedicated environment.

```powershell
$files = @(Get-ChildItem -LiteralPath $wheels -File -Filter *.whl | Select-Object -ExpandProperty FullName)
& $pkg -I -m pip --isolated install --no-index --no-deps --only-binary=:all: @files
& $pkg -I -B -m pip --isolated check
& $pkg -I -B -m pip --isolated list
$site = Join-Path $envDir 'Lib/site-packages'
$site
```

```sh
"$pkg" -I -m pip --isolated install --no-index --no-deps --only-binary=:all: "$wheels"/*.whl
"$pkg" -I -B -m pip --isolated check
"$pkg" -I -B -m pip --isolated list
site=$("$pkg" -I -B -c 'import sysconfig; print(sysconfig.get_path("purelib"))')
printf '%s\n' "$site"
```

### 4. Register manually

After independent review, use the base interpreter and the absolute site-packages directory. For an existing installation set the scanner name and site variables to the reviewed values first. Never activate the scanner environment for the helper.

```powershell
& $py -I -S -B $wc trust $name --source $site --approve --json
& $py -I -S -B $wc doctor --json
```

```sh
"$py" -I -S -B "$wc_script" trust "$name" --source "$site" --approve --json
"$py" -I -S -B "$wc_script" doctor --json
```

Require trust exit 0 and verified state for the chosen scanner. Resolve all doctor failures before assessment. Use `revoke NAME` to disable a scanner. Preserve version, capabilities, integrity policy ID and installation fingerprint throughout the [handoff](workflows.md).

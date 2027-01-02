# Install WeightCheck and connect scanners

[Quick install](../README.md#getting-started) · [Manual copy](#manual-installation) · [CLI options](#optional-cli-installation) · [Privacy](#privacy-and-telemetry) · [Scanner setup](#manual-scanner-setup-for-humans) · [Verify](#verify-your-setup) · [Troubleshooting](#troubleshooting)

Already installed the skill? Go straight to [shell setup](#prepare-your-shell), then connect [Guard](#gguf-guard), [Radar](#gguf-radar) or [Canary](#canary). Use a trusted directory and an account you control. For this experimental preview, evaluate in a disposable profile.

## Manual installation

Use a reviewed checkout for an offline copy, a fixed commit or a custom destination. No Node.js or npm is needed. Copy the entire `skills/weightcheck/` folder into **one** of the parent directories below. Stop if `weightcheck` already exists there. Compare all [21 files](../release/manifest.txt) with your reviewed source.

### Skill locations

| Client | Project parent relative to the project root | User-wide parent |
|---|---|---|
| [Codex](https://developers.openai.com/codex/skills/) | `.agents/skills` | `~/.agents/skills` |
| [OpenCode](https://opencode.ai/docs/skills/) | `.opencode/skills` (native) or `.agents/skills` (shared) | `~/.config/opencode/skills` (native default) or `~/.agents/skills` (shared) |
| [Claude Code](https://code.claude.com/docs/en/skills) | `.claude/skills` | `~/.claude/skills` |

Project installs apply in a trusted project. User-wide installs can apply across projects. Use the home directory of the agent’s environment, including under WSL. These are client discovery paths. [Qualification](QUALIFICATION.md#installation-evidence) varies by client and platform.

From the checkout root, choose one example. Both create a new destination in the shared user location. For another location set `$parent` or `parent` to the absolute parent from the table. Stop on any error, including a partial copy.

<details>
<summary>Windows / PowerShell</summary>

```powershell
$parent = Join-Path $HOME '.agents/skills'
New-Item -ItemType Directory -Path "$parent/weightcheck" -ErrorAction Stop |
  ForEach-Object { Copy-Item ./skills/weightcheck/* $_.FullName -Recurse -ErrorAction Stop }
```

</details>

<details>
<summary>macOS and Linux</summary>

```sh
parent="$HOME/.agents/skills"
mkdir -p "$parent" && mkdir "$parent/weightcheck" &&
  cp -R skills/weightcheck/. "$parent/weightcheck/"
```

</details>

Refresh or restart the agent. Find WeightCheck in its skills list and check the source path if shown. Otherwise ask it to identify the absolute path of the active `SKILL.md` and its adjacent `scripts/weightcheck.py` without executing anything. Compare both against the intended location, resolving links. If uncertain, stop and [resolve duplicates](#troubleshooting).

## Prepare your shell

Set these variables once per terminal session. Use a [trusted absolute Python executable](../skills/weightcheck/references/setup.md#resolve-the-interpreter) and the installed helper. The examples use `~/Tools/WeightCheck` outside the checkout for scanners. Keep it private and separate from model downloads. Change **only the parent** for a project or native client install, for example `C:/work/app/.agents/skills` or `/home/me/app/.opencode/skills`.

Run the discovery block first. Independently confirm the displayed path belongs to a trusted Python 3.11+ installation before executing it. Stop on errors or unexpected paths. The helper uses only the standard library. Run each line separately and check the version and helper path before running doctor.

<details>
<summary>Windows / PowerShell</summary>

```powershell
$py = (Get-Command python.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
$py
```

After reviewing `$py`, set `$parent` to the directory containing `weightcheck`.

```powershell
$parent = Join-Path $HOME '.agents/skills'
$tools = Join-Path $HOME 'Tools/WeightCheck'
$wc = (Resolve-Path -LiteralPath "$parent/weightcheck/scripts/weightcheck.py" -ErrorAction Stop).Path
if (!(Test-Path -LiteralPath $py -PathType Leaf) -or !(Test-Path -LiteralPath $wc -PathType Leaf)) { throw 'Check paths' }
& $py -I -S -B --version
$wc
```

To check from outside the checkout, use a trusted temporary directory.

```powershell
Push-Location -LiteralPath $env:TEMP -ErrorAction Stop
try { & $py -I -S -B $wc doctor --json } finally { Pop-Location }
$LASTEXITCODE
```

</details>

<details>
<summary>macOS and Linux</summary>

```sh
py=$(command -v python3) || exit 1
case "$py" in /*) test -f "$py" && test -x "$py" || exit 1 ;; *) exit 1 ;; esac
printf '%s\n' "$py"
```

After reviewing `$py`, set `parent` to the directory containing `weightcheck`.

```sh
parent="$HOME/.agents/skills"
tools="$HOME/Tools/WeightCheck"
wc="$parent/weightcheck/scripts/weightcheck.py"
test -f "$wc" && test -r "$wc" || exit 1
"$py" -I -S -B --version
printf '%s\n' "$wc"
```

Test outside the checkout.

```sh
(cd / && "$py" -I -S -B "$wc" doctor --json)
echo "$?"
```

</details>

A fresh profile should return `INCOMPLETE` (exit 2) with `NO_TRUSTED_SCANNER`. You can now connect a scanner. Investigate any other failure before proceeding.

## Manual scanner setup for humans

Use [shell setup](#prepare-your-shell) first. Pick one scanner for a local GGUF. Only a human operator should install, approve or revoke a scanner. Run each step separately and stop on failure. Never delegate `--approve` to the agent.

Upstream projects maintain their installers. Follow the pinned instructions below for WeightCheck compatibility. Verify maintainers, source revisions, signatures or independent attestations where available, and every dependency. A hash match alone cannot establish publisher identity. Keep a record of what you approved.

**Upgrading an existing installation.** Valid Guard approvals remain usable. For `legacy` Radar or Canary, review the existing environment and repeat only its trust command below with the existing absolute site path. Run doctor again. No reinstall is needed if the files match. The helper checks exact package files, resources and stable metadata against its bundled inventory at approval and before execution. Dependencies still need independent review.

### GGUF Guard

[Guard](https://github.com/frenchchoco/gguf-guard) **0.1.0** checks printable GGUF header strings and text files, including Modelfiles. It is the lightest starting point. It cannot validate GGUF structure.

**Install.** After [shell setup](#prepare-your-shell), follow [upstream command-line usage](https://github.com/frenchchoco/gguf-guard/tree/168f10bf03637c70d4b0ad3dc864774cf40c73b2#command-line-usage). Save the [pinned standalone script](https://github.com/frenchchoco/gguf-guard/blob/168f10bf03637c70d4b0ad3dc864774cf40c73b2/gguf_guard.py) as `~/Tools/WeightCheck/gguf_guard.py`. Create the parent folder if needed. Save raw bytes with original LF line endings. Avoid editor conversions.

**Verify.** Review the source and compare your hash with the [registry](../skills/weightcheck/references/scanners.json) and independently trusted evidence. Stop on any mismatch.

```text
75215a75fa8639b55d9d16bce9f47a5e1dc4ddd0a90a5555fd8964612569595a
```

<details>
<summary>Windows / PowerShell</summary>

```powershell
Get-FileHash -LiteralPath "$tools/gguf_guard.py" -Algorithm SHA256
```

**Register** only after review.

```powershell
& $py -I -S -B $wc trust guard --source "$tools/gguf_guard.py" --approve --json
```

</details>

<details>
<summary>macOS and Linux</summary>

```sh
shasum -a 256 "$tools/gguf_guard.py"
```

If `shasum` is unavailable on Linux, use `sha256sum "$tools/gguf_guard.py"`.

**Register** only after review.

```sh
"$py" -I -S -B "$wc" trust guard --source "$tools/gguf_guard.py" --approve --json
```

</details>

**Confirm.** Require registration PASS (exit 0), then [verify](#verify-your-setup) that `guard` is `verified` at 0.1.0.

### Package environment requirements

For Radar and Canary, use the same trusted base Python build as the helper, with a **new, separate virtual environment for each**. A virtual environment keeps a package and its dependencies in their own directory. Do not activate it for WeightCheck. Register the absolute `site-packages` directory, never the launcher or environment root.

The examples below download only wheels into a fresh folder. Inspect all wheel hashes against [reviewed releases](QUALIFICATION.md#review-and-approve-scanners) and independent upstream evidence **before** the offline installation step. Verify every dependency separately. Stop if compatible wheels are missing. Avoid editable installs, linked package files, startup hooks and optional extras. Generic upstream commands can install newer, unsupported versions.

### GGUF Radar

[GGUF Radar](https://github.com/Root0ne/gguf-radar) **0.2.8** checks local GGUF structure, tokenizer configuration and Jinja templates. During previews it examines the extracted template.

**Install.** Follow the [pinned upstream instructions](https://github.com/Root0ne/gguf-radar/tree/d2d693c45bf75d67695f13f76d04e2684a5b22f8#install) with [gguf-radar 0.2.8](https://pypi.org/project/gguf-radar/0.2.8/). First complete [shell setup](#prepare-your-shell) and read the [package requirements](#package-environment-requirements). These examples pin the version WeightCheck accepts. Stop if either `radar` or `radar-wheels` already exists.

<details>
<summary>Windows / PowerShell</summary>

```powershell
$envDir = "$tools/radar"
$wheels = "$tools/radar-wheels"
New-Item -ItemType Directory -Path $envDir,$wheels -ErrorAction Stop | Out-Null
& $py -I -m venv $envDir
$pkgPy = "$envDir/Scripts/python.exe"
& $pkgPy -I -m pip --isolated download --index-url https://pypi.org/simple --only-binary=:all: --dest $wheels gguf-radar==0.2.8
Get-ChildItem -LiteralPath $wheels -Filter *.whl | Get-FileHash -Algorithm SHA256
```

**Verify** the downloads before installing. Check the reported version, location and dependencies.

```powershell
& $pkgPy -I -m pip --isolated install --no-index --only-binary=:all: --find-links $wheels gguf-radar==0.2.8
& $pkgPy -I -B -m pip --isolated show gguf-radar
& $pkgPy -I -B -m pip --isolated check
```

**Register** only after reviewing the installed files and confirming the location below.

```powershell
& $py -I -S -B $wc trust radar --source "$tools/radar/Lib/site-packages" --approve --json
```

</details>

<details>
<summary>macOS and Linux</summary>

```sh
envdir="$tools/radar"
wheels="$tools/radar-wheels"
mkdir -p "$tools" && mkdir "$envdir" "$wheels" || exit 1
"$py" -I -m venv "$envdir"
pkgpy="$envdir/bin/python"
"$pkgpy" -I -m pip --isolated download --index-url https://pypi.org/simple --only-binary=:all: --dest "$wheels" gguf-radar==0.2.8
shasum -a 256 "$wheels"/*.whl
```

**Verify** the downloads before installing. On Linux, `sha256sum "$wheels"/*.whl` also works. Check the version and confirm that `Location` matches the printed directory inside `$envdir`.

```sh
"$pkgpy" -I -m pip --isolated install --no-index --only-binary=:all: --find-links "$wheels" gguf-radar==0.2.8
"$pkgpy" -I -B -m pip --isolated show gguf-radar
"$pkgpy" -I -B -m pip --isolated check
radar_site=$("$pkgpy" -I -B -c 'import sysconfig; print(sysconfig.get_path("purelib"))') || exit 1
printf '%s\n' "$radar_site"
```

**Register** only after reviewing the installed files.

```sh
"$py" -I -S -B "$wc" trust radar --source "$radar_site" --approve --json
```

</details>

**Confirm.** Require registration PASS (exit 0), then [verify](#verify-your-setup) that `radar` is `verified` at 0.2.8.

### Canary

[Canary](https://github.com/paraxaQQ/canary) **0.3.1** checks local GGUF metadata, templates and structure. Its Python package is `c4nary`. WeightCheck uses the default local mode without deep tokenizer, bundle or remote extras. [License for this version](../THIRD_PARTY.md)

**Install.** Follow the [pinned upstream instructions](https://github.com/paraxaQQ/canary/tree/v0.3.1#install) with [c4nary 0.3.1](https://pypi.org/project/c4nary/0.3.1/). First complete [shell setup](#prepare-your-shell) and read the [package requirements](#package-environment-requirements). These examples pin the version WeightCheck accepts. Stop if either `canary` or `canary-wheels` already exists.

<details>
<summary>Windows / PowerShell</summary>

```powershell
$envDir = "$tools/canary"
$wheels = "$tools/canary-wheels"
New-Item -ItemType Directory -Path $envDir,$wheels -ErrorAction Stop | Out-Null
& $py -I -m venv $envDir
$pkgPy = "$envDir/Scripts/python.exe"
& $pkgPy -I -m pip --isolated download --index-url https://pypi.org/simple --only-binary=:all: --dest $wheels c4nary==0.3.1
Get-ChildItem -LiteralPath $wheels -Filter *.whl | Get-FileHash -Algorithm SHA256
```

**Verify** the downloads before installing. Check the reported version, location and dependencies.

```powershell
& $pkgPy -I -m pip --isolated install --no-index --only-binary=:all: --find-links $wheels c4nary==0.3.1
& $pkgPy -I -B -m pip --isolated show c4nary
& $pkgPy -I -B -m pip --isolated check
```

**Register** only after reviewing the installed files and confirming the location below.

```powershell
& $py -I -S -B $wc trust canary --source "$tools/canary/Lib/site-packages" --approve --json
```

</details>

<details>
<summary>macOS and Linux</summary>

```sh
envdir="$tools/canary"
wheels="$tools/canary-wheels"
mkdir -p "$tools" && mkdir "$envdir" "$wheels" || exit 1
"$py" -I -m venv "$envdir"
pkgpy="$envdir/bin/python"
"$pkgpy" -I -m pip --isolated download --index-url https://pypi.org/simple --only-binary=:all: --dest "$wheels" c4nary==0.3.1
shasum -a 256 "$wheels"/*.whl
```

**Verify** the downloads before installing. On Linux, `sha256sum "$wheels"/*.whl` also works. Check the version and confirm that `Location` matches the printed directory inside `$envdir`.

```sh
"$pkgpy" -I -m pip --isolated install --no-index --only-binary=:all: --find-links "$wheels" c4nary==0.3.1
"$pkgpy" -I -B -m pip --isolated show c4nary
"$pkgpy" -I -B -m pip --isolated check
canary_site=$("$pkgpy" -I -B -c 'import sysconfig; print(sysconfig.get_path("purelib"))') || exit 1
printf '%s\n' "$canary_site"
```

**Register** only after reviewing the installed files.

```sh
"$py" -I -S -B "$wc" trust canary --source "$canary_site" --approve --json
```

</details>

**Confirm.** Require registration PASS (exit 0), then [verify](#verify-your-setup) that `canary` is `verified` at 0.3.1.

## Verify your setup

Use the [same shell variables](#prepare-your-shell) after each registration and before each assessment. Check the command’s exit code immediately.

**PowerShell**

```powershell
& $py -I -S -B $wc doctor --json
$LASTEXITCODE
```

**macOS and Linux**

```sh
"$py" -I -S -B "$wc" doctor --json
echo "$?"
```

Require PASS (exit 0). Check the expected version, `state=verified`, `registered=true`, `trusted=true` and `available=true` for each chosen scanner. Record its `installation` fingerprint privately and compare it on later runs. Check [capabilities](scanners.md) for your specific inputs.

<details>
<summary>Optional PowerShell table</summary>

This repeats the readiness check. Review the verdict and findings as well as the table.

```powershell
$report = & $py -I -S -B $wc doctor --json | ConvertFrom-Json
$exitCode = $LASTEXITCODE
$report.verdict
$exitCode
$report.findings
$report.scanners.PSObject.Properties | ForEach-Object {
    $s = $_.Value
    [pscustomobject]@{
        Scanner = $_.Name
        Version = $s.version
        State = $s.state
        Registered = $s.registered
        Trusted = $s.trusted
        Available = $s.available
    }
} | Format-Table -AutoSize
```

Illustrative output with only Guard approved. Version is the supported version in the registry, even for an unregistered scanner.

```text
Scanner Version State        Registered Trusted Available
------- ------- -----        ---------- ------- ---------
guard   0.1.0   verified           True    True      True
radar   0.2.8   unregistered      False   False     False
canary  0.3.1   unregistered      False   False     False
```

</details>

Doctor reads registrations without changing trust, running scanners or assessing a model. `NO_TRUSTED_SCANNER` means none is available to WeightCheck. Discovery alone cannot establish trust. A matching fingerprint confirms consistency within the checked scope. See [scanner states](trust-management.md#scanner-states).

Alternatively, ask your agent in a trusted session.

> Use WeightCheck to run doctor and report each scanner’s version, registration, verification and availability. Do not inspect a model, install software or change trust.

### First local assessment

[Ask your agent](../README.md#getting-started) to inspect an authorized local GGUF. For a direct helper check instead, run preflight first as above, then use the exact path to your existing file. These examples assume a llama.cpp workflow with no external overrides.

```powershell
& $py -I -S -B $wc scan "$HOME/Models/local.gguf" --runtime llama.cpp --json
```

```sh
"$py" -I -S -B "$wc" scan "$HOME/Models/local.gguf" --runtime llama.cpp --json
```

Check the [verdict](../README.md#understanding-the-results), exit code, actual `checks` and `findings`. A doctor PASS is about scanner readiness only. A scan PASS covers only the completed checks.

## Optional CLI installation

The [interactive command](../README.md#getting-started) uses [Skills CLI 1.12.2](https://github.com/vercel-labs/skills/blob/v1.12.2/package.json), Node.js 22.20.0+, npm/npx and Git. Manual copying and subsequent WeightCheck execution do not require Node. Review the source and proposed destinations before confirming. Stop if a copy already exists.

### Privacy and telemetry

Decide **before running the installer**. The CLI sends usage telemetry and can request security audits for public GitHub sources. Its [version-specific privacy notes](https://github.com/vercel-labs/skills/blob/v1.12.2/docs/troubleshooting.md#telemetry) describe repository and skill identifiers. Set `DISABLE_TELEMETRY=1` or `DO_NOT_TRACK=1` to disable both telemetry and audit requests. This still permits npm and repository network traffic.

In the current PowerShell session

```powershell
$env:DISABLE_TELEMETRY = '1'
```

In the current macOS or Linux session

```sh
export DISABLE_TELEMETRY=1
```

### Choose an agent and scope

The [pinned CLI](https://github.com/vercel-labs/skills/blob/v1.12.2/docs/commands.md#skills-add) defaults to a project install in the current project. Use `-a codex` or `-a opencode` to select an agent, `--skill weightcheck` for the skill and `--global` (`-g`) for a user-wide install. Where linking applies, symlinks share a target. `--copy` creates independent files that need separate updates. Codex and OpenCode can share the same directory. Check the [agent paths](https://github.com/vercel-labs/skills/blob/v1.12.2/docs/agents.md) and review the final selection.

Choose **one** example. The maintainer exercised the interactive remote command on Windows. The remaining examples illustrate documented options. Full client and platform qualification is pending.

```sh
npx skills@1.12.2 add choppadebug/weightcheck
```

If PowerShell blocks `npx.ps1`, use the npm command shim without changing execution policy.

```powershell
npx.cmd skills@1.12.2 add choppadebug/weightcheck
```

Project install targeting Codex or OpenCode

```sh
npx skills@1.12.2 add choppadebug/weightcheck --skill weightcheck -a codex
```

```sh
npx skills@1.12.2 add choppadebug/weightcheck --skill weightcheck -a opencode
```

User-wide Codex copy

```sh
npx skills@1.12.2 add choppadebug/weightcheck --skill weightcheck -a codex --global --copy
```

For a fixed source, check out a reviewed commit and run from its root. This project-scoped example installs into that checkout.

```sh
npx skills@1.12.2 add ./ --skill weightcheck -a codex --copy
```

The CLI pin controls the installer version only. The unpinned GitHub source can change. Inspect the installed files and any project lockfile, refresh the client, confirm the active [skill location](#skill-locations) and [prepare your shell](#prepare-your-shell). Directory discovery alone does not qualify a release.

## Troubleshooting

| Symptom | What to check |
|---|---|
| `npx` unavailable or wrong Node version | Check Node 22.20.0+, npm and Git in this shell, or use [manual installation](#manual-installation). |
| PowerShell blocks `npx.ps1` | Use [`npx.cmd`](#choose-an-agent-and-scope). Keep execution policy intact. |
| Skill missing or multiple copies | Check the active project, user home, native and shared paths. Resolve links, keep one intended copy, then refresh. |
| Missing Python or incorrect helper path | Repeat [shell setup](#prepare-your-shell) with a trusted Python 3.11+ and the active skill’s parent. |
| Guard hash mismatch | Stop. Check the pinned revision, raw bytes and LF endings. Reverify provenance. |
| Unsupported scanner build | Check the exact [supported version](scanners.md). Rebuild in a new environment if needed. |
| Wrong package path | Use the environment’s `pip show` location and confirm it is the dedicated absolute `site-packages` directory. |
| `NO_TRUSTED_SCANNER` | Check the active [user profile](trust-management.md) and registration. A scanner can be installed but unregistered. |
| Package mismatch or unsupported layout | Investigate unexpected files and line endings. If needed, rebuild in a clean dedicated environment from reviewed wheels. Never edit the reference or approval record. |
| Missing or invalid integrity reference | Restore the reviewed skill and rerun doctor. An existing experimental `reference_lost` hold needs explicit reapproval. Follow [trust guidance](trust-management.md). |
| Fingerprint changed after upgrade | Stop. Review [updates and revocation](trust-management.md#update-or-revoke-a-scanner) before any new approval. |

## Update or remove WeightCheck

Close active sessions. Identify the exact skill folder, links and scope. Review changes against a trusted revision before replacing anything. For a manual copy, back up the old folder outside discovery paths and repeat the copy into a new destination. For removal, remove only that copy. For CLI-managed installs use the pinned CLI’s [removal options](https://github.com/vercel-labs/skills/blob/v1.12.2/docs/commands.md#skills-remove) for the original scope. Check shared targets before removing links. Restart, confirm discovery and rerun doctor after updating.

Verify the intended helper revision and absolute path across all clients sharing a profile. Retire older copies that may accept approvals without enforcing current checks. See [trust compatibility](trust-management.md). Removing a skill does not revoke or uninstall scanners. [Revoke unwanted registrations](trust-management.md#update-or-revoke-a-scanner) before removing the helper.

## Paths and native hashes

Trust needs an existing absolute scanner script or installed site-packages directory and an existing interpreter. Scan, compare, evidence, verify, base, related, preview-report and receipt inputs must already exist. Acquire needs an **existing private directory** outside imports. Create it first. Its two output names must **not exist**. Init may create the private state directory. No global command is installed.

```powershell
$model = (Resolve-Path "$HOME/Models/local.gguf").Path
$hash = (Get-FileHash -LiteralPath $model -Algorithm SHA256).Hash
& $py -I -S -B $wc verify $model --runtime llama.cpp --sha256 $hash --json
```

Run this verification only after successful preflight and capability checks. The CLI normalizes both hex cases. This example tests local byte consistency only. For acquisition use the authorized pin and the [receipt walkthrough](../skills/weightcheck/references/workflows.md).

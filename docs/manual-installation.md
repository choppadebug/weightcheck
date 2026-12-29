# Installation from a reviewed checkout

Verify the checkout and your interpreter first. Use an account and skill directory you control. Python 3.11+ is required. The skill has no pip dependencies. This is an experimental source preview. Full client and platform qualification is pending. See [evaluation](EVALUATION.md). Use a disposable profile.

## Skill locations

| Client | User location | Documentation |
|---|---|---|
| Codex | `~/.agents/skills/weightcheck` | [Codex skills](https://developers.openai.com/codex/skills/) |
| OpenCode | `~/.config/opencode/skills/weightcheck` or shared `~/.agents/skills/weightcheck` | [OpenCode skills](https://opencode.ai/docs/skills/) |
| Claude Code | `~/.claude/skills/weightcheck` | [Claude Code skills](https://code.claude.com/docs/en/skills) |

These are user-wide locations. For project-only Codex or OpenCode use `.agents/skills` in the trusted project. A manual copy avoids Node and installer network calls.

Use [a verified absolute Python path](../skills/weightcheck/references/setup.md#resolve-the-interpreter). Run the discovery step for your shell separately and check the result against a trusted Python 3.11+ installation before continuing. Stop if uncertain.

```powershell
$py = (Get-Command python.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
```

```sh
py=$(command -v python3) || exit 1
case "$py" in /*) test -f "$py" && test -x "$py" || exit 1 ;; *) exit 1 ;; esac
```

Copy the **whole** `skills/weightcheck` directory once. Avoid duplicate installs. For example, from a trusted checkout in PowerShell, with a new destination,

```powershell
$parent = Join-Path $HOME '.agents/skills'
New-Item -ItemType Directory -Force $parent | Out-Null
if (Test-Path "$parent/weightcheck") { throw 'Review existing installation first' }
Copy-Item -Recurse -LiteralPath ./skills/weightcheck -Destination $parent -ErrorAction Stop
$wc = "$parent/weightcheck/scripts/weightcheck.py"
Push-Location $env:TEMP
try { & $py -I -S -B $wc doctor --json } finally { Pop-Location }
```

Unix shell users can use the same shared location.

```sh
mkdir -p "$HOME/.agents/skills"
if test -e "$HOME/.agents/skills/weightcheck" || test -L "$HOME/.agents/skills/weightcheck"; then
  echo "Review the existing installation first" >&2
  exit 1
fi
cp -R skills/weightcheck "$HOME/.agents/skills/" || exit 1
wc_script="$HOME/.agents/skills/weightcheck/scripts/weightcheck.py"
(cd / && "$py" -I -S -B "$wc_script" doctor --json)
```

Restart the client, confirm the skill location and test from a different working directory. Scope activation to a trusted install if your client also loads project skills.

## Optional CLI installation

Instead of copying manually, review the [skills CLI](https://github.com/vercel-labs/skills) and its [telemetry](https://www.skills.sh/docs/cli). It can download packages, contact network services and collect skill files, names and timestamps. Set `DISABLE_TELEMETRY=1` before invoking it. Version [1.12.2](https://github.com/vercel-labs/skills/blob/v1.12.2/package.json) needs Node 22.20.0+ and npm/npx. Qualification on supported Node is pending.

Run from the reviewed checkout. The default is a project install. Choose `-a codex` or `-a opencode` and add `--global` only for a user-wide installation.

```powershell
$env:DISABLE_TELEMETRY = '1'
npx skills@1.12.2 add ./ --skill weightcheck -a codex --copy
```

Inspect the destination, locate the copied helper, restart the client and repeat doctor from an unrelated trusted directory using the verified interpreter. The [Agent Skills specification](https://agentskills.io/specification) and [Hugging Face skills layout](https://github.com/huggingface/skills) informed the directory structure.

## Paths and native hashes

Trust needs an existing absolute scanner script or installed site-packages directory and an existing interpreter. Scan, compare, evidence, verify, base, related, preview-report and receipt inputs must already exist. Acquire needs an **existing private directory** outside imports. Create it first. Its two output names must **not exist**. Init may create the private state directory. No global command is installed.

```powershell
$model = (Resolve-Path "$HOME/Models/local.gguf").Path
$hash = (Get-FileHash -LiteralPath $model -Algorithm SHA256).Hash
& $py -I -S -B $wc verify $model --runtime llama.cpp --sha256 $hash --json
```

Run this verification only after successful preflight and capability checks. The CLI normalizes both hex cases. This example tests local byte consistency only. For acquisition use the authorized pin and the [receipt walkthrough](../skills/weightcheck/references/workflows.md).

## Manual scanner setup for humans

Read [contracts and license details](scanners.md). Check maintainer identity, tags, signatures or independent attestations where available, review source and dependencies, then choose the installation to approve. Keep everything outside candidate directories. WeightCheck never performs these steps.

### Minimal setup with Guard

Save only [gguf_guard.py from the reviewed commit](https://github.com/frenchchoco/gguf-guard/blob/168f10bf03637c70d4b0ad3dc864774cf40c73b2/gguf_guard.py) as raw bytes with LF endings. The source review observed SHA-256 `75215a75fa8639b55d9d16bce9f47a5e1dc4ddd0a90a5555fd8964612569595a`. A matching local hash only confirms the same bytes. Compare against an independently trusted source before granting execution.

```powershell
$guard = "$HOME/Tools/gguf_guard.py"
Get-FileHash -Algorithm SHA256 $guard
& $py -I -S -B $wc trust guard --source $guard --approve --json
& $py -I -S -B $wc doctor --json
```

```sh
shasum -a 256 "$HOME/Tools/gguf_guard.py"
"$py" -I -S -B "$wc_script" trust guard --source "$HOME/Tools/gguf_guard.py" --approve --json
"$py" -I -S -B "$wc_script" doctor --json
```

### Add a package scanner

Use a fresh dedicated venv per package, created by the same Python as the helper. Install from a trusted directory. Review and pin every dependency. The abbreviated installation examples below resolve dependencies online. Use the [reviewed wheel procedure](QUALIFICATION.md#review-and-approve-scanners) for qualification. Example for [Radar](https://pypi.org/project/gguf-radar/0.2.8/),

```powershell
$envDir = "$HOME/Tools/radar-env"
& $py -m venv $envDir
& "$envDir/Scripts/python.exe" -m pip install --only-binary=:all: gguf-radar==0.2.8
& $py -I -S -B $wc trust radar --source "$envDir/Lib/site-packages" --approve
```

```sh
envdir="$HOME/Tools/radar-env"
"$py" -m venv "$envdir"
"$envdir/bin/python" -m pip install --only-binary=:all: gguf-radar==0.2.8
site=$("$envdir/bin/python" -I -c 'import sysconfig; print(sysconfig.get_path("purelib"))')
"$py" -I -S -B "$wc_script" trust radar --source "$site" --approve
```

For [Canary stable](https://pypi.org/project/c4nary/0.3.1/) repeat with a **new** `canary-env` directory, `c4nary==0.3.1` and `trust canary`. Use an interpreter with compatible wheels. Package installations with editable sources, links or startup hooks are unsupported. Supply `--python ABSOLUTE_PYTHON` to trust another compatible base interpreter explicitly.

PyPI wheel hashes observed for `py3-none-any` on Dec 22, 2026 are `f7623a1d1e157893b9ea53650b56b7b2d05811f902e2f15ed562e595930dd9e2` for Radar and `635ee6525b1539714e83c9b507874d05a209a0a8abc45c8959bf57f6b6e0f1bc` for Canary. Verify downloaded archives separately. These values do not verify dependencies or installed trees.

Run doctor again. Follow the [release qualification guide](QUALIFICATION.md) only with separate authorization. If a check fails, investigate before use. A registered package may still be incompatible with your machine.

# Installation from a reviewed checkout

Verify the checkout and your interpreter first. Use a disposable profile and a skill directory you control. The helper requires Python 3.11+ and has no pip dependencies. This experimental source preview still awaits full [client and platform qualification](QUALIFICATION.md). See the [evaluation](EVALUATION.md).

## Skill locations

| Client | User location | Documentation |
|---|---|---|
| Codex | `~/.agents/skills/weightcheck` | [Codex skills](https://developers.openai.com/codex/skills/) |
| OpenCode | `~/.config/opencode/skills/weightcheck` or shared `~/.agents/skills/weightcheck` | [OpenCode skills](https://opencode.ai/docs/skills/) |
| Claude Code | `~/.claude/skills/weightcheck` | [Claude Code skills](https://code.claude.com/docs/en/skills) |

For project installs use `.agents/skills/weightcheck` for Codex or OpenCode, `.opencode/skills/weightcheck` for native OpenCode or `.claude/skills/weightcheck` for Claude Code. Choose one location in a trusted project. Use the home or project directory visible to the agent, including when working inside WSL. Manual copying avoids Node and installer network calls.

## Verify Python

Use [a verified absolute Python path](../skills/weightcheck/references/setup.md#resolve-the-interpreter). Run the discovery step for your shell separately and check the result against a trusted Python 3.11+ installation before continuing. Stop if uncertain.

```powershell
$py = (Get-Command python.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
$py
```

```sh
py=$(command -v python3) || exit 1
case "$py" in /*) test -f "$py" && test -x "$py" || exit 1 ;; *) exit 1 ;; esac
printf '%s\n' "$py"
```

## Copy the skill

From the reviewed checkout root, use the [manual copy instructions](../README.md#getting-started) once. Choose a new destination. Stop on any error, including a partial copy. Confirm the full directory matches the reviewed source. Restart the client and verify which copy it uses, especially when project skills are enabled.

## Check the installed skill

Use the verified Python path from above. The examples below use the shared user installation. For other locations, change the parent to the absolute directory containing `weightcheck/`. Test from a trusted directory outside the checkout. Stop if a path fails to resolve.

**PowerShell**

```powershell
$parent = Join-Path $HOME '.agents/skills'
$wc = (Resolve-Path -LiteralPath "$parent/weightcheck/scripts/weightcheck.py" -ErrorAction Stop).Path
Push-Location -LiteralPath $env:TEMP -ErrorAction Stop
try { & $py -I -S -B $wc doctor --json } finally { Pop-Location }
$LASTEXITCODE
```

**macOS and Linux**

```sh
wc_script="$HOME/.agents/skills/weightcheck/scripts/weightcheck.py"
(cd / && "$py" -I -S -B "$wc_script" doctor --json)
echo "$?"
```

A fresh profile should return `INCOMPLETE` (exit 2) with `NO_TRUSTED_SCANNER`. This checks registration and fingerprints without running a scanner or reading a model. Continue to [manual scanner setup](#manual-scanner-setup-for-humans). Keep the verified interpreter and helper variables in this shell for the commands below.

## Optional CLI installation

Instead of copying manually, review the [skills CLI](https://github.com/vercel-labs/skills) and its [telemetry](https://www.skills.sh/docs/cli). It can download packages, contact network services and collect skill files, names and timestamps. Set `DISABLE_TELEMETRY=1` before invoking it. Version [1.12.2](https://github.com/vercel-labs/skills/blob/v1.12.2/package.json) needs Node 22.20.0+ and npm/npx. Qualification on supported Node is pending.

Stop if the intended skill folder already exists. Run from the reviewed checkout. The default is a project install. Choose `-a codex` or `-a opencode` and add `--global` only for a user-wide installation.

```powershell
$env:DISABLE_TELEMETRY = '1'
npx skills@1.12.2 add ./ --skill weightcheck -a codex --copy
```

Inspect the destination, locate the copied helper, restart the client and repeat [the preflight check](#check-the-installed-skill) from an unrelated trusted directory using the verified interpreter. The [Agent Skills specification](https://agentskills.io/specification) and [Hugging Face skills layout](https://github.com/huggingface/skills) informed the directory structure.

## Manual scanner setup for humans

Only the human operator should install or approve scanners. The approval flag cannot verify who supplied it. Read [contracts and license details](scanners.md). Check maintainer identity, tags, signatures or independent attestations where available, review source and dependencies, then choose the installation to approve. Keep everything outside candidate directories. WeightCheck never performs these steps.

### Minimal setup with Guard

Save only [gguf_guard.py from the reviewed commit](https://github.com/frenchchoco/gguf-guard/blob/168f10bf03637c70d4b0ad3dc864774cf40c73b2/gguf_guard.py) as raw bytes with LF endings. The source review observed SHA-256 `75215a75fa8639b55d9d16bce9f47a5e1dc4ddd0a90a5555fd8964612569595a`. A matching local hash only confirms the same bytes. Compare against an independently trusted source before granting execution.

Check the hash first. Run only the example for your platform.

```powershell
$guard = "$HOME/Tools/gguf_guard.py"
Get-FileHash -Algorithm SHA256 $guard
```

```sh
shasum -a 256 "$HOME/Tools/gguf_guard.py"
```

### Register Guard

Only after verification, run the approval command yourself. Check for success before running the second command. Require `doctor` to return PASS (exit 0) and Guard to show `state=verified` before scanning.

```powershell
& $py -I -S -B $wc trust guard --source $guard --approve --json
& $py -I -S -B $wc doctor --json
```

```sh
"$py" -I -S -B "$wc_script" trust guard --source "$HOME/Tools/gguf_guard.py" --approve --json
"$py" -I -S -B "$wc_script" doctor --json
```

### First local assessment

[Ask your agent](../README.md#getting-started) to inspect an authorized local GGUF. For a direct helper check instead, run preflight first as above, then use the exact path to your existing file. These examples assume a llama.cpp workflow with no external overrides.

```powershell
& $py -I -S -B $wc scan "$HOME/Models/local.gguf" --runtime llama.cpp --json
```

```sh
"$py" -I -S -B "$wc_script" scan "$HOME/Models/local.gguf" --runtime llama.cpp --json
```

Check the [verdict](../README.md#understanding-the-results), exit code, actual `checks` and `findings`. A doctor PASS is about scanner readiness only. A scan PASS covers only the completed checks.

### Add a package scanner

Use a new, dedicated venv per package, created by the same Python as the helper. Stop if the target directory already exists. Run each step separately and review the installed files before approving. Install from a trusted directory. Review and pin every dependency. The abbreviated installation examples below resolve dependencies online. Use the [reviewed wheel procedure](QUALIFICATION.md#review-and-approve-scanners) for qualification. Example for [Radar](https://pypi.org/project/gguf-radar/0.2.8/),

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

## Paths and native hashes

Trust needs an existing absolute scanner script or installed site-packages directory and an existing interpreter. Scan, compare, evidence, verify, base, related, preview-report and receipt inputs must already exist. Acquire needs an **existing private directory** outside imports. Create it first. Its two output names must **not exist**. Init may create the private state directory. No global command is installed.

```powershell
$model = (Resolve-Path "$HOME/Models/local.gguf").Path
$hash = (Get-FileHash -LiteralPath $model -Algorithm SHA256).Hash
& $py -I -S -B $wc verify $model --runtime llama.cpp --sha256 $hash --json
```

Run this verification only after successful preflight and capability checks. The CLI normalizes both hex cases. This example tests local byte consistency only. For acquisition use the authorized pin and the [receipt walkthrough](../skills/weightcheck/references/workflows.md).

## Troubleshooting

- **Agent cannot find WeightCheck.** Check the client’s active profile and project, verify the path to `weightcheck/SKILL.md` and restart. Resolve duplicate copies before continuing.
- **No trusted scanner.** `NO_TRUSTED_SCANNER` does not establish whether software is installed. Check the active profile and [registration](#register-guard). Never substitute manual binary inspection.
- **Changed fingerprint or missing capability.** Stop, review [trust and revocation](trust-management.md) and check the [required scanner](scanners.md) for each input. A doctor PASS alone does not establish coverage. Repeat preflight after resolving the issue.

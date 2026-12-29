# Human setup

## Resolve the interpreter

From a trusted directory, locate a candidate for Python 3.11+ and the helper under this installed skill. Discovery alone cannot establish trust. Confirm the executable's absolute path, origin and version against a trusted installation before running it. Reject aliases, launchers, relative paths and untrusted targets. Stop if uncertain. Keep the same verified paths for every command.

- Windows PowerShell. Use `$py = (Get-Command python.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source`. Set `$wc` to the resolved absolute helper path. After verification run `& $py -I -S -B $wc doctor --json`.
- Unix shell. Use `py=$(command -v python3)`. Require an absolute path starting with `/` to an executable file. Set `wc_script` to the absolute helper path. After verification run `"$py" -I -S -B "$wc_script" doctor --json`.

## Interpret doctor

Use the reported fields for each scanner. Omit unsupported claims.

- **Known** means listed in the registry. **Discovered** (`discovered=true`) means a matching command file was found on the searched PATH. Neither proves installation. There is no system-wide **installed** flag.
- **Registered** (`registered=true`) means a record exists, even if revoked. **Verified** (`state=verified`) means an enabled, compatible approval matches the current fingerprint.
- **Available** (`available=true`) indicates eligibility for use by the helper. **Trusted** (`trusted=true`) reflects local approval with verification. Both currently require verified state. Neither proves execution or publisher identity.
- **Applicable** depends on the requested operation, input format and reported capabilities. Check actual completion separately in the assessment.

For missing trust, ask the human to check the selected profile and review any existing installation before deciding whether to install or register. For drift, stop for human review of changes. Repeat doctor and capability checks after remediation.

## Human approval

Only the human may manage scanners and trust. Append helper arguments below to the verified invocation in place of `doctor --json`.

- [GGUF Guard 0.1.0](https://github.com/frenchchoco/gguf-guard/tree/168f10bf03637c70d4b0ad3dc864774cf40c73b2) covers local GGUF printable header strings, text and Ollama Modelfiles. Manually save the original gguf_guard.py with LF endings. Check its SHA-256 against [the registry](scanners.json) and verify provenance separately. Run `trust guard --source ABSOLUTE_SCRIPT --approve --json`.
- [Radar 0.2.8](https://github.com/Root0ne/gguf-radar/tree/d2d693c45bf75d67695f13f76d04e2684a5b22f8) adds GGUF structural and template checks. [Canary 0.3.1](https://github.com/paraxaQQ/canary/tree/v0.3.1) adds local GGUF static analysis. Review the release licenses first. Canary v0.3.1 is MIT and its development branch has different terms. In separate clean virtual environments using the same Python build manually install `python -m pip install --only-binary=:all: gguf-radar==0.2.8` or `python -m pip install --only-binary=:all: c4nary==0.3.1`. Supply each dedicated absolute site-packages directory via `trust radar --source ABSOLUTE_SITE --approve` or `trust canary --source ABSOLUTE_SITE --approve`. No editable installs.
- Keep tools outside model and project folders. Inspect dependencies before trusting. Local fingerprints detect drift and do not authenticate authors. Use `revoke NAME` to disable, then review and register again after changes. Run `doctor --json` and test with inert input. Scanner installation is never automatic. Doctor checks continuity only. Preserve version, capabilities and installation fingerprint throughout the [handoff](workflows.md).

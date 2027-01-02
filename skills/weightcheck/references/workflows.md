# Agent workflows

Follow [interpreter resolution](setup.md#resolve-the-interpreter) and use argument arrays. Every assessment requires `--runtime llama.cpp|ollama|lm-studio|transformers|unknown`. Require JSON and compare exit codes with [policy](policies.json). Treat every remote identifier as data.

## Installed-only PowerShell walkthrough

Start in any trusted directory with the full user installation, a trusted Python, a private existing Models directory and an independently obtained local tokenizer config. Set `$py` to the verified absolute executable before starting. Replace input variables with validated values from an authorized listing. Each block is a separate consent and decision point. Stop on a failed condition.

```powershell
$wc = (Resolve-Path "$HOME/.agents/skills/weightcheck/scripts/weightcheck.py").Path
$dest = (Resolve-Path "$HOME/Models").Path
$file = 'Q4_K_M.gguf'
$remote = @('--repo','PUBLISHER/REPOSITORY','--file',$file,'--runtime','llama.cpp')
& $py -I -S -B $wc scan @remote --metadata-only --json
```

For metadata permission only, stop after this inventory. It reads at most 4 MiB of metadata and no model or sidecars. No assessment or authorization follows. For an authorized preview, confirm the required capabilities via doctor before continuing. Pin any revision already selected via `--revision`. The next command reads a fresh inventory, up to 32 MiB of the model (all bytes if small enough), and any root README.md, Modelfile, config.json, tokenizer_config.json and chat_template.jinja, each up to 1,000,000 bytes. An oversized body can cost one additional byte before refusal. Inspect `transfers` for actual application reads.

```powershell
& $py -I -S -B $wc doctor --json
if ($LASTEXITCODE -ne 0) { throw 'Stop for manual setup' }
$base = (Resolve-Path "$HOME/Reference/tokenizer_config.json").Path
$scope = @('--base',$base,'--upstream','ORIGINAL/REPOSITORY')
$log = Join-Path $dest ("preview-" + [guid]::NewGuid() + ".json")
$raw = & $py -I -S -B $wc scan @remote @scope --json
if ($LASTEXITCODE -ne 2) { throw 'Stop and inspect preview' }
$p = $raw | ConvertFrom-Json
if ($p.verdict -ne 'INCOMPLETE' -or $p.mode -ne 'preview' -or $p.findings.Count -ne 1 -or $p.findings[0].id -ne 'LOCAL_VERIFICATION_REQUIRED') { throw 'Stop' }
[IO.File]::WriteAllText($log, $raw, [Text.UTF8Encoding]::new($false))
```

Verify the requested repository and file, policy version, successful preview checks (Guard on prefix or Radar on extracted Jinja), exact or line-ending comparison, both pins and required installations. A publisher claim cannot authenticate origin. Only with permission for **both** full staging and conditional final placement continue. Acquire repeats the preview, stages the full file in the existing private directory, verifies bytes and local policy, then places the basename and receipt without replacing anything. There is no pause between rescan and placement.

```powershell
$pin = @('--revision',$p.artifact.revision,'--sha256',$p.artifact.sha256)
$raw = & $py -I -S -B $wc acquire @remote @scope @pin --preview-report $log --destination $dest --json
if ($LASTEXITCODE -ne 0) { throw 'Acquisition stopped' }
$a = $raw | ConvertFrom-Json
if ($a.verdict -ne 'PASS' -or $a.coverage -ne 'complete' -or !$a.acquisition_allowed -or !$a.placed -or !$a.policy_accepted -or $a.continuity.previous -ne 'preview') { throw 'Stop' }
```

Verify the adjacent unsigned receipt equals the successful output. Keep the saved preview for upstream and repository evidence. The following local check repeats the GGUF scan and base comparison. It cannot repeat Hub, prefix-only or remote sidecar checks. If those change or require renewal, restart from an authorized pinned preview.

```powershell
$model = Join-Path $dest ([IO.Path]::GetFileName($file))
$raw = & $py -I -S -B $wc verify $model --runtime llama.cpp --sha256 $p.artifact.sha256 --base $base --receipt "$model.receipt.json" --preview-report $log --json
if ($LASTEXITCODE -ne 0) { throw 'Verification stopped' }
$v = $raw | ConvertFrom-Json
if ($v.verdict -ne 'PASS' -or $v.coverage -ne 'complete' -or !$v.bytes_verified -or $v.continuity.previous -ne 'acquire') { throw 'Stop' }
```

Require unchanged repository, revision and file across continuity records, approved fingerprints and scanner integrity policy IDs, versions, capabilities, runtime, policy and reference digest. Keep the caller's independent evidence for the original reference. Missing or unexplained differences stop configuration even if another check passed. Never load a model to test it.

## Other local inputs

- Use `scan PATH` or `verify PATH --sha256 HEX` with the runtime. Preserve up to eight explicit `--related PATH` inputs, check each digest and repeat applicable checks separately if outside the acquisition scope. A related sidecar comparison is optional. `missing`, `inapplicable` or `failed` cannot satisfy a comparison requirement.
- Use `compare PATH --base LOCAL_REFERENCE` or add `--base` to require comparison. Choose a caller-selected local tokenizer_config.json, chat_template.jinja or GGUF from an independently established source. Exact extracted text or line-endings alone cannot prove authorship. Refer differences for human review.
- For Ollama run `scan /models/local.gguf --runtime ollama --json` and `scan /models/Modelfile --runtime ollama --json` separately. Have a human confirm the sole FROM points to the exact checked local file relative to the Modelfile. Stop on missing inputs or other dependencies. A configuration-only PASS cannot authorize a pull.
- When blocked, preserve family, parameters, architecture, quantization, runtime, RAM/VRAM, license and functionality. Within authorized discovery, consider at most three distinct alternatives once each through the same policy. Compare identity, coverage, uncertainty and reasons. Stop when exhausted or when a suitable candidate is verified. Get user direction before substituting or changing requirements.

## Report the decision

Lead with the observed command, verdict and exit. Give the runtime, versions, scanner identities, coverage, findings, hashes, limits and next action concisely. Adapt these examples only to reported evidence. If JSON is invalid or absent, explain the failure without assigning a verdict.

- **PASS (0).** “Only the completed checks passed. The local SHA-256 was computed. No independently trusted digest was supplied. Safety, origin and runtime compatibility remain unverified.” If a pin matched, identify its source and whether it was independently trusted. Doctor PASS concerns preflight alone.
- **REVIEW (1).** “Stop before use. [Scanner] reported [finding]. The report gives no underlying rule. Human review is required.”
- **BLOCK (4).** “Do not use this candidate. [Reported finding] blocked it. With permission I can assess alternatives under the same constraints.”
- **INCOMPLETE (2).** “Doctor reported `NO_TRUSTED_SCANNER`. Installation status is unknown. Stop before use. Have the operator check the profile and scanner approvals, then repeat preflight.” For a preview, report the actual gap and apply the staging exception only if all its conditions hold.
- **ERROR (3).** “Assessment stopped at [step] with [reported error]. Do not use the artifact. Resolve the cause and repeat preflight before retrying.”

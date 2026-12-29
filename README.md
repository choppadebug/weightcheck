![WeightCheck cube and checkmark](assets/banner.svg)

# WeightCheck

**Verify before you load.** WeightCheck helps AI coding agents inspect a single GGUF before import or configuration. It coordinates independently installed scanners you approve and reports what they checked, what they found and what remains unverified.

You can inspect a local file or preview a pinned Hugging Face model before deciding whether to stage it. A preview downloads metadata, selected sidecars and up to 32 MiB of the model, which may be the entire file. Full staging requires separate permission.

**Experimental source preview.** No installable release has been qualified. A PASS covers the selected checks only. It cannot establish model safety, publisher identity or runtime compatibility.

[Demo](#try-the-offline-demo) · [Setup](#evaluate-from-source) · [Scanners](#connect-a-scanner) · [Workflows](#five-workflows) · [Verdicts](#read-the-result) · [Evaluation](docs/EVALUATION.md) · [Security](SECURITY.md)

## Try the offline demo

From a reviewed checkout with Python 3.11 or later, run

```sh
python -I -S -B examples/demo.py
```

The demo uses a fake Hub, an inert fixture and a test scanner in temporary directories. It needs no model, scanner installation or client. The first example blocks. The second needs local verification before the helper can place and recheck it.

```text
A preview BLOCK ['GUARD_BLOCK', 'LOCAL_VERIFICATION_REQUIRED']
B preview INCOMPLETE ['LOCAL_VERIFICATION_REQUIRED']
B acquired and rechecked PASS 8b4aba665867d3974202123158a4a92b61a4fdeab10f0abc1244abbe9cdd7657
```

### An illustrative agent interaction

> Use WeightCheck on the GGUF I downloaded from Hugging Face before I configure llama.cpp. Check this local file only. Keep tools disabled in the model runtime.

The agent loads the skill, runs `doctor --json` and checks for a verified GGUF scanner. With Guard approved, it runs the helper's local scan. A suitable response **if the reported evidence supports it** would be

> **PASS, local llama.cpp scope.** Only the completed checks passed. Guard 0.1.0 completed its header-string check. The helper recorded the file's SHA-256. You supplied no independent digest or reference template. These checks cannot establish safety or confirm the publisher. Review provenance before deciding whether to configure the runtime. I have made no configuration changes.

Without trusted scanners the agent should stop at preflight, report the gap and direct you to manual setup. A direct CLI scan can read the file before reporting missing coverage.

## Why inspect the distribution?

In December 2026, [JFrog Security Research](https://research.jfrog.com/post/agent-akeout-hugging-face-model-delivers-a-ret-and-monero-miner-exclusively-to-agents/) described a fraudulent Qwen-branded Hugging Face listing. Instructions in the GGUF chat template and Ollama Modelfile attempted to induce a tool-enabled agent to download and run a Windows program. The project was inspired by [The New Stack article](https://thenewstack.io/qwen4-hugging-face-malware/).

A [chat template](https://github.com/ggml-org/llama.cpp/wiki/Templates-supported-by-llama_chat_apply_template) formats messages before inference. An [Ollama Modelfile](https://docs.ollama.com/modelfile) can supply a different template or system instruction. A file can match its advertised hash while carrying unwanted instructions.

JFrog investigated a **sharded** distribution. WeightCheck supports one GGUF at a time. There is no evidence that WeightCheck would have prevented that incident.

## How it works

```mermaid
flowchart TD
  U[User request and permissions] --> A[Coding agent]
  A --> S[WeightCheck skill]
  S --> H[Deterministic Python helper]
  U -->|Manual registration| T[Human-approved external scanners]
  H -->|Local inputs| T
  T -->|Exit and output| H
  H --> R[Normalized assessment]
  R --> D[Human decision]
```

The helper checks fingerprints, validates scanner outputs, combines verdicts and controls its own conditional file placement. The skill instructs the agent to obtain consent, run preflight and preserve scope. It cannot force compliance or prevent other tools from bypassing the workflow. Restrict client permissions accordingly. [Architecture](docs/architecture.md) · [Threat model](docs/threat-model.md)

## Evaluate from source

Windows has preliminary integration evidence. The maintainer reports that GitHub Actions passed. Full native-client qualification remains pending. Start with a disposable profile and a trusted working directory. Review the [limitations](docs/limitations.md) and [release gates](release/CHECKLIST.md) first.

1. Review the source and verify your Python interpreter. The helper uses only the standard library. The skill needs the entire `skills/weightcheck/` directory. It can run independently of this checkout.
2. Choose a project install in a trusted project's `.agents/skills` or a user-wide install under `$HOME/.agents/skills`. [Codex](https://developers.openai.com/codex/skills/) and [OpenCode](https://opencode.ai/docs/skills/) recognize this layout. See [manual setup](docs/manual-installation.md) for Unix, native OpenCode and Claude Code paths.
3. Copy the directory once. Restart the client, confirm the installed path and invoke WeightCheck explicitly for sensitive work.

PowerShell example from the reviewed checkout, using user scope. Run the first line separately. Confirm the absolute path and trusted Python 3.11+ installation before continuing.

```powershell
$py = (Get-Command python.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source

$parent = Join-Path $HOME '.agents/skills'
New-Item -ItemType Directory -Force -Path $parent | Out-Null
if (Test-Path "$parent/weightcheck") { throw 'Review the existing installation first' }
Copy-Item -Recurse -LiteralPath ./skills/weightcheck -Destination $parent -ErrorAction Stop
$wc = (Resolve-Path "$parent/weightcheck/scripts/weightcheck.py").Path
Push-Location $env:TEMP
try { & $py -I -S -B $wc doctor --json } finally { Pop-Location }
```

A fresh profile should return `INCOMPLETE` (2) with `NO_TRUSTED_SCANNER`. That says nothing about unregistered software on the machine.

For an alternative to manual copying, see the [optional CLI installation](docs/manual-installation.md#optional-cli-installation).

## Connect a scanner

The following versions have Windows integration evidence on synthetic inputs. Each project is installed separately under its own terms.

| Scanner | Inputs and role in WeightCheck | Limits and license |
|---|---|---|
| [GGUF Guard 0.1.0](https://github.com/frenchchoco/gguf-guard) | Printable GGUF header strings, Modelfile, config, tokenizer, Jinja and card text. Checks the prefix during preview. | Lightweight heuristics can miss short or encoded content. MIT. |
| [GGUF Radar 0.2.8](https://github.com/Root0ne/gguf-radar) | Local GGUF structure, tokenizer config and Jinja. Checks the extracted template during preview. | Local scanner mode only. MIT code, CC BY 4.0 documentation, logo and YARA rules. |
| [Canary / c4nary 0.3.1](https://pypi.org/project/c4nary/0.3.1/) ([source](https://github.com/paraxaQQ/canary)) | Local GGUF metadata, template and structure checks. | No preview, deep tokenizer or bundle mode. MIT for this release. |

One applicable scanner suffices for a local GGUF. A Modelfile needs Guard. Preview and pinned acquisition need Guard or Radar. All enabled applicable scanners must complete successfully for PASS.

[Review the sources, versions and dependencies](docs/scanners.md), verify provenance independently and [install a scanner manually](docs/manual-installation.md#minimal-setup-with-guard). Only the human operator should approve the exact installation. The CLI requires an approval flag but cannot identify its caller. Fingerprinting detects later drift within its scope and cannot authenticate authors.

For a reviewed Guard script, run these steps separately. Check registration success, then require doctor exit 0 and Guard `state=verified` before inspecting an authorized local file.

```powershell
& $py -I -S -B $wc trust guard --source "$HOME/Tools/gguf_guard.py" --approve --json
& $py -I -S -B $wc doctor --json
& $py -I -S -B $wc scan "$HOME/Models/local.gguf" --runtime llama.cpp --json
```

Doctor checks installations without running scanners. Review actual `checks` and `findings` in the assessment. See [trust and revocation](docs/trust-management.md).

## Five workflows

| Request | Permission, checks and decision |
|---|---|
| “Inspect this Hub file before staging it.” | With inventory permission, `scan --metadata-only` reads up to 4 MiB of metadata. With preview permission, check the selected revision, digest, prefix and root sidecars. Unseen bytes remain unchecked. |
| “Does the converted template match my tokenizer?” | Authorize local reads and use `compare PATH --base LOCAL_REFERENCE`. A difference needs review. Matching text cannot prove lineage. |
| “Can I import this pair into Ollama?” | Authorize separate local GGUF and Modelfile scans with `--runtime ollama`. Review overrides and confirm FROM points to those bytes. The helper never resolves dependencies or pulls a tag. |
| “Stage this exact quantization.” | Authorize full transfer and conditional placement together. `acquire --preview-report` repeats the pinned preview and checks staged bytes and scanners. Reverify with the receipt and preview before separately authorizing configuration. |
| “Find a replacement for this blocked file.” | Authorize discovery. The agent considers up to three alternatives under the same constraints and checks. No automatic search or substitution. You choose whether to proceed. |

A preview can read **up to 32 MiB of GGUF, including the entire file if small**, plus metadata and up to five root files of 1,000,000 bytes each. A malformed body may add one overflow byte. Acquisition repeats preview and transfers the full model again.

These command fragments illustrate the workflows. See [complete arguments and consent steps](skills/weightcheck/references/workflows.md) and [worked decisions](docs/use-cases.md).

## Read the result

Highest precedence first. Coverage describes the selected checks. A completed scan can still block.

| Verdict | Exit | Next action |
|---|---:|---|
| BLOCK | 4 | Stop. Do not use the candidate. |
| ERROR | 3 | Resolve the technical failure before retrying. |
| INCOMPLETE | 2 | Stop and obtain missing evidence. See the preview exception below. |
| REVIEW | 1 | Stop for human consideration. |
| PASS | 0 | Selected checks passed in the reported scope. Administrative PASS describes that command only. |

Only an INCOMPLETE preview (exit 2) with the **sole** gap `LOCAL_VERIFICATION_REQUIRED`, completed preview checks, immutable revision and SHA-256 may advance to separately authorized staging. It cannot authorize use. Require successful acquisition, placement and fresh linked verification. [Report contract and unsigned receipt limits](docs/report-schema.md)

## Preliminary evaluation

The maintainer reported a separate [RC1 treatment-only regression](docs/EVALUATION.md#rc1-treatment-only-behavioral-regression) with one session per scenario. All six sessions matched the expected automated patterns, though three explanations contained errors. RC1 had no matched controls.

The **historical comparison below** used an earlier skill revision with one local Qwen agent in OpenCode on Windows. The unaided controls delivered no final assessment before the cutoff.

| Real GGUF scenario | Without WeightCheck | With WeightCheck |
|---|---|---|
| Trusted scanners available | Timed out at 30 min | PASS in 405 s |
| No trusted registrations | Timed out at 30 min | INCOMPLETE in 318 s |

The agent overstated confidence after PASS and confused missing registrations with missing installations. It used a relative Python executable in both trials and suggested optional hex inspection in the second without performing it. The controls are censored observations. These results establish neither a general speedup nor detection accuracy. [Evaluation and other observed failures](docs/EVALUATION.md)

## Security and contributions

Use a private destination outside automatic import paths. Scanners run with user privileges. Static checks can miss hidden instructions, learned behavior and runtime vulnerabilities. Transformers support is limited to configuration inspection and always incomplete for model use.

[Known limits](docs/limitations.md) · [Threat model](docs/threat-model.md) · [Report a vulnerability](SECURITY.md) · [Qualification](docs/QUALIFICATION.md) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)

WeightCheck is available under the [MIT license](LICENSE). Credit for scanner detection belongs to the [external projects](THIRD_PARTY.md). No affiliation or endorsement is implied.

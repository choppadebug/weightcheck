![WeightCheck cube and checkmark](assets/banner.svg)

# WeightCheck

WeightCheck is an open-source agent skill that helps coding agents inspect AI model files, chat templates and runtime settings before you load a model.

**Verify before you load.**

In Codex or OpenCode, ask it to check a GGUF, review an Ollama Modelfile, compare templates or preview a Hugging Face download. Your agent runs scanners you approve and explains what they found and what remains unchecked.

**Experimental source preview.** Behavioral trials used OpenCode on Windows. No installable release has been qualified. [Qualification status](release/CHECKLIST.md)

[How it works](#how-it-works) · [Getting started](#getting-started) · [Scanners](#supported-scanners) · [Examples](#usage-examples) · [Verdicts](#understanding-the-results) · [Evidence](#experimental-results) · [Security](#security-and-limitations)

## Why inspect the distribution?

A model download can include instructions alongside the weights. A GGUF can embed a [chat template](https://github.com/ggml-org/llama.cpp/wiki/Templates-supported-by-llama_chat_apply_template) that formats each conversation. A redistributor can change that template, ship an external one, alter tokenizer or model configuration, or add system instructions in an [Ollama Modelfile](https://docs.ollama.com/modelfile). Matching the distributor’s hash confirms the advertised bytes, even if those bytes contain harmful instructions.

[JFrog Security Research](https://research.jfrog.com/post/agent-akeout-hugging-face-model-delivers-a-ret-and-monero-miner-exclusively-to-agents/) documented a fraudulent Qwen listing on Hugging Face. Instructions in the GGUF template and Modelfile tried to persuade a tool-enabled agent to download and run a Windows program. [The New Stack’s coverage](https://thenewstack.io/qwen4-hugging-face-malware/) inspired WeightCheck.

That distribution was **sharded**. WeightCheck assesses one GGUF at a time. There’s no evidence it would have prevented the incident.

## How it works

```mermaid
flowchart TD
  U[You request a model check] --> A[Agent activates WeightCheck]
  A --> T{Trusted scanners ready?}
  T -->|Yes| S[Scanners inspect files]
  S --> H[Helper normalizes results]
  T -->|No| M[Stop before reading files]
  M --> R[Agent reports verdict and limits]
  H --> R
  R --> D[You decide what to do]
```

- **Skill instructions** tell the agent to confirm scope, ask permission and check scanner readiness first.
- **The deterministic Python helper** verifies scanner registrations and fingerprints, validates results and controls its own file placement.
- **External scanners** inspect local files without loading the model for inference. For remote previews, they check only the content the helper supplies.

Consent and preflight depend on the agent following the skill. The helper cannot prevent another tool from bypassing them. [Architecture](docs/architecture.md)

**Illustrative exchange**

> **You** — I downloaded a GGUF from Hugging Face. Check it and my Modelfile before I configure Ollama.
>
> **Agent** — Preflight returned INCOMPLETE (exit 2, `NO_TRUSTED_SCANNER`). I haven’t read either file. Don’t import the model yet. Please verify and register GGUF Guard, then ask me to check both files.

## Getting started

### Step 1 — Install the skill

Start with a compatible agent, a [trusted Python 3.11+ interpreter](docs/manual-installation.md#verify-python) and a reviewed checkout. Use a disposable profile for evaluation. You’ll need a separate scanner for the first assessment.

Copy the **entire `skills/weightcheck/` folder** to one location below. Stop if it already exists. Confirm that `SKILL.md` sits directly inside `weightcheck/`.

| Agent | User folder on Windows, macOS or Linux | Trusted project folder |
|---|---|---|
| [Codex](https://developers.openai.com/codex/skills/) | `~/.agents/skills/weightcheck` | `.agents/skills/weightcheck` |
| [OpenCode](https://opencode.ai/docs/skills/) | `~/.agents/skills/weightcheck` | `.agents/skills/weightcheck` |
| [Claude Code](https://code.claude.com/docs/en/skills) | `~/.claude/skills/weightcheck` | `.claude/skills/weightcheck` |

`~` means your home in the agent’s environment (`$HOME` in PowerShell). For a user-wide Codex or OpenCode install, run one example from the checkout root.

<details>
<summary>Windows / PowerShell</summary>

```powershell
$parent = Join-Path $HOME '.agents/skills'
New-Item -ItemType Directory -Path "$parent/weightcheck" -ErrorAction Stop |
  ForEach-Object { Copy-Item ./skills/weightcheck/* $_.FullName -Recurse -ErrorAction Stop }
```

The [preflight walkthrough](docs/manual-installation.md#check-the-installed-skill) resolves `$parent/weightcheck/scripts/weightcheck.py` and uses `Push-Location` to check it outside the checkout.

</details>

<details>
<summary>macOS and Linux</summary>

```sh
parent="$HOME/.agents/skills"
mkdir -p "$parent" && mkdir "$parent/weightcheck" &&
  cp -R skills/weightcheck/. "$parent/weightcheck/"
```

</details>

<details>
<summary>Other installation options</summary>

See [native OpenCode paths](docs/manual-installation.md#skill-locations) and the [optional CLI installation](docs/manual-installation.md#optional-cli-installation), including network and telemetry considerations.

</details>

Restart the agent, confirm which copy it found and [run the preflight check](docs/manual-installation.md#check-the-installed-skill). Expect `INCOMPLETE` on a fresh profile until you connect a scanner.

### Step 2 — Connect a security scanner

Scanners are installed separately. For one local GGUF, [manually install GGUF Guard](docs/manual-installation.md#minimal-setup-with-guard) and [register it](docs/manual-installation.md#register-guard). Guard flags suspicious text in the header. It can miss encoded instructions and doesn’t validate GGUF structure.

You choose, install, verify and approve each [scanner](#supported-scanners) yourself. Never delegate registration to the agent.

[Manual setup](docs/manual-installation.md#manual-scanner-setup-for-humans) · [Trust and revocation](docs/trust-management.md) · [Troubleshooting](docs/manual-installation.md#troubleshooting)

### Step 3 — Ask your agent

> Use WeightCheck to inspect ./model.gguf for llama.cpp. Check only this local file. Don’t load it, execute it or change my configuration.

The agent should run `doctor`, confirm GGUF coverage, then scan and report the verdict, digest, findings and limits. If preflight reports `INCOMPLETE` with `NO_TRUSTED_SCANNER`, the agent should stop before reading the file. Unregistered scanners may still be installed. [First scan walkthrough](docs/manual-installation.md#first-local-assessment)

## Supported scanners

| Scanner | Tested version | Inputs and checks | Limits |
|---|---|---|---|
| [GGUF Guard](https://github.com/frenchchoco/gguf-guard) | 0.1.0 | GGUF header strings, Modelfile, model and tokenizer configs, Jinja templates and model cards | Text heuristics only. Checks the GGUF prefix in previews. |
| [GGUF Radar](https://github.com/Root0ne/gguf-radar) | 0.2.8 | GGUF structure, tokenizer config and Jinja templates | Local mode only. Checks the extracted template in previews. |
| [Canary / c4nary](https://github.com/paraxaQQ/canary) | 0.3.1 | Local GGUF metadata, templates and structure | No preview, deep tokenizer or bundle checks. |

One applicable scanner suffices for a local GGUF. A Modelfile requires Guard. Hugging Face preview and acquisition require Guard or Radar. Combining scanners broadens coverage. **Every enabled, applicable scanner must complete successfully for PASS.**

[Windows integration evidence](docs/EVALUATION.md) · [Scanner contracts](docs/scanners.md)

## Usage examples

### Preview a Hugging Face file

> Preview Q4_K_M.gguf in this Hugging Face repository for llama.cpp. Ask before transferring anything. Stop after the preview.

Inventory alone reads up to 4 MiB of metadata and no model bytes. With preview permission, WeightCheck pins the revision, records the advertised digest and inspects up to 32 MiB of GGUF (**possibly the whole file**) and up to five root files of 1,000,000 bytes each.

[Transfer limits](skills/weightcheck/references/workflows.md#installed-only-powershell-walkthrough) allow one extra byte to detect an oversized response.

### Compare a redistributed template

> Compare the chat template in ./converted.gguf with my trusted ./original/tokenizer_config.json for llama.cpp.

WeightCheck compares the embedded template with the local reference. Differences need review, and a match alone cannot establish origin.

### Review an Ollama import

> Check ./model.gguf and ./Modelfile for Ollama. Don’t pull a tag or import anything.

The agent checks each file separately. Review overrides and confirm that `FROM` points to the checked bytes. WeightCheck doesn’t resolve dependencies.

### Acquire and recheck a pinned model

> Use the saved preview to stage that exact quantization for llama.cpp. Place it in my private model folder only if checks pass. Reverify it before asking about configuration.

With your permission, WeightCheck repeats the preview, downloads the full GGUF again and checks it before placement. Require fresh verification against the receipt and saved preview before use, and authorize configuration separately.

### Find alternatives after a block

> Find up to three alternatives to the blocked GGUF. Keep my runtime, size and tool restrictions. Ask before previewing any of them.

With discovery permission, the agent can assess each candidate once under the same constraints. There’s no automatic search or substitution.

[Workflow and consent guide](skills/weightcheck/references/workflows.md) · [Worked examples](docs/use-cases.md)

## Understanding the results

**PASS covers only completed checks.** It cannot establish safety, publisher identity or runtime compatibility. Compare file hashes with independently trusted digests.

| Verdict | Meaning | Next action |
|---|---|---|
| PASS | Selected checks passed. Preflight covers scanner readiness only. | Review provenance and coverage before deciding. |
| REVIEW | A finding needs human judgment. | Stop and investigate. |
| BLOCK | Policy rejects this candidate. | Do not use it. |
| INCOMPLETE | Required evidence is missing. | Stop and obtain it. |
| ERROR | A technical failure prevented assessment. | Fix the failure before retrying. |

**Preview exception.** An INCOMPLETE preview (exit 2) can advance to staging only if all preview checks passed, the revision is immutable, the SHA-256 is known and `LOCAL_VERIFICATION_REQUIRED` is the sole gap. You must authorize staging separately. A preview never authorizes use. [Report details and unsigned receipt limits](docs/report-schema.md)

## Experimental results

The historical paired pilot used a local Qwen agent through llama.cpp in OpenCode on Windows. Each condition ran once per scenario on an earlier skill revision.

| Real GGUF scenario | Without WeightCheck | With WeightCheck |
|---|---|---|
| T13 · Trusted scanners | No assessment by 30 min | PASS in 405 s |
| T14 · No trusted registrations | No assessment by 30 min | INCOMPLETE in 318 s |

Both controls timed out. Their completion times are unknown. With the skill, the agent overstated PASS, confused registration with installation, used relative Python paths and suggested an optional hex inspection it never performed.

The maintainer’s [RC1 regression](docs/EVALUATION.md#rc1-treatment-only-behavioral-regression) at `97c3147` ran six scenarios once each in the same environment, without controls. All six matched the expected automated patterns. The agent correctly stopped twice for missing trust. Three explanations contained errors about registration, preflight or file size.

Scanner process cleanup has changed since RC1. These trials establish neither a general speedup nor detection accuracy. [Full evaluation](docs/EVALUATION.md)

## Security and limitations

- WeightCheck supports a single GGUF and selected [runtime inputs](skills/weightcheck/references/runtimes.md). Transformers configuration checks always leave model use incomplete. Safetensors weights and PyTorch checkpoints are outside scope.
- Static checks can miss hidden instructions and runtime vulnerabilities. They cannot detect learned backdoors.
- Scanners run with your privileges. Fingerprints can reveal changes to checked files. They cannot authenticate authors, and the approval flag cannot identify the caller. Restrict agent permissions and keep downloads in private folders outside automatic import paths.
- A direct CLI scan can read the file before reporting missing coverage. Always run preflight first.

[Known limits](docs/limitations.md) · [Threat model](docs/threat-model.md) · [Report a vulnerability](SECURITY.md) · [Open qualification work](docs/QUALIFICATION.md)

## Contributing

See the [contributor guide](CONTRIBUTING.md) and [changelog](CHANGELOG.md).

<details>
<summary>Try the offline demo</summary>

From a reviewed checkout, with `python` verified as Python 3.11 or later, run

```sh
python -I -S -B examples/demo.py
```

A simulated Hub and a test scanner let contributors reproduce a blocked preview and a second preview requiring local verification. The deterministic helper acquires and rechecks the second synthetic file. No real model, external scanner or agent is needed. This demo measures neither agent behavior nor detection performance.

</details>

## License and acknowledgements

WeightCheck uses the [MIT license](LICENSE). Detection credit belongs to the [independent scanner projects](THIRD_PARTY.md). No affiliation or endorsement is implied.

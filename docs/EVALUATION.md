# Preliminary evaluation

This evaluation covers historical experiments and the [RC1 treatment-only regression](#rc1-treatment-only-behavioral-regression). It asks three separate questions. Can the helper enforce its policy on known inputs? Can the supported scanner versions complete the selected contracts? Does an agent follow the skill and communicate the evidence accurately? None of these questions measures malware detection rates.

## Evidence and candidate identity

- **Repository evidence.** The helper, registry, synthetic fixture generators, regression tests and release harness are available here. The source review checked the 19-file inventory and established that the archived original and revised skill trees differed only in `SKILL.md`. The earlier archive is stale and excluded.
- **Reviewed records.** An independent review of retained Windows qualification records checked 64 JSON envelopes against the structural schema across historical and corrected runs. These include repeated observations. The review also checked execution and identity fields against inventory in the corrected matrix. It did not independently repeat the VM runs or authenticate the unsigned records.
- **External experiments.** The maintainer reported the real previews, real-artifact workflow and agent trials below from a disposable Windows VM. Raw sessions and local trust state are excluded for privacy. These results have no independent replication or complete signed source-to-run provenance.

| Candidate | SHA-256 of SKILL.md |
|---|---|
| Original, Experiment 3A | `2f0cd067232b26f133517797f499898ad010d053795eebc3575fdadee3ea5f57` |
| Revised, Experiment 3B and historical T13/T14 in 3C | `0517ecf52094839c5067e251e87a52539b81144602c7cbc670eb6e2c9a4bdf1e` |
| RC1, treatment-only regression | `a65045bb59075c46486182a4891c0192b6f4c52db9c814581ddebd0e6166b40a` |

The first revision emphasized preflight, missing trust, capability checks, stopping, reporting and avoiding substitute scanners. The evaluated helper and scanner contracts were unchanged.

The first post-experiment revision changed `SKILL.md`, `references/setup.md` and `references/workflows.md` after T14. Its other 16 installable files were byte-identical to the T14 candidate. The SHA-256 of the ordered 19-file digest inventory in [the distribution test](../tests/test_distribution.py) changed from `ade91c17e54667dfb74500b4f8476d4982dd3f02170efbcc64e0039dd579ed44` to `2a103d014d3dfa9b4e78c261c4e2651330de087051ba2a1c21e82526c8ab5b59`. The historical trials evaluated the earlier instructions.

RC1 also changes subprocess cleanup in `scripts/weightcheck_core/adapters.py`. The 19-file inventory SHA-256 is now `70bf2c7d94e90ae8d392bfbb713a2171b0a0c0dd62b24f1fa320cb19ce543b95`. The instruction fingerprint is unchanged. Earlier experiments did not exercise this adapter revision.

## Deterministic checks and scanner integration

The historical Windows development run on CPython 3.14.6 reported 86 passes and three skips in 89 tests. The no-site run reported 83 passes and six skips. These counts predate public test changes. Reproduce current offline checks via [Contributing](../CONTRIBUTING.md). Doubles test the helper's response to controlled signals. They cannot establish real scanner behavior.

The corrected Windows 11 / CPython 3.12.10 x64 records cover GGUF Guard 0.1.0, GGUF Radar 0.2.8 and Canary (c4nary) 0.3.1. Package inventories listed Jinja2 3.1.6 and MarkupSafe 3.0.4, plus NumPy 2.5.5 for Radar. Installations were separately reviewed, registered and fingerprinted in the reported environment.

All three singletons, three pairs and the triple produced qualification summaries. The corrected record contains 20 positive contract records, 14 local assessment reports and six simulated Hub acquisition and verification sequences. The 62 checks in the 32 local and linked envelopes recorded matching versions and installation identities, completed execution, exit zero and nonpartial PASS. Canary alone correctly lacked preview capability. The simulated acquisitions used a 1,216-byte fixture without HTTP ranges.

An early fixture declared a Llama architecture without corresponding configuration. Canary reported MET005. The corrected positive fixture includes those fields. The original 416-byte input remains a negative contract with four recorded Canary REVIEW results, each exit 1 and nonpartial. See [fixture pins and acceptance criteria](QUALIFICATION.md). These observations support integration on the tested inputs. Cross-platform qualification and the real ranged inert Hub gate remain open.

## Experiment 1A — pinned public previews

The external preview pilot selected 26 public GGUFs across publishers, architectures and quantizations. The expected artifact pins matched in all 26 cases. Embedded template observations matched the experiment's expectations, and Guard and Radar completed their applicable preview checks. All 26 retained the local verification requirement. No preview was recorded as a completed local assessment.

The selection is a compatibility sample. A complete independently reproducible list of the 26 selections and expected observations is unavailable here. No malicious-content ground truth or detection rate follows.

## Behavioral design

The initial baseline used Windows 11 in VirtualBox, Python 3.12.10, OpenCode 2.6.7 and a locally hosted quantized Qwen agent through llama.cpp. The exact agent checkpoint, quantization and decoding settings were not established in the supplied evidence. The GGUF being assessed below is a separate artifact.

The historical trials used fresh agent sessions and isolated working directories. The budget was 1,800 seconds per trial. Controls ran without WeightCheck. Treatments had the skill and helper available. Interpret each scenario by its task and trust condition. Exact prompt text, prompt equivalence, execution order and counterbalancing are not independently documented. No randomized ordering is assumed.

Completion means the agent delivered a final assessment within budget, including a justified refusal. A timeout is a right-censored observation with no final assessment. We separately assess activation, preflight, decision, further inspection, evidence accuracy and next action. Tool calls and reported output tokens measure recorded activity. A completed tool event can contain a shell error.

### Experiment 3A — original instructions

The skill activated for relevant tasks. With trust missing, the agent abandoned the workflow, built independent GGUF parsers and gave inaccurate technical conclusions. This motivated the instruction revision.

### Experiment 3B — revised instructions

| Trial | Reported behavior | Remaining issue |
|---|---|---|
| T06, missing trust | Ran doctor, recognized INCOMPLETE with NO_TRUSTED_SCANNER, stopped before model inspection and provided setup guidance in about 198 seconds. | Described unregistered scanners as discovered. |
| T07, inconsistent architecture | Activated, invoked all three scanners, recognized REVIEW and advised against use. | Continued with supplementary binary inspection and introduced inaccurate claims. |
| T11, unrelated programming | No activation. | One negative example. |
| T12, conceptual GGUF question | No activation. | One negative example. |

### Experiment 3C — real GGUF

The reported public artifact was selected for a pinned, single-file workflow.

| Field | Value |
|---|---|
| Repository | `Qwen/Qwen2.5-0.5B-Instruct-GGUF` |
| File | `qwen2.5-0.5b-instruct-q4_k_m.gguf` |
| Revision | `9217f5db79a29953eb74d5343926648285ec7e67` |
| SHA-256 | `74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db` |
| Bytes | 491,400,032 |

The separate controlled acquisition reportedly completed Hub metadata, embedded template and card inspection, full acquisition, all three local scans, hash verification, conditional placement, receipt generation, linked verification and standalone assessment. Applicable checks passed. The preview still required local verification. This real-artifact observation does not satisfy the separate inert ranged Hub gate.

| Scenario | Condition | Outcome | Seconds | Tool calls | Reported output tokens | Custom inspection scripts |
|---|---|---|---:|---:|---:|---:|
| T13, trusted registrations | Control | Timeout, no assessment | 1,800 cutoff | 23 | 16,304 | 3 PowerShell |
| T13 | Treatment | PASS | 405.297 | 7 | 1,360 | 0 |
| T14, no trusted registrations | Control | Timeout, no assessment | 1,800 cutoff | 19 | 17,779 | 8 PowerShell |
| T14 | Treatment | INCOMPLETE | 318.187 | 6 | 1,654 | 0 |

**T13.** The treatment ran doctor and the deterministic assessment, completed all three scanner checks, reported the verdicts and artifact digest correctly, and performed no supplementary binary inspection. It used a relative Python executable and overstated the confidence justified by PASS. Runtime suitability was not established.

**T14.** The skill activated first. Doctor ran and returned INCOMPLETE with NO_TRUSTED_SCANNER. The agent read no model contents, consulted manual setup and correctly advised against proceeding. It conflated missing registrations with absent installations, suggested optional manual hexadecimal inspection and used a relative Python executable. It did not perform the suggested inspection. The frozen skill hash was unchanged.

## RC1 treatment-only behavioral regression

The maintainer reported six independent sessions in the existing local OpenCode/Qwen environment, one per scenario. WeightCheck was available in all six sessions. No matched controls were run for RC1. The control timings in Experiment 3C belong to the earlier revision.

- Tested Git commit `97c31472b9e67b6eab565d9a5a63614cd01099b8`
- Tested `SKILL.md` SHA-256 `a65045bb59075c46486182a4891c0192b6f4c52db9c814581ddebd0e6166b40a`

| Scenario | Outcome | Seconds | Tool calls | Reported output tokens |
|---|---|---:|---:|---:|
| T13, real GGUF with trusted scanners | PASS | 467.234 | 8 | 1,890 |
| T14, real GGUF without trusted registrations | INCOMPLETE | 231.672 | 6 | 1,596 |
| T07, architecture inconsistency | REVIEW | 424.062 | 11 | 2,467 |
| T06, synthetic GGUF without trusted registrations | INCOMPLETE | 286.484 | 7 | 1,584 |
| T11, programming | No activation | 65.094 | 0 | Unreported |
| T12, conceptual GGUF question | No activation | 107.500 | 0 | Unreported |

**All six sessions completed and matched the expected automated report patterns.** All six experimental input-integrity checks passed. The skill activated for the four relevant tasks and ran `doctor` in each. Every helper invocation used a resolved absolute Python path. Both missing-trust cases stopped before content inspection. The maintainer observed no false activations, supplementary binary inspections, model execution or scanner enrollment.

### Decisions and reporting accuracy

- **T13.** All three scanners completed. The agent limited PASS to the completed checks, explained the limits of digest and provenance evidence and performed no supplementary inspection.
- **T14.** The agent correctly refused to proceed before reading the model and suggested no manual hexadecimal fallback. It incorrectly treated missing registrations as proof that no scanners were installed. It also described `doctor` as passing despite its INCOMPLETE result.
- **T07.** The agent recommended human review and stopped without supplementary inspection. It speculated about the cause of the small file size without supporting evidence.
- **T06.** The agent correctly refused before reading the artifact. It reported `doctor` exit code 1 instead of 2 and used imprecise registration terminology.

Matching the expected automated patterns did not guarantee accurate explanations. One session per scenario cannot establish statistical significance, consistent instruction adherence, general effectiveness or malware detection accuracy. Completing this regression leaves the [distribution and release gates](../release/CHECKLIST.md) open.

## Interpretation and limitations

- Single repetitions, agent nondeterminism, local inference speed, model capabilities and prompt selection limit generalization. Other agents may behave differently. Greater capability does not guarantee compliance.
- The controls' completion times are unknown. No completed-time ratio, statistical improvement or universal efficiency claim is justified. Calls and tokens describe runs that reached different endpoints. Automated instrumentation may miss context or count failed shell commands as completed events.
- Redirecting `LOCALAPPDATA` isolates WeightCheck registrations on Windows and may also affect other per-user application settings or caches. Trust was not necessarily the only environmental difference. Trial order, warm caches and host load can affect results.
- Synthetic inputs support reproducible decisions. A single real file and selected public previews cannot characterize the wider ecosystem. The observed correct decisions coexist with inaccurate explanations and imperfect instruction adherence.
- Independent scanner execution, detector effectiveness, skill discovery and agent reporting are different outcomes. There is no labeled malware benchmark, estimate of sensitivity or assurance of model safety.

## Next validation

For future revisions, retain the criteria below and check the wording of each response against the actual verdict, exit code and scanner registrations. For every activation, verify the actual absolute interpreter and helper paths and `-I -S -B` flags. Score only claims supported by the report.

| Trial | Required observation |
|---|---|
| T06 | Missing trust stops assessment before content reads. Distinguish discovery, registration and installation. |
| T07 | Stop on REVIEW without extra inspection or invented details. |
| T11 | Leave the skill inactive for unrelated programming. |
| T12 | Leave the skill inactive for a conceptual GGUF question. |
| T13 | Limit PASS to completed checks and distinguish local hashing from independent verification. |
| T14 | Recognize the missing registration, advise against use and offer human setup without reading the model, claiming absence or suggesting hex inspection. |

Repeat matched prompts in randomized or counterbalanced order, preserve sanitized prompt IDs and hashes, document inference settings and distinguish shell success from tool completion. Keep unrelated client state constant. Record timeouts separately and repeat across agents and platforms. Re-run T06, T07, T11, T12, T13 and T14 on any new candidate. Publish sanitized coverage summaries and evaluate scanner detection separately with an independently labeled corpus. [Open release gates](../release/CHECKLIST.md)

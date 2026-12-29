# Architecture

The installed skill directory contains the [agent workflow](../skills/weightcheck/SKILL.md), registry, policy, report schema and [one Python implementation](../skills/weightcheck/scripts/weightcheck_core). The skill routes user intent and handles alternatives. It cannot grant permissions or monitor runtime activity.

| Module | Responsibility |
|---|---|
| cli, common | Parse explicit commands, validate identifiers, finalize results and translate failures into controlled codes |
| validation | Check selected runtime, input pins, approved identities, process evidence, policy and cross-command continuity |
| trust | Enumerate PATH hints without execution, register and rehash approved installations |
| adapters | Fixed argument arrays, subprocess limits, strict result normalization |
| metadata, assessment | Read bounded GGUF and text inputs, compare inert strings, select direct and repository checks |
| hub, acquisition | Resolve a public Hub file, enforce pins, stage and check bytes, publish a receipt and file |

## Acquisition invariant

A command carrying an exact revision and SHA-256 repeats the preview against that revision. WeightCheck never accepts an external PASS report as permission. A matching LFS SHA-256 and exact size are required. The revision is an immutable repository identifier recorded by the [Hub API](https://huggingface.co/docs/huggingface_hub/en/package_reference/hf_api), not a cryptographic signature by the author.

Only matching full bytes move forward. The staged file is hashed before and after the applicable checks. Its prefix must match the preview. The approval records must not change during the command. The receipt is placed first and the file second, using no-replace operations on the same filesystem. On a normal file publication failure the helper tries to remove its own receipt. A crash can leave debris or an orphan receipt. Treat the pair as usable only after a successful exit and fresh verification.

## Extending

A new runtime needs an explicit target list in [policies.json](../skills/weightcheck/references/policies.json), exposure analysis in assessment, schema update, negative coverage tests and agent guidance. Add scanner code only after checking the actual version, CLI, result schema, skipped checks and licensing. A registry edit alone cannot add an executable adapter.

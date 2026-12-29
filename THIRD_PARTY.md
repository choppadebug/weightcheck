# Research and third-party software

Ofri Ouzan's [JFrog Security Research investigation](https://research.jfrog.com/post/agent-akeout-hugging-face-model-delivers-a-ret-and-monero-miner-exclusively-to-agents/) motivated this work. [The New Stack article](https://thenewstack.io/qwen4-hugging-face-malware/) was the initial reference. The incident account relies on the primary research.

The [WeightCheck MIT license](LICENSE) covers WeightCheck's own work. The projects below supply the external detection logic. No scanner implementation, wheel, dependency environment, logo or rule set is bundled. Review the licenses of the exact releases and dependencies you select.

| Integration | Attribution and terms |
|---|---|
| GGUF Guard 0.1.0 | [frenchchoco/gguf-guard](https://github.com/frenchchoco/gguf-guard), MIT. Confirm the [pinned license](https://github.com/frenchchoco/gguf-guard/blob/168f10bf03637c70d4b0ad3dc864774cf40c73b2/LICENSE) when reviewing the script. |
| GGUF Radar 0.2.8 | [Root0ne/gguf-radar](https://github.com/Root0ne/gguf-radar/blob/d2d693c45bf75d67695f13f76d04e2684a5b22f8/README.md), MIT code. The logo, documentation and YARA rules carry [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). |
| Canary 0.3.1 | [paraxaQQ/canary](https://github.com/paraxaQQ/canary), MIT per [c4nary 0.3.1 release metadata](https://pypi.org/project/c4nary/0.3.1/). Check other revisions separately. |

[ModelAudit](https://github.com/promptfoo/modelaudit) informed the integration research. WeightCheck has no ModelAudit adapter. The [Agent Skills specification](https://agentskills.io/specification), [Vercel skills CLI](https://github.com/vercel-labs/skills) and [Hugging Face Skills](https://github.com/huggingface/skills) informed the packaging and installation guidance.

Names identify their respective projects. No endorsement by or affiliation with JFrog, Qwen, Hugging Face, OpenAI, OpenCode, scanner developers or other third parties is implied.

# Scope for policy 2.0

| Intended use | Required input | Boundary |
|---|---|---|
| llama.cpp or LM Studio | Single GGUF with embedded string template | Check runtime actually uses it. No external overrides assessed. |
| Ollama local GGUF | Same GGUF | A separate Modelfile needs Guard and its own scan. Confirm FROM identifies exactly those bytes. Never auto-pull a tag. |
| Ollama Modelfile | Local Modelfile with FROM | Configuration-only result. SYSTEM, MESSAGE, TEMPLATE and ADAPTER need review. No dependency resolution. |
| Transformers | config.json, tokenizer_config.json, chat_template.jinja | Always incomplete for model use. Code and weights outside coverage. |
| Unknown or unsupported | Clarify runtime | No automatic use. |

All enabled applicable scanners must complete. Guard alone is a minimal heuristic check. Radar adds structural inspection. Canary alone cannot preview. Repository hygiene is reported separately and can still halt acquisition. A trusted override may reduce exposure to an embedded template, but never clears a finding. Reassess any change in scope.

# Threat model

The user wants to inspect a model before a local runtime can consume it. A publisher may control every candidate byte, repository name, relative filename, metadata field, model card, script, template and claimed upstream. Network services can fail, disagree, redirect or truncate responses. Scanner output can quote attacker-controlled text. An unrelated local installation may shadow an expected executable.

| Concern | Control | Residual risk |
|---|---|---|
| Hidden instructions | Static scanner adapters, inert comparisons, no template rendering | Semantic threats, encodings and novel techniques may escape detection |
| Prompt injection through findings | Fixed field names, codes and enumerations. No scanner prose, paths to local inputs, raw templates or exceptions | Remote identifiers are bounded data and still untrusted |
| Scanner substitution | Reviewed script or package bytes, manual approval, per-package policy binding, isolated imports, installation fingerprints and private working directories | Compromised review inputs or initial dependencies, malicious native libraries, interpreter support files or same-user races |
| Changed download | Pin ID, path, commit, size, digest and prefix. Rescan staged bytes | A publisher can intentionally distribute matching harmful bytes |
| Unsafe placement | Reject unsafe names, symlinks, junctions and occupied targets | Requires user-controlled stable parent directories and local filesystems |
| Partial coverage | Non-PASS on missing required checks. Keep omissions separate from risk | Selected policy can be narrower than actual runtime behavior |

Trust the installed skill, base Python and OS, their environment and TLS roots, configuration and destination directories, and the scanners the user explicitly approves. Do not run with elevated privileges. Use a separate account or independently managed isolation for risky inputs. A trusted scanner can read files, consume resources, spawn subprocesses or use the network. WeightCheck is not a sandbox.

No defense is claimed against privileged or concurrent local attackers, maliciously configured clients, compromised agents, model behavior after loading, or direct bypass. Never grant tools solely on the strength of a receipt. Review [limitations](limitations.md) and [report privately](../SECURITY.md).

## Authority and preflight

The agent instructions require doctor and a capability check before assessment. Direct local CLI calls can read and hash inputs before reporting missing scanners. Remote assessment can request metadata before refusing unavailable capabilities. The caller must enforce consent and scope. The helper cannot identify a human caller of the approval command. Restrict permission to modify scanner installations, approve trust or change runtime configuration independently of the agent's instructions.

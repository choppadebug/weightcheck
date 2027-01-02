# Release checklist

**Verify before you load.** This is an experimental engineering preview of the source. The proposed `v0.1.0-alpha.1` distribution remains on hold. No stable release is qualified. Source review, permission to publish, and approval to distribute an installable release are separate decisions. Keep every gate below until evidence for the exact release tree has been reviewed.

## Source and packaging

| Gate | Status | Evidence required or scope completed |
|---|---|---|
| Remediation and regression coverage | Completed and independently verified | Source review confirmed controls for transfer scope, execution evidence, refusal, comparisons and receipt continuity. Repeat offline tests and examine actual receipts for the final tree. |
| Historical skill and local Windows package consistency | Independently verified for the earlier candidate | The 19-file pre-revision package matched its source across two builds and extraction. Fresh doctor refused missing trust. The obsolete historical ZIP is excluded. See [candidate identities](../docs/EVALUATION.md#evidence-and-candidate-identity) for the three subsequent instruction changes. Recheck the exact final package. |
| Source and dependency review | Pending | Check the [integrity manifest](../docs/scanner-integrity.md), runtime policy pins, legacy refusal, explicit reapproval and altered-copy tests. Recheck exact upstream revisions, release licenses, reviewed dependency hashes, parser contracts, policy and package contents after every candidate change. |
| Final archive | Pending | Build twice from the exact clean commit, check extraction and installed behavior, compare across platforms and verify manifest, hashes and absence of secrets, caches and weights. Record a fresh SHA-256 and consider signing with a separately controlled key. |
| Candidate identity | Requires maintainer action | Retain commit, archive and per-file hashes, actual command exits, environment and approvals. Internal software 0.1.0 and model policy 2.0 and report schema 2.1 remain separate from the proposed tag. |

## Qualification

Follow the [manual gates](../docs/QUALIFICATION.md) and review the [pilot evidence](../docs/EVALUATION.md). No skipped or partial release qualification counts.

| Gate | Status | Remaining acceptance criteria |
|---|---|---|
| Windows scanner integration | Externally reported, including Windows installation and registration of all three supported versions | Preserve manual verification and approval of Guard, Radar and Canary. Repeat all seven combinations on the release candidate with dependency versions, fingerprints, real process exits, negative contract, controlled placement and normalized evidence. |
| Client installer | Pending — [Windows interactive installation reported](../docs/QUALIFICATION.md#installation-evidence) | Use the pinned CLI on supported Node with telemetry choices made first. Test listing and copy in fresh project and global profiles for each target, comparing installed paths and bytes. |
| Platform matrix | Maintainer reports passing GitHub Actions | The CI result has not been independently verified. Retain links to passing exact-commit Windows, Ubuntu and macOS results across Python 3.11–3.14. Confirm POSIX publication, link restrictions, cleanup, native dependencies and platform-specific scanner outcomes. Resolve every skipped platform capability. |
| Native Codex and OpenCode | Requires further behavioral validation | Capture restarted sessions showing discovery, absolute interpreter and helper from another directory, missing-trust refusal, approved assessment and drift refusal. Record versions and approvals. Layout tests alone are insufficient. |
| Behavioral revision | [RC1 treatment-only regression](../docs/EVALUATION.md#rc1-treatment-only-behavioral-regression) completed, maintainer-reported | All six sessions matched expected automated patterns. Review the remaining errors in scanner state, doctor status and exit code, and unsupported speculation. Repeat T06, T07, T11, T12, T13 and T14 on each revision. Verify terminal decisions, precise inventory language, scoped confidence, no fallback inspection suggestions and accurate tool arguments. |
| Public inert Hub fixture | Requires maintainer action | Obtain explicit authority for the pinned large fixture. Capture actual ranged responses, digest, final reassessment and matching receipt. Retain controlled changed-pin, disk-space and interruption tests alongside the run. No live result is claimed. |

## Hosting and publication

| Gate | Status | Action |
|---|---|---|
| Repository | Requires maintainer action | Confirm ownership and publication authorization for the [public repository](https://github.com/choppadebug/weightcheck). Review public filenames and author metadata. |
| Private disclosure | Requires maintainer action | Enable private vulnerability reporting once available. Check the private route from a non-maintainer account without submitting a report. Retain dated evidence and update [SECURITY.md](../SECURITY.md). |
| Presentation | Pending | Confirm rendered links, diagrams, badges if used, branding, final examples and announcement copy. Verify the URL before using it. Named-client recordings remain pending. Recheck the [directory listing](https://www.skills.sh/choppadebug/weightcheck/weightcheck) against the final candidate. Label the [demo](../examples/demo.py) as synthetic. |
| Release approval | Requires maintainer action | Obtain independent reassessment of the exact final candidate and explicit authorization before tagging, uploading, announcing or distributing. No automatic release. |
| Post-publication | Pending | Remote installation was reported on Windows and the skills.sh listing was reachable. Reverify remote installation, installed bytes and directory visibility separately for the exact release candidate. |

Suggested repository description — Experimental Agent Skill for inspecting a GGUF and verifying pinned downloads with user-approved scanners. Suggested topics include `agent-skills`, `gguf`, `llm-security`, `python`, `huggingface` and `supply-chain-security`.

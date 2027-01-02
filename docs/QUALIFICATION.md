# Qualification procedure

This is a manual maintainer procedure. The [offline suite](../CONTRIBUTING.md) requires no real scanner or Hub access. Live work needs separate human approval. A successful development run cannot authorize distribution.

## Installation evidence

The maintainer reports a successful public repository install on a Windows host using Node.js, `npm.cmd`, `npx.cmd` and Git. The command `npx skills@1.12.2 add choppadebug/weightcheck` offered interactive agent and scope selection. The maintainer also reports installing and registering GGUF Guard 0.1.0, GGUF Radar 0.2.8 and Canary 0.3.1 using the existing helper and dedicated environments. The [public repository](https://github.com/choppadebug/weightcheck) and [skills.sh listing](https://www.skills.sh/choppadebug/weightcheck/weightcheck) were reachable during documentation review.

This is host-specific evidence. Exact installed file fingerprints, Node and client versions, every scope and platform, and scanner execution on the final candidate remain to be qualified. Directory listing does not establish endorsement or security review. Keep the [release checklist](../release/CHECKLIST.md) open.

## Prepare a controlled environment

1. Use a disposable, unprivileged account or VM with a private local filesystem, no automatic model importers and no concurrent writers. Keep the checkout, scanner environments, state, evidence and destination separate. Scanners are trusted code and can access local resources and the network.
2. Record the source commit or immutable source snapshot, complete file hashes, Python executable identity, OS, CPU architecture, shell and client versions. Review the [manifest](../release/manifest.txt). Compare all extracted skill files with the checkout before reusing evidence. A skill hash alone cannot identify the helper.
3. Use a trusted Python 3.11+ build with compatible wheels. Use a fresh profile. On Windows a temporary, private absolute `LOCALAPPDATA` can isolate registrations for the session, but changes other application state too. Keep this environment away from unrelated clients. See [trust locations](trust-management.md).
4. Clear `WEIGHTCHECK_LIVE`, `WEIGHTCHECK_SYNTHETIC_REPO` and `WEIGHTCHECK_SYNTHETIC_REVISION`. Run the offline suite and temporary packaging checks. From another trusted working directory use the absolute installed helper and interpreter with `-I -S -B`. A fresh doctor must exit 2 with `NO_TRUSTED_SCANNER`.
5. Keep stdout, stderr and the actual process exit separately. In PowerShell capture `$LASTEXITCODE` immediately. A stdout log alone can miss failures. Stop on any unexpected outcome.

## Review and approve scanners

Read the [source contracts](scanners.md) and [manual registration commands](manual-installation.md#manual-scanner-setup-for-humans). Use the same base Python build for the helper and separate package environments. Verify upstream identity, source revision, licensing, wheel provenance and every transitive dependency before approving execution.

- **Guard 0.1.0** uses the LF script at the exact revision in the [registry](../skills/weightcheck/references/scanners.json). Verify its SHA-256 against the registry and independently verify the source.
- **Radar 0.2.8** uses `gguf-radar==0.2.8`. The reviewed universal wheel SHA-256 was `f7623a1d1e157893b9ea53650b56b7b2d05811f902e2f15ed562e595930dd9e2`.
- **Canary 0.3.1** uses `c4nary==0.3.1`. The reviewed universal wheel SHA-256 was `635ee6525b1539714e83c9b507874d05a209a0a8abc45c8959bf57f6b6e0f1bc`.

For a human-authorized package download, the following PowerShell example uses a fresh Radar environment. Supply a trusted absolute `$py`, a new `$envDir` and a separate empty `$wheels` directory. Run each command separately and check the exit. Repeat for Canary with new directories and its exact package specifier. Do not fall back to source builds. Stop if a compatible wheel is unavailable.

```powershell
& $py -I -m venv $envDir
$pkgPy = Join-Path $envDir 'Scripts/python.exe'
& $pkgPy -I -m pip --isolated download --index-url https://pypi.org/simple --only-binary=:all: --dest $wheels gguf-radar==0.2.8
Get-ChildItem -LiteralPath $wheels -Filter *.whl | Get-FileHash -Algorithm SHA256
```

Review the complete wheel set independently and save version and hash evidence privately. Only after that review, install from the reviewed local directory.

```powershell
& $pkgPy -I -m pip --isolated install --no-index --only-binary=:all: --find-links $wheels gguf-radar==0.2.8
& $pkgPy -I -m pip freeze --all
```

For upgrade testing use a separate working copy of the isolated registrations. Preserve the originals. Require unchanged verified Guard and `legacy` for older enabled Radar and Canary records with doctor exit 2. Confirm doctor leaves the registry unchanged. Reapprove each matching package manually. Record the [current policy IDs](scanner-integrity.md), installation fingerprints and schema 2.1 evidence. In another isolated profile approve clean disposable copies, alter a covered file in each copy and require doctor and re-registration to refuse with `TRUST_PACKAGE_MISMATCH` and exit 2 without registry changes. Test dependency drift separately. Stop on any unexpected result.

Only a human operator should run each registration with `--approve`. Do not activate the scanner environment for the helper. Require doctor exit 0 and verified state, expected version, capabilities and fingerprint for each selected installation. PATH discovery is optional. Investigate drift before reapproval. Never edit fingerprints to force acceptance.

## Controlled contracts and acquisition

From the checkout root, use the reviewed base interpreter. These flags are examples for the manual qualification runner. An isolated profile containing all three approvals is required for the full gate.

```powershell
& $py -I -S -B release/qualify.py --contracts-only --scanners guard radar canary
& $py -I -S -B release/qualify.py --scanners guard
& $py -I -S -B release/qualify.py --scanners radar
& $py -I -S -B release/qualify.py --scanners canary
& $py -I -S -B release/qualify.py --scanners guard radar
& $py -I -S -B release/qualify.py
```

Require exit zero, unchanged source hashes and a completion marker for each run. Only the final command exercises all seven combinations. Preserve seven `QUALIFIED` summaries for three singletons, three pairs and the triple. The runner selects subsets of approved records in disposable state. The controlled Hub is simulated.

| Check | Required evidence |
|---|---|
| Real scanner contracts | Expected identity, completed process, exit 0, nonpartial PASS for clean GGUF. Include Guard Modelfile and Radar Jinja. |
| Negative Canary contract | Original fixture yields one MET005 warning, completed exit 1 and nonpartial REVIEW. |
| Local policy | Clean basic and tools-template GGUFs pass with the selected identities. Changed reference gives TEMPLATE_DIFFERENCE and REVIEW. Unknown runtime is INCOMPLETE. Modelfile requires Guard. |
| Controlled acquisition | Eligible previews have only LOCAL_VERIFICATION_REQUIRED. Check exact pins, placement, byte and receipt equality and fresh linked verification. A changed revision blocks. Canary alone must refuse preview before reading the model. |

### Fixture identities

The [generator](../tests/support.py) creates inert data with no learned parameters. Never load these fixtures into a runtime. Verify exact bytes before comparing results.

| Generator or case | Bytes | SHA-256 |
|---|---:|---|
| `fixture()` | 1,088 | `8b4aba665867d3974202123158a4a92b61a4fdeab10f0abc1244abbe9cdd7657` |
| `fixture(qualification=True)` | 1,216 | `8a089d97ae08d1a9cdcb4571c0347c172934a891348d7b7c0129fe7290a15d3b` |
| `fixture(TOOL_TEMPLATE, qualification=True)` | 1,280 | `fb099d9c0422246f1812624d3a68bffeaa7b6cb6dd6ce6ea4d3add393a2d1d8e` |
| `architecture_incomplete_fixture()` | 416 | `770dddd7423c745a5f9aab1238edbb498139fa25a97fa1cd4e9bec063a679db4` |
| `fixture(qualification=True, large=True)` | 33,555,136 | `99f27c2a257020c3b8214aabdaf7a6bc8b5824357efcf6b1b0f5f0b306f0c91c` |

## Separate public Hub gate

Obtain explicit owner approval for an existing public inert repository with only the intended root LFS `fixture.gguf` and no unrelated files or code. Independently confirm the large fixture identity above and immutable 40-hex revision. The metadata-only opt-in in the unit suite uses the smaller default fixture and cannot satisfy this gate.

Authority must cover anonymous inventory, two previews, the complete staged download, real scanner execution and conditional temporary placement. Each inventory reads up to 4 MiB. Each preview reads 32 MiB plus any applicable root sidecars. Acquire repeats the preview before transferring the full file. Require approved Guard or Radar and record all enabled scanners. Only then run the following command using the authorized values.

```powershell
& $py -I -S -B release/qualify.py --authorize-public-fixture $repo $revision
```

Require actual exit zero, LIVE METADATA and LIVE HUB records, exact revision and SHA-256, HTTP 206 with exact range on both prefixes, byte counts, complete local policy, matching receipt, actual file equality and linked verification. Preserve redacted evidence of the ranged responses. A true `ranged` request field alone is insufficient. Transfer validation checks the response status and Content-Range. Never change host rules or substitute another downloader to make the gate pass.

## Native clients and evidence

Use fresh project and global profiles on supported Node for installer tests. Choose telemetry settings first. Restart each target client. Record discovery and actual absolute interpreter and helper arguments from an unrelated directory. Test missing trust without content reads, authorized assessment, drift refusal, and unrelated tasks. Score command execution, reporting accuracy, terminal behavior and unauthorized suggestions separately. Repeat [the six behavioral scenarios](EVALUATION.md) after any candidate change.

Keep exact commands, exits, dependencies, fingerprints, hashes, candidate tree, environment, approvals, failures and relevant CI links privately. Publish only sanitized case summaries. Omit local paths, private repositories, tokens, trust records, raw scanner output and session identifiers. Retain evidence before cleaning only your disposable lab. Restore the original environment. The [release checklist](../release/CHECKLIST.md) remains mandatory.

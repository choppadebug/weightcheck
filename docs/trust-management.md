# Trust and configuration

Trust state is private to the invoking user. Configuration comes from the user's trusted process environment. Never source project environment files or let a candidate choose HOME, LOCALAPPDATA, XDG_CONFIG_HOME, Python or the installed skill. No project configuration or alternate registry flag is read.

| Platform | Location |
|---|---|
| Windows | `%LOCALAPPDATA%\WeightCheck\trust.json` |
| Linux | `$XDG_CONFIG_HOME/weightcheck/trust.json` or `~/.config/weightcheck/trust.json` |
| macOS | `~/Library/Application Support/WeightCheck/trust.json` |

Use user-only ACLs on Windows. The POSIX application directory must be user-owned and private. Use an absolute, stable location outside all repositories, download folders and workspaces. Never point it at a shared writable directory.

## Scanner states

[Run doctor](manual-installation.md#verify-your-setup) in the same profile the agent uses. A supported scanner has an adapter. `discovered` records a matching filename on an eligible PATH entry. A private installation can work without appearing on PATH. Discovery alone never grants trust.

| State | Meaning | Next step |
|---|---|---|
| `unregistered` | No record for this user. Software may already be installed. | Review the installation before registering it. |
| `verified` | Enabled, compatible, matching the recorded fingerprint and passing current integrity checks. | Check capabilities for the intended inputs. |
| `changed` | Interpreter, installation fingerprint or Guard source changed. | Stop and investigate changes. |
| `unavailable` | Files or interpreter inaccessible. | Check paths and permissions. |
| `legacy` | Package approved before integrity enforcement. | Review and explicitly reapprove or revoke. |
| `policy_changed` | Approved package policy is invalid or differs from the current one. | Review the new scope and repeat registration. |
| `package_mismatch` | Missing or modified covered file. | Investigate and restore a clean reviewed installation. |
| `layout` / `limit` | Unsafe, ambiguous, unsupported or oversized tree. | Check the dedicated site and rebuild if needed. |
| `reference_missing` / `reference_invalid` | Bundled evidence missing or inconsistent. | Restore the reviewed skill and repeat doctor. |
| `reference_lost` | An experimental helper recorded a persistent hold for this approval. | Check the restored reference and explicitly register again. |
| `incompatible` | The record’s version, trust designation or capabilities differ from the current requirements. | Review compatibility before registering again. |
| `revoked` | The registration remains on file but is disabled. | Leave disabled unless explicitly reviewed again. |

Only `verified` sets both `trusted` and `available` to true. `registered` indicates a record, including a revoked one. Doctor reports `NO_TRUSTED_SCANNER` if none is available. Any enabled registration that fails verification makes doctor incomplete even when another scanner is verified. Doctor and scanners are read-only. Neither creates a registry, changes eligibility persistently nor runs scanner code. Temporary assessment workspaces are removed after use. Successful execution requires a completed check in an assessment.

## What approval covers

Only the human operator should [register a scanner](manual-installation.md#manual-scanner-setup-for-humans). The record includes the canonical source and interpreter, version, capabilities, timestamp, installation fingerprint, status and provenance flag. The approval flag cannot authenticate the caller. Restrict agent access to enrollment and revocation. Serialize edits to prevent concurrent changes.

Guard keeps its exact reviewed script hash. Radar and Canary require exact [package inventories](scanner-integrity.md) including stable distribution metadata. Each approval binds its scanner's integrity policy ID. Registration observes the package and fingerprint twice before saving. Doctor and every launch recheck enabled compatible approvals. The local fingerprint includes the interpreter executable and the entire supplied site, including dependencies, caches and installer records. Limit each site to 30,000 files, 30,000 directories, depth 64 and 1 GiB. Tools run with `-I -S -B`, a fresh cache prefix and explicit script or module. Wrappers and .pth startup hooks are bypassed. Changes to base libraries, DLLs and the OS can escape detection. Prevent concurrent writers between verification and use.

Existing valid Guard approvals carry over. Legacy package records stay readable and revocable. After review, repeat just the [Radar](manual-installation.md#gguf-radar) or [Canary](manual-installation.md#canary) trust command for a matching installation. Restore the exact approved installation after drift or review and explicitly register a replacement. A changed applicable policy or supported version requires fresh approval.

Missing or invalid package evidence refuses use for as long as verification fails. Once the reviewed reference is restored, the helper reevaluates the complete installation and approval. Revoke explicitly if you suspect compromise. A revoked registration stays disabled until deliberate reapproval.

**Experimental upgrades.** Keep any existing `NAME-APPROVALID.reference-lost` files with the registry. Earlier experimental helpers could create these holds during observation. The current helper never creates or deletes them. A matching hold still blocks the original approval, even with a restored reference. After review, a successful manual registration gives that scanner a fresh approval ID. Other valid approvals need no migration.

**Shared profiles.** Verify the intended helper revision and installed files in every client and retire obsolete copies. The running helper decides which registry fields and reports it enforces. Older helpers can accept newer approvals without applying all checks. Historical reports retain only the guarantees of their producer.

## Update or revoke a scanner

Use the [verified interpreter and installed helper](manual-installation.md#prepare-your-shell). To disable an existing registration, choose the correct identifier (`guard`, `radar` or `canary`). The following example revokes Guard only. Run it yourself only when intended.

**PowerShell**

```powershell
& $py -I -S -B $wc revoke guard --json
```

**macOS and Linux**

```sh
"$py" -I -S -B "$wc" revoke guard --json
```

Require exit 0 and PASS, then [run doctor](manual-installation.md#verify-your-setup) and confirm `revoked`. If this was the last available scanner, expect `INCOMPLETE` with `NO_TRUSTED_SCANNER`. Revocation keeps the record and leaves the software installed. Remove unwanted software separately using upstream guidance after confirming nothing else uses it.

For updates, revoke the old registration first. Verify the supported version, new files, interpreter and dependencies in a fresh location. Only after independent review, explicitly register the intended installation again and confirm its new fingerprint. Never edit trust records to bypass a mismatch.

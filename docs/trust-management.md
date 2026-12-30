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
| `verified` | Enabled, compatible and matching the recorded fingerprint. | Check capabilities for the intended inputs. |
| `changed` | Fingerprint mismatch or an installation integrity check failed. | Stop and investigate changes. |
| `unavailable` | An operating system error prevented verification. | Check paths and permissions. |
| `incompatible` | The record’s version, trust designation or capabilities differ from the current requirements. | Review compatibility before registering again. |
| `revoked` | The registration remains on file but is disabled. | Leave disabled unless explicitly reviewed again. |

Only `verified` sets both `trusted` and `available` to true. `registered` indicates a record, including a revoked one. Doctor reports `NO_TRUSTED_SCANNER` if none is available. A changed, unavailable or incompatible registration can make preflight incomplete even when another scanner is verified. Doctor does not run scanner code. Successful execution requires a completed check in an assessment.

## What approval covers

Only the human operator should [register a scanner](manual-installation.md#manual-scanner-setup-for-humans). The record includes the canonical source and interpreter, version, capabilities, timestamp, installation fingerprint, status and provenance flag. The approval flag cannot authenticate the caller. Restrict agent access to enrollment and revocation. Serialize edits to prevent concurrent changes.

Guard is compared to the exact reviewed script hash. Radar and Canary require matching distribution directory names and module entry files. Before invocation WeightCheck checks the interpreter executable and the entire approved package directory, including dependencies and caches. This can be slow. Adding files can cause drift. Limit each environment to 30,000 files and 1 GiB. Tools run with `-I -S -B`, a fresh cache prefix and explicit script or module. Wrappers and .pth startup hooks are bypassed. Changes to base libraries, DLLs, external links outside the trust scope or the OS may escape detection. Version metadata is forgeable.

This is user-approved trust on first use plus subsequent integrity checks. Publisher authentication is separate and always marked unverified by WeightCheck. [Manual verification](manual-installation.md) is the human operator's responsibility.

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

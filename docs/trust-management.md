# Trust and configuration

Trust state is private to the invoking user. Configuration comes from the user's trusted process environment. Never source project environment files or let a candidate choose HOME, LOCALAPPDATA, XDG_CONFIG_HOME, Python or the installed skill. No project configuration or alternate registry flag is read.

| Platform | Location |
|---|---|
| Windows | `%LOCALAPPDATA%\WeightCheck\trust.json` |
| Linux | `$XDG_CONFIG_HOME/weightcheck/trust.json` or `~/.config/weightcheck/trust.json` |
| macOS | `~/Library/Application Support/WeightCheck/trust.json` |

Use user-only ACLs on Windows. The POSIX application directory must be user-owned and private. Use an absolute, stable location outside all repositories, download folders and workspaces. Never point it at a shared writable directory.

- **Supported** means an adapter exists. **Discovered** means a matching filename was observed on an absolute PATH entry. Private environments and script-only setups may never appear here.
- **Registered** means a record exists. Only a human operator should create one using `trust NAME --source ABSOLUTE_PATH --approve`. It stores canonical source and interpreter, version, capabilities, timestamp, installation fingerprint, status and provenance flag. Trust is local and revocable. The approval flag records an explicit choice but cannot authenticate the caller. Restrict agent access to enrollment and revocation.
- **Verified** and available mean enabled with matching version and fingerprint. This is eligibility to attempt execution. Functional compatibility needs a smoke test. Doctor checks integrity without executing scanners.
- **Changed** covers fingerprint and build drift. **Incompatible** means the approved version is outside the registry. **Unavailable** includes unreadable components. All suspend execution. **Revoked** disables selection and retains the record. Use `revoke NAME`, review changes and explicitly re-register. Serialize edits to avoid concurrent updates.

Guard is compared to the exact reviewed script hash. Radar and Canary require matching distribution directory names and module entry files. Before invocation WeightCheck checks the interpreter executable and the entire approved package directory, including dependencies and caches. This can be slow. Adding files can cause drift. Limit each environment to 30,000 files and 1 GiB. Tools run with `-I -S -B`, a fresh cache prefix and explicit script or module. Wrappers and .pth startup hooks are bypassed. Changes to base libraries, DLLs, external links outside the trust scope or the OS may escape detection. Version metadata is forgeable.

This is user-approved trust on first use plus subsequent integrity checks. Publisher authentication is separate and always marked unverified by WeightCheck. [Manual verification](manual-installation.md) is the human operator's responsibility.

An unregistered scanner may already be installed. An undiscovered scanner may be registered and verified. `NO_TRUSTED_SCANNER` means no trusted scanner is available to WeightCheck. It cannot establish that the computer lacks scanner software. Only a corresponding completed check provides execution evidence. Configured capabilities cannot establish particular findings.

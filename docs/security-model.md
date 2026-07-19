# Security model

Credential Vault reduces accidental secret exposure during local agent automation. It does not turn an untrusted host or child process into a trusted one.

## Assets

- **Contract YAML:** field definitions, validation, labels, and usage hints. It should contain no real values.
- **Data YAML:** plaintext non-secret fields and Fernet-encrypted secret fields.
- **Master key:** local Fernet key used to encrypt and decrypt secret fields.
- **Panel token:** short-lived random bearer token used by the loopback HTTP panel.
- **Child environment:** selected resolved values passed to one invoked process.

## Trust assumptions

- The operating-system user account and Python runtime are trusted.
- The contract is reviewed before use.
- The data path and key path are controlled by the operator.
- Child commands receiving secrets are trusted to avoid printing, logging, or forwarding them.
- The panel remains bound to loopback unless an operator deliberately accepts the risks of `--allow-remote`.

## Protections

- Passwords, OTPs, and SSH private keys are secret by default.
- Secret values are encrypted with Fernet before being stored in YAML.
- Data and key files are set to mode `0600` on POSIX systems.
- Secret fields are blanked in panel bootstrap responses; the UI receives only a `hasValue` marker.
- Panel API calls require a random token and responses include `no-store`, same-origin, framing, referrer, and content-type protections.
- Secret resolution refuses stdout unless `--allow-secret-stdout` is explicit.
- `exec` injects selected values into the child environment without printing them itself.

## Limitations

- A process running as the same user or as root can read memory, files, environment variables, or the master key.
- Fernet protects stored values, not a compromised endpoint. Keeping key and data together weakens separation.
- Non-secret contract fields are stored as plaintext. A contract can explicitly override a secret-like kind with `secret: false`; this should be exceptional.
- Shell history and process listings can retain inline `--value` arguments.
- Child processes and descendants can leak injected environment variables through output, telemetry, crash dumps, or subprocesses.
- There is no multi-process write lock; concurrent writers can overwrite a newer update.
- There is no built-in key rotation, recovery, remote synchronization, access-control service, or audit log.
- The local panel uses HTTP. `--allow-remote` is an explicit escape hatch, not secure remote hosting.

## Operational guidance

1. Keep contracts in version control only after removing real hosts, usernames, account IDs, and internal URLs.
2. Store data and key files outside repositories and backups that are not intended to contain secrets.
3. Prefer terminal prompts or value files with restrictive permissions.
4. Use `exec` with the smallest possible field mapping and a narrowly scoped child command.
5. Back up the master key through a separate protected channel if recovery is required.
6. Rotate affected credentials immediately after any suspected host, log, data, or key exposure.

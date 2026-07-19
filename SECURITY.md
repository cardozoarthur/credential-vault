# Security Policy

## Supported versions

Security fixes are provided for the latest tagged release and the current `main` branch.

## Reporting a vulnerability

Use [GitHub private vulnerability reporting](https://github.com/cardozoarthur/credential-vault/security/advisories/new). Do not open a public issue for a vulnerability that could expose credentials, key material, filesystem paths, or an exploitable proof of concept.

Never send a real password, token, OTP, private key, data YAML, master key, or decrypted output. Reproduce the issue with clearly fake values and temporary paths.

Include:

- the affected version or commit;
- the operating system and Python version;
- the command or component involved;
- the expected and observed behavior;
- a minimal reproduction using fake data;
- your assessment of impact.

## Scope

Credential Vault is a local, single-user tool. Reports are especially useful when they concern:

- plaintext disclosure without explicit operator action;
- authentication bypass in the local panel;
- unsafe file permissions or writes outside requested paths;
- command or path injection;
- secret retention in logs, errors, or public artifacts;
- cryptographic misuse that weakens stored secret protection.

The documented limitations in [docs/security-model.md](docs/security-model.md) are not vulnerabilities by themselves, but a bypass of a stated boundary may be.

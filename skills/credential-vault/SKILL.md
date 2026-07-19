---
name: credential-vault
description: Local credential and secret vault with a visible YAML contract, encrypted local data file, dynamic browser panel, and safe terminal injection. Use when Codex needs to collect, update, validate, or inject passwords, OTPs, SSH keys, API tokens, usernames, URLs, or similar secrets for terminal commands, Playwright flows, or other local automation without pasting secret values into chat.
---

# Credential Vault

Use this skill to separate two concerns:

- Keep the visible schema in a contract YAML that is safe to inspect in chat.
- Keep the real values in a local data YAML encrypted field-by-field with a local Fernet key.

## Runtime Check

Run `bash scripts/credential-vault --help` before the first operation. If Python dependencies are missing, run `bash scripts/bootstrap`; it creates an isolated runtime under `$CODEX_HOME/state/credential-vault/venv` by default. Invoke both scripts through `bash` because archive-based skill installers may not preserve executable bits. Override the runtime location with `CREDENTIAL_VAULT_VENV` when the host uses another agent home.

## Quick Start

1. Copy an example contract from [`assets/examples/github-ops.contract.yaml`](assets/examples/github-ops.contract.yaml) and adapt the records and fields.
2. Initialize or reuse the local key:

```bash
bash scripts/credential-vault key-init
```

3. Inspect the contract without touching the data file or secret values:

```bash
bash scripts/credential-vault describe --contract /path/to/contract.yaml
bash scripts/credential-vault records --contract /path/to/contract.yaml
```

4. Collect values either from the terminal wizard or through the local panel:

```bash
bash scripts/credential-vault panel --contract /path/to/contract.yaml --data /path/to/data.yaml --open
bash scripts/credential-vault prompt --contract /path/to/contract.yaml --data /path/to/data.yaml --record github
bash scripts/credential-vault set --contract /path/to/contract.yaml --data /path/to/data.yaml --record github --prompt auth.password
```

5. Inject values into a child process instead of printing them:

```bash
bash scripts/credential-vault exec \
  --contract /path/to/contract.yaml \
  --data /path/to/data.yaml \
  --record github \
  --env GITHUB_USER=auth.username \
  --env GITHUB_PASSWORD=auth.password \
  -- python3 -c 'import os; print(os.environ["GITHUB_USER"])'
```

## Design Contracts

Define one `vault` block and one or more `records`. Give each field:

- `id`: stable identifier used by the panel API.
- `path`: dot-path stored in the data YAML, such as `auth.password`.
- `kind`: one of `text`, `email`, `password`, `textarea`, `url`, `number`, `select`, `otp`, `ssh-private-key`.
- `secret`: omit for secret-like kinds or set explicitly.
- `required`, `help`, `placeholder`, `validation`, `options`, `usage` as needed.

Read [`references/contract-schema.md`](references/contract-schema.md) for the full schema and conventions.

## Operate Safely

- Read the contract file freely; avoid loading the data YAML into chat unless the user explicitly requests it and understands it may expose secrets.
- Never commit a data YAML, encryption key, private key, environment file, or panel output. Keep the data file and master key in separate protected locations.
- Prefer `exec` over `resolve --allow-secret-stdout` when a secret is only needed by another command.
- Prefer `--prompt` or `--value-file` over `--value` for secret fields because inline values can remain in shell history or process listings.
- Use `panel` when one browser-based edit pass is preferable; it waits up to 180 seconds for the first successful save, then falls back to the terminal wizard by default.
- Keep the panel on its default loopback address. Binding outside loopback requires `--allow-remote` and exposes unencrypted HTTP; do it only behind an explicitly secured local tunnel or reverse proxy.
- Use `prompt` when a browser is not convenient or when the panel timed out.
- Treat `usage.terminal_env` and `usage.playwright_alias` as operator hints, not as enforced behavior.
- Preserve existing secret values by leaving secret inputs blank in the panel; clear them only through the explicit clear toggle.
- Remember that `exec` places selected secrets in the child process environment. The child, its descendants, crash dumps, or logs can still expose them.

## Common Operations

Use prompt entry for one-off secrets:

```bash
bash scripts/credential-vault set \
  --contract /path/to/contract.yaml \
  --data /path/to/data.yaml \
  --record github \
  --prompt auth.password
```

Use file input for multiline secrets such as SSH keys:

```bash
bash scripts/credential-vault set \
  --contract /path/to/contract.yaml \
  --data /path/to/data.yaml \
  --record production-ssh \
  --value-file ssh.private_key=/path/to/id_ed25519
```

Resolve non-secret metadata directly:

```bash
bash scripts/credential-vault resolve \
  --contract /path/to/contract.yaml \
  --data /path/to/data.yaml \
  --record github \
  --field base_url
```

Limit the terminal wizard to required fields only:

```bash
bash scripts/credential-vault prompt \
  --contract /path/to/contract.yaml \
  --data /path/to/data.yaml \
  --required-only
```

## Resources

- Use [`scripts/credential-vault`](scripts/credential-vault) as the stable entrypoint.
- Use [`scripts/bootstrap`](scripts/bootstrap) only for explicit first-run dependency setup.
- Keep runtime dependencies declared in [`requirements.txt`](requirements.txt).
- Read [`references/contract-schema.md`](references/contract-schema.md) when designing or reviewing contracts.
- Start from [`assets/examples/github-ops.contract.yaml`](assets/examples/github-ops.contract.yaml) for a realistic template.

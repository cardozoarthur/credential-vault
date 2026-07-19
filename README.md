# Credential Vault

[![CI](https://github.com/cardozoarthur/credential-vault/actions/workflows/ci.yml/badge.svg)](https://github.com/cardozoarthur/credential-vault/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Credential Vault is a local-first Codex plugin and skill for keeping credentials out of agent context. It separates a reviewable YAML contract from a protected data file, encrypts secret fields with Fernet, and injects only selected values into a child process.

It is designed for local, single-user automation on POSIX systems. It is not a hosted secrets manager and should not be exposed directly to the internet.

## Why use it?

- Let an agent inspect field names, validation rules, and usage hints without reading secret values.
- Collect passwords, API tokens, OTPs, and SSH keys through a local terminal wizard or browser panel.
- Encrypt secret fields at rest and write key/data files with owner-only permissions.
- Pass selected fields to terminal commands through environment variables instead of printing them.
- Move the same self-contained skill between Codex installations or other skill-aware agent runtimes.

## Install

### Recommended: install as a Codex plugin

```bash
codex plugin marketplace add cardozoarthur/credential-vault
codex plugin add credential-vault@credential-vault
```

Start a new Codex thread after installation so the skill is discovered. Invoke it with `$credential-vault`.

### Install only the skill

Ask Codex:

```text
$skill-installer install https://github.com/cardozoarthur/credential-vault/tree/main/skills/credential-vault
```

Or run the bundled Codex installer directly:

```bash
export CODEX_HOME="${CODEX_HOME:-$HOME/.codex}"
python3 "$CODEX_HOME/skills/.system/skill-installer/scripts/install-skill-from-github.py" \
  --repo cardozoarthur/credential-vault \
  --ref v0.1.1 \
  --path skills/credential-vault
bash "$CODEX_HOME/skills/credential-vault/scripts/bootstrap"
```

The direct command pins release `v0.1.1`; omit `--ref` to follow `main`. The installer refuses to overwrite an existing skill directory. Remove or rename an older installation intentionally before reinstalling.

### Manual or non-Codex installation

Copy `skills/credential-vault` into the runtime's skill search path. For a standard Codex user installation:

```bash
git clone https://github.com/cardozoarthur/credential-vault.git
export CODEX_HOME="${CODEX_HOME:-$HOME/.codex}"
mkdir -p "$CODEX_HOME/skills"
cp -a credential-vault/skills/credential-vault "$CODEX_HOME/skills/"
bash "$CODEX_HOME/skills/credential-vault/scripts/bootstrap"
```

Python 3.10 or newer is required. `scripts/bootstrap` installs PyYAML and cryptography into an isolated environment at `$CODEX_HOME/state/credential-vault/venv`. It uses `uv` when available and otherwise Python's standard `venv` module (`python3-venv` on Debian/Ubuntu). Override the environment location with `CREDENTIAL_VAULT_VENV` when necessary.

## Quick start

Set convenient paths:

```bash
export CODEX_HOME="${CODEX_HOME:-$HOME/.codex}"
export VAULT_SKILL="$CODEX_HOME/skills/credential-vault"
export VAULT_CONTRACT="$PWD/github-ops.contract.yaml"
export VAULT_DATA="$PWD/github-ops.data.yaml"
cp "$VAULT_SKILL/assets/examples/github-ops.contract.yaml" "$VAULT_CONTRACT"
```

Initialize the key and inspect the public contract:

```bash
bash "$VAULT_SKILL/scripts/credential-vault" key-init
bash "$VAULT_SKILL/scripts/credential-vault" describe --contract "$VAULT_CONTRACT"
bash "$VAULT_SKILL/scripts/credential-vault" records --contract "$VAULT_CONTRACT"
```

Collect values locally:

```bash
bash "$VAULT_SKILL/scripts/credential-vault" prompt \
  --contract "$VAULT_CONTRACT" \
  --data "$VAULT_DATA" \
  --record github
```

Or use the loopback-only browser panel:

```bash
bash "$VAULT_SKILL/scripts/credential-vault" panel \
  --contract "$VAULT_CONTRACT" \
  --data "$VAULT_DATA" \
  --open
```

Inject selected values into a child command:

```bash
bash "$VAULT_SKILL/scripts/credential-vault" exec \
  --contract "$VAULT_CONTRACT" \
  --data "$VAULT_DATA" \
  --record github \
  --env GITHUB_USERNAME=auth.username \
  --env GITHUB_TOKEN=api.token \
  -- gh api user
```

The vault does not print the injected values. The child process still receives them in its environment and must handle them safely.

## Contract model

A contract is safe-to-review metadata. It declares records and fields, but never contains the real values:

```yaml
version: 1
vault:
  id: example-ops
  title: Example operations vault
records:
  api:
    title: API access
    fields:
      - id: base_url
        path: connection.base_url
        kind: url
        required: true
      - id: token
        path: auth.token
        kind: password
        required: true
        usage:
          terminal_env: API_TOKEN
```

Secret-like kinds (`password`, `otp`, and `ssh-private-key`) are encrypted by default. Non-secret fields remain plaintext in the data YAML. See [the contract reference](skills/credential-vault/references/contract-schema.md) for validation rules and all supported kinds.

## Commands

| Command | Purpose |
| --- | --- |
| `key-init` | Create or reuse the local Fernet key. |
| `describe` | Print contract metadata without reading the data file. |
| `records` | List record IDs, field paths, kinds, and secret markers. |
| `prompt` | Collect values with a terminal wizard. |
| `set` | Set, load, prompt for, or clear selected fields. |
| `resolve` | Read one field; secret stdout requires explicit opt-in. |
| `exec` | Inject selected fields into a child process environment. |
| `panel` | Open a contract-driven local browser form. |

Run `bash scripts/credential-vault <command> --help` for complete arguments. The explicit `bash` keeps archive-based installations portable when executable bits are not preserved.

## Security boundaries

```mermaid
flowchart LR
    C[Public contract YAML] --> V[Credential Vault]
    P[Terminal or loopback panel] --> V
    K[Local master key] --> V
    V --> D[Protected data YAML]
    D --> V
    V -->|selected environment variables| X[Child process]
```

- Never commit `*.data.yaml`, a master key, private key, `.env`, panel output, or a real internal contract.
- Prefer `--prompt` or `--value-file` for secrets. Inline `--value` arguments can leak through shell history or process listings.
- Keep the browser panel on `127.0.0.1`. Non-loopback binding requires `--allow-remote` and still uses unencrypted HTTP.
- Losing the master key makes encrypted values unrecoverable. Storing the key beside the data defeats separation.
- A compromised user account, root process, child process, shell history, log collector, or crash dump can still expose values.

Read the full [security model](docs/security-model.md) before using the vault for sensitive automation. Report vulnerabilities according to [SECURITY.md](SECURITY.md), never in a public issue with real credentials.

## Repository layout

```text
.
├── .agents/plugins/marketplace.json
├── .codex-plugin/plugin.json
├── skills/credential-vault/
│   ├── SKILL.md
│   ├── agents/openai.yaml
│   ├── assets/
│   ├── references/
│   ├── requirements.txt
│   └── scripts/
├── tests/
└── README.md
```

## Development

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r skills/credential-vault/requirements.txt
.venv/bin/python -m unittest discover -s tests -v
python3 /path/to/skill-creator/scripts/quick_validate.py \
  skills/credential-vault
python3 /path/to/plugin-creator/scripts/validate_plugin.py \
  .
```

Use only fake values in tests, examples, issues, and pull requests. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT © 2026 Arthur Gomes de Freitas Cardozo. See [LICENSE](LICENSE).

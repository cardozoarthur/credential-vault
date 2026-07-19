# Contract Schema

Use this reference when creating or reviewing a vault contract.

## Root Shape

```yaml
version: 1
vault:
  id: ops-vault
  title: Operations Vault
  description: Credentials used for local automation.
records:
  github:
    title: GitHub login
    description: Browser and CLI login values.
    fields:
      - id: username
        path: auth.username
        kind: text
        required: true
      - id: password
        path: auth.password
        kind: password
        required: true
```

## Record Rules

- Use record ids that match `^[a-zA-Z0-9][a-zA-Z0-9._-]*$`.
- Define `title` for operator-facing names.
- Keep `description` short and task-oriented.
- Define `fields` as a non-empty list.

## Field Rules

Required keys:

- `id`
- `path`

Useful optional keys:

- `label`
- `kind`
- `secret`
- `required`
- `help`
- `placeholder`
- `validation`
- `options`
- `usage`

## Supported Kinds

- `text`: generic one-line value.
- `email`: validated with a basic email pattern.
- `password`: secret by default.
- `textarea`: multiline plain text.
- `url`: requires scheme and host.
- `number`: numeric string with optional `min` and `max`.
- `select`: requires a non-empty `options` list.
- `otp`: secret by default; validate with `validation.digits` or default to 6.
- `ssh-private-key`: secret by default; treat as multiline content.

## Validation Keys

Use these under `validation`:

- `min`
- `max`
- `min_length`
- `max_length`
- `pattern`
- `digits`

## Options Shape

Use either strings or objects:

```yaml
options:
  - personal
  - value: work
    label: Work account
```

## Usage Hints

`usage` is advisory metadata for the operator or future tooling.

Examples:

```yaml
usage:
  terminal_env: GITHUB_TOKEN
  playwright_alias: githubPassword
```

## Data File Behavior

- The data YAML is created lazily on first write.
- Secret fields are stored as encrypted blobs under `{enc: ...}`.
- Non-secret fields are stored as plain scalars.
- Unicode values are preserved in readable YAML for non-secret fields.
- The data file and encryption key are written with owner-only permissions (`0600`) on POSIX systems.
- Required fields are enforced after each write.
- Setting `secret: false` on `password`, `otp`, or `ssh-private-key` stores that value as plaintext. Do this only when the contract explicitly requires plaintext behavior.

## Panel Semantics

- Blank secret inputs preserve an existing stored secret.
- Use the clear toggle to remove an existing secret.
- Blank optional non-secret inputs clear the stored plain value.
- Prefilled non-secret inputs round-trip through the form and can be edited in place.

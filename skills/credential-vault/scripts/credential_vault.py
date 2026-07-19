#!/usr/bin/env python3
"""Local credential vault with a contract-driven panel and safe process injection."""

from __future__ import annotations

import argparse
import getpass
import ipaddress
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
import webbrowser
from dataclasses import dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any
from urllib.parse import parse_qs, urlparse

import yaml
from cryptography.fernet import Fernet, InvalidToken

FIELD_ID_PATTERN = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]*$")
RECORD_ID_PATTERN = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$")
PATH_SEGMENT_PATTERN = re.compile(r"^[a-zA-Z0-9_-]+$")
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
SUPPORTED_KINDS = {
    "text",
    "email",
    "password",
    "textarea",
    "url",
    "number",
    "select",
    "otp",
    "ssh-private-key",
}
SECRET_KINDS = {"password", "otp", "ssh-private-key"}


class VaultError(RuntimeError):
    """Raised for expected vault failures."""


@dataclass(frozen=True)
class FieldSpec:
    id: str
    path: str
    label: str
    kind: str
    secret: bool
    required: bool
    help_text: str
    placeholder: str
    validation: dict[str, Any]
    options: list[dict[str, str]]
    usage: dict[str, Any]


@dataclass(frozen=True)
class RecordSpec:
    id: str
    title: str
    description: str
    fields: tuple[FieldSpec, ...]

    @property
    def fields_by_id(self) -> dict[str, FieldSpec]:
        return {field.id: field for field in self.fields}

    @property
    def fields_by_path(self) -> dict[str, FieldSpec]:
        return {field.path: field for field in self.fields}


@dataclass(frozen=True)
class VaultContract:
    path: Path
    version: int
    vault_id: str
    title: str
    description: str
    records: tuple[RecordSpec, ...]

    @property
    def records_by_id(self) -> dict[str, RecordSpec]:
        return {record.id: record for record in self.records}


@dataclass
class PanelState:
    contract: VaultContract
    data_path: Path
    key_path: Path
    static_dir: Path
    token: str
    save_event: threading.Event = field(default_factory=threading.Event)
    last_saved_record_id: str = ""


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        return int(args.handler(args) or 0)
    except VaultError as exc:
        print(f"credential-vault: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\ncredential-vault: interrupted", file=sys.stderr)
        return 130


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Manage a local credential vault from a visible contract YAML and a "
            "separate data YAML without printing secrets by default."
        )
    )
    parser.set_defaults(handler=lambda _: parser.print_help() or 0)

    contract_common = argparse.ArgumentParser(add_help=False)
    contract_common.add_argument(
        "--contract",
        required=True,
        help="Path to the visible contract YAML.",
    )

    storage_common = argparse.ArgumentParser(add_help=False, parents=[contract_common])
    storage_common.add_argument(
        "--data",
        required=True,
        help="Path to the data YAML that stores the actual values.",
    )
    storage_common.add_argument(
        "--key-file",
        help=(
            "Path to the local encryption key file. Defaults to "
            "$CREDENTIAL_VAULT_KEY_FILE or $CODEX_HOME/config/credential-vault/master.key."
        ),
    )

    subparsers = parser.add_subparsers(dest="command")

    key_parser = subparsers.add_parser(
        "key-init",
        help="Create the local encryption key if it does not exist.",
    )
    key_parser.add_argument("--key-file", help="Override the local encryption key file path.")
    key_parser.set_defaults(handler=cmd_key_init)

    describe_parser = subparsers.add_parser(
        "describe",
        parents=[contract_common],
        help="Print contract-only information about the vault and its records.",
    )
    describe_parser.set_defaults(handler=cmd_describe)

    records_parser = subparsers.add_parser(
        "records",
        parents=[contract_common],
        help="List record ids and field paths from the contract.",
    )
    records_parser.set_defaults(handler=cmd_records)

    prompt_parser = subparsers.add_parser(
        "prompt",
        parents=[storage_common],
        help="Run an interactive terminal wizard for one record or the whole vault.",
    )
    prompt_parser.add_argument("--record", help="Prompt only one record id from the contract.")
    prompt_parser.add_argument(
        "--required-only",
        action="store_true",
        help="Prompt only required fields instead of the full record.",
    )
    prompt_parser.set_defaults(handler=cmd_prompt)

    set_parser = subparsers.add_parser(
        "set",
        parents=[storage_common],
        help="Write record values from prompts, literal values, or files.",
    )
    set_parser.add_argument("--record", required=True, help="Record id from the contract.")
    set_parser.add_argument(
        "--value",
        action="append",
        default=[],
        metavar="FIELD_PATH=VALUE",
        help="Set one field value inline. Repeat as needed.",
    )
    set_parser.add_argument(
        "--value-file",
        action="append",
        default=[],
        metavar="FIELD_PATH=FILE",
        help="Read one field value from a local file. Repeat as needed.",
    )
    set_parser.add_argument(
        "--prompt",
        action="append",
        default=[],
        metavar="FIELD_PATH",
        help="Prompt locally for one field value. Repeat as needed.",
    )
    set_parser.add_argument(
        "--clear",
        action="append",
        default=[],
        metavar="FIELD_PATH",
        help="Clear one stored field value. Repeat as needed.",
    )
    set_parser.set_defaults(handler=cmd_set)

    resolve_parser = subparsers.add_parser(
        "resolve",
        parents=[storage_common],
        help="Resolve one field value. Secret fields require explicit stdout opt-in.",
    )
    resolve_parser.add_argument("--record", required=True, help="Record id from the contract.")
    resolve_parser.add_argument("--field", required=True, help="Field path from the contract.")
    resolve_parser.add_argument(
        "--allow-secret-stdout",
        action="store_true",
        help="Allow printing a secret field to stdout.",
    )
    resolve_parser.add_argument(
        "--no-newline",
        action="store_true",
        help="Do not print a trailing newline.",
    )
    resolve_parser.set_defaults(handler=cmd_resolve)

    exec_parser = subparsers.add_parser(
        "exec",
        parents=[storage_common],
        help="Inject selected field values into a child process environment.",
    )
    exec_parser.add_argument("--record", required=True, help="Record id from the contract.")
    exec_parser.add_argument(
        "--env",
        action="append",
        default=[],
        metavar="ENV_NAME=FIELD_PATH",
        help="Map one field into one environment variable. Repeat as needed.",
    )
    exec_parser.add_argument(
        "child_command",
        nargs=argparse.REMAINDER,
        help="Command to execute after --.",
    )
    exec_parser.set_defaults(handler=cmd_exec)

    panel_parser = subparsers.add_parser(
        "panel",
        parents=[storage_common],
        help="Start a local panel that renders the contract as a dynamic form.",
    )
    panel_parser.add_argument("--host", default="127.0.0.1", help="Bind address. Defaults to 127.0.0.1.")
    panel_parser.add_argument("--port", type=int, default=0, help="Bind port. Defaults to 0 (random free port).")
    panel_parser.add_argument("--open", action="store_true", help="Open the panel URL in the default browser.")
    panel_parser.add_argument(
        "--allow-remote",
        action="store_true",
        help="Allow binding the unencrypted panel to a non-loopback address.",
    )
    panel_parser.add_argument(
        "--timeout-seconds",
        type=int,
        default=180,
        help=(
            "Wait this many seconds for the first successful panel save before "
            "switching to the terminal wizard. Use 0 to wait forever."
        ),
    )
    panel_parser.add_argument(
        "--no-cli-fallback",
        action="store_true",
        help="Exit on timeout instead of starting the terminal wizard.",
    )
    panel_parser.set_defaults(handler=cmd_panel)

    return parser


def cmd_key_init(args: argparse.Namespace) -> int:
    key_path = resolve_key_path(args.key_file)
    created = ensure_key_file(key_path)
    if created:
        print(f"created {key_path}")
    else:
        print(f"exists {key_path}")
    return 0


def cmd_describe(args: argparse.Namespace) -> int:
    contract = load_contract(Path(args.contract))
    payload = {
        "contract_path": str(contract.path),
        "version": contract.version,
        "vault": {
            "id": contract.vault_id,
            "title": contract.title,
            "description": contract.description,
        },
        "records": [
            {
                "id": record.id,
                "title": record.title,
                "description": record.description,
                "fields": [
                    {
                        "id": field.id,
                        "path": field.path,
                        "label": field.label,
                        "kind": field.kind,
                        "secret": field.secret,
                        "required": field.required,
                    }
                    for field in record.fields
                ],
            }
            for record in contract.records
        ],
    }
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    return 0


def cmd_records(args: argparse.Namespace) -> int:
    contract = load_contract(Path(args.contract))
    for record in contract.records:
        print(f"{record.id}\t{record.title}")
        for field in record.fields:
            suffix = " secret" if field.secret else ""
            print(f"  {field.path}\t{field.kind}{suffix}")
    return 0


def cmd_prompt(args: argparse.Namespace) -> int:
    contract = load_contract(Path(args.contract))
    data_path = Path(args.data).expanduser().resolve()
    key_path = resolve_key_path(args.key_file)
    updated_records = run_cli_wizard(
        contract=contract,
        data_path=data_path,
        key_path=key_path,
        record_id=args.record,
        required_only=args.required_only,
        reason="manual",
    )
    if updated_records:
        print(f"updated {', '.join(updated_records)} in {data_path}")
    else:
        print("no changes")
    return 0


def cmd_set(args: argparse.Namespace) -> int:
    contract = load_contract(Path(args.contract))
    record = get_record(contract, args.record)

    updates: dict[str, str] = {}
    clears = set(args.clear)

    for item in args.value:
        field_path, value = split_assignment(item, "FIELD_PATH=VALUE")
        updates[field_path] = value

    for item in args.value_file:
        field_path, file_name = split_assignment(item, "FIELD_PATH=FILE")
        source_path = Path(file_name).expanduser().resolve()
        if not source_path.exists():
            raise VaultError(f"value file not found: {source_path}")
        updates[field_path] = source_path.read_text()

    for field_path in args.prompt:
        field = get_field_by_path(record, field_path)
        prompt = f"{record.id}.{field.path}: "
        if field.secret:
            value = getpass.getpass(prompt)
        else:
            value = input(prompt)
        updates[field.path] = value

    if not updates and not clears:
        raise VaultError("provide at least one --value, --value-file, --prompt, or --clear")

    data_path = Path(args.data).expanduser().resolve()
    key_path = resolve_key_path(args.key_file)
    apply_record_changes(
        record=record,
        data_path=data_path,
        key_path=key_path,
        updates=updates,
        clears=clears,
    )
    print(f"updated {record.id} in {data_path}")
    return 0


def cmd_resolve(args: argparse.Namespace) -> int:
    contract = load_contract(Path(args.contract))
    record = get_record(contract, args.record)
    field = get_field_by_path(record, args.field)
    data = load_data_file(Path(args.data))
    value = resolve_field_value(
        contract_record=record,
        field=field,
        record_data=get_record_data(data, record.id),
        key_path=resolve_key_path(args.key_file),
    )
    if value is None:
        raise VaultError(f"no value stored for {record.id}.{field.path}")
    if field.secret and not args.allow_secret_stdout:
        raise VaultError(
            "refusing to print a secret field to stdout without --allow-secret-stdout"
        )
    end = "" if args.no_newline else "\n"
    print(value, end=end)
    return 0


def cmd_exec(args: argparse.Namespace) -> int:
    contract = load_contract(Path(args.contract))
    record = get_record(contract, args.record)
    mappings = [split_assignment(item, "ENV_NAME=FIELD_PATH") for item in args.env]
    if not mappings:
        raise VaultError("provide at least one --env ENV_NAME=FIELD_PATH mapping")

    child_command = list(args.child_command)
    if child_command and child_command[0] == "--":
        child_command = child_command[1:]
    if not child_command:
        raise VaultError("provide a child command after --")

    data = load_data_file(Path(args.data))
    record_data = get_record_data(data, record.id)
    key_path = resolve_key_path(args.key_file)

    child_env = os.environ.copy()
    for env_name, field_path in mappings:
        field = get_field_by_path(record, field_path)
        value = resolve_field_value(record, field, record_data, key_path)
        if value is None:
            raise VaultError(f"no value stored for {record.id}.{field.path}")
        child_env[env_name] = value

    completed = subprocess.run(child_command, env=child_env, check=False)
    return int(completed.returncode)


def cmd_panel(args: argparse.Namespace) -> int:
    if args.timeout_seconds < 0:
        raise VaultError("--timeout-seconds must be >= 0")
    if not is_loopback_host(args.host) and not args.allow_remote:
        raise VaultError(
            "refusing to expose the HTTP panel outside loopback without --allow-remote"
        )

    contract = load_contract(Path(args.contract))
    data_path = Path(args.data).expanduser().resolve()
    key_path = resolve_key_path(args.key_file)
    state = PanelState(
        contract=contract,
        data_path=data_path,
        key_path=key_path,
        static_dir=Path(__file__).resolve().parent.parent / "assets" / "panel",
        token=secrets.token_urlsafe(24),
    )

    server = CredentialVaultServer((args.host, args.port), CredentialVaultHandler, state)
    host, port = server.server_address[:2]
    url = f"http://{host}:{port}/?token={state.token}"
    print(url)
    print(f"contract {contract.path}")
    print(f"data {data_path}")
    if args.open:
        webbrowser.open(url)

    serve_thread = threading.Thread(target=server.serve_forever, daemon=True)
    serve_thread.start()

    try:
        if args.timeout_seconds == 0:
            serve_thread.join()
            return 0

        if state.save_event.wait(timeout=args.timeout_seconds):
            record_id = state.last_saved_record_id or "record"
            print(f"saved {record_id} via panel")
            return 0

        print(
            "credential-vault: panel timed out after "
            f"{args.timeout_seconds} seconds without a save"
        )
    finally:
        server.shutdown()
        server.server_close()
        serve_thread.join(timeout=5)

    if args.no_cli_fallback:
        return 124

    updated_records = run_cli_wizard(
        contract=contract,
        data_path=data_path,
        key_path=key_path,
        required_only=True,
        reason="panel-timeout",
    )
    if updated_records:
        print(f"updated {', '.join(updated_records)} in {data_path}")
    else:
        print("no changes")
    return 0


def run_cli_wizard(
    contract: VaultContract,
    data_path: Path,
    key_path: Path,
    record_id: str | None = None,
    required_only: bool = False,
    reason: str = "manual",
) -> list[str]:
    if reason == "panel-timeout":
        print("credential-vault: switching to terminal prompts")
        if required_only:
            print(
                "credential-vault: fallback prompts only required fields; "
                "run `credential-vault prompt` for a full edit pass"
            )

    records = [get_record(contract, record_id)] if record_id else list(contract.records)
    updated_records: list[str] = []

    for record in records:
        if record_id is None and len(records) > 1:
            default_edit = should_edit_record_in_wizard(
                record=record,
                data_path=data_path,
                key_path=key_path,
            )
            prompt = "Y/n" if default_edit else "y/N"
            choice = input(f"Edit {record.id} ({record.title})? [{prompt}]: ").strip().lower()
            if not interpret_yes_no(choice, default_edit):
                continue

        if prompt_record_fields(
            record=record,
            data_path=data_path,
            key_path=key_path,
            required_only=required_only,
        ):
            updated_records.append(record.id)

    return updated_records


def should_edit_record_in_wizard(record: RecordSpec, data_path: Path, key_path: Path) -> bool:
    data = load_data_file(data_path)
    record_data = get_record_data(data, record.id)
    has_any_value = False
    for field in record.fields:
        value = resolve_field_value(record, field, record_data, key_path)
        if value is not None:
            has_any_value = True
        if field.required and value is None:
            return True
    return not has_any_value


def interpret_yes_no(choice: str, default: bool) -> bool:
    if not choice:
        return default
    if choice in {"y", "yes", "s", "sim"}:
        return True
    if choice in {"n", "no", "nao", "não"}:
        return False
    return default


def prompt_record_fields(
    record: RecordSpec,
    data_path: Path,
    key_path: Path,
    required_only: bool = False,
) -> bool:
    data = load_data_file(data_path)
    record_data = get_record_data(data, record.id)
    fields = [field for field in record.fields if not required_only or field.required]
    if not fields:
        print(f"[{record.id}] no matching fields to prompt")
        return False

    print()
    print(f"[{record.id}] {record.title}")
    if record.description:
        print(record.description)

    updates: dict[str, str] = {}
    clears: set[str] = set()

    for field in fields:
        current_value = resolve_field_value(record, field, record_data, key_path)
        action = prompt_field_value(record, field, current_value)
        if action is _KEEP:
            continue
        if action is _CLEAR:
            clears.add(field.path)
            continue
        updates[field.path] = action

    if not updates and not clears:
        return False

    apply_record_changes(
        record=record,
        data_path=data_path,
        key_path=key_path,
        updates=updates,
        clears=clears,
    )
    return True


_KEEP = object()
_CLEAR = object()


def prompt_field_value(record: RecordSpec, field: FieldSpec, current_value: str | None) -> object:
    while True:
        if field.help_text:
            print(f"  {field.help_text}")
        if field.kind == "select" and field.options:
            options = ", ".join(option["value"] for option in field.options)
            print(f"  options: {options}")

        if field.kind in {"textarea", "ssh-private-key"}:
            raw_value = prompt_multiline_field(record, field, current_value)
            if raw_value is _KEEP or raw_value is _CLEAR:
                return raw_value
        else:
            prompt = build_single_line_prompt(record, field, current_value)
            raw_value = getpass.getpass(prompt) if field.secret else input(prompt)
            if not raw_value.strip():
                if current_value is not None:
                    return _KEEP
                if field.required:
                    print(f"credential-vault: {record.id}.{field.path} is required")
                    continue
                return _KEEP
            if raw_value.strip() == "-":
                if field.required:
                    print(f"credential-vault: {record.id}.{field.path} is required")
                    continue
                return _CLEAR

        try:
            normalized = normalize_input_value(field, str(raw_value))
            validate_field_value(field, normalized)
        except VaultError as exc:
            print(f"credential-vault: {exc}")
            continue

        if normalized is None:
            if current_value is not None:
                return _KEEP
            if field.required:
                print(f"credential-vault: {record.id}.{field.path} is required")
                continue
            return _KEEP

        return str(raw_value)


def build_single_line_prompt(
    record: RecordSpec,
    field: FieldSpec,
    current_value: str | None,
) -> str:
    base = f"{record.id}.{field.path}"
    flags: list[str] = []
    if field.required:
        flags.append("required")
    if field.secret:
        flags.append("secret")
    if current_value is not None:
        flags.append("stored" if field.secret else f"current={current_value}")
        action_hint = "Enter=keep, -=clear"
    else:
        action_hint = "-=clear" if not field.required else "required"
    if flags:
        base += f" ({', '.join(flags)})"
    return f"{base} [{action_hint}]: "


def prompt_multiline_field(
    record: RecordSpec,
    field: FieldSpec,
    current_value: str | None,
) -> object:
    base = f"{record.id}.{field.path}"
    if current_value is not None:
        print(f"{base} (multiline, Enter=keep, -=clear, @/path=load file, <<=paste)")
    else:
        print(f"{base} (multiline, @/path=load file, <<=paste)")

    choice = input("> ").strip()
    if not choice:
        if current_value is not None:
            return _KEEP
        if field.required:
            print(f"credential-vault: {record.id}.{field.path} is required")
            return prompt_multiline_field(record, field, current_value)
        return _KEEP
    if choice == "-":
        if field.required:
            print(f"credential-vault: {record.id}.{field.path} is required")
            return prompt_multiline_field(record, field, current_value)
        return _CLEAR
    if choice.startswith("@"):
        source_path = Path(choice[1:]).expanduser().resolve()
        if not source_path.exists():
            print(f"credential-vault: value file not found: {source_path}")
            return prompt_multiline_field(record, field, current_value)
        return source_path.read_text()
    if choice in {"<<", "paste"}:
        print("Paste lines below and finish with a single dot on its own line.")
        lines: list[str] = []
        while True:
            line = input()
            if line == ".":
                break
            lines.append(line)
        return "\n".join(lines)
    return choice


def load_contract(path: Path) -> VaultContract:
    resolved = path.expanduser().resolve()
    if not resolved.exists():
        raise VaultError(f"contract file not found: {resolved}")
    try:
        raw = yaml.safe_load(resolved.read_text()) or {}
    except yaml.YAMLError as exc:
        raise VaultError(f"invalid contract YAML: {exc}") from exc

    if not isinstance(raw, dict):
        raise VaultError("contract root must be a YAML mapping")

    version = raw.get("version", 1)
    if not isinstance(version, int) or version < 1:
        raise VaultError("contract version must be a positive integer")

    vault = raw.get("vault")
    if not isinstance(vault, dict):
        raise VaultError("contract must include a vault mapping")
    vault_id = require_identifier(vault.get("id"), "vault.id", RECORD_ID_PATTERN)
    title = require_non_empty_string(vault.get("title"), "vault.title")
    description = normalize_optional_string(vault.get("description"))

    records_raw = raw.get("records")
    if not isinstance(records_raw, dict) or not records_raw:
        raise VaultError("contract must include a non-empty records mapping")

    records: list[RecordSpec] = []
    for record_id, record_raw in records_raw.items():
        if not isinstance(record_raw, dict):
            raise VaultError(f"record {record_id!r} must be a mapping")
        normalized_record_id = require_identifier(record_id, f"records.{record_id}", RECORD_ID_PATTERN)
        title = require_non_empty_string(
            record_raw.get("title", normalized_record_id),
            f"records.{record_id}.title",
        )
        description = normalize_optional_string(record_raw.get("description"))
        fields_raw = record_raw.get("fields")
        if not isinstance(fields_raw, list) or not fields_raw:
            raise VaultError(f"record {record_id!r} must define a non-empty fields list")

        seen_field_ids: set[str] = set()
        seen_paths: set[str] = set()
        fields: list[FieldSpec] = []
        for index, field_raw in enumerate(fields_raw):
            if not isinstance(field_raw, dict):
                raise VaultError(f"field #{index + 1} in record {record_id!r} must be a mapping")
            field_id = require_identifier(
                field_raw.get("id"),
                f"records.{record_id}.fields[{index}].id",
                FIELD_ID_PATTERN,
            )
            if field_id in seen_field_ids:
                raise VaultError(f"record {record_id!r} repeats field id {field_id!r}")
            seen_field_ids.add(field_id)

            field_path = require_path(
                field_raw.get("path"),
                f"records.{record_id}.fields[{index}].path",
            )
            if field_path in seen_paths:
                raise VaultError(f"record {record_id!r} repeats field path {field_path!r}")
            seen_paths.add(field_path)

            kind = str(field_raw.get("kind", "text")).strip()
            if kind not in SUPPORTED_KINDS:
                supported = ", ".join(sorted(SUPPORTED_KINDS))
                raise VaultError(
                    f"field {record_id}.{field_id} has unsupported kind {kind!r}; "
                    f"supported kinds: {supported}"
                )

            secret = field_raw.get("secret")
            if secret is None:
                secret = kind in SECRET_KINDS
            if not isinstance(secret, bool):
                raise VaultError(f"field {record_id}.{field_id} secret must be true or false")

            required = field_raw.get("required", False)
            if not isinstance(required, bool):
                raise VaultError(f"field {record_id}.{field_id} required must be true or false")

            label = require_non_empty_string(
                field_raw.get("label", field_id.replace("-", " ").replace("_", " ").title()),
                f"records.{record_id}.fields[{index}].label",
            )

            validation = field_raw.get("validation") or {}
            if not isinstance(validation, dict):
                raise VaultError(f"field {record_id}.{field_id} validation must be a mapping")

            options = normalize_options(record_id, field_id, kind, field_raw.get("options"))
            usage = field_raw.get("usage") or {}
            if not isinstance(usage, dict):
                raise VaultError(f"field {record_id}.{field_id} usage must be a mapping")

            fields.append(
                FieldSpec(
                    id=field_id,
                    path=field_path,
                    label=label,
                    kind=kind,
                    secret=secret,
                    required=required,
                    help_text=normalize_optional_string(field_raw.get("help")),
                    placeholder=normalize_optional_string(field_raw.get("placeholder")),
                    validation=validation,
                    options=options,
                    usage=usage,
                )
            )

        records.append(
            RecordSpec(
                id=normalized_record_id,
                title=title,
                description=description,
                fields=tuple(fields),
            )
        )

    return VaultContract(
        path=resolved,
        version=version,
        vault_id=vault_id,
        title=require_non_empty_string(vault.get("title"), "vault.title"),
        description=normalize_optional_string(vault.get("description")),
        records=tuple(records),
    )


def normalize_options(
    record_id: str, field_id: str, kind: str, raw_options: Any
) -> list[dict[str, str]]:
    if raw_options is None:
        return []
    if kind != "select":
        raise VaultError(f"field {record_id}.{field_id} defines options but is not a select")
    if not isinstance(raw_options, list) or not raw_options:
        raise VaultError(f"field {record_id}.{field_id} options must be a non-empty list")

    normalized: list[dict[str, str]] = []
    for index, option in enumerate(raw_options):
        if isinstance(option, str):
            value = option
            label = option
        elif isinstance(option, dict):
            value = require_non_empty_string(
                option.get("value"),
                f"field {record_id}.{field_id} option[{index}].value",
            )
            label = require_non_empty_string(
                option.get("label", value),
                f"field {record_id}.{field_id} option[{index}].label",
            )
        else:
            raise VaultError(f"field {record_id}.{field_id} option[{index}] must be a string or mapping")
        normalized.append({"value": value, "label": label})
    return normalized


def require_identifier(value: Any, field_name: str, pattern: re.Pattern[str]) -> str:
    if not isinstance(value, str) or not value.strip():
        raise VaultError(f"{field_name} must be a non-empty string")
    normalized = value.strip()
    if not pattern.match(normalized):
        raise VaultError(f"{field_name} is invalid: {normalized!r}")
    return normalized


def require_path(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise VaultError(f"{field_name} must be a non-empty string")
    normalized = value.strip()
    parts = normalized.split(".")
    if not parts or any(not PATH_SEGMENT_PATTERN.match(part) for part in parts):
        raise VaultError(f"{field_name} must use dot paths like auth.password")
    return normalized


def require_non_empty_string(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise VaultError(f"{field_name} must be a non-empty string")
    return value.strip()


def normalize_optional_string(value: Any) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise VaultError("optional text fields must be strings when present")
    return value.strip()


def resolve_key_path(raw_path: str | None) -> Path:
    if raw_path:
        return Path(raw_path).expanduser().resolve()
    env_path = os.environ.get("CREDENTIAL_VAULT_KEY_FILE")
    if env_path:
        return Path(env_path).expanduser().resolve()
    codex_home = Path(os.environ.get("CODEX_HOME", Path.home() / ".codex")).expanduser()
    return (codex_home / "config" / "credential-vault" / "master.key").resolve()


def is_loopback_host(host: str) -> bool:
    normalized = host.strip().lower()
    if normalized == "localhost":
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


def ensure_key_file(path: Path) -> bool:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        os.chmod(path, 0o600)
        return False
    path.write_bytes(Fernet.generate_key())
    os.chmod(path, 0o600)
    return True


def get_fernet(path: Path, *, create_if_missing: bool = True) -> Fernet:
    if create_if_missing:
        ensure_key_file(path)
    elif not path.exists():
        raise VaultError(f"encryption key not found: {path}")
    return Fernet(path.read_bytes().strip())


def load_data_file(path: Path) -> dict[str, Any]:
    resolved = path.expanduser().resolve()
    if not resolved.exists():
        return {"version": 1, "records": {}}
    try:
        raw = yaml.safe_load(resolved.read_text()) or {}
    except yaml.YAMLError as exc:
        raise VaultError(f"invalid data YAML: {exc}") from exc
    if not isinstance(raw, dict):
        raise VaultError("data file root must be a YAML mapping")
    records = raw.get("records")
    if records is None:
        raw["records"] = {}
    elif not isinstance(records, dict):
        raise VaultError("data file records must be a YAML mapping")
    return raw


def save_data_file(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(
        "w",
        encoding="utf-8",
        dir=str(path.parent),
        delete=False,
    ) as handle:
        yaml.safe_dump(payload, handle, sort_keys=False, allow_unicode=True)
        temp_path = Path(handle.name)
    temp_path.replace(path)
    os.chmod(path, 0o600)


def get_record(contract: VaultContract, record_id: str) -> RecordSpec:
    record = contract.records_by_id.get(record_id)
    if record is None:
        available = ", ".join(sorted(contract.records_by_id))
        raise VaultError(f"unknown record {record_id!r}; available: {available}")
    return record


def get_field_by_path(record: RecordSpec, field_path: str) -> FieldSpec:
    field = record.fields_by_path.get(field_path)
    if field is None:
        available = ", ".join(sorted(record.fields_by_path))
        raise VaultError(f"unknown field path {field_path!r}; available: {available}")
    return field


def split_assignment(raw_value: str, label: str) -> tuple[str, str]:
    if "=" not in raw_value:
        raise VaultError(f"expected {label}, got {raw_value!r}")
    key, value = raw_value.split("=", 1)
    key = key.strip()
    if not key:
        raise VaultError(f"expected {label}, got {raw_value!r}")
    return key, value


def get_record_data(data: dict[str, Any], record_id: str) -> dict[str, Any]:
    records = data.setdefault("records", {})
    record_data = records.setdefault(record_id, {})
    if not isinstance(record_data, dict):
        raise VaultError(f"data file record {record_id!r} must be a mapping")
    return record_data


def get_nested_value(mapping: dict[str, Any], path: str) -> Any:
    current: Any = mapping
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def set_nested_value(mapping: dict[str, Any], path: str, value: Any) -> None:
    parts = path.split(".")
    current = mapping
    for part in parts[:-1]:
        next_value = current.get(part)
        if next_value is None:
            next_value = {}
            current[part] = next_value
        if not isinstance(next_value, dict):
            raise VaultError(f"cannot nest under scalar path segment {part!r}")
        current = next_value
    current[parts[-1]] = value


def delete_nested_value(mapping: dict[str, Any], path: str) -> None:
    parts = path.split(".")
    stack: list[tuple[dict[str, Any], str]] = []
    current = mapping
    for part in parts[:-1]:
        next_value = current.get(part)
        if not isinstance(next_value, dict):
            return
        stack.append((current, part))
        current = next_value
    current.pop(parts[-1], None)
    while stack:
        parent, part = stack.pop()
        child = parent.get(part)
        if isinstance(child, dict) and not child:
            parent.pop(part, None)
        else:
            break


def apply_record_changes(
    record: RecordSpec,
    data_path: Path,
    key_path: Path,
    updates: dict[str, str],
    clears: set[str],
) -> None:
    normalized_updates: dict[str, str] = {}
    for field_path, value in updates.items():
        field = get_field_by_path(record, field_path)
        normalized_updates[field.path] = value

    normalized_clears = {get_field_by_path(record, field_path).path for field_path in clears}
    if normalized_updates.keys() & normalized_clears:
        collision = sorted(normalized_updates.keys() & normalized_clears)[0]
        raise VaultError(f"field {collision!r} cannot be set and cleared in the same call")

    data = load_data_file(data_path)
    record_data = get_record_data(data, record.id)
    fernet = get_fernet(key_path)

    for field in record.fields:
        if field.path in normalized_clears:
            delete_nested_value(record_data, field.path)
            continue

        if field.path not in normalized_updates:
            continue

        raw_value = normalized_updates[field.path]
        normalized_value = normalize_input_value(field, raw_value)
        validate_field_value(field, normalized_value)

        if normalized_value is None:
            delete_nested_value(record_data, field.path)
            continue

        stored_value: Any = normalized_value
        if field.secret:
            stored_value = {"enc": fernet.encrypt(normalized_value.encode("utf-8")).decode("ascii")}
        set_nested_value(record_data, field.path, stored_value)

    enforce_required_fields(record, record_data, key_path)
    save_data_file(data_path, data)


def normalize_input_value(field: FieldSpec, raw_value: str) -> str | None:
    trimmed = raw_value.strip()
    if field.kind == "textarea" or field.kind == "ssh-private-key":
        if not raw_value.strip():
            return None
        return raw_value.rstrip("\n")
    if not trimmed:
        return None
    return trimmed


def validate_field_value(field: FieldSpec, value: str | None) -> None:
    if value is None:
        if field.required:
            raise VaultError(f"{field.path} is required")
        return

    rules = field.validation

    if field.kind == "email" and not EMAIL_PATTERN.match(value):
        raise VaultError(f"{field.path} must be a valid email address")

    if field.kind == "url":
        parsed = urlparse(value)
        if not parsed.scheme or not parsed.netloc:
            raise VaultError(f"{field.path} must be a valid URL")

    if field.kind == "number":
        try:
            numeric_value = float(value)
        except ValueError as exc:
            raise VaultError(f"{field.path} must be numeric") from exc
        minimum = rules.get("min")
        maximum = rules.get("max")
        if minimum is not None and numeric_value < float(minimum):
            raise VaultError(f"{field.path} must be >= {minimum}")
        if maximum is not None and numeric_value > float(maximum):
            raise VaultError(f"{field.path} must be <= {maximum}")

    if field.kind == "otp":
        digits = rules.get("digits", 6)
        if not value.isdigit() or len(value) != int(digits):
            raise VaultError(f"{field.path} must be exactly {digits} digits")

    if field.kind == "ssh-private-key":
        if "BEGIN" not in value or "PRIVATE KEY" not in value:
            raise VaultError(f"{field.path} must look like a private key block")

    if field.kind == "select":
        valid_values = {option["value"] for option in field.options}
        if value not in valid_values:
            raise VaultError(f"{field.path} must be one of: {', '.join(sorted(valid_values))}")

    min_length = rules.get("min_length")
    if min_length is not None and len(value) < int(min_length):
        raise VaultError(f"{field.path} must be at least {min_length} characters")

    max_length = rules.get("max_length")
    if max_length is not None and len(value) > int(max_length):
        raise VaultError(f"{field.path} must be at most {max_length} characters")

    pattern = rules.get("pattern")
    if pattern and not re.search(str(pattern), value):
        raise VaultError(f"{field.path} does not match the required pattern")


def enforce_required_fields(record: RecordSpec, record_data: dict[str, Any], key_path: Path) -> None:
    for field in record.fields:
        if not field.required:
            continue
        value = resolve_field_value(record, field, record_data, key_path)
        if value is None:
            raise VaultError(f"{record.id}.{field.path} is required")


def resolve_field_value(
    contract_record: RecordSpec,
    field: FieldSpec,
    record_data: dict[str, Any],
    key_path: Path,
) -> str | None:
    if field.path not in contract_record.fields_by_path:
        raise VaultError(f"field {field.path!r} is not part of record {contract_record.id!r}")

    stored = get_nested_value(record_data, field.path)
    if stored is None:
        return None
    if field.secret:
        if not isinstance(stored, dict) or "enc" not in stored:
            raise VaultError(f"secret field {contract_record.id}.{field.path} is malformed in data file")
        try:
            decrypted = get_fernet(key_path, create_if_missing=False).decrypt(
                str(stored["enc"]).encode("ascii")
            )
        except InvalidToken as exc:
            raise VaultError(
                f"could not decrypt {contract_record.id}.{field.path}; check the key file"
            ) from exc
        return decrypted.decode("utf-8")

    if isinstance(stored, (str, int, float, bool)):
        return str(stored)
    raise VaultError(f"field {contract_record.id}.{field.path} is malformed in data file")


def build_record_snapshot(
    record: RecordSpec, record_data: dict[str, Any], key_path: Path
) -> dict[str, Any]:
    fields: list[dict[str, Any]] = []
    for field in record.fields:
        stored = get_nested_value(record_data, field.path)
        if field.secret:
            value = ""
            has_value = bool(stored)
        else:
            value = resolve_field_value(record, field, record_data, key_path) or ""
            has_value = bool(value)
        fields.append(
            {
                "id": field.id,
                "path": field.path,
                "label": field.label,
                "kind": field.kind,
                "secret": field.secret,
                "required": field.required,
                "help": field.help_text,
                "placeholder": field.placeholder,
                "validation": field.validation,
                "options": field.options,
                "usage": field.usage,
                "value": value,
                "hasValue": has_value,
            }
        )
    return {
        "id": record.id,
        "title": record.title,
        "description": record.description,
        "fields": fields,
    }


class CredentialVaultServer(ThreadingHTTPServer):
    def __init__(
        self,
        server_address: tuple[str, int],
        handler_class: type[BaseHTTPRequestHandler],
        state: PanelState,
    ) -> None:
        super().__init__(server_address, handler_class)
        self.state = state


class CredentialVaultHandler(BaseHTTPRequestHandler):
    server: CredentialVaultServer

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/":
            self.serve_static("index.html", "text/html; charset=utf-8")
            return
        if parsed.path == "/app.js":
            self.serve_static("app.js", "application/javascript; charset=utf-8")
            return
        if parsed.path == "/styles.css":
            self.serve_static("styles.css", "text/css; charset=utf-8")
            return
        if parsed.path == "/api/bootstrap":
            self.require_token(parsed)
            payload = self.build_bootstrap_payload()
            self.send_json(payload)
            return
        self.send_error(HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/api/save":
            self.require_token(parsed)
            payload = self.read_json_body()
            response = self.handle_save(payload)
            self.send_json(response)
            return
        self.send_error(HTTPStatus.NOT_FOUND)

    def serve_static(self, name: str, content_type: str) -> None:
        target = self.server.state.static_dir / name
        if not target.exists():
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        body = target.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_security_headers()
        self.end_headers()
        self.wfile.write(body)

    def require_token(self, parsed: Any) -> None:
        provided = self.headers.get("X-Credential-Vault-Token")
        if not provided:
            params = parse_qs(parsed.query or "")
            provided = params.get("token", [""])[0]
        if provided != self.server.state.token:
            raise VaultHttpError(HTTPStatus.FORBIDDEN, "invalid token")

    def read_json_body(self) -> dict[str, Any]:
        content_length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(content_length)
        try:
            payload = json.loads(body or b"{}")
        except json.JSONDecodeError as exc:
            raise VaultHttpError(HTTPStatus.BAD_REQUEST, f"invalid JSON: {exc}") from exc
        if not isinstance(payload, dict):
            raise VaultHttpError(HTTPStatus.BAD_REQUEST, "JSON body must be an object")
        return payload

    def build_bootstrap_payload(self) -> dict[str, Any]:
        state = self.server.state
        data = load_data_file(state.data_path)
        return {
            "vault": {
                "id": state.contract.vault_id,
                "title": state.contract.title,
                "description": state.contract.description,
                "contractPath": str(state.contract.path),
                "dataPath": str(state.data_path),
            },
            "records": [
                build_record_snapshot(
                    record,
                    get_record_data(data, record.id),
                    state.key_path,
                )
                for record in state.contract.records
            ],
        }

    def handle_save(self, payload: dict[str, Any]) -> dict[str, Any]:
        state = self.server.state
        record_id = payload.get("recordId")
        if not isinstance(record_id, str):
            raise VaultHttpError(HTTPStatus.BAD_REQUEST, "recordId is required")
        record = get_record(state.contract, record_id)

        values = payload.get("values") or {}
        clear_ids = payload.get("clear") or []
        if not isinstance(values, dict):
            raise VaultHttpError(HTTPStatus.BAD_REQUEST, "values must be an object")
        if not isinstance(clear_ids, list):
            raise VaultHttpError(HTTPStatus.BAD_REQUEST, "clear must be an array")

        updates: dict[str, str] = {}
        for field_id, value in values.items():
            if not isinstance(field_id, str):
                raise VaultHttpError(HTTPStatus.BAD_REQUEST, "field ids must be strings")
            field = record.fields_by_id.get(field_id)
            if field is None:
                raise VaultHttpError(HTTPStatus.BAD_REQUEST, f"unknown field id {field_id!r}")
            if not isinstance(value, str):
                raise VaultHttpError(
                    HTTPStatus.BAD_REQUEST,
                    f"value for field {field_id!r} must be a string",
                )
            updates[field.path] = value

        clears: set[str] = set()
        for field_id in clear_ids:
            if not isinstance(field_id, str):
                raise VaultHttpError(HTTPStatus.BAD_REQUEST, "clear field ids must be strings")
            field = record.fields_by_id.get(field_id)
            if field is None:
                raise VaultHttpError(HTTPStatus.BAD_REQUEST, f"unknown field id {field_id!r}")
            clears.add(field.path)

        try:
            apply_record_changes(
                record=record,
                data_path=state.data_path,
                key_path=state.key_path,
                updates=updates,
                clears=clears,
            )
        except VaultError as exc:
            raise VaultHttpError(HTTPStatus.UNPROCESSABLE_ENTITY, str(exc)) from exc

        data = load_data_file(state.data_path)
        state.save_event.set()
        state.last_saved_record_id = record.id
        return {
            "ok": True,
            "record": build_record_snapshot(
                record,
                get_record_data(data, record.id),
                state.key_path,
            ),
        }

    def send_json(self, payload: dict[str, Any], status: int = HTTPStatus.OK) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_security_headers()
        self.end_headers()
        self.wfile.write(body)

    def send_security_headers(self) -> None:
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'self'; base-uri 'none'; frame-ancestors 'none'")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")

    def log_message(self, format: str, *args: Any) -> None:
        return

    def handle_one_request(self) -> None:
        try:
            super().handle_one_request()
        except VaultHttpError as exc:
            self.send_json({"error": exc.message}, status=exc.status)


class VaultHttpError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


if __name__ == "__main__":
    sys.exit(main())

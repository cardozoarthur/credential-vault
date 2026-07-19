"""Black-box security and portability tests for the credential-vault CLI."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit
from urllib.request import Request, urlopen


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
CLI = (
    REPOSITORY_ROOT
    / "skills"
    / "credential-vault"
    / "scripts"
    / "credential_vault.py"
)
WRAPPER = CLI.with_name("credential-vault")


class CredentialVaultCliTests(unittest.TestCase):
    """Exercise the public CLI without importing implementation internals."""

    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)

        self.workspace = Path(self.temporary_directory.name)
        self.contract_path = self.workspace / "test.contract.yaml"
        self.data_path = self.workspace / "test.data.yaml"
        self.key_path = self.workspace / "keys" / "master.key"
        self.codex_home = self.workspace / "codex-home"
        self.contract_path.write_text(self.valid_contract(), encoding="utf-8")

        self.environment = os.environ.copy()
        self.environment["CODEX_HOME"] = str(self.codex_home)
        self.environment["PYTHONUTF8"] = "1"
        self.environment.pop("CREDENTIAL_VAULT_KEY_FILE", None)

    @staticmethod
    def valid_contract() -> str:
        return textwrap.dedent(
            """\
            version: 1
            vault:
              id: public-test-vault
              title: Cofre portátil de teste
              description: Contrato público sem valores sensíveis.
            records:
              demo:
                title: Credencial de demonstração
                description: Somente valores falsos usados pela suíte automatizada.
                fields:
                  - id: label
                    path: profile.label
                    label: Nome visível
                    kind: text
                    secret: false
                  - id: token
                    path: auth.token
                    label: Token falso
                    kind: password
                    secret: true
            """
        )

    def run_cli(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        self.assertTrue(CLI.is_file(), f"credential-vault CLI not found at {CLI}")
        return subprocess.run(
            [sys.executable, str(CLI), *map(str, arguments)],
            cwd=REPOSITORY_ROOT,
            env=self.environment,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
            timeout=20,
        )

    def run_vault(
        self,
        command: str,
        *arguments: str,
        contract_path: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        contract_arguments = (
            command,
            "--contract",
            str(contract_path or self.contract_path),
        )
        if command in {"describe", "records"}:
            return self.run_cli(*contract_arguments, *arguments)
        return self.run_cli(
            *contract_arguments,
            "--data",
            str(self.data_path),
            "--key-file",
            str(self.key_path),
            *arguments,
        )

    def assert_succeeded(self, completed: subprocess.CompletedProcess[str]) -> None:
        self.assertEqual(
            completed.returncode,
            0,
            f"stdout:\n{completed.stdout}\nstderr:\n{completed.stderr}",
        )

    def set_values(self, *assignments: str) -> subprocess.CompletedProcess[str]:
        arguments: list[str] = ["--record", "demo"]
        for assignment in assignments:
            arguments.extend(("--value", assignment))
        completed = self.run_vault("set", *arguments)
        self.assert_succeeded(completed)
        return completed

    def test_help_and_describe_do_not_create_secret_files(self) -> None:
        help_result = self.run_cli("--help")
        self.assert_succeeded(help_result)
        self.assertIn("without printing secrets by default", help_result.stdout)

        describe_result = self.run_vault("describe")
        self.assert_succeeded(describe_result)
        payload = json.loads(describe_result.stdout)

        self.assertEqual(payload["vault"]["title"], "Cofre portátil de teste")
        self.assertEqual(payload["records"][0]["id"], "demo")
        token_metadata = payload["records"][0]["fields"][1]
        self.assertEqual(token_metadata["path"], "auth.token")
        self.assertTrue(token_metadata["secret"])
        self.assertFalse(self.data_path.exists())
        self.assertFalse(self.key_path.exists())
        self.assertFalse(self.codex_home.exists())

    def test_bash_wrapper_works_without_an_executable_bit(self) -> None:
        environment = self.environment.copy()
        environment["CREDENTIAL_VAULT_PYTHON"] = sys.executable
        completed = subprocess.run(
            ["bash", str(WRAPPER), "--help"],
            cwd=REPOSITORY_ROOT,
            env=environment,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
            timeout=20,
        )

        self.assert_succeeded(completed)
        self.assertIn("without printing secrets by default", completed.stdout)

    def test_secret_is_encrypted_at_rest(self) -> None:
        fake_secret = "fake-test-secret-Árvore-123!"
        self.set_values(f"auth.token={fake_secret}")

        serialized_data = self.data_path.read_text(encoding="utf-8")
        serialized_key = self.key_path.read_text(encoding="ascii")
        self.assertNotIn(fake_secret, serialized_data)
        self.assertNotIn(fake_secret, serialized_key)
        self.assertRegex(serialized_data, r"enc:\s+gAAAA")

        resolved = self.run_vault(
            "resolve",
            "--record",
            "demo",
            "--field",
            "auth.token",
            "--allow-secret-stdout",
        )
        self.assert_succeeded(resolved)
        self.assertEqual(resolved.stdout, f"{fake_secret}\n")

    @unittest.skipUnless(os.name == "posix", "POSIX permission bits are required")
    def test_key_and_data_files_use_mode_0600(self) -> None:
        self.set_values("auth.token=fake-mode-test-secret")

        self.assertEqual(stat.S_IMODE(self.key_path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.data_path.stat().st_mode), 0o600)

    def test_secret_stdout_requires_explicit_opt_in(self) -> None:
        fake_secret = "fake-refusal-test-secret"
        self.set_values(f"auth.token={fake_secret}")

        refused = self.run_vault(
            "resolve",
            "--record",
            "demo",
            "--field",
            "auth.token",
        )

        self.assertEqual(refused.returncode, 1)
        self.assertEqual(refused.stdout, "")
        self.assertIn(
            "refusing to print a secret field to stdout without --allow-secret-stdout",
            refused.stderr,
        )
        self.assertNotIn(fake_secret, refused.stderr)
        self.assertNotIn("Traceback", refused.stderr)

    def test_non_secret_unicode_value_round_trips(self) -> None:
        unicode_value = "Gráfica São João — edição 東京 🖨️"
        self.set_values(f"profile.label={unicode_value}")

        self.assertIn(
            unicode_value,
            self.data_path.read_text(encoding="utf-8"),
        )

        resolved = self.run_vault(
            "resolve",
            "--record",
            "demo",
            "--field",
            "profile.label",
        )

        self.assert_succeeded(resolved)
        self.assertEqual(resolved.stdout, f"{unicode_value}\n")

    def test_exec_injects_secret_and_non_secret_environment_values(self) -> None:
        fake_secret = "fake-exec-test-secret"
        unicode_value = "Operação gráfica — São Luís"
        self.set_values(
            f"auth.token={fake_secret}",
            f"profile.label={unicode_value}",
        )
        child_source = textwrap.dedent(
            f"""\
            import os
            import sys

            secret_ok = os.environ.get("VAULT_TEST_SECRET") == {fake_secret!r}
            label_ok = os.environ.get("VAULT_TEST_LABEL") == {unicode_value!r}
            if not (secret_ok and label_ok):
                sys.exit(73)
            print("environment-injection-ok")
            """
        )

        executed = self.run_vault(
            "exec",
            "--record",
            "demo",
            "--env",
            "VAULT_TEST_SECRET=auth.token",
            "--env",
            "VAULT_TEST_LABEL=profile.label",
            "--",
            sys.executable,
            "-c",
            child_source,
        )

        self.assert_succeeded(executed)
        self.assertEqual(executed.stdout, "environment-injection-ok\n")
        self.assertNotIn(fake_secret, executed.stdout)
        self.assertNotIn(fake_secret, executed.stderr)

    def test_missing_key_is_not_recreated_during_secret_resolution(self) -> None:
        self.set_values("auth.token=fake-missing-key-secret")
        self.key_path.unlink()

        completed = self.run_vault(
            "resolve",
            "--record",
            "demo",
            "--field",
            "auth.token",
            "--allow-secret-stdout",
        )

        self.assertEqual(completed.returncode, 1)
        self.assertIn("encryption key not found", completed.stderr)
        self.assertFalse(self.key_path.exists())
        self.assertNotIn("Traceback", completed.stderr)

    def test_panel_refuses_non_loopback_binding_without_opt_in(self) -> None:
        completed = self.run_vault(
            "panel",
            "--host",
            "0.0.0.0",
            "--timeout-seconds",
            "1",
            "--no-cli-fallback",
        )

        self.assertEqual(completed.returncode, 1)
        self.assertIn(
            "refusing to expose the HTTP panel outside loopback without --allow-remote",
            completed.stderr,
        )
        self.assertFalse(self.data_path.exists())
        self.assertFalse(self.key_path.exists())

    def test_panel_requires_token_and_sends_security_headers(self) -> None:
        environment = self.environment.copy()
        environment["PYTHONUNBUFFERED"] = "1"
        process = subprocess.Popen(
            [
                sys.executable,
                str(CLI),
                "panel",
                "--contract",
                str(self.contract_path),
                "--data",
                str(self.data_path),
                "--key-file",
                str(self.key_path),
                "--timeout-seconds",
                "0",
                "--no-cli-fallback",
            ],
            cwd=REPOSITORY_ROOT,
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        self.addCleanup(self.stop_process, process)

        self.assertIsNotNone(process.stdout)
        panel_url = process.stdout.readline().strip()
        parsed = urlsplit(panel_url)
        token = parse_qs(parsed.query)["token"][0]
        origin = f"{parsed.scheme}://{parsed.netloc}"

        with urlopen(panel_url, timeout=5) as response:
            self.assertEqual(response.status, 200)
            self.assertEqual(response.headers["Cache-Control"], "no-store")
            self.assertEqual(response.headers["Referrer-Policy"], "no-referrer")
            self.assertEqual(response.headers["X-Frame-Options"], "DENY")
            self.assertIn("frame-ancestors 'none'", response.headers["Content-Security-Policy"])

        with self.assertRaises(HTTPError) as missing_token:
            urlopen(f"{origin}/api/bootstrap", timeout=5)
        self.assertEqual(missing_token.exception.code, 403)

        request = Request(
            f"{origin}/api/bootstrap",
            headers={"X-Credential-Vault-Token": token},
        )
        with urlopen(request, timeout=5) as response:
            payload = json.load(response)
        self.assertEqual(payload["vault"]["id"], "public-test-vault")
        self.assertFalse(self.data_path.exists())
        self.assertFalse(self.key_path.exists())

    @staticmethod
    def stop_process(process: subprocess.Popen[str]) -> None:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        if process.stdout is not None:
            process.stdout.close()
        if process.stderr is not None:
            process.stderr.close()

    def test_invalid_contracts_fail_cleanly(self) -> None:
        invalid_contracts = {
            "non-mapping-root": (
                "- this is a list\n",
                "contract root must be a YAML mapping",
            ),
            "missing-vault": (
                textwrap.dedent(
                    """\
                    version: 1
                    records:
                      demo:
                        fields:
                          - id: name
                            path: profile.name
                    """
                ),
                "contract must include a vault mapping",
            ),
            "empty-records": (
                textwrap.dedent(
                    """\
                    version: 1
                    vault:
                      id: invalid-vault
                      title: Invalid vault
                    records: {}
                    """
                ),
                "contract must include a non-empty records mapping",
            ),
            "duplicate-path": (
                textwrap.dedent(
                    """\
                    version: 1
                    vault:
                      id: invalid-vault
                      title: Invalid vault
                    records:
                      demo:
                        fields:
                          - id: first
                            path: auth.value
                          - id: second
                            path: auth.value
                    """
                ),
                "repeats field path 'auth.value'",
            ),
            "unsupported-kind": (
                textwrap.dedent(
                    """\
                    version: 1
                    vault:
                      id: invalid-vault
                      title: Invalid vault
                    records:
                      demo:
                        fields:
                          - id: token
                            path: auth.token
                            kind: biometric
                    """
                ),
                "has unsupported kind 'biometric'",
            ),
        }

        for name, (contract_text, expected_error) in invalid_contracts.items():
            with self.subTest(name=name):
                contract_path = self.workspace / f"{name}.contract.yaml"
                contract_path.write_text(contract_text, encoding="utf-8")

                completed = self.run_vault("describe", contract_path=contract_path)

                self.assertEqual(completed.returncode, 1)
                self.assertEqual(completed.stdout, "")
                self.assertIn(expected_error, completed.stderr)
                self.assertNotIn("Traceback", completed.stderr)

        self.assertFalse(self.data_path.exists())
        self.assertFalse(self.key_path.exists())


if __name__ == "__main__":
    unittest.main()

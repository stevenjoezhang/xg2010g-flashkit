import contextlib
import io
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from xg2010g_flashkit import entrypoint, migration_cli
from xg2010g_flashkit.errors import SafetyError


class EntrypointTests(unittest.TestCase):
    def test_migration_commands_do_not_invoke_root_workflow(self):
        for command in ("prepare", "backup", "flash", "resume", "status", "verify"):
            with self.subTest(command=command), patch("xg2010g_flashkit.migration_cli.main", return_value=17) as migration:
                self.assertEqual(entrypoint.main([command, "--work-dir", "somewhere"]), 17)
                migration.assert_called_once_with([command, "--work-dir", "somewhere"])

    def test_root_aliases_keep_existing_root_cli_contract(self):
        for command, mapped in {"root": "root", "enable": "enable", "inspect": "inspect",
                                "root-status": "status", "verify-root": "verify"}.items():
            with self.subTest(command=command), patch("xg2010g_flashkit.cli.main", return_value=19) as root:
                self.assertEqual(entrypoint.main([command, "--work", "somewhere"]), 19)
                root.assert_called_once_with([mapped, "--work", "somewhere"])

    def test_help_displays_both_namespaces_without_running_them(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(entrypoint.main(["--help"]), 0)
        for name in ("backup", "flash", "root-status", "verify-root"):
            self.assertIn(name, output.getvalue())

    def test_resume_password_preservation_prompts_without_stock_connection(self):
        options = migration_cli.parser().parse_args(["resume", "--work-dir", "unused", "--preserve-password"])
        workspace = SimpleNamespace(path=Path("unused"))
        with patch("sys.stdin.isatty", return_value=True), patch("getpass.getpass", return_value="SyntheticPass2042"):
            connection_factory = migration_cli.Connections(workspace, options)
        self.assertEqual(options.stock_password, "SyntheticPass2042")
        self.assertEqual(connection_factory.password, "SyntheticPass2042")

    def test_noninteractive_preservation_requires_explicit_password_source(self):
        options = migration_cli.parser().parse_args(["resume", "--work-dir", "unused", "--preserve-password"])
        with patch("sys.stdin.isatty", return_value=False), self.assertRaises(SafetyError):
            migration_cli.Connections(SimpleNamespace(path=Path("unused")), options)

    def test_empty_preserved_password_stops_before_device_work(self):
        options = migration_cli.parser().parse_args(["flash", "--work-dir", "unused", "--preserve-password"])
        with patch("sys.stdin.isatty", return_value=True), patch("getpass.getpass", return_value=""), self.assertRaises(SafetyError):
            migration_cli.Connections(SimpleNamespace(path=Path("unused")), options)

    def test_status_never_constructs_workflow_or_requests_credentials(self):
        with tempfile.TemporaryDirectory() as directory, patch("xg2010g_flashkit.migration_cli.Workflow") as workflow:
            with patch("getpass.getpass") as secret, contextlib.redirect_stdout(io.StringIO()):
                result = migration_cli.main(["status", "--work-dir", directory])
            self.assertEqual(result, 0)
            workflow.assert_not_called()
            secret.assert_not_called()

    def test_root_status_accepts_unified_work_dir_without_network(self):
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(entrypoint.main(["root-status", "--work-dir", directory]), 0)

    def test_noninteractive_flash_without_consent_never_constructs_workflow(self):
        with tempfile.TemporaryDirectory() as directory, patch("xg2010g_flashkit.migration_cli.Workflow") as workflow:
            with patch("sys.stdin.isatty", return_value=False), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                result = migration_cli.main(["flash", "--work-dir", directory])
            self.assertEqual(result, 2)
            workflow.assert_not_called()


if __name__ == "__main__":
    unittest.main()

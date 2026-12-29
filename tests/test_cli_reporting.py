"""Exercise real Typer commands with inert substitutes for every active service."""
import asyncio
import importlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace as Record
from unittest.mock import Mock, patch

from typer.testing import CliRunner

from cli.outcome import finish_run
from cli.help_text import COMMANDS, DESCRIPTION, root_help
from databases.db import DatabaseManager
from models.scan import ScanState, ScanStatus


def offline_cli():
    services = {
        "config": Record(settings=Record()),
        "cli.display": Record(LiveDashboard=Mock()),
        "core.orchestrator": Record(Orchestrator=Mock()),
        "llm.model_manager": Record(ModelManager=Mock()),
    }
    with patch.dict(sys.modules, services):
        return importlib.import_module("cli.main")


class ReportingCLI(unittest.TestCase):
    def test_remote_refusal_before_key_prompt(self):
        cli = offline_cli()
        with (patch("privacy.live_block", return_value=None),
              patch.dict(sys.modules, {"config": Record(settings=Record())})):
            result = CliRunner().invoke(cli.app, ["scan", "https://example.invalid"], input="2\nn\n")
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("Allow sending prompts", result.output)
        self.assertNotIn("Enter your OpenRouter API Key", result.output)

    def test_root_help_matches_typer(self):
        cli = offline_cli()
        registered = {
            command.name or command.callback.__name__.replace("_", "-"): command.help
            for command in cli.app.registered_commands
        }
        self.assertEqual(registered, COMMANDS)
        self.assertEqual(cli.app.info.help, DESCRIPTION)
        self.assertIn("--help", root_help())
        for name, description in registered.items():
            self.assertIn(name, root_help())
            self.assertIn(description, root_help())

    def test_help_without_site_packages(self):
        entry = Path(__file__).resolve().parents[1] / "agent" / "wraith.py"
        with tempfile.TemporaryDirectory() as cwd:
            for args in ([], ["--help"]):
                with self.subTest(args=args):
                    result = subprocess.run(
                        [sys.executable, "-I", "-S", "-B", str(entry), *args],
                        cwd=cwd, capture_output=True, text=True, timeout=15,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stderr, "")
                    self.assertEqual(result.stdout, root_help() + "\n")
            self.assertEqual(list(Path(cwd).iterdir()), [])

    def test_terminal_status_to_report(self):
        cli = offline_cli()
        runner = CliRunner()
        with tempfile.TemporaryDirectory() as temp, patch.object(Path, "home", return_value=Path(temp)):
            for status, code in [
                ("completed", 0), ("partial", 2), ("failed", 1),
                ("aborted", 130), ("timed_out", 124),
            ]:
                with self.subTest(status=status):
                    async def simulate():
                        if status == "timed_out":
                            await asyncio.sleep(2)
                        return ScanState(
                            scan_id=status,
                            status=ScanStatus.COMPLETED if status == "partial" else ScanStatus(status),
                            errors=["incomplete"] if status == "partial" else [],
                        )

                    cli.Orchestrator.return_value = Record(
                        scan_id=status, run=simulate,
                        task_tree=Record(root=Record(status=ScanStatus.COMPLETED, children=[])),
                    )
                    with patch("privacy.live_block", return_value=None), patch.dict(
                        sys.modules, {"config": Record(settings=Record())}
                    ), patch.object(
                        cli, "finish_run", lambda run, db, seconds: finish_run(run, db, 0.05)
                    ):
                        result = runner.invoke(cli.app, ["scan", "https://example.invalid"], input="1\n")
                    self.assertEqual(result.exit_code, code, (result.output, result.exception))
                    self.assertIn(f"status {status}", result.output)
                    self.assertEqual(DatabaseManager().get_scan(status)["status"], status)
                    report = runner.invoke(cli.app, ["report", status])
                    self.assertEqual(report.exit_code, 0, report.output)
                    file = Path(temp) / ".wraith" / "reports" / f"wraith_report_{status}.html"
                    self.assertIn(f">{status}</div>", file.read_text(encoding="utf-8"))

    def test_missing_report_fails(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(Path, "home", return_value=Path(temp)):
            result = CliRunner().invoke(offline_cli().app, ["report", "missing"])
            self.assertEqual(result.exit_code, 1)
            self.assertIn("Report export failed", result.output)


if __name__ == "__main__":
    unittest.main()

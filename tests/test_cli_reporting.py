"""Exercise real Typer commands with inert substitutes for every active service."""
import asyncio
import importlib
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace as Record
from unittest.mock import Mock, patch

from typer.testing import CliRunner

from cli.outcome import finish_run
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
                    with patch.dict(sys.modules, {"config": Record(settings=Record())}), patch.object(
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
    # This entry point is only for timing a new process with help output.
    offline_cli().app(args=["--help"], prog_name="wraith")

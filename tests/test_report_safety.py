"""Offline regression checks. No agent, model, scanner or network is started."""
import asyncio
import sqlite3
import tempfile
import unittest
from contextlib import closing
from unittest.mock import patch
from pathlib import Path
from types import SimpleNamespace as Record

from cli.outcome import finish_run
from databases.db import DatabaseManager
from models.scan import ScanStatus
from models.target import Endpoint, Parameter
from models.vulnerability import Evidence, Severity, Vulnerability, VulnerabilityType
from reporters.html_reporter import HtmlReporter


class ReportSafety(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        folder = Path(tmp.name)
        self.db = DatabaseManager(str(folder / "test.db"))
        self.reporter = HtmlReporter(self.db, folder)
        self.db.save_scan("test", "https://user:CANARY@example.org/CANARY?k=CANARY", "running")

    def export(self):
        return Path(self.reporter.generate_report("test")).read_text(encoding="utf-8")

    def test_report_masks_configured_secrets_and_refuses_secret_filename(self):
        with patch.dict("os.environ", OPENROUTER_API_KEY=""):
            self.db.save_scan("safe", "https://privatecanary.example.org/", "running")
        env = patch.dict("os.environ", OPENROUTER_API_KEY="privatecanary")
        env.start()
        self.addCleanup(env.stop)
        html = Path(self.reporter.generate_report("safe")).read_text(encoding="utf-8")
        self.assertNotIn("privatecanary", html)
        self.assertIn("[REDACTED].example.org", html)
        with self.assertRaisesRegex(ValueError, "Unsafe scan ID"):
            self.reporter.generate_report("privatecanary")

    def test_scan_summary_excludes_credentials_on_insert_and_update(self):
        for _ in range(2):
            self.db.save_scan("summary", "https://u:CANARY@[::1]:8080/CANARY?q=CANARY#CANARY",
                              "running", {"mode": "full", "max_duration_minutes": 30,
                                          "nested": {"password": "CANARY"}})
            row = self.db.get_scan("summary")
            self.assertEqual(row["target_url"], "https://[::1]")
            self.assertNotIn("CANARY", str(row))
            self.assertIn("max_duration_minutes", row["config_json"])

    def test_connections_close_without_garbage_collection(self):
        # Retain handles so cleanup cannot accidentally rely on reference counting.
        handles = []
        connect = sqlite3.connect

        def track(*args, **kwargs):
            handle = connect(*args, **kwargs)
            handles.append(handle)
            self.addCleanup(handle.close)
            return handle

        with patch.object(sqlite3, "connect", side_effect=track):
            db = DatabaseManager(self.db.db_path)
            db.update_scan_status("test", "partial", complete=True)
            self.assertEqual(db.get_scan("test")["status"], "partial")
            self.export()
            with self.assertRaises(sqlite3.IntegrityError):
                db.save_scan("invalid", None, "running")
        self.assertTrue(handles)
        for handle in handles:
            with self.assertRaises(sqlite3.ProgrammingError):
                handle.execute("SELECT 1")

    def test_outcomes(self):
        for case, status, code in [
            ("completed", "completed", 0), ("failed", "failed", 1),
            ("aborted", "aborted", 130), ("cancel", "aborted", 130),
            ("errors", "partial", 2), ("child", "partial", 2),
            ("late", "timed_out", 124), ("exception", "failed", 1),
            ("unexpected", "failed", 1),
        ]:
            with self.subTest(case=case):
                async def simulate():
                    if case == "late":
                        await asyncio.sleep(5)
                    if case == "exception":
                        raise RuntimeError("CANARY")
                    if case == "cancel":
                        raise asyncio.CancelledError()
                    value = {"failed": ScanStatus.FAILED, "aborted": ScanStatus.ABORTED,
                             "unexpected": ScanStatus.PENDING}.get(case, ScanStatus.COMPLETED)
                    return Record(status=value, errors=["CANARY"] if case == "errors" else [])

                child = Record(status=ScanStatus.FAILED, children=[])
                root = Record(status=ScanStatus.COMPLETED, children=[child] if case == "child" else [])
                run = Record(scan_id="test", run=simulate, task_tree=Record(root=root))
                self.assertEqual(finish_run(run, self.db, 0.05), (status, code))
                row = self.db.get_scan("test")
                self.assertEqual(row["status"], status)
                self.assertTrue(row["end_time"])
                html = self.export()
                self.assertIn(f">{status}</div>", html)
                self.assertEqual("Incomplete assessment" in html, code != 0)
                self.assertNotIn("CANARY", html)

    @patch.dict("os.environ", GEMINI_API_KEY="CANARY_KEY")
    def test_stored_evidence_and_index_columns(self):
        self.db.save_endpoint("test", Endpoint(path="/public?q=CANARY", parameters=[
            Parameter(name="sid", location="cookie", example_value="CANARY")]))
        self.db.save_vulnerability("test", Vulnerability(
            severity=Severity.HIGH, vuln_type=VulnerabilityType.XSS,
            title="CANARY_KEY", endpoint="/public#CANARY", description="password=CANARY",
            evidence=[Evidence(request_sent="Authorization: Bearer CANARY",
                               response_received="Set-Cookie: sid=CANARY",
                               payload_used="CANARY_KEY")]))
        with self.db._transaction() as db:
            for table in ("endpoints", "vulnerabilities"):
                row = db.execute(f"SELECT * FROM {table}").fetchone()
                self.assertNotIn("CANARY", str(dict(row)))
        self.assertEqual(self.db.get_endpoints("test")[0].path, "/public")
        self.assertEqual(len(self.db.get_vulnerabilities("test")[0].evidence), 1)

    def test_result_log_masks_secrets(self):
        from payload_engine.logger import PayloadLogger, PayloadResult
        PayloadLogger(self.db).log_result(PayloadResult(
            scan_id="test", target_url="https://user:CANARY@example.org/?q=CANARY",
            payload_raw="password=CANARY", failure_reason="Bearer CANARY"))
        with self.db._transaction() as db:
            row = db.execute("SELECT * FROM payload_results").fetchone()
            self.assertIsNotNone(row)
            self.assertNotIn("CANARY", str(dict(row)))

    def test_safe_export(self):
        secret = "CANARY"
        self.db.save_endpoint("test", Endpoint(path="/CANARY?key=CANARY"))
        self.db.save_vulnerability("test", Vulnerability(
            severity=Severity.HIGH, vuln_type=VulnerabilityType.XSS,
            title=secret, endpoint=secret, description=secret,
            evidence=[Evidence(request_sent=secret, response_received=secret, payload_used=secret)]))
        self.db.update_scan_status("test", "<script>test</script>")
        html = self.export()
        self.assertIn("&lt;script&gt;", html)
        self.assertNotIn("<script>", html)
        self.assertNotIn(secret, html)
        self.assertIn("example.org", html)
        self.assertIn("Evidence records: 1", html)

    def test_failed_replacement_preserves_previous_export(self):
        previous = self.export()
        folder = self.reporter.reports_dir
        before = set(folder.iterdir())
        self.db.update_scan_status("test", "failed", complete=True)
        with patch.object(Path, "replace", side_effect=PermissionError("locked")):
            with self.assertRaises(PermissionError):
                self.export()
        self.assertEqual(set(folder.iterdir()), before)
        self.assertEqual((folder / "wraith_report_test.html").read_text(encoding="utf-8"), previous)
        self.assertIn(">failed</div>", self.export())

    def test_restore_synthetic_database(self):
        folder = self.reporter.reports_dir
        snapshot = folder / "snapshot.db"
        restored = folder / "restored.db"
        self.db.update_scan_status("test", "partial", complete=True)
        original = self.export()
        with closing(sqlite3.connect(self.db.db_path)) as source, closing(sqlite3.connect(snapshot)) as backup:
            source.backup(backup)
        self.db.update_scan_status("test", "failed", complete=True)
        self.assertNotEqual(original, self.export())
        with closing(sqlite3.connect(snapshot)) as backup, closing(sqlite3.connect(restored)) as target:
            backup.backup(target)
            self.assertEqual(target.execute("PRAGMA integrity_check").fetchone(), ("ok",))
        recovered = DatabaseManager(str(restored))
        self.assertEqual(recovered.get_scan("test")["status"], "partial")
        output = HtmlReporter(recovered, folder / "recovered").generate_report("test")
        self.assertEqual(Path(output).read_text(encoding="utf-8"), original)

    def test_bad_report_id(self):
        for bad in ("../test", "a/b", "a\\b", "test:stream", ""):
            with self.assertRaisesRegex(ValueError, "Invalid scan ID"):
                self.reporter.generate_report(bad)

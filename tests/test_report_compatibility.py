"""Exercise the SQLite report contract from cc64d21 with synthetic data."""
import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from databases.db import DatabaseManager
from models.target import Endpoint
from models.vulnerability import Severity, Vulnerability, VulnerabilityType
from reporters.html_reporter import HtmlReporter


class ReportCompatibility(TestCase):
    def test_baseline_round_trip(self):
        with TemporaryDirectory() as tmp:
            folder = Path(tmp)
            path = folder / "history.db"
            # Frozen subset of the baseline schema and query shapes for report data.
            with closing(sqlite3.connect(path)) as old:
                old.executescript("""
                    CREATE TABLE scans (scan_id TEXT PRIMARY KEY, target_url TEXT NOT NULL,
                        start_time TIMESTAMP, end_time TIMESTAMP, status TEXT, config_json TEXT);
                    CREATE TABLE endpoints (id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id TEXT,
                        method TEXT, path TEXT, data_json TEXT, FOREIGN KEY (scan_id) REFERENCES scans(scan_id));
                    CREATE TABLE vulnerabilities (id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id TEXT,
                        severity TEXT, vuln_type TEXT, title TEXT, endpoint TEXT, data_json TEXT,
                        FOREIGN KEY (scan_id) REFERENCES scans(scan_id));
                    INSERT INTO scans VALUES ('old','https://example.invalid','2026-01-01',
                        '2026-01-02','completed','{}');
                    INSERT INTO endpoints (scan_id,method,path,data_json)
                        VALUES ('old','GET','/sample','{"path":"/sample","method":"GET"}');
                """)
                original = old.execute("SELECT * FROM scans").fetchone()

            current = DatabaseManager(str(path))
            self.assertEqual(current.get_endpoints("old")[0].path, "/sample")
            report = HtmlReporter(current, folder).generate_report("old")
            self.assertIn(">completed</div>", Path(report).read_text(encoding="utf-8"))
            current.save_scan("new", "https://example.invalid", "running")
            current.save_endpoint("new", Endpoint(path="/fixture"))
            current.save_vulnerability("new", Vulnerability(
                title="Fixture", description="Synthetic record", endpoint="/fixture",
                severity=Severity.LOW, vuln_type=VulnerabilityType.XSS,
            ))
            current.update_scan_status("new", "partial", complete=True)

            with closing(sqlite3.connect(path)) as old:
                self.assertEqual(old.execute("SELECT * FROM scans WHERE scan_id='old'").fetchone(), original)
                status, end = old.execute("SELECT status,end_time FROM scans WHERE scan_id='new'").fetchone()
                self.assertEqual(status, "partial")
                self.assertTrue(end)
                endpoint = old.execute("SELECT data_json FROM endpoints WHERE scan_id='new'").fetchone()
                finding = old.execute(
                    "SELECT data_json FROM vulnerabilities WHERE scan_id='new' ORDER BY severity"
                ).fetchone()
                self.assertEqual(Endpoint.model_validate_json(endpoint[0]).path, "/fixture")
                self.assertEqual(Vulnerability.model_validate_json(finding[0]).title, "Fixture")
                self.assertEqual(old.execute("PRAGMA foreign_key_check").fetchall(), [])
                self.assertEqual(old.execute("PRAGMA integrity_check").fetchone(), ("ok",))

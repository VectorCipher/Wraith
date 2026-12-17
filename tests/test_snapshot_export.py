import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from databases.db import DatabaseManager
from report_export import SnapshotReader
from reporters.html_reporter import HtmlReporter


class SnapshotExport(TestCase):
    def test_read_only_export(self):
        with TemporaryDirectory() as tmp:
            folder = Path(tmp)
            path = folder / "report #1.db"
            DatabaseManager(str(path)).save_scan("sample", "https://example.invalid/?key=CANARY", "partial")
            before = path.read_bytes()
            reader = SnapshotReader(path)
            with closing(reader._get_conn()) as conn:
                with self.assertRaisesRegex(sqlite3.OperationalError, "readonly"):
                    conn.execute("DELETE FROM scans")
            output = HtmlReporter(reader, folder).generate_report("sample")
            html = Path(output).read_text(encoding="utf-8")
            self.assertIn("Incomplete assessment", html)
            self.assertNotIn("CANARY", html)
            self.assertEqual(before, path.read_bytes())

    def test_missing_or_active_input(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "missing.db"
            with self.assertRaises(FileNotFoundError):
                SnapshotReader(path)
            self.assertFalse(path.exists())
            path.touch()
            Path(str(path) + "-wal").touch()
            with self.assertRaises(ValueError):
                SnapshotReader(path)

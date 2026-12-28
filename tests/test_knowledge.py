import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from typer.testing import CliRunner

from cli.knowledge import offline_app
from knowledge.catalog import CatalogError, open_catalog, status


class KnowledgeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "catalog #1.db"
        env = patch.dict(os.environ, WRAITH_CATALOG_PATH=str(self.path))
        env.start()
        self.addCleanup(env.stop)

    def test_offline_commands(self):
        runner = CliRunner()
        with patch("socket.socket", side_effect=AssertionError("network access")):
            for args in (["knowledge", "status"], ["doctor"]):
                self.assertEqual(runner.invoke(offline_app, args).exit_code, 1)
                self.assertFalse(self.path.exists())
            for args in (["setup"], ["setup"], ["doctor"], ["knowledge", "status"]):
                result = runner.invoke(offline_app, args + ["--json"])
                self.assertEqual(result.exit_code, 0, result.exception)
                self.assertEqual(json.loads(result.output)["records"],
                                 {"reference": 0, "advisory": 0, "lesson": 0})

    def test_demo_is_disposable(self):
        entry = Path(__file__).resolve().parents[1] / "agent" / "wraith.py"
        result = subprocess.run([sys.executable, str(entry), "demo", "--json"],
                                capture_output=True, text=True, timeout=15, check=True)
        self.assertEqual(json.loads(result.stdout)["records"],
                         {"reference": 1, "advisory": 1, "lesson": 1})
        self.assertFalse(self.path.exists())

    def test_source_and_scope_constraints(self):
        with open_catalog(self.path, setup=True) as db:
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute("INSERT INTO sources VALUES ('bad',' ','CC0')")
            db.execute("INSERT INTO sources VALUES ('s','fixture','CC0')")
            insert = """INSERT INTO records(record_id, revision, scope, project_id, source_id, summary)
                        VALUES ('id','1',?,?,?,'sample')"""
            for row in [("other", "", "s"), ("lesson", "", "s"),
                        ("advisory", "project", "s"), ("reference", "", "missing")]:
                with self.assertRaises(sqlite3.IntegrityError):
                    db.execute(insert, row)
            for project in ("A", "B"):
                db.execute(insert, ("lesson", project, "s"))
        with open_catalog(self.path, setup=True) as db:
            self.assertEqual(status(db)["records"]["lesson"], 2)
        with open_catalog(self.path) as db:
            with self.assertRaises(sqlite3.OperationalError):
                db.execute("DELETE FROM records")

    def test_foreign_database_untouched(self):
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("CREATE TABLE unrelated (id INTEGER)")
        before = self.path.read_bytes()
        with self.assertRaises(CatalogError), open_catalog(self.path, setup=True):
            self.fail("Unexpected catalog initialization")
        self.assertEqual(before, self.path.read_bytes())

    def test_newer_schema_rejected(self):
        with open_catalog(self.path, setup=True) as db:
            db.execute("PRAGMA user_version = 99")
        with self.assertRaises(CatalogError), open_catalog(self.path, setup=True):
            self.fail("Unexpected downgrade")

    def test_doctor_rejects_orphaned_record(self):
        with open_catalog(self.path, setup=True):
            pass
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("PRAGMA foreign_keys = OFF")
            db.execute("""INSERT INTO records(record_id,revision,scope,source_id,summary)
                          VALUES ('id','1','reference','unknown','example')""")
        result = CliRunner().invoke(offline_app, ["doctor", "--json"])
        self.assertEqual(result.exit_code, 1)
        self.assertIn("source", json.loads(result.output)["error"])

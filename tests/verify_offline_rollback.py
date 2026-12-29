"""Exercise the tagged v0.2.0 and current report code on disposable snapshots."""
from contextlib import closing
from pathlib import Path
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parents[1]
TAG = "v0.2.0"
FIXTURE = """
from databases.db import DatabaseManager
from models.target import Endpoint
from models.vulnerability import Severity, Vulnerability, VulnerabilityType
import sys
db = DatabaseManager(sys.argv[1])
name = sys.argv[2]
db.save_scan(name, "https://example.invalid/?key=CANARY", "completed")
db.save_endpoint(name, Endpoint(path="/fixture"))
db.save_vulnerability(name, Vulnerability(title="Fixture", description="Synthetic",
    endpoint="/fixture", severity=Severity.LOW, vuln_type=VulnerabilityType.XSS))
"""


def verify():
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        archive = folder / "previous.zip"
        subprocess.run(["git", "archive", "--format=zip", "-o", str(archive),
                        "refs/tags/" + TAG, "agent/databases", "agent/models",
                        "agent/reporters", "agent/utils", "agent/report_export.py"],
                       cwd=ROOT, check=True)
        with zipfile.ZipFile(archive) as source:
            source.extractall(folder)
        old, current = folder / "agent", ROOT / "agent"
        original, working = folder / "backup.db", folder / "upgrade.db"

        def run(agent, *args):
            env = dict(os.environ, PYTHONPATH=str(agent), PYTHONUTF8="1",
                       USERPROFILE=tmp, HOME=tmp)
            subprocess.run([sys.executable, "-B", *args], cwd=folder, env=env,
                           timeout=30, check=True, stdout=subprocess.DEVNULL)

        def export(agent, name):
            with tempfile.TemporaryDirectory(dir=folder) as output:
                before = working.read_bytes()
                run(agent, agent / "report_export.py", name, "--database", working,
                    "--output", output)
                html = (Path(output) / f"wraith_report_{name}.html").read_text(encoding="utf-8")
                if "CANARY" in html or "example.invalid" not in html or ">completed</div>" not in html:
                    raise RuntimeError("Unexpected export content")
                if working.read_bytes() != before:
                    raise RuntimeError("Export changed the snapshot")

        run(old, "-c", FIXTURE, original, "legacy")
        backup = original.read_bytes()
        shutil.copyfile(original, working)
        export(current, "legacy")
        run(current, "-c", FIXTURE, working, "current")
        for version in (current, old):
            for name in ("legacy", "current"):
                export(version, name)
        with closing(sqlite3.connect(working)) as db:
            if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                raise RuntimeError("SQLite integrity check failed")
            if db.execute("PRAGMA foreign_key_check").fetchall():
                raise RuntimeError("Invalid foreign keys")
        shutil.copyfile(original, working)
        export(old, "legacy")
        if original.read_bytes() != backup or working.read_bytes() != backup:
            raise RuntimeError("Restored snapshot differs from the original")
        print("PASS: v0.2.0 report upgrade, reverse reads and byte-identical restore")


if __name__ == "__main__":
    verify()

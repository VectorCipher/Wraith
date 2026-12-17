"""Offline HTML export from a trusted, standalone SQLite snapshot."""
import argparse
import sqlite3
from pathlib import Path

from databases.db import DatabaseManager
from reporters.html_reporter import HtmlReporter


class SnapshotReader(DatabaseManager):
    def __init__(self, path: Path):
        # Never run DatabaseManager's schema initialization against the input.
        if not path.is_file():
            raise FileNotFoundError(path)
        if any(Path(str(path) + suffix).exists() for suffix in ("-wal", "-journal")):
            raise ValueError("Expected a standalone snapshot")
        self.db_path = path.resolve().as_uri() + "?mode=ro&immutable=1"

    def _get_conn(self):
        conn = sqlite3.connect(self.db_path, uri=True)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA trusted_schema=OFF")
        return conn


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scan_id", help="ID of an existing assessment")
    parser.add_argument("--database", type=Path, default=Path("/input/wraith.db"))
    parser.add_argument("--output", type=Path, default=Path("/output"))
    args = parser.parse_args()
    try:
        reader = SnapshotReader(args.database)
        print(HtmlReporter(reader, args.output).generate_report(args.scan_id))
    except (OSError, sqlite3.Error, ValueError):
        parser.exit(1, "Export failed. Check the snapshot, assessment ID and output permissions.\n")


if __name__ == "__main__":
    main()

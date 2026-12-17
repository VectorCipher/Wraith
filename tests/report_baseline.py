"""Offline microbenchmark with fixed synthetic records. Run with agent on PYTHONPATH."""
import sys
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter

from databases.db import DatabaseManager
from models.target import Endpoint
from reporters.html_reporter import HtmlReporter
from help_baseline import cold_help


def measure():
    samples = {"reporter_init": [], "sqlite_write": [], "html_export": []}
    with TemporaryDirectory() as folder:
        db = DatabaseManager(str(Path(folder) / "fixture.db"))
        db.save_scan("fixture", "https://example.invalid", "completed")
        for i in range(100):
            db.save_endpoint("fixture", Endpoint(path=f"/sample/{i}"))
        for _ in range(30):
            start = perf_counter()
            reporter = HtmlReporter(db, Path(folder))
            created = perf_counter()
            db.update_scan_status("fixture", "completed", complete=True)
            saved = perf_counter()
            reporter.generate_report("fixture")
            rendered = perf_counter()
            samples["reporter_init"].append(created - start)
            samples["sqlite_write"].append(saved - created)
            samples["html_export"].append(rendered - saved)
        for name, times in samples.items():
            print(f"{name} median {1000*median(times):.3f} ms, p95 {1000*sorted(times)[28]:.3f} ms")


if __name__ == "__main__":
    measure()
    if "--cold-help" in sys.argv:
        cold_help()

"""Offline microbenchmark with fixed synthetic records. Run with agent on PYTHONPATH."""
import subprocess
import sys
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter

from databases.db import DatabaseManager
from models.target import Endpoint
from reporters.html_reporter import HtmlReporter


def cold_help():
    times = []
    for _ in range(30):
        start = perf_counter()
        subprocess.run(
            [sys.executable, str(Path(__file__).with_name("test_cli_reporting.py"))],
            stdout=subprocess.DEVNULL, check=True, timeout=30,
        )
        times.append(perf_counter() - start)
    print(f"stubbed_help median {median(times)*1000:.3f} ms, p95 {sorted(times)[28]*1000:.3f} ms")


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

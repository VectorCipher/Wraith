"""Measure the real launcher in 30 new Python processes, including output and exit."""
import math
from pathlib import Path
from statistics import median
import subprocess
import sys
from time import perf_counter

ENTRY = Path(__file__).resolve().parents[1] / "agent" / "wraith.py"


def cold_help():
    samples = []
    for _ in range(30):
        start = perf_counter()
        result = subprocess.run(
            [sys.executable, str(ENTRY), "--help"], capture_output=True, check=True, timeout=15
        )
        samples.append((perf_counter() - start) * 1000)
        if result.stderr or not all(
            term in result.stdout for term in (b"Usage: wraith", b"models", b"report", b"scan")
        ):
            raise RuntimeError("Expected complete help with no diagnostics")
    p95 = sorted(samples)[math.ceil(len(samples) * 0.95) - 1]
    print(f"Root help ({len(samples)} runs, ms): first {samples[0]:.2f}, "
          f"median {median(samples):.2f}, p95 {p95:.2f}, max {max(samples):.2f}")
    if p95 >= 500:
        raise SystemExit("Root help missed the p95 target of under 500 ms")


if __name__ == "__main__":
    cold_help()

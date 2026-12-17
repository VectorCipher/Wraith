"""Check ignore rules using a disposable, synthetic-only Docker build context."""
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
CANARY = b"WRAITH_DUMMY_SECRET"


def prepare(context, component):
    context.mkdir()
    shutil.copyfile(ROOT / component / ".dockerignore", context / ".dockerignore")
    (context / "Dockerfile").write_text("FROM scratch\nCOPY . /\n", encoding="utf-8")
    (context / "control.txt").write_bytes(b"public")
    for name in (".env", ".env.local", "nested/.env", "local.key", "nested/private.pem",
                 "data/run", "nested/reports/export.html", "records.db", "nested/test.sqlite",
                 "logs/debug", ".wraith/history"):
        target = context / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(CANARY)


def verify(output):
    if (output / "control.txt").read_bytes() != b"public":
        raise ValueError("Missing positive control")
    for path in output.rglob("*"):
        if path.is_file() and CANARY in path.read_bytes():
            raise ValueError(f"Dummy secret reached export in {path.relative_to(output)}")


if __name__ == "__main__":
    for component in ("agent", "scanner"):
        with TemporaryDirectory() as tmp:
            context, output = Path(tmp) / "context", Path(tmp) / "output"
            prepare(context, component)
            subprocess.run(
                ["docker", "build", "--no-cache", "--network=none",
                 "--output", f"type=local,dest={output}", str(context)],
                check=True, timeout=120,
            )
            verify(output)
            print(f"{component} synthetic context passed")

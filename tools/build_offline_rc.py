"""Build an unsigned offline CLI source preview from an explicit file list."""
import hashlib
import json
from pathlib import Path
import re
import zipfile


ROOT = Path(__file__).resolve().parents[1]
MODULES = (
    "offline", "privacy", "provider_profiles", "cli/__init__", "cli/credentials",
    "cli/diagnostics", "cli/help_text", "cli/knowledge", "cli/privacy", "cli/profiles",
    "knowledge/__init__", "knowledge/catalog", "utils/__init__", "utils/exception",
    "utils/logger", "utils/redaction", "utils/validators",
)


def build(output):
    version = (ROOT / "VERSION").read_text().strip()
    if not re.fullmatch(r"\d+\.\d+\.\d+(?:-rc\.[1-9]\d*)?", version):
        raise ValueError("Invalid release version")
    name = f"wraith-offline-{version}"
    output.mkdir(parents=True, exist_ok=True)
    archive = output / f"{name}.zip"
    inventory = output / f"{name}.cdx.json"
    checksums = output / f"{name}.sha256"
    files = {f"{m}.py": ROOT / "agent" / f"{m}.py" for m in MODULES}
    files.update({"VERSION": ROOT / "VERSION", "LICENSE": ROOT / "LICENSE",
                  "README.md": ROOT / "docs/releases/offline-preview.md",
                  "requirements.txt": ROOT / "tests/requirements-report.txt"})
    components = []
    for line in files["requirements.txt"].read_text().splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        pin, _, marker = line.partition(";")
        package, release = pin.strip().split("==")
        components.append({"type": "library", "name": package, "version": release,
                           "scope": "optional" if marker else "required",
                           "purl": f"pkg:pypi/{package}@{release}"})
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
           "metadata": {"component": {"type": "application", "name": "wraith-offline",
                                      "version": version}}, "components": components}
    inventory.write_bytes((json.dumps(bom, indent=2) + "\n").encode())
    with zipfile.ZipFile(archive, "w") as bundle:
        for member, path in sorted(files.items()):
            info = zipfile.ZipInfo(member)
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            bundle.writestr(info, path.read_text(encoding="utf-8").encode())
    checksums.write_bytes("".join(
        f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
        for path in (archive, inventory)).encode())
    return archive, inventory, checksums


if __name__ == "__main__":
    for artifact in build(ROOT / "dist"):
        print(artifact.name)

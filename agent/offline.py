"""Standalone entry point for the offline preview archive."""
from pathlib import Path
import sys


if __name__ == "__main__":
    if sys.argv[1:] == ["--version"]:
        manifest = Path(__file__).resolve().with_name("VERSION")
        if not manifest.is_file():
            manifest = manifest.parent.parent / "VERSION"
        print(manifest.read_text().strip())
        raise SystemExit(0)
    from privacy import protect_cli

    protect_cli()
    from cli.knowledge import offline_app

    offline_app(prog_name="offline.py")

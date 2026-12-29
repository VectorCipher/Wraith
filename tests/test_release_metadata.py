"""Static metadata and exposure checks, independent of scanner dependencies."""
import re
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from check_container_exclusions import prepare, verify

ROOT = Path(__file__).resolve().parents[1]


class ReleaseMetadata(unittest.TestCase):
    def test_dummy_secret_detector(self):
        with TemporaryDirectory() as tmp:
            output = Path(tmp) / "output"
            output.mkdir()
            (output / "control.txt").write_bytes(b"public")
            verify(output)
            for component in ("agent", "scanner"):
                context = Path(tmp) / component
                prepare(context, component)
                with self.assertRaisesRegex(ValueError, "Dummy secret"):
                    verify(context)

    def test_version_matches_manifest(self):
        expected = (ROOT / "VERSION").read_text().strip()
        self.assertRegex(expected, r"^\d+\.\d+\.\d+(?:-rc\.[1-9]\d*)?$")
        for name, pattern in [
            ("agent/config/settings.py", r'wraith_version: str = Field\(\s*default="([^"]+)"'),
            ("agent/models/report.py", r'wraith_version: str = "([^"]+)"'),
            ("scanner/internal/models/types.go", r'Version\s*=\s*"([^"]+)"'),
            ("scanner/internal/engine/crawler.go", r'"WRAITH-Scanner/([^"]+)"'),
        ]:
            with self.subTest(name=name):
                self.assertEqual(re.findall(pattern, (ROOT / name).read_text(encoding="utf-8")), [expected])

    def test_no_host_port_or_sensitive_build_inputs(self):
        compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertNotRegex(compose, r"(?m)^\s*(ports:|network_mode:\s*host)")
        for folder in ("agent", "scanner"):
            rules = (ROOT / folder / ".dockerignore").read_text().splitlines()
            for rule in ("**/.env*", "**/data", "**/*.db*", "**/reports", "**/*.key"):
                self.assertIn(rule, rules)

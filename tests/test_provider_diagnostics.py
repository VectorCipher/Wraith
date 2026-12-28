import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from typer.testing import CliRunner

from cli.knowledge import offline_app
from provider_profiles import PROVIDERS, credential_ref, profiles


class DiagnosticsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "profiles.db"
        self.catalog = Path(tmp.name) / "catalog.db"
        env = patch.dict(os.environ, WRAITH_PROFILES_PATH=str(self.path),
                         WRAITH_CATALOG_PATH=str(self.catalog), OPENROUTER_API_KEY="ENV-CANARY")
        env.start()
        self.addCleanup(env.stop)
        for target in ("socket.socket", "socket.getaddrinfo"):
            guard = patch(target, side_effect=AssertionError("Network access"))
            guard.start()
            self.addCleanup(guard.stop)
        vault = patch("cli.credentials._vault")
        self.vault = vault.start()
        self.addCleanup(vault.stop)

    def invoke(self, *args, code=0):
        result = CliRunner().invoke(offline_app, ["doctor", *args, "--json"])
        self.assertEqual(result.exit_code, code, (result.output, result.exception))
        self.assertNotIn("CANARY", result.output)
        self.assertFalse(self.catalog.exists())
        return json.loads(result.output)

    def test_missing_and_conflicting_options(self):
        for args in (["--selected"], ["--profile", "unknown"], ["--all-profiles"],
                     ["--check-vault"], ["--profile", "x", "--selected"]):
            with self.subTest(args=args):
                self.assertIn("error", self.invoke(*args, code=1))
        self.assertFalse(self.path.exists())
        self.vault.assert_not_called()

    def test_provider_inventory(self):
        for provider in PROVIDERS:
            profiles("add", provider, provider, "example",
                     "remote" if provider == "openai-compatible" else None)
        before = self.path.read_bytes()
        data = self.invoke("--all-profiles")
        self.assertTrue(data["offline"])
        entries = {item["provider"]: item for item in data["profiles"]}
        self.assertEqual(set(entries), set(PROVIDERS))
        self.assertTrue(all(item["connectivity"] == "unchecked" for item in entries.values()))
        self.assertIn("Remote destination", " ".join(entries["openrouter"]["issues"]))
        self.assertIn("planned", " ".join(entries["gemini"]["issues"]))
        self.assertEqual(entries["ollama"]["issues"], [])
        self.assertEqual(before, self.path.read_bytes())
        self.vault.assert_not_called()

    def test_selected_and_explicit_vault_access(self):
        profiles("add", "work", "openrouter", "example")
        profile = profiles("use", "work")
        with credential_ref(profile, "set") as ref:
            pass
        before = self.path.read_bytes()
        result = self.invoke("--selected")["profiles"][0]
        self.assertEqual(result["credential"], "linked_unchecked")
        self.vault.assert_not_called()
        reader = self.vault.return_value.get_password
        reader.return_value = "SECRET-CANARY"
        data = self.invoke("--profile", "work", "--check-vault")
        self.assertEqual(data["profiles"][0]["credential"], "present")
        self.assertNotIn(ref, json.dumps(data))
        reader.return_value = None
        missing = self.invoke("--selected", "--check-vault", code=1)
        self.assertEqual(missing["profiles"][0]["credential"], "missing")
        reader.side_effect = RuntimeError("SECRET-CANARY")
        failed = self.invoke("--selected", "--check-vault", code=1)
        self.assertEqual(failed["profiles"][0]["credential"], "unavailable")
        self.assertEqual(before, self.path.read_bytes())

    def test_invalid_storage(self):
        self.path.write_bytes(b"CANARY corrupt database")
        self.assertIn("error", self.invoke("--all-profiles", code=1))

    def test_real_launcher(self):
        profiles("add", "desktop", "ollama", "example")
        entry = Path(__file__).resolve().parents[1] / "agent" / "wraith.py"
        result = subprocess.run([sys.executable, str(entry), "doctor", "--profile", "desktop"],
                                capture_output=True, text=True, timeout=15, check=True)
        self.assertIn("Declared destination: local", result.stdout)
        self.assertNotIn("CANARY", result.stdout + result.stderr)

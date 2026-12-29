"""Offline CLI smoke checks. No provider SDK, endpoint or credential required."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from typer.testing import CliRunner

from cli.knowledge import offline_app


EXPECTED = {
    "ollama": ("existing", "local"),
    "openrouter": ("existing", "remote"),
    "openai": ("planned", "remote"),
    "anthropic": ("planned", "remote"),
    "gemini": ("planned", "remote"),
    "lm-studio": ("planned", "local"),
    "vllm": ("planned", "local"),
    "openai-compatible": ("planned", "custom"),
}


class ProviderSmokeTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        env = patch.dict(os.environ, WRAITH_HEADLESS="1", WRAITH_LOCAL_LOCK="1",
                         WRAITH_PROFILES_PATH=str(root / "profiles.db"),
                         WRAITH_CATALOG_PATH=str(root / "catalog.db"))
        env.start()
        self.addCleanup(env.stop)
        for target in ("socket.socket", "socket.getaddrinfo", "cli.credentials._vault",
                       "typer.prompt", "typer.confirm"):
            guard = patch(target, side_effect=AssertionError(target))
            mock = guard.start()
            self.addCleanup(guard.stop)
            self.addCleanup(mock.assert_not_called)

    def invoke(self, *args, code=0):
        result = CliRunner().invoke(offline_app, [*args, "--json"])
        self.assertEqual(result.exit_code, code, (result.output, result.exception))
        return json.loads(result.output)

    def test_provider_commands(self):
        registry = {item["id"]: item for item in self.invoke("providers")}
        self.assertEqual(set(registry), set(EXPECTED))
        for provider, (adapter, default) in EXPECTED.items():
            with self.subTest(provider=provider):
                entry = self.invoke("providers", provider)
                self.assertEqual(entry, registry[provider])
                self.assertEqual(entry["adapter"], adapter)
                self.assertEqual(entry["default_destination"], default)
                args = ["setup", "--profile", provider, "--provider", provider,
                        "--model", "synthetic-model"]
                if default == "custom":
                    args.extend(["--destination", "local"])
                saved = self.invoke(*args)
                self.assertFalse(saved["runtime_changed"])
                self.assertEqual(saved["profile"]["provider"], entry)
                review = self.invoke("doctor", "--selected")
                self.assertTrue(review["offline"] and review["local_lock"])
                item, = review["profiles"]
                self.assertEqual(item["provider"], provider)
                self.assertEqual(item["model"], "synthetic-model")
                self.assertEqual(item["adapter"], adapter)
                self.assertEqual(item["credential"], "unlinked")
                self.assertEqual(item["connectivity"], "unchecked")
                self.assertEqual(item["model_compatibility"], "unchecked")

    def test_invalid_destination_preserves_preference(self):
        self.invoke("setup", "--profile", "original", "--provider", "ollama", "--model", "fixture")
        for provider, (_, default) in EXPECTED.items():
            with self.subTest(provider=provider):
                invalid = "local" if default == "remote" else "invalid"
                error = self.invoke("setup", "--profile", provider, "--provider", provider,
                                    "--model", "fixture", "--destination", invalid, code=1)
                self.assertIn("error", error)
        self.assertEqual([p["name"] for p in self.invoke("profiles", "list")], ["original"])
        self.assertEqual(self.invoke("doctor", "--selected")["profiles"][0]["profile"], "original")

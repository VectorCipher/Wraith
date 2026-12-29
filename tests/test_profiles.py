import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from typer.testing import CliRunner

from cli.knowledge import offline_app


class Profiles(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "profiles #1.db"
        for guard in (
            patch.dict(os.environ, WRAITH_PROFILES_PATH=str(self.path), OPENROUTER_API_KEY="ENV-CANARY"),
            patch("socket.socket", side_effect=AssertionError("network access")),
        ):
            guard.start()
            self.addCleanup(guard.stop)

    def invoke(self, *args, code=0):
        result = CliRunner().invoke(offline_app, [*args, "--json"])
        self.assertEqual(result.exit_code, code, (result.output, result.exception))
        self.assertNotIn("CANARY", result.output)
        return json.loads(result.output)

    def add(self, name, provider="ollama", model="example:4b", code=0):
        return self.invoke("profiles", "add", name, "--provider", provider, "--model", model, code=code)

    def test_registry(self):
        entries = self.invoke("providers")
        self.assertEqual({p["id"] for p in entries}, {
            "ollama", "openrouter", "openai", "gemini", "anthropic",
            "vllm", "lm-studio", "openai-compatible",
        })
        for item in entries:
            self.assertEqual(self.invoke("providers", item["id"]), item)
            self.assertEqual(item["capabilities"]["cost"], "unknown")
            expected = "existing" if item["id"] in ("ollama", "openrouter") else "planned"
            self.assertEqual(item["adapter"], expected)
        self.assertIn("error", self.invoke("providers", "missing", code=1))
        self.assertEqual(self.invoke("profiles", "list"), [])
        self.assertFalse(self.path.exists())

    def test_preference_and_updates(self):
        self.add("desktop")
        self.add("work", "openrouter", "vendor/model")
        self.invoke("profiles", "use", "desktop")
        self.invoke("profiles", "use", "work")
        updated = self.invoke("profiles", "update", "work", "--provider", "gemini", "--model", "sample")
        self.assertTrue(updated["selected"])
        self.assertEqual(updated["destination"], "remote")
        self.assertEqual(self.invoke("profiles", "show", "work"), updated)
        self.assertEqual([p["selected"] for p in self.invoke("profiles", "list")], [False, True])
        self.invoke("profiles", "remove", "work")
        self.assertFalse(self.invoke("profiles", "show", "desktop")["selected"])
        self.assertNotIn(b"CANARY", self.path.read_bytes())

    def test_invalid_edits_preserve_profile(self):
        entry = self.add("home")
        self.add("home", "openai", code=1)
        self.invoke("profiles", "update", "home", "--provider", "openai", "--model", "x",
                    "--destination", "local", code=1)
        self.invoke("profiles", "use", "missing", code=1)
        self.assertEqual(self.invoke("profiles", "show", "home"), entry)

    def test_untrusted_inputs(self):
        for model in ("sk-CANARY", "vendor/sk-CANARY", "https://example.invalid/?key=CANARY", "a\nb"):
            self.add("invalid", model=model, code=1)
        self.add("sk-CANARY", code=1)
        self.add("../name", code=1)
        self.add("test", "unknown", code=1)
        self.assertFalse(self.path.exists())

    def test_custom_destination_required(self):
        self.add("gateway", "openai-compatible", code=1)
        data = self.invoke("profiles", "add", "gateway", "--provider", "openai-compatible",
                           "--model", "sample", "--destination", "local")
        self.assertEqual(data["destination"], "local")

    def test_unknown_database_preserved(self):
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("PRAGMA user_version=99")
        before = self.path.read_bytes()
        self.add("test", code=1)
        self.assertEqual(self.path.read_bytes(), before)
        self.path.write_bytes(b"damaged CANARY")
        self.invoke("profiles", "list", code=1)
        self.assertEqual(self.path.read_bytes(), b"damaged CANARY")

    def test_reopen_from_real_cli(self):
        self.add("desktop")
        entry = Path(__file__).resolve().parents[1] / "agent" / "wraith.py"
        result = subprocess.run([sys.executable, str(entry), "profiles", "show", "desktop", "--json"],
                                capture_output=True, text=True, timeout=15, check=True)
        self.assertEqual(json.loads(result.stdout)["model"], "example:4b")

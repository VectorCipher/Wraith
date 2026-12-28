import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from typer.testing import CliRunner

from cli.knowledge import offline_app


class SetupTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.catalog = self.root / "knowledge.db"
        env = patch.dict(os.environ, WRAITH_CATALOG_PATH=str(self.catalog),
                         WRAITH_PROFILES_PATH=str(self.root / "profiles.db"),
                         WRAITH_HEADLESS="0", WRAITH_LOCAL_LOCK="1")
        env.start()
        self.addCleanup(env.stop)
        self.args = ["--profile", "desktop", "--provider", "ollama", "--model", "example:1"]

    def invoke(self, *args, stdin=None, code=0):
        with (patch("socket.socket", side_effect=AssertionError("network")),
              patch("cli.credentials._vault", side_effect=AssertionError("vault"))):
            result = CliRunner().invoke(offline_app, list(args), input=stdin)
        self.assertEqual(result.exit_code, code, (result.output, result.exception))
        return result.output

    def test_headless_repeat_and_select(self):
        os.environ["WRAITH_HEADLESS"] = "1"
        for _ in range(2):
            data = json.loads(self.invoke("setup", *self.args, "--json"))
            self.assertTrue(data["profile"]["selected"])
            self.assertTrue(data["local_lock"])
            self.assertFalse(data["runtime_changed"])
        self.invoke("setup", "--profile", "cloud", "--provider", "gemini", "--model", "example")
        self.invoke("setup", "--profile", "desktop")
        result = json.loads(self.invoke("doctor", "--selected", "--json"))
        self.assertEqual(result["profiles"][0]["profile"], "desktop")

    def test_preview_and_invalid_input_do_not_write(self):
        data = json.loads(self.invoke("setup", *self.args, "--json", "--dry-run"))
        self.assertFalse(data["profile"]["selected"])
        for args in (["--profile", "missing"], ["--provider", "ollama"],
                     ["--profile", "x", "--provider", "openai-compatible", "--model", "test"],
                     ["--profile", "x", "--provider", "gemini", "--model", "test",
                      "--destination", "local"], ["--interactive"]):
            self.assertIn("error", json.loads(self.invoke("setup", *args, "--json", code=1)))
        self.assertEqual(list(self.root.iterdir()), [])

    def test_guided_cancel_create_and_reuse(self):
        answers = "desktop\nollama\nexample:1\nlocal\n"
        self.invoke("setup", "--interactive", stdin=answers + "n\n", code=1)
        self.assertEqual(list(self.root.iterdir()), [])
        self.invoke("setup", "--interactive", stdin=answers + "y\n")
        output = self.invoke("setup", "--interactive", stdin="desktop\ny\n")
        self.assertIn("Declared destination: local", output)
        self.assertIn("example:1", output)

    def test_headless_never_prompts(self):
        os.environ["WRAITH_HEADLESS"] = "1"
        with patch("typer.prompt", side_effect=AssertionError("prompt")):
            self.assertIn("headless", self.invoke("setup", "--interactive", code=1))

    def test_changed_profile_requires_fresh_review(self):
        from provider_profiles import profiles
        self.invoke("setup", *self.args)
        profiles("add", "second", "ollama", "first")

        def change_before_confirm(*args, **kwargs):
            profiles("update", "second", "ollama", "changed")
            return True

        with patch("typer.confirm", side_effect=change_before_confirm):
            output = self.invoke("setup", "--interactive", stdin="second\n", code=1)
        self.assertIn("Profile differs", output)
        self.assertTrue(profiles("show", "desktop")["selected"])

    def test_conflict_and_invalid_catalog_preserve_preference(self):
        self.invoke("setup", *self.args)
        self.invoke("setup", *self.args[:-1], "other", code=1)
        self.catalog.write_bytes(b"invalid catalog")
        self.invoke("setup", "--profile", "other", *self.args[2:], code=1)
        rows = json.loads(self.invoke("profiles", "list", "--json"))
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0]["selected"])
        self.assertEqual(rows[0]["model"], "example:1")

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
from privacy import live_block


class PrivacyTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        env = patch.dict(os.environ, USERPROFILE=temp.name, HOME=temp.name,
                         WRAITH_LOCAL_LOCK="0", WRAITH_HEADLESS="0",
                         WRAITH_CATALOG_PATH=str(self.home / "test.db"))
        env.start()
        self.addCleanup(env.stop)

    def invoke(self, *args, code=0):
        result = CliRunner().invoke(offline_app, [*args, "--json"])
        self.assertEqual(result.exit_code, code, (result.output, result.exception))
        return json.loads(result.output)

    def test_saved_lock(self):
        self.assertFalse(self.invoke("privacy")["local_lock"])
        for _ in range(2):
            self.assertTrue(self.invoke("privacy", "lock")["saved_lock"])
        self.invoke("privacy", "unlock", code=1)
        self.assertTrue(live_block())
        os.environ["WRAITH_LOCAL_LOCK"] = "1"
        self.invoke("privacy", "unlock", "--confirm", code=1)
        os.environ["WRAITH_LOCAL_LOCK"] = "0"
        self.assertTrue(self.invoke("privacy")["saved_lock"])
        self.assertFalse(self.invoke("privacy", "unlock", "--confirm")["local_lock"])

    def test_fail_closed(self):
        with patch("privacy.marker", side_effect=PermissionError("private")):
            self.assertIn("blocked", live_block())
            self.assertNotIn("private", self.invoke("privacy", code=1)["error"])
        os.environ["WRAITH_LOCAL_LOCK"] = "secret"
        self.assertTrue(live_block())
        self.assertNotIn("secret", self.invoke("privacy", code=1)["error"])

    def test_headless(self):
        os.environ["WRAITH_HEADLESS"] = "1"
        with (patch("socket.socket.connect", side_effect=AssertionError) as connect,
              patch("cli.credentials._prompt") as prompt):
            self.assertTrue(self.invoke("privacy")["local_lock"])
            self.invoke("setup")
            self.invoke("doctor")
            self.invoke("credentials", "set", "example", code=1)
            prompt.assert_not_called()
            connect.assert_not_called()

    def test_launcher_blocks_before_dependencies(self):
        entry = Path(__file__).resolve().parents[1] / "agent" / "wraith.py"
        self.invoke("privacy", "lock")
        for command in ("scan", "models"):
            result = subprocess.run([sys.executable, "-I", "-S", str(entry), command],
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 1)
            self.assertIn("Local Lock blocks", result.stderr)

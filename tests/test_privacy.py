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

    def test_locked_process_denies_network_before_io(self):
        entry = Path(__file__).resolve().parents[1] / "agent" / "wraith.py"
        script = """
import runpy, socket, subprocess, sys
sys.argv = [sys.argv[1], "privacy", "status", "--json"]
try:
    runpy.run_path(sys.argv[0], run_name="__main__")
except SystemExit as exit:
    assert exit.code == 0
def backup(event, args):
    if event.startswith("socket.") or event == "subprocess.Popen":
        raise AssertionError(event)
sys.addaudithook(backup)
for call in (lambda: subprocess.run([sys.executable, "-V"]),
             lambda: socket.socket(socket.AF_INET),
             lambda: socket.socket(socket.AF_INET6),
             lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM),
             lambda: socket.getaddrinfo("localhost", 80),
             lambda: socket.gethostbyname("localhost")):
    try:
        call()
    except PermissionError as error:
        assert "Local Lock" in str(error)
    else:
        raise AssertionError("network operation allowed")
"""
        for flag in ("WRAITH_HEADLESS", "WRAITH_LOCAL_LOCK"):
            result = subprocess.run([sys.executable, "-c", script, str(entry)],
                                    env={**os.environ, flag: "1"}, text=True,
                                    capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(json.loads(result.stdout)["local_lock"])

    def test_credential_argument_rejection_does_not_echo(self):
        entry = Path(__file__).resolve().parents[1] / "agent" / "wraith.py"
        for extra in ("CANARY", "--key=CANARY"):
            result = subprocess.run([sys.executable, "-I", "-S", str(entry),
                                     "credentials", "set", "desktop", extra],
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 1)
            self.assertNotIn("CANARY", result.stdout + result.stderr)
            self.assertIn("Never pass keys", result.stderr)

    def test_profile_rejects_configured_key_before_storage(self):
        path = self.home / "profiles.db"
        with patch.dict(os.environ, OPENAI_API_KEY="privatecanary", WRAITH_PROFILES_PATH=str(path)):
            error = self.invoke("profiles", "add", "example", "--provider", "ollama",
                                "--model", "privatecanary", code=1)
            self.assertNotIn("privatecanary", str(error))
            self.assertFalse(path.exists())

    def test_offline_commands_make_no_socket_attempts(self):
        entry = Path(__file__).resolve().parents[1] / "agent" / "wraith.py"
        script = """
import runpy, sys
entry = sys.argv[1]
attempts = []
def observe(event, args):
    if event.startswith("socket."):
        attempts.append(event)
        raise AssertionError(event)
sys.addaudithook(observe)
for command in ("setup", "doctor", "knowledge status", "providers", "profiles list", "demo"):
    sys.argv = [entry, *command.split(), "--json"]
    try:
        runpy.run_path(entry, run_name="__main__")
    except SystemExit as exit:
        if exit.code:
            raise
if attempts:
    raise AssertionError(attempts)
"""
        result = subprocess.run([sys.executable, "-c", script, str(entry)],
                                env={**os.environ, "WRAITH_LOCAL_LOCK": "1",
                                     "WRAITH_PROFILES_PATH": str(self.home / "profiles.db")},
                                capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)

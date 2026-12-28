import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import warnings
import getpass

from typer.testing import CliRunner
from cli.knowledge import offline_app
from provider_profiles import profiles, ProfileError


class CredentialTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "profiles.db"
        self.values = {}
        for guard in (patch.dict(os.environ, WRAITH_PROFILES_PATH=str(self.path)),
                      patch("socket.socket", side_effect=AssertionError("Unexpected network access")),
                      patch("cli.credentials._vault", return_value=self)):
            guard.start()
            self.addCleanup(guard.stop)
        profiles("add", "sample", "openai", "example")

    def set_password(self, service, account, value):
        self.values[service, account] = value

    def get_password(self, service, account):
        return self.values.get((service, account))

    def delete_password(self, service, account):
        del self.values[service, account]

    def invoke(self, action, name="sample", code=0):
        result = CliRunner().invoke(offline_app, ["credentials", action, name, "--json"])
        self.assertEqual(result.exit_code, code, result.output)
        self.assertNotIn("CANARY", result.output)
        self.assertNotIn(b"CANARY", self.path.read_bytes())
        return json.loads(result.output)

    def store(self, value="CANARY", code=0):
        with patch("cli.credentials._prompt", return_value=value):
            return self.invoke("set", code=code)

    def test_lifecycle_and_profile_isolation(self):
        self.assertEqual(self.invoke("status")["credential"], "absent")
        self.store()
        self.store("SECOND-CANARY")
        self.assertEqual(list(self.values.values()), ["SECOND-CANARY"])
        profiles("add", "other", "openai", "example")
        self.assertEqual(self.invoke("status", "other")["credential"], "absent")
        self.assertEqual(self.invoke("status")["credential"], "present")
        self.assertEqual(self.invoke("remove")["credential"], "removed")
        self.assertFalse(self.values)
        self.assertEqual(self.invoke("remove")["credential"], "absent")

    def test_profile_guard(self):
        self.store()
        with self.assertRaises(ProfileError):
            profiles("remove", "sample")
        with self.assertRaises(ProfileError):
            profiles("update", "sample", "gemini", "example")
        self.invoke("remove")
        profiles("remove", "sample")
        self.invoke("status", code=1)

    def test_profile_change_during_prompt(self):
        def change():
            profiles("update", "sample", "gemini", "example")
            return "CANARY"
        with patch("cli.credentials._prompt", side_effect=change):
            self.invoke("set", code=1)
        self.assertFalse(self.values)

    def test_fail_closed(self):
        with patch.object(self, "set_password", side_effect=RuntimeError("CANARY")):
            self.store(code=1)
        self.assertFalse(self.values)
        self.store()
        with patch.object(self, "delete_password", side_effect=RuntimeError("CANARY")):
            self.invoke("remove", code=1)
        self.assertEqual(self.invoke("status")["credential"], "present")
        with patch("cli.credentials._vault", side_effect=ImportError("CANARY")):
            self.invoke("status", code=1)

    def test_noninteractive_and_unsafe_prompts(self):
        from cli.credentials import _prompt
        self.invoke("set", code=1)
        with patch("sys.stdin.isatty", return_value=True):
            with patch("getpass.getpass", return_value="  "), self.assertRaises(ProfileError):
                _prompt()
            with patch("getpass.getpass", side_effect=lambda _: warnings.warn("unsafe", getpass.GetPassWarning)):
                with self.assertRaises(getpass.GetPassWarning):
                    _prompt()
        self.assertFalse(self.values)

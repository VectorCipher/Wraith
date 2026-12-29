import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from utils.redaction import redact


class RedactionTests(unittest.TestCase):
    def test_structured_and_unstructured_credentials(self):
        for value in ('{"api_key": "CANARY with spaces"}', "Bearer CANARY",
                      "Authorization: Basic CANARY", "Cookie: sid=CANARY",
                      "https://user:CANARY@example.org", "?access_token=CANARY",
                      "password='CANARY'", "sk-or-v1-CANARY1234"):
            self.assertNotIn("CANARY", redact(value))
        self.assertEqual(redact("Processed 12 records"), "Processed 12 records")

    def test_real_terminal_and_file_handlers(self):
        script = """
import logging, sys
from utils.logger import get_logger, setup_logging
setup_logging(log_file=sys.argv[1])
logger = get_logger("fixture")
logger.warning("fixture %s", "CANARY_KEY")
logging.getLogger("thirdparty").warning("Authorization: Bearer CANARY_AUTH")
try:
    raise RuntimeError("CANARY_EXCEPTION")
except RuntimeError:
    logger.exception("failure")
"""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.log"
            result = subprocess.run([sys.executable, "-c", script, str(path)],
                                    env={**os.environ, "OPENROUTER_API_KEY": "CANARY_KEY"},
                                    text=True, capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            for output in (result.stdout + result.stderr, path.read_text()):
                self.assertIn("fixture", output)
                self.assertIn("REDACTED", output)
                self.assertIn("withheld", output)
                self.assertNotIn("CANARY", output)

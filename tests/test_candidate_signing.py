"""Exercise the actual release shell guards without requesting an OIDC token."""
from pathlib import Path
import os
import runpy
import shutil
import subprocess
import tempfile
import textwrap
import unittest


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = (ROOT / ".github/workflows/report-safety.yml").read_text(encoding="utf-8")
BASH = (shutil.which("bash") if os.name != "nt" else
        shutil.which(r"C:\Program Files\Git\bin\bash.exe"))


def step(name):
    body = WORKFLOW.split("- name: " + name, 1)[1].split("run: |", 1)[1]
    return textwrap.dedent(body.split("\n      - ", 1)[0])


@unittest.skipUnless(BASH, "Requires Bash and GNU coreutils")
class SigningChecks(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.folder = self.root / "candidate"
        self.files = runpy.run_path(str(ROOT / "tools/build_offline_rc.py"))["build"](self.folder)

    def shell(self, script, cwd, success):
        result = subprocess.run([BASH, "-s"], input=script, text=True, cwd=cwd,
                                capture_output=True, timeout=20)
        self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)

    def test_reviewed_inputs(self):
        guard = step("Check reviewed RC1 inputs before signing")
        self.shell(guard, self.folder, True)
        for path in self.files:
            with self.subTest(file=path.name):
                original = path.read_bytes()
                path.write_bytes(original + b"changed")
                self.shell(guard, self.folder, False)
                path.unlink()
                self.shell(guard, self.folder, False)
                path.write_bytes(original)
        (self.folder / "extra").touch()
        self.shell(guard, self.folder, False)

    def test_verifier_control_flow(self):
        # A stub tests command dispatch and failure handling only.
        verify = step("Verify all three signed subjects against this workflow and commit")
        stub = """
        BUNDLE=fixture.json
        GITHUB_REPOSITORY=VectorCipher/Wraith
        GITHUB_SHA=fixture
        GITHUB_REF=refs/heads/release/v0.3.0
        gh() {
            echo "$3" >> calls
            test -f "$3" && test "$3" != "$reject"
        }
        """
        staged = self.folder / "wraith-offline-0.3.0-rc.1.sigstore.json"
        self.shell(stub + "reject=none\n" + verify, self.root, False)
        self.assertFalse(staged.exists())
        (self.root / "fixture.json").write_text("synthetic")
        for path in self.files:
            self.shell(stub + f"reject=candidate/{path.name}\n" + verify, self.root, False)
            self.assertFalse(staged.exists())
        calls = self.root / "calls"
        calls.write_text("")
        self.shell(stub + "reject=none\n" + verify, self.root, True)
        self.assertEqual(calls.read_text().splitlines(), ["candidate/" + f.name for f in self.files])
        self.assertEqual(staged.read_text(), "synthetic")

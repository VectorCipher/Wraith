import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
import zipfile


ROOT = Path(__file__).resolve().parents[1]


class OfflineArchiveTests(unittest.TestCase):
    def test_rebuild_and_extracted_cli(self):
        build = runpy.run_path(str(ROOT / "tools/build_offline_rc.py"))["build"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive, inventory, sums = build(root)
            self.assertEqual(sums.read_bytes(), build(root / "second")[2].read_bytes())
            self.assertEqual(sums.read_text().splitlines(), [
                f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}"
                for path in (archive, inventory)])
            version = (ROOT / "VERSION").read_text().strip()
            bom = json.loads(inventory.read_text())
            self.assertEqual(bom["metadata"]["component"]["version"], version)
            folder = root / "extracted"
            with zipfile.ZipFile(archive) as bundle:
                self.assertFalse(any(n.startswith(("core/", "llm/", "scanner/", "cli/main"))
                                     for n in bundle.namelist()))
                bundle.extractall(folder)
            pins = (folder / "requirements.txt").read_text().splitlines()
            self.assertEqual([f"{c['name']}=={c['version']}" for c in bom["components"]],
                             [line.split(";")[0].strip() for line in pins if "==" in line])
            env = dict(os.environ, WRAITH_HEADLESS="1", HOME=tmp, USERPROFILE=tmp,
                       WRAITH_CATALOG_PATH=str(root / "catalog.db"),
                       WRAITH_PROFILES_PATH=str(root / "profiles.db"))
            env["PYTHONPATH"] = os.pathsep.join(
                path for path in env.get("PYTHONPATH", "").split(os.pathsep)
                if path and Path(path).resolve() != ROOT / "agent")

            def launch(*args, code=0):
                result = subprocess.run([sys.executable, "offline.py", *args], cwd=folder,
                                        env=env, capture_output=True, text=True, timeout=20)
                self.assertEqual(result.returncode, code, result.stderr)
                return result.stdout + result.stderr

            self.assertEqual(launch("--version").strip(), version)
            self.assertNotIn("scan", launch("--help"))
            self.assertEqual(json.loads(launch("demo", "--json"))["integrity"], "ok")
            self.assertEqual(len(json.loads(launch("providers", "--json"))), 8)
            self.assertNotIn("CANARY", launch("credentials", "set", "demo", "CANARY", code=1))

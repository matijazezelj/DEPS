import concurrent.futures
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

setup = Path(__file__).resolve().parents[1] / "scripts" / "setup.py"


class TokenTests(unittest.TestCase):
    def test_names_and_concurrent_revocation(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root / ".env.example").write_text("")

            def command(*args, check=True):
                return subprocess.run(
                    [sys.executable, setup, *args],
                    cwd=root,
                    check=check,
                    capture_output=True,
                )

            command()
            previous = (root / ".secrets/reader.token").read_bytes()
            for name in ("Reader", "readEr", "rℯader"):
                self.assertNotEqual(
                    command("issue", name, "admin", check=False).returncode, 0
                )
            self.assertEqual(previous, (root / ".secrets/reader.token").read_bytes())
            with concurrent.futures.ThreadPoolExecutor(8) as pool:
                tasks = [
                    pool.submit(command, "issue", f"ci{i}", "read") for i in range(20)
                ]
                tasks.append(pool.submit(command, "revoke", "reader"))
                for task in tasks:
                    task.result()
            registry = json.loads((root / ".secrets/server/tokens.json").read_text())
            self.assertEqual(set(registry), {"admin"} | {f"ci{i}" for i in range(20)})

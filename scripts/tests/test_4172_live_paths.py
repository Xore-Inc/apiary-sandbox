"""APIARY-4172: under CI (CI=true) the sandbox workers refuse to run on a live path.

Some CI runners are accounts on machines that also run the stack. A test that
leaves a spool or results path at its default would work against production.
"""

import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
# The same pattern as in APIARY's scripts/live_path_guard.py.
LIVE_PATH = r"^((/opt/stacks/apiary|/var/dockge|/mnt/usb-recovery|/etc/apiary|/var/lib/apiary|/var/lib/apiary-uploads)(/|$)|/var/lib/honeypot|/etc/honeypot|/run/honeypot|/run/lock/honeypot|/(ghidra|cape|windows-sandbox)-(requests|results))"
# Never a real folder: without the refusal the worker would still find nothing.
TARGET = "/var/lib/honeypot-sandbox/test-4172-no-such-dir"

PYTHON_WORKERS = (
    "sandbox/cape/worker/cape-worker.py",
    "sandbox/honeypot-sandbox-purge.py",
    "sandbox/live/recordings_purge.py",
)
# Script -> a live path it takes when nothing is overridden.
SHELL_WORKERS = {
    "sandbox/worker.sh": "/var/lib/honeypot-sandbox",
    "sandbox/process-web-requests.sh": "/var/lib/honeypot-sandbox/requests",
    "sandbox/windows/run_pending.sh": "/windows-sandbox-requests",
    "sandbox/windows/process-windows-web-requests.sh": "/var/lib/honeypot-windows-sandbox",
    "sandbox/ghosts/run_pending.sh": "/var/lib/honeypot-ghosts-sandbox",
    "sandbox/ghosts/process-ghosts-web-requests.sh": "/var/lib/honeypot-ghosts-sandbox",
}


class WorkersRefuseUnderCI(unittest.TestCase):
    def run_worker(self, argv):
        env = {"PATH": os.environ["PATH"], "HOME": tempfile.gettempdir(), "CI": "true"}
        return subprocess.run(
            argv, env=env, capture_output=True, text=True, timeout=60, check=False
        )

    def test_every_worker_has_the_same_pattern(self):
        for name in (*PYTHON_WORKERS, *SHELL_WORKERS):
            with self.subTest(name):
                self.assertIn(LIVE_PATH, (ROOT / name).read_text())

    def test_the_pattern(self):
        for path in SHELL_WORKERS.values():
            self.assertRegex(path, LIVE_PATH)
        for path in ("/tmp/x", "/var/lib/github-runner-data/_work/r", "/etc/apiary-ci/d.json"):
            self.assertIsNone(re.search(LIVE_PATH, path), path)

    @unittest.skipIf(os.geteuid() == 0, "without the refusal this would run as root")
    def test_shell_workers_refuse_their_default_paths(self):
        for name, path in SHELL_WORKERS.items():
            with self.subTest(name):
                result = self.run_worker(["bash", str(ROOT / name)])
                self.assertEqual(result.returncode, 78, result.stderr)
                self.assertIn(f"(#4172): {path}", result.stderr)

    @unittest.skipIf(os.geteuid() == 0, "without the refusal this would run as root")
    def test_python_workers_refuse_their_default_paths(self):
        for name in PYTHON_WORKERS:
            command = [sys.executable, str(ROOT / name)]
            if name.endswith("recordings_purge.py"):
                # The folder goes in as code, not as an argument of the child: the live
                # path guard stops a test that hands a child process a live path.
                code = "import runpy, sys; sys.argv = [{0!r}, {1!r}]; runpy.run_path({0!r}, run_name='__main__')"
                command = [sys.executable, "-c", code.format(str(ROOT / name), TARGET)]
            with self.subTest(name):
                result = self.run_worker(command)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("refusing live paths under CI=true (#4172)", result.stderr)


if __name__ == "__main__":
    unittest.main()

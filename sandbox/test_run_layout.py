#!/usr/bin/env python3
"""#4673: what a run may name as its subfolder and working directory."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import run_layout  # noqa: E402

VECTORS = json.loads((HERE / "run_layout_vectors.json").read_text(encoding="utf-8"))


class SubfolderTest(unittest.TestCase):
    def test_plain_folders_are_taken_as_typed(self):
        for text in VECTORS["accept"]:
            with self.subTest(text=text):
                self.assertEqual(run_layout.subfolder(text), text.replace("\\", "/"))

    def test_everything_else_is_refused_not_cleaned(self):
        for text in VECTORS["refuse"]:
            with self.subTest(text=text), self.assertRaises(ValueError):
                run_layout.subfolder(text)

    def test_a_subfolder_goes_below_the_users_folders_only(self):
        for system, location in (
            ("linux", "system"),
            ("linux", "root"),
            ("windows", "windows"),
            ("windows", "root"),
        ):
            with self.subTest(location=location), self.assertRaises(ValueError):
                run_layout.layout(system, location, "app", "")
        self.assertEqual(run_layout.layout("windows", "appdata", "a\\b", "temp"), ("a/b", "temp"))
        # Without one, any start location stays as before.
        self.assertEqual(run_layout.layout("linux", "root", "", None), ("", ""))

    def test_the_working_directory_is_out_of_the_list(self):
        for text in ("..", "/tmp", "C:\\", "system", "root", "windows"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                run_layout.layout("linux", "home", "", text)
        with self.assertRaises(ValueError):
            run_layout.layout("linux", "home", ["a"], "")


class RunnerTest(unittest.TestCase):
    """The option checks of run-linux-sample.sh, run as they stand up to the
    point where the layout is settled; root, base image and libvirt are stand-ins."""

    def settle(self, options):
        text = (HERE / "run-linux-sample.sh").read_text(encoding="utf-8")
        checks, found, _ = text.partition("  # #4182: the Debian ARM guest is a headless server")
        self.assertTrue(found)
        checks = checks.replace("[[ ${EUID} -eq 0 ]]", "true", 1)
        with tempfile.TemporaryDirectory() as name:
            home = Path(name)
            (home / "run.sh").write_text(
                checks + 'fi\nprintf "%s|%s" "$start_subfolder" "$working_directory"\n',
                encoding="utf-8",
            )
            (home / "run_layout.py").write_bytes((HERE / "run_layout.py").read_bytes())
            (home / "virsh").write_text("#!/bin/sh\n", encoding="utf-8")
            (home / "virsh").chmod(0o755)
            for file in ("sample", "disk"):
                (home / file).write_text("x", encoding="utf-8")
            (home / "options.json").write_text(json.dumps({"options": options}), encoding="utf-8")
            stand_ins = {
                f"SANDBOX_LINUX_{part}": f"{name}/disk" for part in ("BASE", "KERNEL", "INITRD")
            }
            return subprocess.run(
                [
                    "bash",
                    f"{name}/run.sh",
                    "--i-understand-this-executes-untrusted-code",
                    f"{name}/sample",
                ]
                + ["--run-options", f"{name}/options.json"],
                env={
                    **os.environ,
                    **stand_ins,
                    "SANDBOX_LINUX_GUEST": "headless",
                    "PATH": f"{name}:{os.environ['PATH']}",
                },
                capture_output=True,
                text=True,
                timeout=30,
            )

    def test_the_runner_takes_a_subfolder_and_a_working_directory(self):
        for options, settled in (
            ({}, "|"),
            ({"working_directory": "temp"}, "|temp"),
            (
                {"start_subfolder": "Prüfung\\zweite Ebene", "working_directory": "temp"},
                "Prüfung/zweite Ebene|temp",
            ),
        ):
            with self.subTest(options=options):
                run = self.settle(options)
                self.assertEqual((run.returncode, run.stdout), (0, settled), run.stderr)

    def test_the_runner_refuses_what_leaves_the_folder(self):
        run = self.settle({"start_subfolder": "../x"})
        self.assertEqual((run.returncode, run.stdout), (1, ""), run.stderr)


if __name__ == "__main__":
    unittest.main()

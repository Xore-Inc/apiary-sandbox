#!/usr/bin/env python3
"""#4673: what a run may name as its subfolder and working directory."""

import json
import sys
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


if __name__ == "__main__":
    unittest.main()

"""apiary-sandbox#52: a run records the SHA-256 of the files it left behind, whole files only,
marked as the guest's own report, or says why there is none."""

import hashlib
import importlib.util
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("export_result", HERE / "export-result.py")
EXPORT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(EXPORT)
RUNNER = (HERE / "guest-runner.sh").read_text()


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Guest(unittest.TestCase):
    """The runner's own step, run as it is written."""

    def lines(self, make) -> dict:
        block = RUNNER.split("# #52: file digests", 1)[1].split("# #52: end", 1)[0]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = make(root)
            (root / "files-created-or-changed.tsv").write_text(
                "".join(f"{p}\t1\t1\n" for p in paths)
            )
            subprocess.run(
                ["bash", "-c", f"set -euo pipefail\nresult=$1\n# {block}", "step", tmp],
                check=True,
                timeout=90,
            )
            rows = (root / "files-digests.tsv").read_text().splitlines()
            return {Path(path).name: value for value, path in (row.split("\t", 1) for row in rows)}

    def test_the_lists_before_and_after_are_compared_in_one_order(self):
        steps = [
            line.strip()
            for line in RUNNER.splitlines()
            if "files-before.tsv" in line or "files-after.tsv" in line
        ]
        self.assertEqual(len(steps), 3)
        for step in steps:
            self.assertRegex(step, r"(^|\| )LC_ALL=C (sort|comm) ")

    def test_whole_files_get_their_digest_and_the_rest_a_reason(self):
        def make(root):
            (root / "kept.bin").write_bytes(b"payload")
            (root / "-n name with spaces").write_bytes(b"other")
            (root / "empty").write_bytes(b"")
            with (root / "big").open("wb") as handle:
                handle.truncate(50 * 1024 * 1024 + 1)
            (root / "folder").mkdir()
            (root / "link").symlink_to(root / "kept.bin")
            os.mkfifo(root / "pipe")
            names = ("kept.bin", "-n name with spaces", "empty", "big", "folder", "link", "pipe")
            return [str(root / name) for name in (*names, "gone")]

        self.assertEqual(
            self.lines(make),
            {
                "kept.bin": digest(b"payload"),
                "-n name with spaces": digest(b"other"),
                "empty": "empty",
                "big": "too_large",
                "folder": "not_a_file",
                "link": "not_a_file",
                "pipe": "not_a_file",
                "gone": "not_a_file",
            },
        )

    def test_browser_caches_take_none_of_the_budget(self):
        def make(root):
            (root / ".cache").mkdir()
            (root / ".cache" / "entry").write_bytes(b"x")
            return [str(root / ".cache" / "entry")]

        self.assertEqual(self.lines(make), {})


class Exporter(unittest.TestCase):
    ROWS = [
        "/tmp/a\t7\t1764000000",
        "/tmp/big\t60000000\t1764000000",
        "/tmp/empty\t0\t1764000000",
        "/tmp/late\t3\t1764000000",
        "/tmp/busy\t3\t1764000000",
        "/tmp/forged\t3\t1764000000",
    ]

    def read(self, text):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "files-digests.tsv"
            if text is not None:
                path.write_text(text)
            return EXPORT.files_written(self.ROWS, digests=EXPORT.file_digests(path))

    def test_each_file_has_its_digest_or_the_reason_there_is_none(self):
        # The second line is Android's `sha256sum` form.
        out = self.read(
            f"{'a' * 64}\t/tmp/a\nchanged\t/tmp/busy\nNOT-A-DIGEST\t/tmp/forged\n"
            f"{'e' * 64}  /tmp/empty\n"
        )
        rows = {row["path"]: row for row in out}
        self.assertEqual(
            (rows["/tmp/a"]["sha256"], rows["/tmp/a"]["digest_by"], rows["/tmp/a"]["size"]),
            ("a" * 64, "guest", 7),
        )
        self.assertEqual(
            {path: row.get("digest_missing") for path, row in rows.items() if path != "/tmp/a"},
            {
                "/tmp/big": "too_large",
                "/tmp/empty": "empty",
                "/tmp/late": "not_read",
                "/tmp/busy": "changed",
                "/tmp/forged": "not_read",
            },
        )
        self.assertFalse(any("sha256" in row for path, row in rows.items() if path != "/tmp/a"))

    def test_a_size_no_file_can_have_is_not_taken(self):
        # The list is the guest's: a damaged line must not end the export or reach the store.
        for size in ("9" * 5000, "9" * 30, "\u0663\u0664", "-5"):
            row = EXPORT.files_written([f"/tmp/a\t{size}\t1764000000"], digests={})[0]
            self.assertIsNone(row.get("size"), size[:40])
            self.assertEqual(row["digest_missing"], "not_read")

    def test_a_tab_in_a_file_name_puts_no_number_of_its_own_there(self):
        row = EXPORT.files_written([f"/tmp/a\t{'9' * 30}\t7\t1764000000"], digests={})[0]
        self.assertIsNone(row.get("size"))

    def test_android_sha256sum_output_is_read(self):
        rows = self.read(f"{'b' * 64}  /tmp/late\n")
        self.assertEqual({r["path"]: r.get("sha256") for r in rows}["/tmp/late"], "b" * 64)

    def test_a_run_without_the_step_says_nothing(self):
        for row in self.read(None):
            self.assertEqual(set(row), {"path", "process", "at", "op"})


if __name__ == "__main__":
    unittest.main()

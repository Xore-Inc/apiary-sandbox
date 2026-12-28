"""#4673: the subfolder and working directory of a Windows file run: the host's
checks, the guest's walk (PowerShell, run here when pwsh is there) and what the
result says about the place. Stdlib unittest."""

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import winsbx  # noqa: E402

ORCHESTRATOR = (HERE / "guest-orchestrator.ps1").read_text(encoding="utf-8-sig")


class HostTest(unittest.TestCase):
    def test_a_folder_and_working_directory_are_taken(self):
        applied = winsbx.normalize_options(
            {
                "start_subfolder": "Vendor\\App 1",
                "working_directory": "temp",
                "start_location": "appdata",
            }
        )
        self.assertEqual(applied["start_subfolder"], "Vendor/App 1")
        self.assertEqual(applied["working_directory"], "temp")

    def test_a_run_without_them_records_neither(self):
        applied = winsbx.normalize_options({})
        self.assertNotIn("start_subfolder", applied)
        self.assertNotIn("working_directory", applied)

    def test_what_leaves_the_folder_is_refused(self):
        for raw in (
            {"start_subfolder": "..\\x"},
            {"start_subfolder": "C:\\Windows"},
            {"start_subfolder": "\\\\server\\share"},
            {"start_subfolder": "CON"},
            {"start_subfolder": "app", "start_location": "windows", "elevate": True},
            {"working_directory": "C:\\"},
            {"working_directory": "windows"},
        ):
            with self.subTest(raw=raw), self.assertRaises(winsbx.RunOptionError):
                winsbx.normalize_options(raw)

    def test_a_url_run_takes_neither(self):
        for raw in ({"start_subfolder": "a"}, {"working_directory": "temp"}):
            with self.subTest(raw=raw), self.assertRaises(winsbx.RunOptionError):
                winsbx.normalize_options({**raw, "browser": "edge"}, url_run=True)


class ObservedTest(unittest.TestCase):
    PLACED = r"C:\Users\anna\AppData\Roaming\app\a.exe"

    def event(self, command_line, cwd, eid=1):
        return {"id": eid, "data": {"CommandLine": command_line, "CurrentDirectory": cwd}}

    def test_the_process_that_was_started_says_where_it_stood(self):
        observed, refused = winsbx.observed_placement(
            [
                self.event("powershell.exe -File other.ps1", "C:\\"),
                self.event(f'"{self.PLACED}" -x', "C:\\Temp\\"),
            ],
            [f"2026-12-27T10:00:00Z sample_placed {self.PLACED}"],
        )
        self.assertEqual(observed, {"sample_path": self.PLACED, "working_dir": "C:\\Temp\\"})
        self.assertEqual(refused, "")

    def test_what_was_not_seen_is_unknown(self):
        self.assertEqual(
            winsbx.observed_placement([], [])[0],
            {"sample_path": "unknown", "working_dir": "unknown"},
        )

    def test_a_refusal_is_reported(self):
        _, refused = winsbx.observed_placement(
            [], ["2026-12-27T10:00:00Z placement : REFUSED -- x is a link"]
        )
        self.assertEqual(refused, "x is a link")


@unittest.skipUnless(shutil.which("pwsh"), "no PowerShell here")
class GuestWalkTest(unittest.TestCase):
    """The orchestrator's own functions, against real folders and links."""

    def walk(self, root: Path, folder: str) -> subprocess.CompletedProcess:
        functions = ORCHESTRATOR[ORCHESTRATOR.index("function Assert-PlainFolder") :]
        functions = functions[
            : functions.index("\nfunction ", functions.index("function Join-Inside") + 10)
        ]
        script = root.parent / "walk.ps1"
        script.write_text(
            functions
            + '\ntry { Join-Inside $args[0] $args[1] } catch { Write-Output "REFUSED $($_.Exception.Message)" }\n',
            encoding="utf-8",
        )
        return subprocess.run(
            ["pwsh", "-NoProfile", "-NonInteractive", "-File", str(script), str(root), folder],
            capture_output=True,
            text=True,
            timeout=120,
            check=True,
        )

    def test_folders_are_made_and_links_and_climbing_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, outside = Path(tmp) / "root", Path(tmp) / "outside"
            root.mkdir()
            outside.mkdir()
            (root / "link").symlink_to(outside)
            (root / "dangling").symlink_to(Path(tmp) / "nowhere")
            (root / "file").write_text("x")
            made = self.walk(root, "App 1/data").stdout.strip()
            self.assertEqual(Path(made), root / "App 1" / "data")
            self.assertTrue((root / "App 1" / "data").is_dir())
            for folder in (
                "../x",
                "a/../../x",
                "/etc",
                "a//b",
                ".",
                "link",
                "link/sub",
                "dangling",
                "file",
                "file/sub",
            ):
                with self.subTest(folder=folder):
                    self.assertTrue(self.walk(root, folder).stdout.startswith("REFUSED"), folder)
            self.assertEqual(list(outside.iterdir()), [])
            self.assertFalse((Path(tmp) / "nowhere").exists())
            self.assertFalse((Path(tmp) / "x").exists())
            # A root that is itself a link (a redirected folder) is refused too.
            (Path(tmp) / "redirected").symlink_to(outside)
            self.assertTrue(self.walk(Path(tmp) / "redirected", "a").stdout.startswith("REFUSED"))


if __name__ == "__main__":
    unittest.main()

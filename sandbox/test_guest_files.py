"""What the host takes from a guest's result folder and how it reads it. Invented
files only; no guest and no libguestfs."""

import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE / "windows/orchestrate")]
import export_result as windows_export  # noqa: E402
import guest_files  # noqa: E402
import run_sample  # noqa: E402
import winsbx  # noqa: E402

spec = importlib.util.spec_from_file_location("linux_export", HERE / "export-result.py")
linux_export = importlib.util.module_from_spec(spec)
spec.loader.exec_module(linux_export)

RUNNER = (HERE / "run-linux-sample.sh").read_text()


class Folder(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.guest = self.root / "guest"
        self.guest.mkdir()
        self.result = self.root / "result"
        self.result.mkdir()
        self.secret = self.root / "host-file"
        self.secret.write_text("host only, invented\n")

    def stream(self, folder: Path | None = None) -> io.BytesIO:
        """The folder as virt-tar-out sends it."""
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w") as tar:
            tar.add(folder or self.guest, ".")
        out.seek(0)
        return out

    def take(self):
        return guest_files.take(self.stream(), self.result)


class Take(Folder):
    def test_known_plain_files_come_over(self):
        (self.guest / "trace").mkdir()
        (self.guest / "trace/strace.12").write_text("x")
        (self.guest / "stdout.txt").write_text("hello")
        record = self.take()
        self.assertEqual((self.result / "stdout.txt").read_text(), "hello")
        self.assertEqual((self.result / "trace/strace.12").read_text(), "x")
        self.assertEqual((record["taken"], record["left_out"], record["ended"]), (2, {}, ""))
        self.assertEqual((self.result / "stdout.txt").stat().st_mode & 0o777, 0o600)

    def test_no_link_pipe_or_second_name(self):
        (self.guest / "stdout.txt").symlink_to(self.secret)
        (self.guest / "trace").symlink_to(self.root)
        os.mkfifo(self.guest / "exit-status.txt")
        (self.guest / "stderr.txt").write_text("a")
        os.link(self.guest / "stderr.txt", self.guest / "kernel.txt")
        record = self.take()
        self.assertEqual(record["taken"], 1)
        self.assertEqual(record["left_out"], {"not a plain file": 4})
        self.assertEqual(len(list(self.result.iterdir())), 1)

    def test_a_name_of_the_host(self):
        (self.result / "network.pcap").write_text("host")
        (self.result / "stdout.txt").write_text("host")
        for name in ("network.pcap", "host-timeout.txt", "report.json", "egress-summary.json"):
            (self.guest / name).write_text("guest")
        (self.guest / "stdout.txt").write_text("guest")
        (self.guest / "ids").mkdir()
        (self.guest / "ids/summary.json").write_text("{}")
        record = self.take()
        self.assertEqual(record["taken"], 0)
        self.assertEqual(
            sorted(p.name for p in self.result.iterdir()), ["network.pcap", "stdout.txt"]
        )
        self.assertEqual((self.result / "network.pcap").read_text(), "host")
        self.assertEqual((self.result / "stdout.txt").read_text(), "host")
        self.assertEqual(record["left_out"]["the host has a file of this name"], 1)

    def test_names_that_climb(self):
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w") as tar:
            for name in (
                "../stdout.txt",
                "/stdout.txt",
                "trace/../../stdout.txt",
                "trace/strace.1/x",
            ):
                info = tarfile.TarInfo(name)
                info.size = 1
                tar.addfile(info, io.BytesIO(b"x"))
        out.seek(0)
        record = guest_files.take(out, self.result)
        self.assertEqual((record["taken"], record["left_out"]), (0, {"unknown name": 4}))
        self.assertEqual(list(self.result.iterdir()), [])

    def test_the_limits(self):
        for name in ("stderr.txt", "stdout.txt"):
            (self.guest / name).write_bytes(b"x" * 100)
        with patch.object(guest_files, "MAX_FILE", 99):
            record = self.take()
        self.assertEqual(sorted(record["shortened"]), ["stderr.txt", "stdout.txt"])
        self.assertEqual((self.result / "stdout.txt").stat().st_size, 99)
        for limit, value in (("MAX_TOTAL", 100), ("MAX_ENTRIES", 1), ("MAX_STREAM", 150)):
            with self.subTest(limit), tempfile.TemporaryDirectory() as fresh:
                with patch.object(guest_files, limit, value):
                    record = guest_files.take(self.stream(), Path(fresh))
                self.assertEqual((record["taken"], record["ended"]), (1, "limit"))

    def test_a_stream_that_breaks_off(self):
        (self.guest / "stdout.txt").write_bytes(b"x" * 5000)
        record = guest_files.take(io.BytesIO(self.stream().getvalue()[:2048]), self.result)
        self.assertIn("broken stream", record["ended"])

    def disk(self, script: str) -> int:
        (self.root / "bin").mkdir()
        tool = self.root / "bin/virt-tar-out"
        tool.write_text(f"#!/bin/sh\n{script}\n")
        tool.chmod(0o755)
        # Not the guest's real folder name: under CI no test names a live path (APIARY-4172).
        with (
            patch.dict(os.environ, {"PATH": f"{self.root}/bin:{os.environ['PATH']}"}),
            patch.object(guest_files, "GUEST_DIR", "/invented/result"),
        ):
            return guest_files.take_from_disk(Path("/invented.qcow2"), self.result)

    def test_the_copy_from_a_disk(self):
        (self.guest / "stdout.txt").write_text("hello")
        self.assertEqual(self.disk(f"exec tar -C {self.guest} -cf - ."), 0)
        self.assertEqual(json.loads((self.result / "guest-files.json").read_text())["taken"], 1)

    def test_a_copy_that_fails(self):
        self.assertEqual(self.disk("exit 1"), 1)
        record = json.loads((self.result / "guest-files.json").read_text())
        self.assertTrue(record["ended"])

    def test_a_copy_that_does_not_end(self):
        with patch.object(guest_files, "MAX_SECONDS", 0.3):
            self.assertEqual(self.disk("exec sleep 60"), 0)
        self.assertEqual(
            json.loads((self.result / "guest-files.json").read_text())["ended"], "time"
        )


class Names(unittest.TestCase):
    """The lists against the scripts that write the files."""

    def test_everything_the_guest_writes_is_known(self):
        text = (HERE / "guest-runner.sh").read_text()
        names = set(re.findall(r"\$\{?result\}?/([A-Za-z0-9_.-]+\.[a-z0-9]+)", text))
        for script in ("guest-interact.py", "guest-monitor.py"):
            body = (HERE / script).read_text()
            names |= set(re.findall(r'(?:result_path|path\.join)\((?:args\.)?out, "([^"]+)"', body))
        self.assertGreater(len(names), 35)
        self.assertEqual({n for n in names if not guest_files.known(n)}, set())

    def test_nothing_the_host_writes_is_a_guest_name(self):
        written = set(re.findall(r'>+ ?"\$result/([^"$]+)"', RUNNER))
        written |= {"network.pcap", "egress-any.pcap", "console.log", "screen.webm", "screen.meta"}
        self.assertIn("host-timeout.txt", written)
        self.assertEqual({n for n in written if guest_files.known(n)}, set())


class Runner(Folder):
    """The runner's own lines from the copy to the end, with stand-ins for the tools."""

    def run_tail(self, copy_ends: str = "") -> dict:
        start = RUNNER.index("if [[ $guest_kind != android ]]; then\n  # The guest's root decides")
        tail = RUNNER[start : RUNNER.index('setfacl -b "$result"')]
        cut = RUNNER[RUNNER.index("evidence_cut() {") : RUNNER.index("stop_capture() {")]
        (self.result / "network.pcap").write_text("host")
        (self.result / "egress-summary.json").write_text('{"packets":0}')
        (self.root / "bin").mkdir()
        tool = self.root / "bin/virt-tar-out"
        tool.write_text(f"#!/bin/sh\n{copy_ends}\nexec tar -C {self.guest} -cf - .\n")
        tool.chmod(0o755)
        body = (HERE / "guest_files.py").read_text()
        self.assertEqual(body.count(guest_files.GUEST_DIR), 1)
        copy = self.root / "bin/guest_files.py"
        copy.write_text(body.replace(guest_files.GUEST_DIR, "/invented/result"))
        script = f"""set -euo pipefail
export PATH={self.root}/bin:$PATH
result={self.result} script_dir={self.root}/bin overlay=/invented guest_kind=desktop live_video=false
hash=0 sample=/x/sample job=job run_id= live_interactive=0 control_mode= network_mode=isolated
fake_internet=false run_net=isolated pcap_max_packets=1 zeek_max_bytes=100
{cut}
{tail}
"""
        done = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=20)
        self.assertEqual(done.returncode, 0, done.stderr)
        return json.loads((self.result / "report.json").read_text())

    def test_links_of_the_guest_reach_no_host_file(self):
        for name in ("submitted.sha256", "replay-state.json", "report.json", "stdout.txt"):
            (self.guest / name).symlink_to(self.secret)
        (self.guest / "exit-status.txt").symlink_to("/dev/zero")
        (self.guest / "host-timeout.txt").write_text("forged")
        report = self.run_tail()
        self.assertEqual(self.secret.read_text(), "host only, invented\n")
        self.assertEqual(report["exit_status"], "guest-no-result")
        self.assertEqual((self.result / "network.pcap").read_text(), "host")
        self.assertIn("guest results: 5 left out (not a plain file)", report["evidence_cut"])
        self.assertIn("guest results: 1 left out (unknown name)", report["evidence_cut"])

    def test_an_ordinary_run(self):
        (self.guest / "exit-status.txt").write_text("completed\n")
        report = self.run_tail()
        self.assertEqual((report["exit_status"], report["evidence_cut"]), ("completed", []))

    def test_a_failed_copy_ends_no_run(self):
        (self.guest / "exit-status.txt").write_text("completed\n")
        report = self.run_tail("exit 1")
        self.assertEqual(report["exit_status"], "guest-no-result")
        self.assertEqual(len(report["evidence_cut"]), 1)
        self.assertIn("guest results: ended early", report["evidence_cut"][0])
        self.assertEqual((self.result / "network.pcap").read_text(), "host")

    def test_a_copy_without_a_record_is_named(self):
        (self.result / "guest-files.json").mkdir()  # the copy cannot write it
        self.assertIn("guest results: not copied", self.run_tail()["evidence_cut"])

    def test_a_long_exit_status(self):
        (self.guest / "exit-status.txt").write_bytes(b"\x1b[31m" + b"a" * 100_000)
        self.assertEqual(self.run_tail()["exit_status"], "[31m" + "a" * 59)


class Asked:
    """A file that gives only as much as it is asked for, and refuses to be read whole."""

    def __init__(self, size: int, limit: int):
        self.size, self.limit = size, limit

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def read(self, n: int = -1) -> bytes:
        if not 0 <= n <= self.limit + 1:
            raise AssertionError(f"asked for {n} bytes with a limit of {self.limit}")
        return b"x" * min(n, self.size)


class Read(Folder):
    EXPORTS = (linux_export, windows_export)

    def test_plain_files_only(self):
        link, pipe = self.root / "link", self.root / "pipe"
        link.symlink_to(self.secret)
        os.mkfifo(pipe)
        for path in (link, pipe, self.root, self.root / "none", Path("/dev/zero")):
            for export in self.EXPORTS:
                with self.subTest(path, export=export.__name__):
                    self.assertIsNone(guest_files.read(path, 10))
                    self.assertEqual(export.text(path), "")

    def test_never_more_than_asked_for(self):
        for export in self.EXPORTS:
            with self.subTest(export.__name__):
                with patch.object(guest_files, "open_plain", lambda _: Asked(1 << 60, 500)):
                    self.assertEqual(len(export.text(self.secret, 500)), 500)
        with patch.object(guest_files, "open_plain", lambda _: Asked(1 << 60, 4 << 20)):
            self.assertEqual(len(winsbx.csv_lines(self.secret)[0]), 4 << 20)

    def test_a_trace_without_line_ends(self):
        trace = self.result / "trace"
        trace.mkdir()
        (trace / "strace.1").symlink_to(self.secret)
        (trace / "strace.2").write_bytes(b"x" * 1000)
        with patch.object(linux_export, "MAX_TRACE_LINE", 10):
            self.assertEqual(linux_export.process_tree(trace, "2026-12-28", "u"), [])

    def test_encodings_stay(self):
        path = self.root / "diff"
        path.write_bytes("a\r\nü".encode("utf-16"))
        self.assertEqual(windows_export.ps_lines(path), ["a", "ü"])
        self.assertEqual(winsbx.csv_lines(path), ["a", "ü"])

    def bundle(self, export, sizes: dict[str, int]):
        for name, size in sizes.items():
            (self.result / name).write_bytes(b"x" * size)
        with patch.object(export, "MAX_BUNDLE_FILE", 100):
            export.write_diagnostics_bundle(self.result, self.root / "bundle.zip")
        with zipfile.ZipFile(self.root / "bundle.zip") as archive:
            return {name: archive.read(name) for name in archive.namelist()}

    def test_the_bundle_says_what_it_shortened(self):
        for export, names in (
            (linux_export, ("stdout.txt", "stderr.txt")),
            (windows_export, ("orchestrator.log", "services_diff.txt")),
        ):
            with self.subTest(export.__name__):
                at, above = names
                files = self.bundle(export, {at: 100, above: 101})
                self.assertEqual((len(files[at]), len(files[above])), (100, 100))
                kept = json.loads(files["shortened.json"])["kept_bytes"]
                self.assertEqual(kept, {above: 100})
                files = self.bundle(export, {at: 100, above: 100})
                self.assertNotIn("shortened.json", files)

    def from_disk(self, code: int = 0):
        """guest_files.from_disk with this folder in place of a guest's."""
        tool = self.root / "bin/virt-tar-out"
        tool.parent.mkdir(exist_ok=True)
        tool.write_text(
            f'#!/bin/sh\necho "$4" >>{self.root}/asked\ncat {self.root}/tar\nexit {code}\n'
        )
        tool.chmod(0o755)
        (self.root / "tar").write_bytes(self.stream().read())
        return patch.dict(os.environ, PATH=f"{tool.parent}:{os.environ['PATH']}")

    def test_a_tree_of_any_names_holds_plain_files_within_the_limits_only(self):
        (self.guest / "sub/more").mkdir(parents=True)
        (self.guest / "sub/more/x.log").write_text("x")
        (self.guest / "big").write_bytes(b"b" * 100)
        (self.guest / "link").symlink_to(self.secret)
        (self.guest / "folder-link").symlink_to(self.root)
        os.mkfifo(self.guest / "pipe")
        asked = []

        def keep(parts, size):
            asked.append((parts, size))
            return size < 100

        with self.from_disk():
            record, good = guest_files.from_disk(
                Path("d"), "/x", lambda s: guest_files.take_tree(s, self.result, keep)
            )
        self.assertTrue(good)
        self.assertEqual(record["left_out"], {"not a plain file": 3, "not wanted or too large": 1})
        self.assertEqual(sorted(asked), [(("big",), 100), (("sub", "more", "x.log"), 1)])
        left = [p.relative_to(self.result).as_posix() for p in self.result.rglob("*")]
        self.assertEqual(sorted(left), ["sub", "sub/more", "sub/more/x.log"])

    def test_names_in_a_tree_cannot_leave_the_folder(self):
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w") as tar:
            for name in ("../a", "/b", "c/../../d", "e", "e", "e/f", "/".join("g" * 20)):
                tar.addfile(tarfile.TarInfo(name), io.BytesIO())
        out.seek(0)
        record = guest_files.take_tree(out, self.result, lambda parts, size: True)
        self.assertEqual(record["left_out"], {"unusable name": 3, "a second file of this name": 2})
        self.assertEqual(sorted(os.listdir(self.root)), ["guest", "host-file", "result"])
        self.assertEqual(sorted(os.listdir(self.result)), ["b", "e"])

    def test_a_path_too_long_for_the_host_is_left_out(self):
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w", format=tarfile.PAX_FORMAT) as tar:
            for name in ("/".join(["n" * 255] * 16), "after"):
                tar.addfile(tarfile.TarInfo(name), io.BytesIO())
        out.seek(0)
        record = guest_files.take_tree(out, self.result, lambda parts, size: True)
        self.assertEqual((record["taken"], record["left_out"]), (1, {"unusable name": 1}))
        self.assertTrue((self.result / "after").is_file())

    def test_many_files_in_a_subfolder_leave_room_for_the_logs_on_top(self):
        budget = winsbx.LogBudget()
        many = sum(budget(("many", str(n)), 1) for n in range(winsbx.MAX_LOG_FILES + 5))
        self.assertEqual(many, winsbx.MAX_LOG_FILES - 200)
        top = sum(budget((f"{n}.evtx",), 1) for n in range(205))
        self.assertEqual(top, 200)

    def test_a_stream_without_end_stops(self):
        for name in range(5):
            (self.guest / str(name)).write_text("x")
        with patch.object(guest_files, "MAX_ENTRIES", 3), self.from_disk(1):
            record, good = guest_files.from_disk(
                Path("d"), "/x", lambda s: guest_files.take_tree(s, self.result, lambda *_: True)
            )
        self.assertEqual((record["ended"], good), ("limit", True))
        with self.from_disk(1):
            self.assertFalse(guest_files.from_disk(Path("d"), "/x", lambda s: {"ended": ""})[1])

    def test_the_windows_logs_come_within_their_limits_and_say_what_is_missing(self):
        (self.guest / "orchestrator.log").write_text("log")
        (self.guest / "sysmon.evtx").write_bytes(b"s" * 60)
        (self.guest / "huge.log").write_bytes(b"h" * 60)
        (self.guest / "link.log").symlink_to(self.secret)
        winsbx.note_cut(self.result, ["guest.pcap: byte limit"])
        with (
            self.from_disk(),
            patch.multiple(winsbx, MAX_LOG_FILE=50, MAX_LOG_TOTAL=100, MAX_SYSMON_EXPORT=80),
            patch.object(run_sample, "VM_DISK", self.root / "disk"),
        ):
            run_sample.collect_artifacts_offline(self.result)
        self.assertEqual((self.root / "asked").read_text(), "/Analysis/Logs\n")
        self.assertEqual(
            sorted(os.listdir(self.result)),
            ["evidence-cut.json", "orchestrator.log", "sysmon.evtx"],
        )
        cut = windows_export.merge_cut({}, self.result)["evidence_cut"]
        self.assertEqual(len(cut), 3)
        self.assertEqual(cut[0], "guest.pcap: byte limit")
        with (
            self.from_disk(1),
            patch.object(run_sample, "VM_DISK", self.root / "disk"),
            self.assertRaises(RuntimeError),
        ):
            run_sample.collect_artifacts_offline(self.result)

    def test_the_browsers_downloads_come_within_their_limits(self):
        for name, size in (("a.exe", 10), ("b.exe", 60), ("not-asked.bin", 5)):
            (self.guest / name).write_bytes(b"x" * size)
        (self.guest / "c.exe").symlink_to(self.secret)
        users = subprocess.CompletedProcess([], 0, "Public\ngina\n", "")
        with (
            self.from_disk(),
            patch.object(winsbx, "RUN_DOWNLOADS_DIR", self.result),
            patch.object(winsbx, "MAX_DOWNLOAD_FILE", 50),
            patch.object(winsbx.subprocess, "run", return_value=users),
        ):
            found = winsbx.collect_downloads(Path("d"), "j", {"a.exe", "b.exe", "c.exe"})
        self.assertEqual((self.root / "asked").read_text(), "/Users/gina/Downloads\n")
        self.assertEqual(
            sorted((f["name"], f["size"], f["kept"]) for f in found),
            [("a.exe", 10, True), ("b.exe", 60, False)],
        )
        self.assertEqual(len(os.listdir(self.result)), 1)

    def test_the_windows_logs_never_become_host_files(self):
        (self.result / "network.pcap").write_text("host")
        (self.result / "orchestrator.log").write_text("host")
        for name in ("network.pcap", "orchestrator.log", "extra.json", "sysmon.evtx"):
            (self.guest / name).write_text("guest")
        (self.guest / "ids").mkdir()
        (self.guest / "ids/summary.json").write_text("{}")
        # Two names that become one: a file and a folder.
        (self.guest / "a_").write_text("file")
        (self.guest / "a?").mkdir()
        (self.guest / "a?/x").write_text("folder")
        stats = winsbx.safe_copy_tree(self.guest, self.result)
        self.assertEqual((stats["copied"], stats["skipped_host_names"]), (2, 5))
        self.assertEqual((self.result / "orchestrator.log").read_text(), "host")
        self.assertFalse((self.result / "ids").exists())


if __name__ == "__main__":
    unittest.main()

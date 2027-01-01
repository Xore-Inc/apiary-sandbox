#!/usr/bin/env python3
"""APIARY#4697: the clean-up receipt says what is there after the reset, whatever
the reset itself claimed. Made-up jobs, no guest, no libvirt."""

import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent


def load(name: str, path: str):
    spec = importlib.util.spec_from_file_location(name, HERE / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sys.path.insert(0, str(HERE / "windows/orchestrate"))
receipts = load("cleanup_receipt", "cleanup_receipt.py")
sys.modules["cleanup_receipt"] = receipts
windows = load("windows_run_sample_receipts", "windows/orchestrate/run_sample.py")
ghosts = load("ghosts_run_sample_receipts", "ghosts/orchestrate/run_sample.py")
winsbx = load("winsbx_receipts", "windows/orchestrate/winsbx.py")
cape = load("cape_worker_receipts", "cape/worker/cape-worker.py")

QEMU_IMG = """#!/bin/sh
[ "$1" = info ] && { printf '{"backing-filename": "%s"}' "$(cat "$4.backing")"; exit 0; }
[ -e "$FAIL_CREATE" ] && exit 1
eval disk=\\$$#
prev=; for a; do [ "$prev" = -b ] && printf %s "$a" >"$disk.backing"; prev=$a; done
: >"$disk"
"""
VIRSH = """#!/bin/sh
case "$*" in
  *"list --all --name"*) [ -e "$VIRSH_DOWN" ] && exit 1; cat "$DOMAINS" ;;
  *domstate*) cat "$STATE" ;;
  *) exit 0 ;;
esac
"""


class Bench(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name, text in {"qemu-img": QEMU_IMG, "virsh": VIRSH}.items():
            (self.root / "bin").mkdir(exist_ok=True)
            (self.root / "bin" / name).write_text(text)
            (self.root / "bin" / name).chmod(0o755)
        self.export = self.root / "export"
        self.export.mkdir()
        self.state = self.root / "state"
        self.domains = self.root / "domains"
        self.domains.write_text("other-guest\n\n")
        env = {
            "PATH": f"{self.root}/bin:{os.environ['PATH']}",
            "STATE": str(self.state),
            "DOMAINS": str(self.domains),
            "VIRSH_DOWN": str(self.root / "virsh-down"),
            "FAIL_CREATE": str(self.root / "fail-create"),
        }
        self.enterContext(patch.dict(os.environ, env))

    def receipt(self, job: str) -> dict:
        return json.loads((self.export / f"{job}.cleanup").read_text())


class ReceiptTest(Bench):
    def test_it_names_job_run_and_attempt_and_replaces_whole(self):
        for passed in (False, True):
            receipts.write(self.export, "linux-1-a", "run_a", 2, {"guest_removed": passed})
        got = self.receipt("linux-1-a")
        self.assertEqual((got["version"], got["run_id"], got["attempt"]), (1, "run_a", 2))
        self.assertEqual(got["checks"], {"guest_removed": True})
        self.assertEqual([p.name for p in self.export.iterdir()], ["linux-1-a.cleanup"])

    def test_a_receipt_that_cannot_be_placed_leaves_nothing(self):
        (self.export / "linux-1-a.cleanup").mkdir()
        with self.assertRaises(OSError):
            receipts.write(self.export, "linux-1-a", "", 0, {"a": True})
        self.assertEqual([p.name for p in self.export.iterdir()], ["linux-1-a.cleanup"])

    def test_only_the_backend_may_read_it_and_setfacl_may_hang(self):
        asked = []

        def run(command, **options):
            asked.append((command[:-1], options["timeout"]))
            raise subprocess.TimeoutExpired(command, options["timeout"])

        with patch.object(receipts.subprocess, "run", run):
            path = receipts.write(self.export, "linux-1-a", "", 0, {"a": True})
        self.assertEqual(asked, [(["setfacl", "-m", "u:65534:r"], 30)])
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_no_odd_job_or_check(self):
        for job, checks in (("../x", {"a": True}), ("linux-1", {}), ("linux-1", {"A b": True})):
            with self.assertRaises(ValueError):
                receipts.write(self.export, job, "", 0, checks)

    def test_the_marker_names_the_attempt(self):
        attempts = {"3": 3, "0": 0, '"3"': 0, "true": 0, "-1": 0}
        for text, expected in attempts.items():
            self.assertEqual(
                winsbx.parse_marker_meta(f'{{"attempt": {text}}}')["attempt"], expected
            )
        self.assertEqual(winsbx.parse_marker_meta("")["attempt"], 0)


class WindowsTest(Bench):
    def setUp(self):
        super().setUp()
        self.disk, self.golden = self.root / "vm.qcow2", self.root / "golden.qcow2"
        self.golden.touch()
        self.disk.write_text("the guest ran on this")
        self.state.write_text("shut off\n")
        for module in (windows, ghosts):
            for name, value in {
                "VM_DISK": self.disk,
                "GOLDEN_IMAGE": self.golden,
                "VIRSH_PATH": "virsh",
            }.items():
                self.enterContext(patch.object(module, name, value))
        self.enterContext(patch.object(ghosts, "NVRAM", self.golden))
        self.enterContext(patch.object(windows, "ARTIFACT_DIR", self.export))

    def reset_and_check(self) -> dict:
        used = windows.hold_disk()
        try:
            windows.reset_overlay()
        except subprocess.CalledProcessError:
            pass
        windows.write_cleanup_receipt("windows-1-a", {"run_id": "run_a", "attempt": 1}, used)
        return self.receipt("windows-1-a")["checks"]

    def test_a_good_reset(self):
        self.assertEqual(self.reset_and_check(), {"guest_off": True, "disk_reset": True})

    def test_a_reset_that_made_no_disk_or_left_the_guest_running(self):
        (self.root / "fail-create").touch()
        self.state.write_text("running\n")
        self.assertEqual(self.reset_and_check(), {"guest_off": False, "disk_reset": False})

    def test_the_used_disk_is_not_a_fresh_one(self):
        # The guest still runs, and goes on writing to its disk.
        with patch.object(windows, "reset_overlay", lambda: self.disk.write_text("more")):
            (self.root / "vm.qcow2.backing").write_text(str(self.golden))
            self.assertFalse(self.reset_and_check()["disk_reset"])

    def test_a_disk_nobody_could_look_at_is_reset_and_not_confirmed(self):
        for module in (windows, ghosts):
            with patch.object(receipts, "hold_disk", side_effect=PermissionError):
                self.assertIs(module.hold_disk(), False)
        with patch.object(windows, "hold_disk", lambda: False):
            self.assertFalse(self.reset_and_check()["disk_reset"])
        self.assertNotEqual(self.disk.read_text(), "the guest ran on this")

    def test_a_disk_on_another_image_is_not_a_reset(self):
        def onto_another_image():
            self.disk.unlink()
            self.disk.touch()
            (self.root / "vm.qcow2.backing").write_text(str(self.root / "other.qcow2"))

        with patch.object(windows, "reset_overlay", onto_another_image):
            self.assertFalse(self.reset_and_check()["disk_reset"])

    def test_the_used_disk_is_let_go_when_no_receipt_is_written(self):
        for module, more in (
            (windows, ("windows-1-a", {})),
            (ghosts, (self.export, "windows-1-a")),
        ):
            with self.subTest(module.__name__):
                used = module.hold_disk()
                with patch.object(receipts, "disk_is_fresh", side_effect=RuntimeError):
                    module.write_cleanup_receipt(*more, used)
                self.assertTrue(used.closed)

    def test_a_ghosts_guest_that_did_not_come_back(self):
        ghosts.write_cleanup_receipt(self.export, "windows-ghosts-1-a", ghosts.hold_disk())
        got = self.receipt("windows-ghosts-1-a")
        self.assertEqual(got["checks"], {"disk_reset": False, "guest_restarted": False})

    def test_ghosts_starts_its_guest_again(self):
        self.state.write_text("running\n")
        used = ghosts.hold_disk()
        ghosts.revert_to_golden()
        ghosts.write_cleanup_receipt(self.export, "windows-ghosts-1-a", used)
        got = self.receipt("windows-ghosts-1-a")
        self.assertEqual(got["checks"], {"disk_reset": True, "guest_restarted": True})

    def test_every_run_ends_with_a_receipt_a_probe_does_not(self):
        sample = self.root / "sample"
        sample.write_bytes(b"MZ harmless")

        def failing(*_):
            raise RuntimeError("the guest never started")

        for probe in (False, True):
            with (
                patch.object(windows, "WORK_DIR", self.root / "work"),
                patch.object(windows, "select_image", lambda _: None),
                patch.object(windows, "post_process", lambda *_: None),
                patch.object(windows, "detonate_inguest", failing),
                self.assertRaises(RuntimeError),
            ):
                windows.detonate(sample, self.export, winsbx.normalize_options({}), probe=probe)
            self.assertEqual(len(list(self.export.glob("*.cleanup"))), 1)


class LinuxTest(Bench):
    """The function as run-linux-sample.sh has it, with a stand-in for libvirt."""

    def check(self, **env) -> dict:
        text = (HERE / "run-linux-sample.sh").read_text()
        function = re.search(r"^cleanup_receipt\(\) \{\n.*?^\}\n", text, re.M | re.S)
        assert function
        values = {
            "script_dir": str(HERE),
            "root_dir": str(self.root),
            "job": "linux-1-a",
            "run_id": "run_a",
            "attempt": "2",
            "vm": "hpsbx-1",
            "overlay": str(self.root / "overlay"),
            "guest_kind": "console",
        }
        done = subprocess.run(
            ["bash", "-euo", "pipefail", "-c", function[0] + "cleanup_receipt"],
            env={**os.environ, **values, **env},
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(done.stderr, "")
        return self.receipt("linux-1-a")["checks"]

    def test_gone_left_behind_and_unknown(self):
        self.assertEqual(self.check(), {"guest_removed": True, "disk_removed": True})
        (self.root / "overlay").touch()
        self.domains.write_text("other-guest\nhpsbx-1\n")
        self.assertEqual(self.check(), {"guest_removed": False, "disk_removed": False})
        self.domains.write_text("hpsbx-11\n")
        self.assertTrue(self.check()["guest_removed"])
        (self.root / "virsh-down").touch()
        self.assertFalse(self.check()["guest_removed"], "libvirt did not answer")

    def test_it_runs_after_the_clean_up_and_the_report_claims_nothing(self):
        text = (HERE / "run-linux-sample.sh").read_text()
        cleanup = re.search(r"^cleanup\(\) \{\n.*?^\}\n", text, re.M | re.S)
        assert cleanup
        self.assertGreater(cleanup[0].index("cleanup_receipt ||"), cleanup[0].index("rm -f --"))
        self.assertNotIn("overlay_destroyed", text)


class CapeTest(Bench):
    """CAPE resets its guest itself (sandbox#58): the worker holds the disk the guest
    ran on and looks at what the reset left behind."""

    SHA = "c" * 64
    JOB = f"cape-{SHA}"

    def setUp(self):
        super().setUp()
        self.disk, self.golden = self.root / "vm.qcow2", self.root / "golden.qcow2"
        self.golden.touch()
        self.state.write_text("shut off\n")
        for name, value in {
            "RESULTS_DIR": self.export,
            "CAPE_VM_DISK": self.disk,
            "CAPE_GOLDEN_IMAGE": self.golden,
            "NETGW_RUNS": self.root / "netgw-runs",
            "acquire_kvm_lock": lambda: None,
            "fresh_inetsim": lambda: None,
            "ids_follow_start": lambda *args: "",
            "ids_offline": lambda *args: None,
            "collect_netgw": lambda *args: {},
        }.items():
            self.enterContext(patch.object(cape, name, value, create=True))

    def overlay(self, text: str) -> None:
        """The machinery's reset: a new file on the golden image."""
        self.disk.unlink(missing_ok=True)
        self.disk.write_text(text)
        Path(f"{self.disk}.backing").write_text(str(self.golden))

    def analyse(self, *, runs=True, resets=True, stops=True, fails=False) -> None:
        bench = self

        class Client:
            on_poll = None

            def submit(self, sample, plan=None):
                return 7

            def wait(self, task_id):
                if runs:
                    bench.overlay("the guest runs on this")
                    bench.state.write_text("running\n")
                    self.on_poll()
                    self.on_poll()
                    if resets:
                        bench.overlay("fresh")
                    if stops:
                        bench.state.write_text("shut off\n")
                if fails:
                    raise cape.CapeError("task 7 ended in state 'failed_analysis'")
                return "reported"

            def report(self, task_id):
                return {}

        plan = cape.RunPlan({}, self.root / "sample.exe")
        plan.run_id, plan.attempt = "run_" + "d" * 64, 2
        cape.analyse_one(Client(), self.SHA, self.root / "sample.exe", "t", plan)

    def checks(self) -> dict:
        got = self.receipt(self.JOB)
        self.assertEqual(
            (got["job"], got["run_id"], got["attempt"]), (self.JOB, "run_" + "d" * 64, 2)
        )
        return got["checks"]

    def test_a_reset_guest_is_confirmed(self):
        self.analyse()
        self.assertEqual(self.checks(), {"guest_off": True, "disk_reset": True})

    def test_a_reset_that_fails_says_no(self):
        self.analyse(resets=False)
        self.assertEqual(self.checks(), {"guest_off": True, "disk_reset": False})

    def test_a_guest_that_stays_on_says_no_also_after_a_failed_analysis(self):
        with self.assertRaises(cape.CapeError):
            self.analyse(stops=False, resets=False, fails=True)
        self.assertEqual(self.checks(), {"guest_off": False, "disk_reset": False})

    def test_no_receipt_where_the_guest_was_never_seen(self):
        self.overlay("fresh")
        self.analyse(runs=False)
        self.assertEqual(list(self.export.glob("*.cleanup")), [])

    def test_a_disk_that_cannot_be_looked_at_breaks_no_analysis(self):
        with patch.object(receipts, "hold_disk", side_effect=PermissionError("no")):
            self.analyse()
        self.assertEqual(list(self.export.glob("*.cleanup")), [])

    def test_the_request_names_the_attempt(self):
        request, sample = self.root / "a.request", self.root / "sample.exe"
        sample.write_bytes(b"MZ")
        for given, kept in ((3, 3), (0, 0), ("3", 0), (True, 0)):
            request.write_text(json.dumps({"version": 1, "options": {}, "attempt": given}))
            self.assertEqual(cape.RunPlan.from_request(request, sample).attempt, kept, given)

    def test_the_poll_hook_runs_only_while_this_task_runs(self):
        # While the task still waits in CAPE, the guest that runs belongs to another one.
        client, seen = cape.CapeClient("http://127.0.0.1:1", ""), []
        answers = iter(["pending", "running", "reported"])
        current = []
        client._request = lambda *args, **kwargs: (
            current.append(next(answers)) or {"data": current[-1]}
        )
        client.on_poll = lambda: seen.append(current[-1])
        with patch.object(cape.time, "sleep", lambda seconds: None):
            client.wait(1)
        self.assertEqual(seen, ["running"])


if __name__ == "__main__":
    unittest.main()

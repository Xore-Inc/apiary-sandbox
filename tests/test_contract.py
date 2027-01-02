"""contract/ describes what the runners really read and write (#45).

Every example in contract/examples.json except the requests is what this
repository's own writer produced from made-up input; `python
tests/test_contract.py --write-examples` writes them again. The requests are the
backend's (it checks that it writes exactly these).
"""

import ast
import contextlib
import fnmatch
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
SANDBOX = ROOT / "sandbox"
CONTRACT = ROOT / "contract"
WINDOWS = SANDBOX / "windows" / "orchestrate"
RUNS = json.loads((CONTRACT / "runs.json").read_text())
EXAMPLES_FILE = CONTRACT / "examples.json"

SHA = "a" * 64
RUN = "run_" + "b" * 64
STAMP = "2027-01-01T10:00:00+00:00"
URL = "https://example.com/page"


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


for _path in (WINDOWS, SANDBOX, SANDBOX / "live"):
    sys.path.insert(0, str(_path))

# The CAPE worker's defaults are a sandbox host's own (#4172): all of them are
# replaced before it is read.
_CAPE_ROOT = tempfile.mkdtemp(prefix="contract-cape-")
_CAPE_ENV = {
    name: os.path.join(_CAPE_ROOT, leaf)
    for name, leaf in {
        "CAPE_REQUEST_DIR": "requests",
        "CAPE_RESULTS_DIR": "results",
        "CAPE_SAMPLES_DIR": "samples",
        "CAPE_COWRIE_DOWNLOADS_DIR": "cowrie-downloads",
        "CAPE_UPLOAD_DIR": "uploads",
        "CAPE_LOCK": "cape-worker.lock",
        "CAPE_KVM_SHARED_LOCK": "kvm.lock",
        "CAPE_NETGW": "netgw.py",
        "CAPE_NETGW_RUNS": "netgw-runs",
        "CAPE_LIVE_SESSION": "live_session.py",
        "CAPE_ANALYSES_DIR": "analyses",
        "CAPE_IDS_PY": "sbx_ids.py",
        "CAPE_ISOLATION_GATE": "bridge-isolation.sh",
        "CAPE_VM_DISK": "cape.qcow2",
        "CAPE_GOLDEN_IMAGE": "cape-golden.qcow2",
    }.items()
}
with mock.patch.dict(os.environ, _CAPE_ENV):
    cape = load("contract_cape_worker", SANDBOX / "cape" / "worker" / "cape-worker.py")
linux_export = load("contract_export_result", SANDBOX / "export-result.py")
status_export = load("contract_status_export", SANDBOX / "status-export.py")
cleanup_receipt = load("cleanup_receipt", SANDBOX / "cleanup_receipt.py")
linux_replay = load("linux_replay", SANDBOX / "live" / "linux_replay.py")
purge = load("contract_purge", SANDBOX / "honeypot-sandbox-purge.py")
windows_export = load("contract_windows_export", WINDOWS / "export_result.py")
winsbx = load("winsbx", WINDOWS / "winsbx.py")
ghosts = load("contract_ghosts", SANDBOX / "ghosts" / "orchestrate" / "run_sample.py")


def schema(name: str) -> dict:
    return json.loads((CONTRACT / name).read_text())


def problems(name: str, value) -> list[str]:
    checker = Draft202012Validator(schema(name))
    return [f"{e.json_path}: {e.message}" for e in checker.iter_errors(value)]


def examples() -> dict:
    return json.loads(EXAMPLES_FILE.read_text())


def write(path: Path, content) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = content if isinstance(content, str) else json.dumps(content)
    path.write_text(text)
    return path


# ---- the writers, fed made-up input -----------------------------------------


def linux_result(tmp: Path, full: bool = True) -> dict:
    """export-result.py over a result folder as run-linux-sample.sh leaves it."""
    job = "linux-20270101T100000Z-" + SHA[:12]
    root = tmp / "results"
    result = root / job
    result.mkdir(parents=True)
    write(result / "report.json", {"job": job, "exit_status": "0", "completed_at": STAMP})
    write(result / "started-at.txt", "2027-01-01T09:59:00+00:00")
    request = {
        "version": 1,
        "sha256": SHA,
        "requested_at": STAMP,
        "source": "workbench",
        "capture_name": "harmless.sh",
    }
    if full:
        request["run_options"] = {
            "run_id": RUN,
            "attempt": 1,
            "duration_seconds": 120,
            "network_mode": "mitm",
        }
        report = json.loads((result / "report.json").read_text())
        report.update(
            {
                "guest_image": "ubuntu-desktop",
                "network_mode": "mitm",
                "evidence_cut": ["capture: byte limit"],
            }
        )
        write(result / "report.json", report)
        write(
            result / "applied-run-options.json",
            {"applied": {"user": "user", "browser": "firefox"}},
        )
        write(result / "files-created-or-changed.tsv", "/tmp/example.txt\t1\t1798797600\n")
        write(result / "netgw" / "mitm" / "flows.jsonl", json.dumps({"url": URL}) + "\n")
        write(
            result / "trace" / "strace.100",
            '10:00:00.000000 execve("/bin/true", ["true"], 0x0) = 0\n',
        )
        write(result / "ids" / "summary.json", {"status": "ok", "alerts_total": 0})
        write(result / "target-url.txt", URL)
        write(result / "interaction-summary.json", {"clicks": 1})
        write(result / "screen.meta", {"file": "screen.webm", "run_id": RUN, "bytes": 1})
        write(result / "actions.jsonl", '{"seq": 1, "t": 0, "action": "start"}\n')
    real_path = Path

    def fake_root(value, *rest):
        if str(value) == "/var/lib/honeypot-sandbox/results":
            value = root
        return real_path(value, *rest)

    request_file = write(tmp / "job.json", request)
    output = tmp / "export" / f"{job}.json"
    argv = ["export-result.py", "--request", str(request_file), "--result", str(result)]
    with (
        mock.patch.object(linux_export, "Path", fake_root),
        mock.patch.object(sys, "argv", [*argv, "--output", str(output)]),
    ):
        linux_export.main()
    written = json.loads(output.read_text())
    if full:
        # worker.sh adds the recorder's facts to the export.
        # The country database is the host's own (#4172).
        with mock.patch.object(linux_replay.live_feed, "_geo", lambda: None):
            written["replay"] = linux_replay.record(result, output, output.parent, job)
    return written


def windows_extra(out: Path, job: str) -> dict:
    """The keys run_sample.py puts into extra.json (checked against its source below)."""
    target = {"kind": "url", "url": URL, "mode": "open"}
    write(out / "netgw" / "mitm" / "flows.jsonl", '{"kind": "http", "url": "%s"}\n' % URL)
    mitm = winsbx.mitm_summary(out / "netgw" / "mitm", out, job, False)
    return {
        "job": job,
        "guest_image": "win11",
        "network": "guarded",
        "run_options": {"requested": {"run_id": RUN}, "applied": {"applied": {}}},
        "process_tree": [],
        "files_written": [{"op": "create", "path": "C:\\Example\\a.txt"}],
        "registry_changes": ["+ HKCU\\Software\\Example"],
        "sample_process_found": True,
        "behaviour": {"techniques": []},
        "network_summary": {"packets": 1, "bytes": 60, "protocols": {"tcp": 1}, "events": []},
        "netgw": {
            "mode": "guarded",
            "tls_intercept": True,
            "tor_exit_country": "any",
            "egress": {"match": True, "packets": 1},
            "guard": {},
            "mitm": mitm,
        },
        "screenshots": [],
        "recording": {"file": f"{job}.screen.webm", "run_id": RUN, "bytes": 1},
        "route": "browser-check",
        "run_id": RUN,
        "attempt": 1,
        "target": target,
        "browser": {"id": "edge"},
        "downloads": [],
        "tools": [],
        "actions": [{"seq": 1, "action": "start"}],
        "control_mode": "hybrid",
        "automation_profile": winsbx.normalize_automation(
            examples()["request"]["windows-sandbox"]["options"]["automation"]
        ),
        "replay": {"recorded": True, "file": f"{job}.feed.jsonl"},
        "webpages": {"pages": 1},
        "telemetry": {},
    }


def windows_result(tmp: Path, full: bool = True) -> dict:
    job = "windows-20270101T100000-" + SHA[:12]
    out = tmp / SHA
    write(
        out / "metadata.json",
        {
            "sha256": SHA,
            "job": job,
            "detonated_at": STAMP,
            "kind": "pe-exe",
            "filename": "harmless.exe",
            "run_status": "completed",
        },
    )
    if full:
        write(out / "extra.json", windows_extra(out, job))
        write(out / "ids" / "summary.json", {"status": "ok"})
        write(out / "evidence-cut.json", ["capture: byte limit"])
    return json.loads(windows_export.write_result(out, tmp / "export").read_text())


def ghosts_result(tmp: Path, fail: bool = False) -> tuple[dict, dict]:
    """(result, clean-up receipt) of the GHOSTS runner with its guest stubbed."""
    sample = write(tmp / "sample.exe", "harmless")
    results = tmp / "results"

    def boom(*_):
        raise RuntimeError("the guest did not answer")

    stubs = {
        "revert_to_golden": lambda *a, **k: None,
        "wait_for_winrm": boom if fail else lambda: None,
        "stop_persona_daemon": lambda: None,
        "copy_sample_to_vm": lambda *_: "C:\\Inbox\\sample.exe",
        "start_ghosts_client": lambda: None,
        "sysmon_snapshot": lambda *_: None,
        "execute_sample": lambda *_: None,
        "collect_artifacts": lambda *_: {"machine": "example"},
        "hold_disk": lambda: False,
        "virsh": lambda *a, **k: "running",
        "OBS_SECS": 0,
    }
    with mock.patch.multiple(ghosts, **stubs):
        ghosts.detonate(sample, results)
    (result,) = results.glob("windows-ghosts-*.json")
    receipt = result.with_suffix(".cleanup")
    return json.loads(result.read_text()), json.loads(receipt.read_text())


class FakeCape:
    """CAPE that reports one task, with nothing in it."""

    on_poll = None

    def submit(self, sample, plan=None):
        return 1

    def wait(self, task_id):
        return "reported"

    def report(self, task_id):
        return {
            "malscore": 1.5,
            "target": {"category": "file"},
            "signatures": [{"name": "example", "description": "made up", "severity": 1}],
        }


def cape_result(tmp: Path) -> dict:
    """A live run with decoded TLS traffic: the gateway and the live unit are
    stubbed and leave the files they would leave."""
    sample = write(tmp / "samples" / SHA, "harmless")
    asked = json.loads(json.dumps(examples()["request"]["cape"]))
    asked["options"].update(
        network_mode="mitm",
        live_video=True,
        interactivity="live",
        control_mode="hybrid",
        automation_profile="builtin-console",
    )
    plan = cape.RunPlan.from_request(write(tmp / "request", asked), sample)
    jobs = []

    def gateway(plan, sha, job, run_dir):
        write(run_dir / "netgw" / "mitm" / "flows.jsonl", json.dumps({"url": URL}) + "\n")

    def live_unit(plan, sha, job, task_id, run_dir, ids_eve):
        jobs.append(job)
        write(run_dir / "actions.jsonl", '{"seq": 1, "action": "start"}\n')
        write(tmp / f"{sha}.screen.webm", "made up")
        write(tmp / f"{sha}.screen.meta", {"run_id": RUN, "bytes": 7, "frames": 1})
        write(
            tmp / f"{job}.replay.meta",
            {"recorded": True, "file": f"{job}.feed.jsonl", "events": 1},
        )
        return "apiary-live-example"

    with (
        mock.patch.object(cape, "RESULTS_DIR", tmp),
        mock.patch.object(cape, "NETGW_RUNS", tmp / "netgw-runs"),
        mock.patch.object(cape, "acquire_kvm_lock", lambda: None),
        mock.patch.object(cape, "netgw_up", gateway),
        mock.patch.object(cape, "netgw_down", lambda *_: None),
        mock.patch.object(cape, "live_start", live_unit),
        mock.patch.object(cape.subprocess, "run", lambda *a, **k: None),
        mock.patch.object(cape, "grant_backend", lambda *_: None),
        mock.patch.object(cape, "ids_follow_start", lambda *_: ""),
        mock.patch.object(cape, "ids_offline", lambda *_: {"status": "ok"}),
        mock.patch.object(cape.GuestWatch, "state", staticmethod(lambda: "")),
    ):
        written = cape.analyse_one(FakeCape(), SHA, sample, STAMP, plan)
    (job,) = jobs
    # The name runs.json gives a CAPE run's replay files.
    assert re.fullmatch(rf"cape-{SHA[:12]}-\d{{8}}T\d{{6}}Z", job), job
    assert written["replay"]["file"] == f"{job}.feed.jsonl"
    return written


def cape_status(tmp: Path) -> dict:
    requests, results = tmp / "requests", tmp / "results"
    write(requests / f"{SHA}.request", "")
    results.mkdir()
    with (
        mock.patch.object(cape, "REQUEST_DIR", requests),
        mock.patch.object(cape, "RESULTS_DIR", results),
    ):
        cape.write_status()
    return json.loads((results / "status.json").read_text())


def queue_status(tmp: Path) -> dict:
    inbox = tmp / "inbox"
    job = {"version": 1, "sha256": SHA, "requested_at": STAMP, "source": "workbench"}
    write(inbox / "queued" / f"{SHA}.json", {**job, "run_options": {"run_id": RUN}})
    write(inbox / "failed" / f"{SHA}.json", {**job, "capture_name": "harmless.sh"})
    export = tmp / "export" / "status.json"
    with (
        mock.patch.object(status_export, "INBOX", inbox),
        mock.patch.object(status_export, "EXPORT", export),
        mock.patch.object(sys, "argv", ["status-export.py"]),
    ):
        status_export.main()
    return json.loads(export.read_text())


def linux_receipt(tmp: Path) -> dict:
    job = "linux-20270101T100000Z-" + SHA[:12]
    path = cleanup_receipt.write(tmp, job, RUN, 1, {"guest_off": True, "disk_reset": True})
    return json.loads(path.read_text())


def rejection(tmp: Path, code: str = "missing-sample") -> dict:
    """The jq program process-windows-web-requests.sh writes .request.rejected with."""
    script = (SANDBOX / "windows" / "process-windows-web-requests.sh").read_text()
    (program,) = re.findall(r"jq -ce --arg code \"\$suffix\" \\\n\s+'([^']+)'", script)
    done = subprocess.run(
        ["jq", "-ce", "--arg", "code", code, program],
        input=json.dumps(examples()["request"]["windows-sandbox"]),
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(done.stdout)


def purge_marker() -> dict:
    return {
        "version": 2,
        "kind": "purge-run-artifacts",
        "run_id": RUN,
        "dry_run": False,
        "artifacts": [
            {"type": "linux-job", "job": "linux-20270101T100000Z-" + SHA[:12]},
            {"type": "windows-job", "job": "windows-20270101T100000-" + SHA[:12]},
            {"type": "ghosts-job", "job": "windows-ghosts-20270101T100000Z-" + SHA[:12]},
            {"type": "cape-result", "sha256": SHA},
        ],
    }


def purge_receipt(tmp: Path) -> dict:
    base = Path(os.path.realpath(tmp))
    roots = {key: base / key for key in purge.ROOTS}
    for folder in roots.values():
        folder.mkdir()
    write(roots["linux-export"] / f"linux-20270101T100000Z-{SHA[:12]}.json", {})
    marker = write(base / f"{RUN}.purge", purge_marker())
    with (
        mock.patch.dict(purge.ROOTS, roots),
        mock.patch.object(purge, "RECEIPTS", roots["linux-export"]),
        mock.patch.object(purge, "log", lambda _: None),
    ):
        purge.precheck(marker)
        purge.handle(marker)
    receipt = (roots["linux-export"] / f"purge-{RUN}.receipt").read_text()
    return json.loads(receipt.replace(str(base), "/example"))


def golden_status(tmp: Path, built: bool = True) -> dict:
    image = tmp / "golden.qcow2"
    if built:
        write(image, "made up")
    env = {
        **os.environ,
        "SANDBOX_ROOT": str(tmp),
        "GOLDEN_IMAGE": str(image),
        "WINDOWS_SANDBOX_RESULTS_DIR": str(tmp / "export"),
        "WINDOWS_SANDBOX_STATE_DIR": str(tmp / "state"),
        "IMAGE_INVENTORY_TOOL": str(tmp / "none"),
    }
    script = SANDBOX / "windows" / "golden-image-status.sh"
    subprocess.run(["bash", str(script)], env=env, check=True, capture_output=True)
    written = (tmp / "export" / "golden-image-status.json").read_text()
    return json.loads(written.replace(str(tmp), "/example"))


# name -> (schema, producer of the example)
PRODUCERS = {
    "linux-result": ("linux-result.schema.json", linux_result),
    "windows-result": ("windows-result.schema.json", windows_result),
    "ghosts-result": ("ghosts-result.schema.json", lambda t: ghosts_result(t)[0]),
    "cape-result": ("cape-result.schema.json", cape_result),
    "cape-failure": (
        "cape-result.schema.json",
        lambda _: cape.failure_result(SHA, STAMP, "the analysis could not start"),
    ),
    "queue-status": ("queue-status.schema.json", queue_status),
    "cape-status": ("cape-status.schema.json", cape_status),
    "cleanup-receipt": ("cleanup-receipt.schema.json", linux_receipt),
    "rejection": ("rejection.schema.json", rejection),
    "purge": ("purge.schema.json", lambda _: purge_marker()),
    "purge-receipt": ("purge-receipt.schema.json", purge_receipt),
    "golden-image-status": ("golden-image-status.schema.json", golden_status),
}


@contextlib.contextmanager
def scratch():
    with tempfile.TemporaryDirectory() as tmp:
        yield Path(tmp)


class WritersTest(unittest.TestCase):
    def check(self, name: str, written: dict) -> None:
        shape = schema(name)
        Draft202012Validator.check_schema(shape)
        self.assertEqual(problems(name, written), [])
        described = set(shape.get("properties") or {})
        if not described:
            described = {key for part in shape["oneOf"] for key in part["properties"]}
        self.assertEqual(set(written) - described, set(), f"{name}: fields not described")

    def test_every_writer_fits_its_schema(self):
        for name, (shape, produce) in PRODUCERS.items():
            with self.subTest(name), scratch() as tmp:
                written = produce(tmp)
                self.check(shape, written)
                # The published example has the same fields the writer writes.
                self.assertEqual(set(examples()[name]), set(written), name)

    def test_every_described_field_is_written(self):
        """A described field no writer produces would be a promise nobody keeps."""
        written = {}
        for shape, produce in PRODUCERS.values():
            with scratch() as tmp:
                written.setdefault(shape, set()).update(produce(tmp))
        with scratch() as tmp:
            written["ghosts-result.schema.json"].update(ghosts_result(tmp, fail=True)[0])
        for shape, fields in written.items():
            described = schema(shape).get("properties")
            if described:
                with self.subTest(shape):
                    self.assertEqual(set(described) - fields, set())

    def test_the_parts_the_backend_opens_are_written(self):
        for name in ("linux-result", "windows-result", "cape-result"):
            with self.subTest(name), scratch() as tmp:
                written = PRODUCERS[name][1](tmp)
                modes = schema("request.schema.json")["properties"]["options"]["properties"]
                self.assertIn(written["netgw"]["mode"], modes["network_mode"]["enum"])
                self.assertEqual(
                    written["netgw"]["mitm"]["flow_count"], len(written["netgw"]["mitm"]["flows"])
                )
                self.assertEqual(written["netgw"]["mitm"]["flow_count"], 1)
                self.assertTrue(written["replay"]["recorded"])
                self.assertTrue(written["replay"]["file"].endswith(".feed.jsonl"))
                self.assertEqual(written["recording"]["run_id"], RUN)

    def test_runs_without_optional_evidence(self):
        with scratch() as tmp:
            self.check("linux-result.schema.json", linux_result(tmp, full=False))
        with scratch() as tmp:
            self.check("windows-result.schema.json", windows_result(tmp, full=False))
        with scratch() as tmp:
            result, receipt = ghosts_result(tmp, fail=True)
            self.check("ghosts-result.schema.json", result)
            self.check("cleanup-receipt.schema.json", receipt)
        with scratch() as tmp:
            self.check("golden-image-status.schema.json", golden_status(tmp, built=False))

    def test_every_rejection_code_is_described(self):
        script = (SANDBOX / "windows" / "process-windows-web-requests.sh").read_text()
        codes = set(
            re.findall(
                r"^\s+suffix=([a-z-]+)$",
                script.split('for request in "$request_dir"/*.request; do', 1)[1],
                re.M,
            )
        )
        self.assertEqual(codes, set(schema("rejection.schema.json")["properties"]["code"]["enum"]))

    def test_every_windows_extra_key_is_described_or_known_not_to_be_exported(self):
        """extra.json's keys are read from run_sample.py: a new one must be added here."""
        tree = ast.parse((WINDOWS / "run_sample.py").read_text())
        (written,) = [
            {k.value for k in node.args[1].keys}
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and getattr(node.func, "id", "") == "_write_json"
            and "extra.json" in ast.unparse(node.args[0])
        ]
        merged = {
            "network_summary",
            "processes_before",
            "processes_after",
            "sockets_before",
            "sockets_after",
            "orchestrator_log",
        }
        not_exported = {"job", "ssl_keys", "pcap"}
        self.assertEqual(written - merged - not_exported - set(windows_export.EXTRA_KEYS), set())
        described = set(schema("windows-result.schema.json")["properties"])
        self.assertEqual(set(windows_export.EXTRA_KEYS) - described, set())
        with scratch() as tmp:
            self.assertEqual(
                set(windows_extra(tmp, "windows-x")),
                written - not_exported - merged | {"job", "network_summary"},
            )

    def test_a_wrong_result_field_fails(self):
        for name, change in (
            ("linux-result", {"risk_score": "high"}),
            ("windows-result", {"attempt": "1"}),
            ("ghosts-result", {"run_status": "done"}),
            ("cape-result", {"exit_status": "done"}),
            ("queue-status", {"counts": {"queued": 1}}),
            ("cleanup-receipt", {"checks": {"guest_off": "yes"}}),
        ):
            shape = PRODUCERS[name][0]
            self.assertEqual(problems(shape, examples()[name]), [], name)
            self.assertNotEqual(problems(shape, {**examples()[name], **change}), [], change)


# ---- the runners, fed the requests ------------------------------------------


def linux_accepts(request: dict, tmp: Path) -> tuple[int, str]:
    """process-web-requests.sh's hand-over, then run-linux-sample.sh's checks of
    the options. Both are cut out of the scripts and run as they are."""
    handover = (SANDBOX / "process-web-requests.sh").read_text()
    (gate,) = re.findall(r"'(\.version == 1 and \.sha256 == \$hash[^']+)'", handover)
    (merge,) = re.findall(r"jq -c '(\.options \+ \{[^']+)'", handover)
    marker = write(tmp / "request", request)
    gated = subprocess.run(
        ["jq", "-e", "--arg", "hash", request["sha256"], gate, str(marker)], capture_output=True
    )
    if gated.returncode:
        return gated.returncode, "refused at the hand-over"
    merged = subprocess.run(
        ["jq", "-c", merge, str(marker)], capture_output=True, text=True, check=True
    )
    options = json.loads(merged.stdout)
    if request["target"]["kind"] == "url":
        options["target"] = request["target"]
    job = write(
        tmp / "options", {"options": options, "capture_name": "harmless", "source": "workbench"}
    )
    runner = (SANDBOX / "run-linux-sample.sh").read_text()
    block = runner[
        runner.index("\ncontrol_mode=automatic\n") : runner.index("\n  has_run_config=true\nfi\n")
    ]
    image = options.get("guest_image") or "default"
    kind = {"debian-arm64": "arm64", "android14": "android"}.get(image, "desktop")
    harness = (
        "set -euo pipefail\n"
        f"run_options_file={job}\nguest_kind={kind}\nguest_image={image}\n"
        f"netgw_probe=false\nscript_dir={SANDBOX}\nlive_interactive=0\nhas_run_config=false\n"
        f"{block}\nfi\nprintf '%s' \"$guest_run_config\"\n"
    )
    done = subprocess.run(["bash", "-c", harness], capture_output=True, text=True)
    return done.returncode, done.stderr if done.returncode else done.stdout


def refusal(route: str, request: dict, tmp: Path) -> str:
    """Why the route's runner refuses the request, or "" when it takes it."""
    if route == "linux-sandbox":
        code, text = linux_accepts(request, tmp)
        return text.strip() or "refused" if code else ""
    if route == "cape":
        sample = write(tmp / SHA, "harmless")
        try:
            plan = cape.RunPlan.from_request(write(tmp / "request", request), sample)
        except cape.CapeError as error:
            return str(error)
        return "" if plan else "runs with defaults"
    try:
        body = json.dumps(request)
        winsbx.normalize_options(
            winsbx.parse_marker(body), url_run=request["target"]["kind"] == "url"
        )
        meta = winsbx.parse_marker_meta(body)
    except winsbx.RunOptionError as error:
        return str(error)
    return (
        ""
        if meta["run_id"] == request["run_id"] and meta["attempt"] == request["attempt"]
        else "run lost"
    )


# Values the backend's schema allows that this runner refuses today.
REFUSED = {
    "linux-sandbox": {("browser", "edge"), ("browser", "ie")},
    # The backend replaces "default" before it writes the request; the runner refuses it.
    "windows-sandbox": {("browser", "default"), ("browser", "ie")},
    "browser-check": {("browser", "default"), ("browser", "ie")},
    "cape": set(),
}


def variants(route: str, base: dict):
    """(option, value, request): one request per value the schema lists for the route,
    with whatever else that value needs."""
    shape = schema("request.schema.json")
    allowed = {k: v.get("enum") for k, v in shape["properties"]["options"]["properties"].items()}
    for part in shape["allOf"]:
        match = part["if"]["properties"]["route"]
        if route == match.get("const"):
            for key, value in part["then"]["properties"]["options"]["properties"].items():
                allowed[key] = value.get("enum")
    for option, values in allowed.items():
        for value in values or []:
            request = json.loads(json.dumps(base))
            options = request["options"]
            options[option] = value
            if value in ("system", "windows", "root") and option == "start_location":
                options["elevate"] = True
            if option == "control_mode" and value != "automatic":
                options.update(live_video=True, interactivity="live")
            if option == "interactivity" and value == "live":
                options["live_video"] = True
            if option == "tor_exit_country" and value != "any":
                options["network_mode"] = "tor"
            if option == "browser":
                if value == "none":
                    yield option, value, request
                    continue
                if route == "cape":
                    continue
                request["target"] = {"kind": "url", "url": URL, "mode": "open"}
                request["sha256"] = url_hash()
            if option == "working_directory" and route == "linux-sandbox" and value == "user_home":
                continue
            if option == "working_directory" and route != "linux-sandbox" and value == "home":
                continue
            if option == "guest_image" and value == "android14":
                options.update(interactivity="default", elevate=False)
            yield option, value, request


def url_hash() -> str:
    import hashlib

    return hashlib.sha256(URL.encode()).hexdigest()


def base_request(route: str) -> dict:
    request = json.loads(json.dumps(examples()["request"][route]))
    # One plain file run; each variant changes what it is about.
    request["target"] = {"kind": "file"}
    request["sha256"] = SHA
    request["tools"] = []
    options = request["options"]
    options.update(
        browser="none",
        interactivity="off",
        control_mode="automatic",
        live_video=False,
        network_mode="isolated",
        tls_intercept=False,
        tor_exit_country="any",
        extend_max_seconds=0,
        elevate=False,
        command_line="",
    )
    options["start_location"] = {"linux-sandbox": "home", "cape": "default"}.get(route, "downloads")
    for key in ("start_subfolder", "working_directory", "automation"):
        options.pop(key, None)
    return request


ROUTES = ("linux-sandbox", "windows-sandbox", "browser-check", "cape")


class RequestsTest(unittest.TestCase):
    def test_the_backends_requests_fit_and_are_accepted(self):
        for route, request in examples()["request"].items():
            with self.subTest(route), scratch() as tmp:
                self.assertEqual(problems("request.schema.json", request), [])
                self.assertEqual(request["route"], route)
                if route != "windows-ghosts":
                    self.assertEqual(refusal(route, request, tmp), "")

    def test_every_described_value_is_accepted(self):
        for route in ROUTES:
            for option, value, request in variants(route, base_request(route)):
                with self.subTest(route=route, option=option, value=value), scratch() as tmp:
                    self.assertEqual(problems("request.schema.json", request), [])
                    said = refusal(route, request, tmp)
                    if (option, value) in REFUSED[route]:
                        self.assertNotEqual(said, "", "no longer refused: update the list")
                    else:
                        self.assertEqual(said, "")

    def test_a_wrong_option_fails_at_the_schema_and_at_each_runner(self):
        for route in ROUTES:
            request = base_request(route)
            request["options"]["network_mode"] = "wide-open"
            with self.subTest(route), scratch() as tmp:
                self.assertNotEqual(problems("request.schema.json", request), [])
                self.assertNotEqual(refusal(route, request, tmp), "")
        request = base_request("cape")
        request["options"]["no_such_option"] = True
        self.assertNotEqual(problems("request.schema.json", request), [])
        request = base_request("cape")
        request["options"]["duration_seconds"] = "120"
        self.assertNotEqual(problems("request.schema.json", request), [])

    def test_the_runners_read_only_described_options(self):
        described = set(schema("request.schema.json")["properties"]["options"]["properties"])
        # What the Linux hand-over puts beside the options.
        merged = {"run_id", "recording_expires_at", "tools", "attempt", "target"}
        linux = (SANDBOX / "run-linux-sample.sh").read_text()
        windows = (WINDOWS / "winsbx.py").read_text()
        windows = windows[windows.index("def normalize_options(") : windows.index("RUN_ID_RE =")]
        runner = (WINDOWS / "run_sample.py").read_text()
        capeplan = (SANDBOX / "cape" / "worker" / "cape-worker.py").read_text()
        capeplan = capeplan[capeplan.index("class RunPlan:") : capeplan.index("def log(")]
        derived = {"command_line_argv"}
        for name, read, extra in (
            ("linux", set(re.findall(r"\.options\.([a-z_]+)", linux)), merged),
            ("windows", set(re.findall(r"raw\.get\(\"([a-z_]+)\"", windows)), set()),
            (
                "windows run",
                set(re.findall(r"options(?:\.get\(|\[)\"([a-z_]+)\"", runner)),
                {"target", "run_id", "attempt", "recording_expires_at"} | derived,
            ),
            ("cape", set(re.findall(r"requested\.get\(\"([a-z_]+)\"", capeplan)), set()),
        ):
            with self.subTest(name):
                self.assertTrue(read)
                self.assertEqual(read - described - extra, set())

    def test_every_state_a_runner_leaves_is_described(self):
        scripts = {
            "windows-sandbox": SANDBOX / "windows" / "run_pending.sh",
            "windows-ghosts": SANDBOX / "ghosts" / "run_pending.sh",
            "cape": SANDBOX / "cape" / "worker" / "cape-worker.py",
        }
        pattern = re.compile(
            r"\$request\.(running|failed|invalid|missing-sample)\b"
            r"|\.with_suffix\(\"\.request\.([a-z-]+)\"\)"
            r"|claimed\.with_suffix\(\"\.([a-z-]+)\"\)"
        )
        runs = {run["route"]: run for run in RUNS["runs"]}
        for route, script in scripts.items():
            used = {
                f".request.{next(filter(None, m))}" for m in pattern.findall(script.read_text())
            }
            described = set(runs[route]["states"]) - {".request", ".request.rejected"}
            self.assertEqual(used, described, route)

    def test_runs_name_schemas_that_exist_and_job_ids_the_purge_takes(self):
        named = set(re.findall(r"[a-z-]+\.schema\.json", (CONTRACT / "runs.json").read_text()))
        self.assertEqual(named, {p.name for p in CONTRACT.glob("*.schema.json")})
        for name in named:
            Draft202012Validator.check_schema(schema(name))
        for job, pattern in (
            ("linux-20270101T100000Z-" + SHA[:12], purge.LINUX_JOB),
            ("windows-20270101T100000-" + SHA[:12], purge.WINDOWS_JOB),
            ("windows-ghosts-20270101T100000Z-" + SHA[:12], purge.GHOSTS_JOB),
        ):
            self.assertTrue(pattern.match(job))

    def test_artifacts_are_named_as_the_purge_knows_them(self):
        known = {"linux-sandbox": purge.LINUX_SUFFIXES, "windows-sandbox": purge.WINDOWS_SUFFIXES}
        for run in RUNS["runs"]:
            for artifact in run["artifacts"] if run["route"] in known else []:
                rest = artifact["name"].removeprefix("{job}")
                if not any(fnmatch.fnmatch(s, rest) for s in known[run["route"]]):
                    self.assertTrue(
                        rest.endswith((".guest.pcap", ".feed.jsonl", ".jsonl")), artifact["name"]
                    )


def write_examples() -> None:
    old = json.loads(EXAMPLES_FILE.read_text())
    out = {"request": old["request"]}
    for name, (_, produce) in PRODUCERS.items():
        with scratch() as tmp:
            out[name] = produce(tmp)
    EXAMPLES_FILE.write_text(json.dumps(out, indent=2) + "\n")


if __name__ == "__main__":
    if sys.argv[1:] == ["--write-examples"]:
        write_examples()
    else:
        unittest.main()

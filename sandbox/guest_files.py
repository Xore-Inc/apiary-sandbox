#!/usr/bin/env python3
"""Files that came out of a guest, on the host.

Whoever is root in a guest decides what lies in its result folder: links, pipes,
files of any size, files named like the host's own. So the host

* takes that folder as a stream and writes only what it knows, as plain files,
  each up to a limit, and never over a file of its own (`take`; `take_tree` for a
  folder of any names, into an empty folder), and
* reads plain files only, and never more than it asked for (`read`).

    guest_files.py take --disk OVERLAY --result DIR

`take` leaves guest-files.json in DIR: how many files came, which were
shortened, what was left out and why.
"""

import argparse
import errno
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any, BinaryIO

GUEST_DIR = "/var/lib/honeypot-result"
RECORD = "guest-files.json"

# What guest-runner.sh, guest-monitor.py and guest-interact.py write.
GUEST_FILES = frozenset(
    """
    analysis-path.txt applied-run-options.json authenticode.txt classification-error.txt
    classification.json execution-mode.txt exiftool.txt exit-status.txt files-after.tsv
    files-before.tsv files-created-or-changed.tsv files-digests.tsv file-type.txt finished-at.txt
    guest-network.pcap guest-tcpdump.log interaction.log interaction-stdout.txt
    interaction-summary.json interaction-who.txt kernel.txt layout-error.txt
    monitor-events.jsonl monitor-stdout.txt payload-started-at.txt pe-forensics-error.txt
    pe-forensics.json pe-objdump.txt platform.txt processes-after.txt processes-before.txt
    runner.log sample.md5 sample.sha1 sample.sha256 session-ready.txt sockets-after.txt
    sockets-before.txt started-at.txt stderr.txt stdout.txt strings-ascii.txt
    strings-utf16le.txt target-url.txt
    """.split()
)
TRACE = re.compile(r"trace/strace\.[0-9]{1,10}")

MAX_FILE = 2 * 1024**3
MAX_TOTAL = 8 * 1024**3
MAX_STREAM = 32 * 1024**3  # with what is left out
MAX_ENTRIES = 50_000
MAX_DEPTH = 16
MAX_SECONDS = 300


def open_plain(path: Path) -> BinaryIO | None:
    """`path` for reading if it is a plain file, else None. A link is not followed
    and a pipe does not block."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        return None
    return os.fdopen(fd, "rb")


def read(path: Path, limit: int) -> tuple[bytes, bool] | None:
    """The first `limit` bytes and whether there are more; None without a plain file."""
    handle = open_plain(path)
    if handle is None:
        return None
    try:
        with handle:
            data = handle.read(limit + 1)
    except OSError:
        return None
    return data[:limit], len(data) > limit


def head(path: Path, limit: int) -> bytes:
    """The first `limit` bytes of a plain file, or nothing."""
    found = read(path, limit)
    return found[0] if found else b""


def known(name: str) -> bool:
    return name in GUEST_FILES or TRACE.fullmatch(name) is not None


def take(stream: BinaryIO, result: Path) -> dict:
    """Writes the known plain files of a tar stream into `result`."""
    taken, seen, total, passed = 0, 0, 0, 0
    shortened: list[str] = []
    left_out: dict[str, int] = {}
    ended = ""

    def leave_out(why: str) -> None:
        left_out[why] = left_out.get(why, 0) + 1

    try:
        with tarfile.open(fileobj=stream, mode="r|") as tar:
            for member in tar:
                tar.members = []  # else every header stays in memory
                name = member.name.removeprefix("./")
                if member.isdir():
                    if name not in (".", "", "trace"):
                        leave_out("folder")
                    continue
                seen += 1
                passed += member.size
                if seen > MAX_ENTRIES or passed > MAX_STREAM or total >= MAX_TOTAL:
                    ended = "limit"
                    break
                if not member.isreg():
                    leave_out("not a plain file")
                    continue
                if not known(name):
                    leave_out("unknown name")
                    continue
                source = tar.extractfile(member)
                target = result / name
                target.parent.mkdir(mode=0o700, exist_ok=True)
                try:
                    fd = os.open(
                        target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
                    )
                except FileExistsError:
                    leave_out("the host has a file of this name")
                    continue
                limit = min(MAX_FILE, MAX_TOTAL - total)
                with os.fdopen(fd, "wb") as out:
                    left = min(member.size, limit)
                    while left and source and (block := source.read(min(left, 1 << 20))):
                        out.write(block)
                        left -= len(block)
                        total += len(block)
                taken += 1
                if member.size > limit:
                    shortened.append(name)
    except (tarfile.TarError, EOFError) as error:
        ended = f"broken stream: {error}"[:200]
    return {
        "version": 1,
        "taken": taken,
        "bytes": total,
        "shortened": shortened[:50],
        "left_out": left_out,
        "ended": ended,
    }


def take_tree(stream: BinaryIO, folder: Path, keep: Callable[[tuple[str, ...], int], bool]) -> dict:
    """Writes the plain files of a tar stream below `folder`, which only we write to.
    `keep` is asked for each before a byte of it is written: its path and its size."""
    taken, seen, passed = 0, 0, 0
    left_out: dict[str, int] = {}
    ended = ""

    def leave_out(why: str) -> None:
        left_out[why] = left_out.get(why, 0) + 1

    try:
        with tarfile.open(fileobj=stream, mode="r|") as tar:
            for member in tar:
                tar.members = []  # else every header stays in memory
                seen += 1
                passed += member.size
                if seen > MAX_ENTRIES or passed > MAX_STREAM:
                    ended = "limit"
                    break
                if member.isdir():
                    continue
                if not member.isreg():
                    leave_out("not a plain file")
                    continue
                parts = tuple(p for p in member.name.split("/") if p not in ("", "."))
                if (
                    not parts
                    or len(parts) > MAX_DEPTH
                    or any(p == ".." or "\0" in p or len(os.fsencode(p)) > 255 for p in parts)
                ):
                    leave_out("unusable name")
                    continue
                if not keep(parts, member.size):
                    leave_out("not wanted or too large")
                    continue
                target = folder.joinpath(*parts)
                try:
                    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    out = open(target, "xb")
                except (FileExistsError, NotADirectoryError):
                    leave_out("a second file of this name")
                    continue
                except OSError as error:
                    if error.errno != errno.ENAMETOOLONG:
                        raise
                    leave_out("unusable name")
                    continue
                with out:
                    shutil.copyfileobj(tar.extractfile(member), out, 1 << 20)
                taken += 1
    except (tarfile.TarError, EOFError) as error:
        ended = f"broken stream: {error}"[:200]
    return {"taken": taken, "left_out": left_out, "ended": ended}


def from_disk(
    disk: Path, folder: str, use: Callable[[BinaryIO], dict], env: dict | None = None
) -> tuple[dict[str, Any], bool]:
    """What `use` makes of a guest's folder, read as a stream from its disk, and whether it
    came through: stopped by us, what came until then counts; a copy that failed does not."""
    process = subprocess.Popen(
        ["virt-tar-out", "--format=qcow2", "-a", str(disk), folder, "-"],
        stdout=subprocess.PIPE,
        stdin=subprocess.DEVNULL,
        env=env,
    )
    late = threading.Event()

    def stop() -> None:
        late.set()
        process.kill()

    timer = threading.Timer(MAX_SECONDS, stop)
    timer.start()
    try:
        with process.stdout as stream:
            record = use(stream)
        if record["ended"]:
            process.kill()
        code = process.wait()
    finally:
        timer.cancel()
        if process.poll() is None:
            process.kill()
            process.wait()
    if late.is_set():
        record["ended"] = "time"
    elif code and not record["ended"]:
        record["ended"] = "the copy failed"
    # Stopped by us, what came until then counts; a copy that failed by itself does not.
    return record, record["ended"] in ("", "limit", "time")


def take_from_disk(disk: Path, result: Path) -> int:
    record, good = from_disk(disk, GUEST_DIR, lambda stream: take(stream, result))
    with os.fdopen(
        os.open(result / RECORD, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "w"
    ) as out:
        json.dump(record, out)
    return 0 if good else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n", 1)[0])
    parser.add_argument("command", choices=["take"])
    parser.add_argument("--disk", type=Path, required=True)
    parser.add_argument("--result", type=Path, required=True)
    args = parser.parse_args()
    return take_from_disk(args.disk, args.result)


if __name__ == "__main__":
    sys.exit(main())

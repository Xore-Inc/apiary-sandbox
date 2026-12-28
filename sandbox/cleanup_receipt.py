#!/usr/bin/env python3
"""The proof that a run was cleaned up (APIARY#4697).

    cleanup_receipt.py write --dir EXPORT --job JOB [--run-id ID] [--attempt N] CHECK=yes|no ...

Every runner looks at what its reset left behind and writes one receipt,
<job>.cleanup, beside the run's result. A result says how the analysis went;
only this file says whether the guest is gone and its disk with it. It names its
job, its run and its attempt, so a late one never counts for another run. A
check that could not be made is a no. No receipt means nobody looked.
"""

import argparse
import json
import os
import re
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO, Literal

SUFFIX = ".cleanup"
JOB = re.compile(r"[a-z]+(-[A-Za-z0-9]+)+")
CHECK = re.compile(r"[a-z_]{1,40}")
BACKEND_UID = 65534


def write(export: Path, job: str, run_id: str, attempt: int, checks: dict[str, bool]) -> Path:
    if not JOB.fullmatch(job) or not checks or not all(map(CHECK.fullmatch, checks)):
        raise ValueError("a receipt needs a job id and named checks")
    receipt = {
        "version": 1,
        "job": job,
        "run_id": run_id,
        "attempt": attempt,
        "checked_at": datetime.now(UTC).isoformat(),
        "checks": checks,
    }
    path = Path(export) / f"{job}{SUFFIX}"
    fresh = path.with_name(path.name + ".new")
    fresh.unlink(missing_ok=True)
    try:
        with os.fdopen(os.open(fresh, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as out:
            json.dump(receipt, out)
        # The backend reads it through the ACL, nobody else but root. setfacl widens the
        # mask itself. Missing where the tests run.
        try:
            subprocess.run(
                ["setfacl", "-m", f"u:{BACKEND_UID}:r", str(fresh)],
                capture_output=True,
                check=False,
                timeout=30,
            )
        except (OSError, subprocess.SubprocessError):
            pass
        fresh.replace(path)
    except BaseException:
        fresh.unlink(missing_ok=True)
        raise
    return path


def hold_disk(disk: Path) -> BinaryIO | None:
    """The disk the guest ran on, held open until disk_is_fresh. A deleted file
    that is still open keeps its number, so a new disk can never look like it,
    and a guest that goes on writing does not make the old one look new. None when
    there is no disk."""
    try:
        return Path(disk).open("rb")
    except FileNotFoundError:
        return None


def disk_is_fresh(disk: Path, golden: Path, used: BinaryIO | None | Literal[False]) -> bool:
    """A new overlay on the golden image, not the file the guest ran on. False for
    `used` means nobody could look at that one, so nothing is confirmed."""
    if used is False:
        return False
    try:
        if used is not None:
            with used:
                if os.path.samestat(os.fstat(used.fileno()), Path(disk).stat()):
                    return False
        info = json.loads(
            subprocess.run(
                ["qemu-img", "info", "-U", "--output=json", str(disk)],
                capture_output=True,
                text=True,
                timeout=60,
                check=True,
            ).stdout
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        return False
    return info.get("backing-filename") == str(golden)


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n", 1)[0])
    parser.add_argument("command", choices=["write"])
    parser.add_argument("--dir", type=Path, required=True)
    parser.add_argument("--job", required=True)
    parser.add_argument("--run-id", default="")
    parser.add_argument("--attempt", type=int, default=0)
    parser.add_argument("checks", nargs="+")
    args = parser.parse_args()
    checks = {name: value == "yes" for name, _, value in (c.partition("=") for c in args.checks)}
    write(args.dir, args.job, args.run_id, args.attempt, checks)
    return 0


if __name__ == "__main__":
    sys.exit(main())

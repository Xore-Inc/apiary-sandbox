#!/usr/bin/env python3
"""#4673: where a file run puts its sample and where it starts it, checked on the host.

One folder below the chosen start location (typed by the analyst) and a working
directory out of a fixed list. Nothing is cleaned up: a value that is not
plainly a folder name is refused. The backend refuses the same values, and the
guest walks the folders one at a time and refuses links (guest-runner.sh,
guest-orchestrator.ps1).

Usage: run_layout.py linux|windows START_LOCATION SUBFOLDER WORKING_DIRECTORY
prints the folder with "/" between its parts, or says why not and exits 1.
"""

from __future__ import annotations

import re
import sys
import unicodedata

MAX_PARTS = 4
MAX_LENGTH = 100
PUNCTUATION = " -_.()"
RESERVED = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"} | {
    f"{device}{number}" for device in ("COM", "LPT") for number in "0123456789¹²³"
}
# The signed-in user's own folders: a subfolder goes below one of these, and a
# working directory is one of them.
USER_FOLDERS = {
    "linux": ("home", "desktop", "downloads", "appdata", "temp"),
    "windows": ("user_home", "desktop", "downloads", "appdata", "temp"),
}


def subfolder(text: str) -> str:
    """The folder with "/" between its parts, "" for none."""
    if not text:
        return ""
    if len(text) > MAX_LENGTH:
        raise ValueError(f"the subfolder is longer than {MAX_LENGTH} characters")
    parts = re.split(r"[/\\]", text)
    if len(parts) > MAX_PARTS:
        raise ValueError(f"the subfolder has more than {MAX_PARTS} parts")
    for part in parts:
        if not part:
            raise ValueError(
                "the subfolder is relative: no empty part, no leading or trailing separator"
            )
        if part in (".", ".."):
            raise ValueError("the subfolder may not contain . or ..")
        if any(
            not (char in PUNCTUATION or unicodedata.category(char)[0] in "LMN") for char in part
        ):
            raise ValueError("a folder name holds letters, digits, spaces and - _ . ( ) only")
        if part[0] in " -" or part[-1] in " .":
            raise ValueError(
                "a folder name may not start with a space or - or end with a space or a dot"
            )
        if part.split(".")[0].rstrip(" ").upper() in RESERVED:
            raise ValueError(f"{part} is a device name")
    return "/".join(parts)


def layout(system: str, start_location: str, folder, working_directory) -> tuple[str, str]:
    """(subfolder, working directory) as the run applies them; "" means none,
    that is the start location itself and the sample's own folder."""
    folder, working_directory = folder or "", working_directory or ""
    if not isinstance(folder, str) or not isinstance(working_directory, str):
        raise ValueError("the subfolder and the working directory are text")
    folder = subfolder(folder)
    if folder and start_location not in USER_FOLDERS[system]:
        raise ValueError(
            f"a subfolder goes below the user's own folders, not below {start_location}"
        )
    if working_directory and working_directory not in USER_FOLDERS[system]:
        raise ValueError(f"unknown working directory {working_directory}")
    return folder, working_directory


def main(argv: list[str]) -> int:
    try:
        print(layout(argv[1], argv[2], argv[3], argv[4])[0])
    except ValueError as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

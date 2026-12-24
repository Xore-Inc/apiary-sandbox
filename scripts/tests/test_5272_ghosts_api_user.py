"""The GHOSTS server, reachable from the guests, runs as the image's app user (#5272)."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE = (ROOT / "sandbox/ghosts/Dockerfile.api-prep").read_text()
LAST_STAGE = DOCKERFILE[DOCKERFILE.rindex("\nFROM ") :]


def test_the_last_stage_drops_to_the_app_user():
    assert re.findall(r"^USER (\S+)$", LAST_STAGE, re.M) == ["$APP_UID"]


def test_the_log_folder_belongs_to_it():
    assert 'RUN mkdir logs && chown "$APP_UID" logs\n' in LAST_STAGE

"""The daily archive must be due again after every boot (#98)."""

from pathlib import Path

TIMER = Path(__file__).resolve().parents[1] / "sandbox/windows/archive-diagnostics.timer"


def test_archive_timer_is_a_calendar_timer_that_catches_up():
    lines = TIMER.read_text().splitlines()
    assert "OnCalendar=daily" in lines
    assert "Persistent=true" in lines
    # A boot-relative trigger can be left without a next run.
    assert not [x for x in lines if x.startswith(("OnBootSec", "OnUnit"))]

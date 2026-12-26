"""APIARY#4399: counters per process instance, not per pid."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import live_feed  # noqa: E402

FIRST = "{11111111-1111-1111-1111-111111111111}"
SECOND = "{22222222-2222-2222-2222-222222222222}"


def counted(events: list[dict]) -> list[tuple]:
    counts = live_feed.ProcessCounts()
    return [(e.get("inst"), e.get("inst_n")) for e in map(counts.note, events)]


class ProcessCountsTest(unittest.TestCase):
    def test_a_reused_pid_counts_apart_and_an_unknown_process_is_no_one(self):
        first, second = FIRST.strip("{}"), SECOND.strip("{}")
        seen = counted(
            [
                {"k": "proc", "pid": 7, "guid": FIRST},
                {"k": "reg", "pid": 7, "data": {"ProcessGuid": FIRST}},
                {"k": "reg", "pid": 7},
                {"k": "proc", "pid": 7, "guid": SECOND},
                {"k": "reg", "pid": 7},
                {"k": "gdns", "pid": 7, "data": {"ProcessGuid": SECOND}},
                {"k": "gnet", "pid": 7, "data": {"ProcessGuid": SECOND}},
                {"k": "file", "pid": 8},
                {"k": "file"},
                {"k": "file", "pid": 7, "data": {"ProcessGuid": "{3-never-started}"}},
            ]
        )
        self.assertEqual(
            seen,
            [
                (first, None),
                (first, 1),
                (first, 2),
                (second, None),
                (second, 1),
                (second, 1),
                (second, 2),
                ("", 1),
                ("", 2),
                ("", 3),
            ],
        )

    def test_without_a_guid_a_running_process_keeps_its_counts_when_it_execs(self):
        seen = counted(
            [
                {"k": "proc", "pid": 5, "t": 1.0},
                {"k": "file", "pid": 5},
                {"k": "proc", "pid": 5, "t": 2.0},
                {"k": "file", "pid": 5},
                {"k": "proc_exit", "pid": 5},
                {"k": "proc", "pid": 5, "t": 3.0},
                {"k": "file", "pid": 5},
            ]
        )
        self.assertEqual([n for _, n in seen if n], [1, 2, 1])
        self.assertNotEqual(seen[0][0], seen[-1][0])

    def test_what_is_not_recorded_is_named(self):
        self.assertEqual(
            live_feed.per_process_note({"files": {"live": True}}),
            "Not recorded per process: registry, network, modules.",
        )


if __name__ == "__main__":
    unittest.main()

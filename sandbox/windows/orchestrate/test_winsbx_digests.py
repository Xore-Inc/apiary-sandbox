"""apiary-sandbox#52: Sysmon's digest of a new program goes onto the file row of the write."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import winsbx  # noqa: E402

PATH = "C:\\Users\\u\\a.exe"


def event(eid, pid="7", path=PATH, sha=None, at="2027-01-01T00:00:00Z"):
    data = {"ProcessId": pid, "TargetFilename": path, "Image": "C:\\w.exe"}
    if sha is not None:
        data["Hashes"] = f"MD5={'0' * 32},SHA256={sha},IMPHASH={'0' * 32}"
    return {"id": eid, "time": at, "data": data}


def written(*events, origins=None):
    return winsbx.behaviour_from_sysmon(list(events), "a.exe", origins)["files_written"]


class ExecutableDigests(unittest.TestCase):
    def test_the_digest_goes_onto_the_row_of_that_write(self):
        rows = written(event(11), event(29, sha="AB" * 32))
        self.assertEqual(
            [(r["op"], r.get("sha256"), r.get("digest_by")) for r in rows],
            [("create", "ab" * 32, "guest")],
        )

    def test_a_rewrite_is_a_second_row_and_a_repeat_is_not(self):
        rows = written(
            event(11), event(29, sha="a" * 64), event(29, sha="a" * 64), event(29, sha="b" * 64)
        )
        self.assertEqual(
            [(r["op"], r["sha256"]) for r in rows], [("create", "a" * 64), ("write", "b" * 64)]
        )

    def test_another_process_and_a_deleted_file_do_not_take_it(self):
        rows = written(event(11, pid="7"), event(26, pid="7"), event(29, pid="8", sha="c" * 64))
        self.assertEqual(
            [(r["op"], r.get("sha256")) for r in rows],
            [("create", None), ("delete", None), ("write", "c" * 64)],
        )

    def test_a_missing_or_broken_digest_adds_nothing(self):
        rows = written(event(11), event(29), event(29, sha="xyz"))
        self.assertEqual([("sha256" in r, r["op"]) for r in rows], [(False, "create")])

    def test_the_row_keeps_who_wrote_it(self):
        events = (event(11), event(29, sha="a" * 64), event(29, path="C:\\t.exe", sha="b" * 64))
        rows = written(*events, origins=["sample", "sample", "tooling"])
        self.assertEqual(
            [(r["origin"], r["sha256"][0]) for r in rows], [("sample", "a"), ("tooling", "b")]
        )


if __name__ == "__main__":
    unittest.main()

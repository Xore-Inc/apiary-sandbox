"""#3587: CAPE's MongoDB as the swarm stack `cape-mongo`.

Pins what the stack relies on: a pinned image, the volume by name, and the
host port CAPE reads (127.0.0.1:27018, from its reporting override) declared
loopback-only in platform.extra.json (APIARY builds the guard's list from it).
"""

import json
import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
STACK = ROOT / "swarm/stacks/cape-mongo/stack.yml"
REPORTING = ROOT / "sandbox/cape/capev2-overrides/conf/reporting.conf.d/50-apiary.conf"
EXTRA = ROOT / "platform.extra.json"


class CapeMongoStackTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.doc = yaml.safe_load(STACK.read_text())
        cls.mongo = cls.doc["services"]["mongo"]

    def test_port_is_the_one_cape_reads_and_loopback_only(self) -> None:
        cape_port = int(re.search(r"^port\s*=\s*(\d+)", REPORTING.read_text(), re.M).group(1))
        self.assertEqual(
            self.mongo["ports"],
            [{"target": 27017, "published": cape_port, "protocol": "tcp", "mode": "host"}],
        )
        self.assertIn(f"tcp {cape_port}", json.loads(EXTRA.read_text())["loopback_only"])

    def test_existing_volume_and_pinned_image(self) -> None:
        self.assertIn("@sha256:", self.mongo["image"])
        self.assertEqual(
            self.doc["volumes"]["data"], {"external": True, "name": "cape_cape-mongo-data"}
        )
        self.assertEqual(self.mongo["volumes"][0]["target"], "/data/db")

    def test_pinned_to_the_homeserver(self) -> None:
        self.assertEqual(
            self.mongo["deploy"]["placement"]["constraints"], ["node.hostname == supermicro"]
        )


if __name__ == "__main__":
    unittest.main()

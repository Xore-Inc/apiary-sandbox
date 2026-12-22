"""#3587: CAPE's MongoDB as the swarm stack `cape-mongo`.

Pins what the cutover relies on: the Compose image and volume by name, the
host port CAPE reads (127.0.0.1:27018, from its reporting override) declared
loopback-only in platform.extra.json (APIARY builds the guard's list from it), and the Compose file as a legacy-only rollback.
"""

import json
import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
STACK = ROOT / "swarm/stacks/cape-mongo/stack.yml"
COMPOSE = ROOT / "sandbox/cape/compose.yml"
REPORTING = ROOT / "sandbox/cape/capev2-overrides/conf/reporting.conf.d/50-apiary.conf"
EXTRA = ROOT / "platform.extra.json"


class CapeMongoStackTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.doc = yaml.safe_load(STACK.read_text())
        cls.mongo = cls.doc["services"]["mongo"]
        cls.compose = yaml.safe_load(COMPOSE.read_text())["services"]["cape-mongo"]

    def test_same_image_as_compose(self) -> None:
        self.assertEqual(self.mongo["image"], self.compose["image"])
        self.assertIn("@sha256:", self.mongo["image"])

    def test_port_is_the_one_cape_reads_and_loopback_only(self) -> None:
        cape_port = int(re.search(r"^port\s*=\s*(\d+)", REPORTING.read_text(), re.M).group(1))
        self.assertEqual(
            self.mongo["ports"],
            [{"target": 27017, "published": cape_port, "protocol": "tcp", "mode": "host"}],
        )
        self.assertIn(f"tcp {cape_port}", json.loads(EXTRA.read_text())["loopback_only"])

    def test_compose_volume_kept_by_name(self) -> None:
        self.assertEqual(
            self.doc["volumes"]["data"], {"external": True, "name": "cape_cape-mongo-data"}
        )
        self.assertEqual(self.mongo["volumes"][0]["target"], "/data/db")

    def test_pinned_to_the_homeserver(self) -> None:
        self.assertEqual(
            self.mongo["deploy"]["placement"]["constraints"], ["node.hostname == supermicro"]
        )

    def test_compose_service_is_legacy_only(self) -> None:
        self.assertEqual(self.compose.get("profiles"), ["legacy"])


if __name__ == "__main__":
    unittest.main()

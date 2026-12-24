"""APIARY-4057: CAPE's INetSim removes its stale pidfile and is healthy only when it resolves names."""

from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class CapeInetsimCompose(unittest.TestCase):
    def setUp(self) -> None:
        compose = ROOT / "sandbox" / "cape" / "cape-inetsim.compose.yml"
        self.text = compose.read_text(encoding="utf-8").split("\n  dhcp:\n")[0]

    def test_a_stale_pidfile_is_removed_before_inetsim_starts(self) -> None:
        self.assertIn("rm -f /var/run/inetsim.pid && exec /usr/bin/inetsim ", self.text)

    def test_the_healthcheck_resolves_a_name_over_udp_and_tcp(self) -> None:
        self.assertIn("healthcheck:", self.text)
        self.assertIn("for my $$tcp (0, 1)", self.text)
        self.assertIn('send("healthcheck.invalid", "A")', self.text)


if __name__ == "__main__":
    unittest.main()

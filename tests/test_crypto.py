"""Tests for utils.crypto: password -> knock ports."""

import unittest

from config.settings import BROWSER_BLOCKED_PORTS
from utils.crypto import password_to_ports


class TestPasswordToPorts(unittest.TestCase):

    def test_known_value_is_stable(self) -> None:
        self.assertEqual(password_to_ports("password"), [24200, 18584, 55848])

    def test_ports_are_unprivileged(self) -> None:
        for pw in ("a", "b", "c", "password", "test"):
            self.assertTrue(all(1024 <= p <= 65535 for p in password_to_ports(pw)))

    def test_browser_blocked_port_is_shifted(self) -> None:
        # "uji16" hashes to 6668 first, which browsers refuse; 6665-6669 are all blocked.
        self.assertEqual(password_to_ports("uji16")[0], 6670)

    def test_no_password_yields_browser_blocked_port(self) -> None:
        for i in range(3000):
            ports = password_to_ports(f"uji{i}")
            self.assertFalse(any(p in BROWSER_BLOCKED_PORTS for p in ports))


if __name__ == "__main__":
    unittest.main()

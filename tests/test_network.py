"""Unit tests for utils.network module."""

import unittest

from utils.network import parse_ports, validate_ip


class TestValidateIP(unittest.TestCase):
    """Tests for the validate_ip helper function."""

    def test_valid_ipv4(self) -> None:
        self.assertTrue(validate_ip("192.168.1.1"))
        self.assertTrue(validate_ip("127.0.0.1"))
        self.assertTrue(validate_ip("0.0.0.0"))
        self.assertTrue(validate_ip("255.255.255.255"))

    def test_invalid_ipv4(self) -> None:
        self.assertFalse(validate_ip("999.999.999.999"))
        self.assertFalse(validate_ip("not-an-ip"))
        self.assertFalse(validate_ip(""))
        self.assertFalse(validate_ip("192.168.1"))

    def test_valid_ipv6(self) -> None:
        self.assertTrue(validate_ip("::1"))
        self.assertTrue(validate_ip("fe80::1"))


class TestParsePorts(unittest.TestCase):
    """Tests for the parse_ports function."""

    def test_single_port(self) -> None:
        self.assertEqual(parse_ports("80"), [80])

    def test_comma_separated(self) -> None:
        self.assertEqual(parse_ports("22,80,443"), [22, 80, 443])

    def test_range(self) -> None:
        self.assertEqual(parse_ports("1-5"), [1, 2, 3, 4, 5])

    def test_mixed_format(self) -> None:
        result = parse_ports("22,80,100-103")
        self.assertEqual(result, [22, 80, 100, 101, 102, 103])

    def test_duplicates_removed(self) -> None:
        self.assertEqual(parse_ports("80,80,80"), [80])

    def test_results_sorted(self) -> None:
        result = parse_ports("443,22,80")
        self.assertEqual(result, [22, 80, 443])

    def test_boundary_ports(self) -> None:
        self.assertEqual(parse_ports("1"), [1])
        self.assertEqual(parse_ports("65535"), [65535])

    def test_invalid_port_zero(self) -> None:
        with self.assertRaises(ValueError):
            parse_ports("0")

    def test_invalid_port_too_high(self) -> None:
        with self.assertRaises(ValueError):
            parse_ports("70000")

    def test_invalid_range_reversed(self) -> None:
        with self.assertRaises(ValueError):
            parse_ports("100-50")

    def test_empty_string(self) -> None:
        with self.assertRaises(ValueError):
            parse_ports("")

    def test_whitespace_handling(self) -> None:
        result = parse_ports(" 22 , 80 , 443 ")
        self.assertEqual(result, [22, 80, 443])


if __name__ == "__main__":
    unittest.main()

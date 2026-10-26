"""Unit tests for the ``--retries`` option of the ``scan`` subcommand."""

import contextlib
import io
import unittest
from unittest.mock import MagicMock, patch

from cli.app import _run_scan
from cli.arguments import build_parser
from config.settings import DEFAULT_RETRIES


def parse(*argv: str):
    return build_parser().parse_args(["scan", "127.0.0.1", *argv])


class TestRetriesOption(unittest.TestCase):

    def test_default_comes_from_settings(self) -> None:
        self.assertEqual(parse().retries, DEFAULT_RETRIES)

    def test_custom_value_is_parsed(self) -> None:
        self.assertEqual(parse("--retries", "3").retries, 3)

    def run_scan(self, *argv: str) -> MagicMock:
        """Run the scan handler with a mocked scanner; return the class mock."""
        with patch("core.scanner.tcp_connect.TCPConnectScanner") as scanner_cls, \
                patch("cli.app.print_scan_results"), \
                contextlib.redirect_stdout(io.StringIO()):
            _run_scan(parse(*argv))
        return scanner_cls

    def test_value_is_passed_to_scanner(self) -> None:
        scanner_cls = self.run_scan("-p", "80", "--retries", "2")
        self.assertEqual(scanner_cls.call_args.kwargs["retries"], 2)

    def test_negative_value_is_rejected(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                _run_scan(parse("-p", "80", "--retries", "-1"))


class TestFastRefusalOption(unittest.TestCase):

    def run_scan(self, *argv: str) -> MagicMock:
        with patch("core.scanner.tcp_connect.TCPConnectScanner") as scanner_cls, \
                patch("cli.app.print_scan_results"), \
                contextlib.redirect_stdout(io.StringIO()):
            _run_scan(parse("-p", "80", *argv))
        return scanner_cls

    def test_enabled_unless_switched_off(self) -> None:
        self.assertTrue(self.run_scan().call_args.kwargs["fast_refusal"])

    def test_switch_turns_it_off(self) -> None:
        scanner_cls = self.run_scan("--no-fast-refusal")
        self.assertFalse(scanner_cls.call_args.kwargs["fast_refusal"])


if __name__ == "__main__":
    unittest.main()

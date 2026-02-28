"""Unit tests for core.scanner.tcp_connect module."""

import socket
import unittest
from unittest.mock import MagicMock, patch

from core.scanner.models import PortStatus, ScanTarget
from core.scanner.tcp_connect import TCPConnectScanner


class TestTCPConnectScannerInit(unittest.TestCase):
    """Tests for scanner construction and input validation."""

    def test_default_values(self) -> None:
        scanner = TCPConnectScanner()
        self.assertEqual(scanner.timeout, 1.0)
        self.assertEqual(scanner.max_threads, 100)

    def test_custom_values(self) -> None:
        scanner = TCPConnectScanner(timeout=0.5, max_threads=50)
        self.assertEqual(scanner.timeout, 0.5)
        self.assertEqual(scanner.max_threads, 50)

    def test_invalid_timeout_raises(self) -> None:
        with self.assertRaises(ValueError):
            TCPConnectScanner(timeout=0)
        with self.assertRaises(ValueError):
            TCPConnectScanner(timeout=-1)

    def test_invalid_threads_raises(self) -> None:
        with self.assertRaises(ValueError):
            TCPConnectScanner(max_threads=0)


class TestScanPort(unittest.TestCase):
    """Tests for the _scan_port internal method."""

    def setUp(self) -> None:
        self.scanner = TCPConnectScanner(timeout=0.1, max_threads=10)

    @patch("core.scanner.tcp_connect.socket.socket")
    def test_open_port(self, mock_socket_class: MagicMock) -> None:
        mock_sock = MagicMock()
        mock_socket_class.return_value.__enter__ = lambda s: mock_sock
        mock_socket_class.return_value.__exit__ = MagicMock(return_value=False)
        mock_sock.connect_ex.return_value = 0

        result = self.scanner._scan_port("127.0.0.1", 80)
        self.assertEqual(result.status, PortStatus.OPEN)
        self.assertEqual(result.port, 80)
        self.assertEqual(result.service, "HTTP")

    @patch("core.scanner.tcp_connect.socket.socket")
    def test_closed_port(self, mock_socket_class: MagicMock) -> None:
        mock_sock = MagicMock()
        mock_socket_class.return_value.__enter__ = lambda s: mock_sock
        mock_socket_class.return_value.__exit__ = MagicMock(return_value=False)
        mock_sock.connect_ex.return_value = 111  # Connection refused

        result = self.scanner._scan_port("127.0.0.1", 12345)
        self.assertEqual(result.status, PortStatus.CLOSED)

    @patch("core.scanner.tcp_connect.socket.socket")
    def test_filtered_port_on_timeout(self, mock_socket_class: MagicMock) -> None:
        mock_sock = MagicMock()
        mock_socket_class.return_value.__enter__ = lambda s: mock_sock
        mock_socket_class.return_value.__exit__ = MagicMock(return_value=False)
        mock_sock.connect_ex.side_effect = socket.timeout("timed out")

        result = self.scanner._scan_port("127.0.0.1", 8080)
        self.assertEqual(result.status, PortStatus.FILTERED)

    @patch("core.scanner.tcp_connect.socket.socket")
    def test_closed_on_os_error(self, mock_socket_class: MagicMock) -> None:
        mock_sock = MagicMock()
        mock_socket_class.return_value.__enter__ = lambda s: mock_sock
        mock_socket_class.return_value.__exit__ = MagicMock(return_value=False)
        mock_sock.connect_ex.side_effect = OSError("Network unreachable")

        result = self.scanner._scan_port("127.0.0.1", 9999)
        self.assertEqual(result.status, PortStatus.CLOSED)
        self.assertIn("Network unreachable", result.reason)


class TestScanIntegration(unittest.TestCase):
    """Integration-level tests for the full scan() method."""

    def setUp(self) -> None:
        self.scanner = TCPConnectScanner(timeout=0.1, max_threads=10)

    def test_scan_returns_correct_count(self) -> None:
        target = ScanTarget(
            host="127.0.0.1", ports=[1, 2, 3], resolved_ip="127.0.0.1"
        )
        result = self.scanner.scan(target)
        self.assertEqual(result.total_scanned, 3)

    def test_scan_duration_is_positive(self) -> None:
        target = ScanTarget(
            host="127.0.0.1", ports=[1], resolved_ip="127.0.0.1"
        )
        result = self.scanner.scan(target)
        self.assertGreater(result.scan_duration, 0)

    def test_results_sorted_by_port(self) -> None:
        target = ScanTarget(
            host="127.0.0.1", ports=[443, 22, 80], resolved_ip="127.0.0.1"
        )
        result = self.scanner.scan(target)
        port_numbers = [r.port for r in result.port_results]
        self.assertEqual(port_numbers, sorted(port_numbers))

    def test_progress_callback_invoked(self) -> None:
        target = ScanTarget(
            host="127.0.0.1", ports=[1, 2], resolved_ip="127.0.0.1"
        )
        calls: list[tuple[int, int]] = []

        def on_progress(completed: int, total: int, _r: object) -> None:
            calls.append((completed, total))

        self.scanner.scan(target, on_progress=on_progress)
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[-1], (2, 2))


if __name__ == "__main__":
    unittest.main()

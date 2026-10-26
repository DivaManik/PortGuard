"""Unit tests for core.scanner.tcp_connect module."""

import socket
import sys
import threading
import unittest
from unittest.mock import MagicMock, patch

from core.scanner.models import PortStatus, ScanTarget
from core.scanner.tcp_connect import TCPConnectScanner


class TestTCPConnectScannerInit(unittest.TestCase):
    """Tests for scanner construction and input validation."""

    def test_default_values(self) -> None:
        scanner = TCPConnectScanner()
        self.assertEqual(scanner.timeout, 1.0)
        self.assertEqual(scanner.max_threads, 50)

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


class TestFastRefusal(unittest.TestCase):
    """Windows reports a refused connect after ~2s; limiting SYN retries cuts it."""

    def test_disabled_by_default(self) -> None:
        # Off by default: with only 1 SYN retry, Windows can locally report
        # WSAECONNREFUSED even when no RST was ever received from the
        # network, misclassifying a FILTERED port as CLOSED.
        self.assertFalse(TCPConnectScanner().fast_refusal)

    def test_can_be_enabled(self) -> None:
        self.assertTrue(TCPConnectScanner(fast_refusal=True).fast_refusal)

    @patch("core.scanner.tcp_connect._limit_syn_retransmissions")
    @patch("core.scanner.tcp_connect.socket.socket")
    def test_limit_applied_to_each_probe_socket(
        self, mock_socket_class: MagicMock, mock_limit: MagicMock
    ) -> None:
        mock_sock = MagicMock()
        mock_socket_class.return_value.__enter__ = lambda s: mock_sock
        mock_socket_class.return_value.__exit__ = MagicMock(return_value=False)
        mock_sock.connect_ex.return_value = 0

        TCPConnectScanner(timeout=0.1, fast_refusal=True)._scan_port("127.0.0.1", 80)
        mock_limit.assert_called_once()
        self.assertIs(mock_limit.call_args.args[0], mock_sock)

    @patch("core.scanner.tcp_connect._limit_syn_retransmissions")
    @patch("core.scanner.tcp_connect.socket.socket")
    def test_limit_skipped_when_disabled(
        self, mock_socket_class: MagicMock, mock_limit: MagicMock
    ) -> None:
        mock_sock = MagicMock()
        mock_socket_class.return_value.__enter__ = lambda s: mock_sock
        mock_socket_class.return_value.__exit__ = MagicMock(return_value=False)
        mock_sock.connect_ex.return_value = 0

        TCPConnectScanner(timeout=0.1, fast_refusal=False)._scan_port("127.0.0.1", 80)
        mock_limit.assert_not_called()

    def test_limiter_is_a_noop_off_windows(self) -> None:
        from core.scanner import tcp_connect

        with patch.object(tcp_connect.sys, "platform", "linux"):
            self.assertFalse(tcp_connect._limit_syn_retransmissions(MagicMock()))

    def test_limiter_never_raises_on_bad_socket(self) -> None:
        from core.scanner import tcp_connect

        self.assertFalse(tcp_connect._limit_syn_retransmissions(object()))

    @unittest.skipUnless(sys.platform == "win32", "Windows-only socket option")
    def test_limiter_succeeds_on_a_real_windows_socket(self) -> None:
        from core.scanner import tcp_connect

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            self.assertTrue(tcp_connect._limit_syn_retransmissions(sock))


class TestFilteredRetry(unittest.TestCase):
    """FILTERED results are re-probed so lost probes do not look like drops."""

    def scanner_with(self, outcomes: dict, retries: int = 1):
        """Scanner whose _scan_port replays *outcomes*: port -> [status, ...]."""
        from core.scanner.models import PortResult

        scanner = TCPConnectScanner(timeout=0.1, max_threads=10, retries=retries)
        calls: dict[int, int] = {}
        lock = threading.Lock()

        def fake(_ip: str, port: int) -> PortResult:
            with lock:
                n = calls.get(port, 0)
                calls[port] = n + 1
            seq = outcomes[port]
            return PortResult(port=port, status=seq[min(n, len(seq) - 1)])

        scanner._scan_port = fake
        return scanner, calls

    def target(self, ports: list[int]) -> ScanTarget:
        return ScanTarget(host="10.0.0.1", ports=ports, resolved_ip="10.0.0.1")

    def test_default_retries_is_one(self) -> None:
        self.assertEqual(TCPConnectScanner().retries, 1)

    def test_negative_retries_raises(self) -> None:
        with self.assertRaises(ValueError):
            TCPConnectScanner(retries=-1)

    def test_lost_probe_is_corrected_on_retry(self) -> None:
        scanner, _ = self.scanner_with(
            {100: [PortStatus.FILTERED, PortStatus.CLOSED]}
        )
        result = scanner.scan(self.target([100]))
        self.assertEqual(result.port_results[0].status, PortStatus.CLOSED)

    def test_real_drop_stays_filtered_after_all_retries(self) -> None:
        scanner, calls = self.scanner_with({22: [PortStatus.FILTERED]}, retries=2)
        result = scanner.scan(self.target([22]))
        self.assertEqual(result.port_results[0].status, PortStatus.FILTERED)
        self.assertEqual(calls[22], 3)  # first probe + 2 retries

    def test_zero_retries_probes_each_port_once(self) -> None:
        scanner, calls = self.scanner_with({22: [PortStatus.FILTERED]}, retries=0)
        scanner.scan(self.target([22]))
        self.assertEqual(calls[22], 1)

    def test_open_and_closed_are_not_reprobed(self) -> None:
        scanner, calls = self.scanner_with(
            {80: [PortStatus.OPEN], 81: [PortStatus.CLOSED]}, retries=3
        )
        scanner.scan(self.target([80, 81]))
        self.assertEqual(calls, {80: 1, 81: 1})

    def test_retry_stops_once_nothing_is_filtered(self) -> None:
        scanner, calls = self.scanner_with(
            {100: [PortStatus.FILTERED, PortStatus.CLOSED]}, retries=5
        )
        scanner.scan(self.target([100]))
        self.assertEqual(calls[100], 2)

    def test_each_port_appears_once_and_progress_not_inflated(self) -> None:
        scanner, _ = self.scanner_with(
            {1: [PortStatus.FILTERED, PortStatus.CLOSED], 2: [PortStatus.OPEN]}
        )
        progress: list[tuple[int, int]] = []
        result = scanner.scan(
            self.target([1, 2]), on_progress=lambda c, t, _r: progress.append((c, t))
        )
        self.assertEqual([r.port for r in result.port_results], [1, 2])
        self.assertEqual(progress[-1], (2, 2))
        self.assertEqual(len(progress), 2)


if __name__ == "__main__":
    unittest.main()

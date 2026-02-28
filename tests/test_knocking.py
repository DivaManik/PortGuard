"""Unit tests for the core.knocking package.

Covers:
- SequenceManager: state tracking, advancement, reset, expiry
- KnockClient: socket interaction, progress callback, result types
- Firewall backends: command construction, platform detection
"""

import subprocess
import time
import unittest
from unittest.mock import MagicMock, call, patch

from core.knocking.firewall import (
    IptablesBackend,
    MikroTikBackend,
    NetshBackend,
    get_firewall_backend,
)
from core.knocking.knock_client import KnockClient
from core.knocking.models import KnockSequence, KnockStatus
from core.knocking.sequence_manager import SequenceManager


# ================================================================== #
#  SequenceManager
# ================================================================== #


class TestSequenceManagerInit(unittest.TestCase):
    """Tests for SequenceManager construction."""

    def test_default_values(self) -> None:
        seq = KnockSequence(ports=[7000, 8000, 9000])
        mgr = SequenceManager(sequence=seq)
        self.assertEqual(mgr.expected_ports, [7000, 8000, 9000])

    def test_custom_expiry(self) -> None:
        seq = KnockSequence(ports=[7000, 8000])
        mgr = SequenceManager(sequence=seq, state_expiry=5.0)
        self.assertEqual(mgr.expected_ports, [7000, 8000])


class TestRegisterKnock(unittest.TestCase):
    """Tests for the register_knock state machine."""

    def setUp(self) -> None:
        self.callback = MagicMock()
        self.seq = KnockSequence(ports=[7000, 8000, 9000], open_port=22)
        self.mgr = SequenceManager(
            sequence=self.seq,
            state_expiry=5.0,
            on_sequence_complete=self.callback,
        )

    def test_correct_first_knock_advances(self) -> None:
        self.mgr.register_knock("10.0.0.1", 7000)
        self.callback.assert_not_called()

    def test_correct_full_sequence_triggers_callback(self) -> None:
        self.mgr.register_knock("10.0.0.1", 7000)
        self.mgr.register_knock("10.0.0.1", 8000)
        self.mgr.register_knock("10.0.0.1", 9000)
        self.callback.assert_called_once_with("10.0.0.1")

    def test_wrong_knock_resets_state(self) -> None:
        self.mgr.register_knock("10.0.0.1", 7000)
        self.mgr.register_knock("10.0.0.1", 9999)  # wrong
        # After reset, must start from port 7000 again
        self.mgr.register_knock("10.0.0.1", 7000)
        self.mgr.register_knock("10.0.0.1", 8000)
        self.mgr.register_knock("10.0.0.1", 9000)
        self.callback.assert_called_once_with("10.0.0.1")

    def test_independent_clients(self) -> None:
        self.mgr.register_knock("10.0.0.1", 7000)
        self.mgr.register_knock("10.0.0.2", 7000)
        self.mgr.register_knock("10.0.0.1", 8000)
        self.mgr.register_knock("10.0.0.1", 9000)
        self.callback.assert_called_once_with("10.0.0.1")

    def test_expired_state_resets(self) -> None:
        self.mgr = SequenceManager(
            sequence=self.seq,
            state_expiry=0.01,  # very short
            on_sequence_complete=self.callback,
        )
        self.mgr.register_knock("10.0.0.1", 7000)
        time.sleep(0.05)  # let it expire
        # Next knock should start fresh — 8000 is wrong for first step
        self.mgr.register_knock("10.0.0.1", 8000)
        self.callback.assert_not_called()


class TestResetClient(unittest.TestCase):
    """Tests for explicit client state reset."""

    def test_reset_clears_progress(self) -> None:
        callback = MagicMock()
        seq = KnockSequence(ports=[7000, 8000])
        mgr = SequenceManager(
            sequence=seq, on_sequence_complete=callback,
        )
        mgr.register_knock("10.0.0.1", 7000)
        mgr.reset_client("10.0.0.1")
        # Must start over
        mgr.register_knock("10.0.0.1", 7000)
        mgr.register_knock("10.0.0.1", 8000)
        callback.assert_called_once_with("10.0.0.1")


class TestCleanupExpired(unittest.TestCase):
    """Tests for the cleanup_expired helper."""

    def test_removes_old_entries(self) -> None:
        seq = KnockSequence(ports=[7000, 8000, 9000])
        mgr = SequenceManager(sequence=seq, state_expiry=0.01)
        mgr.register_knock("10.0.0.1", 7000)
        time.sleep(0.05)
        mgr.cleanup_expired()
        # A fresh 7000 knock should work (state was cleaned)
        callback = MagicMock()
        mgr._on_complete = callback
        mgr.register_knock("10.0.0.1", 7000)
        mgr.register_knock("10.0.0.1", 8000)
        mgr.register_knock("10.0.0.1", 9000)
        callback.assert_called_once()


# ================================================================== #
#  KnockClient
# ================================================================== #


class TestKnockClientInit(unittest.TestCase):
    """Tests for KnockClient construction."""

    def test_default_values(self) -> None:
        client = KnockClient()
        self.assertEqual(client.sequence, [7000, 8000, 9000])
        self.assertEqual(client.delay, 0.5)

    def test_custom_values(self) -> None:
        client = KnockClient(sequence=[1000, 2000], delay=0.1)
        self.assertEqual(client.sequence, [1000, 2000])
        self.assertEqual(client.delay, 0.1)

    def test_negative_delay_raises(self) -> None:
        with self.assertRaises(ValueError):
            KnockClient(delay=-1)


class TestKnock(unittest.TestCase):
    """Tests for the knock() method."""

    @patch("core.knocking.knock_client.socket.socket")
    def test_successful_knock_sequence(self, mock_cls: MagicMock) -> None:
        mock_sock = MagicMock()
        mock_cls.return_value.__enter__ = lambda s: mock_sock
        mock_cls.return_value.__exit__ = MagicMock(return_value=False)
        mock_sock.connect_ex.return_value = 0

        client = KnockClient(sequence=[7000, 8000], delay=0)
        result = client.knock("127.0.0.1")

        self.assertEqual(result.status, KnockStatus.SUCCESS)
        self.assertEqual(result.target, "127.0.0.1")
        self.assertGreater(result.duration, 0)

    @patch("core.knocking.knock_client.socket.socket")
    def test_progress_callback_invoked(self, mock_cls: MagicMock) -> None:
        mock_sock = MagicMock()
        mock_cls.return_value.__enter__ = lambda s: mock_sock
        mock_cls.return_value.__exit__ = MagicMock(return_value=False)
        mock_sock.connect_ex.return_value = 0

        calls: list[tuple[int, int, int]] = []

        def on_progress(step: int, total: int, port: int) -> None:
            calls.append((step, total, port))

        client = KnockClient(sequence=[7000, 8000, 9000], delay=0)
        client.knock("127.0.0.1", on_progress=on_progress)

        self.assertEqual(len(calls), 3)
        self.assertEqual(calls[0], (1, 3, 7000))
        self.assertEqual(calls[2], (3, 3, 9000))

    @patch("core.knocking.knock_client.socket.socket")
    def test_os_error_returns_failed(self, mock_cls: MagicMock) -> None:
        mock_cls.return_value.__enter__ = MagicMock(
            side_effect=OSError("Network unreachable")
        )
        mock_cls.return_value.__exit__ = MagicMock(return_value=False)

        client = KnockClient(sequence=[7000], delay=0)
        result = client.knock("127.0.0.1")

        self.assertEqual(result.status, KnockStatus.FAILED)
        self.assertIn("port 7000", result.message)


# ================================================================== #
#  Firewall backends
# ================================================================== #


class TestGetFirewallBackend(unittest.TestCase):
    """Tests for platform detection factory."""

    @patch("core.knocking.firewall.sys.platform", "linux")
    def test_returns_iptables_on_linux(self) -> None:
        backend = get_firewall_backend()
        self.assertIsInstance(backend, IptablesBackend)

    @patch("core.knocking.firewall.sys.platform", "win32")
    def test_returns_netsh_on_windows(self) -> None:
        backend = get_firewall_backend()
        self.assertIsInstance(backend, NetshBackend)

    @patch("core.knocking.firewall.sys.platform", "darwin")
    def test_raises_on_unsupported(self) -> None:
        with self.assertRaises(RuntimeError):
            get_firewall_backend()


class TestIptablesBackend(unittest.TestCase):
    """Tests for the iptables firewall backend."""

    @patch("core.knocking.firewall.subprocess.run")
    def test_open_port_command(self, mock_run: MagicMock) -> None:
        mock_run.return_value = MagicMock(returncode=0)
        backend = IptablesBackend()
        result = backend.open_port(22, "10.0.0.1")

        self.assertTrue(result)
        mock_run.assert_called_once()
        args = mock_run.call_args[0][0]
        self.assertIn("iptables", args)
        self.assertIn("-I", args)
        self.assertIn("10.0.0.1", args)
        self.assertIn("22", args)

    @patch("core.knocking.firewall.subprocess.run")
    def test_close_port_command(self, mock_run: MagicMock) -> None:
        mock_run.return_value = MagicMock(returncode=0)
        backend = IptablesBackend()
        result = backend.close_port(22, "10.0.0.1")

        self.assertTrue(result)
        args = mock_run.call_args[0][0]
        self.assertIn("-D", args)

    @patch("core.knocking.firewall.subprocess.run")
    def test_failure_returns_false(self, mock_run: MagicMock) -> None:
        mock_run.return_value = MagicMock(returncode=1, stderr="error")
        backend = IptablesBackend()
        result = backend.open_port(22, "10.0.0.1")
        self.assertFalse(result)


class TestNetshBackend(unittest.TestCase):
    """Tests for the netsh firewall backend."""

    @patch("core.knocking.firewall.subprocess.run")
    def test_open_port_command(self, mock_run: MagicMock) -> None:
        mock_run.return_value = MagicMock(returncode=0)
        backend = NetshBackend()
        result = backend.open_port(22, "10.0.0.1")

        self.assertTrue(result)
        args = mock_run.call_args[0][0]
        self.assertIn("netsh", args)
        self.assertIn("add", args)

    @patch("core.knocking.firewall.subprocess.run")
    def test_close_port_command(self, mock_run: MagicMock) -> None:
        mock_run.return_value = MagicMock(returncode=0)
        backend = NetshBackend()
        result = backend.close_port(22, "10.0.0.1")

        self.assertTrue(result)
        args = mock_run.call_args[0][0]
        self.assertIn("delete", args)

    @patch("core.knocking.firewall.subprocess.run")
    def test_rule_name_contains_ip_and_port(self, mock_run: MagicMock) -> None:
        mock_run.return_value = MagicMock(returncode=0)
        backend = NetshBackend()
        backend.open_port(443, "192.168.1.5")

        args = mock_run.call_args[0][0]
        name_arg = [a for a in args if a.startswith("name=")][0]
        self.assertIn("192.168.1.5", name_arg)
        self.assertIn("443", name_arg)


class TestMikroTikBackend(unittest.TestCase):
    """Tests for the MikroTik SSH firewall backend."""

    def setUp(self) -> None:
        self.backend = MikroTikBackend(
            router_ip="192.168.1.1",
            username="admin",
            ssh_port=22,
        )

    @patch("core.knocking.firewall.subprocess.run")
    def test_open_port_sends_ssh_command(self, mock_run: MagicMock) -> None:
        mock_run.return_value = MagicMock(returncode=0)
        result = self.backend.open_port(8291, "10.0.0.5")

        self.assertTrue(result)
        mock_run.assert_called_once()
        args = mock_run.call_args[0][0]
        self.assertIn("ssh", args)
        self.assertIn("admin@192.168.1.1", args)
        # The RouterOS command should be the last argument
        ros_cmd = args[-1]
        self.assertIn("/ip firewall filter add", ros_cmd)
        self.assertIn("dst-port=8291", ros_cmd)
        self.assertIn("src-address=10.0.0.5", ros_cmd)
        self.assertIn("action=accept", ros_cmd)

    @patch("core.knocking.firewall.subprocess.run")
    def test_close_port_sends_ssh_command(self, mock_run: MagicMock) -> None:
        mock_run.return_value = MagicMock(returncode=0)
        result = self.backend.close_port(8291, "10.0.0.5")

        self.assertTrue(result)
        args = mock_run.call_args[0][0]
        ros_cmd = args[-1]
        self.assertIn("/ip firewall filter remove", ros_cmd)
        self.assertIn("PortGuard_knock_10.0.0.5_8291", ros_cmd)

    @patch("core.knocking.firewall.subprocess.run")
    def test_failure_returns_false(self, mock_run: MagicMock) -> None:
        mock_run.return_value = MagicMock(returncode=1, stderr="SSH error")
        result = self.backend.open_port(22, "10.0.0.1")
        self.assertFalse(result)

    @patch("core.knocking.firewall.subprocess.run")
    def test_ssh_timeout_returns_false(self, mock_run: MagicMock) -> None:
        mock_run.side_effect = subprocess.TimeoutExpired(cmd="ssh", timeout=15)
        result = self.backend.open_port(22, "10.0.0.1")
        self.assertFalse(result)

    def test_comment_contains_ip_and_port(self) -> None:
        comment = MikroTikBackend._comment(8291, "192.168.2.5")
        self.assertIn("192.168.2.5", comment)
        self.assertIn("8291", comment)

    @patch("core.knocking.firewall.subprocess.run")
    def test_custom_ssh_port(self, mock_run: MagicMock) -> None:
        mock_run.return_value = MagicMock(returncode=0)
        backend = MikroTikBackend("192.168.1.1", ssh_port=2222)
        backend.open_port(80, "10.0.0.1")

        args = mock_run.call_args[0][0]
        # Check -p 2222 is in the SSH args
        port_idx = args.index("-p")
        self.assertEqual(args[port_idx + 1], "2222")


if __name__ == "__main__":
    unittest.main()

"""Unit tests for the Knock Client (core.knocking.knock_client).

Covers: construction and validation, socket interaction, the progress
callback and the result types.
"""

import unittest
from unittest.mock import MagicMock, patch

from core.knocking.knock_client import KnockClient
from core.knocking.models import KnockStatus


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
        self.assertNotIn("7000", result.message)


if __name__ == "__main__":
    unittest.main()

"""Port Knocking Client implementation.

Sends a sequence of TCP connection attempts to trigger port knocking
rules on a remote server.  Each knock is a short-lived ``connect()``
to a specified port, with a configurable delay between knocks.
"""

import logging
import socket
import time
from typing import Callable

from config.settings import DEFAULT_KNOCK_DELAY, DEFAULT_KNOCK_SEQUENCE
from core.knocking.models import KnockResult, KnockStatus
from utils.timer import ScanTimer

logger = logging.getLogger(__name__)

# Callback signature: (step, total, port)
KnockProgressCallback = Callable[[int, int, int], None]


class KnockClient:
    """Sends a port knock sequence to a target host.

    Attributes:
        sequence: Ordered list of port numbers to knock.
        delay: Seconds to wait between each knock.
        connect_timeout: Per-knock TCP connect timeout.
    """

    def __init__(
        self,
        sequence: list[int] | None = None,
        delay: float = DEFAULT_KNOCK_DELAY,
        connect_timeout: float = 1.0,
        source_ip: str | None = None,
    ) -> None:
        if delay < 0:
            raise ValueError(f"Delay must be non-negative, got {delay}")

        self.sequence = sequence or list(DEFAULT_KNOCK_SEQUENCE)
        self.delay = delay
        self.connect_timeout = connect_timeout
        self.source_ip = source_ip

        logger.info(
            "KnockClient initialised: sequence=%s, delay=%.2fs",
            self.sequence, self.delay,
        )

    def knock(
        self,
        host: str,
        on_progress: KnockProgressCallback | None = None,
    ) -> KnockResult:
        """Send the knock sequence to *host*.

        For each port in the sequence:
            1. Attempt a TCP ``connect()`` (the SYN is the knock).
            2. Close the socket immediately.
            3. Wait ``self.delay`` seconds before the next knock.

        Connection refusal or timeout on each knock port is expected
        and does **not** count as a failure — the server still sees the
        incoming SYN packet.

        Args:
            host: Target hostname or IP address.
            on_progress: Optional callback invoked after each knock.

        Returns:
            A ``KnockResult`` indicating success or failure.
        """
        total = len(self.sequence)

        with ScanTimer() as timer:
            for step, port in enumerate(self.sequence, start=1):
                try:
                    self._send_knock(host, port)
                    logger.info(
                        "Knock %d/%d: port %d sent to %s",
                        step, total, port, host,
                    )
                except OSError as exc:
                    logger.error(
                        "Knock %d/%d failed on port %d: %s",
                        step, total, port, exc,
                    )
                    return KnockResult(
                        target=host,
                        sequence=self.sequence,
                        status=KnockStatus.FAILED,
                        duration=timer.elapsed,
                        message=f"Failed at step {step}/{total}: {exc}",
                    )

                if on_progress:
                    on_progress(step, total, port)

                # Delay between knocks (skip after last knock)
                if step < total:
                    time.sleep(self.delay)

        return KnockResult(
            target=host,
            sequence=self.sequence,
            status=KnockStatus.SUCCESS,
            duration=timer.elapsed,
            message="Knock sequence sent successfully",
        )

    def _send_knock(self, host: str, port: int) -> None:
        """Send a single TCP knock to *host*:*port*.

        A ``ConnectionRefusedError`` or ``socket.timeout`` is treated as
        a successful knock — the server-side listener still receives the
        SYN.  Only unexpected ``OSError`` propagates up.
        """
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.connect_timeout)
                if self.source_ip:
                    sock.bind((self.source_ip, 0))
                print(f"    [debug] mengirim knock ke {host}:{port} dari {sock.getsockname()}")
                sock.connect((host, port))
                print(f"    [debug] connect() KEMBALI tanpa error (port {port} ternyata terbuka?)")
        except (socket.timeout, TimeoutError, ConnectionRefusedError) as exc:
            print(f"    [debug] connect() ke port {port} berhenti dengan {type(exc).__name__}: {exc}")
            # Expected — the knock was still seen by the server.
            pass

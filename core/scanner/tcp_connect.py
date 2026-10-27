"""TCP Connect Scan implementation.

Algorithm Overview
------------------
The TCP Connect Scan uses the operating system's ``connect()`` system call
to attempt a full TCP three-way handshake with each target port:

    1. Client  →  SYN        →  Target
    2. Target  →  SYN-ACK    →  Client   (port is OPEN)
       Target  →  RST        →  Client   (port is CLOSED)
       …no response…                     (port is FILTERED)
    3. Client  →  ACK        →  Target   (handshake complete)

Because the scan relies on ``connect()`` rather than raw sockets, it works
without elevated privileges and is cross-platform (Windows & Linux).

Threading Model
---------------
Ports are scanned concurrently using ``concurrent.futures.ThreadPoolExecutor``.
The number of worker threads is capped by ``max_threads`` and never exceeds
the actual number of ports to scan.

An optional *progress callback* allows the CLI layer to display real-time
progress without coupling the scanner to any specific output method.
"""

import functools
import logging
import socket
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable

from config.settings import (
    DEFAULT_FAST_REFUSAL,
    DEFAULT_RETRIES,
    DEFAULT_THREADS,
    DEFAULT_TIMEOUT,
    FAST_REFUSAL_SYN_RETRIES,
    RETRY_MAX_THREADS,
    WELL_KNOWN_PORTS,
)
from core.scanner.banner import detect_service
from core.scanner.models import PortResult, PortStatus, ScanResult, ScanTarget
from utils.timer import ScanTimer

logger = logging.getLogger(__name__)

# Minimum wait (seconds) on Windows before a silent port counts as FILTERED.
# Must exceed the ~2.05s Windows takes to surface a connection refusal.
WINDOWS_REFUSAL_WAIT: float = 2.5

# WSAIoctl code SIO_TCP_INITIAL_RTO and the "RTT not specified" marker.
_SIO_TCP_INITIAL_RTO = 0x98000011
_RTT_UNSPECIFIED = 0xFFFF


@functools.lru_cache(maxsize=1)
def _winsock():
    """Load ws2_32 once and return ``(WSAIoctl, params struct type)``."""
    import ctypes

    class RtoParams(ctypes.Structure):
        _fields_ = [
            ("Rtt", ctypes.c_ushort),
            ("MaxSynRetransmissions", ctypes.c_ubyte),
        ]

    ws2 = ctypes.WinDLL("ws2_32", use_last_error=True)
    ws2.WSAIoctl.argtypes = [
        ctypes.c_size_t, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong,
        ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong),
        ctypes.c_void_p, ctypes.c_void_p,
    ]
    return ws2.WSAIoctl, RtoParams


def _limit_syn_retransmissions(
    sock: socket.socket, retransmissions: int = FAST_REFUSAL_SYN_RETRIES
) -> bool:
    """Limit how often Windows re-sends the SYN on *sock* (before connect).

    Returns True if the option was applied. It is a no-op that returns False
    on other platforms or if anything goes wrong, so a scan always falls back
    to the normal (slower) behaviour instead of failing.
    """
    if sys.platform != "win32":
        return False
    try:
        import ctypes

        wsa_ioctl, params_type = _winsock()
        params = params_type(_RTT_UNSPECIFIED, retransmissions)
        returned = ctypes.c_ulong(0)
        rc = wsa_ioctl(
            sock.fileno(), _SIO_TCP_INITIAL_RTO, ctypes.byref(params),
            ctypes.sizeof(params), None, 0, ctypes.byref(returned), None, None,
        )
        return rc == 0
    except Exception:  # ctypes / Winsock errors, odd socket objects
        return False


# Type alias for the optional progress callback.
# Signature: callback(completed_count, total_count, latest_result)
ProgressCallback = Callable[[int, int, PortResult], None]


class TCPConnectScanner:
    """Performs a TCP Connect Scan on a target host.

    This scanner creates one TCP socket per port, attempts a full
    three-way handshake, and classifies the port based on the outcome:

    - **OPEN** — ``connect()`` succeeds (return code 0).
    - **CLOSED** — ``connect()`` is actively refused by the target.
    - **FILTERED** — No response within the timeout period.

    Attributes:
        timeout: Per-port connection timeout in seconds.
        max_threads: Upper limit on concurrent scanning threads.
    """

    def __init__(
        self,
        timeout: float = DEFAULT_TIMEOUT,
        max_threads: int = DEFAULT_THREADS,
        retries: int = DEFAULT_RETRIES,
        fast_refusal: bool = DEFAULT_FAST_REFUSAL,
        source_ip: str | None = None,
    ) -> None:
        if timeout <= 0:
            raise ValueError(f"Timeout must be positive, got {timeout}")
        if max_threads < 1:
            raise ValueError(f"max_threads must be >= 1, got {max_threads}")
        if retries < 0:
            raise ValueError(f"retries must be >= 0, got {retries}")

        self.timeout = timeout
        self.max_threads = max_threads
        self.retries = retries
        self.fast_refusal = fast_refusal
        self.source_ip = source_ip
        # Windows retransmits SYN twice after an RST, so a closed port is only
        # reported as refused after ~2.05s. A shorter wait would misreport
        # every closed port as FILTERED.
        self.wait_timeout = (
            max(timeout, WINDOWS_REFUSAL_WAIT) if sys.platform == "win32" else timeout
        )
        logger.info(
            "Scanner initialised: timeout=%.2fs (effective wait %.2fs), max_threads=%d",
            self.timeout,
            self.wait_timeout,
            self.max_threads,
        )

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def scan(
        self,
        target: ScanTarget,
        on_progress: ProgressCallback | None = None,
    ) -> ScanResult:
        """Execute a TCP Connect Scan against every port in *target*.

        The method distributes port probes across a thread pool, collects
        results as they complete, and returns an aggregated ``ScanResult``.

        Args:
            target: ``ScanTarget`` containing the host and port list.
            on_progress: Optional callback invoked after each port finishes.
                         Signature: ``(completed, total, port_result) -> None``

        Returns:
            ``ScanResult`` with per-port outcomes sorted by port number
            and the total scan duration.
        """
        result = ScanResult(target=target)
        total = len(target.ports)

        logger.info(
            "Starting scan on %s (%d ports, %d threads)",
            target, total, self.max_threads,
        )

        with ScanTimer() as timer:
            workers = min(self.max_threads, total)
            completed = 0

            with ThreadPoolExecutor(max_workers=workers) as executor:
                # Submit one future per port
                futures = {
                    executor.submit(
                        self._scan_port, target.resolved_ip, port
                    ): port
                    for port in target.ports
                }

                # Collect results in completion order
                for future in as_completed(futures):
                    port_result = future.result()
                    result.port_results.append(port_result)
                    completed += 1

                    if port_result.status == PortStatus.OPEN:
                        logger.info(
                            "Port %d/tcp OPEN (%s)",
                            port_result.port,
                            port_result.service or "unknown",
                        )

                    if on_progress is not None:
                        on_progress(completed, total, port_result)

            self._retry_filtered(target.resolved_ip, result)
            self._detect_services(target.resolved_ip, result)

        result.scan_duration = timer.elapsed
        result.port_results.sort(key=lambda r: r.port)

        logger.info(
            "Scan complete: %d open, %d closed, %d filtered (%.2fs)",
            len(result.open_ports),
            len(result.closed_ports),
            len(result.filtered_ports),
            result.scan_duration,
        )
        return result

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _detect_services(self, ip: str, result: ScanResult) -> None:
        """Identify the service on each OPEN port from its banner (like nmap -sV).

        Falls back to the well-known port table when no banner is recognised.
        """
        open_results = [r for r in result.port_results if r.status == PortStatus.OPEN]
        if not open_results:
            return
        with ThreadPoolExecutor(max_workers=min(20, len(open_results))) as executor:
            found = list(executor.map(
                lambda r: detect_service(ip, r.port, r.service), open_results
            ))
        for r, (name, _detail, _source) in zip(open_results, found):
            r.service = name

    def _retry_filtered(self, ip: str, result: ScanResult) -> None:
        """Re-probe FILTERED ports up to ``self.retries`` times.

        With many concurrent connects some SYNs are lost, so a closed port
        can come back as FILTERED. Retrying at a lower concurrency corrects
        those; ports that stay silent really are dropped by a firewall.
        """
        for _ in range(self.retries):
            pending = [
                r.port for r in result.port_results
                if r.status == PortStatus.FILTERED
            ]
            if not pending:
                return
            workers = min(self.max_threads, RETRY_MAX_THREADS, len(pending))
            with ThreadPoolExecutor(max_workers=workers) as executor:
                redone = {
                    r.port: r for r in executor.map(
                        lambda p: self._scan_port(ip, p), pending
                    )
                }
            result.port_results = [
                redone.get(r.port, r) for r in result.port_results
            ]

    def _scan_port(self, ip: str, port: int) -> PortResult:
        """Probe a single port via TCP connect().

        Creates a new ``AF_INET / SOCK_STREAM`` socket, sets the
        configured timeout, and calls ``connect_ex()``.

        Args:
            ip: Resolved IPv4 address of the target.
            port: Port number to probe (1-65535).

        Returns:
            ``PortResult`` with the detected status and reason.

        Algorithm detail per port:
            1. Create TCP socket (AF_INET, SOCK_STREAM)
            2. Set socket timeout to self.timeout
            3. Call connect_ex((ip, port))
            4. Evaluate return code:
               - 0           → OPEN  (handshake succeeded)
               - non-zero    → CLOSED (connection refused)
            5. Handle exceptions:
               - socket.timeout → FILTERED
               - OSError        → CLOSED (network unreachable, etc.)
            6. Close socket automatically (context manager)
        """
        service = WELL_KNOWN_PORTS.get(port, "")

        logger.debug("Probing %s:%d", ip, port)

        # WSAEWOULDBLOCK (10035) on Windows means the socket is still connecting.
        # We must use select() to wait for the result instead of trusting connect_ex().
        _WSAEWOULDBLOCK = 10035
        _WSAECONNREFUSED = 10061
        _LINUX_ECONNREFUSED = 111  # errno.ECONNREFUSED on Linux (differs on Windows)

        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                if self.source_ip:
                    sock.bind((self.source_ip, 0))
                sock.setblocking(False)
                if self.fast_refusal:
                    _limit_syn_retransmissions(sock)
                err = sock.connect_ex((ip, port))

                if err == 0:
                    # Immediate connect (rare on Windows)
                    return PortResult(
                        port=port,
                        status=PortStatus.OPEN,
                        service=service,
                        reason="syn-ack received, handshake complete",
                    )

                if err in (_WSAECONNREFUSED, _LINUX_ECONNREFUSED):
                    return PortResult(
                        port=port,
                        status=PortStatus.CLOSED,
                        service=service,
                        reason="connection refused",
                    )

                # err == WSAEWOULDBLOCK (or EINPROGRESS on Linux) — use select to wait
                import select
                ready = select.select([], [sock], [sock], self.wait_timeout)
                writable = ready[1]
                exceptional = ready[2]

                if not writable and not exceptional:
                    # Timeout — no response from firewall (drop rule)
                    return PortResult(
                        port=port,
                        status=PortStatus.FILTERED,
                        service=service,
                        reason=f"no response within {self.wait_timeout}s",
                    )

                # Check actual connect error
                so_error = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                if so_error == 0:
                    return PortResult(
                        port=port,
                        status=PortStatus.OPEN,
                        service=service,
                        reason="syn-ack received, handshake complete",
                    )
                else:
                    return PortResult(
                        port=port,
                        status=PortStatus.CLOSED,
                        service=service,
                        reason=f"connection refused (errno {so_error})",
                    )

        except socket.timeout:
            return PortResult(
                port=port,
                status=PortStatus.FILTERED,
                service=service,
                reason=f"no response within {self.timeout}s",
            )

        except OSError as exc:
            return PortResult(
                port=port,
                status=PortStatus.CLOSED,
                service=service,
                reason=str(exc),
            )

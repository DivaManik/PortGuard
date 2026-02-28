"""Data models for port scanning operations.

Defines the core data structures used throughout the scanning engine:
- PortStatus: Enum representing possible port states after a TCP probe.
- ScanTarget: Identifies the host and ports to be scanned.
- PortResult: Outcome of probing a single port.
- ScanResult: Aggregated results of a complete scan operation.
"""

from dataclasses import dataclass, field
from enum import Enum


class PortStatus(Enum):
    """Possible states of a scanned port.

    OPEN     – The TCP handshake completed successfully; the port is
               accepting connections.
    CLOSED   – The target actively refused the connection (RST received).
    FILTERED – No response was received within the timeout period,
               indicating the port may be behind a firewall.
    """
    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"


@dataclass
class ScanTarget:
    """Represents a host target for scanning.

    Attributes:
        host: The original hostname or IP provided by the user.
        ports: Sorted list of port numbers to scan.
        resolved_ip: The IPv4 address obtained via DNS resolution.
    """
    host: str
    ports: list[int]
    resolved_ip: str = ""

    def __str__(self) -> str:
        if self.resolved_ip and self.resolved_ip != self.host:
            return f"{self.host} ({self.resolved_ip})"
        return self.host


@dataclass
class PortResult:
    """Result of scanning a single port.

    Attributes:
        port: The port number that was probed.
        status: Whether the port is OPEN, CLOSED, or FILTERED.
        service: Well-known service name (e.g. "HTTP"), empty if unknown.
        reason: Human-readable explanation of why this status was assigned.
    """
    port: int
    status: PortStatus
    service: str = ""
    reason: str = ""


@dataclass
class ScanResult:
    """Aggregated result of a complete scan operation.

    Attributes:
        target: The ScanTarget that was scanned.
        port_results: List of individual PortResult objects.
        scan_duration: Total wall-clock time of the scan in seconds.
    """
    target: ScanTarget
    port_results: list[PortResult] = field(default_factory=list)
    scan_duration: float = 0.0

    @property
    def open_ports(self) -> list[PortResult]:
        """Return only ports with OPEN status."""
        return [r for r in self.port_results if r.status == PortStatus.OPEN]

    @property
    def closed_ports(self) -> list[PortResult]:
        """Return only ports with CLOSED status."""
        return [r for r in self.port_results if r.status == PortStatus.CLOSED]

    @property
    def filtered_ports(self) -> list[PortResult]:
        """Return only ports with FILTERED status."""
        return [r for r in self.port_results if r.status == PortStatus.FILTERED]

    @property
    def total_scanned(self) -> int:
        """Return total number of ports that were scanned."""
        return len(self.port_results)

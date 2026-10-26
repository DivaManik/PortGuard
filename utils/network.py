"""Network helper functions for host resolution and validation."""

import ipaddress
import socket


def resolve_host(host: str) -> str:
    """Resolve a hostname to its IP address.

    Args:
        host: Hostname or IP address string.

    Returns:
        Resolved IP address as string.

    Raises:
        ValueError: If the host cannot be resolved.
    """
    try:
        return socket.gethostbyname(host)
    except socket.gaierror as e:
        raise ValueError(f"Cannot resolve host '{host}': {e}") from e


def local_ip_for(host: str) -> str | None:
    """Return this machine's IPv4 address on the route to *host* (None if unknown).

    Nothing is sent: connecting a UDP socket only makes the OS pick the route.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect((host, 9))
            return sock.getsockname()[0]
    except OSError:
        return None


def validate_ip(ip_string: str) -> bool:
    """Check whether a string is a valid IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(ip_string)
        return True
    except ValueError:
        return False


def parse_ports(port_string: str) -> list[int]:
    """Parse a port specification string into a sorted list of unique ports.

    Supported formats:
        - Single port: "80"
        - Comma-separated: "80,443,8080"
        - Range: "1-1024"
        - Mixed: "22,80,100-200,443"

    Args:
        port_string: Port specification string.

    Returns:
        Sorted list of unique port numbers.

    Raises:
        ValueError: If any port value is invalid.
    """
    ports: set[int] = set()

    for segment in port_string.split(","):
        segment = segment.strip()
        if not segment:
            continue

        if "-" in segment:
            parts = segment.split("-", maxsplit=1)
            start, end = int(parts[0].strip()), int(parts[1].strip())
            _validate_port(start)
            _validate_port(end)
            if start > end:
                raise ValueError(
                    f"Invalid port range: {start}-{end} "
                    f"(start must be <= end)"
                )
            ports.update(range(start, end + 1))
        else:
            port = int(segment)
            _validate_port(port)
            ports.add(port)

    if not ports:
        raise ValueError("No valid ports specified")

    return sorted(ports)


def _validate_port(port: int) -> None:
    """Ensure a port number is within the valid range 1-65535."""
    if not 1 <= port <= 65535:
        raise ValueError(
            f"Port {port} out of range (valid: 1-65535)"
        )

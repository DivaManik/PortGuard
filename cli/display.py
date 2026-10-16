"""Output formatting and display utilities for the CLI.

All terminal output is funnelled through this module so that the core
scanning and knocking logic remains completely decoupled from
presentation concerns.
"""

import sys
from datetime import datetime

from config.settings import APP_NAME, APP_VERSION
from core.scanner.models import ScanResult


# ------------------------------------------------------------------ #
#  Banner & header
# ------------------------------------------------------------------ #

def print_banner() -> None:
    """Print the application banner at startup."""
    banner = (
        f"\n{'=' * 55}\n"
        f"  {APP_NAME} v{APP_VERSION}\n"
        f"  TCP Connect Scan & Port Knocking Tool\n"
        f"{'=' * 55}\n"
    )
    sys.stdout.write(banner)


# ------------------------------------------------------------------ #
#  Scan lifecycle messages
# ------------------------------------------------------------------ #

def print_scan_config(
    target: str,
    port_count: int,
    timeout: float,
    threads: int,
) -> None:
    """Print the scan configuration before execution starts."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    sys.stdout.write(
        f"\n[*] Scan started at : {now}\n"
        f"[*] Target host     : {target}\n"
        f"[*] Ports to scan   : {port_count}\n"
        f"[*] Timeout         : {timeout}s per port\n"
        f"[*] Threads         : {threads}\n"
        f"\n"
    )


def print_progress(completed: int, total: int) -> None:
    """Print an in-place progress line (overwrites the current line).

    Args:
        completed: Number of ports scanned so far.
        total: Total number of ports to scan.
    """
    percent = (completed / total) * 100 if total else 0
    bar_length = 30
    filled = int(bar_length * completed // total) if total else 0
    bar = "#" * filled + "-" * (bar_length - filled)

    sys.stdout.write(
        f"\r[*] Progress: [{bar}] {completed}/{total} ({percent:.1f}%)"
    )
    sys.stdout.flush()

    # Newline after the final update so subsequent output is clean
    if completed >= total:
        sys.stdout.write("\n")


# ------------------------------------------------------------------ #
#  Scan results
# ------------------------------------------------------------------ #

def print_scan_results(result: ScanResult, show_closed: bool = False) -> None:
    """Print the final scan results as a formatted table and summary.

    Closed ports are listed only when *show_closed* is True, since they can
    number in the thousands and are rarely relevant on their own.
    """
    open_ports = result.open_ports
    filtered_ports = result.filtered_ports
    closed_listed = result.closed_ports if show_closed else []

    sys.stdout.write(f"\n{'=' * 55}\n")
    sys.stdout.write(f"  SCAN RESULTS — {result.target}\n")
    sys.stdout.write(f"{'=' * 55}\n\n")

    if not open_ports and not filtered_ports and not closed_listed:
        sys.stdout.write(
            f"  [!] No open or filtered ports found on {result.target}\n"
        )
    else:
        # Table header
        header = f"  {'PORT':<10} {'STATE':<12} {'SERVICE':<20} {'REASON'}"
        sys.stdout.write(f"{header}\n")
        sys.stdout.write(f"  {'-' * 52}\n")

        # Open ports first, then filtered, then (optionally) closed
        for pr in open_ports + filtered_ports + closed_listed:
            state = pr.status.value.upper()
            service = pr.service if pr.service else "unknown"
            sys.stdout.write(
                f"  {pr.port:<10} {state:<12} {service:<20} {pr.reason}\n"
            )

    # Summary block
    sys.stdout.write(f"\n{'-' * 55}\n")
    sys.stdout.write(f"  SUMMARY\n")
    sys.stdout.write(f"{'-' * 55}\n")
    sys.stdout.write(f"  Total scanned  : {result.total_scanned}\n")
    sys.stdout.write(f"  Open           : {len(open_ports)}\n")
    sys.stdout.write(f"  Closed         : {len(result.closed_ports)}\n")
    sys.stdout.write(f"  Filtered       : {len(filtered_ports)}\n")
    sys.stdout.write(f"  Scan duration  : {result.scan_duration:.2f}s\n")
    sys.stdout.write(f"{'-' * 55}\n\n")


# ------------------------------------------------------------------ #
#  Router setup display
# ------------------------------------------------------------------ #

def print_router_rules(rules: list[dict]) -> None:
    """Print PortGuard firewall rules as a short table."""
    if not rules:
        sys.stdout.write("  (tidak ada aturan PortGuard di router)\n")
        return
    sys.stdout.write(
        f"  {'ATURAN':<22}{'AKSI':<26}{'PORT':<8}SYARAT / DAFTAR\n"
    )
    for r in rules:
        source = r.get("src-address-list", "")
        target = r.get("address-list", "")
        detail = f"dari {source}" if source else ""
        if target:
            detail = (detail + " " if detail else "") + f"-> {target}"
        sys.stdout.write(
            f"  {r.get('comment', ''):<22}{r.get('action', ''):<26}"
            f"{r.get('dst-port', ''):<8}{detail}\n"
        )


# ------------------------------------------------------------------ #
#  Knock Server display
# ------------------------------------------------------------------ #

def print_knock_server_config(
    host: str,
    sequence: list[int],
    open_port: int,
    timeout: float,
) -> None:
    """Print the knock server configuration at startup."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    seq_str = " -> ".join(str(p) for p in sequence)
    sys.stdout.write(
        f"\n[*] Server started at : {now}\n"
        f"[*] Listening on      : {host}\n"
        f"[*] Knock sequence    : {seq_str}\n"
        f"[*] Protected port    : {open_port}\n"
        f"[*] Auto-close after  : {timeout}s\n"
        f"\n[*] Waiting for knock sequences...\n\n"
    )


def print_knock_event(event: str, client_ip: str, message: str) -> None:
    """Print a real-time knock server event with timestamp."""
    now = datetime.now().strftime("%H:%M:%S")
    sys.stdout.write(f"  [{now}] {client_ip or 'server'} — {message}\n")
    sys.stdout.flush()


# ------------------------------------------------------------------ #
#  Knock Client display
# ------------------------------------------------------------------ #

def print_knock_config(
    target: str,
    sequence: list[int],
    delay: float,
) -> None:
    """Print the knock client configuration before sending."""
    seq_str = " -> ".join(str(p) for p in sequence)
    sys.stdout.write(
        f"\n[*] Target            : {target}\n"
        f"[*] Knock sequence    : {seq_str}\n"
        f"[*] Delay between     : {delay}s\n\n"
    )


def print_knock_progress(step: int, total: int, port: int) -> None:
    """Print progress of knock sequence sending."""
    sys.stdout.write(
        f"  [*] Knock {step}/{total}: port {port} ... sent\n"
    )
    sys.stdout.flush()


def print_knock_result(result: "KnockResult") -> None:  # noqa: F821
    """Print the final knock result summary."""
    from core.knocking.models import KnockStatus

    sys.stdout.write(f"\n{'=' * 55}\n")
    if result.status == KnockStatus.SUCCESS:
        sys.stdout.write(f"  [OK] {result.message}\n")
    else:
        sys.stdout.write(f"  [FAIL] {result.message}\n")
    sys.stdout.write(
        f"  Duration: {result.duration:.2f}s\n"
        f"{'=' * 55}\n\n"
    )


# ------------------------------------------------------------------ #
#  Errors
# ------------------------------------------------------------------ #

def print_error(message: str) -> None:
    """Print an error message to stderr."""
    sys.stderr.write(f"[ERROR] {message}\n")

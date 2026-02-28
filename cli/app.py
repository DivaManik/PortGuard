"""CLI application controller — orchestrates scan and knock workflows.

Responsibilities:
    1. Parse and validate command-line arguments.
    2. Dispatch to the correct subcommand handler.
    3. Display real-time progress via callbacks.
    4. Print the final results.
"""

import sys

from cli.arguments import build_parser
from cli.display import (
    print_banner,
    print_error,
    print_knock_config,
    print_knock_event,
    print_knock_progress,
    print_knock_result,
    print_knock_server_config,
    print_progress,
    print_scan_config,
    print_scan_results,
)
from config.settings import MAX_THREADS


def run() -> None:
    """Entry point: parse arguments, dispatch to the correct subcommand."""
    parser = build_parser()
    args = parser.parse_args()

    print_banner()

    if args.command is None:
        parser.print_help()
        sys.exit(0)

    if args.command == "scan":
        _run_scan(args)
    elif args.command == "knock-server":
        _run_knock_server(args)
    elif args.command == "knock-client":
        _run_knock_client(args)


# ------------------------------------------------------------------ #
#  Subcommand: scan
# ------------------------------------------------------------------ #

def _run_scan(args: object) -> None:
    """Execute the TCP Connect Scan workflow."""
    from core.scanner.models import PortResult, ScanTarget
    from core.scanner.tcp_connect import TCPConnectScanner
    from utils.network import parse_ports, resolve_host

    # ---- Validate arguments ----
    if args.timeout <= 0:
        print_error("Timeout must be a positive number")
        sys.exit(1)

    if not 1 <= args.threads <= MAX_THREADS:
        print_error(f"Threads must be between 1 and {MAX_THREADS}")
        sys.exit(1)

    # ---- Parse port specification ----
    try:
        ports = parse_ports(args.ports)
    except ValueError as exc:
        print_error(str(exc))
        sys.exit(1)

    # ---- Resolve target host ----
    try:
        resolved_ip = resolve_host(args.target)
    except ValueError as exc:
        print_error(str(exc))
        sys.exit(1)

    target = ScanTarget(
        host=args.target,
        ports=ports,
        resolved_ip=resolved_ip,
    )

    # ---- Display scan configuration ----
    print_scan_config(
        target=str(target),
        port_count=len(ports),
        timeout=args.timeout,
        threads=args.threads,
    )

    # ---- Build progress callback ----
    def _on_progress(completed: int, total: int, _result: PortResult) -> None:
        print_progress(completed, total)

    # ---- Execute TCP Connect Scan ----
    scanner = TCPConnectScanner(
        timeout=args.timeout,
        max_threads=args.threads,
    )

    try:
        result = scanner.scan(target, on_progress=_on_progress)
    except KeyboardInterrupt:
        sys.stdout.write("\n")
        print_error("Scan interrupted by user")
        sys.exit(130)

    # ---- Display results ----
    print_scan_results(result)


# ------------------------------------------------------------------ #
#  Subcommand: knock-server
# ------------------------------------------------------------------ #

def _run_knock_server(args: object) -> None:
    """Start the port knocking server."""
    from core.knocking.knock_server import KnockServer
    from core.knocking.models import KnockSequence
    from utils.network import parse_ports

    # ---- Parse & validate sequence ----
    try:
        sequence_ports = parse_ports(args.sequence)
    except ValueError as exc:
        print_error(str(exc))
        sys.exit(1)

    if args.open_port < 1 or args.open_port > 65535:
        print_error("Open port must be between 1 and 65535")
        sys.exit(1)

    if args.timeout <= 0:
        print_error("Timeout must be a positive number")
        sys.exit(1)

    knock_seq = KnockSequence(
        ports=sequence_ports,
        open_port=args.open_port,
        timeout=args.timeout,
    )

    # ---- Display configuration ----
    print_knock_server_config(
        host=args.host,
        sequence=sequence_ports,
        open_port=args.open_port,
        timeout=args.timeout,
    )

    # ---- Select firewall backend ----
    firewall = None
    if args.mikrotik:
        from core.knocking.firewall import MikroTikBackend

        firewall = MikroTikBackend(
            router_ip=args.mikrotik,
            username=args.mikrotik_user,
            ssh_port=args.mikrotik_ssh_port,
        )
        sys.stdout.write(
            f"[*] Firewall mode   : MikroTik ({args.mikrotik})\n"
        )

    # ---- Start server ----
    server = KnockServer(
        host=args.host,
        sequence=knock_seq,
        firewall=firewall,
        on_event=print_knock_event,
    )

    try:
        server.start()
        server.wait()
    except KeyboardInterrupt:
        server.stop()
        sys.stdout.write("\n[*] Server stopped.\n")


# ------------------------------------------------------------------ #
#  Subcommand: knock-client
# ------------------------------------------------------------------ #

def _run_knock_client(args: object) -> None:
    """Send a port knock sequence to the target host."""
    from core.knocking.knock_client import KnockClient
    from utils.network import parse_ports, resolve_host

    # ---- Parse & validate sequence ----
    try:
        sequence_ports = parse_ports(args.sequence)
    except ValueError as exc:
        print_error(str(exc))
        sys.exit(1)

    if args.delay < 0:
        print_error("Delay must be non-negative")
        sys.exit(1)

    # ---- Resolve target host ----
    try:
        resolved_ip = resolve_host(args.target)
    except ValueError as exc:
        print_error(str(exc))
        sys.exit(1)

    # ---- Display configuration ----
    print_knock_config(args.target, sequence_ports, args.delay)

    # ---- Send knock sequence ----
    client = KnockClient(
        sequence=sequence_ports,
        delay=args.delay,
    )

    result = client.knock(resolved_ip, on_progress=print_knock_progress)
    print_knock_result(result)

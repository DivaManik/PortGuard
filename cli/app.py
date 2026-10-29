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
    print_knock_progress,
    print_knock_result,
    print_progress,
    print_router_rules,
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
    elif args.command == "router-setup":
        _run_router_setup(args)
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

    if args.retries < 0:
        print_error("Retries must be 0 or greater")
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
        retries=args.retries,
        fast_refusal=not args.no_fast_refusal,
        source_ip=args.source_ip,
    )

    try:
        result = scanner.scan(target, on_progress=_on_progress)
    except KeyboardInterrupt:
        sys.stdout.write("\n")
        print_error("Scan interrupted by user")
        sys.exit(130)

    # ---- Display results ----
    print_scan_results(result, show_closed=args.show_closed)


# ------------------------------------------------------------------ #
#  Subcommand: router-setup
# ------------------------------------------------------------------ #

def _run_router_setup(args: object, configurator=None) -> None:
    """Install, inspect or remove router-side knock rules.

    *configurator* can be injected (used by the tests); otherwise a
    RouterOS API connection is opened from the command-line arguments.
    """
    from core.knocking.router_setup import (
        RouterKnockConfigurator,
        build_rules,
        plan_warnings,
    )
    from utils.network import local_ip_for, parse_ports

    if args.action == "revoke" and not args.ip:
        print_error("revoke membutuhkan --ip")
        sys.exit(1)

    knock_ports: list[int] = []
    protected: list[int] = []
    trusted_ip = None
    if args.action == "install":
        if not args.password:
            print_error("install membutuhkan --password")
            sys.exit(1)
        from config.settings import KNOCK_PORT_COUNT
        from utils.crypto import password_to_ports
        from utils.password_policy import weak_reasons
        weak = weak_reasons(args.password)
        if weak:
            print_error("Password terlalu lemah: " + ", ".join(weak))
            sys.exit(1)
        trusted_ip = local_ip_for(args.mikrotik)
        try:
            protected = parse_ports(args.protect)
            knock_ports = password_to_ports(args.password, KNOCK_PORT_COUNT)
            plan = build_rules(knock_ports, protected, int(args.timeout), trusted_ip)
        except ValueError as exc:
            print_error(str(exc))
            sys.exit(1)
        sys.stdout.write(
            f"[*] Knock sequence    : {' -> '.join(str(p) for p in knock_ports)}\n"
            f"[*] Protected ports   : {', '.join(str(p) for p in protected)}\n"
        )
        for warning in plan_warnings(knock_ports, protected):
            sys.stdout.write(f"[!] {warning}\n")
        if args.dry_run:
            sys.stdout.write("[*] Dry run: router tidak diubah.\n")
            print_router_rules(plan)
            return

    if configurator is None:
        try:
            configurator = RouterKnockConfigurator.connect(
                args.mikrotik, args.mikrotik_user,
                args.mikrotik_password, args.mikrotik_api_port,
            )
        except Exception as exc:  # connection / login errors from the library
            print_error(f"Gagal terhubung ke MikroTik {args.mikrotik}: {exc}")
            sys.exit(1)

    try:
        if args.action == "install":
            configurator.install(knock_ports, protected, int(args.timeout), trusted_ip)
            sys.stdout.write("[OK] Aturan terpasang.\n")
            print_router_rules(configurator.status())
        elif args.action == "status":
            print_router_rules(configurator.status())
        elif args.action == "remove":
            sys.stdout.write(f"[OK] {configurator.remove()} aturan dihapus.\n")
        elif args.action == "revoke":
            sys.stdout.write(
                f"[OK] {configurator.revoke(args.ip)} entri {args.ip} dihapus "
                "dari daftar yang diizinkan.\n"
            )
    except Exception as exc:
        print_error(f"Operasi router gagal: {exc}")
        sys.exit(1)


# ------------------------------------------------------------------ #
#  Subcommand: knock-client
# ------------------------------------------------------------------ #

def _run_knock_client(args: object) -> None:
    """Send a port knock sequence to the target host."""
    from core.knocking.knock_client import KnockClient
    from utils.network import resolve_host

    # ---- Derive sequence dari password atau sequence manual ----
    if args.sequence:
        try:
            # Urutan knock HARUS dipertahankan persis seperti yang ditulis user
            # -- tidak boleh pakai parse_ports() (dipakai untuk scan), yang
            # mengurutkan port secara numerik dan menghapus duplikat.
            sequence_ports = [int(p.strip()) for p in args.sequence.split(",") if p.strip()]
            for port in sequence_ports:
                if not 1 <= port <= 65535:
                    raise ValueError(f"Port must be between 1 and 65535, got {port}")
        except ValueError as exc:
            print_error(str(exc))
            sys.exit(1)
    elif args.password:
        from utils.crypto import password_to_ports
        from config.settings import KNOCK_PORT_COUNT
        sequence_ports = password_to_ports(args.password, KNOCK_PORT_COUNT)
        sys.stdout.write(
            f"[*] Password        : {'*' * len(args.password)}\n"
        )
    else:
        print_error("Harus menyertakan --password atau --sequence")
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
        source_ip=args.source_ip,
    )

    result = client.knock(resolved_ip, on_progress=print_knock_progress)
    print_knock_result(result)

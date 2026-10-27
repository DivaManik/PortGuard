"""CLI argument parsing definitions.

Defines all command-line arguments accepted by the application using
Python's built-in ``argparse`` module.  The top-level parser exposes
three subcommands:

- ``scan``          — Perform a TCP Connect Scan.
- ``router-setup``  — Install/remove port knocking rules on a MikroTik router.
- ``knock-client``  — Send a port knock sequence.

The parser is constructed by ``build_parser()`` and consumed by
``cli.app.run()``.
"""

import argparse

from config.settings import (
    APP_DESCRIPTION,
    APP_NAME,
    APP_VERSION,
    DEFAULT_KNOCK_DELAY,
    DEFAULT_KNOCK_TIMEOUT,
    DEFAULT_MIKROTIK_USER,
    DEFAULT_PORT_RANGE,
    DEFAULT_RETRIES,
    DEFAULT_THREADS,
    DEFAULT_TIMEOUT,
    MAX_THREADS,
)


def build_parser() -> argparse.ArgumentParser:
    """Build and return the argument parser with subcommands.

    Returns:
        Configured ``ArgumentParser`` ready to call ``parse_args()``.
    """
    parser = argparse.ArgumentParser(
        prog=APP_NAME.lower(),
        description=APP_DESCRIPTION,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            f"  {APP_NAME.lower()} scan 192.168.1.1\n"
            f"  {APP_NAME.lower()} scan example.com -p 22,80,443\n"
            f"  {APP_NAME.lower()} router-setup install --mikrotik 192.168.1.1 "
            f"--password rahasia --protect 22\n"
            f"  {APP_NAME.lower()} knock-client --target 192.168.1.1 "
            f"--sequence 7000,8000,9000\n"
        ),
    )

    parser.add_argument(
        "-v", "--version",
        action="version",
        version=f"{APP_NAME} {APP_VERSION}",
    )

    subparsers = parser.add_subparsers(
        dest="command",
        help="Available commands",
    )

    _build_scan_parser(subparsers)
    _build_router_setup_parser(subparsers)
    _build_knock_client_parser(subparsers)

    return parser


# ------------------------------------------------------------------ #
#  Subcommand: scan
# ------------------------------------------------------------------ #

def _build_scan_parser(
    subparsers: argparse._SubParsersAction,  # type: ignore[type-arg]
) -> None:
    """Add the ``scan`` subcommand with all scanning arguments."""
    scan = subparsers.add_parser(
        "scan",
        help="Perform TCP Connect Scan on a target host",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            f"  {APP_NAME.lower()} scan 192.168.1.1\n"
            f"  {APP_NAME.lower()} scan example.com -p 22,80,443\n"
            f"  {APP_NAME.lower()} scan 10.0.0.1 -p 1-1024 -t 0.5 "
            f"--threads 200\n"
        ),
    )

    scan.add_argument(
        "target",
        help="Target host — IPv4 address or hostname to scan",
    )

    scan.add_argument(
        "-p", "--ports",
        default=DEFAULT_PORT_RANGE,
        metavar="PORTS",
        help=(
            "Ports to scan. Accepts: single (80), "
            "comma-separated (80,443), range (1-1024), "
            f"or mixed (22,80,100-200). [default: {DEFAULT_PORT_RANGE}]"
        ),
    )

    scan.add_argument(
        "-t", "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        metavar="SEC",
        help=(
            "Connection timeout per port in seconds. "
            f"[default: {DEFAULT_TIMEOUT}]"
        ),
    )

    scan.add_argument(
        "--threads",
        type=int,
        default=DEFAULT_THREADS,
        metavar="N",
        help=(
            f"Maximum concurrent scan threads (1-{MAX_THREADS}). "
            f"[default: {DEFAULT_THREADS}]"
        ),
    )

    scan.add_argument(
        "--retries",
        type=int,
        default=DEFAULT_RETRIES,
        metavar="N",
        help=(
            "Extra passes that re-probe ports reported FILTERED, to catch "
            "probes lost under heavy concurrency. 0 disables. "
            f"[default: {DEFAULT_RETRIES}]"
        ),
    )

    scan.add_argument(
        "--fast-refusal",
        action="store_true",
        help=(
            "Windows only: limit SYN retransmissions so closed ports are "
            "reported after ~0.5s instead of ~2s. Trades accuracy for speed: "
            "with only 1 retry, Windows can locally report a refusal even "
            "when no RST was ever received, misclassifying a FILTERED port "
            "as CLOSED. Off by default."
        ),
    )

    scan.add_argument(
        "--source-ip",
        default=None,
        metavar="IP",
        help=(
            "Local source IP to scan from. Useful on machines with multiple "
            "network adapters, where the OS might otherwise pick the wrong "
            "route for each probe."
        ),
    )

    scan.add_argument(
        "--show-closed",
        action="store_true",
        help="List CLOSED ports in the results table (hidden by default).",
    )


# ------------------------------------------------------------------ #
#  Subcommand: router-setup
# ------------------------------------------------------------------ #

def _build_router_setup_parser(
    subparsers: argparse._SubParsersAction,  # type: ignore[type-arg]
) -> None:
    """Add the ``router-setup`` subcommand."""
    setup = subparsers.add_parser(
        "router-setup",
        help="Install or remove port knocking rules on a MikroTik router",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            f"  {APP_NAME.lower()} router-setup install --mikrotik 192.168.50.2 "
            f"--mikrotik-user portguard --mikrotik-password PWD "
            f"--password rahasia --protect 22\n"
            f"  {APP_NAME.lower()} router-setup install ... --dry-run\n"
            f"  {APP_NAME.lower()} router-setup status --mikrotik 192.168.50.2 ...\n"
            f"  {APP_NAME.lower()} router-setup revoke --mikrotik 192.168.50.2 "
            f"--ip 192.168.50.100 ...\n"
            f"  {APP_NAME.lower()} router-setup remove --mikrotik 192.168.50.2 ...\n"
        ),
    )

    setup.add_argument(
        "action",
        choices=["install", "remove", "status", "revoke"],
        help=(
            "install = pasang aturan knock; remove = hapus semua aturan "
            "PortGuard; status = tampilkan aturan terpasang; "
            "revoke = tutup akses satu IP (--ip)."
        ),
    )
    setup.add_argument(
        "--mikrotik",
        required=True,
        metavar="ADDR",
        help="MikroTik router IP address.",
    )
    setup.add_argument(
        "--mikrotik-user",
        default=DEFAULT_MIKROTIK_USER,
        metavar="USER",
        help=f"RouterOS API username. [default: {DEFAULT_MIKROTIK_USER}]",
    )
    setup.add_argument(
        "--mikrotik-password",
        default="",
        metavar="PASS",
        help="RouterOS API password.",
    )
    setup.add_argument(
        "--mikrotik-api-port",
        type=int,
        default=8728,
        metavar="PORT",
        help="RouterOS API port (default: 8728).",
    )
    setup.add_argument(
        "--password",
        default=None,
        metavar="PWD",
        help="Password yang di-hash menjadi urutan port knock (untuk install).",
    )
    setup.add_argument(
        "--protect",
        default="22",
        metavar="PORTS",
        help=(
            "Port yang dilindungi, dipisah koma. Satu knock yang benar "
            "membuka semuanya. [default: 22]"
        ),
    )
    setup.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_KNOCK_TIMEOUT,
        metavar="SEC",
        help=(
            "Seconds access stays open after a correct knock. "
            f"[default: {DEFAULT_KNOCK_TIMEOUT}]"
        ),
    )
    setup.add_argument(
        "--ip",
        default=None,
        metavar="ADDR",
        help="Client IP whose access is closed (untuk revoke).",
    )
    setup.add_argument(
        "--dry-run",
        action="store_true",
        help="Tampilkan aturan yang akan dibuat tanpa mengubah router.",
    )


# ------------------------------------------------------------------ #
#  Subcommand: knock-client
# ------------------------------------------------------------------ #

def _build_knock_client_parser(
    subparsers: argparse._SubParsersAction,  # type: ignore[type-arg]
) -> None:
    """Add the ``knock-client`` subcommand."""
    client = subparsers.add_parser(
        "knock-client",
        help="Send a port knock sequence to a target host",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            f"  {APP_NAME.lower()} knock-client --target 192.168.1.1\n"
            f"  {APP_NAME.lower()} knock-client --target 10.0.0.1 "
            f"--sequence 5000,6000,7000\n"
        ),
    )

    client.add_argument(
        "--target",
        required=True,
        metavar="HOST",
        help="Target host to send the knock sequence to",
    )

    client.add_argument(
        "--password",
        default=None,
        metavar="PWD",
        help="Password yang di-hash menjadi urutan port knock.",
    )

    client.add_argument(
        "--sequence",
        default=None,
        metavar="PORTS",
        help=(
            "Urutan port knock manual (opsional, menggantikan --password). "
            "Contoh: 7000,8000,9000"
        ),
    )

    client.add_argument(
        "--delay",
        type=float,
        default=DEFAULT_KNOCK_DELAY,
        metavar="SEC",
        help=(
            "Delay between knocks in seconds. "
            f"[default: {DEFAULT_KNOCK_DELAY}]"
        ),
    )

    client.add_argument(
        "--source-ip",
        default=None,
        metavar="IP",
        help=(
            "Local source IP to send knocks from. Useful on machines with "
            "multiple network adapters, where the OS might otherwise pick "
            "the wrong route for each knock."
        ),
    )

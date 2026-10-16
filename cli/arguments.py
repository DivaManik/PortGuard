"""CLI argument parsing definitions.

Defines all command-line arguments accepted by the application using
Python's built-in ``argparse`` module.  The top-level parser exposes
four subcommands:

- ``scan``          — Perform a TCP Connect Scan.
- ``router-setup``  — Install/remove port knocking rules on a MikroTik router.
- ``knock-server``  — Start the port knocking server (computer-side mode).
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
    DEFAULT_KNOCK_HOST,
    DEFAULT_KNOCK_PASSWORD,
    DEFAULT_KNOCK_TIMEOUT,
    DEFAULT_MIKROTIK_SSH_PORT,
    DEFAULT_MIKROTIK_USER,
    DEFAULT_OPEN_PORT,
    DEFAULT_PORT_RANGE,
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
            f"  {APP_NAME.lower()} knock-server --sequence 7000,8000,9000 "
            f"--open-port 22\n"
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
    _build_knock_server_parser(subparsers)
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
#  Subcommand: knock-server
# ------------------------------------------------------------------ #

def _build_knock_server_parser(
    subparsers: argparse._SubParsersAction,  # type: ignore[type-arg]
) -> None:
    """Add the ``knock-server`` subcommand."""
    server = subparsers.add_parser(
        "knock-server",
        help="Start the port knocking server",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            f"  {APP_NAME.lower()} knock-server\n"
            f"  {APP_NAME.lower()} knock-server --sequence 7000,8000,9000 "
            f"--open-port 22\n"
            f"  {APP_NAME.lower()} knock-server --timeout 120 "
            f"--host 0.0.0.0\n"
        ),
    )

    server.add_argument(
        "--password",
        default=DEFAULT_KNOCK_PASSWORD,
        metavar="PWD",
        help=(
            "Password yang di-hash menjadi urutan port knock. "
            f"[default: {DEFAULT_KNOCK_PASSWORD}]"
        ),
    )

    server.add_argument(
        "--sequence",
        default=None,
        metavar="PORTS",
        help=(
            "Urutan port knock manual (opsional, menggantikan --password). "
            "Contoh: 7000,8000,9000"
        ),
    )

    server.add_argument(
        "--open-port",
        type=int,
        default=DEFAULT_OPEN_PORT,
        metavar="PORT",
        help=(
            "Protected port to open after successful knock. "
            f"[default: {DEFAULT_OPEN_PORT}]"
        ),
    )

    server.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_KNOCK_TIMEOUT,
        metavar="SEC",
        help=(
            "Seconds to keep the port open after unlock. "
            f"[default: {DEFAULT_KNOCK_TIMEOUT}]"
        ),
    )

    server.add_argument(
        "--host",
        default=DEFAULT_KNOCK_HOST,
        metavar="ADDR",
        help=(
            "Address to bind listener sockets on. "
            f"[default: {DEFAULT_KNOCK_HOST}]"
        ),
    )

    # ---- MikroTik options ----
    mikrotik_group = server.add_argument_group(
        "MikroTik options",
        "Control a MikroTik router's firewall via SSH instead of the "
        "local firewall. Requires SSH key-based auth to be configured.",
    )

    mikrotik_group.add_argument(
        "--mikrotik",
        default=None,
        metavar="ADDR",
        action="append",
        help=(
            "MikroTik router IP address. Bisa diulang untuk multi-router. "
            "Contoh: --mikrotik 192.168.10.1 --mikrotik 192.168.20.1"
        ),
    )

    mikrotik_group.add_argument(
        "--mikrotik-user",
        default=DEFAULT_MIKROTIK_USER,
        metavar="USER",
        help=(
            "SSH username for the MikroTik router. "
            f"[default: {DEFAULT_MIKROTIK_USER}]"
        ),
    )

    mikrotik_group.add_argument(
        "--mikrotik-ssh-port",
        type=int,
        default=DEFAULT_MIKROTIK_SSH_PORT,
        metavar="PORT",
        help=(
            "SSH port on the MikroTik router. "
            f"[default: {DEFAULT_MIKROTIK_SSH_PORT}]"
        ),
    )

    mikrotik_group.add_argument(
        "--mikrotik-password",
        default="",
        metavar="PASS",
        help="Password login MikroTik (untuk koneksi via RouterOS API).",
    )

    mikrotik_group.add_argument(
        "--mikrotik-api-port",
        type=int,
        default=8728,
        metavar="PORT",
        help="RouterOS API port (default: 8728).",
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

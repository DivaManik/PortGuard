"""Unit tests for the ``router-setup`` CLI subcommand."""

import contextlib
import io
import unittest
from unittest.mock import patch

from cli.app import _run_router_setup
from cli.arguments import build_parser
from tests.test_router_setup import FakeApi, FILTER
from core.knocking.router_setup import RouterKnockConfigurator
from utils.crypto import password_to_ports

STRONG = "Kata-Sandi-2026"


def parse(*argv: str):
    return build_parser().parse_args(["router-setup", *argv])


def run(argv: list[str], cfg: RouterKnockConfigurator | None = None) -> str:
    """Run the handler against a fake router; return captured stdout."""
    out = io.StringIO()
    args = parse(*argv)
    with contextlib.redirect_stdout(out):
        _run_router_setup(args, configurator=cfg)
    return out.getvalue()


class TestParser(unittest.TestCase):

    def test_defaults(self) -> None:
        args = parse("install", "--mikrotik", "192.168.50.2", "--password", "x")
        self.assertEqual(args.action, "install")
        self.assertEqual(args.protect, "22")
        self.assertEqual(args.timeout, 60.0)
        self.assertFalse(args.dry_run)

    def test_unknown_action_rejected(self) -> None:
        with self.assertRaises(SystemExit):
            parse("explode", "--mikrotik", "192.168.50.2")

    def test_router_address_required(self) -> None:
        with self.assertRaises(SystemExit):
            parse("status")


class TestHandler(unittest.TestCase):

    def setUp(self) -> None:
        self.api = FakeApi()
        self.cfg = RouterKnockConfigurator(self.api)
        self.rows = self.api.resources[FILTER].rows
        patcher = patch("utils.network.local_ip_for", return_value="192.168.50.10")
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_install_creates_rules_from_password(self) -> None:
        run(["install", "--mikrotik", "r", "--password", STRONG,
             "--protect", "22,23"], self.cfg)
        ports = [r.get("dst-port") for r in self.rows]
        for p in password_to_ports(STRONG):
            self.assertIn(str(p), ports)
        self.assertEqual(len(self.rows), 12)

    def test_dry_run_changes_nothing_but_prints_plan(self) -> None:
        out = run(["install", "--mikrotik", "r", "--password", STRONG,
                   "--dry-run"], self.cfg)
        self.assertEqual(self.rows, [])
        self.assertIn("PortGuard-knock1", out)

    def test_install_weak_password_fails(self) -> None:
        with self.assertRaises(SystemExit):
            run(["install", "--mikrotik", "r", "--password", "admin123"], self.cfg)
        self.assertEqual(self.rows, [])

    def test_install_without_password_fails(self) -> None:
        with self.assertRaises(SystemExit):
            run(["install", "--mikrotik", "r"], self.cfg)

    def test_install_forbidden_port_fails(self) -> None:
        with self.assertRaises(SystemExit):
            run(["install", "--mikrotik", "r", "--password", STRONG,
                 "--protect", "8728"], self.cfg)
        self.assertEqual(self.rows, [])

    def test_warnings_are_printed(self) -> None:
        out = run(["install", "--mikrotik", "r", "--password", STRONG,
                   "--protect", "22,80"], self.cfg)
        self.assertIn("management port", out)

    def test_status_remove_flow(self) -> None:
        run(["install", "--mikrotik", "r", "--password", STRONG], self.cfg)
        self.assertIn("PortGuard-drop-22",
                      run(["status", "--mikrotik", "r"], self.cfg))
        run(["remove", "--mikrotik", "r"], self.cfg)
        self.assertEqual(self.rows, [])

    def test_revoke_requires_ip(self) -> None:
        with self.assertRaises(SystemExit):
            run(["revoke", "--mikrotik", "r"], self.cfg)

    def test_unreachable_router_exits_cleanly(self) -> None:
        with self.assertRaises(SystemExit):
            run(["status", "--mikrotik", "127.0.0.1",
                 "--mikrotik-api-port", "1"])


if __name__ == "__main__":
    unittest.main()

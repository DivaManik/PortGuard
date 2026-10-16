"""Unit tests for the /api/router/<action> endpoints of the web server."""

import unittest
from unittest.mock import patch

import web_server
from core.knocking.router_setup import RouterKnockConfigurator
from tests.test_router_setup import FILTER, FakeApi
from utils.crypto import password_to_ports

BODY = {"mikrotik_ip": "192.168.50.2", "mikrotik_user": "portguard",
        "mikrotik_password": "x"}


class TestRouterEndpoints(unittest.TestCase):

    def setUp(self) -> None:
        self.api = FakeApi()
        self.rows = self.api.resources[FILTER].rows
        self.client = web_server.app.test_client()
        patcher = patch.object(
            web_server, "_connect_router",
            return_value=RouterKnockConfigurator(self.api),
        )
        self.connect = patcher.start()
        self.addCleanup(patcher.stop)

    def post(self, action: str, **extra):
        return self.client.post(f"/api/router/{action}", json={**BODY, **extra})

    def test_install_creates_rules_and_returns_them(self) -> None:
        resp = self.post("install", password="password", ports="22,23", timeout=60)
        data = resp.get_json()
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(data["success"])
        self.assertEqual(data["sequence"], password_to_ports("password"))
        self.assertEqual(len(data["rules"]), 7)
        self.assertEqual(len(self.rows), 7)

    def test_install_dry_run_does_not_touch_router(self) -> None:
        resp = self.post("install", password="password", ports="22", dry_run=True)
        data = resp.get_json()
        self.assertTrue(data["success"])
        self.assertEqual(len(data["rules"]), 5)
        self.assertEqual(self.rows, [])
        self.connect.assert_not_called()

    def test_install_returns_warnings(self) -> None:
        data = self.post("install", password="x", ports="22,80").get_json()
        self.assertEqual(len(data["warnings"]), 1)

    def test_install_needs_password(self) -> None:
        resp = self.post("install", ports="22")
        self.assertEqual(resp.status_code, 400)
        self.assertFalse(resp.get_json()["success"])

    def test_forbidden_port_is_rejected_without_changes(self) -> None:
        resp = self.post("install", password="x", ports="8728")
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(self.rows, [])

    def test_status_and_remove(self) -> None:
        self.post("install", password="x", ports="22")
        self.assertEqual(len(self.post("status").get_json()["rules"]), 5)
        self.assertTrue(self.post("remove").get_json()["success"])
        self.assertEqual(self.rows, [])

    def test_revoke_needs_ip(self) -> None:
        self.assertEqual(self.post("revoke").status_code, 400)

    def test_unknown_action_is_404(self) -> None:
        self.assertEqual(self.post("explode").status_code, 404)

    def test_router_unreachable_returns_502(self) -> None:
        self.connect.side_effect = OSError("no route")
        resp = self.post("status")
        self.assertEqual(resp.status_code, 502)
        self.assertFalse(resp.get_json()["success"])

    def test_missing_router_ip_is_400(self) -> None:
        resp = self.client.post("/api/router/status", json={})
        self.assertEqual(resp.status_code, 400)


if __name__ == "__main__":
    unittest.main()

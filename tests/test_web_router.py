"""Unit tests for the /api/router/<action> endpoints of the web server."""

import unittest
from unittest.mock import patch

import web_server
from core.knocking.router_setup import RouterKnockConfigurator
from tests.test_router_setup import FILTER, FakeApi
from utils.crypto import password_to_ports

STRONG = "Kata-Sandi-2026"

BODY = {"mikrotik_ip": "192.168.50.2", "mikrotik_user": "portguard",
        "mikrotik_password": "x"}


class TestRouterEndpoints(unittest.TestCase):

    def setUp(self) -> None:
        self.api = FakeApi()
        self.rows = self.api.resources[FILTER].rows
        self.client = web_server.app.test_client()
        with self.client.session_transaction() as sess:
            sess["admin"] = True
        patcher = patch.object(
            web_server, "_connect_router",
            return_value=RouterKnockConfigurator(self.api),
        )
        self.connect = patcher.start()
        self.addCleanup(patcher.stop)

    def post(self, action: str, **extra):
        return self.client.post(f"/api/router/{action}", json={**BODY, **extra})

    def test_install_creates_rules_and_returns_them(self) -> None:
        resp = self.post("install", password=STRONG, ports="22,23", timeout=60)
        data = resp.get_json()
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(data["success"])
        self.assertEqual(data["sequence"], password_to_ports(STRONG))
        self.assertEqual(len(data["rules"]), 12)
        self.assertEqual(len(self.rows), 12)

    def test_clients_action_returns_authorized_ips(self) -> None:
        self.api.resources["/ip/firewall/address-list"].rows += [
            {"id": "*1", "list": "portguard-authorized", "address": "192.168.50.100", "timeout": "45s"},
            {"id": "*2", "list": "portguard-stage1", "address": "192.168.50.101"},
        ]
        data = self.post("clients").get_json()
        self.assertTrue(data["success"])
        self.assertEqual(data["clients"], [{"address": "192.168.50.100", "timeout": "45s"}])

    def test_install_dry_run_does_not_touch_router(self) -> None:
        resp = self.post("install", password=STRONG, ports="22", dry_run=True)
        data = resp.get_json()
        self.assertTrue(data["success"])
        self.assertEqual(len(data["rules"]), 10)
        self.assertEqual(self.rows, [])
        self.connect.assert_not_called()

    def test_install_returns_warnings(self) -> None:
        data = self.post("install", password=STRONG, ports="22,80").get_json()
        self.assertEqual(len(data["warnings"]), 1)

    def test_weak_password_is_rejected_without_changes(self) -> None:
        resp = self.post("install", password="admin123", ports="22")
        self.assertEqual(resp.status_code, 400)
        self.assertIn("lemah", resp.get_json()["message"])
        self.assertEqual(self.rows, [])
        self.connect.assert_not_called()

    def test_knock_ports_preview_reports_weak_password(self) -> None:
        data = self.client.post("/api/knock/ports", json={"password": "abc"}).get_json()
        self.assertTrue(data["weak"])
        data = self.client.post("/api/knock/ports", json={"password": STRONG}).get_json()
        self.assertEqual(data["weak"], [])

    def test_install_needs_password(self) -> None:
        resp = self.post("install", ports="22")
        self.assertEqual(resp.status_code, 400)
        self.assertFalse(resp.get_json()["success"])

    def test_forbidden_port_is_rejected_without_changes(self) -> None:
        resp = self.post("install", password=STRONG, ports="8728")
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(self.rows, [])

    def test_status_and_remove(self) -> None:
        self.post("install", password=STRONG, ports="22")
        self.assertEqual(len(self.post("status").get_json()["rules"]), 10)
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


class TestAdminAuth(unittest.TestCase):

    def setUp(self) -> None:
        self.client = web_server.app.test_client()
        web_server._login_failures.clear()
        patcher = patch.object(web_server, "ADMIN_PASSWORD", "rahasia")
        patcher.start()
        self.addCleanup(patcher.stop)

    def login(self, password: str):
        return self.client.post("/api/admin/login", json={"password": password})

    def test_router_api_rejected_without_login(self) -> None:
        for action in ("install", "remove", "status", "revoke"):
            resp = self.client.post(f"/api/router/{action}", json=BODY)
            self.assertEqual(resp.status_code, 401, action)

    def test_wrong_password_is_rejected(self) -> None:
        self.assertEqual(self.login("salah").status_code, 401)
        self.assertFalse(self.client.get("/api/admin/status").get_json()["admin"])

    def test_correct_password_unlocks_router_api(self) -> None:
        self.assertEqual(self.login("rahasia").status_code, 200)
        self.assertTrue(self.client.get("/api/admin/status").get_json()["admin"])
        resp = self.client.post("/api/router/install", json={
            **BODY, "password": STRONG, "ports": "22", "dry_run": True})
        self.assertEqual(resp.status_code, 200)

    def test_logout_locks_again(self) -> None:
        self.login("rahasia")
        self.client.post("/api/admin/logout")
        resp = self.client.post("/api/router/status", json=BODY)
        self.assertEqual(resp.status_code, 401)

    def test_login_locked_after_repeated_failures(self) -> None:
        for _ in range(web_server.MAX_LOGIN_FAILURES):
            self.login("salah")
        self.assertEqual(self.login("rahasia").status_code, 429)

    def test_scan_requires_login(self) -> None:
        resp = self.client.post("/api/scan", json={"target": "127.0.0.1"})
        self.assertEqual(resp.status_code, 401)

    def test_root_on_localhost_is_admin_dashboard(self) -> None:
        resp = self.client.get("/", environ_overrides={"REMOTE_ADDR": "127.0.0.1"})
        self.assertEqual(resp.status_code, 200)
        resp.close()

    def test_root_from_other_device_goes_to_client_page(self) -> None:
        resp = self.client.get("/", environ_overrides={"REMOTE_ADDR": "192.168.50.100"})
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(resp.headers["Location"].endswith("/client"))

    def test_client_and_admin_pages_are_served(self) -> None:
        for path in ("/client", "/admin"):
            resp = self.client.get(path)
            self.assertEqual(resp.status_code, 200, path)
            resp.close()

    def test_server_side_knock_endpoint_is_gone(self) -> None:
        resp = self.client.post("/api/knock-client", json={})
        self.assertEqual(resp.status_code, 404)


if __name__ == "__main__":
    unittest.main()

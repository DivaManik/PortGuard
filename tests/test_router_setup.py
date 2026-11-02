"""Unit tests for core.knocking.router_setup.

The router is replaced by an in-memory fake that mimics the small part of
the RouterOS API used by PortGuard (get / add / remove on a resource).

Covers:
- build_rules: rule content and ordering
- Validation: forbidden protected ports, wrong knock port count
- RouterKnockConfigurator: install, idempotency, remove, status, revoke
- plan_warnings: port collisions and lock-out risks
"""

import unittest

from core.knocking.router_setup import (
    RouterKnockConfigurator,
    build_rules,
    plan_warnings,
)

KNOCK = [24200, 18584, 55848]
FILTER = "/ip/firewall/filter"
ADDRESS_LIST = "/ip/firewall/address-list"


class FakeResource:
    """In-memory stand-in for a RouterOS API resource."""

    def __init__(self, rows: list[dict] | None = None) -> None:
        self.rows = rows or []
        self._counter = len(self.rows)

    def get(self, **query) -> list[dict]:
        return [
            dict(r) for r in self.rows
            if all(r.get(k) == v for k, v in query.items())
        ]

    def add(self, **kwargs) -> None:
        self._counter += 1
        row = {k: v for k, v in kwargs.items() if k != "place-before"}
        row["id"] = f"*{self._counter}"
        before = kwargs.get("place-before")
        ids = [r["id"] for r in self.rows]
        index = ids.index(before) if before in ids else len(self.rows)
        self.rows.insert(index, row)

    def remove(self, id: str) -> None:  # noqa: A002 - mirrors the real API
        self.rows[:] = [r for r in self.rows if r["id"] != id]


class FakeApi:
    def __init__(self, filter_rows=None, address_rows=None) -> None:
        self.resources = {
            FILTER: FakeResource(filter_rows),
            ADDRESS_LIST: FakeResource(address_rows),
        }

    def get_resource(self, path: str) -> FakeResource:
        return self.resources[path]


FOREIGN_RULE = {"id": "*A", "chain": "input", "action": "accept",
                "comment": "defconf: accept established"}


class TestBuildRules(unittest.TestCase):

    def setUp(self) -> None:
        everything = build_rules(KNOCK, [22], timeout_seconds=60)
        self.guard, self.order, self.rules = everything[:2], everything[2:5], everything[5:]

    def test_guard_blocks_listed_sources_and_detects_sweeps(self) -> None:
        block, detect = self.guard
        self.assertEqual(block["action"], "drop")
        self.assertEqual(block["src-address-list"], "portguard-blocked")
        self.assertEqual(detect["action"], "add-src-to-address-list")
        self.assertEqual(detect["psd"], "21,3s,3,1")
        self.assertEqual(detect["address-list"], "portguard-blocked")
        self.assertEqual(detect["address-list-timeout"], "01:00:00")
        self.assertNotIn("src-address", detect)

    def test_bad_reject_refuses_listed_sources_on_all_knock_ports(self) -> None:
        r = self.order[0]
        self.assertEqual(r["action"], "reject")
        self.assertEqual(r["reject-with"], "tcp-reset")
        self.assertEqual(r["src-address-list"], "portguard-bad")
        self.assertEqual(r["dst-port"], ",".join(str(p) for p in KNOCK))

    def test_order2_flags_knock2_without_stage1(self) -> None:
        r = self.order[1]
        self.assertEqual(r["dst-port"], str(KNOCK[1]))
        self.assertEqual(r["src-address-list"], "!portguard-stage1")
        self.assertEqual(r["action"], "add-src-to-address-list")
        self.assertEqual(r["address-list"], "portguard-bad")
        self.assertEqual(r["address-list-timeout"], "00:00:15")

    def test_order3_flags_knock3_without_stage2(self) -> None:
        r = self.order[2]
        self.assertEqual(r["dst-port"], str(KNOCK[2]))
        self.assertEqual(r["src-address-list"], "!portguard-stage2")
        self.assertEqual(r["address-list"], "portguard-bad")

    def test_order_guard_comes_before_the_stages_it_protects(self) -> None:
        comments = [r["comment"] for r in build_rules(KNOCK, [22], 60)]
        for guard in ("bad-reject", "order2", "order3"):
            for stage in ("knock1", "knock2", "knock3"):
                self.assertLess(comments.index(f"PortGuard-{guard}"),
                                comments.index(f"PortGuard-{stage}"))

    def test_trusted_ip_is_exempt_from_detection(self) -> None:
        detect = build_rules(KNOCK, [22], 60, trusted_ip="192.168.50.10")[1]
        self.assertEqual(detect["src-address"], "!192.168.50.10")

    def test_guard_comes_before_knock_rules(self) -> None:
        everything = build_rules(KNOCK, [22], timeout_seconds=60)
        self.assertEqual(everything[0]["comment"], "PortGuard-block")
        self.assertEqual(everything[1]["comment"], "PortGuard-scan-detect")
        self.assertEqual(everything[2]["comment"], "PortGuard-bad-reject")
        self.assertEqual(everything[5]["comment"], "PortGuard-knock1")

    def test_order_is_three_stages_then_accept_then_drop(self) -> None:
        actions = [r["action"] for r in self.rules]
        self.assertEqual(
            actions,
            ["add-src-to-address-list"] * 3 + ["accept", "drop"],
        )

    def test_every_rule_is_tagged_with_prefix(self) -> None:
        for rule in self.rules:
            self.assertTrue(rule["comment"].startswith("PortGuard-"))

    def test_stage1_matches_first_knock_port(self) -> None:
        r = self.rules[0]
        self.assertEqual(r["chain"], "input")
        self.assertEqual(r["protocol"], "tcp")
        self.assertEqual(r["dst-port"], str(KNOCK[0]))
        self.assertEqual(r["address-list"], "portguard-stage1")
        self.assertEqual(r["address-list-timeout"], "00:00:10")
        self.assertNotIn("src-address-list", r)

    def test_stage2_requires_stage1(self) -> None:
        r = self.rules[1]
        self.assertEqual(r["dst-port"], str(KNOCK[1]))
        self.assertEqual(r["src-address-list"], "portguard-stage1")
        self.assertEqual(r["address-list"], "portguard-stage2")

    def test_stage3_requires_stage2_and_authorizes(self) -> None:
        r = self.rules[2]
        self.assertEqual(r["dst-port"], str(KNOCK[2]))
        self.assertEqual(r["src-address-list"], "portguard-stage2")
        self.assertEqual(r["address-list"], "portguard-authorized")
        self.assertEqual(r["address-list-timeout"], "00:01:00")

    def test_accept_uses_authorized_list_and_drop_does_not(self) -> None:
        accept, drop = self.rules[3], self.rules[4]
        self.assertEqual(accept["dst-port"], "22")
        self.assertEqual(accept["src-address-list"], "portguard-authorized")
        self.assertEqual(drop["dst-port"], "22")
        self.assertNotIn("src-address-list", drop)

    def test_one_accept_drop_pair_per_protected_port(self) -> None:
        rules = build_rules(KNOCK, [21, 22, 23], timeout_seconds=60)[5:]
        pairs = [(r["action"], r["dst-port"]) for r in rules[3:]]
        self.assertEqual(
            pairs,
            [("accept", "21"), ("drop", "21"),
             ("accept", "22"), ("drop", "22"),
             ("accept", "23"), ("drop", "23")],
        )

    def test_timeout_is_formatted_as_hhmmss(self) -> None:
        rules = build_rules(KNOCK, [22], timeout_seconds=3725)[5:]
        self.assertEqual(rules[2]["address-list-timeout"], "01:02:05")


class TestValidation(unittest.TestCase):

    def test_api_port_cannot_be_protected(self) -> None:
        for port in (8728, 8729):
            with self.assertRaises(ValueError):
                build_rules(KNOCK, [22, port], timeout_seconds=60)

    def test_needs_exactly_three_knock_ports(self) -> None:
        with self.assertRaises(ValueError):
            build_rules([1111, 2222], [22], timeout_seconds=60)

    def test_needs_at_least_one_protected_port(self) -> None:
        with self.assertRaises(ValueError):
            build_rules(KNOCK, [], timeout_seconds=60)

    def test_invalid_protected_port_rejected(self) -> None:
        with self.assertRaises(ValueError):
            build_rules(KNOCK, [0], timeout_seconds=60)
        with self.assertRaises(ValueError):
            build_rules(KNOCK, [70000], timeout_seconds=60)

    def test_timeout_must_be_positive(self) -> None:
        with self.assertRaises(ValueError):
            build_rules(KNOCK, [22], timeout_seconds=0)


class TestInstall(unittest.TestCase):

    def setUp(self) -> None:
        self.api = FakeApi(filter_rows=[dict(FOREIGN_RULE)])
        self.cfg = RouterKnockConfigurator(self.api)
        self.filter = self.api.resources[FILTER]

    def test_install_places_rules_before_existing_ones(self) -> None:
        self.cfg.install(KNOCK, [22], timeout_seconds=60)
        comments = [r["comment"] for r in self.filter.rows]
        self.assertEqual(comments[-1], "defconf: accept established")
        self.assertEqual(len(comments), 11)
        self.assertTrue(all(c.startswith("PortGuard-") for c in comments[:-1]))

    def test_install_keeps_rule_order(self) -> None:
        self.cfg.install(KNOCK, [22], timeout_seconds=60)
        actions = [r["action"] for r in self.filter.rows]
        self.assertEqual(
            actions,
            ["drop", "add-src-to-address-list", "reject"]
            + ["add-src-to-address-list"] * 5 + ["accept", "drop", "accept"],
        )

    def test_install_does_not_touch_foreign_rules(self) -> None:
        self.cfg.install(KNOCK, [22], timeout_seconds=60)
        self.assertIn("defconf: accept established",
                      [r["comment"] for r in self.filter.rows])

    def test_install_twice_does_not_duplicate(self) -> None:
        self.cfg.install(KNOCK, [22], timeout_seconds=60)
        self.cfg.install(KNOCK, [22], timeout_seconds=60)
        self.assertEqual(len(self.filter.rows), 11)

    def test_reinstall_with_new_ports_replaces_old_rules(self) -> None:
        self.cfg.install(KNOCK, [22], timeout_seconds=60)
        self.cfg.install([1111, 2222, 3333], [22], timeout_seconds=60)
        ports = [r.get("dst-port") for r in self.filter.rows]
        self.assertNotIn(str(KNOCK[0]), ports)
        self.assertIn("1111", ports)

    def test_install_on_empty_router(self) -> None:
        api = FakeApi()
        RouterKnockConfigurator(api).install(KNOCK, [22], timeout_seconds=60)
        self.assertEqual(len(api.resources[FILTER].rows), 10)

    def test_invalid_plan_changes_nothing(self) -> None:
        with self.assertRaises(ValueError):
            self.cfg.install(KNOCK, [8728], timeout_seconds=60)
        self.assertEqual(len(self.filter.rows), 1)


class TestRemoveStatusRevoke(unittest.TestCase):

    def setUp(self) -> None:
        self.api = FakeApi(
            filter_rows=[dict(FOREIGN_RULE)],
            address_rows=[
                {"id": "*1", "list": "other-list", "address": "10.0.0.9"},
            ],
        )
        self.cfg = RouterKnockConfigurator(self.api)
        self.cfg.install(KNOCK, [22], timeout_seconds=60)
        self.addresses = self.api.resources[ADDRESS_LIST]
        self.addresses.rows += [
            {"id": "*10", "list": "portguard-stage1", "address": "192.168.50.100"},
            {"id": "*11", "list": "portguard-authorized", "address": "192.168.50.100"},
            {"id": "*12", "list": "portguard-authorized", "address": "192.168.50.101"},
        ]

    def test_status_lists_only_portguard_rules(self) -> None:
        status = self.cfg.status()
        self.assertEqual(len(status), 10)
        self.assertTrue(all(r["comment"].startswith("PortGuard-") for r in status))

    def test_remove_deletes_only_portguard_rules(self) -> None:
        removed = self.cfg.remove()
        self.assertEqual(removed, 10)
        rows = self.api.resources[FILTER].rows
        self.assertEqual([r["comment"] for r in rows],
                         ["defconf: accept established"])

    def test_remove_clears_portguard_address_lists_only(self) -> None:
        self.cfg.remove()
        lists = {r["list"] for r in self.addresses.rows}
        self.assertEqual(lists, {"other-list"})

    def test_revoke_removes_only_that_ip_from_authorized(self) -> None:
        count = self.cfg.revoke("192.168.50.100")
        self.assertEqual(count, 1)
        authorized = [r["address"] for r in self.addresses.rows
                      if r["list"] == "portguard-authorized"]
        self.assertEqual(authorized, ["192.168.50.101"])

    def test_authorized_clients_lists_only_authorized_entries(self) -> None:
        clients = self.cfg.authorized_clients()
        self.assertEqual([c["address"] for c in clients],
                         ["192.168.50.100", "192.168.50.101"])

    def test_revoke_unknown_ip_returns_zero(self) -> None:
        self.assertEqual(self.cfg.revoke("1.2.3.4"), 0)


class TestPlanWarnings(unittest.TestCase):

    def test_clean_plan_has_no_warnings(self) -> None:
        self.assertEqual(plan_warnings(KNOCK, [22]), [])

    def test_knock_port_colliding_with_router_service(self) -> None:
        warnings = plan_warnings([8291, 1111, 2222], [22])
        self.assertEqual(len(warnings), 1)
        self.assertIn("8291", warnings[0])

    def test_protecting_management_port_warns_about_lockout(self) -> None:
        for port in (80, 8291):
            warnings = plan_warnings(KNOCK, [22, port])
            self.assertEqual(len(warnings), 1)
            self.assertIn(str(port), warnings[0])


if __name__ == "__main__":
    unittest.main()

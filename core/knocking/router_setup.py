"""Router-side port knocking for MikroTik, configured through the RouterOS API.

PortGuard derives the knock ports from a password (see ``utils.crypto``) and
installs the firewall rules that detect the knock directly on the router:

    knock 1  ->  client IP joins ``portguard-stage1``      (short timeout)
    knock 2  ->  needs stage1, joins ``portguard-stage2``  (short timeout)
    knock 3  ->  needs stage2, joins ``portguard-authorized`` (access timeout)

Ahead of these, a scan guard blocks sources that touch many ports quickly, and an
order guard refuses a source that sent a knock out of order: port 2 without
stage 1, or port 3 without stage 2, puts it on ``portguard-bad`` for a short time
and every knock port is rejected meanwhile.  Without it, packets that a browser
repeats late could rebuild a valid sequence from a reversed one.

For every protected port an ``accept`` rule (source in the authorized list)
followed by a ``drop`` rule is installed.  Every rule carries the comment
prefix ``PortGuard-`` so PortGuard only ever touches its own rules.
"""

import logging

from config.settings import (
    AUTHORIZED_LIST,
    BAD_LIST,
    BAD_TIMEOUT_SECONDS,
    BLOCK_TIMEOUT_SECONDS,
    BLOCKED_LIST,
    FORBIDDEN_PROTECTED_PORTS,
    LOCKOUT_RISK_PORTS,
    ROUTER_RULE_PREFIX,
    ROUTER_SERVICE_PORTS,
    SCAN_DETECT,
    STAGE_LISTS,
    STAGE_TIMEOUT_SECONDS,
)

logger = logging.getLogger(__name__)

FILTER_PATH = "/ip/firewall/filter"
ADDRESS_LIST_PATH = "/ip/firewall/address-list"
_OWN_LISTS = (*STAGE_LISTS, AUTHORIZED_LIST, BLOCKED_LIST, BAD_LIST)


def _hhmmss(seconds: int) -> str:
    return f"{seconds // 3600:02d}:{seconds % 3600 // 60:02d}:{seconds % 60:02d}"


def _validate_port(port: int) -> None:
    if not 1 <= port <= 65535:
        raise ValueError(f"Port must be between 1 and 65535, got {port}")


def build_rules(
    knock_ports: list[int],
    protected_ports: list[int],
    timeout_seconds: int,
    trusted_ip: str | None = None,
) -> list[dict]:
    """Return the firewall rules (in order) that implement the knock.

    Two guard rules come first: one drops sources on the block list, the other
    puts a source on that list when it touches many different ports quickly
    (a sweep over the knock stages). *trusted_ip* (the PortGuard server, whose
    scanner would otherwise look like a sweep) is exempt from detection.

    Raises:
        ValueError: If the plan is invalid or would protect a forbidden port.
    """
    if len(knock_ports) != 3:
        raise ValueError(f"Exactly 3 knock ports are required, got {len(knock_ports)}")
    if not protected_ports:
        raise ValueError("At least one protected port is required")
    if timeout_seconds <= 0:
        raise ValueError("Timeout must be positive")
    for port in (*knock_ports, *protected_ports):
        _validate_port(port)
    for port in protected_ports:
        if port in FORBIDDEN_PROTECTED_PORTS:
            raise ValueError(
                f"Port {port} cannot be protected: PortGuard needs it to manage the router"
            )

    stage1, stage2 = STAGE_LISTS
    stage_timeout = _hhmmss(STAGE_TIMEOUT_SECONDS)
    base = {"chain": "input", "protocol": "tcp"}

    guard = [
        {**base, "src-address-list": BLOCKED_LIST, "action": "drop",
         "comment": f"{ROUTER_RULE_PREFIX}block"},
        {**base, "psd": SCAN_DETECT, "action": "add-src-to-address-list",
         "address-list": BLOCKED_LIST,
         "address-list-timeout": _hhmmss(BLOCK_TIMEOUT_SECONDS),
         "comment": f"{ROUTER_RULE_PREFIX}scan-detect"},
    ]
    if trusted_ip:
        guard[1]["src-address"] = f"!{trusted_ip}"

    # Order guard.  RouterOS accepts only one src-address-list per rule, so the
    # bad list cannot be added to the knock rules; a reject rule ahead of them
    # does the same job.  "reject" answers with a RST, exactly what a closed port
    # does, so the client sees no difference and does not retransmit.
    bad_timeout = _hhmmss(BAD_TIMEOUT_SECONDS)
    order = [
        {**base, "src-address-list": BAD_LIST,
         "dst-port": ",".join(str(p) for p in knock_ports),
         "action": "reject", "reject-with": "tcp-reset",
         "comment": f"{ROUTER_RULE_PREFIX}bad-reject"},
        {**base, "dst-port": str(knock_ports[1]), "src-address-list": f"!{stage1}",
         "action": "add-src-to-address-list",
         "address-list": BAD_LIST, "address-list-timeout": bad_timeout,
         "comment": f"{ROUTER_RULE_PREFIX}order2"},
        {**base, "dst-port": str(knock_ports[2]), "src-address-list": f"!{stage2}",
         "action": "add-src-to-address-list",
         "address-list": BAD_LIST, "address-list-timeout": bad_timeout,
         "comment": f"{ROUTER_RULE_PREFIX}order3"},
    ]

    rules = [
        *guard,
        *order,
        {**base, "dst-port": str(knock_ports[0]),
         "action": "add-src-to-address-list",
         "address-list": stage1, "address-list-timeout": stage_timeout,
         "comment": f"{ROUTER_RULE_PREFIX}knock1"},
        {**base, "dst-port": str(knock_ports[1]), "src-address-list": stage1,
         "action": "add-src-to-address-list",
         "address-list": stage2, "address-list-timeout": stage_timeout,
         "comment": f"{ROUTER_RULE_PREFIX}knock2"},
        {**base, "dst-port": str(knock_ports[2]), "src-address-list": stage2,
         "action": "add-src-to-address-list",
         "address-list": AUTHORIZED_LIST,
         "address-list-timeout": _hhmmss(timeout_seconds),
         "comment": f"{ROUTER_RULE_PREFIX}knock3"},
    ]
    for port in protected_ports:
        rules.append(
            {**base, "dst-port": str(port), "src-address-list": AUTHORIZED_LIST,
             "action": "accept", "comment": f"{ROUTER_RULE_PREFIX}accept-{port}"}
        )
        rules.append(
            {**base, "dst-port": str(port), "action": "drop",
             "comment": f"{ROUTER_RULE_PREFIX}drop-{port}"}
        )
    return rules


def plan_warnings(knock_ports: list[int], protected_ports: list[int]) -> list[str]:
    """Return human-readable warnings for a plan that is valid but risky."""
    warnings = []
    for port in knock_ports:
        if port in ROUTER_SERVICE_PORTS:
            warnings.append(
                f"Knock port {port} is used by a router service; "
                "choose another password."
            )
    for port in protected_ports:
        if port in LOCKOUT_RISK_PORTS:
            warnings.append(
                f"Port {port} is a management port: it will be unreachable "
                "until a correct knock is sent."
            )
    return warnings


class RouterKnockConfigurator:
    """Installs, inspects and removes PortGuard's knock rules on a router.

    Args:
        api: A RouterOS API object exposing ``get_resource(path)``
             (as returned by ``routeros_api.RouterOsApiPool.get_api()``).
    """

    def __init__(self, api) -> None:
        self._api = api

    @classmethod
    def connect(
        cls, router_ip: str, username: str, password: str, api_port: int = 8728,
    ) -> "RouterKnockConfigurator":
        """Open a RouterOS API connection and wrap it."""
        import routeros_api

        pool = routeros_api.RouterOsApiPool(
            router_ip, username=username, password=password,
            port=api_port, plaintext_login=True,
        )
        return cls(pool.get_api())

    # ------------------------------------------------------------------ #

    def _own_rules(self) -> list[dict]:
        rules = self._api.get_resource(FILTER_PATH).get()
        return [r for r in rules if r.get("comment", "").startswith(ROUTER_RULE_PREFIX)]

    def install(
        self,
        knock_ports: list[int],
        protected_ports: list[int],
        timeout_seconds: int,
        trusted_ip: str | None = None,
    ) -> list[dict]:
        """Replace any previous PortGuard rules with the given plan.

        The new rules are placed above every rule that already exists so
        later rules (for example a default drop) cannot override them.
        """
        rules = build_rules(knock_ports, protected_ports, timeout_seconds, trusted_ip)
        self.remove()

        resource = self._api.get_resource(FILTER_PATH)
        existing = resource.get()
        anchor = existing[0]["id"] if existing else None
        for rule in rules:
            args = dict(rule)
            if anchor is not None:
                args["place-before"] = anchor
            resource.add(**args)
        logger.info("Installed %d PortGuard rules", len(rules))
        return rules

    def remove(self) -> int:
        """Delete every PortGuard rule and its address-list entries."""
        resource = self._api.get_resource(FILTER_PATH)
        own = self._own_rules()
        for rule in own:
            resource.remove(id=rule["id"])

        lists = self._api.get_resource(ADDRESS_LIST_PATH)
        for entry in lists.get():
            if entry.get("list") in _OWN_LISTS:
                lists.remove(id=entry["id"])
        return len(own)

    def status(self) -> list[dict]:
        """Return the PortGuard rules currently installed."""
        return self._own_rules()

    def authorized_clients(self) -> list[dict]:
        """Return the client IPs currently allowed through (with time left)."""
        lists = self._api.get_resource(ADDRESS_LIST_PATH)
        return [
            {"address": e.get("address", ""), "timeout": e.get("timeout", "")}
            for e in lists.get()
            if e.get("list") == AUTHORIZED_LIST
        ]

    def revoke(self, client_ip: str) -> int:
        """Remove *client_ip* from the authorized list (close its access)."""
        lists = self._api.get_resource(ADDRESS_LIST_PATH)
        entries = [
            e for e in lists.get()
            if e.get("list") == AUTHORIZED_LIST and e.get("address") == client_ip
        ]
        for entry in entries:
            lists.remove(id=entry["id"])
        return len(entries)

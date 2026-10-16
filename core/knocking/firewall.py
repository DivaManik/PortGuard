"""Cross-platform firewall management for port knocking.

Provides an abstract interface and concrete implementations for
opening and closing firewall ports for specific client IPs.

Supported backends:
    - Linux: iptables
    - Windows: netsh advfirewall
    - MikroTik: RouterOS via SSH
"""

import logging
import subprocess
import sys
from abc import ABC, abstractmethod

logger = logging.getLogger(__name__)


class FirewallBackend(ABC):
    """Abstract base class for platform-specific firewall manipulation."""

    @abstractmethod
    def open_port(self, port: int, client_ip: str) -> bool:
        """Allow inbound traffic on *port* from *client_ip*.

        Args:
            port: The TCP port number to open.
            client_ip: The remote IP address to allow.

        Returns:
            ``True`` if the rule was applied successfully.
        """

    @abstractmethod
    def close_port(self, port: int, client_ip: str) -> bool:
        """Revoke a previously granted firewall rule.

        Args:
            port: The TCP port number to close.
            client_ip: The remote IP address to revoke.

        Returns:
            ``True`` if the rule was removed successfully.
        """


# ------------------------------------------------------------------ #
#  Linux — iptables
# ------------------------------------------------------------------ #


class IptablesBackend(FirewallBackend):
    """Linux firewall backend using ``iptables``."""

    def _run(self, args: list[str]) -> bool:
        """Execute an iptables command and return success status."""
        try:
            result = subprocess.run(
                args,
                capture_output=True,
                text=True,
                timeout=10,
            )
            if result.returncode != 0:
                logger.error("iptables error: %s", result.stderr.strip())
                return False
            logger.info("iptables OK: %s", " ".join(args))
            return True
        except (subprocess.TimeoutExpired, FileNotFoundError) as exc:
            logger.error("iptables execution failed: %s", exc)
            return False

    def open_port(self, port: int, client_ip: str) -> bool:
        """Insert an ``ACCEPT`` rule at the top of the INPUT chain."""
        return self._run([
            "iptables", "-I", "INPUT", "1",
            "-p", "tcp",
            "-s", client_ip,
            "--dport", str(port),
            "-j", "ACCEPT",
        ])

    def close_port(self, port: int, client_ip: str) -> bool:
        """Delete the matching ``ACCEPT`` rule from the INPUT chain."""
        return self._run([
            "iptables", "-D", "INPUT",
            "-p", "tcp",
            "-s", client_ip,
            "--dport", str(port),
            "-j", "ACCEPT",
        ])


# ------------------------------------------------------------------ #
#  Windows — netsh advfirewall
# ------------------------------------------------------------------ #


class NetshBackend(FirewallBackend):
    """Windows firewall backend using ``netsh advfirewall``."""

    @staticmethod
    def _rule_name(port: int, client_ip: str) -> str:
        """Generate a deterministic rule name for later removal."""
        return f"PortGuard_knock_{client_ip}_{port}"

    def open_port(self, port: int, client_ip: str) -> bool:
        """Add an inbound-allow rule via ``netsh advfirewall``."""
        name = self._rule_name(port, client_ip)
        try:
            result = subprocess.run(
                [
                    "netsh", "advfirewall", "firewall", "add", "rule",
                    f"name={name}",
                    "dir=in",
                    "action=allow",
                    "protocol=tcp",
                    f"localport={port}",
                    f"remoteip={client_ip}",
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if result.returncode != 0:
                logger.error("netsh error: %s", result.stderr.strip())
                return False
            logger.info("netsh rule added: %s", name)
            return True
        except (subprocess.TimeoutExpired, FileNotFoundError) as exc:
            logger.error("netsh execution failed: %s", exc)
            return False

    def close_port(self, port: int, client_ip: str) -> bool:
        """Remove the named rule via ``netsh advfirewall``."""
        name = self._rule_name(port, client_ip)
        try:
            result = subprocess.run(
                [
                    "netsh", "advfirewall", "firewall", "delete", "rule",
                    f"name={name}",
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if result.returncode != 0:
                logger.error("netsh delete error: %s", result.stderr.strip())
                return False
            logger.info("netsh rule removed: %s", name)
            return True
        except (subprocess.TimeoutExpired, FileNotFoundError) as exc:
            logger.error("netsh execution failed: %s", exc)
            return False


# ------------------------------------------------------------------ #
#  MikroTik — RouterOS via SSH
# ------------------------------------------------------------------ #


class MikroTikBackend(FirewallBackend):
    """MikroTik RouterOS firewall backend via SSH.

    Connects to a MikroTik router over SSH and executes RouterOS
    firewall filter commands to allow or revoke access for specific
    client IPs.

    Prerequisites:
        - SSH service must be enabled on the MikroTik router.
        - SSH key-based authentication should be configured so that
          no interactive password prompt is required.

    Args:
        router_ip: IP address of the MikroTik router.
        username: SSH login username (default ``"admin"``).
        ssh_port: SSH port on the router (default ``22``).
    """

    def __init__(
        self,
        router_ip: str,
        username: str = "admin",
        ssh_port: int = 22,
    ) -> None:
        self._router_ip = router_ip
        self._username = username
        self._ssh_port = ssh_port

    @staticmethod
    def _comment(port: int, client_ip: str) -> str:
        """Generate a deterministic comment for rule identification."""
        return f"PortGuard_knock_{client_ip}_{port}"

    def _ssh_run(self, command: str) -> bool:
        """Execute a RouterOS command on the MikroTik router via SSH."""
        try:
            result = subprocess.run(
                [
                    "ssh",
                    "-o", "StrictHostKeyChecking=no",
                    "-o", "ConnectTimeout=10",
                    "-o", "MACs=hmac-sha1",
                    "-o", "HostKeyAlgorithms=+ssh-rsa",
                    "-o", "PubkeyAcceptedAlgorithms=+ssh-rsa",
                    "-p", str(self._ssh_port),
                    f"{self._username}@{self._router_ip}",
                    command,
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if result.returncode != 0:
                logger.error(
                    "MikroTik SSH error: %s", result.stderr.strip(),
                )
                return False
            logger.info("MikroTik SSH OK: %s", command)
            return True
        except (subprocess.TimeoutExpired, FileNotFoundError) as exc:
            logger.error("MikroTik SSH execution failed: %s", exc)
            return False

    def open_port(self, port: int, client_ip: str) -> bool:
        """Add a firewall accept rule on the MikroTik router."""
        comment = self._comment(port, client_ip)
        command = (
            f"/ip firewall filter add chain=input"
            f" protocol=tcp dst-port={port}"
            f" src-address={client_ip}"
            f" action=accept"
            f" comment={comment}"
            f" place-before=0"
        )
        return self._ssh_run(command)

    def close_port(self, port: int, client_ip: str) -> bool:
        """Remove the firewall accept rule from the MikroTik router."""
        comment = self._comment(port, client_ip)
        command = (
            f"/ip firewall filter remove"
            f" [find comment={comment}]"
        )
        return self._ssh_run(command)


# ------------------------------------------------------------------ #
#  MikroTik — RouterOS API
# ------------------------------------------------------------------ #


class MikroTikApiBackend(FirewallBackend):
    """MikroTik firewall backend via RouterOS API (port 8728).

    Lebih reliable dari SSH karena menggunakan API resmi MikroTik.
    Membutuhkan library: pip install routeros-api

    Args:
        router_ip: IP address MikroTik router.
        username: Username login MikroTik (default "admin").
        password: Password login MikroTik.
        api_port: Port RouterOS API (default 8728).
        address_list: Nama address-list di firewall MikroTik.
        rule_timeout: Timeout rule dalam format "HH:MM:SS".
    """

    def __init__(
        self,
        router_ip: str,
        username: str = "admin",
        password: str = "",
        api_port: int = 8728,
        address_list: str = "portguard-authorized",
        rule_timeout: str = "00:01:00",
    ) -> None:
        self._router_ip    = router_ip
        self._username     = username
        self._password     = password
        self._api_port     = api_port
        self._address_list = address_list
        self._rule_timeout = rule_timeout

    def _connect(self):
        """Buat koneksi ke RouterOS API."""
        try:
            import routeros_api
            pool = routeros_api.RouterOsApiPool(
                self._router_ip,
                username=self._username,
                password=self._password,
                port=self._api_port,
                plaintext_login=True,
            )
            return pool.get_api()
        except Exception as exc:
            logger.error("MikroTik API connection failed: %s", exc)
            return None

    def open_port(self, port: int, client_ip: str) -> bool:
        """Tambah IP client ke address-list authorized di MikroTik."""
        api = self._connect()
        if api is None:
            return False
        try:
            resource = api.get_resource('/ip/firewall/address-list')
            resource.add(
                list=self._address_list,
                address=client_ip,
                timeout=self._rule_timeout,
                comment=f"PortGuard knock port {port}",
            )
            logger.info(
                "MikroTik API: added %s to %s (timeout %s)",
                client_ip, self._address_list, self._rule_timeout,
            )
            return True
        except Exception as exc:
            logger.error("MikroTik API open_port failed: %s", exc)
            return False

    def close_port(self, port: int, client_ip: str) -> bool:
        """Hapus IP client dari address-list authorized di MikroTik."""
        api = self._connect()
        if api is None:
            return False
        try:
            resource = api.get_resource('/ip/firewall/address-list')
            entries  = resource.get(list=self._address_list, address=client_ip)
            for entry in entries:
                resource.remove(id=entry['id'])
            logger.info(
                "MikroTik API: removed %s from %s", client_ip, self._address_list,
            )
            return True
        except Exception as exc:
            logger.error("MikroTik API close_port failed: %s", exc)
            return False

    def test_connection(self) -> tuple[bool, str]:
        """Test koneksi ke MikroTik API, return (success, message)."""
        api = self._connect()
        if api is None:
            return False, f"Gagal terhubung ke {self._router_ip}:{self._api_port}"
        try:
            identity = api.get_resource('/system/identity').get()
            name = identity[0].get('name', 'unknown') if identity else 'unknown'
            return True, f"Terhubung ke MikroTik '{name}' ({self._router_ip})"
        except Exception as exc:
            return False, str(exc)


# ------------------------------------------------------------------ #
#  Factory
# ------------------------------------------------------------------ #


def get_firewall_backend() -> FirewallBackend:
    """Return the appropriate firewall backend for the current platform.

    Returns:
        A ``FirewallBackend`` instance suited to the detected OS.

    Raises:
        RuntimeError: If the platform is not supported.
    """
    if sys.platform.startswith("linux"):
        return IptablesBackend()
    if sys.platform == "win32":
        return NetshBackend()
    raise RuntimeError(
        f"Unsupported platform for firewall management: {sys.platform}"
    )

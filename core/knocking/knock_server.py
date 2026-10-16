"""Port Knocking Server implementation.

Listens on a configurable sequence of knock ports.  When a client
connects to the correct ports in the correct order, the server opens
a protected port for that client's IP address via the system firewall,
then automatically revokes access after a configurable timeout.

Threading model
---------------
- One daemon thread per knock port  (socket listener).
- One daemon thread for auto-closing expired firewall rules.
- A shared ``SequenceManager`` (protected by ``threading.Lock``)
  coordinates state across all listener threads.
"""

import logging
import socket
import threading
import time
from typing import Callable

from config.settings import (
    DEFAULT_KNOCK_HOST,
    DEFAULT_KNOCK_SEQUENCE,
    DEFAULT_KNOCK_TIMEOUT,
    DEFAULT_OPEN_PORT,
    KNOCK_STATE_EXPIRY,
)
from core.knocking.firewall import FirewallBackend, get_firewall_backend
from core.knocking.models import KnockSequence
from core.knocking.sequence_manager import SequenceManager

logger = logging.getLogger(__name__)

# Callback: (event_type, client_ip, message)
ServerEventCallback = Callable[[str, str, str], None]


class KnockServer:
    """Port knocking server that listens for knock sequences.

    Args:
        host: Address to bind listener sockets on.
        sequence: The ``KnockSequence`` defining expected ports and target.
        firewall: Firewall backend or list of backends (multi-router support).
                  Auto-detected if ``None``.
        on_event: Optional callback for real-time event reporting.
    """

    def __init__(
        self,
        host: str = DEFAULT_KNOCK_HOST,
        sequence: KnockSequence | None = None,
        firewall: FirewallBackend | list[FirewallBackend] | None = None,
        on_event: ServerEventCallback | None = None,
    ) -> None:
        self._host = host
        self._sequence = sequence or KnockSequence(
            ports=list(DEFAULT_KNOCK_SEQUENCE),
            open_port=DEFAULT_OPEN_PORT,
            timeout=DEFAULT_KNOCK_TIMEOUT,
        )
        if firewall is None:
            self._firewalls = [get_firewall_backend()]
        elif isinstance(firewall, list):
            self._firewalls = firewall
        else:
            self._firewalls = [firewall]
        self._on_event = on_event
        self._running = False
        self._threads: list[threading.Thread] = []

        # Active firewall rules: {client_ip: expiry_timestamp}
        self._active_rules: dict[str, float] = {}
        self._rules_lock = threading.Lock()

        self._manager = SequenceManager(
            sequence=self._sequence,
            state_expiry=KNOCK_STATE_EXPIRY,
            on_sequence_complete=self._on_sequence_complete,
        )

    # ------------------------------------------------------------------ #
    #  Public API
    # ------------------------------------------------------------------ #

    def start(self) -> None:
        """Start all listener threads and the cleanup thread."""
        self._running = True

        for port in self._sequence.ports:
            thread = threading.Thread(
                target=self._listen_on_port,
                args=(port,),
                daemon=True,
                name=f"knock-listener-{port}",
            )
            self._threads.append(thread)
            thread.start()

        cleanup = threading.Thread(
            target=self._cleanup_loop,
            daemon=True,
            name="knock-cleanup",
        )
        self._threads.append(cleanup)
        cleanup.start()

        self._emit(
            "server_start", "",
            f"Knock server listening on ports {self._sequence.ports}, "
            f"protecting port {self._sequence.open_port}",
        )

    def stop(self) -> None:
        """Signal all threads to stop."""
        self._running = False
        self._emit("server_stop", "", "Knock server stopping")

    def wait(self) -> None:
        """Block until the server is stopped (e.g. via KeyboardInterrupt)."""
        try:
            while self._running:
                time.sleep(0.5)
        except KeyboardInterrupt:
            self.stop()

    # ------------------------------------------------------------------ #
    #  Internal — listeners
    # ------------------------------------------------------------------ #

    def _listen_on_port(self, port: int) -> None:
        """Bind and listen on a single knock port.  Runs in its own thread."""
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.settimeout(1.0)  # allows periodic check of self._running
            srv.bind((self._host, port))
            srv.listen(5)
            logger.info("Listening on %s:%d", self._host, port)

            while self._running:
                try:
                    client_sock, (client_ip, _) = srv.accept()
                    client_sock.close()
                    logger.debug(
                        "Knock received from %s on port %d",
                        client_ip, port,
                    )
                    self._manager.register_knock(client_ip, port)
                    self._emit("knock", client_ip, f"Knock on port {port}")
                except socket.timeout:
                    continue
                except OSError:
                    if self._running:
                        logger.exception("Error on port %d listener", port)

    # ------------------------------------------------------------------ #
    #  Internal — sequence completion & firewall
    # ------------------------------------------------------------------ #

    def _on_sequence_complete(self, client_ip: str) -> None:
        """Called by ``SequenceManager`` when a client finishes the sequence."""
        open_port = self._sequence.open_port
        results = []
        for fw in self._firewalls:
            ok = fw.open_port(open_port, client_ip)
            results.append(ok)

        if any(results):
            expiry = time.time() + self._sequence.timeout
            with self._rules_lock:
                self._active_rules[client_ip] = expiry
            success_count = sum(results)
            self._emit(
                "port_opened", client_ip,
                f"Port {open_port} opened on {success_count}/{len(self._firewalls)} router(s) for {self._sequence.timeout}s",
            )
        else:
            self._emit(
                "error", client_ip,
                f"Failed to open port {open_port} on all routers",
            )

        self._manager.reset_client(client_ip)

    # ------------------------------------------------------------------ #
    #  Internal — cleanup loop
    # ------------------------------------------------------------------ #

    def _cleanup_loop(self) -> None:
        """Periodically revoke expired firewall rules."""
        while self._running:
            time.sleep(1.0)
            now = time.time()

            with self._rules_lock:
                expired = [
                    ip for ip, exp in self._active_rules.items()
                    if now >= exp
                ]

            for ip in expired:
                for fw in self._firewalls:
                    fw.close_port(self._sequence.open_port, ip)
                with self._rules_lock:
                    self._active_rules.pop(ip, None)
                self._emit(
                    "port_closed", ip,
                    f"Port {self._sequence.open_port} closed on all routers (timeout)",
                )

    # ------------------------------------------------------------------ #
    #  Internal — event emitter
    # ------------------------------------------------------------------ #

    def _emit(self, event: str, client_ip: str, message: str) -> None:
        """Fire the event callback if one is registered."""
        logger.info("[%s] %s — %s", event, client_ip or "server", message)
        if self._on_event:
            self._on_event(event, client_ip, message)

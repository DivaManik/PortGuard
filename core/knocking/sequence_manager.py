"""Per-client knock sequence state management.

Tracks which step each client IP has reached in the knock sequence,
expires stale state, and determines when a sequence is complete.
All public methods are thread-safe via ``threading.Lock``.
"""

import logging
import threading
import time
from typing import Callable

from core.knocking.models import ClientKnockState, KnockSequence

logger = logging.getLogger(__name__)

# Called with (client_ip,) when a client completes the full sequence.
SequenceCompleteCallback = Callable[[str], None]


class SequenceManager:
    """Thread-safe tracker for per-client knock sequence progress.

    Attributes:
        sequence: The ``KnockSequence`` defining the expected port order.
        state_expiry: Seconds before an incomplete sequence is discarded.
    """

    def __init__(
        self,
        sequence: KnockSequence,
        state_expiry: float = 10.0,
        on_sequence_complete: SequenceCompleteCallback | None = None,
    ) -> None:
        self._sequence = sequence
        self._state_expiry = state_expiry
        self._on_complete = on_sequence_complete
        self._clients: dict[str, ClientKnockState] = {}
        self._lock = threading.Lock()

    @property
    def expected_ports(self) -> list[int]:
        """Return the expected knock port sequence."""
        return list(self._sequence.ports)

    def register_knock(self, client_ip: str, port: int) -> None:
        """Record a knock from *client_ip* on *port*.

        State machine logic (under lock):
            1. If an existing state has expired, discard it first.
            2. Determine the next expected port for this client.
            3. If *port* matches, advance the index.
            4. If the sequence is now complete, mark the state as
               ``completed`` and fire the callback **outside** the lock.
            5. If *port* does not match, reset the client entirely.

        Args:
            client_ip: Source IP address of the knocking client.
            port: The port number that was knocked.
        """
        now = time.time()
        fire_complete = False

        with self._lock:
            state = self._clients.get(client_ip)

            # Expire stale state
            if state and (now - state.last_knock_time) > self._state_expiry:
                logger.debug("Expired stale state for %s", client_ip)
                del self._clients[client_ip]
                state = None

            expected_index = state.current_index if state else 0
            expected_port = self._sequence.ports[expected_index]

            if port == expected_port:
                next_index = expected_index + 1
                total = len(self._sequence.ports)
                logger.info(
                    "Correct knock from %s on port %d (%d/%d)",
                    client_ip, port, next_index, total,
                )

                if next_index >= total:
                    # Full sequence received
                    logger.info(
                        "Knock sequence COMPLETE for %s", client_ip,
                    )
                    self._clients[client_ip] = ClientKnockState(
                        client_ip=client_ip,
                        current_index=next_index,
                        last_knock_time=now,
                        completed=True,
                    )
                    fire_complete = True
                else:
                    self._clients[client_ip] = ClientKnockState(
                        client_ip=client_ip,
                        current_index=next_index,
                        last_knock_time=now,
                    )
            else:
                # Wrong port — reset
                logger.info(
                    "Wrong knock from %s: got port %d, expected %d. "
                    "Resetting.",
                    client_ip, port, expected_port,
                )
                self._clients.pop(client_ip, None)

        # Fire callback OUTSIDE the lock to avoid deadlock
        if fire_complete and self._on_complete:
            self._on_complete(client_ip)

    def reset_client(self, client_ip: str) -> None:
        """Remove all knock state for *client_ip*."""
        with self._lock:
            self._clients.pop(client_ip, None)

    def cleanup_expired(self) -> None:
        """Remove all client states whose last knock is older than expiry."""
        now = time.time()
        with self._lock:
            expired = [
                ip
                for ip, state in self._clients.items()
                if (now - state.last_knock_time) > self._state_expiry
            ]
            for ip in expired:
                del self._clients[ip]
                logger.debug("Cleaned up expired state for %s", ip)

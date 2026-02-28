"""Data models for port knocking operations.

Defines the core data structures used by both the knock server and client:
- KnockStatus: Enum representing possible outcomes of a knock attempt.
- KnockSequence: Configuration for the knock port sequence and target.
- ClientKnockState: Per-client tracking of knock progress on the server.
- KnockResult: Final outcome of a client knock attempt.
"""

import time
from dataclasses import dataclass, field
from enum import Enum


class KnockStatus(Enum):
    """Possible outcomes of a knock sequence attempt.

    SUCCESS     – The full knock sequence was sent/received correctly.
    FAILED      – The knock sequence failed (network error or wrong port).
    IN_PROGRESS – The client is partway through the sequence.
    TIMEOUT     – The sequence was not completed within the allowed window.
    """

    SUCCESS = "success"
    FAILED = "failed"
    IN_PROGRESS = "in_progress"
    TIMEOUT = "timeout"


@dataclass
class KnockSequence:
    """Configuration for a port knocking sequence.

    Attributes:
        ports: Ordered list of ports that must be knocked.
        open_port: The protected port to open on successful knock.
        timeout: Seconds to keep the protected port open after unlock.
    """

    ports: list[int]
    open_port: int = 22
    timeout: float = 60.0


@dataclass
class ClientKnockState:
    """Tracks a single client's progress through a knock sequence.

    The server maintains one instance per client IP.  The state is
    advanced when the correct next port is knocked, and reset entirely
    when an incorrect port is received or the sequence completes.

    Attributes:
        client_ip: The IP address of the knocking client.
        current_index: Number of correct knocks received so far (0-based).
        last_knock_time: Timestamp of the most recent knock.
        completed: Whether the full sequence has been completed.
    """

    client_ip: str
    current_index: int = 0
    last_knock_time: float = field(default_factory=time.time)
    completed: bool = False


@dataclass
class KnockResult:
    """Outcome of a knock client sending a full sequence.

    Attributes:
        target: The target host that was knocked.
        sequence: The ports in the knock sequence.
        status: Whether the knock succeeded or failed.
        duration: Wall-clock time for the knock attempt in seconds.
        message: Human-readable description of the outcome.
    """

    target: str
    sequence: list[int]
    status: KnockStatus
    duration: float = 0.0
    message: str = ""

"""Data models for port knocking operations.

Defines the data structures used by the knock client:
- KnockStatus: Enum representing possible outcomes of a knock attempt.
- KnockResult: Final outcome of a client knock attempt.
"""

from dataclasses import dataclass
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

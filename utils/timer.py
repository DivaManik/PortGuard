"""Timing utilities for measuring scan duration."""

import time


class ScanTimer:
    """Context manager that measures elapsed time in seconds.

    Usage:
        with ScanTimer() as timer:
            do_scan()
        print(f"Scan took {timer.elapsed:.2f}s")
    """

    def __init__(self) -> None:
        self._start: float = 0.0
        self._end: float = 0.0

    @property
    def elapsed(self) -> float:
        """Elapsed time in seconds."""
        if self._end > 0:
            return self._end - self._start
        if self._start > 0:
            return time.perf_counter() - self._start
        return 0.0

    def __enter__(self) -> "ScanTimer":
        self._start = time.perf_counter()
        return self

    def __exit__(self, *args: object) -> None:
        self._end = time.perf_counter()

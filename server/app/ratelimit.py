"""A small in-memory throttle for the endpoints an attacker would hammer.

Why in memory: the API runs as one process (Render web service), so a shared store such as
Redis would be extra infrastructure for no benefit. If the API is ever scaled to several
instances each one counts separately, which still blunts guessing; move this to Redis then.

Two limits, both per client IP:
* failed authentication (HTTP 401): stops guessing of agent / org tokens and login tokens;
* registration attempts: stops mass creation of machines with a leaked invite token.
Successful requests never count against the failure limit, so a big fleet behind one office IP
sending inventories is unaffected.
"""

from __future__ import annotations

import time
from collections import deque

_MAX_TRACKED_KEYS = 20_000  # memory ceiling: forget the oldest keys beyond this


class SlidingWindow:
    def __init__(self, limit: int, window_seconds: float):
        self.limit = limit
        self.window = window_seconds
        self._hits: dict[str, deque[float]] = {}

    def _prune(self, key: str, now: float) -> deque[float]:
        q = self._hits.setdefault(key, deque())
        cutoff = now - self.window
        while q and q[0] <= cutoff:
            q.popleft()
        if not q:
            self._hits.pop(key, None)
            return deque()
        return q

    def count(self, key: str, now: float | None = None) -> int:
        return len(self._prune(key, now if now is not None else time.monotonic()))

    def blocked(self, key: str, now: float | None = None) -> bool:
        return self.count(key, now) >= self.limit

    def hit(self, key: str, now: float | None = None) -> None:
        now = now if now is not None else time.monotonic()
        q = self._prune(key, now)
        q.append(now)
        self._hits[key] = q
        if len(self._hits) > _MAX_TRACKED_KEYS:
            for stale in list(self._hits)[: len(self._hits) - _MAX_TRACKED_KEYS]:
                self._hits.pop(stale, None)

    def retry_after(self, key: str, now: float | None = None) -> int:
        now = now if now is not None else time.monotonic()
        q = self._prune(key, now)
        return max(1, int(q[0] + self.window - now) + 1) if q else 1

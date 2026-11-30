"""Runtime state: replay protection, rate limiting, spend tracking.

All three are in-memory and per-process. For multi-node deployments
these move to Redis with identical semantics; interfaces stay stable.
"""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone


class NonceCache:
    """Remembers signature nonces to defeat replay attacks."""

    def __init__(self, ttl_seconds: int = 600):
        self.ttl = ttl_seconds
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()

    def is_replay(self, nonce: str) -> bool:
        """Record the nonce; return True if it was already seen."""
        now = time.time()
        with self._lock:
            # prune expired entries opportunistically
            if len(self._seen) > 10_000:
                self._seen = {n: t for n, t in self._seen.items() if now - t < self.ttl}
            if nonce in self._seen and now - self._seen[nonce] < self.ttl:
                return True
            self._seen[nonce] = now
            return False


class RateLimiter:
    """Sliding one-minute window per key."""

    def __init__(self):
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key: str, limit_per_minute: int) -> tuple[bool, int]:
        """Record a hit; return (within_limit, hits_in_window)."""
        now = time.time()
        with self._lock:
            window = self._hits[key]
            while window and now - window[0] > 60:
                window.popleft()
            window.append(now)
            count = len(window)
            return count <= limit_per_minute, count


class SpendLedger:
    """Cumulative spend per agent per UTC day."""

    def __init__(self):
        self._totals: dict[tuple[str, str], float] = defaultdict(float)
        self._lock = threading.Lock()

    @staticmethod
    def _today() -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%d")

    def spent_today(self, agent_id: str) -> float:
        with self._lock:
            return self._totals[(agent_id, self._today())]

    def record(self, agent_id: str, amount: float) -> None:
        if not agent_id or amount <= 0:
            return
        with self._lock:
            self._totals[(agent_id, self._today())] += amount

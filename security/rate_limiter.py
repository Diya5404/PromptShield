"""
security/rate_limiter.py
------------------------
Thread-safe sliding-window rate limiter keyed by client IP and route bucket.
"""

import threading
import time
from collections import defaultdict, deque


class SlidingWindowRateLimiter:
    def __init__(self, window_seconds: int = 60):
        self.window_seconds = window_seconds
        self._buckets = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key: str, limit: int) -> tuple:
        """
        Records a hit for `key` if under `limit`.
        Returns (allowed: bool, remaining: int, retry_after_seconds: int).
        """
        if limit <= 0:
            return True, 9999, 0
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            q = self._buckets[key]
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= limit:
                retry_after = max(1, int(self.window_seconds - (now - q[0])) + 1)
                return False, 0, retry_after
            q.append(now)
            return True, max(0, limit - len(q)), 0

    def reset(self):
        with self._lock:
            self._buckets.clear()


rate_limiter = SlidingWindowRateLimiter(window_seconds=60)

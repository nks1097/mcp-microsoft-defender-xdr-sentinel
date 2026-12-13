"""Per-service asynchronous sliding-window rate limiter."""

from __future__ import annotations

import asyncio
import time
from collections import defaultdict, deque


class AsyncRateLimiter:
    """Limits request rate per upstream service to avoid API throttling."""

    def __init__(self, requests_per_minute: int = 60) -> None:
        self._limit = max(1, requests_per_minute)
        self._window_seconds = 60.0
        self._timestamps: dict[str, deque[float]] = defaultdict(deque)
        self._locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)

    async def acquire(self, service_key: str) -> None:
        """Wait if necessary until a request slot is available for the given service."""
        lock = self._locks[service_key]
        async with lock:
            now = time.monotonic()
            queue = self._timestamps[service_key]
            cutoff = now - self._window_seconds
            while queue and queue[0] <= cutoff:
                queue.popleft()

            if len(queue) >= self._limit:
                sleep_for = (queue[0] + self._window_seconds) - now
                if sleep_for > 0:
                    await asyncio.sleep(sleep_for)
                now = time.monotonic()
                cutoff = now - self._window_seconds
                while queue and queue[0] <= cutoff:
                    queue.popleft()

            queue.append(now)

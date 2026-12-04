"""Asyncio session concurrency and per-IP sliding-window rate limiter."""

from __future__ import annotations

import asyncio
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from typing import AsyncIterator

from honeypot.config import LimitsConfig


class RateLimiter:
    """Enforces max concurrent sessions and per-IP connections/minute."""

    def __init__(self, limits: LimitsConfig) -> None:
        self.limits = limits
        self._lock = asyncio.Lock()
        self._active_sessions = 0
        self._ip_timestamps: dict[str, deque[float]] = defaultdict(deque)

    @property
    def active_sessions(self) -> int:
        return self._active_sessions

    async def try_acquire(self, source_ip: str) -> tuple[bool, str | None]:
        """Attempt to reserve a session slot for source_ip."""
        now = time.monotonic()
        cutoff = now - 60.0

        async with self._lock:
            if self._active_sessions >= self.limits.max_concurrent_sessions:
                return False, "max_concurrent_sessions"

            history = self._ip_timestamps[source_ip]
            while history and history[0] < cutoff:
                history.popleft()

            if len(history) >= self.limits.max_connections_per_ip_per_min:
                return False, "ip_rate_limit"

            # Evict stale IPs periodically to bound memory
            if len(self._ip_timestamps) > 4096:
                stale = [
                    ip
                    for ip, dq in self._ip_timestamps.items()
                    if not dq or dq[-1] < cutoff
                ]
                for ip in stale:
                    del self._ip_timestamps[ip]

            history.append(now)
            self._active_sessions += 1
            return True, None

    async def release(self) -> None:
        """Release a previously reserved session slot."""
        async with self._lock:
            if self._active_sessions > 0:
                self._active_sessions -= 1

    @asynccontextmanager
    async def session_slot(self, source_ip: str) -> AsyncIterator[tuple[bool, str | None]]:
        """Context manager that acquires on entry and releases on exit if acquired."""
        allowed, reason = await self.try_acquire(source_ip)
        try:
            yield allowed, reason
        finally:
            if allowed:
                await self.release()

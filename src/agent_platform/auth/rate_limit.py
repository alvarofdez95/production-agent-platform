"""Sliding-window rate limiters (in-memory async and Valkey/Redis protocol)."""

from __future__ import annotations

import asyncio
import math
import secrets
import time
from collections import deque
from collections.abc import Callable
from typing import Protocol

from pydantic import BaseModel, ConfigDict


class RateLimitDecision(BaseModel):
    """Outcome of evaluating a sliding-window rate limit check."""

    model_config = ConfigDict(frozen=True)

    allowed: bool
    limit: int
    remaining: int
    reset_after_seconds: int
    retry_after_seconds: int


class RateLimiter(Protocol):
    """Async sliding-window rate limiter interface."""

    async def check(self, key: str, *, limit: int, window_seconds: int) -> RateLimitDecision: ...


class InMemorySlidingWindowRateLimiter:
    """Exact sliding-window rate limiter safe for concurrent async tasks."""

    def __init__(self, *, clock: Callable[[], float] | None = None) -> None:
        self._clock: Callable[[], float] = clock or time.monotonic
        self._buckets: dict[str, deque[float]] = {}
        self._lock = asyncio.Lock()

    async def check(self, key: str, *, limit: int, window_seconds: int) -> RateLimitDecision:
        """Record a request if under quota, or return a denial with retry delay."""
        if limit <= 0 or window_seconds <= 0:
            raise ValueError("limit and window_seconds must be positive")

        async with self._lock:
            now = self._clock()
            cutoff = now - float(window_seconds)
            bucket = self._buckets.setdefault(key, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= limit:
                oldest = bucket[0]
                retry_after = max(1, math.ceil((oldest + float(window_seconds)) - now))
                return RateLimitDecision(
                    allowed=False,
                    limit=limit,
                    remaining=0,
                    reset_after_seconds=retry_after,
                    retry_after_seconds=retry_after,
                )

            bucket.append(now)
            oldest = bucket[0]
            reset_after = max(1, math.ceil((oldest + float(window_seconds)) - now))
            return RateLimitDecision(
                allowed=True,
                limit=limit,
                remaining=limit - len(bucket),
                reset_after_seconds=reset_after,
                retry_after_seconds=0,
            )

    async def clear(self) -> None:
        """Reset all tracked rate-limit buckets."""
        async with self._lock:
            self._buckets.clear()


class AsyncRedisProtocol(Protocol):
    """Minimal async Redis/Valkey sorted-set subset required for rate limiting."""

    async def zremrangebyscore(self, name: str, min: float | str, max: float | str) -> int: ...

    async def zcard(self, name: str) -> int: ...

    async def zrange(
        self, name: str, start: int, end: int, *, withscores: bool = False
    ) -> list[tuple[bytes | str, float]]: ...

    async def zadd(self, name: str, mapping: dict[str, float]) -> int: ...

    async def expire(self, name: str, time: int) -> bool: ...


class RedisSlidingWindowRateLimiter:
    """Sliding-window rate limiter backed by Valkey/Redis sorted sets."""

    def __init__(
        self,
        client: AsyncRedisProtocol,
        *,
        key_prefix: str = "pap:ratelimit",
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._client = client
        self._key_prefix = key_prefix
        self._clock: Callable[[], float] = clock or time.time

    async def check(self, key: str, *, limit: int, window_seconds: int) -> RateLimitDecision:
        """Evaluate and record sliding-window requests in Valkey/Redis."""
        if limit <= 0 or window_seconds <= 0:
            raise ValueError("limit and window_seconds must be positive")

        redis_key = f"{self._key_prefix}:{key}"
        now = self._clock()
        cutoff = now - float(window_seconds)
        await self._client.zremrangebyscore(redis_key, "-inf", cutoff)
        current_count = await self._client.zcard(redis_key)

        if current_count >= limit:
            oldest_items = await self._client.zrange(redis_key, 0, 0, withscores=True)
            oldest_score = oldest_items[0][1] if oldest_items else now
            retry_after = max(1, math.ceil((oldest_score + float(window_seconds)) - now))
            return RateLimitDecision(
                allowed=False,
                limit=limit,
                remaining=0,
                reset_after_seconds=retry_after,
                retry_after_seconds=retry_after,
            )

        member = f"{now:.6f}:{secrets.token_hex(4)}"
        await self._client.zadd(redis_key, {member: now})
        await self._client.expire(redis_key, window_seconds + 1)
        remaining = max(0, limit - (current_count + 1))
        return RateLimitDecision(
            allowed=True,
            limit=limit,
            remaining=remaining,
            reset_after_seconds=window_seconds,
            retry_after_seconds=0,
        )

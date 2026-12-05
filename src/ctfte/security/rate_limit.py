"""Rate limiting: a small backend protocol plus a bounded in-memory sliding-window backend.

Known limitations (also in docs/security.md) - read before relying on it:

* The default backend is **per process**. With N worker processes/replicas the effective limit is up
  to N x the configured value, and a restart resets all counters. It is a fairness/abuse guard, not a
  precise global quota.
* Identity is the client IP. Behind a reverse proxy every client shares the proxy address unless
  ``CTFTE_TRUSTED_PROXIES`` is configured (see ``security/client_ip.py``); the limiter never trusts
  ``X-Forwarded-For`` from untrusted peers.
* State is bounded (LRU, ``max_keys``): flooding with many distinct identities evicts the *oldest*
  identities, it can never exhaust memory. Under such a flood the evicted identities start fresh, i.e.
  the limiter degrades towards "allow" rather than failing closed.

Multi-instance deployments: implement ``RateLimitBackend`` on top of a shared store (e.g. Redis
``INCR``+``EXPIRE`` or a sorted set) and pass it to ``RateLimiter``. No shared store is bundled on
purpose: it would be mandatory infrastructure for a single-node lab.
"""
from __future__ import annotations

import math
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class RateLimitDecision:
    allowed: bool
    limit: int
    remaining: int
    retry_after_s: int  # 0 when allowed; otherwise whole seconds until a slot frees up


class RateLimitBackend(Protocol):
    def hit(self, key: str, limit: int, window_s: float) -> RateLimitDecision:
        """Record one request for ``key`` if allowed and report the decision."""

    def peek(self, key: str, limit: int, window_s: float) -> RateLimitDecision:
        """Report the decision WITHOUT recording a request."""


class InMemorySlidingWindowBackend:
    """Sliding-window log with LRU eviction. Thread-safe (one lock; operations are O(window hits))."""

    def __init__(self, max_keys: int = 50_000, clock=time.monotonic) -> None:
        self._hits: OrderedDict[str, deque[float]] = OrderedDict()
        self._max_keys = max_keys
        self._clock = clock
        self._lock = threading.Lock()

    def _decide(self, q: deque[float], now: float, limit: int, window_s: float) -> RateLimitDecision:
        while q and now - q[0] >= window_s:
            q.popleft()
        if len(q) >= limit:
            return RateLimitDecision(False, limit, 0, max(1, math.ceil(window_s - (now - q[0]))))
        return RateLimitDecision(True, limit, limit - len(q), 0)

    def hit(self, key: str, limit: int, window_s: float) -> RateLimitDecision:
        now = self._clock()
        with self._lock:
            q = self._hits.get(key)
            if q is None:
                q = self._hits[key] = deque()
                while len(self._hits) > self._max_keys:
                    self._hits.popitem(last=False)  # evict least recently used identity
            else:
                self._hits.move_to_end(key)
            d = self._decide(q, now, limit, window_s)
            if d.allowed:
                q.append(now)
                return RateLimitDecision(True, limit, d.remaining - 1, 0)
            return d

    def peek(self, key: str, limit: int, window_s: float) -> RateLimitDecision:
        now = self._clock()
        with self._lock:
            q = self._hits.get(key)
            return self._decide(q if q is not None else deque(), now, limit, window_s)

    def __len__(self) -> int:
        return len(self._hits)


class RateLimiter:
    """``limit`` requests per ``window_s`` seconds per key. ``limit <= 0`` disables the limiter."""

    def __init__(self, limit_per_minute: int, *, window_s: float = 60.0, backend: RateLimitBackend | None = None, max_keys: int = 50_000) -> None:
        self.limit = limit_per_minute
        self.window_s = window_s
        self.backend: RateLimitBackend = backend if backend is not None else InMemorySlidingWindowBackend(max_keys=max_keys)

    @property
    def enabled(self) -> bool:
        return self.limit > 0

    def check(self, key: str) -> RateLimitDecision:
        if not self.enabled:
            return RateLimitDecision(True, 0, 0, 0)
        return self.backend.hit(key, self.limit, self.window_s)

    def peek(self, key: str) -> RateLimitDecision:
        if not self.enabled:
            return RateLimitDecision(True, 0, 0, 0)
        return self.backend.peek(key, self.limit, self.window_s)

    def allow(self, key: str) -> bool:  # backwards-compatible helper
        return self.check(key).allowed

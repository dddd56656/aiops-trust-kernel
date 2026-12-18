"""Thread-safe resilience primitives: TokenBucketLimiter, CircuitBreaker, retry, and Bulkhead."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import contextmanager
import functools
import random
import threading
import time
from typing import Any, Iterator, ParamSpec, TypeVar

from .outbox import compute_backoff_seconds

P = ParamSpec("P")
T = TypeVar("T")


class RateLimitExceededError(RuntimeError):
    """Raised when a ``TokenBucketLimiter`` denies a request."""

    def __init__(self, key: str, retry_after_s: float) -> None:
        self.key = key
        self.retry_after_s = float(retry_after_s)
        super().__init__(f"Rate limit exceeded for key '{key}' (retry after {self.retry_after_s:.3f}s)")


class CircuitBreakerOpenError(RuntimeError):
    """Raised when a call is rejected because the circuit breaker is OPEN or probe-saturated."""


class BulkheadFullError(RuntimeError):
    """Raised when all concurrency slots of a ``Bulkhead`` are occupied."""


class TokenBucketLimiter:
    """Thread-safe per-key token-bucket rate limiter with bounded key cardinality."""

    def __init__(
        self,
        rate_per_sec: float = 50.0,
        burst: int = 100,
        *,
        max_keys: int = 10_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if rate_per_sec <= 0 or burst < 1:
            raise ValueError("rate_per_sec must be > 0 and burst >= 1")
        if max_keys < 1:
            raise ValueError("max_keys must be >= 1")
        self.rate = float(rate_per_sec)
        self.burst = float(burst)
        self.max_keys = int(max_keys)
        self._clock = clock
        self._lock = threading.Lock()
        # key -> (tokens, last_ts)
        self._buckets: dict[str, tuple[float, float]] = {}

    def allow(self, key: str = "default", cost: float = 1.0) -> tuple[bool, float]:
        """Attempt to consume ``cost`` tokens. Returns ``(allowed, retry_after_seconds)``."""
        if cost <= 0:
            raise ValueError("cost must be > 0")
        now = self._clock()
        with self._lock:
            if key not in self._buckets and len(self._buckets) >= self.max_keys:
                oldest_key = min(self._buckets.items(), key=lambda item: item[1][1])[0]
                self._buckets.pop(oldest_key, None)

            tokens, last_ts = self._buckets.get(key, (self.burst, now))
            elapsed = max(0.0, now - last_ts)
            tokens = min(self.burst, tokens + elapsed * self.rate)
            if tokens >= cost:
                self._buckets[key] = (tokens - cost, now)
                return True, 0.0
            deficit = cost - tokens
            retry_after = deficit / self.rate
            self._buckets[key] = (tokens, now)
            return False, round(retry_after, 6)

    def consume_or_raise(self, key: str = "default", cost: float = 1.0) -> None:
        allowed, retry_after = self.allow(key, cost=cost)
        if not allowed:
            raise RateLimitExceededError(key, retry_after)

    def tracked_keys(self) -> int:
        with self._lock:
            return len(self._buckets)

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


class CircuitBreaker:
    """Thread-safe circuit breaker implementing ``CLOSED -> OPEN -> HALF_OPEN -> CLOSED``."""

    STATE_CODES: dict[str, int] = {"CLOSED": 0, "HALF_OPEN": 1, "OPEN": 2}

    def __init__(
        self,
        name: str = "downstream",
        *,
        failure_threshold: int = 3,
        recovery_timeout_s: float = 15.0,
        half_open_max_calls: int = 1,
        half_open_success_threshold: int = 1,
        expected_exceptions: tuple[type[BaseException], ...] = (Exception,),
        on_state_change: Callable[[str, str, str], None] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if failure_threshold < 1 or recovery_timeout_s < 0 or half_open_max_calls < 1 or half_open_success_threshold < 1:
            raise ValueError("Invalid circuit breaker threshold or timeout")
        self.name = name
        self.failure_threshold = int(failure_threshold)
        self.recovery_timeout_s = float(recovery_timeout_s)
        self.half_open_max_calls = int(half_open_max_calls)
        self.half_open_success_threshold = int(half_open_success_threshold)
        self.expected_exceptions = expected_exceptions
        self._on_state_change = on_state_change
        self._clock = clock
        self._lock = threading.Lock()
        self._state = "CLOSED"
        self._consecutive_failures = 0
        self._half_open_successes = 0
        self._half_open_inflight = 0
        self._opened_at = 0.0

    def _transition_locked(self, new_state: str) -> tuple[str, str] | None:
        if self._state == new_state:
            return None
        old = self._state
        self._state = new_state
        return (old, new_state)

    def _emit_transition(self, transition: tuple[str, str] | None) -> None:
        if transition is not None and self._on_state_change is not None:
            self._on_state_change(self.name, transition[0], transition[1])

    @property
    def state(self) -> str:
        transition: tuple[str, str] | None = None
        with self._lock:
            if self._state == "OPEN" and (self._clock() - self._opened_at) >= self.recovery_timeout_s:
                self._half_open_inflight = 0
                self._half_open_successes = 0
                transition = self._transition_locked("HALF_OPEN")
            current = self._state
        self._emit_transition(transition)
        return current

    def state_numeric(self) -> int:
        return self.STATE_CODES[self.state]

    def before_call(self) -> None:
        transition: tuple[str, str] | None = None
        with self._lock:
            now = self._clock()
            if self._state == "OPEN":
                if (now - self._opened_at) >= self.recovery_timeout_s:
                    self._half_open_inflight = 0
                    self._half_open_successes = 0
                    transition = self._transition_locked("HALF_OPEN")
                else:
                    raise CircuitBreakerOpenError(f"Circuit breaker '{self.name}' is OPEN")
            if self._state == "HALF_OPEN":
                if self._half_open_inflight >= self.half_open_max_calls:
                    raise CircuitBreakerOpenError(f"Circuit breaker '{self.name}' HALF_OPEN probe in flight")
                self._half_open_inflight += 1
        self._emit_transition(transition)

    def record_success(self) -> None:
        transition: tuple[str, str] | None = None
        with self._lock:
            if self._state == "HALF_OPEN":
                self._half_open_inflight = max(0, self._half_open_inflight - 1)
                self._half_open_successes += 1
                if self._half_open_successes >= self.half_open_success_threshold:
                    self._consecutive_failures = 0
                    self._half_open_successes = 0
                    self._half_open_inflight = 0
                    transition = self._transition_locked("CLOSED")
            else:
                self._consecutive_failures = 0
        self._emit_transition(transition)

    def record_failure(self) -> None:
        transition: tuple[str, str] | None = None
        with self._lock:
            self._consecutive_failures += 1
            if self._state == "HALF_OPEN":
                self._half_open_inflight = max(0, self._half_open_inflight - 1)
                self._half_open_successes = 0
                self._opened_at = self._clock()
                transition = self._transition_locked("OPEN")
            elif self._state == "CLOSED" and self._consecutive_failures >= self.failure_threshold:
                self._opened_at = self._clock()
                transition = self._transition_locked("OPEN")
        self._emit_transition(transition)

    def call(self, fn: Callable[[], T]) -> T:
        self.before_call()
        try:
            result = fn()
        except BaseException as exc:
            if isinstance(exc, self.expected_exceptions):
                self.record_failure()
            else:
                # Non-monitored exceptions release any half-open probe slot without tripping
                with self._lock:
                    if self._state == "HALF_OPEN":
                        self._half_open_inflight = max(0, self._half_open_inflight - 1)
            raise
        self.record_success()
        return result

    def protect(self, fn: Callable[P, T]) -> Callable[P, T]:
        """Decorator protecting ``fn`` with this circuit breaker."""

        @functools.wraps(fn)
        def wrapper(*args: P.args, **kwargs: P.kwargs) -> T:
            return self.call(lambda: fn(*args, **kwargs))

        return wrapper


def retry(
    *,
    max_attempts: int = 3,
    base_delay_s: float = 0.05,
    max_delay_s: float = 2.0,
    jitter_ratio: float = 0.2,
    retry_on: tuple[type[BaseException], ...] = (Exception,),
    sleep_fn: Callable[[float], None] = time.sleep,
    rng: random.Random | None = None,
    on_retry: Callable[[int, BaseException, float], None] | None = None,
) -> Callable[[Callable[P, T]], Callable[P, T]]:
    """Decorator retrying transient failures with bounded exponential backoff + jitter."""
    if max_attempts < 1:
        raise ValueError("max_attempts must be >= 1")

    def decorator(fn: Callable[P, T]) -> Callable[P, T]:
        @functools.wraps(fn)
        def wrapper(*args: P.args, **kwargs: P.kwargs) -> T:
            attempt = 0
            while True:
                attempt += 1
                try:
                    return fn(*args, **kwargs)
                except retry_on as exc:
                    if attempt >= max_attempts:
                        raise
                    delay = compute_backoff_seconds(
                        attempt,
                        base_seconds=base_delay_s,
                        max_seconds=max_delay_s,
                        jitter_ratio=jitter_ratio,
                        rng=rng,
                    )
                    if on_retry is not None:
                        on_retry(attempt, exc, delay)
                    if delay > 0:
                        sleep_fn(delay)

        return wrapper

    return decorator


class Bulkhead:
    """Thread-safe bounded concurrency bulkhead backed by ``BoundedSemaphore``."""

    def __init__(self, max_concurrent: int, *, name: str = "bulkhead") -> None:
        if max_concurrent < 1:
            raise ValueError("max_concurrent must be >= 1")
        self.name = name
        self.max_concurrent = int(max_concurrent)
        self._sem = threading.BoundedSemaphore(self.max_concurrent)
        self._lock = threading.Lock()
        self._active = 0
        self._peak_active = 0
        self._accepted = 0
        self._rejected = 0

    @contextmanager
    def acquire(self, *, timeout_s: float = 0.0) -> Iterator[None]:
        acquired = (
            self._sem.acquire(blocking=False)
            if timeout_s <= 0
            else self._sem.acquire(blocking=True, timeout=float(timeout_s))
        )
        if not acquired:
            with self._lock:
                self._rejected += 1
            raise BulkheadFullError(
                f"Bulkhead '{self.name}' saturated (max_concurrent={self.max_concurrent})"
            )
        with self._lock:
            self._active += 1
            self._accepted += 1
            if self._active > self._peak_active:
                self._peak_active = self._active
        try:
            yield
        finally:
            with self._lock:
                self._active -= 1
            self._sem.release()

    def call(self, fn: Callable[[], T], *, timeout_s: float = 0.0) -> T:
        with self.acquire(timeout_s=timeout_s):
            return fn()

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "max_concurrent": self.max_concurrent,
                "active": self._active,
                "peak_active": self._peak_active,
                "accepted": self._accepted,
                "rejected": self._rejected,
            }

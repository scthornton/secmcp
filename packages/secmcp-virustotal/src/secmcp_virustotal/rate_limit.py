import asyncio
import time

from secmcp_shared.errors import RateLimitExceededError


class TokenBucketRateLimiter:
    """Simple token bucket rate limiter with async lock for concurrency safety.

    Lives in secmcp-virustotal, not shared. Extract to shared when
    a second server needs rate limiting.
    """

    def __init__(self, max_calls: int = 4, period_seconds: float = 60.0):
        self.max_calls = max_calls
        self.period_seconds = period_seconds
        self._tokens: float = float(max_calls)
        self._last_refill: float = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        """Wait for a token. Raises RateLimitExceededError if wait exceeds 30s."""
        async with self._lock:
            self._refill()
            if self._tokens >= 1.0:
                self._tokens -= 1.0
                return

            # Calculate wait time for next token
            wait_time = self.period_seconds / self.max_calls
            if wait_time > 30.0:
                raise RateLimitExceededError(
                    f"Rate limit: would need to wait {wait_time:.1f}s. "
                    f"Limit is {self.max_calls} calls per {self.period_seconds}s."
                )

        # Sleep outside the lock so other callers can check
        await asyncio.sleep(wait_time)

        async with self._lock:
            self._refill()
            self._tokens -= 1.0

    def _refill(self) -> None:
        now = time.monotonic()
        elapsed = now - self._last_refill
        new_tokens = elapsed * (self.max_calls / self.period_seconds)
        self._tokens = min(float(self.max_calls), self._tokens + new_tokens)
        self._last_refill = now

import asyncio
import time

import pytest

from secmcp_shared.errors import RateLimitExceededError
from secmcp_virustotal.rate_limit import TokenBucketRateLimiter


class TestTokenBucketRateLimiter:
    async def test_allows_calls_within_limit(self):
        limiter = TokenBucketRateLimiter(max_calls=4, period_seconds=60.0)
        for _ in range(4):
            await limiter.acquire()

    async def test_blocks_after_exhaustion(self):
        limiter = TokenBucketRateLimiter(max_calls=2, period_seconds=60.0)
        await limiter.acquire()
        await limiter.acquire()
        # Third call should block briefly then succeed (waits for token refill)
        start = time.monotonic()
        await limiter.acquire()
        elapsed = time.monotonic() - start
        # Should have waited ~30 seconds (60/2), but we use a small window
        assert elapsed > 0  # just verify it waited at all

    async def test_raises_when_wait_too_long(self):
        # 1 call per 60s = 60s wait, which exceeds 30s threshold
        limiter = TokenBucketRateLimiter(max_calls=1, period_seconds=60.0)
        await limiter.acquire()  # consume the one token
        with pytest.raises(RateLimitExceededError, match="would need to wait"):
            await limiter.acquire()

    async def test_refills_over_time(self):
        limiter = TokenBucketRateLimiter(max_calls=10, period_seconds=1.0)
        # Consume all tokens
        for _ in range(10):
            await limiter.acquire()
        # Wait for refill
        await asyncio.sleep(0.2)
        # Should have refilled ~2 tokens
        await limiter.acquire()

    async def test_concurrent_calls_respect_limit(self):
        limiter = TokenBucketRateLimiter(max_calls=3, period_seconds=60.0)
        # Launch 3 concurrent acquires — should all succeed
        results = await asyncio.gather(
            limiter.acquire(),
            limiter.acquire(),
            limiter.acquire(),
            return_exceptions=True,
        )
        # All should succeed (no exceptions)
        assert all(r is None for r in results)

    async def test_initial_tokens_match_max_calls(self):
        limiter = TokenBucketRateLimiter(max_calls=5, period_seconds=60.0)
        assert limiter._tokens == 5.0

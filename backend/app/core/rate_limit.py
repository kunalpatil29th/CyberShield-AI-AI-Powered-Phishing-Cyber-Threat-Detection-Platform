"""In-memory sliding-window rate limiting middleware for FastAPI."""

from __future__ import annotations

from collections import defaultdict, deque
import math
import threading
import time

from fastapi import Request, status
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware


class SlidingWindowRateLimiter:
    """Thread-safe per-client sliding-window request counter."""

    def __init__(self, *, max_requests: int, window_seconds: int) -> None:
        self.max_requests = max(1, max_requests)
        self.window_seconds = max(1, window_seconds)
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key: str) -> tuple[bool, int, int]:
        """Return (allowed, remaining, retry_after_seconds)."""
        now = time.monotonic()
        cutoff = now - self.window_seconds

        with self._lock:
            bucket = self._buckets[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self.max_requests:
                retry_after = max(1, math.ceil(self.window_seconds - (now - bucket[0])))
                return False, 0, retry_after

            bucket.append(now)
            remaining = max(0, self.max_requests - len(bucket))
            return True, remaining, 0


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Apply sliding-window rate limits to API endpoints."""

    def __init__(
        self,
        app,
        *,
        enabled: bool = True,
        default_requests: int = 120,
        default_window_seconds: int = 60,
        auth_requests: int = 20,
        auth_window_seconds: int = 60,
    ) -> None:
        super().__init__(app)
        self.enabled = enabled
        self.default_limiter = SlidingWindowRateLimiter(
            max_requests=default_requests,
            window_seconds=default_window_seconds,
        )
        self.auth_limiter = SlidingWindowRateLimiter(
            max_requests=auth_requests,
            window_seconds=auth_window_seconds,
        )

    @staticmethod
    def _client_key(request: Request) -> str:
        forwarded_for = request.headers.get("x-forwarded-for")
        if forwarded_for:
            return forwarded_for.split(",")[0].strip()
        return request.client.host if request.client else "unknown"

    async def dispatch(self, request: Request, call_next):
        if not self.enabled or request.method == "OPTIONS" or request.url.path in {
            "/api/v1/health",
            "/docs",
            "/redoc",
            "/openapi.json",
        }:
            return await call_next(request)

        client_ip = self._client_key(request)
        is_auth_path = request.url.path.startswith("/api/v1/auth/")
        limiter = self.auth_limiter if is_auth_path else self.default_limiter
        bucket_key = f"{'auth' if is_auth_path else 'api'}:{client_ip}"

        allowed, remaining, retry_after = limiter.check(bucket_key)
        if not allowed:
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={"detail": "Rate limit exceeded. Please retry later."},
                headers={
                    "Retry-After": str(retry_after),
                    "X-RateLimit-Limit": str(limiter.max_requests),
                    "X-RateLimit-Remaining": "0",
                },
            )

        response = await call_next(request)
        response.headers["X-RateLimit-Limit"] = str(limiter.max_requests)
        response.headers["X-RateLimit-Remaining"] = str(remaining)
        return response

"""In-memory rate limiter for the governed LLM gateway.

Tracks per-client_id and per-API-key request counts and (optionally) token counts using a
fixed-window approach that resets each minute.
"""

import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


class RateLimitExceeded(Exception):
    """Raised when a client exceeds their rate limit."""

    def __init__(self, client_id: str, detail: str) -> None:
        self.client_id = client_id
        self.detail = detail
        super().__init__(detail)


@dataclass
class _ClientBucket:
    """Fixed-window counters for a single client_id."""

    window_start: float = 0.0
    request_count: int = 0
    token_count: int = 0


@dataclass
class RateLimiter:
    """In-memory rate limiter keyed on client_id and authenticated API key.

    Uses a simple fixed-window approach (resets each minute). This is
    approximate and suitable for a prototype only.

    client_id is supplied by the caller, so it cannot bound anyone on its own.
    When a key name is given, the request must also fit that key's limits,
    which default to the per-client_id values.
    """

    requests_per_minute: int = 20
    tokens_per_minute: Optional[int] = None
    key_requests_per_minute: Optional[int] = None
    key_tokens_per_minute: Optional[int] = None
    _buckets: Dict[str, _ClientBucket] = field(default_factory=dict)
    _key_buckets: Dict[str, _ClientBucket] = field(default_factory=dict)

    def check(self, client_id: str, key_name: Optional[str] = None) -> None:
        """Check whether the caller is allowed to make a request.

        Increments the request counters. Call record_tokens() after the
        provider responds if token-based limiting is enabled.

        Args:
            client_id: The caller's identifier.
            key_name: Name of the authenticated API key, if any.

        Raises:
            RateLimitExceeded: If either limit has been exceeded. A rejected
                request is not counted against either one.
        """
        scopes = self._scopes(client_id, key_name)

        for label, bucket, max_requests, max_tokens in scopes:
            if bucket.request_count >= max_requests:
                raise RateLimitExceeded(
                    client_id,
                    "Request rate exceeded for {} ({} req/min).".format(
                        label, max_requests
                    ),
                )
            if max_tokens is not None and bucket.token_count >= max_tokens:
                raise RateLimitExceeded(
                    client_id,
                    "Token rate exceeded for {} ({} tokens/min).".format(
                        label, max_tokens
                    ),
                )

        for _, bucket, _, _ in scopes:
            bucket.request_count += 1

    def record_tokens(
        self, client_id: str, tokens: int, key_name: Optional[str] = None
    ) -> None:
        """Record token usage for the current window.

        Args:
            client_id: The caller's identifier.
            tokens: Number of tokens used in this request.
            key_name: Name of the authenticated API key, if any.

        Raises:
            RateLimitExceeded: If a token limit has been exceeded.
        """
        exceeded: Optional[str] = None
        for label, bucket, _, max_tokens in self._scopes(client_id, key_name):
            if max_tokens is None:
                continue
            bucket.token_count += tokens
            if bucket.token_count > max_tokens:
                exceeded = "Token rate exceeded for {} ({} tokens/min).".format(
                    label, max_tokens
                )

        if exceeded is not None:
            raise RateLimitExceeded(client_id, exceeded)

    def _scopes(
        self, client_id: str, key_name: Optional[str]
    ) -> List[Tuple[str, _ClientBucket, int, Optional[int]]]:
        """Return (label, bucket, max_requests, max_tokens) for each limit."""
        now = time.time()
        scopes = [
            (
                "client_id {}".format(client_id),
                self._get_or_reset_bucket(self._buckets, client_id, now),
                self.requests_per_minute,
                self.tokens_per_minute,
            )
        ]
        if key_name is not None:
            key_requests = self.key_requests_per_minute
            key_tokens = self.key_tokens_per_minute
            scopes.append(
                (
                    "API key {}".format(key_name),
                    self._get_or_reset_bucket(self._key_buckets, key_name, now),
                    self.requests_per_minute if key_requests is None else key_requests,
                    self.tokens_per_minute if key_tokens is None else key_tokens,
                )
            )
        return scopes

    @staticmethod
    def _get_or_reset_bucket(
        buckets: Dict[str, _ClientBucket], name: str, now: float
    ) -> _ClientBucket:
        """Retrieve a bucket, resetting it if the window expired."""
        bucket = buckets.get(name)
        window_seconds = 60.0

        if bucket is None or (now - bucket.window_start) >= window_seconds:
            bucket = _ClientBucket(window_start=now)
            buckets[name] = bucket

        return bucket

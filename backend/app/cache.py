"""Redis caching and scan rate-limiting helper with graceful degradation."""

from __future__ import annotations

import json
import logging
from typing import Any

from redis.asyncio import Redis
from redis.exceptions import RedisError

from app.config import get_settings

logger = logging.getLogger(__name__)


class RedisCacheClient:
    """Async Redis wrapper for CIS compliance score caching and API rate checks."""

    def __init__(self, redis_url: str, ttl_seconds: int = 300) -> None:
        self._redis_url = redis_url
        self._ttl_seconds = ttl_seconds
        self._client: Redis | None = None

    async def _get_client(self) -> Redis | None:
        if self._client is None:
            try:
                self._client = Redis.from_url(
                    self._redis_url,
                    encoding="utf-8",
                    decode_responses=True,
                    socket_connect_timeout=1.5,
                    socket_timeout=1.5,
                )
            except (RedisError, OSError, ValueError) as exc:
                logger.warning("Failed to initialize Redis client: %s", exc)
                return None
        return self._client

    async def ping(self) -> bool:
        """Return True if Redis responds to PING."""
        client = await self._get_client()
        if client is None:
            return False
        try:
            return bool(await client.ping())
        except (RedisError, OSError):
            return False

    async def get_json(self, key: str) -> Any | None:
        """Fetch and deserialize a cached JSON entry if available."""
        client = await self._get_client()
        if client is None:
            return None
        try:
            raw = await client.get(key)
            return json.loads(raw) if raw else None
        except (RedisError, OSError, ValueError):
            return None

    async def set_json(self, key: str, value: Any) -> None:
        """Serialize and store a JSON entry with configured TTL."""
        client = await self._get_client()
        if client is None:
            return
        try:
            await client.set(key, json.dumps(value, default=str), ex=self._ttl_seconds)
        except (RedisError, OSError, TypeError):
            return

    async def invalidate_scan_caches(self, scan_id: str | None = None) -> None:
        """Invalidate scan list and individual scan caches after mutations."""
        client = await self._get_client()
        if client is None:
            return
        try:
            keys = ["cloudguard:scans:list"]
            if scan_id:
                keys.append(f"cloudguard:scan:{scan_id}")
            await client.delete(*keys)
        except (RedisError, OSError):
            return

    async def close(self) -> None:
        """Close the underlying Redis connection pool."""
        if self._client is not None:
            try:
                await self._client.aclose()
            except (RedisError, OSError) as exc:
                logger.debug("Redis close ignored during shutdown: %s", exc)
            self._client = None


def build_cache_client() -> RedisCacheClient:
    """Create a configured RedisCacheClient from application settings."""
    settings = get_settings()
    return RedisCacheClient(
        redis_url=settings.redis_url,
        ttl_seconds=settings.cache_ttl_seconds,
    )

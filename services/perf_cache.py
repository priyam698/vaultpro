"""
Thread-safe, memory-bounded LRU + TTL multi-tenant cache helpers.

Security guarantees:
- Every key MUST be strictly namespaced by user_id or storefront handle.
- Never stores secrets, auth tokens, payment credentials, or signed download URLs.
- Bounded max_size with O(1) OrderedDict LRU eviction prevents unbounded RAM growth.
"""

from __future__ import annotations

import hashlib
import threading
import time
from collections import OrderedDict
from typing import Any, Iterable, List, Optional, Tuple


class BoundedTTLCache:
    """Thread-safe LRU + TTL in-memory cache with O(1) get/set/evict."""

    def __init__(self, max_size: int = 1000, default_ttl: float = 45.0) -> None:
        self._max_size = max(16, int(max_size))
        self._default_ttl = max(1.0, float(default_ttl))
        self._lock = threading.RLock()
        self._store: OrderedDict[str, Tuple[float, Any]] = OrderedDict()
        self._hits = 0
        self._misses = 0

    def get(self, key: str) -> Any:
        if not key:
            return None
        now = time.monotonic()
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                self._misses += 1
                return None
            exp, val = entry
            if now >= exp:
                self._store.pop(key, None)
                self._misses += 1
                return None
            self._store.move_to_end(key)
            self._hits += 1
            return val

    def set(self, key: str, value: Any, ttl_seconds: Optional[float] = None) -> None:
        if not key:
            return
        ttl = self._default_ttl if ttl_seconds is None else max(0.5, float(ttl_seconds))
        exp = time.monotonic() + ttl
        with self._lock:
            if key in self._store:
                self._store.move_to_end(key)
            self._store[key] = (exp, value)
            while len(self._store) > self._max_size:
                self._store.popitem(last=False)

    def delete(self, key: str) -> None:
        if not key:
            return
        with self._lock:
            self._store.pop(key, None)

    def delete_prefix(self, prefix: str) -> int:
        if not prefix:
            return 0
        with self._lock:
            doomed = [k for k in self._store.keys() if k.startswith(prefix)]
            for k in doomed:
                self._store.pop(k, None)
            return len(doomed)

    def clear(self) -> None:
        with self._lock:
            self._store.clear()
            self._hits = 0
            self._misses = 0

    def stats(self) -> dict:
        with self._lock:
            return {
                "size": len(self._store),
                "max_size": self._max_size,
                "hits": self._hits,
                "misses": self._misses,
            }


# Strictly isolated, bounded caches:
# 1. User alias resolution (user_id/email -> List[lowercase ident_keys]), 5 min TTL
user_alias_cache = BoundedTTLCache(max_size=2000, default_ttl=300.0)

# 2. Per-user dashboard boot reads, keyed strictly by "u:<ident_lower>:<part>", 45s TTL
dashboard_boot_cache = BoundedTTLCache(max_size=1000, default_ttl=45.0)

# 3. Public storefront/PDP reads, keyed strictly by "s:<handle_lower>" or "p:<handle_lower>:<pid>", 60s TTL
storefront_read_cache = BoundedTTLCache(max_size=500, default_ttl=60.0)

# 4. Supabase access-token verification cache (keyed by sha256 prefix of token), 120s TTL
auth_token_cache = BoundedTTLCache(max_size=2000, default_ttl=120.0)

# 5. Active plan cookie cache for GET / (keyed by lowercase email/user_id), 120s TTL
plan_cookie_cache = BoundedTTLCache(max_size=2000, default_ttl=120.0)


def invalidate_auth_token(token: str) -> None:
    clean = str(token or "").strip()
    if clean:
        th = hashlib.sha256(clean.encode("utf-8")).hexdigest()[:24]
        auth_token_cache.delete(f"sb_user_tok:{th}")


def normalize_ident(raw: Any) -> str:
    return str(raw or "").strip().lower()


def user_cache_key(ident: Any, part: str) -> str:
    norm = normalize_ident(ident)
    if not norm:
        return ""
    return f"u:{norm}:{part}"


def invalidate_user_dashboard(idents: Iterable[Any]) -> int:
    """Invalidates ONLY the specified user's cached dashboard reads & alias lookups."""
    removed = 0
    seen: List[str] = []
    for raw in (idents or ()):
        norm = normalize_ident(raw)
        if not norm or norm in seen:
            continue
        seen.append(norm)
        removed += dashboard_boot_cache.delete_prefix(f"u:{norm}:")
        user_alias_cache.delete(f"alias:{norm}")
        plan_cookie_cache.delete(f"plan:{norm}")
    return removed


def invalidate_store_handle(handle: Any) -> int:
    """Invalidates ONLY the specified creator handle's public storefront & PDP cache entries."""
    norm = str(handle or "").strip().lstrip("@").lower()
    if not norm:
        return 0
    return (
        storefront_read_cache.delete_prefix(f"s:{norm}")
        + storefront_read_cache.delete_prefix(f"p:{norm}:")
    )


def format_server_timing(db_ms: float, total_ms: float, cache_status: str = "MISS") -> str:
    """Formats standard RFC W3C Server-Timing header for DevTools visibility."""
    return f'db;dur={max(0.0, db_ms):.2f}, total;dur={max(0.0, total_ms):.2f}, cache;desc="{cache_status}"'

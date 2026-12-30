"""
Public REST API v1 (/api/v1/*) & Stateless Streamable HTTP MCP Store Endpoint (/api/mcp/store).

All endpoints authenticate via a creator's Personal API Key (zph_live_...) sent in:
  - Authorization: Bearer zph_live_...
  - X-API-Key: zph_live_...

Constant-time hash verification (hmac.compare_digest), per-key rate limiting (429),
and strict multi-tenant scoping to the authenticated creator's user_id.
"""


import hashlib
import hmac
import json
import threading
import time
import urllib.parse
from collections import deque
from datetime import datetime
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response

# Supported MCP Streamable HTTP protocol versions (newest first)
SUPPORTED_MCP_VERSIONS = ("2026-07-28", "2025-11-25", "2025-03-26")
DEFAULT_MCP_VERSION = "2026-07-28"

# Thread-safe in-memory sliding-window rate limiter (120 req / 60s per key hash)
_RATE_LOCK = threading.Lock()
_RATE_BUCKETS: Dict[str, Deque[float]] = {}
_RATE_LIMIT_MAX = 120
_RATE_WINDOW_SEC = 60.0


def _check_rate_limit(key_hash: str) -> None:
    now = time.monotonic()
    cutoff = now - _RATE_WINDOW_SEC
    with _RATE_LOCK:
        bucket = _RATE_BUCKETS.setdefault(key_hash, deque())
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) >= _RATE_LIMIT_MAX:
            retry_after = max(1, int(round(_RATE_WINDOW_SEC - (now - bucket[0]))))
            raise HTTPException(
                status_code=429,
                detail=f"Rate limit exceeded ({_RATE_LIMIT_MAX} requests per minute). Retry in {retry_after}s.",
                headers={"Retry-After": str(retry_after)},
            )
        bucket.append(now)


def _extract_api_key(request: Request) -> str:
    auth_header = str(request.headers.get("authorization") or "").strip()
    if auth_header.lower().startswith("bearer "):
        tok = auth_header[7:].strip()
        if tok:
            return tok
    x_key = str(request.headers.get("x-api-key") or "").strip()
    if x_key:
        return x_key
    return ""


def _resolve_api_key_creator(
    request: Request,
    get_db_fn: Callable,
    get_entitlements_fn: Optional[Callable],
    ident_keys_fn: Callable,
) -> Dict[str, Any]:
    raw_key = _extract_api_key(request)
    if not raw_key or not raw_key.startswith("zph_live_") or len(raw_key) < 20:
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing API key. Provide 'Authorization: Bearer zph_live_...' or 'X-API-Key: zph_live_...'.",
        )

    key_prefix = raw_key[:14]
    candidate_hash = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()

    conn = get_db_fn()
    cur = conn.cursor()
    matched_row = None
    user_row = None
    store_row = None
    try:
        cur.execute(
            """
            SELECT user_id, api_key_hash, api_key_prefix
            FROM store_account_settings
            WHERE api_key_prefix = %s AND api_key_hash IS NOT NULL
            LIMIT 25
            """,
            (key_prefix,),
        )
        candidates = cur.fetchall() or []
        for row in candidates:
            stored_hash = str(row.get("api_key_hash") or "").strip()
            if stored_hash and hmac.compare_digest(stored_hash, candidate_hash):
                matched_row = dict(row)
                break

        if not matched_row:
            raise HTTPException(status_code=401, detail="Invalid or revoked API key.")

        owner_ident = str(matched_row["user_id"]).strip()
        cur.execute(
            """
            SELECT user_id, email, brand_title, tier, storage_quota_bytes, plan_price, subscription_end_at
            FROM users
            WHERE LOWER(user_id::text) = LOWER(%s)
               OR LOWER(COALESCE(email, '')) = LOWER(%s)
            LIMIT 1
            """,
            (owner_ident, owner_ident),
        )
        u = cur.fetchone()
        if u:
            user_row = dict(u)
        else:
            user_row = {"user_id": owner_ident, "email": owner_ident if "@" in owner_ident else ""}

        ident_keys = ident_keys_fn(user_row, owner_ident)
        cur.execute(
            """
            SELECT handle, display_name, headline, bio, custom_domain, is_published
            FROM creator_stores
            WHERE LOWER(user_id::text) = ANY(%s)
            ORDER BY updated_at DESC NULLS LAST
            LIMIT 1
            """,
            (ident_keys,),
        )
        s = cur.fetchone()
        if s:
            store_row = dict(s)
    finally:
        conn.close()

    _check_rate_limit(candidate_hash)

    plan_tier = "free"
    ent_features = {}
    if get_entitlements_fn:
        try:
            ent = get_entitlements_fn(str(user_row.get("user_id") or ""))
            if ent and ent.get("tier"):
                plan_tier = str(ent["tier"]).lower()
                ent_features = dict(ent.get("features") or {})
        except Exception:
            plan_tier = str(user_row.get("tier") or "free").lower()
    else:
        plan_tier = str(user_row.get("tier") or "free").lower()

    if ent_features and not ent_features.get("developer_api", False):
        raise HTTPException(
            status_code=403,
            detail="Developer API & MCP Store Endpoint require Zephyr PLUS or PRO.",
        )

    return {
        "user_id": str(user_row.get("user_id") or matched_row["user_id"]),
        "email": str(user_row.get("email") or ""),
        "brand_title": str(user_row.get("brand_title") or ""),
        "plan": plan_tier,
        "ident_keys": ident_keys,
        "store": store_row,
        "api_key_prefix": key_prefix,
    }


def _parse_iso_since(since: Optional[str]) -> Optional[datetime]:
    if not since:
        return None
    s = str(since).strip()
    if not s:
        return None
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is not None:
            dt = dt.astimezone().replace(tzinfo=None)
        return dt
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid 'since' timestamp. Use ISO-8601 format (e.g. 2026-01-01T00:00:00Z).")


def _serialize_v1_product(row: dict) -> dict:
    is_free = bool(row.get("is_free_lead_magnet")) or float(row.get("base_price") or row.get("price_usd") or 0) <= 0
    return {
        "id": str(row["id"]),
        "title": str(row.get("product_title") or row.get("filename") or "Untitled"),
        "filename": str(row.get("filename") or ""),
        "description": str(row.get("product_description") or ""),
        "category": str(row.get("category") or "General"),
        "product_type": str(row.get("product_type") or "file"),
        "version_label": str(row.get("version_label") or ""),
        "platform_tags": str(row.get("platform_tags") or ""),
        "price": 0.0 if is_free else round(float(row.get("base_price") if row.get("base_price") is not None else (row.get("price_usd") or 0.0)), 2),
        "price_usd": 0.0 if is_free else round(float(row.get("price_usd") or 0.0), 2),
        "currency": str(row.get("price_currency") or "USD").upper(),
        "is_free": is_free,
        "is_listed": bool(row.get("is_listed", False)),
        "size_bytes": int(row.get("size_bytes") or 0),
        "cover_image_url": str(row.get("cover_image_url") or ""),
        "max_downloads_per_buyer": int(row.get("max_downloads_per_buyer") or 0),
        "created_at": str(row.get("created_at") or "")[:19],
        "updated_at": str(row.get("updated_at") or "")[:19],
    }


def _serialize_v1_order(row: dict) -> dict:
    return {
        "id": row["id"],
        "tx_ref": str(row.get("tx_ref") or ""),
        "file_id": str(row.get("file_id") or ""),
        "product_title": str(row.get("item_title") or row.get("product_title") or row.get("filename") or "Digital Product"),
        "buyer_email": str(row.get("buyer_email") or ""),
        "amount": round(float(row.get("amount") or 0.0), 2),
        "currency": str(row.get("currency") or "USD").upper(),
        "status": str(row.get("status") or "pending").lower(),
        "gateway": str(row.get("payment_provider") or row.get("gateway") or "direct").lower(),
        "coupon_code": str(row.get("coupon_code") or ""),
        "download_count": int(row.get("download_count") or 0),
        "download_expires_at": str(row.get("download_expires_at") or "")[:19],
        "esign_signed_at": str(row.get("esign_signed_at") or "")[:19],
        "ref_code": str(row.get("ref_code") or ""),
        "created_at": str(row.get("created_at") or "")[:19],
    }


# ----------------- Shared read-only data query helpers (used by BOTH REST v1 & MCP) -----------------
def _query_store_summary(get_db_fn: Callable, creator: dict) -> dict:
    ik = creator["ident_keys"]
    conn = get_db_fn()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT
                COUNT(*) AS order_count,
                COUNT(*) FILTER (WHERE LOWER(COALESCE(status, '')) IN ('paid', 'completed')) AS paid_order_count,
                COALESCE(SUM(CASE WHEN LOWER(COALESCE(status, '')) IN ('paid', 'completed') AND UPPER(COALESCE(currency, 'USD')) = 'USD' THEN COALESCE(amount, 0) ELSE 0 END), 0) AS revenue_usd,
                COALESCE(SUM(CASE WHEN LOWER(COALESCE(status, '')) IN ('paid', 'completed') AND UPPER(COALESCE(currency, 'USD')) = 'INR' THEN COALESCE(amount, 0) ELSE 0 END), 0) AS revenue_inr,
                COUNT(DISTINCT LOWER(COALESCE(buyer_email, ''))) FILTER (WHERE COALESCE(buyer_email, '') <> '') AS customer_count
            FROM store_leads_orders
            WHERE LOWER(creator_user_id::text) = ANY(%s)
               OR LOWER(COALESCE(seller_id, '')) = ANY(%s)
               OR LOWER(COALESCE(seller_email, '')) = ANY(%s)
            """,
            (ik, ik, ik),
        )
        o_stats = dict(cur.fetchone() or {})

        cur.execute(
            """
            SELECT
                COUNT(*) AS total_files,
                COUNT(*) FILTER (WHERE COALESCE(is_listed, FALSE) = TRUE) AS listed_product_count
            FROM drive_files
            WHERE LOWER(user_id::text) = ANY(%s)
            """,
            (ik,),
        )
        p_stats = dict(cur.fetchone() or {})
    finally:
        conn.close()

    return {
        "order_count": int(o_stats.get("order_count") or 0),
        "paid_order_count": int(o_stats.get("paid_order_count") or 0),
        "revenue_usd": round(float(o_stats.get("revenue_usd") or 0.0), 2),
        "revenue_inr": round(float(o_stats.get("revenue_inr") or 0.0), 2),
        "customer_count": int(o_stats.get("customer_count") or 0),
        "product_count": int(p_stats.get("listed_product_count") or 0),
        "total_vault_files": int(p_stats.get("total_files") or 0),
    }


def _query_products(get_db_fn: Callable, creator: dict, limit: int = 50, offset: int = 0, search: str = "") -> dict:
    ik = creator["ident_keys"]
    lim = max(1, min(100, int(limit or 50)))
    off = max(0, int(offset or 0))
    q = str(search or "").strip()
    conn = get_db_fn()
    cur = conn.cursor()
    try:
        where = "LOWER(user_id::text) = ANY(%s)"
        params: List[Any] = [ik]
        if q:
            where += " AND (COALESCE(product_title, '') ILIKE %s OR COALESCE(filename, '') ILIKE %s OR COALESCE(category, '') ILIKE %s)"
            pat = f"%{q}%"
            params.extend([pat, pat, pat])
        cur.execute(f"SELECT COUNT(*) AS cnt FROM drive_files WHERE {where}", tuple(params))
        total = int((cur.fetchone() or {}).get("cnt") or 0)
        cur.execute(
            f"""
            SELECT id, filename, file_type, size_bytes, is_listed, product_title, product_description,
                   category, cover_image_url, price_usd, price_currency, base_price,
                   is_free_lead_magnet, product_type, platform_tags, version_label,
                   max_downloads_per_buyer, created_at, updated_at
            FROM drive_files
            WHERE {where}
            ORDER BY COALESCE(is_listed, FALSE) DESC, updated_at DESC NULLS LAST, created_at DESC NULLS LAST
            LIMIT %s OFFSET %s
            """,
            tuple(params + [lim, off]),
        )
        rows = cur.fetchall() or []
    finally:
        conn.close()
    return {"items": [_serialize_v1_product(dict(r)) for r in rows], "total": total, "limit": lim, "offset": off}


def _query_product_by_id(get_db_fn: Callable, creator: dict, product_id: str) -> Optional[dict]:
    ik = creator["ident_keys"]
    conn = get_db_fn()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT id, filename, file_type, size_bytes, is_listed, product_title, product_description,
                   category, cover_image_url, price_usd, price_currency, base_price,
                   is_free_lead_magnet, product_type, platform_tags, version_label,
                   max_downloads_per_buyer, created_at, updated_at
            FROM drive_files
            WHERE id::text = %s::text AND LOWER(user_id::text) = ANY(%s)
            LIMIT 1
            """,
            (str(product_id), ik),
        )
        r = cur.fetchone()
    finally:
        conn.close()
    return _serialize_v1_product(dict(r)) if r else None


def _query_orders(
    get_db_fn: Callable,
    creator: dict,
    limit: int = 50,
    offset: int = 0,
    status: str = "",
    since_dt: Optional[datetime] = None,
) -> dict:
    ik = creator["ident_keys"]
    lim = max(1, min(100, int(limit or 50)))
    off = max(0, int(offset or 0))
    st = str(status or "").strip().lower()
    conn = get_db_fn()
    cur = conn.cursor()
    try:
        where = (
            "(LOWER(o.creator_user_id::text) = ANY(%s) "
            "OR LOWER(COALESCE(o.seller_id, '')) = ANY(%s) "
            "OR LOWER(COALESCE(o.seller_email, '')) = ANY(%s))"
        )
        params: List[Any] = [ik, ik, ik]
        if st:
            where += " AND LOWER(COALESCE(o.status, '')) = %s"
            params.append(st)
        if since_dt is not None:
            where += " AND o.created_at >= %s"
            params.append(since_dt)

        cur.execute(f"SELECT COUNT(*) AS cnt FROM store_leads_orders o WHERE {where}", tuple(params))
        total = int((cur.fetchone() or {}).get("cnt") or 0)
        cur.execute(
            f"""
            SELECT o.id, o.tx_ref, o.file_id, o.item_title, o.buyer_email, o.amount, o.currency,
                   o.status, o.gateway, o.payment_provider, o.coupon_code, o.download_count,
                   o.download_expires_at, o.esign_signed_at, o.ref_code, o.created_at,
                   df.product_title, df.filename
            FROM store_leads_orders o
            LEFT JOIN drive_files df ON df.id::text = o.file_id::text
            WHERE {where}
            ORDER BY o.created_at DESC NULLS LAST, o.id DESC
            LIMIT %s OFFSET %s
            """,
            tuple(params + [lim, off]),
        )
        rows = cur.fetchall() or []
    finally:
        conn.close()
    return {"items": [_serialize_v1_order(dict(r)) for r in rows], "total": total, "limit": lim, "offset": off}


def _query_order_by_id(get_db_fn: Callable, creator: dict, order_id: str) -> Optional[dict]:
    ik = creator["ident_keys"]
    clean = str(order_id or "").strip()
    conn = get_db_fn()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT o.id, o.tx_ref, o.file_id, o.item_title, o.buyer_email, o.amount, o.currency,
                   o.status, o.gateway, o.payment_provider, o.coupon_code, o.download_count,
                   o.download_expires_at, o.esign_signed_at, o.ref_code, o.created_at,
                   df.product_title, df.filename
            FROM store_leads_orders o
            LEFT JOIN drive_files df ON df.id::text = o.file_id::text
            WHERE (o.id::text = %s::text OR LOWER(COALESCE(o.tx_ref, '')) = LOWER(%s))
              AND (
                  LOWER(o.creator_user_id::text) = ANY(%s)
                  OR LOWER(COALESCE(o.seller_id, '')) = ANY(%s)
                  OR LOWER(COALESCE(o.seller_email, '')) = ANY(%s)
              )
            LIMIT 1
            """,
            (clean, clean, ik, ik, ik),
        )
        r = cur.fetchone()
    finally:
        conn.close()
    return _serialize_v1_order(dict(r)) if r else None


def _query_customers(get_db_fn: Callable, creator: dict, limit: int = 50, offset: int = 0, search: str = "") -> dict:
    ik = creator["ident_keys"]
    lim = max(1, min(100, int(limit or 50)))
    off = max(0, int(offset or 0))
    q = str(search or "").strip()
    conn = get_db_fn()
    cur = conn.cursor()
    try:
        where = (
            "(LOWER(creator_user_id::text) = ANY(%s) "
            "OR LOWER(COALESCE(seller_id, '')) = ANY(%s) "
            "OR LOWER(COALESCE(seller_email, '')) = ANY(%s)) "
            "AND COALESCE(buyer_email, '') <> ''"
        )
        params: List[Any] = [ik, ik, ik]
        if q:
            where += " AND LOWER(buyer_email) LIKE LOWER(%s)"
            params.append(f"%{q}%")

        cur.execute(f"SELECT COUNT(DISTINCT LOWER(buyer_email)) AS cnt FROM store_leads_orders WHERE {where}", tuple(params))
        total = int((cur.fetchone() or {}).get("cnt") or 0)
        cur.execute(
            f"""
            SELECT
                LOWER(buyer_email) AS email,
                COUNT(*) AS order_count,
                COALESCE(SUM(CASE WHEN LOWER(COALESCE(status, '')) IN ('paid', 'completed') AND UPPER(COALESCE(currency, 'USD')) = 'USD' THEN COALESCE(amount, 0) ELSE 0 END), 0) AS total_spent_usd,
                COALESCE(SUM(CASE WHEN LOWER(COALESCE(status, '')) IN ('paid', 'completed') AND UPPER(COALESCE(currency, 'USD')) = 'INR' THEN COALESCE(amount, 0) ELSE 0 END), 0) AS total_spent_inr,
                MIN(created_at) AS first_order_at,
                MAX(created_at) AS last_order_at
            FROM store_leads_orders
            WHERE {where}
            GROUP BY LOWER(buyer_email)
            ORDER BY MAX(created_at) DESC NULLS LAST
            LIMIT %s OFFSET %s
            """,
            tuple(params + [lim, off]),
        )
        rows = cur.fetchall() or []
    finally:
        conn.close()
    return {
        "items": [
            {
                "email": str(r["email"]),
                "order_count": int(r.get("order_count") or 0),
                "total_spent_usd": round(float(r.get("total_spent_usd") or 0.0), 2),
                "total_spent_inr": round(float(r.get("total_spent_inr") or 0.0), 2),
                "first_order_at": str(r.get("first_order_at") or "")[:19],
                "last_order_at": str(r.get("last_order_at") or "")[:19],
            }
            for r in rows
        ],
        "total": total,
        "limit": lim,
        "offset": off,
    }


# ----------------- MCP Tool Definitions -----------------
MCP_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "get_store_summary",
        "description": "Returns summary KPIs for the authenticated creator's Zephyr store (revenue USD/INR, order counts, customers, and published products).",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "list_products",
        "description": "Lists products/files in the creator's Zephyr store with optional search and pagination.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 25},
                "offset": {"type": "integer", "minimum": 0, "default": 0},
                "search": {"type": "string", "description": "Optional search query matching title, filename, or category."},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "list_orders",
        "description": "Lists recent orders/free unlocks for the creator's Zephyr store with optional status and ISO-8601 since filter.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 25},
                "offset": {"type": "integer", "minimum": 0, "default": 0},
                "status": {"type": "string", "description": "Optional status filter (e.g. paid, completed, pending)."},
                "since": {"type": "string", "description": "Optional ISO-8601 timestamp lower bound (e.g. 2026-01-01T00:00:00Z)."},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "get_order_details",
        "description": "Fetches details for a single order by numeric order ID or transaction reference (tx_ref).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "order_id": {"type": "string", "description": "Numeric order ID or tx_ref string."},
            },
            "required": ["order_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "list_customers",
        "description": "Lists unique buyers/leads for the creator's Zephyr store with spend totals and order counts.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 25},
                "offset": {"type": "integer", "minimum": 0, "default": 0},
                "search": {"type": "string", "description": "Optional buyer email substring filter."},
            },
            "additionalProperties": False,
        },
    },
]


def _execute_mcp_tool(get_db_fn: Callable, creator: dict, tool_name: str, args: Dict[str, Any]) -> Dict[str, Any]:
    if tool_name == "get_store_summary":
        result = _query_store_summary(get_db_fn, creator)
    elif tool_name == "list_products":
        result = _query_products(
            get_db_fn, creator,
            limit=args.get("limit", 25),
            offset=args.get("offset", 0),
            search=args.get("search", ""),
        )
    elif tool_name == "list_orders":
        since_dt = _parse_iso_since(args.get("since")) if args.get("since") else None
        result = _query_orders(
            get_db_fn, creator,
            limit=args.get("limit", 25),
            offset=args.get("offset", 0),
            status=args.get("status", ""),
            since_dt=since_dt,
        )
    elif tool_name == "get_order_details":
        oid = str(args.get("order_id") or "").strip()
        if not oid:
            return {"isError": True, "content": [{"type": "text", "text": "Missing required argument: order_id"}]}
        order = _query_order_by_id(get_db_fn, creator, oid)
        if not order:
            return {"isError": True, "content": [{"type": "text", "text": f"Order '{oid}' not found."}]}
        result = order
    elif tool_name == "list_customers":
        result = _query_customers(
            get_db_fn, creator,
            limit=args.get("limit", 25),
            offset=args.get("offset", 0),
            search=args.get("search", ""),
        )
    else:
        return {"isError": True, "content": [{"type": "text", "text": f"Unknown tool: {tool_name}"}]}

    return {
        "content": [{"type": "text", "text": json.dumps(result, default=str)}],
        "structuredContent": result,
    }


def _negotiate_mcp_version(request: Request, params_version: Optional[str] = None) -> str:
    hdr = str(request.headers.get("mcp-protocol-version") or "").strip()
    requested = str(params_version or hdr or "").strip()
    if requested in SUPPORTED_MCP_VERSIONS:
        return requested
    return DEFAULT_MCP_VERSION


def _is_trusted_mcp_origin(request: Request, creator: dict) -> bool:
    origin = str(request.headers.get("origin") or "").strip()
    if not origin:
        # Desktop / CLI / server-to-server MCP clients do not send Origin
        return True
    parsed = urllib.parse.urlparse(origin)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False
    req_host = (urllib.parse.urlparse(str(request.base_url)).hostname or "").strip().lower().rstrip(".")
    allowed_hosts = {"zephyr-drive.onrender.com", "localhost", "127.0.0.1"}
    if req_host:
        allowed_hosts.add(req_host)
    custom_dom = str((creator.get("store") or {}).get("custom_domain") or "").strip().lower().rstrip(".")
    if custom_dom:
        allowed_hosts.add(custom_dom)
    return host in allowed_hosts


def handle_mcp_jsonrpc(get_db_fn: Callable, creator: dict, msg: Dict[str, Any], negotiated_version: str) -> Tuple[int, Optional[dict]]:
    """Pure JSON-RPC 2.0 dispatcher for stateless MCP Streamable HTTP (unit-testable)."""
    msg_id = msg.get("id")
    method = str(msg.get("method") or "")
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

    # Notifications (no id) -> 202 empty body
    if method.startswith("notifications/") or ("id" not in msg and method):
        return 202, None

    if method == "initialize":
        req_ver = params.get("protocolVersion")
        ver = req_ver if req_ver in SUPPORTED_MCP_VERSIONS else negotiated_version
        return 200, {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": ver,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "zephyr-store-mcp", "version": "1.0.0"},
            },
        }
    if method == "ping":
        return 200, {"jsonrpc": "2.0", "id": msg_id, "result": {}}
    if method == "tools/list":
        return 200, {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": MCP_TOOLS}}
    if method == "tools/call":
        tool_name = str(params.get("name") or "").strip()
        arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        try:
            tool_res = _execute_mcp_tool(get_db_fn, creator, tool_name, arguments)
            return 200, {"jsonrpc": "2.0", "id": msg_id, "result": tool_res}
        except HTTPException as he:
            return 200, {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {"isError": True, "content": [{"type": "text", "text": str(he.detail)}]},
            }
        except Exception as e:
            return 200, {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32603, "message": f"Tool execution error: {str(e)}"},
            }
    return 200, {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def create_public_api_router(deps: Dict[str, Any]) -> APIRouter:
    router = APIRouter()
    get_db = deps["get_db"]
    ident_keys_fn = deps["ident_keys"]
    get_entitlements_fn = deps.get("get_user_entitlements")

    def require_api_key(request: Request) -> Dict[str, Any]:
        return _resolve_api_key_creator(request, get_db, get_entitlements_fn, ident_keys_fn)

    # ----------------- Public REST API v1 (/api/v1/*) -----------------
    @router.get("/api/v1/me", tags=["Public API v1"], summary="Connection test & creator account profile")
    def v1_me(request: Request, creator: Dict[str, Any] = Depends(require_api_key)):
        """Verifies your Personal API Key and returns store identity, plan tier, and endpoint URLs."""
        base = str(request.base_url).rstrip("/")
        store = creator.get("store") or {}
        handle = str(store.get("handle") or "")
        return {
            "user_id": creator["user_id"],
            "email": creator["email"],
            "store_name": str(store.get("display_name") or creator.get("brand_title") or ""),
            "store_slug": handle,
            "store_url": f"{base}/store/@{handle}" if handle else "",
            "plan": creator["plan"],
            "endpoints": {
                "base_url": f"{base}/api/v1",
                "products": f"{base}/api/v1/products",
                "orders": f"{base}/api/v1/orders",
                "customers": f"{base}/api/v1/customers",
                "analytics_summary": f"{base}/api/v1/analytics/summary",
                "mcp_store": f"{base}/api/mcp/store",
                "openapi": f"{base}/openapi.json",
                "docs": f"{base}/docs",
            },
        }

    @router.get("/api/v1/products", tags=["Public API v1"], summary="List store products & Vault files")
    def v1_list_products(
        limit: int = Query(50, ge=1, le=100, description="Max items per page (1-100)"),
        offset: int = Query(0, ge=0, description="Pagination offset"),
        search: str = Query("", description="Filter by title, filename, or category"),
        creator: Dict[str, Any] = Depends(require_api_key),
    ):
        """Lists products belonging to the authenticated creator's Zephyr store."""
        return _query_products(get_db, creator, limit=limit, offset=offset, search=search)

    @router.get("/api/v1/products/{product_id}", tags=["Public API v1"], summary="Get single product by ID")
    def v1_get_product(product_id: str, creator: Dict[str, Any] = Depends(require_api_key)):
        """Returns metadata for a single product owned by the authenticated creator."""
        item = _query_product_by_id(get_db, creator, product_id)
        if not item:
            raise HTTPException(status_code=404, detail="Product not found.")
        return item

    @router.get("/api/v1/orders", tags=["Public API v1"], summary="List store orders (supports polling with ?since=)")
    def v1_list_orders(
        limit: int = Query(50, ge=1, le=100, description="Max orders per page (1-100)"),
        offset: int = Query(0, ge=0, description="Pagination offset"),
        status: str = Query("", description="Optional status filter (paid, completed, pending)"),
        since: Optional[str] = Query(None, description="ISO-8601 timestamp lower bound for polling triggers"),
        creator: Dict[str, Any] = Depends(require_api_key),
    ):
        """Returns orders and free lead-magnet unlocks scoped to the authenticated creator."""
        since_dt = _parse_iso_since(since)
        return _query_orders(get_db, creator, limit=limit, offset=offset, status=status, since_dt=since_dt)

    @router.get("/api/v1/orders/{order_id}", tags=["Public API v1"], summary="Get single order by ID or tx_ref")
    def v1_get_order(order_id: str, creator: Dict[str, Any] = Depends(require_api_key)):
        """Returns a single order owned by the authenticated creator."""
        item = _query_order_by_id(get_db, creator, order_id)
        if not item:
            raise HTTPException(status_code=404, detail="Order not found.")
        return item

    @router.get("/api/v1/customers", tags=["Public API v1"], summary="List unique store customers & spend totals")
    def v1_list_customers(
        limit: int = Query(50, ge=1, le=100, description="Max customers per page (1-100)"),
        offset: int = Query(0, ge=0, description="Pagination offset"),
        search: str = Query("", description="Optional buyer email search"),
        creator: Dict[str, Any] = Depends(require_api_key),
    ):
        """Returns unique customers/leads aggregated from the authenticated creator's orders."""
        return _query_customers(get_db, creator, limit=limit, offset=offset, search=search)

    @router.get("/api/v1/analytics/summary", tags=["Public API v1"], summary="Store revenue, order, customer & product KPIs")
    def v1_analytics_summary(creator: Dict[str, Any] = Depends(require_api_key)):
        """Returns total revenue (USD/INR), paid/total order counts, unique customers, and published product count."""
        return _query_store_summary(get_db, creator)

    # ----------------- Stateless Streamable HTTP MCP Endpoint (2026-07-28) -----------------
    @router.post("/api/mcp/store", tags=["MCP Store Endpoint"], summary="Stateless MCP Streamable HTTP endpoint (JSON-RPC 2.0)")
    async def mcp_store_post(request: Request):
        creator = _resolve_api_key_creator(request, get_db, get_entitlements_fn, ident_keys_fn)
        if not _is_trusted_mcp_origin(request, creator):
            return JSONResponse(status_code=403, content={"detail": "Untrusted Origin header rejected by MCP endpoint."})

        try:
            body = await request.json()
        except Exception:
            return JSONResponse(
                status_code=400,
                content={"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Invalid JSON body."}},
            )

        if not isinstance(body, dict) or body.get("jsonrpc") != "2.0":
            return JSONResponse(
                status_code=400,
                content={"jsonrpc": "2.0", "id": body.get("id") if isinstance(body, dict) else None, "error": {"code": -32600, "message": "Expected JSON-RPC 2.0 object."}},
            )

        params = body.get("params") if isinstance(body.get("params"), dict) else {}
        negotiated = _negotiate_mcp_version(request, params.get("protocolVersion"))
        status_code, resp_payload = handle_mcp_jsonrpc(get_db, creator, body, negotiated)
        headers = {"MCP-Protocol-Version": negotiated}
        if status_code == 202 or resp_payload is None:
            return Response(status_code=202, headers=headers)
        return JSONResponse(status_code=status_code, content=resp_payload, headers=headers)

    @router.get("/api/mcp/store", tags=["MCP Store Endpoint"], summary="GET not supported on stateless MCP endpoint")
    def mcp_store_get():
        return JSONResponse(
            status_code=405,
            content={"detail": "This MCP endpoint is stateless Streamable HTTP (no SSE GET stream). Send JSON-RPC 2.0 requests via POST /api/mcp/store."},
            headers={"Allow": "POST"},
        )

    @router.delete("/api/mcp/store", tags=["MCP Store Endpoint"], summary="DELETE not supported on stateless MCP endpoint")
    def mcp_store_delete():
        return JSONResponse(
            status_code=405,
            content={"detail": "This MCP endpoint is stateless and does not maintain sessions to delete. Use POST /api/mcp/store."},
            headers={"Allow": "POST"},
        )

    return router

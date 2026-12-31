"""
Full Multi-Tenant Storefront Affiliate Program Router.

Features:
- Creator Dashboard APIs: overview KPIs/partners/ledger, settings persistence, partner CRUD,
  application approval/rejection (with Brevo email), single & bulk commission payout tracking.
- Public & Partner Portal APIs: click tracking (?ref=CODE), branded public signup page
  (/store/@{handle}/affiliates), partner application (/api/public/affiliates/apply),
  and no-login partner portal (/affiliate/{portal_token}) with masked buyer emails.
- Checkout Attribution Engine: Cashfree INR & PayPal USD/multi-currency conversion recording,
  UNIQUE(user_id, order_id) idempotency, ?bref= mutual exclusion, and self-commission blocking.
- Performance: Plain sync `def` routes (threadpool-safe), ONE pooled DB connection per request,
  startup-only DDL/indexes, perf_cache TTL + instant write invalidation, Brevo via BackgroundTasks.
"""


import html
import re
import secrets
import threading
import urllib.parse
from typing import Any, Callable, Dict, List, Optional, Tuple

from fastapi import APIRouter, BackgroundTasks, Body, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates

from services.cart_recovery_worker import is_brevo_configured, send_brevo_recovery_email
from services.perf_cache import dashboard_boot_cache, invalidate_store_handle, user_cache_key

_EMAIL_RE = re.compile(r"^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,24}$")
_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
_ALLOWED_PARTNER_STATUSES = {"active", "pending", "paused", "rejected"}
_ALLOWED_PAYOUT_STATUSES = {"pending", "paid", "voided"}

_DB_INIT_LOCK = threading.Lock()
_DB_INIT_DONE = False

_templates = Jinja2Templates(directory="templates")


def _row_to_dict(cursor, row: Any) -> Dict[str, Any]:
    if row is None:
        return {}
    if isinstance(row, dict) or hasattr(row, "keys"):
        return dict(row)
    desc = getattr(cursor, "description", None) or []
    cols = [d[0] for d in desc]
    if cols and len(cols) == len(row):
        return dict(zip(cols, row))
    return {}


def _rows_to_dicts(cursor, rows: Any) -> List[Dict[str, Any]]:
    if not rows:
        return []
    return [_row_to_dict(cursor, r) for r in rows]


def _to_bool(val: Any, default: bool = False) -> bool:
    if val is None:
        return default
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return bool(val)
    if isinstance(val, str):
        s = val.strip().lower()
        if s in ("1", "true", "yes", "on"):
            return True
        if s in ("0", "false", "no", "off", ""):
            return False
    return bool(val)


def _safe_int(val: Any, default: int, lo: int, hi: int) -> int:
    if val is None or val == "":
        return max(lo, min(hi, int(default)))
    try:
        num = int(float(str(val).strip()))
    except Exception:
        return max(lo, min(hi, int(default)))
    return max(lo, min(hi, num))


def _safe_float(val: Any, default: float, lo: float, hi: Optional[float] = None) -> float:
    if val is None or val == "":
        num = float(default)
    else:
        try:
            num = float(str(val).strip())
        except Exception:
            num = float(default)
    if num != num or num in (float("inf"), float("-inf")):
        num = float(default)
    num = max(lo, num)
    if hi is not None:
        num = min(hi, num)
    return round(num, 2)


def _clean_aff_code(raw: Any) -> str:
    return re.sub(r"[^A-Z0-9_-]", "", str(raw or "").strip().upper())[:40]


def mask_buyer_email(raw_email: Any) -> str:
    """Masks buyer email cleanly for partner portals (e.g., alex@gmail.com -> a***@gmail.com)."""
    em = str(raw_email or "").strip()
    if not em or "@" not in em:
        return "***"
    local, domain = em.split("@", 1)
    if not local:
        return f"***@{domain}"
    return f"{local[0]}***@{domain}"


def init_affiliates_db(get_db_fn: Callable) -> None:
    """Idempotently creates/migrates affiliate tables & indexes ONCE per process startup."""
    global _DB_INIT_DONE
    with _DB_INIT_LOCK:
        if _DB_INIT_DONE:
            return
        _DB_INIT_DONE = True

    conn = None
    try:
        conn = get_db_fn()
        cur = conn.cursor()
        stmts = [
            """
            CREATE TABLE IF NOT EXISTS store_affiliate_settings (
                user_id TEXT PRIMARY KEY,
                is_enabled BOOLEAN DEFAULT TRUE,
                default_commission_percent NUMERIC(5, 2) DEFAULT 20.00,
                cookie_window_days INTEGER DEFAULT 30,
                allow_self_signup BOOLEAN DEFAULT TRUE,
                auto_approve BOOLEAN DEFAULT FALSE,
                payout_note TEXT DEFAULT '',
                updated_at TIMESTAMPTZ DEFAULT NOW()
            );
            """,
            "ALTER TABLE store_affiliate_settings ADD COLUMN IF NOT EXISTS is_enabled BOOLEAN DEFAULT TRUE;",
            "ALTER TABLE store_affiliate_settings ADD COLUMN IF NOT EXISTS default_commission_percent NUMERIC(5, 2) DEFAULT 20.00;",
            "ALTER TABLE store_affiliate_settings ADD COLUMN IF NOT EXISTS cookie_window_days INTEGER DEFAULT 30;",
            "ALTER TABLE store_affiliate_settings ADD COLUMN IF NOT EXISTS allow_self_signup BOOLEAN DEFAULT TRUE;",
            "ALTER TABLE store_affiliate_settings ADD COLUMN IF NOT EXISTS auto_approve BOOLEAN DEFAULT FALSE;",
            "ALTER TABLE store_affiliate_settings ADD COLUMN IF NOT EXISTS payout_note TEXT DEFAULT '';",
            "ALTER TABLE store_affiliate_settings ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ DEFAULT NOW();",
            """
            CREATE TABLE IF NOT EXISTS store_affiliates (
                id SERIAL PRIMARY KEY,
                user_id TEXT NOT NULL,
                name TEXT NOT NULL,
                email TEXT,
                code TEXT NOT NULL,
                commission_percent NUMERIC(5, 2) NOT NULL DEFAULT 20.00,
                payout_method TEXT DEFAULT '',
                payout_details TEXT DEFAULT '',
                portal_token TEXT UNIQUE,
                status TEXT DEFAULT 'active',
                clicks INTEGER DEFAULT 0,
                sales_count INTEGER DEFAULT 0,
                revenue_usd NUMERIC(12, 2) DEFAULT 0.00,
                revenue_inr NUMERIC(12, 2) DEFAULT 0.00,
                commission_owed_usd NUMERIC(12, 2) DEFAULT 0.00,
                commission_owed_inr NUMERIC(12, 2) DEFAULT 0.00,
                commission_paid_usd NUMERIC(12, 2) DEFAULT 0.00,
                commission_paid_inr NUMERIC(12, 2) DEFAULT 0.00,
                created_at TIMESTAMPTZ DEFAULT NOW(),
                updated_at TIMESTAMPTZ DEFAULT NOW(),
                UNIQUE (user_id, code)
            );
            """,
            "ALTER TABLE store_affiliates ADD COLUMN IF NOT EXISTS payout_method TEXT DEFAULT '';",
            "ALTER TABLE store_affiliates ADD COLUMN IF NOT EXISTS payout_details TEXT DEFAULT '';",
            "ALTER TABLE store_affiliates ADD COLUMN IF NOT EXISTS portal_token TEXT;",
            "ALTER TABLE store_affiliates ADD COLUMN IF NOT EXISTS status TEXT DEFAULT 'active';",
            "ALTER TABLE store_affiliates ADD COLUMN IF NOT EXISTS clicks INTEGER DEFAULT 0;",
            "ALTER TABLE store_affiliates ADD COLUMN IF NOT EXISTS sales_count INTEGER DEFAULT 0;",
            "ALTER TABLE store_affiliates ADD COLUMN IF NOT EXISTS revenue_usd NUMERIC(12, 2) DEFAULT 0.00;",
            "ALTER TABLE store_affiliates ADD COLUMN IF NOT EXISTS revenue_inr NUMERIC(12, 2) DEFAULT 0.00;",
            "ALTER TABLE store_affiliates ADD COLUMN IF NOT EXISTS commission_owed_usd NUMERIC(12, 2) DEFAULT 0.00;",
            "ALTER TABLE store_affiliates ADD COLUMN IF NOT EXISTS commission_owed_inr NUMERIC(12, 2) DEFAULT 0.00;",
            "ALTER TABLE store_affiliates ADD COLUMN IF NOT EXISTS commission_paid_usd NUMERIC(12, 2) DEFAULT 0.00;",
            "ALTER TABLE store_affiliates ADD COLUMN IF NOT EXISTS commission_paid_inr NUMERIC(12, 2) DEFAULT 0.00;",
            "ALTER TABLE store_affiliates ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ DEFAULT NOW();",
            "ALTER TABLE store_affiliates ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ DEFAULT NOW();",
            """
            CREATE TABLE IF NOT EXISTS store_affiliate_conversions (
                id SERIAL PRIMARY KEY,
                user_id TEXT NOT NULL,
                affiliate_id INTEGER NOT NULL,
                affiliate_code TEXT NOT NULL,
                order_id TEXT NOT NULL,
                buyer_email TEXT,
                product_summary TEXT,
                currency VARCHAR(12) DEFAULT 'USD',
                order_amount_usd NUMERIC(12, 2) DEFAULT 0.00,
                order_amount_inr NUMERIC(12, 2) DEFAULT 0.00,
                commission_percent NUMERIC(5, 2) DEFAULT 20.00,
                commission_usd NUMERIC(12, 2) DEFAULT 0.00,
                commission_inr NUMERIC(12, 2) DEFAULT 0.00,
                payout_status TEXT DEFAULT 'pending',
                payout_reference TEXT DEFAULT '',
                paid_at TIMESTAMPTZ,
                created_at TIMESTAMPTZ DEFAULT NOW(),
                UNIQUE (user_id, order_id)
            );
            """,
            "ALTER TABLE store_affiliate_conversions ADD COLUMN IF NOT EXISTS buyer_email TEXT;",
            "ALTER TABLE store_affiliate_conversions ADD COLUMN IF NOT EXISTS product_summary TEXT;",
            "ALTER TABLE store_affiliate_conversions ADD COLUMN IF NOT EXISTS currency VARCHAR(12) DEFAULT 'USD';",
            "ALTER TABLE store_affiliate_conversions ADD COLUMN IF NOT EXISTS order_amount_usd NUMERIC(12, 2) DEFAULT 0.00;",
            "ALTER TABLE store_affiliate_conversions ADD COLUMN IF NOT EXISTS order_amount_inr NUMERIC(12, 2) DEFAULT 0.00;",
            "ALTER TABLE store_affiliate_conversions ADD COLUMN IF NOT EXISTS commission_percent NUMERIC(5, 2) DEFAULT 20.00;",
            "ALTER TABLE store_affiliate_conversions ADD COLUMN IF NOT EXISTS commission_usd NUMERIC(12, 2) DEFAULT 0.00;",
            "ALTER TABLE store_affiliate_conversions ADD COLUMN IF NOT EXISTS commission_inr NUMERIC(12, 2) DEFAULT 0.00;",
            "ALTER TABLE store_affiliate_conversions ADD COLUMN IF NOT EXISTS payout_status TEXT DEFAULT 'pending';",
            "ALTER TABLE store_affiliate_conversions ADD COLUMN IF NOT EXISTS payout_reference TEXT DEFAULT '';",
            "ALTER TABLE store_affiliate_conversions ADD COLUMN IF NOT EXISTS paid_at TIMESTAMPTZ;",
            "ALTER TABLE store_affiliate_conversions ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ DEFAULT NOW();",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS ref_code VARCHAR(64);",
            "CREATE INDEX IF NOT EXISTS idx_sa_settings_uid ON store_affiliate_settings (LOWER(user_id));",
            "CREATE INDEX IF NOT EXISTS idx_sa_partners_uid ON store_affiliates (LOWER(user_id));",
            "CREATE INDEX IF NOT EXISTS idx_sa_partners_uid_code ON store_affiliates (LOWER(user_id), UPPER(code));",
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_sa_partners_portal_uniq ON store_affiliates (portal_token) WHERE portal_token IS NOT NULL;",
            "CREATE INDEX IF NOT EXISTS idx_sa_conv_uid ON store_affiliate_conversions (LOWER(user_id), created_at DESC);",
            "CREATE INDEX IF NOT EXISTS idx_sa_conv_aff ON store_affiliate_conversions (affiliate_id);",
            "CREATE INDEX IF NOT EXISTS idx_sa_conv_payout ON store_affiliate_conversions (payout_status);",
        ]
        for stmt in stmts:
            try:
                cur.execute(stmt)
                conn.commit()
            except Exception as ex:
                conn.rollback()
                print(f"[AFFILIATES MIGRATION NOTICE]: {ex}", flush=True)

        # Preserve & migrate any legacy rows from storefront_affiliates into store_affiliates
        try:
            cur.execute("SELECT to_regclass('public.storefront_affiliates') AS rel;")
            has_legacy = bool(_row_to_dict(cur, cur.fetchone()).get("rel"))
            if has_legacy:
                cur.execute(
                    """
                    SELECT creator_id, affiliate_name, affiliate_email, ref_code,
                           commission_percent, clicks, conversions, total_commission_owed, active, created_at
                    FROM storefront_affiliates
                    ORDER BY id ASC
                    """
                )
                for leg in _rows_to_dicts(cur, cur.fetchall()):
                    code_u = _clean_aff_code(leg.get("ref_code"))
                    if not code_u:
                        continue
                    cur.execute(
                        """
                        INSERT INTO store_affiliates (
                            user_id, name, email, code, commission_percent,
                            portal_token, status, clicks, sales_count,
                            commission_owed_usd, created_at, updated_at
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, COALESCE(%s, NOW()), NOW())
                        ON CONFLICT (user_id, code) DO NOTHING
                        """,
                        (
                            str(leg.get("creator_id") or "").strip(),
                            str(leg.get("affiliate_name") or "Affiliate Partner")[:120],
                            str(leg.get("affiliate_email") or "").strip().lower() or None,
                            code_u,
                            _safe_float(leg.get("commission_percent"), 20.0, 1.0, 90.0),
                            secrets.token_urlsafe(24),
                            "active" if _to_bool(leg.get("active"), True) else "paused",
                            int(leg.get("clicks") or 0),
                            int(leg.get("conversions") or 0),
                            round(float(leg.get("total_commission_owed") or 0.0), 2),
                            leg.get("created_at"),
                        ),
                    )
                conn.commit()
        except Exception as leg_err:
            conn.rollback()
            print(f"[AFFILIATES LEGACY SYNC NOTICE]: {leg_err}", flush=True)

        # Backfill missing portal_token values on existing partners
        try:
            cur.execute("SELECT id FROM store_affiliates WHERE COALESCE(portal_token, '') = ''")
            for missing_row in _rows_to_dicts(cur, cur.fetchall()):
                cur.execute(
                    "UPDATE store_affiliates SET portal_token = %s WHERE id = %s AND COALESCE(portal_token, '') = ''",
                    (secrets.token_urlsafe(24), int(missing_row["id"])),
                )
            conn.commit()
        except Exception:
            conn.rollback()

        cur.close()
        print("[AFFILIATES DB]: Schema verified.", flush=True)
    except Exception as e:
        print(f"[AFFILIATES DB INIT NOTICE]: {e}", flush=True)
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass


def _expand_creator_ident_keys(cursor, ident_keys: List[str], canonical_uid: str = "") -> List[str]:
    """Unifies UUID/email aliases in `users` so every session reads/writes the same creator data."""
    keys: List[str] = []

    def _add(v: Any):
        s = str(v or "").strip().lower()
        if s and s not in keys:
            keys.append(s)

    _add(canonical_uid)
    for k in (ident_keys or []):
        _add(k)
    if not keys:
        return [""]

    try:
        cursor.execute(
            """
            SELECT user_id, email
            FROM users
            WHERE LOWER(user_id::text) = ANY(%s)
               OR LOWER(COALESCE(email, '')) = ANY(%s)
            """,
            (keys, keys),
        )
        matched_emails: List[str] = []
        for row in _rows_to_dicts(cursor, cursor.fetchall()):
            _add(row.get("user_id"))
            em = str(row.get("email") or "").strip().lower()
            if em:
                _add(em)
                if em not in matched_emails:
                    matched_emails.append(em)
        if matched_emails:
            cursor.execute(
                "SELECT user_id, email FROM users WHERE LOWER(COALESCE(email, '')) = ANY(%s)",
                (matched_emails,),
            )
            for row in _rows_to_dicts(cursor, cursor.fetchall()):
                _add(row.get("user_id"))
                _add(row.get("email"))
    except Exception:
        pass
    return keys


def _resolve_canonical_store_uid(cursor, expanded_keys: List[str], fallback_uid: str) -> str:
    clean_fallback = str(fallback_uid or "").strip()
    try:
        cursor.execute(
            """
            SELECT user_id
            FROM creator_stores
            WHERE LOWER(user_id::text) = ANY(%s)
            ORDER BY COALESCE(is_published, FALSE) DESC, updated_at DESC NULLS LAST
            LIMIT 1
            """,
            (expanded_keys,),
        )
        row = _row_to_dict(cursor, cursor.fetchone())
        if row and str(row.get("user_id") or "").strip():
            return str(row["user_id"]).strip()
    except Exception:
        pass
    return clean_fallback


def _invalidate_affiliate_caches(idents: List[Any], store_handle: str = "") -> None:
    for ident in (idents or []):
        s = str(ident or "").strip().lower()
        if s:
            dashboard_boot_cache.delete(user_cache_key(s, "affiliates_overview"))
    if store_handle:
        invalidate_store_handle(store_handle)


def _default_affiliate_settings(uid: str) -> Dict[str, Any]:
    return {
        "user_id": str(uid),
        "is_enabled": True,
        "default_commission_percent": 20.0,
        "cookie_window_days": 30,
        "allow_self_signup": True,
        "auto_approve": False,
        "payout_note": "",
        "updated_at": "",
    }


def load_affiliate_settings(cursor, ident_keys: List[str], canonical_uid: str = "") -> Dict[str, Any]:
    expanded = _expand_creator_ident_keys(cursor, ident_keys, canonical_uid)
    cursor.execute(
        """
        SELECT * FROM store_affiliate_settings
        WHERE LOWER(user_id) = ANY(%s)
        ORDER BY updated_at DESC NULLS LAST
        LIMIT 1
        """,
        (expanded,),
    )
    row = _row_to_dict(cursor, cursor.fetchone())
    base = _default_affiliate_settings(canonical_uid or (expanded[0] if expanded else ""))
    if not row:
        return base
    return {
        "user_id": str(row.get("user_id") or base["user_id"]),
        "is_enabled": _to_bool(row.get("is_enabled"), True),
        "default_commission_percent": _safe_float(row.get("default_commission_percent"), 20.0, 1.0, 90.0),
        "cookie_window_days": _safe_int(row.get("cookie_window_days"), 30, 1, 365),
        "allow_self_signup": _to_bool(row.get("allow_self_signup"), True),
        "auto_approve": _to_bool(row.get("auto_approve"), False),
        "payout_note": str(row.get("payout_note") or "")[:500],
        "updated_at": str(row.get("updated_at") or "")[:19],
    }


def get_public_affiliate_footer_info(cursor, ident_keys: List[str], canonical_uid: str = "") -> Dict[str, Any]:
    """Lightweight public check determining whether to show the storefront footer Affiliates link."""
    try:
        s = load_affiliate_settings(cursor, ident_keys, canonical_uid)
        enabled_signup = bool(s.get("is_enabled", True) and s.get("allow_self_signup", True))
        return {
            "enabled": bool(s.get("is_enabled", True)),
            "allow_self_signup": bool(s.get("allow_self_signup", True)),
            "show_footer_link": enabled_signup,
            "cookie_window_days": int(s.get("cookie_window_days") or 30),
            "default_commission_percent": float(s.get("default_commission_percent") or 20.0),
        }
    except Exception:
        return {
            "enabled": True,
            "allow_self_signup": True,
            "show_footer_link": True,
            "cookie_window_days": 30,
            "default_commission_percent": 20.0,
        }


def _recalc_partner_totals(cur, partner_id: int) -> Dict[str, Any]:
    """Recomputes partner sales_count, revenue, owed, and paid directly from conversions."""
    cur.execute(
        """
        SELECT
            COUNT(*) FILTER (WHERE COALESCE(payout_status, 'pending') != 'voided') AS sales_cnt,
            COALESCE(SUM(CASE WHEN COALESCE(payout_status, 'pending') != 'voided' THEN order_amount_usd ELSE 0 END), 0) AS rev_usd,
            COALESCE(SUM(CASE WHEN COALESCE(payout_status, 'pending') != 'voided' THEN order_amount_inr ELSE 0 END), 0) AS rev_inr,
            COALESCE(SUM(CASE WHEN COALESCE(payout_status, 'pending') = 'pending' THEN commission_usd ELSE 0 END), 0) AS owed_usd,
            COALESCE(SUM(CASE WHEN COALESCE(payout_status, 'pending') = 'pending' THEN commission_inr ELSE 0 END), 0) AS owed_inr,
            COALESCE(SUM(CASE WHEN COALESCE(payout_status, 'pending') = 'paid' THEN commission_usd ELSE 0 END), 0) AS paid_usd,
            COALESCE(SUM(CASE WHEN COALESCE(payout_status, 'pending') = 'paid' THEN commission_inr ELSE 0 END), 0) AS paid_inr
        FROM store_affiliate_conversions
        WHERE affiliate_id = %s
        """,
        (int(partner_id),),
    )
    agg = _row_to_dict(cur, cur.fetchone())
    sales_cnt = int(agg.get("sales_cnt") or 0)
    rev_usd = round(float(agg.get("rev_usd") or 0.0), 2)
    rev_inr = round(float(agg.get("rev_inr") or 0.0), 2)
    owed_usd = round(float(agg.get("owed_usd") or 0.0), 2)
    owed_inr = round(float(agg.get("owed_inr") or 0.0), 2)
    paid_usd = round(float(agg.get("paid_usd") or 0.0), 2)
    paid_inr = round(float(agg.get("paid_inr") or 0.0), 2)

    cur.execute(
        """
        UPDATE store_affiliates
        SET sales_count = %s,
            revenue_usd = %s,
            revenue_inr = %s,
            commission_owed_usd = %s,
            commission_owed_inr = %s,
            commission_paid_usd = %s,
            commission_paid_inr = %s,
            updated_at = NOW()
        WHERE id = %s
        RETURNING *
        """,
        (sales_cnt, rev_usd, rev_inr, owed_usd, owed_inr, paid_usd, paid_inr, int(partner_id)),
    )
    return _row_to_dict(cur, cur.fetchone())


def _generate_unique_partner_code(cur, ident_keys: List[str], seed_name: str = "") -> str:
    prefix = re.sub(r"[^A-Z0-9]", "", str(seed_name or "").strip().upper())[:6]
    if len(prefix) < 2:
        prefix = "PARTNER"
    for attempt in range(12):
        suffix = "".join(secrets.choice(_CODE_ALPHABET) for _ in range(4 if attempt < 6 else 6))
        cand = f"{prefix}{suffix}"[:24]
        cur.execute(
            "SELECT id FROM store_affiliates WHERE LOWER(user_id) = ANY(%s) AND UPPER(code) = %s LIMIT 1",
            (ident_keys, cand),
        )
        if not cur.fetchone():
            return cand
    return "AFF" + "".join(secrets.choice(_CODE_ALPHABET) for _ in range(7))


def _serialize_partner(row: Dict[str, Any], store_handle: str, base_url: str) -> Dict[str, Any]:
    clicks = int(row.get("clicks") or 0)
    sales = int(row.get("sales_count") or 0)
    conv_rate = round((sales / clicks) * 100.0, 1) if clicks > 0 else 0.0
    code = str(row.get("code") or "").upper()
    ptok = str(row.get("portal_token") or "")
    clean_base = base_url.rstrip("/")
    clean_handle = str(store_handle or "").strip().lstrip("@")
    aff_url = (
        f"{clean_base}/store/@{urllib.parse.quote(clean_handle)}?ref={urllib.parse.quote(code)}"
        if clean_handle and code
        else ""
    )
    portal_url = f"{clean_base}/affiliate/{urllib.parse.quote(ptok)}" if ptok else ""
    return {
        "id": int(row["id"]),
        "name": str(row.get("name") or ""),
        "email": str(row.get("email") or ""),
        "code": code,
        "commission_percent": round(float(row.get("commission_percent") or 0.0), 2),
        "payout_method": str(row.get("payout_method") or ""),
        "payout_details": str(row.get("payout_details") or ""),
        "portal_token": ptok,
        "portal_url": portal_url,
        "affiliate_url": aff_url,
        "status": str(row.get("status") or "active").lower(),
        "clicks": clicks,
        "sales_count": sales,
        "conversion_rate": conv_rate,
        "revenue_usd": round(float(row.get("revenue_usd") or 0.0), 2),
        "revenue_inr": round(float(row.get("revenue_inr") or 0.0), 2),
        "commission_owed_usd": round(float(row.get("commission_owed_usd") or 0.0), 2),
        "commission_owed_inr": round(float(row.get("commission_owed_inr") or 0.0), 2),
        "commission_paid_usd": round(float(row.get("commission_paid_usd") or 0.0), 2),
        "commission_paid_inr": round(float(row.get("commission_paid_inr") or 0.0), 2),
        "created_at": str(row.get("created_at") or "")[:19],
    }


def _serialize_conversion(row: Dict[str, Any], mask_email: bool = False) -> Dict[str, Any]:
    raw_buyer = str(row.get("buyer_email") or "")
    buyer_out = mask_buyer_email(raw_buyer) if mask_email else raw_buyer
    return {
        "id": int(row["id"]),
        "affiliate_id": int(row.get("affiliate_id") or 0),
        "affiliate_code": str(row.get("affiliate_code") or "").upper(),
        "partner_name": str(row.get("partner_name") or ""),
        "order_id": str(row.get("order_id") or ""),
        "buyer_email": buyer_out,
        "product_summary": str(row.get("product_summary") or "Digital Product"),
        "currency": str(row.get("currency") or "USD").upper(),
        "order_amount_usd": round(float(row.get("order_amount_usd") or 0.0), 2),
        "order_amount_inr": round(float(row.get("order_amount_inr") or 0.0), 2),
        "commission_percent": round(float(row.get("commission_percent") or 0.0), 2),
        "commission_usd": round(float(row.get("commission_usd") or 0.0), 2),
        "commission_inr": round(float(row.get("commission_inr") or 0.0), 2),
        "payout_status": str(row.get("payout_status") or "pending").lower(),
        "payout_reference": str(row.get("payout_reference") or ""),
        "paid_at": str(row.get("paid_at") or "")[:19],
        "created_at": str(row.get("created_at") or "")[:19],
    }


# ---------------------------------------------------------------------------
# Brevo Notification Helpers (Table-based HTML, strictly via BackgroundTasks)
# ---------------------------------------------------------------------------
def render_affiliate_welcome_email_html(
    store_name: str,
    partner_name: str,
    code: str,
    commission_percent: float,
    affiliate_url: str,
    portal_url: str,
    approved_notice: bool = False,
) -> str:
    s_store = html.escape(str(store_name or "Zephyr Creator Store"))
    s_name = html.escape(str(partner_name or "Partner"))
    s_code = html.escape(str(code or "").upper())
    s_aff_url = html.escape(str(affiliate_url or ""), quote=True)
    s_aff_txt = html.escape(str(affiliate_url or ""))
    s_port_url = html.escape(str(portal_url or ""), quote=True)
    headline = (
        f"Your Affiliate Application Was Approved!"
        if approved_notice
        else f"Welcome to {s_store}&rsquo;s Affiliate Program!"
    )
    return f"""<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:0;background:#f6f5ff;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;color:#0f172a;">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#f6f5ff;padding:24px 12px;">
    <tr><td align="center">
      <table role="presentation" width="560" cellpadding="0" cellspacing="0" border="0" style="max-width:560px;width:100%;background:#ffffff;border:1px solid #e2e8f0;border-radius:18px;overflow:hidden;">
        <tr><td style="background:#0e0b2b;padding:20px 24px;color:#ffffff;">
          <div style="font-size:11px;letter-spacing:0.08em;text-transform:uppercase;color:#a5b4fc;font-weight:700;">{s_store} &bull; Affiliate Program</div>
          <div style="font-size:18px;font-weight:900;margin-top:4px;color:#ffffff;">{headline}</div>
        </td></tr>
        <tr><td style="padding:24px;">
          <p style="margin:0 0 12px;font-size:14px;line-height:1.6;color:#334155;">Hi {s_name},</p>
          <p style="margin:0 0 16px;font-size:14px;line-height:1.6;color:#334155;">You earn <strong>{commission_percent:.1f}% commission</strong> on every paid purchase referred through your unique link.</p>
          <div style="background:#eef2ff;border:1px dashed #6366f1;border-radius:14px;padding:16px;margin-bottom:16px;">
            <div style="font-size:10px;font-weight:800;text-transform:uppercase;color:#3730a3;">Your Affiliate Code &amp; Link</div>
            <div style="font-size:18px;font-weight:900;font-family:monospace;color:#312e81;margin:4px 0;">{s_code}</div>
            <div style="font-size:12px;word-break:break-all;"><a href="{s_aff_url}" style="color:#4f46e5;font-weight:700;">{s_aff_txt}</a></div>
          </div>
          <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
            <tr><td align="center" style="padding:6px 0;">
              <a href="{s_port_url}" style="display:inline-block;background:#4f46e5;color:#ffffff;text-decoration:none;font-weight:800;font-size:14px;padding:12px 26px;border-radius:12px;">Open Partner Dashboard &rarr;</a>
            </td></tr>
          </table>
          <p style="margin:14px 0 0;font-size:11px;color:#64748b;text-align:center;">Bookmark your Partner Dashboard link to copy per-product links &amp; track real-time commissions.</p>
        </td></tr>
      </table>
    </td></tr>
  </table>
</body>
</html>"""


def render_affiliate_commission_email_html(
    store_name: str,
    partner_name: str,
    product_summary: str,
    comm_usd: float,
    comm_inr: float,
    currency: str,
    portal_url: str,
) -> str:
    s_store = html.escape(str(store_name or "Zephyr Creator Store"))
    s_name = html.escape(str(partner_name or "Partner"))
    s_prod = html.escape(str(product_summary or "Digital Product"))
    s_port = html.escape(str(portal_url or ""), quote=True)
    amt_line = f"${comm_usd:.2f} USD" if currency != "INR" else f"₹{comm_inr:.2f} INR (${comm_usd:.2f} USD)"
    return f"""<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:0;background:#f6f5ff;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;color:#0f172a;">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#f6f5ff;padding:24px 12px;">
    <tr><td align="center">
      <table role="presentation" width="560" cellpadding="0" cellspacing="0" border="0" style="max-width:560px;width:100%;background:#ffffff;border:1px solid #e2e8f0;border-radius:18px;overflow:hidden;">
        <tr><td style="background:#0e0b2b;padding:20px 24px;color:#ffffff;">
          <div style="font-size:11px;letter-spacing:0.08em;text-transform:uppercase;color:#6ee7b7;font-weight:700;">{s_store}</div>
          <div style="font-size:18px;font-weight:900;margin-top:4px;color:#ffffff;">New Affiliate Commission Earned!</div>
        </td></tr>
        <tr><td style="padding:24px;">
          <p style="margin:0 0 12px;font-size:14px;color:#334155;">Hi {s_name}, someone just purchased <strong>{s_prod}</strong> using your affiliate link!</p>
          <div style="background:#ecfdf5;border:1px solid #86efac;border-radius:14px;padding:16px;text-align:center;margin:16px 0;">
            <div style="font-size:10px;font-weight:800;text-transform:uppercase;color:#047857;">Commission Credited</div>
            <div style="font-size:22px;font-weight:900;font-family:monospace;color:#065f46;margin-top:4px;">{html.escape(amt_line)}</div>
          </div>
          <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
            <tr><td align="center" style="padding:6px 0;">
              <a href="{s_port}" style="display:inline-block;background:#4f46e5;color:#ffffff;text-decoration:none;font-weight:800;font-size:14px;padding:12px 26px;border-radius:12px;">View Partner Stats &rarr;</a>
            </td></tr>
          </table>
        </td></tr>
      </table>
    </td></tr>
  </table>
</body>
</html>"""


def render_affiliate_payout_email_html(
    store_name: str,
    partner_name: str,
    paid_usd: float,
    paid_inr: float,
    conv_count: int,
    payout_ref: str,
    portal_url: str,
) -> str:
    s_store = html.escape(str(store_name or "Zephyr Creator Store"))
    s_name = html.escape(str(partner_name or "Partner"))
    s_ref = html.escape(str(payout_ref or ""))
    s_port = html.escape(str(portal_url or ""), quote=True)
    parts = []
    if paid_usd > 0:
        parts.append(f"${paid_usd:.2f} USD")
    if paid_inr > 0:
        parts.append(f"₹{paid_inr:.2f} INR")
    money_str = " / ".join(parts) or "$0.00"
    ref_line = f'<div style="font-size:12px;color:#334155;margin-top:6px;">Reference: <strong>{s_ref}</strong></div>' if s_ref else ""
    return f"""<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:0;background:#f6f5ff;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;color:#0f172a;">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#f6f5ff;padding:24px 12px;">
    <tr><td align="center">
      <table role="presentation" width="560" cellpadding="0" cellspacing="0" border="0" style="max-width:560px;width:100%;background:#ffffff;border:1px solid #e2e8f0;border-radius:18px;overflow:hidden;">
        <tr><td style="background:#0e0b2b;padding:20px 24px;color:#ffffff;">
          <div style="font-size:11px;letter-spacing:0.08em;text-transform:uppercase;color:#a5b4fc;font-weight:700;">{s_store}</div>
          <div style="font-size:18px;font-weight:900;margin-top:4px;color:#ffffff;">Affiliate Payout Marked Paid!</div>
        </td></tr>
        <tr><td style="padding:24px;">
          <p style="margin:0 0 12px;font-size:14px;color:#334155;">Hi {s_name}, {int(conv_count)} commission conversion(s) have been settled by <strong>{s_store}</strong>.</p>
          <div style="background:#eef2ff;border:1px solid #c7d2fe;border-radius:14px;padding:16px;text-align:center;margin:16px 0;">
            <div style="font-size:10px;font-weight:800;text-transform:uppercase;color:#3730a3;">Total Settled</div>
            <div style="font-size:20px;font-weight:900;font-family:monospace;color:#312e81;margin-top:4px;">{html.escape(money_str)}</div>
            {ref_line}
          </div>
          <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
            <tr><td align="center"><a href="{s_port}" style="display:inline-block;background:#4f46e5;color:#ffffff;text-decoration:none;font-weight:800;font-size:14px;padding:12px 26px;border-radius:12px;">Open Partner Portal &rarr;</a></td></tr>
          </table>
        </td></tr>
      </table>
    </td></tr>
  </table>
</body>
</html>"""


def _bg_send_email(to_email: str, subject: str, html_body: str, sender_name: str) -> None:
    try:
        if to_email and _EMAIL_RE.match(to_email.strip().lower()) and is_brevo_configured():
            send_brevo_recovery_email(to_email.strip().lower(), subject, html_body, store_name=sender_name)
    except Exception as ex:
        print(f"[AFFILIATE EMAIL NOTICE]: {ex}", flush=True)


# ---------------------------------------------------------------------------
# Idempotent Order Attribution Engine
# ---------------------------------------------------------------------------
def process_affiliate_conversion_for_order(
    get_db_fn: Callable,
    order_row: dict,
    rates: Dict[str, float],
    base_url: str,
    send_email_async: bool = True,
) -> Dict[str, Any]:
    """
    Idempotently records an affiliate conversion for a paid storefront order.
    Enforces:
    - Mutual exclusion with Buyer Referrals (`?bref=`).
    - Self-commission blocking (buyer email matches affiliate or creator email).
    - UNIQUE(user_id, order_id) strict deduplication across webhook + redirect retries.
    - Dual USD & INR accounting using live/cached FX rates.
    """
    ref_code = _clean_aff_code(order_row.get("ref_code"))
    creator_uid = str(order_row.get("creator_user_id") or "").strip()
    order_id = str(order_row.get("tx_ref") or order_row.get("id") or "").strip()
    buyer_email = str(order_row.get("buyer_email") or "").strip().lower()
    gateway = str(order_row.get("gateway") or "").strip().lower()
    paid_amount = float(order_row.get("amount") or 0.0)
    paid_curr = str(order_row.get("currency") or "USD").strip().upper()

    if not ref_code or not creator_uid or not order_id or paid_amount <= 0.0 or gateway == "free":
        return {"processed": False, "reason": "ineligible"}

    # Mutual exclusion: do NOT double-attribute when Buyer Referral (?bref=) applies to the order
    bref_code = str(order_row.get("buyer_referral_code") or "").strip()
    if bref_code:
        return {"processed": False, "reason": "bref_mutual_exclusion"}

    inr_rate = float((rates or {}).get("INR") or 84.50)
    if paid_curr == "INR":
        order_inr = round(paid_amount, 2)
        order_usd = round(paid_amount / inr_rate, 2) if inr_rate > 0 else 0.0
    elif paid_curr == "USD":
        order_usd = round(paid_amount, 2)
        order_inr = round(paid_amount * inr_rate, 2)
    else:
        src_rate = float((rates or {}).get(paid_curr) or 1.0)
        order_usd = round(paid_amount / src_rate, 2) if src_rate > 0 else round(paid_amount, 2)
        order_inr = round(order_usd * inr_rate, 2)

    ident_keys = [creator_uid.lower()]
    seller_em = str(order_row.get("seller_email") or "").strip().lower()
    if seller_em and seller_em not in ident_keys:
        ident_keys.append(seller_em)

    email_job = None
    conn = None
    try:
        conn = get_db_fn()
        cur = conn.cursor()
        expanded = _expand_creator_ident_keys(cur, ident_keys, creator_uid)
        settings = load_affiliate_settings(cur, expanded, creator_uid)
        if not settings["is_enabled"]:
            return {"processed": False, "reason": "disabled"}

        cur.execute(
            """
            SELECT * FROM store_affiliates
            WHERE LOWER(user_id) = ANY(%s)
              AND UPPER(code) = %s
              AND LOWER(COALESCE(status, 'active')) = 'active'
            LIMIT 1
            """,
            (expanded, ref_code),
        )
        partner = _row_to_dict(cur, cur.fetchone())
        if not partner:
            return {"processed": False, "reason": "partner_not_found"}

        # Anti-fraud self-commission block (silent: never blocks checkout, simply skips commission)
        partner_email = str(partner.get("email") or "").strip().lower()
        blocked_emails = {k for k in expanded if "@" in k}
        if partner_email:
            blocked_emails.add(partner_email)
        if buyer_email and buyer_email in blocked_emails:
            return {"processed": False, "reason": "self_commission_blocked"}

        pct = _safe_float(partner.get("commission_percent"), settings["default_commission_percent"], 1.0, 90.0)
        comm_usd = round(order_usd * (pct / 100.0), 2)
        comm_inr = round(order_inr * (pct / 100.0), 2)
        canonical_uid = str(partner.get("user_id") or creator_uid)
        prod_summary = str(order_row.get("item_title") or order_row.get("product_title") or "Digital Product")[:180]

        cur.execute(
            """
            INSERT INTO store_affiliate_conversions (
                user_id, affiliate_id, affiliate_code, order_id, buyer_email,
                product_summary, currency, order_amount_usd, order_amount_inr,
                commission_percent, commission_usd, commission_inr, payout_status
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'pending')
            ON CONFLICT (user_id, order_id) DO NOTHING
            RETURNING id
            """,
            (
                canonical_uid,
                int(partner["id"]),
                str(partner["code"]).upper(),
                order_id,
                buyer_email or None,
                prod_summary,
                paid_curr,
                order_usd,
                order_inr,
                pct,
                comm_usd,
                comm_inr,
            ),
        )
        conv = _row_to_dict(cur, cur.fetchone())
        if not conv:
            conn.commit()
            return {"processed": False, "reason": "duplicate"}

        _recalc_partner_totals(cur, int(partner["id"]))
        conn.commit()

        store_handle = str(order_row.get("store_handle") or "").strip().lstrip("@")
        _invalidate_affiliate_caches(expanded, store_handle)

        if partner_email and _EMAIL_RE.match(partner_email):
            store_name = str(order_row.get("store_name") or f"@{store_handle}" or "Zephyr Creator Store")
            portal_url = f"{base_url.rstrip('/')}/affiliate/{urllib.parse.quote(str(partner.get('portal_token') or ''))}"
            html_msg = render_affiliate_commission_email_html(
                store_name,
                str(partner.get("name") or "Partner"),
                prod_summary,
                comm_usd,
                comm_inr,
                paid_curr,
                portal_url,
            )
            email_job = (partner_email, f"New Affiliate Commission Earned ({store_name})", html_msg, store_name)

        if email_job:
            if send_email_async:
                threading.Thread(target=_bg_send_email, args=email_job, daemon=True).start()
            else:
                _bg_send_email(*email_job)

        return {
            "processed": True,
            "conversion_id": int(conv["id"]),
            "affiliate_id": int(partner["id"]),
            "commission_usd": comm_usd,
            "commission_inr": comm_inr,
        }
    except Exception as ex:
        if conn:
            try:
                conn.rollback()
            except Exception:
                pass
        print(f"[AFFILIATE CONVERSION NOTICE]: {ex}", flush=True)
        return {"processed": False, "reason": "error"}
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass


def _public_base_url(request: Request) -> str:
    xf_proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip()
    xf_host = (request.headers.get("x-forwarded-host") or request.headers.get("host") or "").split(",")[0].strip()
    if xf_host:
        proto = xf_proto or request.url.scheme or "https"
        return f"{proto}://{xf_host}".rstrip("/")
    return str(request.base_url).rstrip("/")


def create_affiliates_router(deps: Dict[str, Any]) -> APIRouter:
    router = APIRouter(tags=["affiliates"])
    get_db = deps["get_db"]
    resolve_user = deps["resolve_user"]
    ident_keys_fn = deps["ident_keys"]
    require_plan_tier_fn = deps.get("require_plan_tier")

    def _require_pro(user_dict: dict) -> None:
        if require_plan_tier_fn:
            require_plan_tier_fn(user_dict, "plus", "Affiliate Program")

    def _load_store_handle(cur, expanded_keys: List[str]) -> Tuple[str, str]:
        cur.execute(
            """
            SELECT handle, display_name
            FROM creator_stores
            WHERE LOWER(user_id::text) = ANY(%s)
            ORDER BY COALESCE(is_published, FALSE) DESC, updated_at DESC NULLS LAST
            LIMIT 1
            """,
            (expanded_keys,),
        )
        cs = _row_to_dict(cur, cur.fetchone())
        return (
            str(cs.get("handle") or "").strip().lstrip("@"),
            str(cs.get("display_name") or "").strip(),
        )

    # ------------------------------------------------------------------
    # Creator Dashboard Endpoints (Authenticated, Pro-gated, Cached)
    # ------------------------------------------------------------------
    @router.get("/api/store/affiliates/overview")
    def get_affiliates_overview(request: Request, response: Response, user_id: Optional[str] = None, refresh: Optional[str] = None):
        response.headers["Cache-Control"] = "private, no-store"
        user_dict = resolve_user(request, user_id)
        _require_pro(user_dict)
        uid = str(user_dict["user_id"])
        ident_keys = ident_keys_fn(user_dict, user_id or "")
        base = _public_base_url(request)

        ckey = user_cache_key(uid, "affiliates_overview")
        if str(refresh or "").strip().lower() in ("1", "true", "yes", "on"):
            _invalidate_aff_cache(ident_keys + [uid])
        elif ckey:
            cached = dashboard_boot_cache.get(ckey)
            if cached is not None:
                return cached

        conn = get_db()
        cur = conn.cursor()
        try:
            expanded = _expand_creator_ident_keys(cur, ident_keys, uid)
            canonical_uid = _resolve_canonical_store_uid(cur, expanded, uid)
            settings = load_affiliate_settings(cur, expanded, canonical_uid)
            store_handle, _ = _load_store_handle(cur, expanded)

            cur.execute(
                """
                SELECT * FROM store_affiliates
                WHERE LOWER(user_id) = ANY(%s)
                ORDER BY CASE WHEN LOWER(COALESCE(status,'active')) = 'pending' THEN 0 ELSE 1 END,
                         created_at DESC, id DESC
                """,
                (expanded,),
            )
            partner_rows = _rows_to_dicts(cur, cur.fetchall())

            cur.execute(
                """
                SELECT c.*, a.name AS partner_name
                FROM store_affiliate_conversions c
                LEFT JOIN store_affiliates a ON a.id = c.affiliate_id
                WHERE LOWER(c.user_id) = ANY(%s)
                ORDER BY c.created_at DESC, c.id DESC
                LIMIT 250
                """,
                (expanded,),
            )
            conv_rows = _rows_to_dicts(cur, cur.fetchall())
        finally:
            conn.close()

        partners = [_serialize_partner(r, store_handle, base) for r in partner_rows]
        conversions = [_serialize_conversion(c, mask_email=False) for c in conv_rows]

        active_cnt = sum(1 for p in partners if p["status"] == "active")
        pending_cnt = sum(1 for p in partners if p["status"] == "pending")
        tot_clicks = sum(p["clicks"] for p in partners)
        tot_sales = sum(p["sales_count"] for p in partners)
        conv_rate = round((tot_sales / tot_clicks) * 100.0, 1) if tot_clicks > 0 else 0.0

        public_signup_url = (
            f"{base}/store/@{urllib.parse.quote(store_handle)}/affiliates"
            if store_handle
            else ""
        )

        payload = {
            "settings": settings,
            "summary": {
                "active_partners": active_cnt,
                "pending_applications": pending_cnt,
                "total_clicks": tot_clicks,
                "total_sales": tot_sales,
                "conversion_rate": conv_rate,
                "revenue_usd": round(sum(p["revenue_usd"] for p in partners), 2),
                "revenue_inr": round(sum(p["revenue_inr"] for p in partners), 2),
                "owed_usd": round(sum(p["commission_owed_usd"] for p in partners), 2),
                "owed_inr": round(sum(p["commission_owed_inr"] for p in partners), 2),
                "paid_usd": round(sum(p["commission_paid_usd"] for p in partners), 2),
                "paid_inr": round(sum(p["commission_paid_inr"] for p in partners), 2),
            },
            "partners": partners,
            "conversions": conversions,
            "store_handle": store_handle,
            "public_signup_url": public_signup_url,
            "brevo_connected": bool(is_brevo_configured()),
        }
        if ckey:
            for ik in expanded:
                k2 = user_cache_key(ik, "affiliates_overview")
                if k2:
                    dashboard_boot_cache.set(k2, payload, ttl_seconds=25.0)
        return payload

    @router.put("/api/store/affiliates/settings")
    def save_affiliates_settings(request: Request, payload: dict):
        user_dict = resolve_user(request, payload.get("user_id"))
        _require_pro(user_dict)
        uid = str(user_dict["user_id"])
        ident_keys = ident_keys_fn(user_dict, str(payload.get("user_id") or ""))

        is_enabled = _to_bool(payload.get("is_enabled"), True)
        default_comm = _safe_float(payload.get("default_commission_percent"), 20.0, 1.0, 90.0)
        cookie_days = _safe_int(payload.get("cookie_window_days"), 30, 1, 365)
        allow_signup = _to_bool(payload.get("allow_self_signup"), True)
        auto_approve = _to_bool(payload.get("auto_approve"), False)
        payout_note = str(payload.get("payout_note") or "").strip()[:500]

        conn = get_db()
        cur = conn.cursor()
        store_handle = ""
        try:
            expanded = _expand_creator_ident_keys(cur, ident_keys, uid)
            canonical_uid = _resolve_canonical_store_uid(cur, expanded, uid)
            store_handle, _ = _load_store_handle(cur, expanded)
            cur.execute(
                """
                INSERT INTO store_affiliate_settings (
                    user_id, is_enabled, default_commission_percent, cookie_window_days,
                    allow_self_signup, auto_approve, payout_note, updated_at
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, NOW())
                ON CONFLICT (user_id) DO UPDATE SET
                    is_enabled = EXCLUDED.is_enabled,
                    default_commission_percent = EXCLUDED.default_commission_percent,
                    cookie_window_days = EXCLUDED.cookie_window_days,
                    allow_self_signup = EXCLUDED.allow_self_signup,
                    auto_approve = EXCLUDED.auto_approve,
                    payout_note = EXCLUDED.payout_note,
                    updated_at = NOW()
                """,
                (canonical_uid, is_enabled, default_comm, cookie_days, allow_signup, auto_approve, payout_note),
            )
            conn.commit()
            saved = load_affiliate_settings(cur, expanded, canonical_uid)
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

        _invalidate_affiliate_caches(expanded, store_handle)
        return {"ok": True, "settings": saved}

    @router.post("/api/store/affiliates/partners")
    def create_affiliate_partner(request: Request, payload: dict, background_tasks: BackgroundTasks):
        user_dict = resolve_user(request, payload.get("user_id"))
        _require_pro(user_dict)
        uid = str(user_dict["user_id"])
        ident_keys = ident_keys_fn(user_dict, str(payload.get("user_id") or ""))
        base = _public_base_url(request)

        name = str(payload.get("name") or payload.get("affiliate_name") or "").strip()[:120]
        email = str(payload.get("email") or payload.get("affiliate_email") or "").strip().lower()[:255]
        raw_code = str(payload.get("code") or payload.get("ref_code") or "").strip()
        payout_method = str(payload.get("payout_method") or "").strip()[:60]
        if payout_method.lower().replace("-", "_").replace(" ", "_") in ("bank_transfer", "bank"):
            raise HTTPException(
                status_code=400,
                detail="Bank Transfer is no longer supported. Please choose UPI (India), PayPal (Global USD), or Other.",
            )
        payout_details = str(payload.get("payout_details") or "").strip()[:240]

        if not name:
            raise HTTPException(status_code=400, detail="Partner name is required.")
        if email and not _EMAIL_RE.match(email):
            raise HTTPException(status_code=400, detail="Enter a valid partner email address.")

        conn = get_db()
        cur = conn.cursor()
        email_job = None
        try:
            expanded = _expand_creator_ident_keys(cur, ident_keys, uid)
            canonical_uid = _resolve_canonical_store_uid(cur, expanded, uid)
            settings = load_affiliate_settings(cur, expanded, canonical_uid)
            store_handle, store_name = _load_store_handle(cur, expanded)
            comm_pct = _safe_float(
                payload.get("commission_percent"),
                settings["default_commission_percent"],
                1.0,
                90.0,
            )

            if raw_code:
                code = _clean_aff_code(raw_code)
                if not re.match(r"^[A-Z0-9_-]{3,40}$", code):
                    raise HTTPException(status_code=400, detail="Partner code must be 3–40 letters, numbers, hyphens, or underscores.")
                cur.execute(
                    "SELECT id FROM store_affiliates WHERE LOWER(user_id) = ANY(%s) AND UPPER(code) = %s LIMIT 1",
                    (expanded, code),
                )
                if cur.fetchone():
                    raise HTTPException(status_code=409, detail=f"Affiliate code '{code}' already exists on your store.")
            else:
                code = _generate_unique_partner_code(cur, expanded, name)

            if email:
                cur.execute(
                    "SELECT id FROM store_affiliates WHERE LOWER(user_id) = ANY(%s) AND LOWER(COALESCE(email,'')) = %s LIMIT 1",
                    (expanded, email),
                )
                if cur.fetchone():
                    raise HTTPException(status_code=409, detail=f"An affiliate partner with email '{email}' already exists on your store.")

            portal_token = secrets.token_urlsafe(24)
            cur.execute(
                """
                INSERT INTO store_affiliates (
                    user_id, name, email, code, commission_percent,
                    payout_method, payout_details, portal_token, status
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 'active')
                RETURNING *
                """,
                (canonical_uid, name, email or None, code, comm_pct, payout_method, payout_details, portal_token),
            )
            inserted = _row_to_dict(cur, cur.fetchone())
            conn.commit()
            partner_out = _serialize_partner(inserted, store_handle, base)
        except HTTPException:
            conn.rollback()
            raise
        except Exception as ex:
            conn.rollback()
            if "unique" in str(ex).lower():
                raise HTTPException(status_code=409, detail="Affiliate code already exists on your store.")
            raise HTTPException(status_code=500, detail=f"Could not create partner: {str(ex)}")
        finally:
            conn.close()

        _invalidate_affiliate_caches(expanded, store_handle)
        if email:
            s_disp = store_name or (f"@{store_handle}" if store_handle else "Zephyr Store")
            html_msg = render_affiliate_welcome_email_html(
                s_disp, name, code, comm_pct, partner_out["affiliate_url"], partner_out["portal_url"], approved_notice=False
            )
            background_tasks.add_task(_bg_send_email, email, f"Welcome to {s_disp}'s Affiliate Program", html_msg, s_disp)

        return {"ok": True, "partner": partner_out}

    @router.patch("/api/store/affiliates/partners/{partner_id}")
    def update_affiliate_partner(partner_id: int, request: Request, payload: dict, background_tasks: BackgroundTasks):
        user_dict = resolve_user(request, payload.get("user_id"))
        _require_pro(user_dict)
        uid = str(user_dict["user_id"])
        ident_keys = ident_keys_fn(user_dict, str(payload.get("user_id") or ""))
        base = _public_base_url(request)

        conn = get_db()
        cur = conn.cursor()
        approved_email_job = None
        try:
            expanded = _expand_creator_ident_keys(cur, ident_keys, uid)
            store_handle, store_name = _load_store_handle(cur, expanded)
            cur.execute(
                "SELECT * FROM store_affiliates WHERE id = %s AND LOWER(user_id) = ANY(%s) LIMIT 1",
                (int(partner_id), expanded),
            )
            existing = _row_to_dict(cur, cur.fetchone())
            if not existing:
                raise HTTPException(status_code=404, detail="Affiliate partner not found.")

            prev_status = str(existing.get("status") or "active").lower()
            new_status = str(payload.get("status") or prev_status).strip().lower()
            if new_status not in _ALLOWED_PARTNER_STATUSES:
                raise HTTPException(status_code=400, detail="Invalid partner status.")

            new_name = str(payload.get("name") if payload.get("name") is not None else existing.get("name") or "").strip()[:120]
            if not new_name:
                raise HTTPException(status_code=400, detail="Partner name cannot be empty.")

            new_email = str(payload.get("email") if payload.get("email") is not None else existing.get("email") or "").strip().lower()[:255]
            if new_email and not _EMAIL_RE.match(new_email):
                raise HTTPException(status_code=400, detail="Enter a valid partner email address.")

            new_comm = _safe_float(
                payload.get("commission_percent") if payload.get("commission_percent") is not None else existing.get("commission_percent"),
                20.0,
                1.0,
                90.0,
            )
            new_pm = str(payload.get("payout_method") if payload.get("payout_method") is not None else existing.get("payout_method") or "").strip()[:60]
            old_pm = str(existing.get("payout_method") or "").strip()
            if (
                new_pm.lower().replace("-", "_").replace(" ", "_") in ("bank_transfer", "bank")
                and new_pm.lower() != old_pm.lower()
            ):
                raise HTTPException(
                    status_code=400,
                    detail="Bank Transfer is no longer supported. Please choose UPI, PayPal, or Other.",
                )
            new_pd = str(payload.get("payout_details") if payload.get("payout_details") is not None else existing.get("payout_details") or "").strip()[:240]

            cur.execute(
                """
                UPDATE store_affiliates
                SET name = %s, email = %s, commission_percent = %s,
                    payout_method = %s, payout_details = %s, status = %s, updated_at = NOW()
                WHERE id = %s
                RETURNING *
                """,
                (new_name, new_email or None, new_comm, new_pm, new_pd, new_status, int(partner_id)),
            )
            updated = _row_to_dict(cur, cur.fetchone())
            conn.commit()
            partner_out = _serialize_partner(updated, store_handle, base)
        except HTTPException:
            conn.rollback()
            raise
        finally:
            conn.close()

        _invalidate_affiliate_caches(expanded, store_handle)
        if prev_status == "pending" and new_status == "active" and new_email:
            s_disp = store_name or (f"@{store_handle}" if store_handle else "Zephyr Store")
            html_msg = render_affiliate_welcome_email_html(
                s_disp, new_name, partner_out["code"], new_comm, partner_out["affiliate_url"], partner_out["portal_url"], approved_notice=True
            )
            background_tasks.add_task(_bg_send_email, new_email, f"You're Approved! {s_disp} Affiliate Program", html_msg, s_disp)

        return {"ok": True, "partner": partner_out}

    @router.delete("/api/store/affiliates/partners/{partner_id}")
    def delete_affiliate_partner(partner_id: int, request: Request, user_id: Optional[str] = None):
        user_dict = resolve_user(request, user_id)
        _require_pro(user_dict)
        uid = str(user_dict["user_id"])
        ident_keys = ident_keys_fn(user_dict, user_id or "")

        conn = get_db()
        cur = conn.cursor()
        store_handle = ""
        try:
            expanded = _expand_creator_ident_keys(cur, ident_keys, uid)
            store_handle, _ = _load_store_handle(cur, expanded)
            cur.execute(
                "SELECT id, sales_count FROM store_affiliates WHERE id = %s AND LOWER(user_id) = ANY(%s) LIMIT 1",
                (int(partner_id), expanded),
            )
            existing = _row_to_dict(cur, cur.fetchone())
            if not existing:
                raise HTTPException(status_code=404, detail="Affiliate partner not found.")
            cur.execute(
                "SELECT COUNT(*) AS cnt FROM store_affiliate_conversions WHERE affiliate_id = %s",
                (int(partner_id),),
            )
            conv_cnt = int(_row_to_dict(cur, cur.fetchone()).get("cnt") or 0)
            if conv_cnt > 0 or int(existing.get("sales_count") or 0) > 0:
                raise HTTPException(
                    status_code=409,
                    detail="Cannot delete a partner with existing conversions. Pause the partner instead to preserve your payout ledger.",
                )
            cur.execute("DELETE FROM store_affiliates WHERE id = %s", (int(partner_id),))
            conn.commit()
        except HTTPException:
            conn.rollback()
            raise
        finally:
            conn.close()

        _invalidate_affiliate_caches(expanded, store_handle)
        return {"ok": True, "deleted_id": int(partner_id)}

    @router.post("/api/store/affiliates/conversions/{conversion_id}/mark-paid")
    def mark_affiliate_conversion_paid(
        conversion_id: int,
        request: Request,
        background_tasks: BackgroundTasks,
        payload: Optional[dict] = Body(default=None),
    ):
        body = payload or {}
        user_dict = resolve_user(request, body.get("user_id"))
        _require_pro(user_dict)
        uid = str(user_dict["user_id"])
        ident_keys = ident_keys_fn(user_dict, str(body.get("user_id") or ""))
        base = _public_base_url(request)
        payout_ref = str(body.get("payout_reference") or "").strip()[:120]

        conn = get_db()
        cur = conn.cursor()
        email_job = None
        store_handle = ""
        try:
            expanded = _expand_creator_ident_keys(cur, ident_keys, uid)
            store_handle, store_name = _load_store_handle(cur, expanded)
            cur.execute(
                "SELECT * FROM store_affiliate_conversions WHERE id = %s AND LOWER(user_id) = ANY(%s) LIMIT 1",
                (int(conversion_id), expanded),
            )
            conv = _row_to_dict(cur, cur.fetchone())
            if not conv:
                raise HTTPException(status_code=404, detail="Conversion not found.")
            if str(conv.get("payout_status") or "").lower() == "voided":
                raise HTTPException(status_code=400, detail="Voided conversions cannot be marked paid.")

            was_paid = str(conv.get("payout_status") or "").lower() == "paid"
            cur.execute(
                """
                UPDATE store_affiliate_conversions
                SET payout_status = 'paid',
                    payout_reference = CASE WHEN %s != '' THEN %s ELSE payout_reference END,
                    paid_at = COALESCE(paid_at, NOW())
                WHERE id = %s
                RETURNING *
                """,
                (payout_ref, payout_ref, int(conversion_id)),
            )
            upd_conv = _row_to_dict(cur, cur.fetchone())
            partner = _recalc_partner_totals(cur, int(conv["affiliate_id"]))
            conn.commit()

            p_email = str(partner.get("email") or "").strip().lower()
            if not was_paid and p_email and _EMAIL_RE.match(p_email):
                s_disp = store_name or (f"@{store_handle}" if store_handle else "Zephyr Store")
                p_url = f"{base}/affiliate/{urllib.parse.quote(str(partner.get('portal_token') or ''))}"
                html_msg = render_affiliate_payout_email_html(
                    s_disp,
                    str(partner.get("name") or "Partner"),
                    float(upd_conv.get("commission_usd") or 0.0),
                    float(upd_conv.get("commission_inr") or 0.0),
                    1,
                    payout_ref or str(upd_conv.get("payout_reference") or ""),
                    p_url,
                )
                email_job = (p_email, f"Affiliate Payout Settled ({s_disp})", html_msg, s_disp)
        except HTTPException:
            conn.rollback()
            raise
        finally:
            conn.close()

        _invalidate_affiliate_caches(expanded, store_handle)
        if email_job:
            background_tasks.add_task(_bg_send_email, *email_job)
        return {"ok": True, "conversion": _serialize_conversion(upd_conv), "partner": _serialize_partner(partner, store_handle, base)}

    @router.post("/api/store/affiliates/conversions/{conversion_id}/void")
    def void_affiliate_conversion(
        conversion_id: int,
        request: Request,
        payload: Optional[dict] = Body(default=None),
    ):
        body = payload or {}
        user_dict = resolve_user(request, body.get("user_id"))
        _require_pro(user_dict)
        uid = str(user_dict["user_id"])
        ident_keys = ident_keys_fn(user_dict, str(body.get("user_id") or ""))
        base = _public_base_url(request)

        conn = get_db()
        cur = conn.cursor()
        store_handle = ""
        try:
            expanded = _expand_creator_ident_keys(cur, ident_keys, uid)
            store_handle, _ = _load_store_handle(cur, expanded)
            cur.execute(
                "SELECT * FROM store_affiliate_conversions WHERE id = %s AND LOWER(user_id) = ANY(%s) LIMIT 1",
                (int(conversion_id), expanded),
            )
            conv = _row_to_dict(cur, cur.fetchone())
            if not conv:
                raise HTTPException(status_code=404, detail="Conversion not found.")
            cur.execute(
                "UPDATE store_affiliate_conversions SET payout_status = 'voided' WHERE id = %s RETURNING *",
                (int(conversion_id),),
            )
            upd_conv = _row_to_dict(cur, cur.fetchone())
            partner = _recalc_partner_totals(cur, int(conv["affiliate_id"]))
            conn.commit()
        except HTTPException:
            conn.rollback()
            raise
        finally:
            conn.close()

        _invalidate_affiliate_caches(expanded, store_handle)
        return {"ok": True, "conversion": _serialize_conversion(upd_conv), "partner": _serialize_partner(partner, store_handle, base)}

    @router.post("/api/store/affiliates/partners/{partner_id}/mark-all-paid")
    def mark_partner_all_paid(
        partner_id: int,
        request: Request,
        background_tasks: BackgroundTasks,
        payload: Optional[dict] = Body(default=None),
    ):
        body = payload or {}
        user_dict = resolve_user(request, body.get("user_id"))
        _require_pro(user_dict)
        uid = str(user_dict["user_id"])
        ident_keys = ident_keys_fn(user_dict, str(body.get("user_id") or ""))
        base = _public_base_url(request)
        payout_ref = str(body.get("payout_reference") or "").strip()[:120]

        conn = get_db()
        cur = conn.cursor()
        email_job = None
        store_handle = ""
        settled_cnt = 0
        try:
            expanded = _expand_creator_ident_keys(cur, ident_keys, uid)
            store_handle, store_name = _load_store_handle(cur, expanded)
            cur.execute(
                "SELECT * FROM store_affiliates WHERE id = %s AND LOWER(user_id) = ANY(%s) LIMIT 1",
                (int(partner_id), expanded),
            )
            existing = _row_to_dict(cur, cur.fetchone())
            if not existing:
                raise HTTPException(status_code=404, detail="Affiliate partner not found.")

            cur.execute(
                """
                UPDATE store_affiliate_conversions
                SET payout_status = 'paid',
                    payout_reference = CASE WHEN %s != '' THEN %s ELSE payout_reference END,
                    paid_at = NOW()
                WHERE affiliate_id = %s
                  AND LOWER(user_id) = ANY(%s)
                  AND COALESCE(payout_status, 'pending') = 'pending'
                RETURNING commission_usd, commission_inr
                """,
                (payout_ref, payout_ref, int(partner_id), expanded),
            )
            settled_rows = _rows_to_dicts(cur, cur.fetchall())
            settled_cnt = len(settled_rows)
            settled_usd = round(sum(float(r.get("commission_usd") or 0.0) for r in settled_rows), 2)
            settled_inr = round(sum(float(r.get("commission_inr") or 0.0) for r in settled_rows), 2)

            partner = _recalc_partner_totals(cur, int(partner_id))
            conn.commit()

            p_email = str(partner.get("email") or "").strip().lower()
            if settled_cnt > 0 and p_email and _EMAIL_RE.match(p_email):
                s_disp = store_name or (f"@{store_handle}" if store_handle else "Zephyr Store")
                p_url = f"{base}/affiliate/{urllib.parse.quote(str(partner.get('portal_token') or ''))}"
                html_msg = render_affiliate_payout_email_html(
                    s_disp, str(partner.get("name") or "Partner"), settled_usd, settled_inr, settled_cnt, payout_ref, p_url
                )
                email_job = (p_email, f"Affiliate Payout Settled ({s_disp})", html_msg, s_disp)
        except HTTPException:
            conn.rollback()
            raise
        finally:
            conn.close()

        _invalidate_affiliate_caches(expanded, store_handle)
        if email_job:
            background_tasks.add_task(_bg_send_email, *email_job)
        return {"ok": True, "settled_count": settled_cnt, "partner": _serialize_partner(partner, store_handle, base)}

    # ------------------------------------------------------------------
    # Public Storefront & Partner Self-Serve Portal Endpoints
    # ------------------------------------------------------------------
    def _load_published_store_by_handle(cur, clean_handle: str) -> Optional[Dict[str, Any]]:
        cur.execute(
            """
            SELECT cs.*, u.email AS creator_email, u.brand_title, u.brand_logo_url, u.brand_accent_color
            FROM creator_stores cs
            JOIN users u ON LOWER(u.user_id::text) = LOWER(cs.user_id::text)
            WHERE LOWER(cs.handle) = %s AND COALESCE(cs.is_published, FALSE) = TRUE
            LIMIT 1
            """,
            (clean_handle,),
        )
        row = _row_to_dict(cur, cur.fetchone())
        return row or None

    @router.post("/api/public/affiliates/track-click")
    def track_public_affiliate_click(payload: dict):
        handle = str(payload.get("handle") or "").strip().lstrip("@").lower()
        code = _clean_aff_code(payload.get("code") or payload.get("ref_code"))
        if not handle or not code:
            return {"valid": False}

        conn = get_db()
        cur = conn.cursor()
        try:
            st = _load_published_store_by_handle(cur, handle)
            if not st:
                return {"valid": False}
            ident_keys = ident_keys_fn(st)
            expanded = _expand_creator_ident_keys(cur, ident_keys, str(st["user_id"]))
            settings = load_affiliate_settings(cur, expanded, str(st["user_id"]))
            if not settings["is_enabled"]:
                return {"valid": False}

            cur.execute(
                """
                UPDATE store_affiliates
                SET clicks = COALESCE(clicks, 0) + 1, updated_at = NOW()
                WHERE LOWER(user_id) = ANY(%s)
                  AND UPPER(code) = %s
                  AND LOWER(COALESCE(status, 'active')) = 'active'
                RETURNING id, name, code
                """,
                (expanded, code),
            )
            upd = _row_to_dict(cur, cur.fetchone())
            if not upd:
                conn.rollback()
                return {"valid": False}
            conn.commit()
            _invalidate_affiliate_caches(expanded, handle)
            return {
                "valid": True,
                "code": str(upd["code"]).upper(),
                "partner_name": str(upd.get("name") or ""),
                "cookie_window_days": int(settings["cookie_window_days"]),
            }
        except Exception:
            conn.rollback()
            return {"valid": False}
        finally:
            conn.close()

    @router.get("/store/@{handle}/affiliates", response_class=HTMLResponse)
    @router.get("/store/{handle}/affiliates", response_class=HTMLResponse)
    def public_affiliate_signup_page(request: Request, handle: str):
        clean_handle = (handle or "").strip().lstrip("@").lower()
        base = _public_base_url(request)
        conn = get_db()
        cur = conn.cursor()
        try:
            st = _load_published_store_by_handle(cur, clean_handle)
            if not st:
                return _templates.TemplateResponse(
                    request=request,
                    name="affiliate_portal.html",
                    context={
                        "mode": "not_found",
                        "store": None,
                        "settings": {},
                        "program_open": False,
                        "accent_color": "#6366f1",
                    },
                    status_code=404,
                )
            expanded = _expand_creator_ident_keys(cur, ident_keys_fn(st), str(st["user_id"]))
            settings = load_affiliate_settings(cur, expanded, str(st["user_id"]))
        finally:
            conn.close()

        store_ctx = {
            "handle": st["handle"],
            "display_name": st.get("display_name") or st.get("brand_title") or f"@{st['handle']}",
            "logo_url": st.get("brand_logo_url") or "",
            "store_url": f"{base}/store/@{urllib.parse.quote(str(st['handle']))}",
        }
        return _templates.TemplateResponse(
            request=request,
            name="affiliate_portal.html",
            context={
                "mode": "signup",
                "store": store_ctx,
                "settings": settings,
                "program_open": bool(settings["is_enabled"] and settings["allow_self_signup"]),
                "accent_color": st.get("brand_accent_color") or "#6366f1",
            },
        )

    @router.post("/api/public/affiliates/apply")
    def public_affiliate_apply(request: Request, payload: dict, background_tasks: BackgroundTasks):
        handle = str(payload.get("handle") or "").strip().lstrip("@").lower()
        name = str(payload.get("name") or "").strip()[:120]
        email = str(payload.get("email") or "").strip().lower()[:255]
        pref_code = _clean_aff_code(payload.get("preferred_code") or payload.get("code"))
        payout_method = str(payload.get("payout_method") or "").strip()[:60]
        if payout_method.lower().replace("-", "_").replace(" ", "_") in ("bank_transfer", "bank"):
            raise HTTPException(
                status_code=400,
                detail="Bank Transfer is no longer supported. Please choose UPI (India), PayPal (Global USD), or Other.",
            )
        payout_details = str(payload.get("payout_details") or "").strip()[:240]
        base = _public_base_url(request)

        if not handle:
            raise HTTPException(status_code=400, detail="Missing storefront handle.")
        if not name:
            raise HTTPException(status_code=400, detail="Please enter your full name.")
        if not email or not _EMAIL_RE.match(email):
            raise HTTPException(status_code=400, detail="Please enter a valid email address.")

        conn = get_db()
        cur = conn.cursor()
        try:
            st = _load_published_store_by_handle(cur, handle)
            if not st:
                raise HTTPException(status_code=404, detail="Storefront not found.")
            expanded = _expand_creator_ident_keys(cur, ident_keys_fn(st), str(st["user_id"]))
            canonical_uid = _resolve_canonical_store_uid(cur, expanded, str(st["user_id"]))
            settings = load_affiliate_settings(cur, expanded, canonical_uid)

            if not settings["is_enabled"] or not settings["allow_self_signup"]:
                raise HTTPException(status_code=403, detail="Affiliate applications are currently closed for this store.")

            cur.execute(
                "SELECT id FROM store_affiliates WHERE LOWER(user_id) = ANY(%s) AND LOWER(COALESCE(email,'')) = %s LIMIT 1",
                (expanded, email),
            )
            if cur.fetchone():
                raise HTTPException(
                    status_code=409,
                    detail="An affiliate account or application with this email already exists for this store.",
                )

            if pref_code:
                if not re.match(r"^[A-Z0-9_-]{3,32}$", pref_code):
                    raise HTTPException(status_code=400, detail="Preferred code must be 3–32 letters or numbers.")
                cur.execute(
                    "SELECT id FROM store_affiliates WHERE LOWER(user_id) = ANY(%s) AND UPPER(code) = %s LIMIT 1",
                    (expanded, pref_code),
                )
                if cur.fetchone():
                    raise HTTPException(
                        status_code=409,
                        detail=f"Code '{pref_code}' is already taken. Leave blank to auto-generate or pick another.",
                    )
                code = pref_code
            else:
                code = _generate_unique_partner_code(cur, expanded, name)

            new_status = "active" if settings["auto_approve"] else "pending"
            portal_token = secrets.token_urlsafe(24)
            comm_pct = settings["default_commission_percent"]

            cur.execute(
                """
                INSERT INTO store_affiliates (
                    user_id, name, email, code, commission_percent,
                    payout_method, payout_details, portal_token, status
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING *
                """,
                (canonical_uid, name, email, code, comm_pct, payout_method, payout_details, portal_token, new_status),
            )
            inserted = _row_to_dict(cur, cur.fetchone())
            conn.commit()
            partner_out = _serialize_partner(inserted, st["handle"], base)
        except HTTPException:
            conn.rollback()
            raise
        except Exception as ex:
            conn.rollback()
            raise HTTPException(status_code=500, detail=f"Could not submit application: {str(ex)}")
        finally:
            conn.close()

        _invalidate_affiliate_caches(expanded, st["handle"])
        s_disp = str(st.get("display_name") or st.get("brand_title") or f"@{st['handle']}")
        creator_email = str(st.get("creator_email") or "").strip().lower()
        if creator_email and _EMAIL_RE.match(creator_email):
            c_html = (
                f"<p>New affiliate signup on <strong>{html.escape(s_disp)}</strong>:</p>"
                f"<ul><li><strong>Name:</strong> {html.escape(name)}</li>"
                f"<li><strong>Email:</strong> {html.escape(email)}</li>"
                f"<li><strong>Code:</strong> {html.escape(code)} ({new_status.upper()})</li>"
                f"<li><strong>Payout:</strong> {html.escape(payout_method)} {html.escape(payout_details)}</li></ul>"
            )
            background_tasks.add_task(
                _bg_send_email,
                creator_email,
                f"New Affiliate Application: {name} ({s_disp})",
                c_html,
                s_disp,
            )

        if new_status == "active":
            p_html = render_affiliate_welcome_email_html(
                s_disp, name, code, comm_pct, partner_out["affiliate_url"], partner_out["portal_url"], approved_notice=True
            )
            background_tasks.add_task(_bg_send_email, email, f"You're In! {s_disp} Affiliate Link Inside", p_html, s_disp)

        return {
            "ok": True,
            "status": new_status,
            "auto_approved": new_status == "active",
            "partner": partner_out,
        }

    @router.get("/affiliate/{portal_token}", response_class=HTMLResponse)
    def partner_self_serve_portal(request: Request, portal_token: str):
        tok = str(portal_token or "").strip()
        base = _public_base_url(request)
        if not tok:
            return _templates.TemplateResponse(
                request=request,
                name="affiliate_portal.html",
                context={"mode": "not_found", "store": None, "settings": {}, "program_open": False, "accent_color": "#6366f1"},
                status_code=404,
            )

        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute("SELECT * FROM store_affiliates WHERE portal_token = %s LIMIT 1", (tok,))
            p_row = _row_to_dict(cur, cur.fetchone())
            if not p_row:
                return _templates.TemplateResponse(
                    request=request,
                    name="affiliate_portal.html",
                    context={"mode": "not_found", "store": None, "settings": {}, "program_open": False, "accent_color": "#6366f1"},
                    status_code=404,
                )

            expanded = _expand_creator_ident_keys(cur, [str(p_row.get("user_id") or "")], str(p_row.get("user_id") or ""))
            cur.execute(
                """
                SELECT cs.*, u.brand_title, u.brand_logo_url, u.brand_accent_color
                FROM creator_stores cs
                JOIN users u ON LOWER(u.user_id::text) = LOWER(cs.user_id::text)
                WHERE LOWER(cs.user_id::text) = ANY(%s)
                ORDER BY COALESCE(cs.is_published, FALSE) DESC, cs.updated_at DESC NULLS LAST
                LIMIT 1
                """,
                (expanded,),
            )
            st = _row_to_dict(cur, cur.fetchone())
            handle = str(st.get("handle") or "").strip().lstrip("@")
            settings = load_affiliate_settings(cur, expanded, str(p_row.get("user_id") or ""))

            cur.execute(
                """
                SELECT id, filename, product_title, COALESCE(price_usd, 0) AS price_usd,
                       COALESCE(price_currency, 'USD') AS price_currency,
                       COALESCE(is_free_lead_magnet, TRUE) AS is_free_lead_magnet
                FROM drive_files
                WHERE LOWER(user_id::text) = ANY(%s) AND COALESCE(is_listed, FALSE) = TRUE
                ORDER BY sort_order ASC, created_at DESC
                LIMIT 60
                """,
                (expanded,),
            )
            prod_rows = _rows_to_dicts(cur, cur.fetchall())

            cur.execute(
                """
                SELECT * FROM store_affiliate_conversions
                WHERE affiliate_id = %s
                ORDER BY created_at DESC, id DESC
                LIMIT 100
                """,
                (int(p_row["id"]),),
            )
            conv_rows = _rows_to_dicts(cur, cur.fetchall())
        finally:
            conn.close()

        partner = _serialize_partner(p_row, handle, base)
        conversions = [_serialize_conversion(c, mask_email=True) for c in conv_rows]
        code_q = urllib.parse.quote(partner["code"])
        products = []
        for pr in prod_rows:
            pid = str(pr["id"])
            title = str(pr.get("product_title") or pr.get("filename") or "Digital Product")
            p_url = (
                f"{base}/store/@{urllib.parse.quote(handle)}/product/{urllib.parse.quote(pid)}?ref={code_q}"
                if handle
                else ""
            )
            products.append({
                "id": pid,
                "title": title,
                "is_free": _to_bool(pr.get("is_free_lead_magnet"), True),
                "url": p_url,
            })

        store_ctx = {
            "handle": handle,
            "display_name": st.get("display_name") or st.get("brand_title") or (f"@{handle}" if handle else "Creator Store"),
            "logo_url": st.get("brand_logo_url") or "",
            "store_url": f"{base}/store/@{urllib.parse.quote(handle)}" if handle else base,
        }

        if request.query_params.get("format") == "json":
            return JSONResponse({
                "store": store_ctx,
                "partner": partner,
                "conversions": conversions,
                "products": products,
                "settings": settings,
            })

        return _templates.TemplateResponse(
            request=request,
            name="affiliate_portal.html",
            context={
                "mode": "partner",
                "store": store_ctx,
                "settings": settings,
                "partner": partner,
                "conversions": conversions,
                "products": products,
                "accent_color": st.get("brand_accent_color") or "#6366f1",
            },
        )

    return router

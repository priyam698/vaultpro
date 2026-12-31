"""
Buyer Referrals Router ("Give X%, Get Reward") — Multi-Tenant & Brevo-Powered.

Uses non-colliding query parameter `?bref=` (never collides with Affiliate `?ref=` or Cart Recovery `?recover=`).

Tables:
- store_referral_settings: Per-creator program settings & reward mode.
- store_referral_advocates: Enrolled advocates, unique short codes, clicks/conversions/revenue/payout counters.
- store_referral_conversions: Idempotent conversion ledger (UNIQUE(user_id, order_id)) + payout tracking.
"""


import html
import re
import secrets
import threading
import urllib.parse
from datetime import datetime, timedelta
from typing import Any, Callable, Dict, List, Optional, Tuple

from fastapi import APIRouter, HTTPException, Query, Request, Response

from services.cart_recovery_worker import is_brevo_configured, send_brevo_recovery_email

_EMAIL_RE = re.compile(r"^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,24}$")
_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
ALLOWED_REWARD_MODES = {"discount_coupon", "cash_payout", "both"}
ALLOWED_PAYOUT_TYPES = {"percent", "flat_usd"}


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


_DB_INIT_LOCK = __import__('threading').Lock()
_DB_INIT_DONE = False

def init_referrals_db(get_db_fn: Callable) -> None:
    global _DB_INIT_DONE
    with _DB_INIT_LOCK:
        if _DB_INIT_DONE:
            return
        _DB_INIT_DONE = True
    """Idempotently creates buyer referral tables, indexes, and order attribution columns."""
    conn = None
    try:
        conn = get_db_fn()
        cur = conn.cursor()
        stmts = [
            """
            CREATE TABLE IF NOT EXISTS store_referral_settings (
                user_id TEXT PRIMARY KEY,
                is_enabled BOOLEAN DEFAULT FALSE,
                friend_discount_percent INT DEFAULT 15,
                min_order_usd NUMERIC(12, 2) DEFAULT 0,
                reward_mode TEXT DEFAULT 'discount_coupon',
                advocate_coupon_percent INT DEFAULT 20,
                advocate_coupon_valid_days INT DEFAULT 60,
                advocate_payout_type TEXT DEFAULT 'percent',
                advocate_payout_value NUMERIC(12, 2) DEFAULT 10,
                max_rewards_per_advocate INT DEFAULT 0,
                show_post_purchase_card BOOLEAN DEFAULT TRUE,
                show_storefront_widget BOOLEAN DEFAULT TRUE,
                share_headline TEXT DEFAULT 'Share & Earn Rewards',
                share_message TEXT DEFAULT 'Give friends {{friend_discount}}% off and unlock your own reward when they buy!',
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS store_referral_advocates (
                id SERIAL PRIMARY KEY,
                user_id TEXT NOT NULL,
                advocate_email TEXT NOT NULL,
                advocate_name TEXT,
                referral_code TEXT UNIQUE NOT NULL,
                status VARCHAR(24) DEFAULT 'active',
                clicks INT DEFAULT 0,
                conversions INT DEFAULT 0,
                referred_revenue_usd NUMERIC(12, 2) DEFAULT 0,
                referred_revenue_inr NUMERIC(12, 2) DEFAULT 0,
                coupons_issued INT DEFAULT 0,
                payout_owed_usd NUMERIC(12, 2) DEFAULT 0,
                payout_owed_inr NUMERIC(12, 2) DEFAULT 0,
                payout_paid_usd NUMERIC(12, 2) DEFAULT 0,
                payout_paid_inr NUMERIC(12, 2) DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE (user_id, advocate_email)
            );
            """,
            "CREATE INDEX IF NOT EXISTS idx_ref_adv_user ON store_referral_advocates (LOWER(user_id), status);",
            """
            CREATE TABLE IF NOT EXISTS store_referral_conversions (
                id SERIAL PRIMARY KEY,
                user_id TEXT NOT NULL,
                advocate_id INT NOT NULL,
                referral_code TEXT NOT NULL,
                order_id TEXT NOT NULL,
                friend_email TEXT NOT NULL,
                currency VARCHAR(10) DEFAULT 'USD',
                order_amount NUMERIC(12, 2) DEFAULT 0,
                order_amount_usd NUMERIC(12, 2) DEFAULT 0,
                order_amount_inr NUMERIC(12, 2) DEFAULT 0,
                friend_discount_amount NUMERIC(12, 2) DEFAULT 0,
                reward_coupon_code TEXT,
                payout_amount_usd NUMERIC(12, 2) DEFAULT 0,
                payout_amount_inr NUMERIC(12, 2) DEFAULT 0,
                payout_status VARCHAR(24) DEFAULT 'not_applicable',
                paid_at TIMESTAMP,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE (user_id, order_id)
            );
            """,
            "CREATE INDEX IF NOT EXISTS idx_ref_conv_user ON store_referral_conversions (LOWER(user_id), created_at DESC);",
            "CREATE INDEX IF NOT EXISTS idx_ref_conv_adv ON store_referral_conversions (advocate_id);",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS buyer_referral_code VARCHAR(32);",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS buyer_referral_discount_usd NUMERIC(12, 2) DEFAULT 0;",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS buyer_referral_discount_inr NUMERIC(12, 2) DEFAULT 0;",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS buyer_referral_friend_discount_pct NUMERIC(5, 2) DEFAULT 0;",
        ]
        for stmt in stmts:
            try:
                cur.execute(stmt)
                conn.commit()
            except Exception as ex:
                conn.rollback()
                print(f"[REFERRALS MIGRATION NOTICE]: {ex}", flush=True)
        cur.close()
        print("[REFERRALS DB]: Schema verified.", flush=True)
    except Exception as e:
        print(f"[REFERRALS DB INIT NOTICE]: {e}", flush=True)
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass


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


def _expand_creator_ident_keys(cursor, ident_keys: List[str], canonical_uid: str = "") -> List[str]:
    """
    Normalizes and expands creator identity keys across UUID/email aliases in `users`
    so creators with legacy email rows or duplicate OAuth/email user rows always read
    and write the exact same referral settings, advocates, and conversions.
    """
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
                """
                SELECT user_id, email
                FROM users
                WHERE LOWER(COALESCE(email, '')) = ANY(%s)
                """,
                (matched_emails,),
            )
            for row in _rows_to_dicts(cursor, cursor.fetchall()):
                _add(row.get("user_id"))
                _add(row.get("email"))
    except Exception:
        # Keep original keys if mock/minimal DB lacks `users` table
        pass
    return keys


def _resolve_canonical_store_uid(cursor, expanded_keys: List[str], fallback_uid: str) -> str:
    """Prefers the `creator_stores.user_id` owner key so settings always align with the live storefront."""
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


def _default_settings(uid: str) -> Dict[str, Any]:
    return {
        "user_id": str(uid),
        "is_enabled": False,
        "friend_discount_percent": 15,
        "min_order_usd": 0.0,
        "reward_mode": "discount_coupon",
        "advocate_coupon_percent": 20,
        "advocate_coupon_valid_days": 60,
        "advocate_payout_type": "percent",
        "advocate_payout_value": 10.0,
        "max_rewards_per_advocate": 0,
        "show_post_purchase_card": True,
        "show_storefront_widget": True,
        "share_headline": "Share & Earn Rewards",
        "share_message": "Give friends {{friend_discount}}% off and unlock your own reward when they buy!",
        "updated_at": "",
    }


def load_referral_settings(cursor, ident_keys: List[str], canonical_uid: str = "") -> Dict[str, Any]:
    expanded = _expand_creator_ident_keys(cursor, ident_keys, canonical_uid)
    cursor.execute(
        "SELECT * FROM store_referral_settings WHERE LOWER(user_id) = ANY(%s) ORDER BY updated_at DESC NULLS LAST LIMIT 1",
        (expanded,),
    )
    row = _row_to_dict(cursor, cursor.fetchone())
    base = _default_settings(canonical_uid or (expanded[0] if expanded else ""))
    if not row:
        return base
    rm = str(row.get("reward_mode") or "discount_coupon").strip().lower()
    pt = str(row.get("advocate_payout_type") or "percent").strip().lower()
    return {
        "user_id": str(row.get("user_id") or base["user_id"]),
        "is_enabled": _to_bool(row.get("is_enabled"), False),
        "friend_discount_percent": _safe_int(row.get("friend_discount_percent"), 15, 1, 90),
        "min_order_usd": _safe_float(row.get("min_order_usd"), 0.0, 0.0),
        "reward_mode": rm if rm in ALLOWED_REWARD_MODES else "discount_coupon",
        "advocate_coupon_percent": _safe_int(row.get("advocate_coupon_percent"), 20, 1, 100),
        "advocate_coupon_valid_days": _safe_int(row.get("advocate_coupon_valid_days"), 60, 0, 3650),
        "advocate_payout_type": pt if pt in ALLOWED_PAYOUT_TYPES else "percent",
        "advocate_payout_value": _safe_float(row.get("advocate_payout_value"), 10.0, 0.0),
        "max_rewards_per_advocate": _safe_int(row.get("max_rewards_per_advocate"), 0, 0, 10000),
        "show_post_purchase_card": _to_bool(row.get("show_post_purchase_card"), True),
        "show_storefront_widget": _to_bool(row.get("show_storefront_widget"), True),
        "share_headline": str(row.get("share_headline") or base["share_headline"])[:120],
        "share_message": str(row.get("share_message") or base["share_message"])[:320],
        "updated_at": str(row.get("updated_at") or "")[:19],
    }


def _gen_referral_code(prefix: str = "REF", length: int = 6) -> str:
    return prefix + "".join(secrets.choice(_CODE_ALPHABET) for _ in range(length))


def _gen_reward_coupon_code() -> str:
    return "RWD" + "".join(secrets.choice(_CODE_ALPHABET) for _ in range(7))


def get_or_create_advocate(
    cursor,
    canonical_uid: str,
    ident_keys: List[str],
    email: str,
    name: Optional[str] = None,
) -> Dict[str, Any]:
    clean_email = str(email or "").strip().lower()
    if not _EMAIL_RE.match(clean_email):
        raise ValueError("Enter a valid email address.")
    clean_name = str(name or "").strip()[:120] or None

    cursor.execute(
        "SELECT * FROM store_referral_advocates WHERE LOWER(user_id) = ANY(%s) AND LOWER(advocate_email) = %s LIMIT 1",
        (ident_keys, clean_email),
    )
    existing = _row_to_dict(cursor, cursor.fetchone())
    if existing:
        if clean_name and not existing.get("advocate_name"):
            cursor.execute(
                "UPDATE store_referral_advocates SET advocate_name = %s, updated_at = CURRENT_TIMESTAMP WHERE id = %s",
                (clean_name, existing["id"]),
            )
            existing["advocate_name"] = clean_name
        return existing

    for _ in range(8):
        code = _gen_referral_code("REF", 6)
        cursor.execute(
            """
            INSERT INTO store_referral_advocates (user_id, advocate_email, advocate_name, referral_code, status)
            VALUES (%s, %s, %s, %s, 'active')
            ON CONFLICT (referral_code) DO NOTHING
            RETURNING *
            """,
            (canonical_uid, clean_email, clean_name, code),
        )
        created = _row_to_dict(cursor, cursor.fetchone())
        if created:
            return created
    raise RuntimeError("Could not generate a unique referral code. Please retry.")


def get_public_referral_widget_info(cursor, ident_keys: List[str], canonical_uid: str = "") -> Dict[str, Any]:
    s = load_referral_settings(cursor, ident_keys, canonical_uid)
    msg = s["share_message"].replace("{{friend_discount}}", str(s["friend_discount_percent"]))
    return {
        "enabled": bool(s["is_enabled"]),
        "show_post_purchase_card": bool(s["is_enabled"] and s["show_post_purchase_card"]),
        "show_storefront_widget": bool(s["is_enabled"] and s["show_storefront_widget"]),
        "friend_discount_percent": int(s["friend_discount_percent"]),
        "min_order_usd": float(s["min_order_usd"]),
        "reward_mode": s["reward_mode"],
        "advocate_coupon_percent": int(s["advocate_coupon_percent"]),
        "advocate_payout_type": s["advocate_payout_type"],
        "advocate_payout_value": float(s["advocate_payout_value"]),
        "share_headline": s["share_headline"],
        "share_message": msg,
    }


def resolve_referral_discount_for_checkout(
    cursor,
    creator_ident_keys: List[str],
    referral_code: Optional[str],
    buyer_email: str,
    subtotal_usd: float,
) -> Optional[Dict[str, Any]]:
    """
    Strictly validates a buyer referral code (?bref=...) server-side.
    Raises ValueError on self-referral so the caller can return a clear friendly HTTP 400.
    Returns None if no code or code ineligible/inactive/below minimum.
    """
    code = re.sub(r"[^A-Z0-9]", "", str(referral_code or "").strip().upper())[:32]
    if not code:
        return None
    expanded_keys = _expand_creator_ident_keys(cursor, creator_ident_keys)
    settings = load_referral_settings(cursor, expanded_keys)
    if not settings["is_enabled"]:
        return None

    cursor.execute(
        """
        SELECT id, user_id, advocate_email, advocate_name, referral_code, status, conversions
        FROM store_referral_advocates
        WHERE LOWER(user_id) = ANY(%s) AND UPPER(referral_code) = %s AND status = 'active'
        LIMIT 1
        """,
        (expanded_keys, code),
    )
    adv = _row_to_dict(cursor, cursor.fetchone())
    if not adv:
        return None

    clean_buyer = str(buyer_email or "").strip().lower()
    adv_email = str(adv.get("advocate_email") or "").strip().lower()
    if clean_buyer and adv_email and clean_buyer == adv_email:
        raise ValueError("You cannot use your own referral link on your own order.")

    min_usd = float(settings.get("min_order_usd") or 0.0)
    if min_usd > 0 and float(subtotal_usd or 0.0) < min_usd:
        return None

    return {
        "valid": True,
        "referral_code": str(adv["referral_code"]),
        "advocate_id": int(adv["id"]),
        "advocate_email": adv_email,
        "friend_discount_percent": int(settings["friend_discount_percent"]),
        "min_order_usd": min_usd,
    }


def render_referral_reward_email_html(
    store_name: str,
    referral_url: str,
    reward_coupon_code: str = "",
    coupon_percent: int = 0,
    coupon_valid_days: int = 0,
    payout_label: str = "",
    is_test: bool = False,
    registered_mobile: str = "",
    store_email: str = "",
) -> str:
    """Table-based, Gmail/Outlook/Apple Mail safe HTML reward email (zero CSS flexbox, strict escaping)."""
    safe_store = html.escape(str(store_name or "Zephyr Creator Store"))
    safe_url = html.escape(str(referral_url or "https://zephyr-drive.onrender.com"), quote=True)
    safe_code = html.escape(str(reward_coupon_code or "").strip().upper())
    safe_payout = html.escape(str(payout_label or "").strip())

    test_banner = (
        '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin-bottom:16px;">'
        '<tr><td style="background:#fef3c7;border:1px solid #fde68a;color:#92400e;padding:10px 14px;border-radius:10px;font-size:12px;font-weight:700;">'
        'TEST EMAIL &mdash; Preview of what an advocate receives when a friend buys through their link.'
        '</td></tr></table>'
    ) if is_test else ""

    coupon_block = ""
    if safe_code:
        exp_note = f"Valid for {int(coupon_valid_days)} days &bull; " if int(coupon_valid_days or 0) > 0 else ""
        coupon_block = (
            '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin:16px 0;">'
            '<tr><td align="center" style="background:#eef2ff;border:1px dashed #6366f1;border-radius:14px;padding:16px;">'
            f'<div style="font-size:10px;font-weight:700;letter-spacing:0.06em;text-transform:uppercase;color:#4338ca;">Your {int(coupon_percent or 0)}% Off Reward Coupon</div>'
            f'<div style="font-size:22px;font-weight:900;font-family:monospace;color:#312e81;margin:6px 0;">{safe_code}</div>'
            f'<div style="font-size:11px;color:#475569;">{exp_note}Single-use reward for your next order at {safe_store}.</div>'
            '</td></tr></table>'
        )

    payout_block = ""
    if safe_payout:
        payout_block = (
            '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin:16px 0;">'
            '<tr><td align="center" style="background:#ecfdf5;border:1px solid #86efac;border-radius:14px;padding:14px 16px;">'
            '<div style="font-size:10px;font-weight:700;letter-spacing:0.06em;text-transform:uppercase;color:#047857;">Cash Reward Earned</div>'
            f'<div style="font-size:20px;font-weight:900;font-family:monospace;color:#065f46;margin:4px 0;">{safe_payout}</div>'
            f'<div style="font-size:11px;color:#065f46;">Recorded in {safe_store}&rsquo;s payout ledger (pending payout).</div>'
            '</td></tr></table>'
        )

    try:
        from services.email_helpers import render_buyer_store_owner_support_footer
        support_footer_html = render_buyer_store_owner_support_footer(
            store_name=store_name,
            registered_mobile=registered_mobile,
            store_email=store_email,
        )
    except Exception:
        support_footer_html = ""

    return f"""<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:0;background:#f6f5ff;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;color:#0f172a;">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#f6f5ff;padding:24px 12px;">
    <tr>
      <td align="center">
        <table role="presentation" width="560" cellpadding="0" cellspacing="0" border="0" style="max-width:560px;width:100%;background:#ffffff;border:1px solid #e2e8f0;border-radius:20px;overflow:hidden;">
          <tr>
            <td style="background:#0e0b2b;padding:20px 24px;color:#ffffff;">
              <div style="font-size:11px;letter-spacing:0.08em;text-transform:uppercase;color:#c7d2fe;font-weight:700;">{safe_store}</div>
              <div style="font-size:18px;font-weight:900;margin-top:4px;color:#ffffff;">You Earned a Referral Reward!</div>
            </td>
          </tr>
          <tr>
            <td style="padding:24px;">
              {test_banner}
              <p style="margin:0 0 14px;font-size:14px;line-height:1.6;color:#334155;">Awesome news &mdash; a friend just purchased from <strong>{safe_store}</strong> using your referral link!</p>
              {coupon_block}
              {payout_block}
              <p style="margin:18px 0 8px;font-size:13px;line-height:1.5;color:#475569;">Keep sharing your link to earn more rewards:</p>
              <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin:16px 0 8px;">
                <tr>
                  <td align="center">
                    <a href="{safe_url}" style="display:inline-block;background:#4f46e5;color:#ffffff;text-decoration:none;font-weight:800;font-size:14px;padding:13px 28px;border-radius:12px;">
                      Visit {safe_store} &rarr;
                    </a>
                  </td>
                </tr>
              </table>
              <p style="margin:16px 0 0;font-size:11px;color:#64748b;text-align:center;word-break:break-all;">Your link: {safe_url}</p>
              {support_footer_html}
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>"""


def process_referral_conversion_for_order(
    get_db_fn: Callable,
    order_row: dict,
    rates: Dict[str, float],
    base_url: str,
) -> Dict[str, Any]:
    """
    Idempotent referral reward processor called on EVERY paid order completion path.
    - Enforces UNIQUE(user_id, order_id) so duplicate webhooks/verifies NEVER double-reward.
    - Skips free/$0 orders and self-referrals.
    - Respects max_rewards_per_advocate (> 0).
    - Auto-inserts single-use reward coupon into `store_coupons` and/or accrues pending payout.
    - Emails advocate via Brevo asynchronously.
    """
    ref_code = str(order_row.get("buyer_referral_code") or "").strip().upper()
    creator_uid = str(order_row.get("creator_user_id") or "").strip()
    order_id = str(order_row.get("tx_ref") or order_row.get("id") or "").strip()
    friend_email = str(order_row.get("buyer_email") or "").strip().lower()
    paid_amount = float(order_row.get("amount") or 0.0)
    paid_curr = str(order_row.get("currency") or "USD").strip().upper()

    if not ref_code or not creator_uid or not order_id or paid_amount <= 0.0:
        return {"processed": False, "reason": "ineligible"}

    inr_rate = float((rates or {}).get("INR") or 84.0)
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
        expanded_keys = _expand_creator_ident_keys(cur, ident_keys, creator_uid)
        settings = load_referral_settings(cur, expanded_keys, creator_uid)
        if not settings["is_enabled"]:
            return {"processed": False, "reason": "disabled"}

        cur.execute(
            """
            SELECT * FROM store_referral_advocates
            WHERE LOWER(user_id) = ANY(%s) AND UPPER(referral_code) = %s AND status = 'active'
            LIMIT 1
            """,
            (expanded_keys, ref_code),
        )
        adv = _row_to_dict(cur, cur.fetchone())
        if not adv:
            return {"processed": False, "reason": "advocate_not_found"}

        adv_email = str(adv.get("advocate_email") or "").strip().lower()
        if friend_email and adv_email and friend_email == adv_email:
            return {"processed": False, "reason": "self_referral"}

        max_rew = int(settings.get("max_rewards_per_advocate") or 0)
        if max_rew > 0 and int(adv.get("conversions") or 0) >= max_rew:
            return {"processed": False, "reason": "cap_reached"}

        canonical_uid = str(adv.get("user_id") or creator_uid)
        reward_mode = settings["reward_mode"]
        issue_coupon = reward_mode in ("discount_coupon", "both")
        issue_payout = reward_mode in ("cash_payout", "both")

        payout_usd = 0.0
        payout_inr = 0.0
        payout_status = "not_applicable"
        if issue_payout and float(settings.get("advocate_payout_value") or 0) > 0:
            ptype = settings["advocate_payout_type"]
            pval = float(settings["advocate_payout_value"])
            if ptype == "flat_usd":
                payout_usd = round(pval, 2)
                payout_inr = round(pval * inr_rate, 2)
            else:
                pct = max(0.0, min(100.0, pval))
                payout_usd = round(order_usd * (pct / 100.0), 2)
                payout_inr = round(order_inr * (pct / 100.0), 2)
            payout_status = "pending" if (payout_usd > 0 or payout_inr > 0) else "not_applicable"

        # Atomic idempotency guard: UNIQUE(user_id, order_id)
        disc_amt = round(float(order_row.get("buyer_referral_discount_inr" if paid_curr == "INR" else "buyer_referral_discount_usd") or 0.0), 2)
        cur.execute(
            """
            INSERT INTO store_referral_conversions (
                user_id, advocate_id, referral_code, order_id, friend_email,
                currency, order_amount, order_amount_usd, order_amount_inr,
                friend_discount_amount, reward_coupon_code,
                payout_amount_usd, payout_amount_inr, payout_status
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, NULL, %s, %s, %s)
            ON CONFLICT (user_id, order_id) DO NOTHING
            RETURNING id
            """,
            (
                canonical_uid, int(adv["id"]), ref_code, order_id, friend_email,
                paid_curr, paid_amount, order_usd, order_inr,
                disc_amt, payout_usd, payout_inr, payout_status,
            ),
        )
        conv_row = _row_to_dict(cur, cur.fetchone())
        if not conv_row:
            conn.commit()
            return {"processed": False, "reason": "duplicate"}

        conv_id = int(conv_row["id"])
        reward_coupon_code = ""
        if issue_coupon:
            valid_days = int(settings.get("advocate_coupon_valid_days") or 0)
            exp_at = (datetime.utcnow() + timedelta(days=valid_days)) if valid_days > 0 else None
            c_pct = int(settings.get("advocate_coupon_percent") or 20)
            for _ in range(6):
                cand = _gen_reward_coupon_code()
                cur.execute(
                    """
                    INSERT INTO store_coupons (
                        user_id, code, discount_percent, max_uses, used_count, expires_at, is_active, scope_type
                    )
                    VALUES (%s, %s, %s, 1, 0, %s, TRUE, 'all')
                    ON CONFLICT (user_id, code) DO NOTHING
                    RETURNING code
                    """,
                    (canonical_uid, cand, float(c_pct), exp_at),
                )
                c_hit = _row_to_dict(cur, cur.fetchone())
                if c_hit and c_hit.get("code"):
                    reward_coupon_code = str(c_hit["code"])
                    break
            if reward_coupon_code:
                cur.execute(
                    "UPDATE store_referral_conversions SET reward_coupon_code = %s WHERE id = %s",
                    (reward_coupon_code, conv_id),
                )

        cur.execute(
            """
            UPDATE store_referral_advocates
            SET conversions = COALESCE(conversions, 0) + 1,
                referred_revenue_usd = COALESCE(referred_revenue_usd, 0) + %s,
                referred_revenue_inr = COALESCE(referred_revenue_inr, 0) + %s,
                coupons_issued = COALESCE(coupons_issued, 0) + %s,
                payout_owed_usd = COALESCE(payout_owed_usd, 0) + %s,
                payout_owed_inr = COALESCE(payout_owed_inr, 0) + %s,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = %s
            """,
            (
                order_usd, order_inr,
                1 if reward_coupon_code else 0,
                payout_usd if payout_status == "pending" else 0.0,
                payout_inr if payout_status == "pending" else 0.0,
                int(adv["id"]),
            ),
        )

        # Fetch store branding for reward email
        cur.execute(
            "SELECT handle, display_name, registered_mobile FROM creator_stores WHERE LOWER(user_id::text) = ANY(%s) LIMIT 1",
            (ident_keys,),
        )
        cs = _row_to_dict(cur, cur.fetchone())
        store_handle = str(cs.get("handle") or order_row.get("store_handle") or "").strip().lstrip("@")
        store_name = str(cs.get("display_name") or order_row.get("store_name") or "Zephyr Creator Store")
        store_mobile = str(cs.get("registered_mobile") or "").strip()
        store_em = str(order_row.get("seller_email") or "").strip()
        ref_url = f"{base_url.rstrip('/')}/store/@{store_handle}?bref={urllib.parse.quote(ref_code)}" if store_handle else base_url
        conn.commit()

        payout_lbl = ""
        if payout_status == "pending":
            payout_lbl = f"₹{round(payout_inr)} INR" if paid_curr == "INR" else f"${payout_usd:.2f} USD"

        email_job = (
            adv_email,
            store_name,
            ref_url,
            reward_coupon_code,
            int(settings["advocate_coupon_percent"]) if reward_coupon_code else 0,
            int(settings["advocate_coupon_valid_days"]),
            payout_lbl,
            store_mobile,
            store_em,
        )
        return {
            "processed": True,
            "conversion_id": conv_id,
            "reward_coupon_code": reward_coupon_code,
            "payout_usd": payout_usd,
            "payout_inr": payout_inr,
            "payout_status": payout_status,
        }
    except Exception as e:
        if conn:
            try:
                conn.rollback()
            except Exception:
                pass
        print(f"[REFERRAL CONVERSION NOTICE]: {e}", flush=True)
        return {"processed": False, "reason": str(e)}
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass
        if email_job and is_brevo_configured():
            def _send_bg(job):
                try:
                    to_em, st_name, r_url, c_code, c_pct, v_days, p_lbl, st_mob, st_em = job
                    html_body = render_referral_reward_email_html(
                        store_name=st_name,
                        referral_url=r_url,
                        reward_coupon_code=c_code,
                        coupon_percent=c_pct,
                        coupon_valid_days=v_days,
                        payout_label=p_lbl,
                        is_test=False,
                        registered_mobile=st_mob,
                        store_email=st_em,
                    )
                    send_brevo_recovery_email(to_em, f"You earned a reward from {st_name}!", html_body, store_name=st_name)
                except Exception:
                    pass
            threading.Thread(target=_send_bg, args=(email_job,), daemon=True).start()


def auto_enroll_buyer_as_advocate(
    get_db_fn: Callable,
    creator_uid: str,
    buyer_email: str,
    store_handle: str,
    base_url: str,
) -> Optional[Dict[str, Any]]:
    """Auto-enrolls a buyer right after checkout so the receipt screen shows their ready-to-share link."""
    clean_uid = str(creator_uid or "").strip()
    clean_email = str(buyer_email or "").strip().lower()
    clean_handle = str(store_handle or "").strip().lstrip("@")
    if not clean_uid or not clean_handle or not _EMAIL_RE.match(clean_email):
        return None
    conn = None
    try:
        conn = get_db_fn()
        cur = conn.cursor()
        ident_keys = _expand_creator_ident_keys(cur, [clean_uid.lower()], clean_uid)
        canonical_uid = _resolve_canonical_store_uid(cur, ident_keys, clean_uid)
        settings = load_referral_settings(cur, ident_keys, canonical_uid)
        if not settings["is_enabled"] or not settings["show_post_purchase_card"]:
            return None
        adv = get_or_create_advocate(cur, canonical_uid, ident_keys, clean_email)
        conn.commit()
        code = str(adv["referral_code"])
        ref_url = f"{base_url.rstrip('/')}/store/@{urllib.parse.quote(clean_handle)}?bref={urllib.parse.quote(code)}"
        msg = settings["share_message"].replace("{{friend_discount}}", str(settings["friend_discount_percent"]))
        return {
            "referral_code": code,
            "referral_url": ref_url,
            "share_headline": settings["share_headline"],
            "share_message": msg,
            "friend_discount_percent": int(settings["friend_discount_percent"]),
        }
    except Exception:
        if conn:
            try:
                conn.rollback()
            except Exception:
                pass
        return None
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


def create_referrals_router(deps: Dict[str, Any]) -> APIRouter:
    router = APIRouter(tags=["referrals"])
    get_db = deps["get_db"]
    resolve_user = deps["resolve_user"]
    ident_keys_fn = deps["ident_keys"]

    def _store_ctx(cur, ident_keys: List[str], base_url: str, fallback_name: str = "Zephyr Store") -> Tuple[str, str, str]:
        cur.execute(
            "SELECT handle, display_name FROM creator_stores WHERE LOWER(user_id::text) = ANY(%s) ORDER BY updated_at DESC NULLS LAST LIMIT 1",
            (ident_keys,),
        )
        cs = _row_to_dict(cur, cur.fetchone())
        handle = str(cs.get("handle") or "").strip().lstrip("@")
        store_name = str(cs.get("display_name") or fallback_name or (f"@{handle}" if handle else "Zephyr Store"))
        store_url = f"{base_url}/store/@{handle}" if handle else base_url
        return handle, store_name, store_url

    # ----------------- Creator-Authenticated Endpoints -----------------
    @router.get("/api/store/referrals/overview")
    def referrals_overview(request: Request, response: Response, user_id: Optional[str] = None, refresh: Optional[str] = None):
        response.headers["Cache-Control"] = "private, no-store"
        user_dict = resolve_user(request, user_id)
        uid = str(user_dict["user_id"])
        ident_keys = ident_keys_fn(user_dict, user_id or "")
        base = _public_base_url(request)

        conn = get_db()
        cur = conn.cursor()
        try:
            expanded_keys = _expand_creator_ident_keys(cur, ident_keys, uid)
            canonical_uid = _resolve_canonical_store_uid(cur, expanded_keys, uid)
            handle, store_name, store_url = _store_ctx(cur, expanded_keys, base, user_dict.get("brand_title") or "Zephyr Store")
            settings = load_referral_settings(cur, expanded_keys, canonical_uid)

            cur.execute(
                """
                SELECT * FROM store_referral_advocates
                WHERE LOWER(user_id) = ANY(%s)
                ORDER BY conversions DESC, clicks DESC, id DESC
                LIMIT 200
                """,
                (expanded_keys,),
            )
            adv_rows = _rows_to_dicts(cur, cur.fetchall())
            advocates = []
            for a in adv_rows:
                code = str(a.get("referral_code") or "")
                advocates.append({
                    "id": int(a["id"]),
                    "advocate_email": str(a.get("advocate_email") or ""),
                    "advocate_name": str(a.get("advocate_name") or ""),
                    "referral_code": code,
                    "referral_url": f"{store_url}?bref={urllib.parse.quote(code)}" if handle else f"{base}?bref={urllib.parse.quote(code)}",
                    "status": str(a.get("status") or "active"),
                    "clicks": int(a.get("clicks") or 0),
                    "conversions": int(a.get("conversions") or 0),
                    "referred_revenue_usd": round(float(a.get("referred_revenue_usd") or 0.0), 2),
                    "referred_revenue_inr": round(float(a.get("referred_revenue_inr") or 0.0), 2),
                    "coupons_issued": int(a.get("coupons_issued") or 0),
                    "payout_owed_usd": round(float(a.get("payout_owed_usd") or 0.0), 2),
                    "payout_owed_inr": round(float(a.get("payout_owed_inr") or 0.0), 2),
                    "payout_paid_usd": round(float(a.get("payout_paid_usd") or 0.0), 2),
                    "payout_paid_inr": round(float(a.get("payout_paid_inr") or 0.0), 2),
                    "created_at": str(a.get("created_at") or "")[:19],
                })

            cur.execute(
                """
                SELECT c.*, a.advocate_email
                FROM store_referral_conversions c
                LEFT JOIN store_referral_advocates a ON a.id = c.advocate_id
                WHERE LOWER(c.user_id) = ANY(%s)
                ORDER BY c.created_at DESC, c.id DESC
                LIMIT 200
                """,
                (expanded_keys,),
            )
            conv_rows = _rows_to_dicts(cur, cur.fetchall())
            conversions = [
                {
                    "id": int(c["id"]),
                    "advocate_id": int(c.get("advocate_id") or 0),
                    "advocate_email": str(c.get("advocate_email") or ""),
                    "referral_code": str(c.get("referral_code") or ""),
                    "order_id": str(c.get("order_id") or ""),
                    "friend_email": str(c.get("friend_email") or ""),
                    "currency": str(c.get("currency") or "USD"),
                    "order_amount": round(float(c.get("order_amount") or 0.0), 2),
                    "order_amount_usd": round(float(c.get("order_amount_usd") or 0.0), 2),
                    "order_amount_inr": round(float(c.get("order_amount_inr") or 0.0), 2),
                    "friend_discount_amount": round(float(c.get("friend_discount_amount") or 0.0), 2),
                    "reward_coupon_code": str(c.get("reward_coupon_code") or ""),
                    "payout_amount_usd": round(float(c.get("payout_amount_usd") or 0.0), 2),
                    "payout_amount_inr": round(float(c.get("payout_amount_inr") or 0.0), 2),
                    "payout_status": str(c.get("payout_status") or "not_applicable"),
                    "paid_at": str(c.get("paid_at") or "")[:19],
                    "created_at": str(c.get("created_at") or "")[:19],
                }
                for c in conv_rows
            ]
        finally:
            conn.close()

        active_adv = sum(1 for a in advocates if a["status"] == "active")
        total_clicks = sum(a["clicks"] for a in advocates)
        total_convs = sum(a["conversions"] for a in advocates)
        return {
            "brevo_configured": is_brevo_configured(),
            "store_handle": handle,
            "store_name": store_name,
            "store_url": store_url,
            "settings": settings,
            "summary": {
                "active_advocates": active_adv,
                "total_clicks": total_clicks,
                "total_conversions": total_convs,
                "conversion_rate_pct": round((total_convs / total_clicks) * 100.0, 1) if total_clicks > 0 else 0.0,
                "referred_revenue_usd": round(sum(a["referred_revenue_usd"] for a in advocates), 2),
                "referred_revenue_inr": round(sum(a["referred_revenue_inr"] for a in advocates), 2),
                "coupons_issued": sum(a["coupons_issued"] for a in advocates),
                "payout_owed_usd": round(sum(a["payout_owed_usd"] for a in advocates), 2),
                "payout_owed_inr": round(sum(a["payout_owed_inr"] for a in advocates), 2),
                "payout_paid_usd": round(sum(a["payout_paid_usd"] for a in advocates), 2),
                "payout_paid_inr": round(sum(a["payout_paid_inr"] for a in advocates), 2),
            },
            "advocates": advocates,
            "conversions": conversions,
        }

    @router.put("/api/store/referrals/settings")
    def save_referrals_settings(request: Request, payload: dict):
        user_dict = resolve_user(request, payload.get("user_id"))
        uid = str(user_dict["user_id"])
        raw_ident_keys = ident_keys_fn(user_dict, str(payload.get("user_id") or ""))
        base = _public_base_url(request)

        is_enabled = _to_bool(payload.get("is_enabled"), False)
        friend_disc = _safe_int(payload.get("friend_discount_percent"), 15, 1, 90)
        min_order_usd = _safe_float(payload.get("min_order_usd"), 0.0, 0.0)
        reward_mode = str(payload.get("reward_mode") or "discount_coupon").strip().lower()
        if reward_mode not in ALLOWED_REWARD_MODES:
            reward_mode = "discount_coupon"
        adv_coupon_pct = _safe_int(payload.get("advocate_coupon_percent"), 20, 1, 100)
        adv_valid_days = _safe_int(payload.get("advocate_coupon_valid_days"), 60, 0, 3650)
        payout_type = str(payload.get("advocate_payout_type") or "percent").strip().lower()
        if payout_type not in ALLOWED_PAYOUT_TYPES:
            payout_type = "percent"
        payout_val = _safe_float(
            payload.get("advocate_payout_value"),
            10.0,
            0.0,
            90.0 if payout_type == "percent" else None,
        )
        max_rewards = _safe_int(payload.get("max_rewards_per_advocate"), 0, 0, 10000)
        show_pp = _to_bool(payload.get("show_post_purchase_card"), True)
        show_widget = _to_bool(payload.get("show_storefront_widget"), True)
        headline = str(payload.get("share_headline") or "Share & Earn Rewards").strip()[:120] or "Share & Earn Rewards"
        message = str(payload.get("share_message") or "Give friends {{friend_discount}}% off and unlock your own reward when they buy!").strip()[:320]

        conn = get_db()
        cur = conn.cursor()
        try:
            expanded_keys = _expand_creator_ident_keys(cur, raw_ident_keys, uid)
            canonical_uid = _resolve_canonical_store_uid(cur, expanded_keys, uid)
            cur.execute(
                """
                INSERT INTO store_referral_settings (
                    user_id, is_enabled, friend_discount_percent, min_order_usd,
                    reward_mode, advocate_coupon_percent, advocate_coupon_valid_days,
                    advocate_payout_type, advocate_payout_value, max_rewards_per_advocate,
                    show_post_purchase_card, show_storefront_widget, share_headline, share_message, updated_at
                )
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,CURRENT_TIMESTAMP)
                ON CONFLICT (user_id) DO UPDATE SET
                    is_enabled = EXCLUDED.is_enabled,
                    friend_discount_percent = EXCLUDED.friend_discount_percent,
                    min_order_usd = EXCLUDED.min_order_usd,
                    reward_mode = EXCLUDED.reward_mode,
                    advocate_coupon_percent = EXCLUDED.advocate_coupon_percent,
                    advocate_coupon_valid_days = EXCLUDED.advocate_coupon_valid_days,
                    advocate_payout_type = EXCLUDED.advocate_payout_type,
                    advocate_payout_value = EXCLUDED.advocate_payout_value,
                    max_rewards_per_advocate = EXCLUDED.max_rewards_per_advocate,
                    show_post_purchase_card = EXCLUDED.show_post_purchase_card,
                    show_storefront_widget = EXCLUDED.show_storefront_widget,
                    share_headline = EXCLUDED.share_headline,
                    share_message = EXCLUDED.share_message,
                    updated_at = CURRENT_TIMESTAMP
                RETURNING updated_at
                """,
                (
                    canonical_uid, is_enabled, friend_disc, min_order_usd,
                    reward_mode, adv_coupon_pct, adv_valid_days,
                    payout_type, payout_val, max_rewards,
                    show_pp, show_widget, headline, message,
                ),
            )
            saved_meta = _row_to_dict(cur, cur.fetchone())
            # Eliminate stale alias rows for this same account so reads never see old defaults
            cur.execute(
                "DELETE FROM store_referral_settings WHERE LOWER(user_id) = ANY(%s) AND user_id <> %s",
                (expanded_keys, canonical_uid),
            )
            handle, store_name, store_url = _store_ctx(cur, expanded_keys, base, user_dict.get("brand_title") or "Zephyr Store")
            conn.commit()
        finally:
            conn.close()
        return {
            "success": True,
            "store_handle": handle,
            "store_name": store_name,
            "store_url": store_url,
            "settings": {
                "user_id": canonical_uid,
                "is_enabled": is_enabled,
                "friend_discount_percent": friend_disc,
                "min_order_usd": min_order_usd,
                "reward_mode": reward_mode,
                "advocate_coupon_percent": adv_coupon_pct,
                "advocate_coupon_valid_days": adv_valid_days,
                "advocate_payout_type": payout_type,
                "advocate_payout_value": payout_val,
                "max_rewards_per_advocate": max_rewards,
                "show_post_purchase_card": show_pp,
                "show_storefront_widget": show_widget,
                "share_headline": headline,
                "share_message": message,
                "updated_at": str(saved_meta.get("updated_at") or "")[:19],
            },
        }

    @router.post("/api/store/referrals/advocates")
    def enroll_advocate_creator(request: Request, payload: dict):
        user_dict = resolve_user(request, payload.get("user_id"))
        uid = str(user_dict["user_id"])
        ident_keys = ident_keys_fn(user_dict, str(payload.get("user_id") or ""))
        email = str(payload.get("email") or payload.get("advocate_email") or "").strip().lower()
        name = str(payload.get("name") or payload.get("advocate_name") or "").strip() or None
        base = _public_base_url(request)

        conn = get_db()
        cur = conn.cursor()
        try:
            expanded_keys = _expand_creator_ident_keys(cur, ident_keys, uid)
            canonical_uid = _resolve_canonical_store_uid(cur, expanded_keys, uid)
            try:
                adv = get_or_create_advocate(cur, canonical_uid, expanded_keys, email, name)
            except ValueError as ve:
                raise HTTPException(status_code=400, detail=str(ve))
            handle, _, store_url = _store_ctx(cur, expanded_keys, base)
            conn.commit()
        finally:
            conn.close()
        code = str(adv["referral_code"])
        return {
            "success": True,
            "advocate": {
                "id": int(adv["id"]),
                "advocate_email": str(adv["advocate_email"]),
                "advocate_name": str(adv.get("advocate_name") or ""),
                "referral_code": code,
                "referral_url": f"{store_url}?bref={urllib.parse.quote(code)}" if handle else f"{base}?bref={urllib.parse.quote(code)}",
                "status": str(adv.get("status") or "active"),
            },
        }

    @router.post("/api/store/referrals/advocates/{advocate_id}/status")
    def update_advocate_status(advocate_id: int, request: Request, payload: dict):
        user_dict = resolve_user(request, payload.get("user_id"))
        ident_keys = ident_keys_fn(user_dict, str(payload.get("user_id") or ""))
        new_status = str(payload.get("status") or "").strip().lower()
        if new_status not in ("active", "paused"):
            raise HTTPException(status_code=400, detail="Status must be 'active' or 'paused'.")
        conn = get_db()
        cur = conn.cursor()
        try:
            expanded_keys = _expand_creator_ident_keys(cur, ident_keys)
            cur.execute(
                """
                UPDATE store_referral_advocates
                SET status = %s, updated_at = CURRENT_TIMESTAMP
                WHERE id = %s AND LOWER(user_id) = ANY(%s)
                RETURNING id, status
                """,
                (new_status, advocate_id, expanded_keys),
            )
            if not cur.fetchone():
                raise HTTPException(status_code=404, detail="Advocate not found.")
            conn.commit()
        finally:
            conn.close()
        return {"success": True, "id": advocate_id, "status": new_status}

    @router.post("/api/store/referrals/advocates/{advocate_id}/mark-paid")
    def mark_advocate_paid(advocate_id: int, request: Request, user_id: Optional[str] = None):
        user_dict = resolve_user(request, user_id)
        ident_keys = ident_keys_fn(user_dict, user_id or "")
        conn = get_db()
        cur = conn.cursor()
        try:
            expanded_keys = _expand_creator_ident_keys(cur, ident_keys)
            cur.execute(
                "SELECT id FROM store_referral_advocates WHERE id = %s AND LOWER(user_id) = ANY(%s) LIMIT 1",
                (advocate_id, expanded_keys),
            )
            if not cur.fetchone():
                raise HTTPException(status_code=404, detail="Advocate not found.")
            cur.execute(
                """
                UPDATE store_referral_conversions
                SET payout_status = 'paid', paid_at = CURRENT_TIMESTAMP
                WHERE advocate_id = %s AND LOWER(user_id) = ANY(%s) AND payout_status = 'pending'
                RETURNING payout_amount_usd, payout_amount_inr
                """,
                (advocate_id, expanded_keys),
            )
            settled = _rows_to_dicts(cur, cur.fetchall())
            paid_usd = round(sum(float(r.get("payout_amount_usd") or 0.0) for r in settled), 2)
            paid_inr = round(sum(float(r.get("payout_amount_inr") or 0.0) for r in settled), 2)
            cur.execute(
                """
                UPDATE store_referral_advocates
                SET payout_owed_usd = GREATEST(0, COALESCE(payout_owed_usd, 0) - %s),
                    payout_owed_inr = GREATEST(0, COALESCE(payout_owed_inr, 0) - %s),
                    payout_paid_usd = COALESCE(payout_paid_usd, 0) + %s,
                    payout_paid_inr = COALESCE(payout_paid_inr, 0) + %s,
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = %s
                """,
                (paid_usd, paid_inr, paid_usd, paid_inr, advocate_id),
            )
            conn.commit()
        finally:
            conn.close()
        return {"success": True, "settled_count": len(settled), "paid_usd": paid_usd, "paid_inr": paid_inr}

    @router.post("/api/store/referrals/conversions/{conversion_id}/payout-status")
    def update_conversion_payout_status(conversion_id: int, request: Request, payload: dict):
        user_dict = resolve_user(request, payload.get("user_id"))
        ident_keys = ident_keys_fn(user_dict, str(payload.get("user_id") or ""))
        next_status = str(payload.get("status") or "").strip().lower()
        if next_status not in ("paid", "voided"):
            raise HTTPException(status_code=400, detail="Status must be 'paid' or 'voided'.")
        conn = get_db()
        cur = conn.cursor()
        try:
            expanded_keys = _expand_creator_ident_keys(cur, ident_keys)
            cur.execute(
                "SELECT * FROM store_referral_conversions WHERE id = %s AND LOWER(user_id) = ANY(%s) LIMIT 1",
                (conversion_id, expanded_keys),
            )
            conv = _row_to_dict(cur, cur.fetchone())
            if not conv:
                raise HTTPException(status_code=404, detail="Conversion not found.")
            prev_status = str(conv.get("payout_status") or "not_applicable")
            if prev_status != "pending":
                raise HTTPException(status_code=409, detail=f"Conversion payout is already '{prev_status}'.")
            pusd = float(conv.get("payout_amount_usd") or 0.0)
            pinr = float(conv.get("payout_amount_inr") or 0.0)
            cur.execute(
                """
                UPDATE store_referral_conversions
                SET payout_status = %s,
                    paid_at = CASE WHEN %s = 'paid' THEN CURRENT_TIMESTAMP ELSE paid_at END
                WHERE id = %s
                """,
                (next_status, next_status, conversion_id),
            )
            if next_status == "paid":
                cur.execute(
                    """
                    UPDATE store_referral_advocates
                    SET payout_owed_usd = GREATEST(0, COALESCE(payout_owed_usd, 0) - %s),
                        payout_owed_inr = GREATEST(0, COALESCE(payout_owed_inr, 0) - %s),
                        payout_paid_usd = COALESCE(payout_paid_usd, 0) + %s,
                        payout_paid_inr = COALESCE(payout_paid_inr, 0) + %s,
                        updated_at = CURRENT_TIMESTAMP
                    WHERE id = %s
                    """,
                    (pusd, pinr, pusd, pinr, int(conv["advocate_id"])),
                )
            else:
                cur.execute(
                    """
                    UPDATE store_referral_advocates
                    SET payout_owed_usd = GREATEST(0, COALESCE(payout_owed_usd, 0) - %s),
                        payout_owed_inr = GREATEST(0, COALESCE(payout_owed_inr, 0) - %s),
                        updated_at = CURRENT_TIMESTAMP
                    WHERE id = %s
                    """,
                    (pusd, pinr, int(conv["advocate_id"])),
                )
            conn.commit()
        finally:
            conn.close()
        return {"success": True, "id": conversion_id, "payout_status": next_status}

    @router.post("/api/store/referrals/send-test")
    def send_referral_test_email(request: Request):
        user_dict = resolve_user(request, request.query_params.get("user_id"))
        uid = str(user_dict["user_id"])
        ident_keys = ident_keys_fn(user_dict, request.query_params.get("user_id") or "")
        to_email = str(user_dict.get("email") or "").strip().lower()
        if not _EMAIL_RE.match(to_email):
            raise HTTPException(status_code=400, detail="Valid account email required.")
        if not is_brevo_configured():
            raise HTTPException(status_code=400, detail="Brevo email service (BREVO_API_KEY) is not configured.")
        base = _public_base_url(request)
        conn = get_db()
        cur = conn.cursor()
        try:
            expanded_keys = _expand_creator_ident_keys(cur, ident_keys, uid)
            handle, store_name, store_url = _store_ctx(cur, expanded_keys, base, user_dict.get("brand_title") or "Zephyr Store")
            settings = load_referral_settings(cur, expanded_keys, uid)
            cur.execute(
                "SELECT registered_mobile FROM creator_stores WHERE LOWER(user_id::text) = ANY(%s) ORDER BY updated_at DESC NULLS LAST LIMIT 1",
                (expanded_keys,),
            )
            cs_mob_row = _row_to_dict(cur, cur.fetchone())
            test_mobile = str(cs_mob_row.get("registered_mobile") or "").strip()
        finally:
            conn.close()
        sample_url = f"{store_url}?bref=REFPREVIEW" if handle else f"{base}?bref=REFPREVIEW"
        show_c = settings["reward_mode"] in ("discount_coupon", "both")
        show_p = settings["reward_mode"] in ("cash_payout", "both")
        p_lbl = ""
        if show_p:
            p_lbl = f"${settings['advocate_payout_value']:.2f} USD" if settings["advocate_payout_type"] == "flat_usd" else f"{settings['advocate_payout_value']:.0f}% of order"
        html_body = render_referral_reward_email_html(
            store_name=store_name,
            referral_url=sample_url,
            reward_coupon_code="RWDPREVIEW" if show_c else "",
            coupon_percent=int(settings["advocate_coupon_percent"]) if show_c else 0,
            coupon_valid_days=int(settings["advocate_coupon_valid_days"]),
            payout_label=p_lbl,
            is_test=True,
            registered_mobile=test_mobile,
            store_email=to_email,
        )
        ok, err = send_brevo_recovery_email(to_email, f"[TEST] You earned a reward from {store_name}!", html_body, store_name=store_name)
        if not ok:
            raise HTTPException(status_code=502, detail=f"Brevo send failed: {err}")
        return {"success": True, "sent_to": to_email}

    # ----------------- Public Storefront Referral Endpoints -----------------
    @router.post("/api/public/referrals/track-click")
    def public_referral_track_click(payload: dict):
        handle = str(payload.get("handle") or "").strip().lstrip("@").lower()
        code = re.sub(r"[^A-Z0-9]", "", str(payload.get("referral_code") or payload.get("code") or "").strip().upper())[:32]
        if not handle or not code:
            return {"valid": False}
        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute(
                "SELECT user_id, handle, display_name FROM creator_stores WHERE LOWER(handle) = %s AND COALESCE(is_published, FALSE) = TRUE LIMIT 1",
                (handle,),
            )
            cs = _row_to_dict(cur, cur.fetchone())
            if not cs:
                return {"valid": False}
            ident_keys = _expand_creator_ident_keys(cur, [str(cs["user_id"]).lower()], str(cs["user_id"]))
            settings = load_referral_settings(cur, ident_keys, str(cs["user_id"]))
            if not settings["is_enabled"]:
                return {"valid": False}
            cur.execute(
                """
                UPDATE store_referral_advocates
                SET clicks = COALESCE(clicks, 0) + 1, updated_at = CURRENT_TIMESTAMP
                WHERE LOWER(user_id) = ANY(%s) AND UPPER(referral_code) = %s AND status = 'active'
                RETURNING id, advocate_name, referral_code
                """,
                (ident_keys, code),
            )
            adv = _row_to_dict(cur, cur.fetchone())
            if not adv:
                return {"valid": False}
            conn.commit()
        finally:
            conn.close()
        raw_name = str(adv.get("advocate_name") or "").strip()
        first_label = raw_name.split()[0][:30] if raw_name else "A friend"
        return {
            "valid": True,
            "referral_code": str(adv["referral_code"]),
            "friend_discount_percent": int(settings["friend_discount_percent"]),
            "min_order_usd": float(settings["min_order_usd"]),
            "advocate_first_name_or_label": first_label,
            "store_name": str(cs.get("display_name") or f"@{cs['handle']}"),
        }

    @router.post("/api/public/referrals/enroll")
    def public_referral_enroll(request: Request, payload: dict):
        handle = str(payload.get("handle") or "").strip().lstrip("@").lower()
        email = str(payload.get("email") or "").strip().lower()
        name = str(payload.get("name") or "").strip() or None
        if not handle:
            raise HTTPException(status_code=400, detail="Missing storefront handle.")
        if not _EMAIL_RE.match(email):
            raise HTTPException(status_code=400, detail="Enter a valid email address.")
        base = _public_base_url(request)
        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute(
                "SELECT user_id, handle, display_name FROM creator_stores WHERE LOWER(handle) = %s AND COALESCE(is_published, FALSE) = TRUE LIMIT 1",
                (handle,),
            )
            cs = _row_to_dict(cur, cur.fetchone())
            if not cs:
                raise HTTPException(status_code=404, detail="Storefront not found.")
            uid = str(cs["user_id"])
            ident_keys = _expand_creator_ident_keys(cur, [uid.lower()], uid)
            settings = load_referral_settings(cur, ident_keys, uid)
            if not settings["is_enabled"]:
                raise HTTPException(status_code=400, detail="This store's referral program is not currently active.")
            adv = get_or_create_advocate(cur, uid, ident_keys, email, name)
            conn.commit()
        finally:
            conn.close()
        code = str(adv["referral_code"])
        ref_url = f"{base}/store/@{urllib.parse.quote(cs['handle'])}?bref={urllib.parse.quote(code)}"
        msg = settings["share_message"].replace("{{friend_discount}}", str(settings["friend_discount_percent"]))
        return {
            "success": True,
            "referral_code": code,
            "referral_url": ref_url,
            "clicks": int(adv.get("clicks") or 0),
            "conversions": int(adv.get("conversions") or 0),
            "coupons_issued": int(adv.get("coupons_issued") or 0),
            "payout_owed_usd": round(float(adv.get("payout_owed_usd") or 0.0), 2),
            "payout_owed_inr": round(float(adv.get("payout_owed_inr") or 0.0), 2),
            "friend_discount_percent": int(settings["friend_discount_percent"]),
            "share_headline": settings["share_headline"],
            "share_message": msg,
        }

    return router

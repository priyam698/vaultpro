"""
Two-Way Trust & Safety, Dispute Resolution, and Anti-Fraud System for Zephyr.

Protects:
  1. Buyers from scammer/non-shipping merchants (Seller Verification gate, 48h SLA escalation,
     rolling 30-day auto-freeze circuit breaker, Report Store modal, Buyer Dispute Evidence Pack).
  2. Genuine merchants from fake buyer claims / friendly fraud (6-digit Delivery Handover OTP
     with SHA-256 hash, mandatory photo/video evidence for wrong/defective claims, dispatch proof
     hashes & timestamps, buyer contradiction & risk scoring, Merchant Chargeback Defense Pack).

Strict Multi-Tenancy & Privacy Rules:
  - Raw Delivery Handover OTP is NEVER stored in DB or exposed in merchant APIs.
  - Full government ID/PAN numbers are NEVER stored in plain text or logged — only SHA-256 hash + last 4 chars.
  - Orders in 'under_admin_review' (contested with evidence) or 'rejected_buyer_fraud' are STRICTLY
    EXCLUDED from store auto-freeze strikes.
"""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import os
import re
import secrets
import threading
import time
import traceback
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from fastapi import APIRouter, BackgroundTasks, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates

from services.email_helpers import render_buyer_store_owner_support_footer

REQUIRE_APPROVED_KYC_FOR_PHYSICAL = os.getenv("REQUIRE_APPROVED_KYC_FOR_PHYSICAL", "false").strip().lower() in (
    "1",
    "true",
    "yes",
    "on",
)
AUTO_FREEZE_STRIKE_LIMIT = max(1, int(os.getenv("AUTO_FREEZE_STRIKE_LIMIT", "2") or "2"))
AUTO_FREEZE_WINDOW_DAYS = 30
SHIPPING_SLA_DAYS = max(1, int(os.getenv("SHIPPING_SLA_DAYS", "5") or "5"))
DISPUTE_RESPONSE_HOURS = 48
MAX_OTP_ATTEMPTS = 5
MAX_REPORT_PER_IP_WINDOW = 8
REPORT_WINDOW_SECONDS = 600

_TRUST_SCHEMA_LOCK = threading.Lock()
_TRUST_SCHEMA_VERIFIED = False
_REPORT_IP_HITS: Dict[str, List[float]] = {}
_REPORT_IP_LOCK = threading.Lock()
_PHONE_OTP_CACHE: Dict[str, Dict[str, Any]] = {}
_PHONE_OTP_LOCK = threading.Lock()

_DISPUTE_STATES = {
    "none",
    "open_awaiting_merchant",
    "merchant_responded",
    "under_admin_review",
    "escalated_sla_missed",
    "resolved_buyer",
    "rejected_buyer_fraud",
    "closed_resolved",
}

_STRIKE_STATES = ("escalated_sla_missed", "resolved_buyer")

_TRUST_SCHEMA_DDLS = [
    # Merchant / Store safety columns on creator_stores
    "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS seller_kyc_status TEXT NOT NULL DEFAULT 'unverified';",
    "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS seller_phone_verified BOOLEAN NOT NULL DEFAULT FALSE;",
    "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS seller_id_type TEXT DEFAULT '';",
    "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS seller_id_last4 TEXT DEFAULT '';",
    "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS seller_id_hash TEXT DEFAULT '';",
    "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS seller_business_name TEXT DEFAULT '';",
    "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS store_frozen BOOLEAN NOT NULL DEFAULT FALSE;",
    "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS store_frozen_reason TEXT DEFAULT '';",
    "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS store_frozen_at TIMESTAMP;",
    "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS verified_deliveries_count INTEGER NOT NULL DEFAULT 0;",
    # Order proof, Delivery Handover OTP & two-way dispute columns on store_leads_orders
    "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS delivery_otp_hash TEXT DEFAULT '';",
    "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS delivery_otp_verified_at TIMESTAMP;",
    "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS delivery_otp_attempts INTEGER NOT NULL DEFAULT 0;",
    "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS courier_name TEXT DEFAULT '';",
    "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS tracking_number TEXT DEFAULT '';",
    "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS tracking_url TEXT DEFAULT '';",
    "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS merchant_dispatch_media_json TEXT DEFAULT '[]';",
    "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS dispute_state TEXT NOT NULL DEFAULT 'none';",
    "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS dispute_opened_at TIMESTAMP;",
    "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS merchant_response_deadline TIMESTAMP;",
    "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS merchant_responded_at TIMESTAMP;",
    "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS dispute_escalated_at TIMESTAMP;",
    "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS dispute_resolution_notes TEXT DEFAULT '';",
    "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS merchant_counter_notes TEXT DEFAULT '';",
    "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS merchant_counter_media_json TEXT DEFAULT '[]';",
    "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS buyer_ip_at_checkout TEXT DEFAULT '';",
    "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS buyer_user_agent TEXT DEFAULT '';",
    "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS buyer_ip_at_dispute TEXT DEFAULT '';",
    "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS buyer_confirmed_ok_at TIMESTAMP;",
    "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS merchant_contest_token TEXT DEFAULT '';",
    "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS shipping_sla_notified_at TIMESTAMP;",
    # Supporting anti-fraud & governance tables
    """
    CREATE TABLE IF NOT EXISTS banned_identities (
        id SERIAL PRIMARY KEY,
        identity_type VARCHAR(32) NOT NULL,
        identity_hash VARCHAR(64) NOT NULL UNIQUE,
        reason TEXT DEFAULT '',
        banned_by VARCHAR(120) DEFAULT 'admin',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS buyer_risk_profiles (
        id SERIAL PRIMARY KEY,
        buyer_email_norm VARCHAR(255) NOT NULL UNIQUE,
        phone_hash VARCHAR(64) DEFAULT '',
        total_orders INTEGER NOT NULL DEFAULT 0,
        disputes_filed INTEGER NOT NULL DEFAULT 0,
        disputes_rejected_fraud INTEGER NOT NULL DEFAULT 0,
        otp_contradictions INTEGER NOT NULL DEFAULT 0,
        is_flagged_high_risk BOOLEAN NOT NULL DEFAULT FALSE,
        is_restricted BOOLEAN NOT NULL DEFAULT FALSE,
        admin_notes TEXT DEFAULT '',
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS store_reports (
        id SERIAL PRIMARY KEY,
        store_handle VARCHAR(80) NOT NULL,
        reporter_email VARCHAR(255) DEFAULT '',
        order_ref VARCHAR(120) DEFAULT '',
        reason VARCHAR(80) NOT NULL,
        details TEXT DEFAULT '',
        evidence_json TEXT DEFAULT '[]',
        status VARCHAR(32) NOT NULL DEFAULT 'open',
        reporter_ip VARCHAR(64) DEFAULT '',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS dispute_events (
        id SERIAL PRIMARY KEY,
        order_id INTEGER,
        actor_role VARCHAR(32) NOT NULL,
        event_type VARCHAR(64) NOT NULL,
        summary TEXT DEFAULT '',
        metadata_json TEXT DEFAULT '{}',
        ip_address VARCHAR(64) DEFAULT '',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_dispute_events_order ON dispute_events (order_id, created_at ASC);",
    "CREATE INDEX IF NOT EXISTS idx_store_reports_handle ON store_reports (LOWER(store_handle), created_at DESC);",
    "CREATE INDEX IF NOT EXISTS idx_orders_dispute_state ON store_leads_orders (dispute_state, merchant_response_deadline);",
    "CREATE INDEX IF NOT EXISTS idx_orders_contest_tok ON store_leads_orders (merchant_contest_token) WHERE merchant_contest_token IS NOT NULL AND merchant_contest_token <> '';",
]


def ensure_trust_safety_schema(get_db_fn: Callable, existing_conn=None, *, force: bool = False) -> bool:
    """Thread-safe idempotent DDL migration for Trust & Safety columns & tables with explicit commits."""
    global _TRUST_SCHEMA_VERIFIED
    if _TRUST_SCHEMA_VERIFIED and not force:
        return True
    with _TRUST_SCHEMA_LOCK:
        if _TRUST_SCHEMA_VERIFIED and not force:
            return True
        owns_conn = existing_conn is None
        conn = existing_conn
        try:
            if conn is None:
                conn = get_db_fn()
            cur = conn.cursor()
            for ddl in _TRUST_SCHEMA_DDLS:
                cur.execute(ddl)
                if not getattr(conn, "autocommit", False):
                    conn.commit()
            try:
                cur.close()
            except Exception:
                pass
            _TRUST_SCHEMA_VERIFIED = True
            print("[TRUST & SAFETY DB OK]: Schema verified.", flush=True)
            return True
        except Exception as err:
            if conn is not None and not getattr(conn, "autocommit", False):
                try:
                    conn.rollback()
                except Exception:
                    pass
            print(f"[TRUST & SAFETY DB ERROR]: {err}\n{traceback.format_exc()}", flush=True)
            return False
        finally:
            if owns_conn and conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass


def sha256_hex(raw: str) -> str:
    return hashlib.sha256(str(raw or "").strip().lower().encode("utf-8")).hexdigest()


def normalize_phone(raw: str) -> str:
    return re.sub(r"[^0-9]", "", str(raw or ""))


def generate_delivery_otp() -> Tuple[str, str]:
    """Returns (raw_6_digit_otp, sha256_hash). Store ONLY the hash in DB."""
    raw_otp = f"{secrets.randbelow(1_000_000):06d}"
    return raw_otp, sha256_hex(raw_otp)


def verify_delivery_otp(raw_otp: str, expected_hash: str) -> bool:
    clean_otp = re.sub(r"\s+", "", str(raw_otp or ""))
    if not clean_otp or not expected_hash or not re.fullmatch(r"\d{6}", clean_otp):
        return False
    return hmac.compare_digest(sha256_hex(clean_otp), str(expected_hash).strip().lower())


def _client_ip(request: Optional[Request]) -> str:
    if request is None:
        return ""
    xff = str(request.headers.get("x-forwarded-for") or "").split(",")[0].strip()
    if xff:
        return xff[:64]
    if request.client and request.client.host:
        return str(request.client.host)[:64]
    return ""


def _allow_report_ip(ip: str) -> bool:
    key = ip or "unknown"
    now = time.monotonic()
    with _REPORT_IP_LOCK:
        hits = [t for t in _REPORT_IP_HITS.get(key, []) if now - t < REPORT_WINDOW_SECONDS]
        if len(hits) >= MAX_REPORT_PER_IP_WINDOW:
            _REPORT_IP_HITS[key] = hits
            return False
        hits.append(now)
        _REPORT_IP_HITS[key] = hits
        return True


def _esc(val: Any) -> str:
    return html.escape(str(val if val is not None else ""))


def _parse_json_list(raw_val: Any) -> List[dict]:
    if isinstance(raw_val, list):
        return [x for x in raw_val if isinstance(x, dict)]
    if not raw_val:
        return []
    try:
        parsed = json.loads(str(raw_val))
        return [x for x in parsed if isinstance(x, dict)] if isinstance(parsed, list) else []
    except Exception:
        return []


def _to_naive_utc(dt_val: Any) -> Optional[datetime]:
    if not dt_val:
        return None
    if isinstance(dt_val, str):
        try:
            dt_val = datetime.fromisoformat(dt_val.strip().replace("Z", "+00:00"))
        except Exception:
            return None
    if getattr(dt_val, "tzinfo", None) is not None:
        return dt_val.astimezone(timezone.utc).replace(tzinfo=None)
    return dt_val


def log_dispute_event(
    cursor,
    order_id: Optional[int],
    actor_role: str,
    event_type: str,
    summary: str,
    metadata: Optional[dict] = None,
    ip_address: str = "",
) -> None:
    """Appends an immutable audit entry into dispute_events."""
    try:
        cursor.execute(
            """
            INSERT INTO dispute_events (order_id, actor_role, event_type, summary, metadata_json, ip_address)
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            (
                int(order_id) if order_id not in (None, "") else None,
                str(actor_role or "system")[:32],
                str(event_type or "event")[:64],
                str(summary or "")[:1000],
                json.dumps(metadata or {})[:4000],
                str(ip_address or "")[:64],
            ),
        )
    except Exception as err:
        print(f"[DISPUTE EVENT LOG NOTICE]: {err}", flush=True)


def is_identity_banned(
    cursor,
    *,
    email: str = "",
    phone: str = "",
    upi: str = "",
    paypal: str = "",
    id_hash: str = "",
) -> Optional[str]:
    """Checks hashed identities against banned_identities. Returns matched identity_type or None."""
    checks: List[Tuple[str, str]] = []
    if email and "@" in email:
        checks.append(("email", sha256_hex(email)))
    p_norm = normalize_phone(phone)
    if p_norm and len(p_norm) >= 7:
        checks.append(("phone", sha256_hex(p_norm)))
    if upi:
        checks.append(("upi", sha256_hex(upi)))
    if paypal:
        checks.append(("paypal", sha256_hex(paypal)))
    if id_hash and len(id_hash) == 64:
        checks.append(("id_doc", id_hash.lower()))
    if not checks:
        return None
    hashes = [h for _, h in checks]
    try:
        cursor.execute(
            "SELECT identity_type, identity_hash FROM banned_identities WHERE identity_hash = ANY(%s) LIMIT 1",
            (hashes,),
        )
        row = cursor.fetchone()
        if row:
            return str((row.get("identity_type") if isinstance(row, dict) else row[0]) or "identity")
    except Exception as err:
        print(f"[BANNED CHECK NOTICE]: {err}", flush=True)
    return None


def upsert_buyer_risk_event(
    cursor,
    buyer_email: str,
    *,
    phone: str = "",
    inc_orders: int = 0,
    inc_disputes: int = 0,
    inc_rejected_fraud: int = 0,
    inc_otp_contradictions: int = 0,
) -> Dict[str, Any]:
    """Updates buyer_risk_profiles and auto-flags high risk on >=2 rejected fraud claims or any OTP contradiction."""
    em = str(buyer_email or "").strip().lower()
    if not em or "@" not in em:
        return {}
    p_hash = sha256_hex(normalize_phone(phone)) if phone else ""
    cursor.execute(
        """
        INSERT INTO buyer_risk_profiles (
            buyer_email_norm, phone_hash, total_orders, disputes_filed,
            disputes_rejected_fraud, otp_contradictions, is_flagged_high_risk, updated_at
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, CURRENT_TIMESTAMP)
        ON CONFLICT (buyer_email_norm) DO UPDATE SET
            phone_hash = CASE WHEN EXCLUDED.phone_hash <> '' THEN EXCLUDED.phone_hash ELSE buyer_risk_profiles.phone_hash END,
            total_orders = buyer_risk_profiles.total_orders + EXCLUDED.total_orders,
            disputes_filed = buyer_risk_profiles.disputes_filed + EXCLUDED.disputes_filed,
            disputes_rejected_fraud = buyer_risk_profiles.disputes_rejected_fraud + EXCLUDED.disputes_rejected_fraud,
            otp_contradictions = buyer_risk_profiles.otp_contradictions + EXCLUDED.otp_contradictions,
            is_flagged_high_risk = (
                buyer_risk_profiles.is_flagged_high_risk
                OR (buyer_risk_profiles.disputes_rejected_fraud + EXCLUDED.disputes_rejected_fraud) >= 2
                OR (buyer_risk_profiles.otp_contradictions + EXCLUDED.otp_contradictions) >= 1
            ),
            updated_at = CURRENT_TIMESTAMP
        RETURNING buyer_email_norm, total_orders, disputes_filed, disputes_rejected_fraud,
                  otp_contradictions, is_flagged_high_risk, is_restricted
        """,
        (
            em,
            p_hash,
            max(0, int(inc_orders)),
            max(0, int(inc_disputes)),
            max(0, int(inc_rejected_fraud)),
            max(0, int(inc_otp_contradictions)),
            bool(inc_rejected_fraud >= 2 or inc_otp_contradictions >= 1),
        ),
    )
    row = cursor.fetchone()
    return dict(row) if isinstance(row, dict) else {}


def evaluate_and_maybe_freeze_store(
    cursor,
    conn,
    creator_uid: str,
    *,
    now: Optional[datetime] = None,
    send_email_fn: Optional[Callable] = None,
) -> Dict[str, Any]:
    """
    Fair Auto-Freeze Circuit Breaker:
      - Counts ONLY orders in ('escalated_sla_missed', 'resolved_buyer') in rolling 30 days.
      - STRICTLY EXCLUDES 'under_admin_review', 'rejected_buyer_fraud', 'closed_resolved', 'merchant_responded'.
      - Freezes store automatically when strikes >= AUTO_FREEZE_STRIKE_LIMIT (default 2).
    """
    now_dt = now or datetime.utcnow()
    cutoff = now_dt - timedelta(days=AUTO_FREEZE_WINDOW_DAYS)
    cursor.execute(
        """
        SELECT COUNT(*) AS strike_count
        FROM store_leads_orders
        WHERE LOWER(COALESCE(seller_id, creator_user_id)::text) = LOWER(%s)
          AND dispute_state = ANY(%s)
          AND COALESCE(dispute_escalated_at, dispute_opened_at, created_at) >= %s
        """,
        (str(creator_uid), list(_STRIKE_STATES), cutoff),
    )
    cnt_row = cursor.fetchone()
    strikes = int((cnt_row.get("strike_count") if isinstance(cnt_row, dict) else (cnt_row[0] if cnt_row else 0)) or 0)

    cursor.execute(
        "SELECT handle, display_name, COALESCE(store_frozen, FALSE) AS store_frozen FROM creator_stores WHERE LOWER(user_id::text) = LOWER(%s) LIMIT 1",
        (str(creator_uid),),
    )
    st_row = cursor.fetchone()
    st_dict = dict(st_row) if isinstance(st_row, dict) else {}
    was_frozen = bool(st_dict.get("store_frozen", False))
    frozen_now = False

    if strikes >= AUTO_FREEZE_STRIKE_LIMIT and not was_frozen:
        reason = f"Automatic pause: {strikes} unanswered or upheld buyer dispute(s) within {AUTO_FREEZE_WINDOW_DAYS} days."
        cursor.execute(
            """
            UPDATE creator_stores
            SET store_frozen = TRUE,
                store_frozen_reason = %s,
                store_frozen_at = %s
            WHERE LOWER(user_id::text) = LOWER(%s)
            """,
            (reason, now_dt, str(creator_uid)),
        )
        conn.commit()
        frozen_now = True
        log_dispute_event(
            cursor,
            None,
            "system",
            "store_auto_frozen",
            f"Store @{st_dict.get('handle') or creator_uid} frozen ({strikes} strikes in {AUTO_FREEZE_WINDOW_DAYS}d).",
            {"creator_uid": str(creator_uid), "strikes": strikes, "reason": reason},
        )
        conn.commit()
        if send_email_fn:
            admin_em = os.getenv("ADMIN_EMAIL", "priyamrana069@gmail.com").strip()
            try:
                send_email_fn(
                    admin_em,
                    f"[URGENT] Store Auto-Frozen: @{st_dict.get('handle') or creator_uid}",
                    f"<p>Store <strong>@{_esc(st_dict.get('handle') or creator_uid)}</strong> was automatically frozen due to <strong>{strikes}</strong> unanswered/upheld disputes in {AUTO_FREEZE_WINDOW_DAYS} days.</p>",
                    "Zephyr Trust & Safety",
                )
            except Exception:
                pass
    return {"strikes": strikes, "store_frozen": bool(was_frozen or frozen_now), "frozen_now": frozen_now}


def run_dispute_sla_and_shipping_checks(
    get_db_fn: Callable,
    *,
    now: Optional[datetime] = None,
    send_email_fn: Optional[Callable] = None,
    base_url: str = "",
) -> Dict[str, int]:
    """Cron-compatible SLA check: escalates unanswered 48h disputes + flags unshipped 5-day physical orders."""
    now_dt = now or datetime.utcnow()
    base = (base_url or os.getenv("BASE_URL", "https://zephyr-drive.onrender.com")).rstrip("/")
    stats = {"disputes_escalated": 0, "stores_frozen": 0, "shipping_sla_alerts": 0}

    conn = get_db_fn()
    try:
        cur = conn.cursor()
        # 1. Escalate open_awaiting_merchant past 48h response deadline
        cur.execute(
            """
            SELECT o.id, o.tx_ref, o.creator_user_id, o.seller_id, o.seller_email, o.buyer_email,
                   o.store_name, o.store_handle, o.item_title, o.delivery_confirm_token,
                   cs.registered_mobile
            FROM store_leads_orders o
            LEFT JOIN creator_stores cs ON LOWER(cs.user_id::text) = LOWER(COALESCE(o.seller_id, o.creator_user_id)::text)
            WHERE o.dispute_state = 'open_awaiting_merchant'
              AND o.merchant_response_deadline IS NOT NULL
              AND o.merchant_response_deadline <= %s
            """,
            (now_dt,),
        )
        overdue_disputes = [dict(r) for r in (cur.fetchall() or [])]
        affected_creators = set()
        for od in overdue_disputes:
            oid = od["id"]
            cur.execute(
                """
                UPDATE store_leads_orders
                SET dispute_state = 'escalated_sla_missed',
                    dispute_escalated_at = %s
                WHERE id = %s AND dispute_state = 'open_awaiting_merchant'
                """,
                (now_dt, oid),
            )
            log_dispute_event(
                cur,
                oid,
                "system",
                "dispute_escalated_sla_missed",
                "Merchant did not respond within the 48-hour SLA window; dispute escalated.",
                {"deadline_missed_at": str(now_dt)[:19]},
            )
            conn.commit()
            stats["disputes_escalated"] += 1
            cid = str(od.get("seller_id") or od.get("creator_user_id") or "")
            if cid:
                affected_creators.add(cid)
            if send_email_fn and od.get("buyer_email") and od.get("delivery_confirm_token"):
                ev_url = f"{base}/api/order/delivery-verify/{od['delivery_confirm_token']}/evidence-pack"
                footer = render_buyer_store_owner_support_footer(
                    od.get("store_name") or "Zephyr Creator Store",
                    od.get("registered_mobile") or "",
                    od.get("seller_email") or "",
                )
                html_b = (
                    f"<div style='font-family:sans-serif;max-width:560px;margin:0 auto;padding:24px;background:#fff;border:1px solid #e2e8f0;border-radius:16px;'>"
                    f"<h2 style='margin:0 0 8px;color:#0f172a;'>Dispute Escalated (No Seller Response in 48h)</h2>"
                    f"<p style='font-size:13.5px;color:#334155;'>Order <strong>#{_esc(oid)}</strong> ({_esc(od.get('item_title') or 'Product')}) has been escalated because the seller did not respond within 48 hours.</p>"
                    f"<p style='text-align:center;margin:20px 0;'><a href='{_esc(ev_url)}' style='display:inline-block;padding:12px 22px;background:#4f46e5;color:#fff;text-decoration:none;border-radius:10px;font-weight:700;'>Download Dispute Evidence Pack &rarr;</a></p>"
                    f"{footer}</div>"
                )
                try:
                    send_email_fn(od["buyer_email"], f"Dispute Escalated — Order #{oid}", html_b, "Zephyr Trust & Safety")
                except Exception:
                    pass

        for cid in affected_creators:
            fz = evaluate_and_maybe_freeze_store(cur, conn, cid, now=now_dt, send_email_fn=send_email_fn)
            if fz.get("frozen_now"):
                stats["stores_frozen"] += 1

        # 2. 5-day unshipped physical order SLA reminder
        ship_cutoff = now_dt - timedelta(days=SHIPPING_SLA_DAYS)
        cur.execute(
            """
            SELECT o.id, o.buyer_email, o.seller_email, o.store_name, o.item_title,
                   o.delivery_confirm_token, cs.registered_mobile
            FROM store_leads_orders o
            LEFT JOIN creator_stores cs ON LOWER(cs.user_id::text) = LOWER(COALESCE(o.seller_id, o.creator_user_id)::text)
            WHERE COALESCE(o.is_physical, FALSE) = TRUE
              AND LOWER(COALESCE(o.status, '')) IN ('paid', 'completed', 'unlocked')
              AND COALESCE(NULLIF(o.delivery_status, ''), 'pending') = 'pending'
              AND o.shipping_sla_notified_at IS NULL
              AND o.created_at <= %s
            LIMIT 50
            """,
            (ship_cutoff,),
        )
        unshipped = [dict(r) for r in (cur.fetchall() or [])]
        for uo in unshipped:
            tok = uo.get("delivery_confirm_token") or secrets.token_urlsafe(24)
            cur.execute(
                """
                UPDATE store_leads_orders
                SET shipping_sla_notified_at = %s,
                    delivery_confirm_token = COALESCE(NULLIF(delivery_confirm_token, ''), %s)
                WHERE id = %s
                """,
                (now_dt, tok, uo["id"]),
            )
            log_dispute_event(cur, uo["id"], "system", "shipping_sla_reminder_sent", f"Order unshipped past {SHIPPING_SLA_DAYS} days; buyer notified.")
            conn.commit()
            stats["shipping_sla_alerts"] += 1
            if send_email_fn and uo.get("buyer_email"):
                rep_url = f"{base}/order/delivery-verify/{tok}?issue=not_delivered"
                footer = render_buyer_store_owner_support_footer(
                    uo.get("store_name") or "Zephyr Creator Store",
                    uo.get("registered_mobile") or "",
                    uo.get("seller_email") or "",
                )
                html_u = (
                    f"<div style='font-family:sans-serif;max-width:560px;margin:0 auto;padding:24px;background:#fff;border:1px solid #e2e8f0;border-radius:16px;'>"
                    f"<h2 style='margin:0 0 8px;color:#0f172a;'>Update on Your Physical Order</h2>"
                    f"<p style='font-size:13.5px;color:#334155;'>Your order <strong>#{_esc(uo['id'])}</strong> ({_esc(uo.get('item_title') or 'Product')}) has not been marked dispatched after {SHIPPING_SLA_DAYS} days.</p>"
                    f"<p style='text-align:center;margin:20px 0;'><a href='{_esc(rep_url)}' style='display:inline-block;padding:12px 22px;background:#dc2626;color:#fff;text-decoration:none;border-radius:10px;font-weight:700;'>Report Delayed / Unshipped Order &rarr;</a></p>"
                    f"{footer}</div>"
                )
                try:
                    send_email_fn(uo["buyer_email"], f"Order Delay Alert — Order #{uo['id']}", html_u, "Zephyr Trust & Safety")
                except Exception:
                    pass
    finally:
        conn.close()
    return stats


def _is_admin_request(request: Request, resolve_user_fn: Callable) -> bool:
    """Checks strict admin access via ADMIN_EMAIL(S) authenticated account OR X-Admin-Secret header."""
    admin_emails = {
        e.strip().lower()
        for e in (os.getenv("ADMIN_EMAILS", "") + "," + os.getenv("ADMIN_EMAIL", "priyamrana069@gmail.com")).split(",")
        if e.strip()
    }
    secret_header = str(request.headers.get("x-admin-secret") or "").strip()
    allowed_secrets = {
        s.strip()
        for s in (os.getenv("ADMIN_SECRET", ""), os.getenv("MAINTENANCE_SECRET", ""))
        if s.strip()
    }
    if secret_header and allowed_secrets and secret_header in allowed_secrets:
        return True
    try:
        u = resolve_user_fn(request, None)
        em = str((u or {}).get("email") or "").strip().lower()
        if em and em in admin_emails:
            return True
    except Exception:
        pass
    return False


def _render_evidence_pack_html(title: str, subtitle: str, sections: List[Tuple[str, List[Tuple[str, str]]]], events: List[dict], media_items: List[dict], extra_footer_html: str = "") -> str:
    sec_html = []
    for sec_title, rows in sections:
        trs = "".join(
            f"<tr><td style='padding:7px 10px;border-bottom:1px solid #e2e8f0;color:#475569;font-weight:700;width:36%;font-size:12px;'>{_esc(k)}</td>"
            f"<td style='padding:7px 10px;border-bottom:1px solid #e2e8f0;color:#0f172a;font-size:12px;word-break:break-word;'>{_esc(v)}</td></tr>"
            for k, v in rows
        )
        sec_html.append(
            f"<div style='margin-bottom:18px;border:1px solid #e2e8f0;border-radius:12px;overflow:hidden;background:#fff;'>"
            f"<div style='background:#f8fafc;padding:9px 14px;font-size:11px;font-weight:800;letter-spacing:0.06em;text-transform:uppercase;color:#334155;border-bottom:1px solid #e2e8f0;'>{_esc(sec_title)}</div>"
            f"<table style='width:100%;border-collapse:collapse;'>{trs}</table></div>"
        )
    media_html = ""
    if media_items:
        mrows = "".join(
            f"<li style='margin:6px 0;font-size:12px;'>"
            f"<a href='{_esc(m.get('url') or '#')}' target='_blank' rel='noopener noreferrer' style='color:#4f46e5;font-weight:700;text-decoration:underline;'>{_esc(m.get('filename') or m.get('label') or 'Attachment')}</a>"
            f" &bull; <span style='font-family:monospace;color:#475569;'>SHA-256: {_esc(m.get('sha256') or 'N/A')}</span>"
            f" &bull; <span style='color:#64748b;'>{_esc(m.get('uploaded_at') or '')}</span></li>"
            for m in media_items
        )
        media_html = (
            f"<div style='margin-bottom:18px;border:1px solid #e2e8f0;border-radius:12px;padding:14px;background:#fff;'>"
            f"<div style='font-size:11px;font-weight:800;letter-spacing:0.06em;text-transform:uppercase;color:#334155;margin-bottom:6px;'>Media Evidence &amp; Integrity Hashes</div>"
            f"<ul style='margin:0;padding-left:18px;'>{mrows}</ul></div>"
        )
    ev_rows = "".join(
        f"<tr><td style='padding:6px 10px;border-bottom:1px solid #e2e8f0;font-family:monospace;font-size:11px;color:#475569;white-space:nowrap;'>{_esc(str(e.get('created_at') or '')[:19])}</td>"
        f"<td style='padding:6px 10px;border-bottom:1px solid #e2e8f0;font-size:11px;font-weight:700;color:#312e81;text-transform:uppercase;'>{_esc(e.get('actor_role') or '')}</td>"
        f"<td style='padding:6px 10px;border-bottom:1px solid #e2e8f0;font-size:11px;font-family:monospace;color:#0f172a;'>{_esc(e.get('event_type') or '')}</td>"
        f"<td style='padding:6px 10px;border-bottom:1px solid #e2e8f0;font-size:12px;color:#334155;'>{_esc(e.get('summary') or '')}</td></tr>"
        for e in (events or [])
    ) or "<tr><td colspan='4' style='padding:10px;text-align:center;color:#64748b;font-size:12px;'>No events recorded yet.</td></tr>"
    return f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{_esc(title)}</title></head>
<body style="margin:0;padding:24px;background:#f6f5ff;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;color:#0f172a;">
  <div style="max-width:860px;margin:0 auto;background:#fbfaff;border:1px solid #e2e8f0;border-radius:18px;padding:28px;box-shadow:0 20px 50px -24px rgba(14,11,43,0.22);">
    <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:12px;border-bottom:2px solid #0e0b2b;padding-bottom:14px;margin-bottom:20px;">
      <div>
        <div style="font-size:10px;font-weight:800;letter-spacing:0.1em;text-transform:uppercase;color:#4f46e5;">Zephyr Official Evidence Record</div>
        <h1 style="margin:4px 0 0;font-size:22px;font-weight:900;color:#0f172a;">{_esc(title)}</h1>
        <div style="margin-top:4px;font-size:12px;color:#475569;">{_esc(subtitle)}</div>
      </div>
      <button type="button" onclick="window.print()" style="padding:8px 14px;border-radius:8px;border:1px solid #cbd5e1;background:#fff;color:#0f172a;font-weight:700;font-size:12px;cursor:pointer;">Print / Save PDF</button>
    </div>
    {''.join(sec_html)}
    {media_html}
    <div style="border:1px solid #e2e8f0;border-radius:12px;overflow:hidden;background:#fff;">
      <div style="background:#f8fafc;padding:9px 14px;font-size:11px;font-weight:800;letter-spacing:0.06em;text-transform:uppercase;color:#334155;border-bottom:1px solid #e2e8f0;">Immutable Audit Timeline</div>
      <table style="width:100%;border-collapse:collapse;">{ev_rows}</table>
    </div>
    {extra_footer_html}
  </div>
</body></html>"""


def create_trust_safety_router(
    *,
    get_db: Callable,
    resolve_user: Callable,
    ident_keys_fn: Callable,
    send_email_fn: Callable,
    templates: Jinja2Templates,
    public_base_url_fn: Callable[[Request], str],
) -> APIRouter:
    router = APIRouter(tags=["trust-safety"])

    # ---------- Seller Verification (Account Settings) ----------
    @router.get("/api/store/verification/status")
    def get_seller_verification_status(request: Request, user_id: Optional[str] = None):
        user_dict = resolve_user(request, user_id)
        ident_keys = ident_keys_fn(user_dict, user_id or "")
        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute(
                """
                SELECT handle, display_name, registered_mobile,
                       COALESCE(seller_kyc_status, 'unverified') AS seller_kyc_status,
                       COALESCE(seller_phone_verified, FALSE) AS seller_phone_verified,
                       COALESCE(seller_id_type, '') AS seller_id_type,
                       COALESCE(seller_id_last4, '') AS seller_id_last4,
                       COALESCE(seller_business_name, '') AS seller_business_name,
                       COALESCE(store_frozen, FALSE) AS store_frozen,
                       COALESCE(store_frozen_reason, '') AS store_frozen_reason,
                       COALESCE(verified_deliveries_count, 0) AS verified_deliveries_count
                FROM creator_stores
                WHERE LOWER(user_id::text) = ANY(%s)
                LIMIT 1
                """,
                (ident_keys,),
            )
            row = cur.fetchone()
            st = dict(row) if isinstance(row, dict) else {}
            return {
                "ok": True,
                "require_approved_kyc_for_physical": REQUIRE_APPROVED_KYC_FOR_PHYSICAL,
                **st,
            }
        finally:
            conn.close()

    @router.post("/api/store/verification/send-phone-otp")
    def send_seller_phone_otp(request: Request, payload: dict):
        user_dict = resolve_user(request, payload.get("user_id"))
        uid = str(user_dict["user_id"])
        phone = str(payload.get("phone") or "").strip()
        p_norm = normalize_phone(phone)
        if len(p_norm) < 7:
            raise HTTPException(status_code=400, detail="Enter a valid mobile number with country code.")
        conn = get_db()
        try:
            cur = conn.cursor()
            if is_identity_banned(cur, phone=phone):
                raise HTTPException(status_code=403, detail="This phone number is restricted from creating or verifying stores.")
        finally:
            conn.close()
        raw_otp, otp_hash = generate_delivery_otp()
        with _PHONE_OTP_LOCK:
            _PHONE_OTP_CACHE[uid] = {"hash": otp_hash, "phone": phone, "expires_at": time.time() + 600, "attempts": 0}
        em = str(user_dict.get("email") or "").strip().lower()
        if em and "@" in em:
            try:
                send_email_fn(
                    em,
                    "Your Seller Verification Code",
                    f"<p>Your 6-digit seller phone verification code for <strong>{_esc(phone)}</strong> is:</p><div style='font-size:28px;font-weight:900;letter-spacing:0.2em;font-family:monospace;padding:14px;background:#eef2ff;border-radius:12px;text-align:center;'>{raw_otp}</div><p>Expires in 10 minutes.</p>",
                    "Zephyr Trust & Safety",
                )
            except Exception:
                pass
        return {"ok": True, "message": "Verification code sent to your registered account email."}

    @router.post("/api/store/verification/verify-phone-otp")
    def verify_seller_phone_otp(request: Request, payload: dict):
        user_dict = resolve_user(request, payload.get("user_id"))
        uid = str(user_dict["user_id"])
        ident_keys = ident_keys_fn(user_dict, payload.get("user_id") or "")
        otp = str(payload.get("otp") or "").strip()
        with _PHONE_OTP_LOCK:
            rec = _PHONE_OTP_CACHE.get(uid)
            if not rec or time.time() > rec["expires_at"]:
                raise HTTPException(status_code=400, detail="Verification code expired. Please request a new code.")
            if rec["attempts"] >= MAX_OTP_ATTEMPTS:
                raise HTTPException(status_code=429, detail="Too many incorrect attempts. Please request a new code.")
            if not verify_delivery_otp(otp, rec["hash"]):
                rec["attempts"] += 1
                raise HTTPException(status_code=400, detail="Incorrect verification code.")
            phone_val = rec["phone"]
            del _PHONE_OTP_CACHE[uid]
        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute(
                """
                UPDATE creator_stores
                SET seller_phone_verified = TRUE,
                    registered_mobile = COALESCE(NULLIF(registered_mobile, ''), %s)
                WHERE LOWER(user_id::text) = ANY(%s)
                """,
                (phone_val, ident_keys),
            )
            conn.commit()
            return {"ok": True, "seller_phone_verified": True}
        finally:
            conn.close()

    @router.post("/api/store/verification/submit-kyc")
    def submit_seller_kyc(request: Request, payload: dict):
        user_dict = resolve_user(request, payload.get("user_id"))
        ident_keys = ident_keys_fn(user_dict, payload.get("user_id") or "")
        biz_name = str(payload.get("business_name") or "").strip()[:160]
        id_type = str(payload.get("id_type") or "").strip().lower()[:40]
        raw_id_num = re.sub(r"\s+", "", str(payload.get("id_number") or "")).upper()
        if id_type not in ("pan", "govt_id", "gst", "paypal_business"):
            raise HTTPException(status_code=400, detail="Select a valid ID type: pan, govt_id, gst, or paypal_business.")
        if not biz_name:
            raise HTTPException(status_code=400, detail="Legal / business name is required.")
        if len(raw_id_num) < 4:
            raise HTTPException(status_code=400, detail="Enter a valid verification identifier.")
        id_hash = sha256_hex(f"{id_type}:{raw_id_num}")
        id_last4 = raw_id_num[-4:]
        conn = get_db()
        try:
            cur = conn.cursor()
            banned_hit = is_identity_banned(cur, email=str(user_dict.get("email") or ""), id_hash=id_hash)
            if banned_hit:
                raise HTTPException(status_code=403, detail="This identity is restricted from operating a storefront.")
            cur.execute(
                """
                UPDATE creator_stores
                SET seller_business_name = %s,
                    seller_id_type = %s,
                    seller_id_last4 = %s,
                    seller_id_hash = %s,
                    seller_kyc_status = 'pending'
                WHERE LOWER(user_id::text) = ANY(%s)
                """,
                (biz_name, id_type, id_last4, id_hash, ident_keys),
            )
            conn.commit()
            return {
                "ok": True,
                "seller_kyc_status": "pending",
                "seller_id_type": id_type,
                "seller_id_last4": id_last4,
                "seller_business_name": biz_name,
            }
        finally:
            conn.close()

    # ---------- Delivery Handover OTP & Dispatch Proof (Protects Merchants) ----------
    @router.post("/api/store/orders/{order_id}/verify-delivery-otp")
    def verify_order_delivery_otp(order_id: int, request: Request, payload: dict):
        user_dict = resolve_user(request, payload.get("user_id"))
        ident_keys = ident_keys_fn(user_dict, payload.get("user_id") or "")
        raw_otp = str(payload.get("otp") or "").strip()
        ip_addr = _client_ip(request)
        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute(
                """
                SELECT id, delivery_otp_hash, delivery_otp_verified_at, COALESCE(delivery_otp_attempts, 0) AS delivery_otp_attempts
                FROM store_leads_orders
                WHERE id = %s
                  AND (LOWER(creator_user_id::text) = ANY(%s)
                       OR LOWER(COALESCE(seller_id, '')) = ANY(%s)
                       OR LOWER(COALESCE(seller_email, '')) = ANY(%s))
                LIMIT 1
                """,
                (order_id, ident_keys, ident_keys, ident_keys),
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Order not found.")
            ord_d = dict(row)
            if ord_d.get("delivery_otp_verified_at"):
                return {"ok": True, "verified": True, "delivery_otp_verified_at": str(ord_d["delivery_otp_verified_at"])[:19], "already_verified": True}
            attempts = int(ord_d.get("delivery_otp_attempts") or 0)
            if attempts >= MAX_OTP_ATTEMPTS:
                raise HTTPException(status_code=429, detail="Maximum Delivery OTP verification attempts reached (5/5).")
            expected_hash = str(ord_d.get("delivery_otp_hash") or "").strip()
            if not expected_hash:
                raise HTTPException(status_code=400, detail="No Delivery Handover OTP is registered for this order.")
            if not verify_delivery_otp(raw_otp, expected_hash):
                cur.execute(
                    "UPDATE store_leads_orders SET delivery_otp_attempts = COALESCE(delivery_otp_attempts, 0) + 1 WHERE id = %s",
                    (order_id,),
                )
                log_dispute_event(cur, order_id, "merchant", "otp_attempt_failed", f"Invalid Delivery OTP attempt ({attempts + 1}/{MAX_OTP_ATTEMPTS}).", ip_address=ip_addr)
                conn.commit()
                raise HTTPException(status_code=400, detail=f"Incorrect 6-digit Delivery Code ({attempts + 1}/{MAX_OTP_ATTEMPTS} attempts used).")
            now_dt = datetime.utcnow()
            cur.execute(
                "UPDATE store_leads_orders SET delivery_otp_verified_at = %s WHERE id = %s",
                (now_dt, order_id),
            )
            log_dispute_event(cur, order_id, "merchant", "otp_verified", "6-digit Delivery Handover OTP matched and verified.", ip_address=ip_addr)
            conn.commit()
            return {"ok": True, "verified": True, "delivery_otp_verified_at": str(now_dt)[:19]}
        finally:
            conn.close()

    @router.post("/api/store/orders/{order_id}/dispatch-proof")
    def save_order_dispatch_proof(order_id: int, request: Request, payload: dict):
        user_dict = resolve_user(request, payload.get("user_id"))
        ident_keys = ident_keys_fn(user_dict, payload.get("user_id") or "")
        courier_name = str(payload.get("courier_name") or "").strip()[:120]
        tracking_number = str(payload.get("tracking_number") or "").strip()[:120]
        tracking_url = str(payload.get("tracking_url") or "").strip()[:400]
        if tracking_url and not (tracking_url.lower().startswith("https://") or tracking_url.lower().startswith("http://")):
            tracking_url = ""
        raw_media = payload.get("media") if isinstance(payload.get("media"), list) else []
        now_iso = datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")
        clean_media = []
        for m in raw_media[:5]:
            if not isinstance(m, dict):
                continue
            u = str(m.get("url") or "").strip()
            if not u:
                continue
            clean_media.append({
                "url": u[:500],
                "key": str(m.get("key") or "")[:240],
                "sha256": str(m.get("sha256") or "")[:64] or sha256_hex(u),
                "uploaded_at": str(m.get("uploaded_at") or now_iso)[:40],
                "mime": str(m.get("mime") or "image/jpeg")[:60],
                "filename": str(m.get("filename") or "dispatch_proof")[:120],
            })
        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute(
                """
                UPDATE store_leads_orders
                SET courier_name = %s,
                    tracking_number = %s,
                    tracking_url = %s,
                    merchant_dispatch_media_json = %s
                WHERE id = %s
                  AND (LOWER(creator_user_id::text) = ANY(%s)
                       OR LOWER(COALESCE(seller_id, '')) = ANY(%s)
                       OR LOWER(COALESCE(seller_email, '')) = ANY(%s))
                RETURNING id
                """,
                (courier_name, tracking_number, tracking_url, json.dumps(clean_media), order_id, ident_keys, ident_keys, ident_keys),
            )
            if not cur.fetchone():
                raise HTTPException(status_code=404, detail="Order not found.")
            log_dispute_event(
                cur,
                order_id,
                "merchant",
                "dispatch_proof_saved",
                f"Courier: {courier_name or 'N/A'}, Tracking: {tracking_number or 'N/A'}, Media: {len(clean_media)} file(s).",
                {"courier_name": courier_name, "tracking_number": tracking_number, "media_count": len(clean_media)},
                ip_address=_client_ip(request),
            )
            conn.commit()
            return {"ok": True, "order_id": order_id, "media_count": len(clean_media)}
        finally:
            conn.close()

    # ---------- Merchant Dispute Response / Contest Claim ----------
    @router.post("/api/store/orders/{order_id}/dispute-respond")
    def merchant_dispute_respond(order_id: int, request: Request, payload: dict):
        contest_tok = str(payload.get("contest_token") or "").strip()
        action = str(payload.get("action") or "").strip().lower()
        notes = str(payload.get("notes") or "").strip()[:3000]
        if action not in ("resolve", "contest"):
            raise HTTPException(status_code=400, detail="Action must be 'resolve' or 'contest'.")
        if not notes:
            raise HTTPException(status_code=400, detail="Please enter factual response notes.")
        raw_media = payload.get("media") if isinstance(payload.get("media"), list) else []
        now_dt = datetime.utcnow()
        now_iso = now_dt.strftime("%Y-%m-%d %H:%M UTC")
        clean_media = []
        for m in raw_media[:6]:
            if not isinstance(m, dict) or not m.get("url"):
                continue
            u = str(m["url"]).strip()
            clean_media.append({
                "url": u[:500],
                "key": str(m.get("key") or "")[:240],
                "sha256": str(m.get("sha256") or "")[:64] or sha256_hex(u),
                "uploaded_at": str(m.get("uploaded_at") or now_iso)[:40],
                "mime": str(m.get("mime") or "image/jpeg")[:60],
                "filename": str(m.get("filename") or "counter_evidence")[:120],
            })
        ip_addr = _client_ip(request)
        conn = get_db()
        try:
            cur = conn.cursor()
            if contest_tok:
                cur.execute(
                    """
                    SELECT o.*, cs.registered_mobile, cs.display_name AS live_store_name
                    FROM store_leads_orders o
                    LEFT JOIN creator_stores cs ON LOWER(cs.user_id::text) = LOWER(COALESCE(o.seller_id, o.creator_user_id)::text)
                    WHERE o.id = %s AND o.merchant_contest_token = %s
                    LIMIT 1
                    """,
                    (order_id, contest_tok),
                )
            else:
                user_dict = resolve_user(request, payload.get("user_id"))
                ident_keys = ident_keys_fn(user_dict, payload.get("user_id") or "")
                cur.execute(
                    """
                    SELECT o.*, cs.registered_mobile, cs.display_name AS live_store_name
                    FROM store_leads_orders o
                    LEFT JOIN creator_stores cs ON LOWER(cs.user_id::text) = LOWER(COALESCE(o.seller_id, o.creator_user_id)::text)
                    WHERE o.id = %s
                      AND (LOWER(o.creator_user_id::text) = ANY(%s)
                           OR LOWER(COALESCE(o.seller_id, '')) = ANY(%s)
                           OR LOWER(COALESCE(o.seller_email, '')) = ANY(%s))
                    LIMIT 1
                    """,
                    (order_id, ident_keys, ident_keys, ident_keys),
                )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Order not found or unauthorized.")
            ord_d = dict(row)
            new_state = "under_admin_review" if action == "contest" else "merchant_responded"
            cur.execute(
                """
                UPDATE store_leads_orders
                SET dispute_state = %s,
                    merchant_responded_at = %s,
                    merchant_counter_notes = %s,
                    merchant_counter_media_json = %s
                WHERE id = %s
                """,
                (new_state, now_dt, notes, json.dumps(clean_media), order_id),
            )
            log_dispute_event(
                cur,
                order_id,
                "merchant",
                f"merchant_{action}",
                f"Merchant chose '{action}' ({len(clean_media)} evidence file(s)): {notes[:200]}",
                {"action": action, "media_count": len(clean_media)},
                ip_address=ip_addr,
            )
            conn.commit()
            if ord_d.get("buyer_email"):
                base = public_base_url_fn(request).rstrip("/")
                footer = render_buyer_store_owner_support_footer(
                    ord_d.get("store_name") or ord_d.get("live_store_name") or "Zephyr Creator Store",
                    ord_d.get("registered_mobile") or "",
                    ord_d.get("seller_email") or "",
                )
                tok = str(ord_d.get("delivery_confirm_token") or "")
                res_btn = (
                    f"<p style='text-align:center;margin:16px 0;'><a href='{_esc(base)}/api/order/delivery-verify/{_esc(tok)}/confirm-resolved' style='display:inline-block;padding:10px 20px;background:#059669;color:#fff;text-decoration:none;border-radius:10px;font-weight:700;'>Mark Dispute Resolved &rarr;</a></p>"
                    if (action == "resolve" and tok) else ""
                )
                subj = f"Seller Responded to Your Claim — Order #{order_id}"
                body = (
                    f"<div style='font-family:sans-serif;max-width:560px;margin:0 auto;padding:24px;background:#fff;border:1px solid #e2e8f0;border-radius:16px;'>"
                    f"<h2 style='margin:0 0 8px;color:#0f172a;'>{'Dispute Submitted for Review' if action == 'contest' else 'Seller Proposed a Resolution'}</h2>"
                    f"<p style='font-size:13.5px;color:#334155;'>Order <strong>#{_esc(order_id)}</strong>: {_esc(notes)}</p>{res_btn}{footer}</div>"
                )
                try:
                    send_email_fn(str(ord_d["buyer_email"]).lower(), subj, body, "Zephyr Trust & Safety")
                except Exception:
                    pass
            return {"ok": True, "order_id": order_id, "dispute_state": new_state, "media_count": len(clean_media)}
        finally:
            conn.close()

    @router.get("/order/dispute-respond/{contest_token}", response_class=HTMLResponse)
    def merchant_dispute_respond_page(contest_token: str, request: Request):
        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute(
                "SELECT id, item_title, buyer_email, delivery_issue_type, delivery_issue_notes, dispute_state, merchant_response_deadline, delivery_otp_verified_at FROM store_leads_orders WHERE merchant_contest_token = %s LIMIT 1",
                (contest_token,),
            )
            row = cur.fetchone()
            if not row:
                return templates.TemplateResponse(request=request, name="dispute_respond.html", context={"not_found": True}, status_code=404)
            return templates.TemplateResponse(
                request=request,
                name="dispute_respond.html",
                context={"not_found": False, "contest_token": contest_token, "order": dict(row)},
            )
        finally:
            conn.close()

    # ---------- Buyer Confirm Resolved ----------
    @router.get("/api/order/delivery-verify/{token}/confirm-resolved")
    def buyer_confirm_dispute_resolved(token: str, request: Request):
        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute(
                "SELECT id, dispute_state FROM store_leads_orders WHERE delivery_confirm_token = %s LIMIT 1",
                (token,),
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Invalid verification link.")
            oid = row["id"] if isinstance(row, dict) else row[0]
            cur.execute("UPDATE store_leads_orders SET dispute_state = 'closed_resolved' WHERE id = %s", (oid,))
            log_dispute_event(cur, oid, "buyer", "closed_resolved", "Buyer confirmed dispute resolved.", ip_address=_client_ip(request))
            conn.commit()
            return {"ok": True, "order_id": oid, "dispute_state": "closed_resolved"}
        finally:
            conn.close()

    # ---------- Dual Evidence Packs (Buyer + Merchant) ----------
    @router.get("/api/order/delivery-verify/{token}/evidence-pack")
    def buyer_evidence_pack(token: str, format: str = "html"):
        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute(
                "SELECT * FROM store_leads_orders WHERE delivery_confirm_token = %s LIMIT 1",
                (token,),
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Invalid verification token.")
            ord_d = dict(row)
            cur.execute("SELECT actor_role, event_type, summary, created_at FROM dispute_events WHERE order_id = %s ORDER BY created_at ASC", (ord_d["id"],))
            events = [dict(r) for r in (cur.fetchall() or [])]
            buyer_media = _parse_json_list(ord_d.get("delivery_issue_media_json"))
            data = {
                "order_id": ord_d["id"],
                "tx_ref": ord_d.get("tx_ref") or "",
                "gateway": ord_d.get("gateway") or "",
                "amount": float(ord_d.get("amount") or 0.0),
                "currency": ord_d.get("currency") or "USD",
                "product_title": ord_d.get("item_title") or "",
                "dispute_state": ord_d.get("dispute_state") or "none",
                "merchant_response_deadline": str(ord_d.get("merchant_response_deadline") or "")[:19],
                "merchant_responded_at": str(ord_d.get("merchant_responded_at") or "")[:19],
                "media": buyer_media,
                "events": [{**e, "created_at": str(e.get("created_at") or "")[:19]} for e in events],
                "dispute_portals": {
                    "paypal": "https://www.paypal.com/disputes/",
                    "cashfree_npci": "https://www.npci.org.in/what-we-do/upi/dispute-redressal-mechanism",
                },
            }
            if format.lower() == "json":
                return JSONResponse(content=data)
            footer = (
                "<div style='margin-top:18px;padding:14px;background:#eef2ff;border:1px solid #c7d2fe;border-radius:12px;font-size:12px;color:#1e1b4b;'>"
                "<strong>External Payment Dispute Portals:</strong> "
                "<a href='https://www.paypal.com/disputes/' target='_blank' rel='noopener noreferrer' style='color:#4f46e5;font-weight:700;text-decoration:underline;'>PayPal Resolution Center</a> &bull; "
                "<a href='https://www.npci.org.in/what-we-do/upi/dispute-redressal-mechanism' target='_blank' rel='noopener noreferrer' style='color:#4f46e5;font-weight:700;text-decoration:underline;'>Cashfree / NPCI UPI Dispute Portal</a>"
                "</div>"
            )
            html_doc = _render_evidence_pack_html(
                f"Buyer Dispute Evidence Pack — Order #{ord_d['id']}",
                f"Payment Ref: {data['tx_ref']} • Status: {data['dispute_state']}",
                [
                    ("Order & Payment Snapshot", [
                        ("Order ID", f"#{ord_d['id']}"),
                        ("Product", data["product_title"]),
                        ("Payment Gateway", data["gateway"].upper()),
                        ("Payment Reference", data["tx_ref"]),
                        ("Amount Paid", f"{data['amount']:.2f} {data['currency']}"),
                    ]),
                    ("Dispute Status & 48h Seller Window", [
                        ("Current State", data["dispute_state"]),
                        ("Merchant 48h Deadline", data["merchant_response_deadline"] or "N/A"),
                        ("Merchant Responded At", data["merchant_responded_at"] or "No response yet"),
                        ("Issue Type", str(ord_d.get("delivery_issue_type") or "N/A")),
                        ("Buyer Remarks", str(ord_d.get("delivery_issue_notes") or "N/A")),
                    ]),
                ],
                events,
                buyer_media,
                footer,
            )
            return HTMLResponse(content=html_doc)
        finally:
            conn.close()

    @router.get("/api/store/orders/{order_id}/defense-pack")
    def merchant_defense_pack(order_id: int, request: Request, format: str = "html", user_id: Optional[str] = None):
        is_admin = _is_admin_request(request, resolve_user)
        conn = get_db()
        try:
            cur = conn.cursor()
            if is_admin:
                cur.execute("SELECT * FROM store_leads_orders WHERE id = %s LIMIT 1", (order_id,))
            else:
                user_dict = resolve_user(request, user_id)
                ident_keys = ident_keys_fn(user_dict, user_id or "")
                cur.execute(
                    """
                    SELECT * FROM store_leads_orders
                    WHERE id = %s
                      AND (LOWER(creator_user_id::text) = ANY(%s)
                           OR LOWER(COALESCE(seller_id, '')) = ANY(%s)
                           OR LOWER(COALESCE(seller_email, '')) = ANY(%s))
                    LIMIT 1
                    """,
                    (order_id, ident_keys, ident_keys, ident_keys),
                )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Order not found or unauthorized.")
            ord_d = dict(row)
            cur.execute("SELECT actor_role, event_type, summary, created_at FROM dispute_events WHERE order_id = %s ORDER BY created_at ASC", (order_id,))
            events = [dict(r) for r in (cur.fetchall() or [])]
            cur.execute(
                "SELECT disputes_rejected_fraud, otp_contradictions, is_flagged_high_risk FROM buyer_risk_profiles WHERE buyer_email_norm = LOWER(%s) LIMIT 1",
                (str(ord_d.get("buyer_email") or ""),),
            )
            br = cur.fetchone()
            risk = dict(br) if isinstance(br, dict) else {"disputes_rejected_fraud": 0, "otp_contradictions": 0, "is_flagged_high_risk": False}
            dispatch_media = _parse_json_list(ord_d.get("merchant_dispatch_media_json"))
            counter_media = _parse_json_list(ord_d.get("merchant_counter_media_json"))
            all_media = dispatch_media + counter_media
            data = {
                "order_id": order_id,
                "tx_ref": ord_d.get("tx_ref") or "",
                "buyer_email": ord_d.get("buyer_email") or "",
                "buyer_phone": ord_d.get("buyer_phone") or "",
                "buyer_ip_at_checkout": ord_d.get("buyer_ip_at_checkout") or "",
                "buyer_user_agent": ord_d.get("buyer_user_agent") or "",
                "delivery_otp_verified_at": str(ord_d.get("delivery_otp_verified_at") or "")[:19],
                "buyer_confirmed_ok_at": str(ord_d.get("buyer_confirmed_ok_at") or "")[:19],
                "courier_name": ord_d.get("courier_name") or "",
                "tracking_number": ord_d.get("tracking_number") or "",
                "tracking_url": ord_d.get("tracking_url") or "",
                "merchant_counter_notes": ord_d.get("merchant_counter_notes") or "",
                "media": all_media,
                "buyer_risk_summary": {
                    "prior_rejected_claims": int(risk.get("disputes_rejected_fraud") or 0),
                    "otp_contradictions": int(risk.get("otp_contradictions") or 0),
                    "flagged_high_risk": bool(risk.get("is_flagged_high_risk", False)),
                },
                "events": [{**e, "created_at": str(e.get("created_at") or "")[:19]} for e in events],
            }
            if format.lower() == "json":
                return JSONResponse(content=data)
            html_doc = _render_evidence_pack_html(
                f"Merchant Chargeback Defense Pack — Order #{order_id}",
                f"Payment Ref: {data['tx_ref']} • Generated {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}",
                [
                    ("Order & Buyer Verification", [
                        ("Order ID", f"#{order_id}"),
                        ("Payment Reference", data["tx_ref"]),
                        ("Buyer Email", data["buyer_email"]),
                        ("Buyer Phone", data["buyer_phone"] or "Not provided"),
                        ("Checkout IP", data["buyer_ip_at_checkout"] or "Not logged"),
                        ("Checkout User-Agent", data["buyer_user_agent"] or "Not logged"),
                    ]),
                    ("Delivery Proof & Anti-Fraud Signals", [
                        ("Delivery Handover OTP Verified", data["delivery_otp_verified_at"] or "Not verified"),
                        ("Prior Buyer 'Delivered OK' Click", data["buyer_confirmed_ok_at"] or "None"),
                        ("Courier Name", data["courier_name"] or "N/A"),
                        ("Tracking Number", data["tracking_number"] or "N/A"),
                        ("Tracking URL", data["tracking_url"] or "N/A"),
                        ("Merchant Rebuttal Notes", data["merchant_counter_notes"] or "N/A"),
                        ("Platform Buyer Risk Counts", f"Prior rejected claims: {data['buyer_risk_summary']['prior_rejected_claims']} | OTP contradictions: {data['buyer_risk_summary']['otp_contradictions']} | High-risk flag: {data['buyer_risk_summary']['flagged_high_risk']}"),
                    ]),
                ],
                events,
                all_media,
            )
            return HTMLResponse(content=html_doc)
        finally:
            conn.close()

    # ---------- Public "Report Store" Endpoint ----------
    @router.post("/api/store/@{handle}/report")
    def submit_store_report(handle: str, request: Request, payload: dict):
        ip_addr = _client_ip(request)
        if not _allow_report_ip(ip_addr):
            raise HTTPException(status_code=429, detail="Too many reports submitted. Please try again later.")
        clean_handle = str(handle or "").strip().lstrip("@").lower()
        reason = str(payload.get("reason") or "").strip()[:80]
        details = str(payload.get("details") or "").strip()[:2000]
        reporter_email = str(payload.get("reporter_email") or "").strip().lower()[:255]
        order_ref = str(payload.get("order_ref") or "").strip()[:120]
        if not reason or not details:
            raise HTTPException(status_code=400, detail="Please select a reason and describe the issue.")
        evidence = payload.get("evidence") if isinstance(payload.get("evidence"), list) else []
        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute(
                """
                INSERT INTO store_reports (store_handle, reporter_email, order_ref, reason, details, evidence_json, reporter_ip)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                RETURNING id
                """,
                (clean_handle, reporter_email, order_ref, reason, details, json.dumps(evidence[:5]), ip_addr),
            )
            rid = cur.fetchone()
            rep_id = rid["id"] if isinstance(rid, dict) else (rid[0] if rid else None)
            conn.commit()
            admin_em = os.getenv("ADMIN_EMAIL", "priyamrana069@gmail.com").strip()
            try:
                send_email_fn(
                    admin_em,
                    f"[Store Report #{rep_id}] @{clean_handle} — {reason}",
                    f"<p><strong>Store:</strong> @{_esc(clean_handle)}<br><strong>Reason:</strong> {_esc(reason)}<br><strong>Order Ref:</strong> {_esc(order_ref or 'N/A')}<br><strong>Details:</strong> {_esc(details)}</p>",
                    "Zephyr Trust & Safety",
                )
            except Exception:
                pass
            return {"ok": True, "report_id": rep_id, "message": "Report received. Our Trust & Safety team will review it."}
        finally:
            conn.close()

    # ---------- Admin Trust & Safety Dashboard & APIs ----------
    @router.get("/admin/safety", response_class=HTMLResponse)
    def admin_safety_page(request: Request):
        if not _is_admin_request(request, resolve_user):
            raise HTTPException(status_code=403, detail="Admin access required.")
        return templates.TemplateResponse(request=request, name="admin_safety.html", context={})

    @router.get("/api/admin/safety/overview")
    def admin_safety_overview(request: Request):
        if not _is_admin_request(request, resolve_user):
            raise HTTPException(status_code=403, detail="Admin access required.")
        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute(
                """
                SELECT id, store_handle, seller_id, creator_user_id, buyer_email, item_title,
                       amount, currency, dispute_state, delivery_issue_type, delivery_issue_notes,
                       delivery_issue_media_json, merchant_counter_notes, merchant_counter_media_json,
                       merchant_dispatch_media_json, delivery_otp_verified_at, buyer_confirmed_ok_at,
                       merchant_response_deadline, dispute_opened_at
                FROM store_leads_orders
                WHERE COALESCE(dispute_state, 'none') <> 'none'
                ORDER BY dispute_opened_at DESC NULLS LAST, id DESC
                LIMIT 100
                """
            )
            disputes = [dict(r) for r in (cur.fetchall() or [])]
            for d in disputes:
                for k in ("delivery_otp_verified_at", "buyer_confirmed_ok_at", "merchant_response_deadline", "dispute_opened_at"):
                    d[k] = str(d[k])[:19] if d.get(k) else ""
            cur.execute(
                """
                SELECT user_id, handle, display_name, seller_business_name, seller_id_type, seller_id_last4,
                       seller_kyc_status, seller_phone_verified, store_frozen, verified_deliveries_count
                FROM creator_stores
                WHERE seller_kyc_status = 'pending' OR COALESCE(store_frozen, FALSE) = TRUE
                ORDER BY updated_at DESC NULLS LAST
                LIMIT 100
                """
            )
            kycs = [dict(r) for r in (cur.fetchall() or [])]
            cur.execute("SELECT * FROM store_reports ORDER BY created_at DESC LIMIT 100")
            reports = [dict(r) for r in (cur.fetchall() or [])]
            for rep in reports:
                rep["created_at"] = str(rep.get("created_at") or "")[:19]
            return {"ok": True, "disputes": disputes, "kycs": kycs, "reports": reports}
        finally:
            conn.close()

    @router.post("/api/admin/safety/disputes/{order_id}/rule")
    def admin_rule_dispute(order_id: int, request: Request, payload: dict):
        if not _is_admin_request(request, resolve_user):
            raise HTTPException(status_code=403, detail="Admin access required.")
        decision = str(payload.get("decision") or "").strip().lower()
        notes = str(payload.get("notes") or "").strip()[:2000]
        if decision not in ("resolved_buyer", "rejected_buyer_fraud", "closed_resolved"):
            raise HTTPException(status_code=400, detail="Invalid ruling decision.")
        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute("SELECT * FROM store_leads_orders WHERE id = %s LIMIT 1", (order_id,))
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Order not found.")
            ord_d = dict(row)
            cur.execute(
                "UPDATE store_leads_orders SET dispute_state = %s, dispute_resolution_notes = %s WHERE id = %s",
                (decision, notes, order_id),
            )
            log_dispute_event(cur, order_id, "admin", f"admin_ruling_{decision}", notes or f"Admin ruled {decision}.", ip_address=_client_ip(request))
            buyer_risk_out = {}
            freeze_out = {}
            creator_uid = str(ord_d.get("seller_id") or ord_d.get("creator_user_id") or "")
            if decision == "rejected_buyer_fraud":
                is_otp_contra = bool(ord_d.get("delivery_otp_verified_at")) and str(ord_d.get("delivery_issue_type") or "") == "not_delivered"
                buyer_risk_out = upsert_buyer_risk_event(
                    cur,
                    str(ord_d.get("buyer_email") or ""),
                    phone=str(ord_d.get("buyer_phone") or ""),
                    inc_rejected_fraud=1,
                    inc_otp_contradictions=1 if is_otp_contra else 0,
                )
            elif decision == "resolved_buyer" and creator_uid:
                freeze_out = evaluate_and_maybe_freeze_store(cur, conn, creator_uid, send_email_fn=send_email_fn)
            conn.commit()
            return {"ok": True, "order_id": order_id, "dispute_state": decision, "buyer_risk": buyer_risk_out, "store_freeze": freeze_out}
        finally:
            conn.close()

    @router.post("/api/admin/safety/kyc/{user_id}")
    def admin_kyc_decision(user_id: str, request: Request, payload: dict):
        if not _is_admin_request(request, resolve_user):
            raise HTTPException(status_code=403, detail="Admin access required.")
        decision = str(payload.get("decision") or "").strip().lower()
        if decision not in ("verified", "rejected"):
            raise HTTPException(status_code=400, detail="Decision must be 'verified' or 'rejected'.")
        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute("UPDATE creator_stores SET seller_kyc_status = %s WHERE LOWER(user_id::text) = LOWER(%s)", (decision, user_id))
            conn.commit()
            return {"ok": True, "user_id": user_id, "seller_kyc_status": decision}
        finally:
            conn.close()

    @router.post("/api/admin/safety/stores/{handle}/freeze")
    def admin_toggle_store_freeze(handle: str, request: Request, payload: dict):
        if not _is_admin_request(request, resolve_user):
            raise HTTPException(status_code=403, detail="Admin access required.")
        frozen = bool(payload.get("frozen", True))
        reason = str(payload.get("reason") or "").strip()[:500]
        clean_h = handle.strip().lstrip("@").lower()
        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute(
                """
                UPDATE creator_stores
                SET store_frozen = %s,
                    store_frozen_reason = %s,
                    store_frozen_at = CASE WHEN %s THEN CURRENT_TIMESTAMP ELSE NULL END
                WHERE LOWER(handle) = %s
                """,
                (frozen, reason if frozen else "", frozen, clean_h),
            )
            conn.commit()
            return {"ok": True, "handle": clean_h, "store_frozen": frozen}
        finally:
            conn.close()

    @router.post("/api/admin/safety/merchants/ban")
    def admin_ban_merchant(request: Request, payload: dict):
        if not _is_admin_request(request, resolve_user):
            raise HTTPException(status_code=403, detail="Admin access required.")
        reason = str(payload.get("reason") or "Policy violation").strip()[:500]
        handle = str(payload.get("handle") or "").strip().lstrip("@").lower()
        entries = []
        for field, id_type in (("email", "email"), ("phone", "phone"), ("upi", "upi"), ("paypal", "paypal"), ("id_hash", "id_doc")):
            val = str(payload.get(field) or "").strip()
            if not val:
                continue
            h = val.lower() if (id_type == "id_doc" and len(val) == 64) else sha256_hex(normalize_phone(val) if id_type == "phone" else val)
            entries.append((id_type, h))
        conn = get_db()
        try:
            cur = conn.cursor()
            for id_type, h in entries:
                cur.execute(
                    """
                    INSERT INTO banned_identities (identity_type, identity_hash, reason, banned_by)
                    VALUES (%s, %s, %s, 'admin')
                    ON CONFLICT (identity_hash) DO NOTHING
                    """,
                    (id_type, h, reason),
                )
            if handle:
                cur.execute(
                    "UPDATE creator_stores SET store_frozen = TRUE, store_frozen_reason = %s, store_frozen_at = CURRENT_TIMESTAMP WHERE LOWER(handle) = %s",
                    (reason, handle),
                )
            conn.commit()
            return {"ok": True, "banned_count": len(entries), "handle_frozen": bool(handle)}
        finally:
            conn.close()

    @router.post("/api/admin/safety/buyers/restrict")
    def admin_restrict_buyer(request: Request, payload: dict):
        if not _is_admin_request(request, resolve_user):
            raise HTTPException(status_code=403, detail="Admin access required.")
        em = str(payload.get("buyer_email") or "").strip().lower()
        if not em or "@" not in em:
            raise HTTPException(status_code=400, detail="Valid buyer_email required.")
        is_rest = bool(payload.get("is_restricted", True))
        notes = str(payload.get("notes") or "").strip()[:1000]
        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute(
                """
                INSERT INTO buyer_risk_profiles (buyer_email_norm, is_restricted, is_flagged_high_risk, admin_notes, updated_at)
                VALUES (%s, %s, %s, %s, CURRENT_TIMESTAMP)
                ON CONFLICT (buyer_email_norm) DO UPDATE SET
                    is_restricted = EXCLUDED.is_restricted,
                    is_flagged_high_risk = CASE WHEN EXCLUDED.is_restricted THEN TRUE ELSE buyer_risk_profiles.is_flagged_high_risk END,
                    admin_notes = EXCLUDED.admin_notes,
                    updated_at = CURRENT_TIMESTAMP
                """,
                (em, is_rest, is_rest, notes),
            )
            conn.commit()
            return {"ok": True, "buyer_email": em, "is_restricted": is_rest}
        finally:
            conn.close()

    @router.post("/api/admin/safety/reports/{report_id}/status")
    def admin_update_report_status(report_id: int, request: Request, payload: dict):
        if not _is_admin_request(request, resolve_user):
            raise HTTPException(status_code=403, detail="Admin access required.")
        st = str(payload.get("status") or "").strip().lower()
        if st not in ("open", "reviewed", "dismissed", "action_taken"):
            raise HTTPException(status_code=400, detail="Invalid report status.")
        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute("UPDATE store_reports SET status = %s WHERE id = %s", (st, report_id))
            conn.commit()
            return {"ok": True, "report_id": report_id, "status": st}
        finally:
            conn.close()

    return router

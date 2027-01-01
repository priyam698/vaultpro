"""
Two-Way Trust & Safety, Dispute Resolution, and Anti-Fraud System for Zephyr.

Protects:
  1. Buyers from scammer/non-shipping merchants (Seller Verification gate, 48h SLA escalation,
     Report Store modal, Buyer Dispute Evidence Pack).
  2. Genuine merchants from fake buyer claims / friendly fraud (6-digit Delivery Handover OTP
     with SHA-256 hash, mandatory photo/video evidence for wrong/defective claims, dispatch proof
     hashes & timestamps, buyer contradiction & risk scoring, Merchant Chargeback Defense Pack).

Strict Governance & Privacy Rules:
  - Raw Delivery Handover OTP is NEVER stored in DB or exposed in merchant APIs.
  - Full government ID/PAN numbers are NEVER stored in plain text or logged — only SHA-256 hash + last 4 chars.
  - NO automatic store freezing exists anywhere. ONLY explicit manual actions by the verified founder
    account (priyamrana069@gmail.com) may freeze or unfreeze a storefront, and every action is logged
    to admin_audit_logs.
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
import urllib.parse
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from fastapi import APIRouter, BackgroundTasks, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from services.email_helpers import render_buyer_store_owner_support_footer

REQUIRE_APPROVED_KYC_FOR_PHYSICAL = os.getenv("REQUIRE_APPROVED_KYC_FOR_PHYSICAL", "false").strip().lower() in (
    "1",
    "true",
    "yes",
    "on",
)
FOUNDER_ADMIN_EMAIL = "priyamrana069@gmail.com"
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

_TRUST_SCHEMA_DDLS = [
    # Core supporting tables (created first so subsequent ALTERs/indexes never fail)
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
    "ALTER TABLE banned_identities ADD COLUMN IF NOT EXISTS identity_type VARCHAR(32) DEFAULT 'email';",
    "ALTER TABLE banned_identities ADD COLUMN IF NOT EXISTS identity_hash VARCHAR(64) DEFAULT '';",
    "ALTER TABLE banned_identities ADD COLUMN IF NOT EXISTS reason TEXT DEFAULT '';",
    "ALTER TABLE banned_identities ADD COLUMN IF NOT EXISTS banned_by VARCHAR(120) DEFAULT 'admin';",
    "ALTER TABLE banned_identities ADD COLUMN IF NOT EXISTS created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP;",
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
    "ALTER TABLE buyer_risk_profiles ADD COLUMN IF NOT EXISTS phone_hash VARCHAR(64) DEFAULT '';",
    "ALTER TABLE buyer_risk_profiles ADD COLUMN IF NOT EXISTS total_orders INTEGER NOT NULL DEFAULT 0;",
    "ALTER TABLE buyer_risk_profiles ADD COLUMN IF NOT EXISTS disputes_filed INTEGER NOT NULL DEFAULT 0;",
    "ALTER TABLE buyer_risk_profiles ADD COLUMN IF NOT EXISTS disputes_rejected_fraud INTEGER NOT NULL DEFAULT 0;",
    "ALTER TABLE buyer_risk_profiles ADD COLUMN IF NOT EXISTS otp_contradictions INTEGER NOT NULL DEFAULT 0;",
    "ALTER TABLE buyer_risk_profiles ADD COLUMN IF NOT EXISTS is_flagged_high_risk BOOLEAN NOT NULL DEFAULT FALSE;",
    "ALTER TABLE buyer_risk_profiles ADD COLUMN IF NOT EXISTS is_restricted BOOLEAN NOT NULL DEFAULT FALSE;",
    "ALTER TABLE buyer_risk_profiles ADD COLUMN IF NOT EXISTS admin_notes TEXT DEFAULT '';",
    "ALTER TABLE buyer_risk_profiles ADD COLUMN IF NOT EXISTS updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP;",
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
        admin_notes TEXT DEFAULT '',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    """,
    "ALTER TABLE store_reports ADD COLUMN IF NOT EXISTS reporter_email VARCHAR(255) DEFAULT '';",
    "ALTER TABLE store_reports ADD COLUMN IF NOT EXISTS order_ref VARCHAR(120) DEFAULT '';",
    "ALTER TABLE store_reports ADD COLUMN IF NOT EXISTS evidence_json TEXT DEFAULT '[]';",
    "ALTER TABLE store_reports ADD COLUMN IF NOT EXISTS status VARCHAR(32) NOT NULL DEFAULT 'open';",
    "ALTER TABLE store_reports ADD COLUMN IF NOT EXISTS reporter_ip VARCHAR(64) DEFAULT '';",
    "ALTER TABLE store_reports ADD COLUMN IF NOT EXISTS admin_notes TEXT DEFAULT '';",
    "ALTER TABLE store_reports ADD COLUMN IF NOT EXISTS created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP;",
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
    "ALTER TABLE dispute_events ADD COLUMN IF NOT EXISTS metadata_json TEXT DEFAULT '{}';",
    "ALTER TABLE dispute_events ADD COLUMN IF NOT EXISTS ip_address VARCHAR(64) DEFAULT '';",
    "ALTER TABLE dispute_events ADD COLUMN IF NOT EXISTS created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP;",
    """
    CREATE TABLE IF NOT EXISTS admin_audit_logs (
        id SERIAL PRIMARY KEY,
        admin_email VARCHAR(255) NOT NULL,
        action_type VARCHAR(64) NOT NULL,
        target_type VARCHAR(32) NOT NULL,
        target_id VARCHAR(160) NOT NULL,
        reason TEXT DEFAULT '',
        metadata_json TEXT DEFAULT '{}',
        ip_address VARCHAR(64) DEFAULT '',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    """,
    "ALTER TABLE admin_audit_logs ADD COLUMN IF NOT EXISTS reason TEXT DEFAULT '';",
    "ALTER TABLE admin_audit_logs ADD COLUMN IF NOT EXISTS metadata_json TEXT DEFAULT '{}';",
    "ALTER TABLE admin_audit_logs ADD COLUMN IF NOT EXISTS ip_address VARCHAR(64) DEFAULT '';",
    "ALTER TABLE admin_audit_logs ADD COLUMN IF NOT EXISTS created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP;",
    # Ensure creator_stores & store_leads_orders base tables exist even on isolated boot
    """
    CREATE TABLE IF NOT EXISTS creator_stores (
        user_id VARCHAR(120) PRIMARY KEY,
        handle VARCHAR(60) UNIQUE NOT NULL,
        display_name VARCHAR(120),
        headline VARCHAR(180),
        bio TEXT,
        banner_url TEXT,
        external_website_url TEXT,
        is_published BOOLEAN DEFAULT FALSE,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS store_leads_orders (
        id SERIAL PRIMARY KEY,
        creator_user_id VARCHAR(120) NOT NULL,
        file_id VARCHAR(64),
        buyer_email VARCHAR(255) NOT NULL,
        gateway VARCHAR(30) NOT NULL,
        amount NUMERIC(10, 2) DEFAULT 0.00,
        currency VARCHAR(10) DEFAULT 'USD',
        coupon_code VARCHAR(40),
        tx_ref VARCHAR(64) UNIQUE,
        unlock_token VARCHAR(80) UNIQUE,
        status VARCHAR(30) DEFAULT 'pending',
        coupon_counted BOOLEAN DEFAULT FALSE,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    """,
    # Merchant / Store safety & freeze columns on creator_stores
    "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS is_published BOOLEAN DEFAULT FALSE;",
    "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS registered_mobile TEXT;",
    "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS store_country_code VARCHAR(8);",
    "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS seller_kyc_status TEXT NOT NULL DEFAULT 'unverified';",
    "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS seller_phone_verified BOOLEAN NOT NULL DEFAULT FALSE;",
    "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS seller_id_type TEXT DEFAULT '';",
    "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS seller_id_last4 TEXT DEFAULT '';",
    "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS seller_id_hash TEXT DEFAULT '';",
    "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS seller_business_name TEXT DEFAULT '';",
    "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS store_frozen BOOLEAN NOT NULL DEFAULT FALSE;",
    "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS store_frozen_reason TEXT DEFAULT '';",
    "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS store_frozen_at TIMESTAMP;",
    "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS store_frozen_by TEXT DEFAULT '';",
    "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS verified_deliveries_count INTEGER NOT NULL DEFAULT 0;",
    "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP;",
    "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP;",
    # Merchant payout / tier columns on users queried by Founder Control
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS tier VARCHAR(30) DEFAULT 'free';",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS cashfree_active BOOLEAN DEFAULT FALSE;",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS paypal_active BOOLEAN DEFAULT FALSE;",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS cashfree_upi VARCHAR(255);",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS upi_id VARCHAR(100);",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS paypal_email VARCHAR(255);",
    # Product columns on drive_files queried by Founder Control
    "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS is_listed BOOLEAN DEFAULT FALSE;",
    "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS product_title VARCHAR(180);",
    "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS is_physical BOOLEAN DEFAULT FALSE;",
    "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS price_currency VARCHAR(10) DEFAULT 'USD';",
    "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS base_price NUMERIC(12, 2);",
    "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS price_usd NUMERIC(10, 2) DEFAULT 0.00;",
    "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS is_free_lead_magnet BOOLEAN DEFAULT TRUE;",
    # Order proof, Delivery Handover OTP & two-way dispute columns on store_leads_orders
    "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS seller_id VARCHAR(120);",
    "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS seller_email VARCHAR(255);",
    "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS store_handle VARCHAR(60);",
    "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS store_name VARCHAR(120);",
    "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS item_title VARCHAR(255);",
    "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS is_physical BOOLEAN DEFAULT FALSE;",
    "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS buyer_phone TEXT;",
    "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS delivery_status VARCHAR(32) DEFAULT 'pending';",
    "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS delivered_marked_at TIMESTAMP;",
    "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS buyer_confirmed_at TIMESTAMP;",
    "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS delivery_confirm_token VARCHAR(96);",
    "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS delivery_issue_type VARCHAR(64);",
    "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS delivery_issue_notes TEXT;",
    "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS delivery_issue_media_json TEXT;",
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
    # Indexes
    "CREATE INDEX IF NOT EXISTS idx_dispute_events_order ON dispute_events (order_id, created_at ASC);",
    "CREATE INDEX IF NOT EXISTS idx_store_reports_handle ON store_reports (LOWER(store_handle), created_at DESC);",
    "CREATE INDEX IF NOT EXISTS idx_orders_dispute_state ON store_leads_orders (dispute_state, merchant_response_deadline);",
    "CREATE INDEX IF NOT EXISTS idx_orders_contest_tok ON store_leads_orders (merchant_contest_token) WHERE merchant_contest_token IS NOT NULL AND merchant_contest_token <> '';",
    "CREATE INDEX IF NOT EXISTS idx_admin_audit_logs_created ON admin_audit_logs (created_at DESC);",
    "CREATE INDEX IF NOT EXISTS idx_admin_audit_logs_target ON admin_audit_logs (target_type, target_id);",
]

_ADMIN_SCHEMA_HEAL_LOCK = threading.Lock()


def ensure_admin_control_schema(get_db_fn: Callable, existing_conn=None, *, force: bool = False) -> bool:
    """
    Thread-safe, idempotent, statement-isolated DDL migration for Founder Control & Trust/Safety.
    Each DDL statement runs and commits in its own isolated step so one failure NEVER aborts
    or rolls back subsequent CREATE TABLE / ALTER TABLE statements.
    """
    global _TRUST_SCHEMA_VERIFIED
    if _TRUST_SCHEMA_VERIFIED and not force:
        return True
    with _TRUST_SCHEMA_LOCK:
        if _TRUST_SCHEMA_VERIFIED and not force:
            return True
        owns_conn = existing_conn is None
        conn = existing_conn
        applied = 0
        failed: List[str] = []
        try:
            if conn is None:
                conn = get_db_fn()
            # Clear any prior aborted transaction if caller passed an existing connection
            if not getattr(conn, "autocommit", False):
                try:
                    conn.rollback()
                except Exception:
                    pass
            cur = conn.cursor()
            for ddl in _TRUST_SCHEMA_DDLS:
                try:
                    cur.execute(ddl)
                    if not getattr(conn, "autocommit", False):
                        conn.commit()
                    applied += 1
                except Exception as stmt_err:
                    if not getattr(conn, "autocommit", False):
                        try:
                            conn.rollback()
                        except Exception:
                            pass
                    short_ddl = " ".join(ddl.split())[:140]
                    failed.append(f"{short_ddl}: {stmt_err}")
                    print(
                        f"[MIGRATION STATEMENT ERROR] {short_ddl} -> {stmt_err}\n{traceback.format_exc()}",
                        flush=True,
                    )
            try:
                cur.close()
            except Exception:
                pass
            if not failed:
                _TRUST_SCHEMA_VERIFIED = True
                print(f"[MIGRATION] ensure_admin_control_schema: OK (applied={applied}, failed=0)", flush=True)
                return True
            print(
                f"[MIGRATION] ensure_admin_control_schema: PARTIAL (applied={applied}, failed={len(failed)})",
                flush=True,
            )
            return False
        except Exception as err:
            print(f"[MIGRATION] ensure_admin_control_schema: ERROR -> {err}\n{traceback.format_exc()}", flush=True)
            return False
        finally:
            if owns_conn and conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass


def ensure_trust_safety_schema(get_db_fn: Callable, existing_conn=None, *, force: bool = False) -> bool:
    """Backward-compatible alias for ensure_admin_control_schema."""
    return ensure_admin_control_schema(get_db_fn, existing_conn=existing_conn, force=force)


def _is_missing_schema_error(err: Exception) -> bool:
    pgcode = str(getattr(err, "pgcode", "") or "").strip()
    if pgcode in ("42P01", "42703"):
        return True
    msg = str(err or "").lower()
    return ("does not exist" in msg and ("relation " in msg or "column " in msg or "table " in msg)) or (
        "undefined table" in msg or "undefined column" in msg
    )


def _run_admin_control_db(get_db_fn: Callable, op_name: str, fn: Callable[[Any], Any]) -> Any:
    """
    Executes a Founder Control DB operation with a self-healing guard:
    if PostgreSQL raises UndefinedTable/UndefinedColumn (42P01/42703), runs
    ensure_admin_control_schema(force=True) once under lock and retries cleanly.
    """
    conn = get_db_fn()
    try:
        return fn(conn)
    except Exception as err:
        if not _is_missing_schema_error(err):
            raise
        print(
            f"[ADMIN CONTROL SELF-HEAL] {op_name} hit missing schema ({err}); running ensure_admin_control_schema(force=True)...",
            flush=True,
        )
        try:
            if not getattr(conn, "autocommit", False):
                conn.rollback()
        except Exception:
            pass
        try:
            conn.close()
        except Exception:
            pass
        conn = None
        with _ADMIN_SCHEMA_HEAL_LOCK:
            ensure_admin_control_schema(get_db_fn, force=True)
        retry_conn = get_db_fn()
        try:
            return fn(retry_conn)
        finally:
            try:
                retry_conn.close()
            except Exception:
                pass
    finally:
        if conn is not None:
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


def log_admin_audit(
    cursor,
    admin_email: str,
    action_type: str,
    target_type: str,
    target_id: str,
    reason: str = "",
    metadata: Optional[dict] = None,
    ip_address: str = "",
) -> None:
    """Appends an immutable founder governance entry into admin_audit_logs."""
    try:
        cursor.execute(
            """
            INSERT INTO admin_audit_logs (admin_email, action_type, target_type, target_id, reason, metadata_json, ip_address)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            """,
            (
                str(admin_email or FOUNDER_ADMIN_EMAIL).strip().lower()[:255],
                str(action_type or "action")[:64],
                str(target_type or "store")[:32],
                str(target_id or "")[:160],
                str(reason or "")[:2000],
                json.dumps(metadata or {})[:4000],
                str(ip_address or "")[:64],
            ),
        )
    except Exception as err:
        print(f"[ADMIN AUDIT LOG NOTICE]: {err}", flush=True)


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

        # Automatic store freezing is permanently disabled. Disputes escalate for manual founder review only.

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


def _resolve_founder_email_strict(
    request: Request,
    resolve_user_fn: Callable,
    verify_founder_fn: Optional[Callable[[Request], Optional[str]]] = None,
) -> Optional[str]:
    """
    Strictly resolves the currently authenticated user's email from verified server-side
    session / auth cookie / JWT ONLY. NEVER trusts query params (?user_id=, ?email=),
    request body email fields, or custom headers (such as X-Admin-Secret).
    Returns FOUNDER_ADMIN_EMAIL only when verified and exact match; else None.
    """
    if verify_founder_fn is not None:
        try:
            verified = str(verify_founder_fn(request) or "").strip().lower()
            return FOUNDER_ADMIN_EMAIL if verified == FOUNDER_ADMIN_EMAIL else None
        except Exception:
            return None
    try:
        # Always pass explicit_user_id=None so query/body identifiers are never consulted.
        u = resolve_user_fn(request, None)
        em = str((u or {}).get("email") or "").strip().lower()
        if em == FOUNDER_ADMIN_EMAIL:
            return FOUNDER_ADMIN_EMAIL
    except Exception:
        pass
    return None


def _is_founder_admin_request(
    request: Request,
    resolve_user_fn: Callable,
    verify_founder_fn: Optional[Callable[[Request], Optional[str]]] = None,
) -> bool:
    return _resolve_founder_email_strict(request, resolve_user_fn, verify_founder_fn) == FOUNDER_ADMIN_EMAIL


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
    verify_founder_fn: Optional[Callable[[Request], Optional[str]]] = None,
) -> APIRouter:
    router = APIRouter(tags=["trust-safety"])

    def require_founder_admin(request: Request, *, html_route: bool = False) -> str:
        verified_em = _resolve_founder_email_strict(request, resolve_user, verify_founder_fn)
        if verified_em != FOUNDER_ADMIN_EMAIL:
            if html_route:
                has_sess = False
                try:
                    u = resolve_user(request, None)
                    has_sess = bool(u and (u.get("email") or u.get("user_id")))
                except HTTPException as he:
                    has_sess = (he.status_code != 401)
                except Exception:
                    has_sess = False
                if not has_sess:
                    raise HTTPException(
                        status_code=302,
                        detail="Authentication required.",
                        headers={"Location": "/auth?next=%2Fadmin%2Fcontrol"},
                    )
                raise HTTPException(status_code=404, detail="Not Found")
            raise HTTPException(status_code=403, detail="Forbidden")
        return FOUNDER_ADMIN_EMAIL

    def _safe_str(v: Any) -> str:
        return str(v if v is not None else "")

    def _safe_dt(v: Any) -> str:
        return str(v)[:19] if v else ""

    def _safe_url_or_empty(raw_url: Any) -> str:
        u = str(raw_url or "").strip()
        if u.lower().startswith("https://") or u.lower().startswith("http://"):
            return u[:500]
        return ""

    def _row_dict(r: Any) -> dict:
        return dict(r) if isinstance(r, dict) else {}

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
        is_admin = _is_founder_admin_request(request, resolve_user, verify_founder_fn)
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

    # ---------- Legacy Admin Safety Routes (Locked to Founder Only, Zero Auto-Freeze) ----------
    @router.get("/admin/safety", response_class=HTMLResponse)
    def admin_safety_page(request: Request):
        require_founder_admin(request, html_route=True)
        return RedirectResponse(url="/admin/control", status_code=302)

    @router.get("/api/admin/safety/overview")
    def admin_safety_overview(request: Request):
        require_founder_admin(request)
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
                    d[k] = _safe_dt(d.get(k))
            cur.execute(
                """
                SELECT user_id, handle, display_name, seller_business_name, seller_id_type, seller_id_last4,
                       seller_kyc_status, seller_phone_verified, store_frozen, store_frozen_reason, store_frozen_by,
                       verified_deliveries_count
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
                rep["created_at"] = _safe_dt(rep.get("created_at"))
            return {"ok": True, "disputes": disputes, "kycs": kycs, "reports": reports}
        finally:
            conn.close()

    def _apply_dispute_ruling(order_id: int, decision: str, notes: str, admin_email: str, ip_addr: str) -> dict:
        if decision not in ("resolved_buyer", "rejected_buyer_fraud", "closed_resolved"):
            raise HTTPException(status_code=400, detail="Invalid ruling decision.")
        def _op(conn):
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
            log_dispute_event(
                cur,
                order_id,
                "admin",
                f"admin_ruling_{decision}",
                notes or f"Founder ruled {decision}.",
                {"admin_email": admin_email, "auto_freeze": False},
                ip_address=ip_addr,
            )
            buyer_risk_out = {}
            if decision == "rejected_buyer_fraud":
                is_otp_contra = bool(ord_d.get("delivery_otp_verified_at")) and str(ord_d.get("delivery_issue_type") or "") == "not_delivered"
                buyer_risk_out = upsert_buyer_risk_event(
                    cur,
                    str(ord_d.get("buyer_email") or ""),
                    phone=str(ord_d.get("buyer_phone") or ""),
                    inc_rejected_fraud=1,
                    inc_otp_contradictions=1 if is_otp_contra else 0,
                )
            # ZERO automatic store freezing on ANY ruling (including resolved_buyer).
            log_admin_audit(
                cur,
                admin_email,
                f"order_ruling_{decision}",
                "order",
                str(order_id),
                notes or f"Manual ruling: {decision}",
                {"store_handle": str(ord_d.get("store_handle") or ""), "auto_freeze": False},
                ip_address=ip_addr,
            )
            conn.commit()
            return {
                "ok": True,
                "order_id": order_id,
                "dispute_state": decision,
                "buyer_risk": buyer_risk_out,
                "store_freeze": {"store_frozen": False, "auto_freeze_disabled": True},
            }
        return _run_admin_control_db(get_db, "dispute_ruling", _op)

    @router.post("/api/admin/safety/disputes/{order_id}/rule")
    def admin_rule_dispute(order_id: int, request: Request, payload: dict):
        admin_email = require_founder_admin(request)
        decision = str(payload.get("decision") or "").strip().lower()
        notes = str(payload.get("notes") or "").strip()[:2000]
        return _apply_dispute_ruling(order_id, decision, notes, admin_email, _client_ip(request))

    @router.post("/api/admin/safety/kyc/{user_id}")
    def admin_kyc_decision(user_id: str, request: Request, payload: dict):
        admin_email = require_founder_admin(request)
        decision = str(payload.get("decision") or "").strip().lower()
        if decision not in ("verified", "rejected"):
            raise HTTPException(status_code=400, detail="Decision must be 'verified' or 'rejected'.")
        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute("UPDATE creator_stores SET seller_kyc_status = %s WHERE LOWER(user_id::text) = LOWER(%s)", (decision, user_id))
            log_admin_audit(cur, admin_email, f"kyc_{decision}", "merchant", str(user_id), f"Seller KYC marked {decision}", {}, _client_ip(request))
            conn.commit()
            return {"ok": True, "user_id": user_id, "seller_kyc_status": decision}
        finally:
            conn.close()

    def _apply_manual_store_freeze(handle: str, frozen: bool, reason: str, admin_email: str, ip_addr: str, notify_email: bool = False) -> dict:
        clean_h = handle.strip().lstrip("@").lower()
        if frozen and not reason:
            raise HTTPException(status_code=400, detail="A freeze reason is required.")
        def _op(conn):
            cur = conn.cursor()
            cur.execute(
                """
                SELECT cs.user_id, cs.handle, cs.display_name, u.email AS merchant_email
                FROM creator_stores cs
                LEFT JOIN users u ON LOWER(u.user_id::text) = LOWER(cs.user_id::text)
                WHERE LOWER(cs.handle) = %s
                LIMIT 1
                """,
                (clean_h,),
            )
            st = cur.fetchone()
            if not st:
                raise HTTPException(status_code=404, detail="Store not found.")
            st_d = dict(st)
            now_dt = datetime.utcnow()
            if frozen:
                cur.execute(
                    """
                    UPDATE creator_stores
                    SET store_frozen = TRUE,
                        store_frozen_reason = %s,
                        store_frozen_at = %s,
                        store_frozen_by = %s
                    WHERE LOWER(handle) = %s
                    """,
                    (reason[:500], now_dt, admin_email, clean_h),
                )
            else:
                cur.execute(
                    """
                    UPDATE creator_stores
                    SET store_frozen = FALSE,
                        store_frozen_reason = '',
                        store_frozen_at = NULL,
                        store_frozen_by = ''
                    WHERE LOWER(handle) = %s
                    """,
                    (clean_h,),
                )
            log_dispute_event(
                cur,
                None,
                "admin",
                "store_manual_frozen" if frozen else "store_manual_unfrozen",
                f"Store @{clean_h} {'manually frozen' if frozen else 'manually unfrozen'} by {admin_email}. {reason}".strip(),
                {"handle": clean_h, "frozen": frozen, "reason": reason[:500], "by": admin_email},
                ip_address=ip_addr,
            )
            log_admin_audit(
                cur,
                admin_email,
                "store_freeze" if frozen else "store_unfreeze",
                "store",
                clean_h,
                reason[:500] if frozen else "Manual unfreeze",
                {"merchant_user_id": str(st_d.get("user_id") or ""), "notify_email": bool(notify_email)},
                ip_address=ip_addr,
            )
            conn.commit()
            emailed = False
            merchant_email = str(st_d.get("merchant_email") or "").strip().lower()
            if notify_email and merchant_email and "@" in merchant_email:
                try:
                    subj = f"Action Required: Your Zephyr Store @{clean_h} Is Temporarily Paused" if frozen else f"Good News: Your Zephyr Store @{clean_h} Has Been Restored"
                    body_html = (
                        f"<div style='font-family:sans-serif;max-width:560px;margin:0 auto;padding:24px;background:#fff;border:1px solid #e2e8f0;border-radius:16px;'>"
                        f"<h2 style='margin:0 0 8px;color:#0f172a;'>{'Store Temporarily Paused' if frozen else 'Store Restored'}</h2>"
                        f"<p style='font-size:13.5px;color:#334155;'>Your storefront <strong>@{_esc(clean_h)}</strong> has been {'manually paused pending verification by Zephyr Trust &amp; Safety' if frozen else 'unfrozen and is accepting new orders again'}.</p>"
                        + (f"<p style='font-size:13px;color:#475569;padding:12px;background:#f8fafc;border-radius:10px;border:1px solid #e2e8f0;'><strong>Reason:</strong> {_esc(reason)}</p>" if frozen else "")
                        + f"<p style='font-size:12px;color:#64748b;'>Prior paying buyers keep access to already-purchased digital downloads. Reply to <a href='mailto:{FOUNDER_ADMIN_EMAIL}'>{FOUNDER_ADMIN_EMAIL}</a> with any verification details.</p></div>"
                    )
                    send_email_fn(merchant_email, subj, body_html, "Zephyr Trust & Safety")
                    emailed = True
                except Exception:
                    emailed = False
            return {
                "ok": True,
                "handle": clean_h,
                "store_frozen": frozen,
                "store_frozen_reason": reason[:500] if frozen else "",
                "store_frozen_by": admin_email if frozen else "",
                "store_frozen_at": str(now_dt)[:19] if frozen else "",
                "merchant_notified": emailed,
            }
        return _run_admin_control_db(get_db, "manual_store_freeze", _op)

    @router.post("/api/admin/safety/stores/{handle}/freeze")
    def admin_toggle_store_freeze(handle: str, request: Request, payload: dict):
        admin_email = require_founder_admin(request)
        frozen = bool(payload.get("frozen", True))
        reason = str(payload.get("reason") or ("Manual pause by founder" if frozen else "")).strip()[:500]
        return _apply_manual_store_freeze(handle, frozen, reason, admin_email, _client_ip(request), bool(payload.get("notify_email", False)))

    @router.post("/api/admin/safety/merchants/ban")
    def admin_ban_merchant(request: Request, payload: dict):
        admin_email = require_founder_admin(request)
        reason = str(payload.get("reason") or "Policy violation").strip()[:500]
        handle = str(payload.get("handle") or "").strip().lstrip("@").lower()
        entries = []
        for field, id_type in (("email", "email"), ("phone", "phone"), ("upi", "upi"), ("paypal", "paypal"), ("id_hash", "id_doc")):
            val = str(payload.get(field) or "").strip()
            if not val:
                continue
            h = val.lower() if (id_type == "id_doc" and len(val) == 64) else sha256_hex(normalize_phone(val) if id_type == "phone" else val)
            entries.append((id_type, h))
        ip_addr = _client_ip(request)
        conn = get_db()
        try:
            cur = conn.cursor()
            for id_type, h in entries:
                cur.execute(
                    """
                    INSERT INTO banned_identities (identity_type, identity_hash, reason, banned_by)
                    VALUES (%s, %s, %s, %s)
                    ON CONFLICT (identity_hash) DO NOTHING
                    """,
                    (id_type, h, reason, admin_email),
                )
            if handle:
                cur.execute(
                    "UPDATE creator_stores SET store_frozen = TRUE, store_frozen_reason = %s, store_frozen_at = CURRENT_TIMESTAMP, store_frozen_by = %s WHERE LOWER(handle) = %s",
                    (reason, admin_email, handle),
                )
            log_admin_audit(cur, admin_email, "merchant_ban", "merchant", handle or "manual_hash", reason, {"banned_count": len(entries)}, ip_addr)
            conn.commit()
            return {"ok": True, "banned_count": len(entries), "handle_frozen": bool(handle)}
        finally:
            conn.close()

    @router.post("/api/admin/safety/buyers/restrict")
    def admin_restrict_buyer(request: Request, payload: dict):
        admin_email = require_founder_admin(request)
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
            log_admin_audit(cur, admin_email, "buyer_restrict" if is_rest else "buyer_unrestrict", "buyer", em, notes, {"is_restricted": is_rest}, _client_ip(request))
            conn.commit()
            return {"ok": True, "buyer_email": em, "is_restricted": is_rest}
        finally:
            conn.close()

    @router.post("/api/admin/safety/reports/{report_id}/status")
    def admin_update_report_status(report_id: int, request: Request, payload: dict):
        admin_email = require_founder_admin(request)
        st = str(payload.get("status") or "").strip().lower()
        if st not in ("open", "reviewed", "dismissed", "action_taken"):
            raise HTTPException(status_code=400, detail="Invalid report status.")
        notes = str(payload.get("admin_notes") or "").strip()[:1000]
        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute("UPDATE store_reports SET status = %s, admin_notes = COALESCE(NULLIF(%s, ''), admin_notes) WHERE id = %s", (st, notes, report_id))
            log_admin_audit(cur, admin_email, f"report_{st}", "report", str(report_id), notes or f"Status set to {st}", {}, _client_ip(request))
            conn.commit()
            return {"ok": True, "report_id": report_id, "status": st}
        finally:
            conn.close()

    # ---------- Dedicated Founder Control Center (Strictly priyamrana069@gmail.com) ----------
    @router.get("/admin/control", response_class=HTMLResponse)
    def founder_control_page(request: Request):
        admin_email = require_founder_admin(request, html_route=True)
        return templates.TemplateResponse(
            request=request,
            name="admin_control.html",
            context={"founder_email": admin_email},
        )

    @router.get("/api/admin/control/overview")
    def founder_control_overview(request: Request):
        require_founder_admin(request)
        def _op(conn):
            cur = conn.cursor()
            cur.execute(
                """
                SELECT
                    COUNT(*) AS total_stores,
                    COUNT(*) FILTER (WHERE COALESCE(store_frozen, FALSE) = TRUE) AS frozen_stores,
                    COUNT(*) FILTER (WHERE COALESCE(store_frozen, FALSE) = FALSE) AS active_stores
                FROM creator_stores
                """
            )
            st_r = _row_dict(cur.fetchone() or {})
            cur.execute("SELECT COUNT(*) AS total_users FROM users")
            u_r = _row_dict(cur.fetchone() or {})
            cur.execute(
                """
                SELECT
                    COUNT(*) AS total_orders,
                    COUNT(*) FILTER (WHERE COALESCE(is_physical, FALSE) = TRUE) AS physical_orders,
                    COUNT(*) FILTER (WHERE COALESCE(is_physical, FALSE) = FALSE) AS digital_orders,
                    COUNT(*) FILTER (WHERE COALESCE(dispute_state, 'none') IN ('open_awaiting_merchant', 'merchant_responded', 'under_admin_review', 'escalated_sla_missed')) AS open_disputes
                FROM store_leads_orders
                """
            )
            o_r = _row_dict(cur.fetchone() or {})
            cur.execute("SELECT COUNT(*) AS pending_reports FROM store_reports WHERE COALESCE(status, 'open') = 'open'")
            r_r = _row_dict(cur.fetchone() or {})
            cur.execute(
                "SELECT COUNT(*) AS flagged_buyers FROM buyer_risk_profiles WHERE COALESCE(is_flagged_high_risk, FALSE) = TRUE OR COALESCE(is_restricted, FALSE) = TRUE"
            )
            b_r = _row_dict(cur.fetchone() or {})
            return {
                "ok": True,
                "kpis": {
                    "total_merchants": int(u_r.get("total_users") or 0),
                    "total_stores": int(st_r.get("total_stores") or 0),
                    "active_stores": int(st_r.get("active_stores") or 0),
                    "frozen_stores": int(st_r.get("frozen_stores") or 0),
                    "total_orders": int(o_r.get("total_orders") or 0),
                    "digital_orders": int(o_r.get("digital_orders") or 0),
                    "physical_orders": int(o_r.get("physical_orders") or 0),
                    "open_disputes": int(o_r.get("open_disputes") or 0),
                    "pending_reports": int(r_r.get("pending_reports") or 0),
                    "flagged_buyers": int(b_r.get("flagged_buyers") or 0),
                },
            }
        return _run_admin_control_db(get_db, "overview", _op)

    @router.get("/api/admin/control/merchants")
    def founder_control_merchants(request: Request, q: str = "", filter: str = "all", limit: int = 100):
        require_founder_admin(request)
        search = str(q or "").strip().lower()
        flt = str(filter or "all").strip().lower()
        lim = max(1, min(int(limit or 100), 250))
        def _op(conn):
            cur = conn.cursor()
            cur.execute("SELECT identity_hash FROM banned_identities")
            banned_hashes = {str((r.get("identity_hash") if isinstance(r, dict) else r[0]) or "").lower() for r in (cur.fetchall() or [])}
            cur.execute(
                """
                SELECT
                    cs.user_id, cs.handle, cs.display_name, cs.is_published,
                    cs.registered_mobile, cs.store_country_code,
                    COALESCE(cs.seller_kyc_status, 'unverified') AS seller_kyc_status,
                    COALESCE(cs.seller_phone_verified, FALSE) AS seller_phone_verified,
                    COALESCE(cs.seller_id_type, '') AS seller_id_type,
                    COALESCE(cs.seller_id_last4, '') AS seller_id_last4,
                    COALESCE(cs.seller_id_hash, '') AS seller_id_hash,
                    COALESCE(cs.seller_business_name, '') AS seller_business_name,
                    COALESCE(cs.store_frozen, FALSE) AS store_frozen,
                    COALESCE(cs.store_frozen_reason, '') AS store_frozen_reason,
                    cs.store_frozen_at,
                    COALESCE(cs.store_frozen_by, '') AS store_frozen_by,
                    COALESCE(cs.verified_deliveries_count, 0) AS verified_deliveries_count,
                    cs.created_at,
                    u.email AS merchant_email,
                    COALESCE(u.tier, 'free') AS plan_tier,
                    COALESCE(u.cashfree_active, FALSE) AS cashfree_active,
                    COALESCE(u.paypal_active, FALSE) AS paypal_active,
                    COALESCE(u.cashfree_upi, u.upi_id, '') AS cashfree_upi,
                    COALESCE(u.paypal_email, '') AS paypal_email,
                    (SELECT COUNT(*) FROM drive_files df WHERE LOWER(df.user_id::text) = LOWER(cs.user_id::text) AND COALESCE(df.is_listed, FALSE) = TRUE) AS listed_products,
                    (SELECT COUNT(*) FROM drive_files df WHERE LOWER(df.user_id::text) = LOWER(cs.user_id::text) AND COALESCE(df.is_listed, FALSE) = TRUE AND COALESCE(df.is_physical, FALSE) = TRUE) AS physical_products,
                    (SELECT COUNT(*) FROM store_leads_orders o WHERE LOWER(COALESCE(o.seller_id, o.creator_user_id)::text) = LOWER(cs.user_id::text)) AS total_orders,
                    (SELECT COUNT(*) FROM store_leads_orders o WHERE LOWER(COALESCE(o.seller_id, o.creator_user_id)::text) = LOWER(cs.user_id::text) AND COALESCE(o.dispute_state, 'none') IN ('open_awaiting_merchant', 'merchant_responded', 'under_admin_review', 'escalated_sla_missed')) AS open_disputes,
                    (SELECT COUNT(*) FROM store_reports sr WHERE LOWER(sr.store_handle) = LOWER(cs.handle) AND COALESCE(sr.status, 'open') = 'open') AS open_reports
                FROM creator_stores cs
                LEFT JOIN users u ON LOWER(u.user_id::text) = LOWER(cs.user_id::text)
                ORDER BY COALESCE(cs.store_frozen, FALSE) DESC, cs.updated_at DESC NULLS LAST, cs.created_at DESC NULLS LAST
                LIMIT 500
                """
            )
            rows = []
            for r in (cur.fetchall() or []):
                d = _row_dict(r)
                em = str(d.get("merchant_email") or "").strip().lower()
                ph_norm = normalize_phone(str(d.get("registered_mobile") or ""))
                upi = str(d.get("cashfree_upi") or "").strip().lower()
                pp = str(d.get("paypal_email") or "").strip().lower()
                idh = str(d.get("seller_id_hash") or "").strip().lower()
                is_banned = bool(
                    (em and sha256_hex(em) in banned_hashes)
                    or (len(ph_norm) >= 7 and sha256_hex(ph_norm) in banned_hashes)
                    or (upi and sha256_hex(upi) in banned_hashes)
                    or (pp and sha256_hex(pp) in banned_hashes)
                    or (len(idh) == 64 and idh in banned_hashes)
                )
                item = {
                    "user_id": _safe_str(d.get("user_id")),
                    "handle": _safe_str(d.get("handle")),
                    "display_name": _safe_str(d.get("display_name")),
                    "merchant_email": _safe_str(d.get("merchant_email")),
                    "registered_mobile": _safe_str(d.get("registered_mobile")),
                    "store_country_code": _safe_str(d.get("store_country_code")),
                    "plan_tier": _safe_str(d.get("plan_tier") or "free").upper(),
                    "is_published": bool(d.get("is_published", False)),
                    "cashfree_active": bool(d.get("cashfree_active", False)),
                    "paypal_active": bool(d.get("paypal_active", False)),
                    "seller_kyc_status": _safe_str(d.get("seller_kyc_status") or "unverified"),
                    "seller_phone_verified": bool(d.get("seller_phone_verified", False)),
                    "seller_id_type": _safe_str(d.get("seller_id_type")),
                    "seller_id_last4": _safe_str(d.get("seller_id_last4")),
                    "seller_business_name": _safe_str(d.get("seller_business_name")),
                    "store_frozen": bool(d.get("store_frozen", False)),
                    "store_frozen_reason": _safe_str(d.get("store_frozen_reason")),
                    "store_frozen_at": _safe_dt(d.get("store_frozen_at")),
                    "store_frozen_by": _safe_str(d.get("store_frozen_by")),
                    "verified_deliveries_count": int(d.get("verified_deliveries_count") or 0),
                    "listed_products": int(d.get("listed_products") or 0),
                    "physical_products": int(d.get("physical_products") or 0),
                    "total_orders": int(d.get("total_orders") or 0),
                    "open_disputes": int(d.get("open_disputes") or 0),
                    "open_reports": int(d.get("open_reports") or 0),
                    "is_banned": is_banned,
                    "created_at": _safe_dt(d.get("created_at")),
                }
                if search:
                    hay = f"{item['handle']} {item['display_name']} {item['merchant_email']} {item['user_id']} {item['seller_business_name']}".lower()
                    if search not in hay:
                        continue
                if flt == "active" and (item["store_frozen"] or item["is_banned"]):
                    continue
                elif flt == "frozen" and not item["store_frozen"]:
                    continue
                elif flt == "physical" and item["physical_products"] <= 0:
                    continue
                elif flt == "disputes" and (item["open_disputes"] <= 0 and item["open_reports"] <= 0):
                    continue
                elif flt == "banned" and not item["is_banned"]:
                    continue
                rows.append(item)
                if len(rows) >= lim:
                    break
            return {"ok": True, "merchants": rows, "total": len(rows)}
        return _run_admin_control_db(get_db, "merchants", _op)

    @router.get("/api/admin/control/merchants/{user_id}")
    def founder_control_merchant_detail(user_id: str, request: Request):
        require_founder_admin(request)
        def _op(conn):
            cur = conn.cursor()
            cur.execute(
                """
                SELECT cs.*, u.email AS merchant_email, COALESCE(u.tier, 'free') AS plan_tier,
                       COALESCE(u.cashfree_active, FALSE) AS cashfree_active,
                       COALESCE(u.paypal_active, FALSE) AS paypal_active,
                       COALESCE(u.cashfree_upi, u.upi_id, '') AS cashfree_upi,
                       COALESCE(u.paypal_email, '') AS paypal_email
                FROM creator_stores cs
                LEFT JOIN users u ON LOWER(u.user_id::text) = LOWER(cs.user_id::text)
                WHERE LOWER(cs.user_id::text) = LOWER(%s) OR LOWER(cs.handle) = LOWER(%s)
                LIMIT 1
                """,
                (user_id, user_id.lstrip("@")),
            )
            st = cur.fetchone()
            if not st:
                raise HTTPException(status_code=404, detail="Merchant store not found.")
            st_d = _row_dict(st)
            real_uid = str(st_d.get("user_id") or "")
            handle = str(st_d.get("handle") or "")
            # Strip raw sensitive hashes from UI payload
            st_out = {k: (_safe_dt(v) if "at" in k and v and hasattr(v, "isoformat") else v) for k, v in st_d.items() if k != "seller_id_hash"}
            cur.execute(
                """
                SELECT id, COALESCE(NULLIF(product_title, ''), filename) AS title,
                       COALESCE(is_listed, FALSE) AS is_listed,
                       COALESCE(is_physical, FALSE) AS is_physical,
                       COALESCE(price_currency, 'USD') AS price_currency,
                       COALESCE(base_price, price_usd, 0) AS price,
                       COALESCE(is_free_lead_magnet, FALSE) AS is_free,
                       created_at
                FROM drive_files
                WHERE LOWER(user_id::text) = LOWER(%s)
                ORDER BY created_at DESC
                LIMIT 50
                """,
                (real_uid,),
            )
            products = [{**_row_dict(p), "price": float((_row_dict(p).get("price") or 0)), "created_at": _safe_dt(_row_dict(p).get("created_at"))} for p in (cur.fetchall() or [])]
            cur.execute(
                """
                SELECT id, item_title, buyer_email, amount, currency, status,
                       COALESCE(is_physical, FALSE) AS is_physical,
                       COALESCE(delivery_status, 'pending') AS delivery_status,
                       COALESCE(dispute_state, 'none') AS dispute_state,
                       created_at
                FROM store_leads_orders
                WHERE LOWER(COALESCE(seller_id, creator_user_id)::text) = LOWER(%s)
                ORDER BY created_at DESC
                LIMIT 40
                """,
                (real_uid,),
            )
            orders = [{**_row_dict(o), "amount": float((_row_dict(o).get("amount") or 0)), "created_at": _safe_dt(_row_dict(o).get("created_at"))} for o in (cur.fetchall() or [])]
            cur.execute(
                """
                SELECT id, admin_email, action_type, target_type, target_id, reason, ip_address, created_at
                FROM admin_audit_logs
                WHERE LOWER(target_id) = LOWER(%s) OR LOWER(target_id) = LOWER(%s)
                ORDER BY created_at DESC
                LIMIT 40
                """,
                (handle, real_uid),
            )
            audits = [{**_row_dict(a), "created_at": _safe_dt(_row_dict(a).get("created_at"))} for a in (cur.fetchall() or [])]
            return {"ok": True, "merchant": st_out, "products": products, "orders": orders, "audits": audits}
        return _run_admin_control_db(get_db, "merchant_detail", _op)

    @router.post("/api/admin/control/stores/{handle}/freeze")
    def founder_control_freeze_store(handle: str, request: Request, payload: dict):
        admin_email = require_founder_admin(request)
        reason = str(payload.get("reason") or "").strip()[:500]
        if not reason:
            raise HTTPException(status_code=400, detail="Please enter a reason to freeze this store.")
        notify_email = bool(payload.get("notify_email", False))
        return _apply_manual_store_freeze(handle, True, reason, admin_email, _client_ip(request), notify_email=notify_email)

    @router.post("/api/admin/control/stores/{handle}/unfreeze")
    def founder_control_unfreeze_store(handle: str, request: Request, payload: Optional[dict] = None):
        admin_email = require_founder_admin(request)
        pl = payload or {}
        notify_email = bool(pl.get("notify_email", False))
        return _apply_manual_store_freeze(handle, False, "", admin_email, _client_ip(request), notify_email=notify_email)

    @router.post("/api/admin/control/merchants/{user_id}/ban")
    def founder_control_ban_merchant(user_id: str, request: Request, payload: dict):
        admin_email = require_founder_admin(request)
        banned = bool(payload.get("banned", True))
        reason = str(payload.get("reason") or ("Manual merchant ban" if banned else "Manual merchant unban")).strip()[:500]
        freeze_store = bool(payload.get("freeze_store", banned))
        ip_addr = _client_ip(request)
        def _op(conn):
            cur = conn.cursor()
            cur.execute(
                """
                SELECT cs.user_id, cs.handle, cs.registered_mobile, COALESCE(cs.seller_id_hash, '') AS seller_id_hash,
                       u.email AS merchant_email, COALESCE(u.cashfree_upi, u.upi_id, '') AS cashfree_upi,
                       COALESCE(u.paypal_email, '') AS paypal_email
                FROM creator_stores cs
                LEFT JOIN users u ON LOWER(u.user_id::text) = LOWER(cs.user_id::text)
                WHERE LOWER(cs.user_id::text) = LOWER(%s)
                LIMIT 1
                """,
                (user_id,),
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Merchant not found.")
            m = _row_dict(row)
            handle = str(m.get("handle") or "").strip().lower()
            entries = []
            em = str(m.get("merchant_email") or "").strip()
            if em and "@" in em:
                entries.append(("email", sha256_hex(em)))
            ph = normalize_phone(str(m.get("registered_mobile") or ""))
            if len(ph) >= 7:
                entries.append(("phone", sha256_hex(ph)))
            upi = str(m.get("cashfree_upi") or "").strip()
            if upi:
                entries.append(("upi", sha256_hex(upi)))
            pp = str(m.get("paypal_email") or "").strip()
            if pp:
                entries.append(("paypal", sha256_hex(pp)))
            idh = str(m.get("seller_id_hash") or "").strip().lower()
            if len(idh) == 64:
                entries.append(("id_doc", idh))

            if banned:
                for id_type, h in entries:
                    cur.execute(
                        """
                        INSERT INTO banned_identities (identity_type, identity_hash, reason, banned_by)
                        VALUES (%s, %s, %s, %s)
                        ON CONFLICT (identity_hash) DO NOTHING
                        """,
                        (id_type, h, reason, admin_email),
                    )
                if freeze_store and handle:
                    cur.execute(
                        "UPDATE creator_stores SET store_frozen = TRUE, store_frozen_reason = %s, store_frozen_at = CURRENT_TIMESTAMP, store_frozen_by = %s WHERE LOWER(handle) = %s",
                        (reason, admin_email, handle),
                    )
            else:
                hashes = [h for _, h in entries]
                if hashes:
                    cur.execute("DELETE FROM banned_identities WHERE identity_hash = ANY(%s)", (hashes,))
            log_admin_audit(
                cur,
                admin_email,
                "merchant_ban" if banned else "merchant_unban",
                "merchant",
                str(user_id),
                reason,
                {"handle": handle, "identity_hashes_count": len(entries), "freeze_store": freeze_store},
                ip_address=ip_addr,
            )
            conn.commit()
            return {"ok": True, "user_id": user_id, "handle": handle, "banned": banned, "identities_updated": len(entries)}
        return _run_admin_control_db(get_db, "ban_merchant", _op)

    @router.get("/api/admin/control/orders")
    def founder_control_orders(request: Request, q: str = "", filter: str = "all", limit: int = 120):
        require_founder_admin(request)
        search = str(q or "").strip().lower()
        flt = str(filter or "all").strip().lower()
        lim = max(1, min(int(limit or 120), 250))
        def _op(conn):
            cur = conn.cursor()
            cur.execute(
                """
                SELECT
                    id, tx_ref, gateway, store_handle, store_name, seller_id, creator_user_id,
                    buyer_email, buyer_phone, item_title, amount, currency, status,
                    COALESCE(is_physical, FALSE) AS is_physical,
                    COALESCE(delivery_status, 'pending') AS delivery_status,
                    COALESCE(dispute_state, 'none') AS dispute_state,
                    delivery_issue_type, delivery_issue_notes, delivery_issue_media_json,
                    merchant_counter_notes, merchant_counter_media_json, merchant_dispatch_media_json,
                    courier_name, tracking_number, tracking_url,
                    delivery_otp_verified_at, buyer_confirmed_ok_at, delivered_marked_at,
                    dispute_opened_at, merchant_response_deadline, merchant_responded_at,
                    delivery_confirm_token, created_at
                FROM store_leads_orders
                ORDER BY id DESC
                LIMIT 500
                """
            )
            rows = []
            for r in (cur.fetchall() or []):
                d = _row_dict(r)
                issue_media = _parse_json_list(d.get("delivery_issue_media_json"))
                dispatch_media = _parse_json_list(d.get("merchant_dispatch_media_json"))
                counter_media = _parse_json_list(d.get("merchant_counter_media_json"))
                otp_verified = _safe_dt(d.get("delivery_otp_verified_at"))
                buyer_ok = _safe_dt(d.get("buyer_confirmed_ok_at"))
                issue_type = _safe_str(d.get("delivery_issue_type"))
                otp_contra = bool(otp_verified) and issue_type == "not_delivered"
                ok_contra = bool(buyer_ok) and issue_type == "not_delivered"
                tok = _safe_str(d.get("delivery_confirm_token"))
                item = {
                    "id": int(d.get("id") or 0),
                    "tx_ref": _safe_str(d.get("tx_ref")),
                    "gateway": _safe_str(d.get("gateway")),
                    "store_handle": _safe_str(d.get("store_handle")),
                    "store_name": _safe_str(d.get("store_name")),
                    "buyer_email": _safe_str(d.get("buyer_email")),
                    "item_title": _safe_str(d.get("item_title")),
                    "amount": float(d.get("amount") or 0.0),
                    "currency": _safe_str(d.get("currency") or "USD"),
                    "status": _safe_str(d.get("status") or "pending").lower(),
                    "is_physical": bool(d.get("is_physical", False)),
                    "delivery_status": _safe_str(d.get("delivery_status") or "pending").lower(),
                    "dispute_state": _safe_str(d.get("dispute_state") or "none").lower(),
                    "delivery_issue_type": issue_type,
                    "delivery_issue_notes": _safe_str(d.get("delivery_issue_notes")),
                    "buyer_media_count": len(issue_media),
                    "merchant_dispatch_media_count": len(dispatch_media),
                    "merchant_counter_media_count": len(counter_media),
                    "merchant_counter_notes": _safe_str(d.get("merchant_counter_notes")),
                    "courier_name": _safe_str(d.get("courier_name")),
                    "tracking_number": _safe_str(d.get("tracking_number")),
                    "tracking_url": _safe_url_or_empty(d.get("tracking_url")),
                    "delivery_otp_verified_at": otp_verified,
                    "buyer_confirmed_ok_at": buyer_ok,
                    "delivered_marked_at": _safe_dt(d.get("delivered_marked_at")),
                    "dispute_opened_at": _safe_dt(d.get("dispute_opened_at")),
                    "merchant_response_deadline": _safe_dt(d.get("merchant_response_deadline")),
                    "merchant_responded_at": _safe_dt(d.get("merchant_responded_at")),
                    "otp_contradiction": otp_contra,
                    "ok_contradiction": ok_contra,
                    "evidence_pack_url": f"/api/order/delivery-verify/{tok}/evidence-pack" if tok else "",
                    "defense_pack_url": f"/api/store/orders/{int(d.get('id') or 0)}/defense-pack",
                    "created_at": _safe_dt(d.get("created_at")),
                }
                if search:
                    hay = f"{item['id']} {item['tx_ref']} {item['buyer_email']} {item['store_handle']} {item['item_title']}".lower()
                    if search not in hay:
                        continue
                if flt == "physical" and not item["is_physical"]:
                    continue
                elif flt == "digital" and item["is_physical"]:
                    continue
                elif flt == "paid" and item["status"] not in ("paid", "completed", "unlocked"):
                    continue
                elif flt == "pending" and item["status"] != "pending":
                    continue
                elif flt == "delivered_ok" and not (item["delivery_status"] in ("confirmed_ok", "confirmed") or item["buyer_confirmed_ok_at"]):
                    continue
                elif flt == "issue_reported" and item["dispute_state"] == "none" and item["delivery_status"] != "issue_reported":
                    continue
                elif flt == "under_review" and item["dispute_state"] != "under_admin_review":
                    continue
                elif flt == "sla_missed" and item["dispute_state"] != "escalated_sla_missed":
                    continue
                rows.append(item)
                if len(rows) >= lim:
                    break
            return {"ok": True, "orders": rows, "total": len(rows)}
        return _run_admin_control_db(get_db, "orders", _op)

    @router.get("/api/admin/control/orders/{order_id}/timeline")
    def founder_control_order_timeline(order_id: int, request: Request):
        require_founder_admin(request)
        def _op(conn):
            cur = conn.cursor()
            cur.execute("SELECT * FROM store_leads_orders WHERE id = %s LIMIT 1", (order_id,))
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Order not found.")
            ord_d = _row_dict(row)
            cur.execute(
                "SELECT id, actor_role, event_type, summary, ip_address, created_at FROM dispute_events WHERE order_id = %s ORDER BY created_at ASC",
                (order_id,),
            )
            events = [{**_row_dict(e), "created_at": _safe_dt(_row_dict(e).get("created_at"))} for e in (cur.fetchall() or [])]
            tok = _safe_str(ord_d.get("delivery_confirm_token"))
            return {
                "ok": True,
                "order": {
                    "id": int(ord_d.get("id") or 0),
                    "tx_ref": _safe_str(ord_d.get("tx_ref")),
                    "store_handle": _safe_str(ord_d.get("store_handle")),
                    "buyer_email": _safe_str(ord_d.get("buyer_email")),
                    "item_title": _safe_str(ord_d.get("item_title")),
                    "amount": float(ord_d.get("amount") or 0.0),
                    "currency": _safe_str(ord_d.get("currency") or "USD"),
                    "status": _safe_str(ord_d.get("status")),
                    "is_physical": bool(ord_d.get("is_physical", False)),
                    "delivery_status": _safe_str(ord_d.get("delivery_status")),
                    "dispute_state": _safe_str(ord_d.get("dispute_state") or "none"),
                    "delivery_issue_type": _safe_str(ord_d.get("delivery_issue_type")),
                    "delivery_issue_notes": _safe_str(ord_d.get("delivery_issue_notes")),
                    "merchant_counter_notes": _safe_str(ord_d.get("merchant_counter_notes")),
                    "dispute_resolution_notes": _safe_str(ord_d.get("dispute_resolution_notes")),
                    "courier_name": _safe_str(ord_d.get("courier_name")),
                    "tracking_number": _safe_str(ord_d.get("tracking_number")),
                    "tracking_url": _safe_url_or_empty(ord_d.get("tracking_url")),
                    "delivery_otp_verified_at": _safe_dt(ord_d.get("delivery_otp_verified_at")),
                    "buyer_confirmed_ok_at": _safe_dt(ord_d.get("buyer_confirmed_ok_at")),
                    "evidence_pack_url": f"/api/order/delivery-verify/{tok}/evidence-pack" if tok else "",
                    "defense_pack_url": f"/api/store/orders/{order_id}/defense-pack",
                    "buyer_media": _parse_json_list(ord_d.get("delivery_issue_media_json")),
                    "dispatch_media": _parse_json_list(ord_d.get("merchant_dispatch_media_json")),
                    "counter_media": _parse_json_list(ord_d.get("merchant_counter_media_json")),
                },
                "events": events,
            }
        return _run_admin_control_db(get_db, "order_timeline", _op)

    @router.post("/api/admin/control/orders/{order_id}/rule")
    def founder_control_rule_order(order_id: int, request: Request, payload: dict):
        admin_email = require_founder_admin(request)
        decision = str(payload.get("decision") or "").strip().lower()
        notes = str(payload.get("notes") or "").strip()[:2000]
        return _apply_dispute_ruling(order_id, decision, notes, admin_email, _client_ip(request))

    @router.get("/api/admin/control/buyers")
    def founder_control_buyers(request: Request, q: str = "", filter: str = "all", limit: int = 120):
        require_founder_admin(request)
        search = str(q or "").strip().lower()
        flt = str(filter or "all").strip().lower()
        lim = max(1, min(int(limit or 120), 250))
        def _op(conn):
            cur = conn.cursor()
            cur.execute(
                """
                WITH ord_agg AS (
                    SELECT
                        LOWER(TRIM(buyer_email)) AS buyer_key,
                        COUNT(*) AS order_count,
                        COUNT(*) FILTER (WHERE COALESCE(dispute_state, 'none') <> 'none') AS ord_disputes,
                        MAX(created_at) AS last_order_at
                    FROM store_leads_orders
                    WHERE COALESCE(TRIM(buyer_email), '') <> ''
                    GROUP BY LOWER(TRIM(buyer_email))
                )
                SELECT
                    COALESCE(brp.buyer_email_norm, oa.buyer_key) AS buyer_email,
                    COALESCE(oa.order_count, brp.total_orders, 0) AS total_orders,
                    GREATEST(COALESCE(brp.disputes_filed, 0), COALESCE(oa.ord_disputes, 0)) AS disputes_filed,
                    COALESCE(brp.disputes_rejected_fraud, 0) AS disputes_rejected_fraud,
                    COALESCE(brp.otp_contradictions, 0) AS otp_contradictions,
                    COALESCE(brp.is_flagged_high_risk, FALSE) AS is_flagged_high_risk,
                    COALESCE(brp.is_restricted, FALSE) AS is_restricted,
                    COALESCE(brp.admin_notes, '') AS admin_notes,
                    COALESCE(brp.updated_at, oa.last_order_at) AS updated_at
                FROM ord_agg oa
                FULL OUTER JOIN buyer_risk_profiles brp ON brp.buyer_email_norm = oa.buyer_key
                ORDER BY COALESCE(brp.is_restricted, FALSE) DESC,
                         COALESCE(brp.is_flagged_high_risk, FALSE) DESC,
                         COALESCE(brp.updated_at, oa.last_order_at) DESC NULLS LAST
                LIMIT 400
                """
            )
            buyers = []
            for r in (cur.fetchall() or []):
                d = _row_dict(r)
                item = {
                    "buyer_email": _safe_str(d.get("buyer_email")),
                    "total_orders": int(d.get("total_orders") or 0),
                    "disputes_filed": int(d.get("disputes_filed") or 0),
                    "disputes_rejected_fraud": int(d.get("disputes_rejected_fraud") or 0),
                    "otp_contradictions": int(d.get("otp_contradictions") or 0),
                    "is_flagged_high_risk": bool(d.get("is_flagged_high_risk", False)),
                    "is_restricted": bool(d.get("is_restricted", False)),
                    "admin_notes": _safe_str(d.get("admin_notes")),
                    "updated_at": _safe_dt(d.get("updated_at")),
                }
                if search and search not in item["buyer_email"].lower():
                    continue
                if flt == "flagged" and not item["is_flagged_high_risk"]:
                    continue
                elif flt == "restricted" and not item["is_restricted"]:
                    continue
                elif flt == "disputes" and item["disputes_filed"] <= 0:
                    continue
                buyers.append(item)
                if len(buyers) >= lim:
                    break
            return {"ok": True, "buyers": buyers, "total": len(buyers)}
        return _run_admin_control_db(get_db, "buyers", _op)

    @router.post("/api/admin/control/buyers/{buyer_key}/update")
    def founder_control_update_buyer(buyer_key: str, request: Request, payload: dict):
        admin_email = require_founder_admin(request)
        em = urllib.parse.unquote(str(buyer_key or "")).strip().lower()
        if not em or "@" not in em:
            raise HTTPException(status_code=400, detail="Valid buyer email key required.")
        is_flagged = bool(payload.get("is_flagged_high_risk", False))
        is_rest = bool(payload.get("is_restricted", False))
        notes = str(payload.get("admin_notes") or "").strip()[:1000]
        def _op(conn):
            cur = conn.cursor()
            cur.execute(
                """
                INSERT INTO buyer_risk_profiles (buyer_email_norm, is_flagged_high_risk, is_restricted, admin_notes, updated_at)
                VALUES (%s, %s, %s, %s, CURRENT_TIMESTAMP)
                ON CONFLICT (buyer_email_norm) DO UPDATE SET
                    is_flagged_high_risk = EXCLUDED.is_flagged_high_risk,
                    is_restricted = EXCLUDED.is_restricted,
                    admin_notes = EXCLUDED.admin_notes,
                    updated_at = CURRENT_TIMESTAMP
                """,
                (em, is_flagged or is_rest, is_rest, notes),
            )
            log_admin_audit(
                cur,
                admin_email,
                "buyer_update",
                "buyer",
                em,
                notes or f"flagged={is_flagged or is_rest}, restricted={is_rest}",
                {"is_flagged_high_risk": is_flagged or is_rest, "is_restricted": is_rest},
                ip_address=_client_ip(request),
            )
            conn.commit()
            return {"ok": True, "buyer_email": em, "is_flagged_high_risk": is_flagged or is_rest, "is_restricted": is_rest, "admin_notes": notes}
        return _run_admin_control_db(get_db, "buyer_update", _op)

    @router.get("/api/admin/control/reports")
    def founder_control_reports(request: Request, q: str = "", status: str = "all", limit: int = 120):
        require_founder_admin(request)
        search = str(q or "").strip().lower()
        st_flt = str(status or "all").strip().lower()
        lim = max(1, min(int(limit or 120), 250))
        def _op(conn):
            cur = conn.cursor()
            cur.execute("SELECT * FROM store_reports ORDER BY created_at DESC LIMIT 300")
            rows = []
            for r in (cur.fetchall() or []):
                d = _row_dict(r)
                item = {
                    "id": int(d.get("id") or 0),
                    "store_handle": _safe_str(d.get("store_handle")),
                    "reporter_email": _safe_str(d.get("reporter_email")),
                    "order_ref": _safe_str(d.get("order_ref")),
                    "reason": _safe_str(d.get("reason")),
                    "details": _safe_str(d.get("details")),
                    "status": _safe_str(d.get("status") or "open").lower(),
                    "admin_notes": _safe_str(d.get("admin_notes")),
                    "reporter_ip": _safe_str(d.get("reporter_ip")),
                    "created_at": _safe_dt(d.get("created_at")),
                }
                if search:
                    hay = f"{item['id']} {item['store_handle']} {item['reporter_email']} {item['order_ref']} {item['reason']} {item['details']}".lower()
                    if search not in hay:
                        continue
                if st_flt != "all" and item["status"] != st_flt:
                    continue
                rows.append(item)
                if len(rows) >= lim:
                    break
            return {"ok": True, "reports": rows, "total": len(rows)}
        return _run_admin_control_db(get_db, "reports", _op)

    @router.post("/api/admin/control/reports/{report_id}/update")
    def founder_control_update_report(report_id: int, request: Request, payload: dict):
        admin_email = require_founder_admin(request)
        st = str(payload.get("status") or "").strip().lower()
        if st not in ("open", "reviewed", "dismissed", "action_taken"):
            raise HTTPException(status_code=400, detail="Invalid report status.")
        notes = str(payload.get("admin_notes") or "").strip()[:1000]
        def _op(conn):
            cur = conn.cursor()
            cur.execute("UPDATE store_reports SET status = %s, admin_notes = %s WHERE id = %s RETURNING id", (st, notes, report_id))
            if not cur.fetchone():
                raise HTTPException(status_code=404, detail="Report not found.")
            log_admin_audit(cur, admin_email, f"report_{st}", "report", str(report_id), notes or f"Status changed to {st}", {}, _client_ip(request))
            conn.commit()
            return {"ok": True, "report_id": report_id, "status": st, "admin_notes": notes}
        return _run_admin_control_db(get_db, "report_update", _op)

    @router.get("/api/admin/control/audit-logs")
    def founder_control_audit_logs(request: Request, q: str = "", page: int = 1, page_size: int = 50):
        require_founder_admin(request)
        search = str(q or "").strip().lower()
        p = max(1, int(page or 1))
        ps = max(1, min(int(page_size or 50), 200))
        offset = (p - 1) * ps
        def _op(conn):
            cur = conn.cursor()
            if search:
                pat = f"%{search}%"
                cur.execute(
                    """
                    SELECT id, admin_email, action_type, target_type, target_id, reason, metadata_json, ip_address, created_at
                    FROM admin_audit_logs
                    WHERE LOWER(action_type) LIKE %s OR LOWER(target_id) LIKE %s OR LOWER(reason) LIKE %s OR LOWER(target_type) LIKE %s OR LOWER(admin_email) LIKE %s
                    ORDER BY created_at DESC, id DESC
                    LIMIT %s OFFSET %s
                    """,
                    (pat, pat, pat, pat, pat, ps, offset),
                )
            else:
                cur.execute(
                    """
                    SELECT id, admin_email, action_type, target_type, target_id, reason, metadata_json, ip_address, created_at
                    FROM admin_audit_logs
                    ORDER BY created_at DESC, id DESC
                    LIMIT %s OFFSET %s
                    """,
                    (ps, offset),
                )
            logs = []
            for r in (cur.fetchall() or []):
                d = _row_dict(r)
                logs.append({
                    "id": int(d.get("id") or 0),
                    "admin_email": _safe_str(d.get("admin_email")),
                    "action_type": _safe_str(d.get("action_type")),
                    "target_type": _safe_str(d.get("target_type")),
                    "target_id": _safe_str(d.get("target_id")),
                    "reason": _safe_str(d.get("reason")),
                    "metadata_json": _safe_str(d.get("metadata_json") or "{}"),
                    "ip_address": _safe_str(d.get("ip_address")),
                    "created_at": _safe_dt(d.get("created_at")),
                })
            return {"ok": True, "logs": logs, "page": p, "page_size": ps}
        return _run_admin_control_db(get_db, "audit_logs", _op)

    return router

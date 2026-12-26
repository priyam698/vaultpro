"""
Live Onboarding Webinars Router (Plus & Pro Exclusive).

Tables:
- webinar_bookings: One live onboarding session per Plus/Pro merchant (unique partial index on LOWER(user_id)).

Features:
- IST (UTC+5:30) slot computation & validation ("4:00 PM IST", "6:00 PM IST", "8:00 PM IST") with >=30 min lead time.
- Threadpool-safe sync handlers + pooled DB connections.
- Full-detail HTML Brevo notifications to Admin and registered Merchant.
"""

from __future__ import annotations

import html
import os
import threading
import urllib.parse
from datetime import date, datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from fastapi import APIRouter, BackgroundTasks, HTTPException, Request
from fastapi.responses import JSONResponse

from services.cart_recovery_worker import is_brevo_configured, send_brevo_recovery_email

IST_TZ = timezone(timedelta(hours=5, minutes=30))
WEBINAR_SLOTS: Tuple[str, ...] = ("4:00 PM IST", "6:00 PM IST", "8:00 PM IST")
SLOT_TIME_MAP: Dict[str, Tuple[int, int]] = {
    "4:00 PM IST": (16, 0),
    "6:00 PM IST": (18, 0),
    "8:00 PM IST": (20, 0),
}
ELIGIBLE_TIERS = {"plus", "creator", "pro"}

_DB_INIT_LOCK = threading.Lock()
_DB_INIT_DONE = False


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


def init_webinars_db(get_db_fn: Callable) -> None:
    """Idempotently creates/migrates webinar_bookings & partial unique index ONCE per process."""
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
            CREATE TABLE IF NOT EXISTS webinar_bookings (
                id SERIAL PRIMARY KEY,
                user_id TEXT NOT NULL,
                merchant_email TEXT NOT NULL,
                merchant_name TEXT,
                plan_tier TEXT NOT NULL,
                store_name TEXT,
                store_handle TEXT,
                webinar_date DATE NOT NULL,
                time_slot TEXT NOT NULL,
                status TEXT DEFAULT 'scheduled',
                admin_notified BOOLEAN DEFAULT FALSE,
                created_at TIMESTAMPTZ DEFAULT NOW()
            );
            """,
            "ALTER TABLE webinar_bookings ADD COLUMN IF NOT EXISTS merchant_name TEXT;",
            "ALTER TABLE webinar_bookings ADD COLUMN IF NOT EXISTS store_name TEXT;",
            "ALTER TABLE webinar_bookings ADD COLUMN IF NOT EXISTS store_handle TEXT;",
            "ALTER TABLE webinar_bookings ADD COLUMN IF NOT EXISTS status TEXT DEFAULT 'scheduled';",
            "ALTER TABLE webinar_bookings ADD COLUMN IF NOT EXISTS admin_notified BOOLEAN DEFAULT FALSE;",
            "ALTER TABLE webinar_bookings ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ DEFAULT NOW();",
            """
            CREATE UNIQUE INDEX IF NOT EXISTS idx_webinar_one_per_merchant
            ON webinar_bookings (LOWER(user_id))
            WHERE COALESCE(status, 'scheduled') != 'cancelled';
            """,
            "CREATE INDEX IF NOT EXISTS idx_webinar_date_slot ON webinar_bookings (webinar_date, time_slot);",
        ]
        for stmt in stmts:
            try:
                cur.execute(stmt)
                conn.commit()
            except Exception as ex:
                conn.rollback()
                print(f"[WEBINARS MIGRATION NOTICE]: {ex}", flush=True)
        cur.close()
        print("[WEBINARS DB]: Schema verified.", flush=True)
    except Exception as e:
        print(f"[WEBINARS DB INIT NOTICE]: {e}", flush=True)
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass


def normalize_webinar_tier(raw_tier: Any) -> str:
    s = str(raw_tier or "free").strip().lower()
    for candidate in ("pro", "creator", "plus", "essential", "lite", "micro"):
        if candidate in s:
            return candidate
    return "free"


def is_webinar_eligible_tier(raw_tier: Any) -> bool:
    return normalize_webinar_tier(raw_tier) in ELIGIBLE_TIERS


def get_ist_now(now_override: Optional[datetime] = None) -> datetime:
    if now_override is not None:
        if now_override.tzinfo is None:
            return now_override.replace(tzinfo=IST_TZ)
        return now_override.astimezone(IST_TZ)
    return datetime.now(IST_TZ)


def get_ist_schedule_info(now_override: Optional[datetime] = None) -> Dict[str, Any]:
    now_ist = get_ist_now(now_override)
    today_ist = now_ist.date()
    cutoff = now_ist + timedelta(minutes=30)
    avail_today: List[str] = []
    for slot in WEBINAR_SLOTS:
        hh, mm = SLOT_TIME_MAP[slot]
        slot_dt = datetime(today_ist.year, today_ist.month, today_ist.day, hh, mm, tzinfo=IST_TZ)
        if slot_dt >= cutoff:
            avail_today.append(slot)
    min_date = today_ist if avail_today else (today_ist + timedelta(days=1))
    max_date = today_ist + timedelta(days=30)
    return {
        "today_ist": today_ist.isoformat(),
        "min_date_ist": min_date.isoformat(),
        "max_date_ist": max_date.isoformat(),
        "available_slots_today": avail_today,
        "now_ist_label": now_ist.strftime("%Y-%m-%d %I:%M %p IST"),
    }


def validate_webinar_date_and_slot(
    webinar_date_raw: Any,
    time_slot_raw: Any,
    now_override: Optional[datetime] = None,
) -> Tuple[date, str]:
    slot = str(time_slot_raw or "").strip().upper()
    # Canonicalize spacing cleanly ("4:00 PM IST" / "4:00 pm ist")
    matched_slot = next((s for s in WEBINAR_SLOTS if s.upper() == slot), "")
    if not matched_slot:
        raise HTTPException(
            status_code=400,
            detail="Please choose a valid IST webinar time slot: 4:00 PM IST, 6:00 PM IST, or 8:00 PM IST.",
        )

    date_str = str(webinar_date_raw or "").strip()[:10]
    try:
        chosen_date = date.fromisoformat(date_str)
    except Exception:
        raise HTTPException(status_code=400, detail="Please enter a valid webinar date (YYYY-MM-DD).")

    now_ist = get_ist_now(now_override)
    today_ist = now_ist.date()
    max_date = today_ist + timedelta(days=30)

    if chosen_date < today_ist:
        raise HTTPException(status_code=400, detail="Webinar date cannot be in the past.")
    if chosen_date > max_date:
        raise HTTPException(status_code=400, detail="Webinar dates can be booked up to 30 days in advance.")

    if chosen_date == today_ist:
        hh, mm = SLOT_TIME_MAP[matched_slot]
        slot_dt = datetime(chosen_date.year, chosen_date.month, chosen_date.day, hh, mm, tzinfo=IST_TZ)
        if slot_dt < (now_ist + timedelta(minutes=30)):
            raise HTTPException(
                status_code=400,
                detail=f"The {matched_slot} slot for today has already passed or starts within 30 minutes. Please select a later slot or tomorrow's date.",
            )

    return chosen_date, matched_slot


def compute_booking_window_ist(webinar_date_val: Any, time_slot_raw: Any) -> Tuple[Optional[datetime], Optional[datetime]]:
    """Computes exact IST start and +2 hour finish timestamps from webinar_date and time_slot."""
    d_obj: Optional[date] = None
    if isinstance(webinar_date_val, datetime):
        d_obj = webinar_date_val.date()
    elif isinstance(webinar_date_val, date):
        d_obj = webinar_date_val
    else:
        ds = str(webinar_date_val or "").strip()[:10]
        if ds:
            try:
                d_obj = date.fromisoformat(ds)
            except Exception:
                d_obj = None
    if d_obj is None:
        return None, None

    slot_upper = str(time_slot_raw or "").strip().upper()
    hh_mm: Optional[Tuple[int, int]] = None
    for slot_label, pair in SLOT_TIME_MAP.items():
        if slot_label.upper() == slot_upper:
            hh_mm = pair
            break
    if hh_mm is None:
        return None, None

    slot_start_ist = datetime(d_obj.year, d_obj.month, d_obj.day, hh_mm[0], hh_mm[1], tzinfo=IST_TZ)
    finish_at_ist = slot_start_ist + timedelta(hours=2)
    return slot_start_ist, finish_at_ist


def _serialize_booking(row: Optional[Dict[str, Any]], now_override: Optional[datetime] = None) -> Optional[Dict[str, Any]]:
    if not row:
        return None
    wdate = row.get("webinar_date")
    slot = str(row.get("time_slot") or "")
    status_val = str(row.get("status") or "scheduled").strip().lower()
    slot_start_ist, finish_at_ist = compute_booking_window_ist(wdate, slot)
    now_ist = get_ist_now(now_override)
    passed_finish = bool(finish_at_ist is not None and now_ist >= finish_at_ist)
    is_finished = status_val == "finished" or (status_val != "cancelled" and passed_finish)
    if is_finished and status_val == "scheduled":
        status_val = "finished"
    return {
        "id": int(row["id"]) if row.get("id") is not None else None,
        "user_id": str(row.get("user_id") or ""),
        "merchant_email": str(row.get("merchant_email") or ""),
        "merchant_name": str(row.get("merchant_name") or ""),
        "plan_tier": str(row.get("plan_tier") or "").upper(),
        "store_name": str(row.get("store_name") or ""),
        "store_handle": str(row.get("store_handle") or ""),
        "webinar_date": wdate.isoformat() if hasattr(wdate, "isoformat") else str(wdate or "")[:10],
        "time_slot": slot,
        "status": status_val,
        "is_finished": is_finished,
        "slot_start_iso": slot_start_ist.isoformat() if slot_start_ist else None,
        "finish_at_iso": finish_at_ist.isoformat() if finish_at_ist else None,
        "admin_notified": bool(row.get("admin_notified", False)),
        "created_at": str(row.get("created_at") or "")[:19],
    }


def get_admin_notify_email() -> str:
    return (
        os.getenv("WEBINAR_NOTIFY_EMAIL", "").strip()
        or os.getenv("ADMIN_EMAIL", "").strip()
        or "priyamrana069@gmail.com"
    )


def render_admin_webinar_email_html(booking: Dict[str, Any], live_store_url: str, requested_at_ist: str) -> str:
    safe_name = html.escape(str(booking.get("merchant_name") or "Zephyr Merchant"))
    safe_email = html.escape(str(booking.get("merchant_email") or ""))
    safe_uid = html.escape(str(booking.get("user_id") or ""))
    safe_tier = html.escape(str(booking.get("plan_tier") or "").title())
    safe_store = html.escape(str(booking.get("store_name") or "Not created yet"))
    safe_handle = html.escape(str(booking.get("store_handle") or "—"))
    safe_url = html.escape(str(live_store_url or ""), quote=True)
    safe_url_txt = html.escape(str(live_store_url or "—"))
    safe_date = html.escape(str(booking.get("webinar_date") or ""))
    safe_slot = html.escape(str(booking.get("time_slot") or ""))
    safe_bid = html.escape(str(booking.get("id") or ""))
    safe_ts = html.escape(str(requested_at_ist or ""))

    store_link_cell = (
        f'<a href="{safe_url}" style="color:#4f46e5;font-weight:700;text-decoration:none;">{safe_url_txt}</a>'
        if live_store_url
        else '<span style="color:#64748b;">No published storefront yet</span>'
    )

    return f"""<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:0;background:#f6f5ff;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;color:#0f172a;">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#f6f5ff;padding:24px 12px;">
    <tr>
      <td align="center">
        <table role="presentation" width="580" cellpadding="0" cellspacing="0" border="0" style="max-width:580px;width:100%;background:#ffffff;border:1px solid #e2e8f0;border-radius:18px;overflow:hidden;">
          <tr>
            <td style="background:#0e0b2b;padding:20px 24px;color:#ffffff;">
              <div style="font-size:11px;letter-spacing:0.08em;text-transform:uppercase;color:#a5b4fc;font-weight:700;">Zephyr Live Onboarding</div>
              <div style="font-size:19px;font-weight:900;margin-top:4px;color:#ffffff;">New Live Webinar Request (#{safe_bid})</div>
            </td>
          </tr>
          <tr>
            <td style="padding:22px 24px;">
              <div style="background:#eef2ff;border:1px solid #c7d2fe;border-radius:12px;padding:14px 16px;margin-bottom:18px;">
                <div style="font-size:11px;font-weight:800;text-transform:uppercase;color:#3730a3;">Requested Session Schedule (IST)</div>
                <div style="font-size:18px;font-weight:900;color:#0f172a;margin-top:4px;">{safe_date} &bull; {safe_slot}</div>
                <div style="font-size:12px;font-weight:700;color:#312e81;margin-top:4px;">Duration: 45–60 minutes &bull; 1-on-1 Live Onboarding Session</div>
                <div style="font-size:12px;color:#4338ca;margin-top:2px;">Send the joining link to <strong>{safe_email}</strong> at least 30 minutes prior.</div>
              </div>
              <table role="presentation" width="100%" cellpadding="6" cellspacing="0" border="0" style="font-size:13px;border-collapse:collapse;">
                <tr style="border-bottom:1px solid #f1f5f9;"><td style="color:#64748b;width:170px;font-weight:700;">Booking ID</td><td style="color:#0f172a;font-family:monospace;font-weight:700;">#{safe_bid}</td></tr>
                <tr style="border-bottom:1px solid #f1f5f9;"><td style="color:#64748b;font-weight:700;">Merchant Name</td><td style="color:#0f172a;font-weight:700;">{safe_name}</td></tr>
                <tr style="border-bottom:1px solid #f1f5f9;"><td style="color:#64748b;font-weight:700;">Registered Email</td><td style="color:#0f172a;font-weight:700;">{safe_email}</td></tr>
                <tr style="border-bottom:1px solid #f1f5f9;"><td style="color:#64748b;font-weight:700;">User ID</td><td style="color:#334155;font-family:monospace;font-size:12px;">{safe_uid}</td></tr>
                <tr style="border-bottom:1px solid #f1f5f9;"><td style="color:#64748b;font-weight:700;">Plan Tier</td><td style="color:#4338ca;font-weight:800;">{safe_tier}</td></tr>
                <tr style="border-bottom:1px solid #f1f5f9;"><td style="color:#64748b;font-weight:700;">Store Name</td><td style="color:#0f172a;font-weight:700;">{safe_store}</td></tr>
                <tr style="border-bottom:1px solid #f1f5f9;"><td style="color:#64748b;font-weight:700;">Store Handle</td><td style="color:#0f172a;font-family:monospace;">@{safe_handle}</td></tr>
                <tr style="border-bottom:1px solid #f1f5f9;"><td style="color:#64748b;font-weight:700;">Live Storefront URL</td><td>{store_link_cell}</td></tr>
                <tr style="border-bottom:1px solid #f1f5f9;"><td style="color:#64748b;font-weight:700;">Webinar Date</td><td style="color:#0f172a;font-weight:700;">{safe_date}</td></tr>
                <tr style="border-bottom:1px solid #f1f5f9;"><td style="color:#64748b;font-weight:700;">Selected Time Slot</td><td style="color:#0f172a;font-weight:700;">{safe_slot}</td></tr>
                <tr><td style="color:#64748b;font-weight:700;">Requested At (IST)</td><td style="color:#475569;font-family:monospace;font-size:12px;">{safe_ts}</td></tr>
              </table>
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>"""


def render_merchant_webinar_email_html(booking: Dict[str, Any]) -> str:
    safe_name = html.escape(str(booking.get("merchant_name") or "Creator"))
    safe_date = html.escape(str(booking.get("webinar_date") or ""))
    safe_slot = html.escape(str(booking.get("time_slot") or ""))
    safe_email = html.escape(str(booking.get("merchant_email") or ""))
    safe_tier = html.escape(str(booking.get("plan_tier") or "").title())

    return f"""<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:0;background:#f6f5ff;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;color:#0f172a;">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#f6f5ff;padding:24px 12px;">
    <tr>
      <td align="center">
        <table role="presentation" width="560" cellpadding="0" cellspacing="0" border="0" style="max-width:560px;width:100%;background:#ffffff;border:1px solid #e2e8f0;border-radius:18px;overflow:hidden;">
          <tr>
            <td style="background:#0e0b2b;padding:20px 24px;color:#ffffff;">
              <div style="font-size:11px;letter-spacing:0.08em;text-transform:uppercase;color:#a5b4fc;font-weight:700;">Zephyr {safe_tier} Onboarding</div>
              <div style="font-size:18px;font-weight:900;margin-top:4px;color:#ffffff;">Your Live Webinar Session is Scheduled!</div>
            </td>
          </tr>
          <tr>
            <td style="padding:24px;">
              <p style="margin:0 0 14px;font-size:14px;line-height:1.6;color:#334155;">Hi {safe_name},</p>
              <p style="margin:0 0 16px;font-size:14px;line-height:1.6;color:#334155;">Your complimentary live onboarding webinar (<strong>45–60 minutes</strong> with a personal Zephyr representative) is confirmed for:</p>
              <div style="background:#ecfdf5;border:1px solid #86efac;border-radius:14px;padding:16px;margin:16px 0;text-align:center;">
                <div style="font-size:11px;font-weight:800;text-transform:uppercase;color:#047857;">Confirmed Schedule &bull; 45–60 Minutes</div>
                <div style="font-size:20px;font-weight:900;color:#065f46;margin-top:4px;">{safe_date} &bull; {safe_slot}</div>
              </div>
              <p style="margin:16px 0 0;font-size:13px;line-height:1.6;color:#475569;"><strong>Important:</strong> Webinar link will be sent to your registered email (<strong>{safe_email}</strong>) 30 minutes before starting the webinar.</p>
              <div style="background:#fffbeb;border:1px solid #fde68a;border-radius:12px;padding:12px 14px;margin-top:14px;font-size:12px;line-height:1.6;color:#78350f;">
                <strong>Note:</strong> If you want to reschedule your webinar, send an email to <a href="mailto:priyamrana069@gmail.com" style="color:#3730a3;font-weight:700;text-decoration:underline;">priyamrana069@gmail.com</a> with all your account details.
              </div>
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>"""


def _public_base_url(request: Request) -> str:
    xf_proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip()
    xf_host = (request.headers.get("x-forwarded-host") or request.headers.get("host") or "").split(",")[0].strip()
    if xf_host:
        proto = xf_proto or request.url.scheme or "https"
        return f"{proto}://{xf_host}".rstrip("/")
    return str(request.base_url).rstrip("/")


def create_webinars_router(deps: Dict[str, Any]) -> APIRouter:
    router = APIRouter(tags=["webinars"])
    get_db = deps["get_db"]
    resolve_user = deps["resolve_user"]
    ident_keys_fn = deps["ident_keys"]
    get_user_entitlements_fn = deps["get_user_entitlements"]

    def _get_existing_booking(conn, cur, ident_keys: List[str]) -> Optional[Dict[str, Any]]:
        cur.execute(
            """
            SELECT * FROM webinar_bookings
            WHERE LOWER(user_id) = ANY(%s)
              AND COALESCE(status, 'scheduled') != 'cancelled'
            ORDER BY created_at DESC, id DESC
            LIMIT 1
            """,
            (ident_keys,),
        )
        row = _row_to_dict(cur, cur.fetchone())
        if not row:
            return None

        cur_status = str(row.get("status") or "scheduled").strip().lower()
        _, finish_at_ist = compute_booking_window_ist(row.get("webinar_date"), row.get("time_slot"))
        now_ist = get_ist_now()
        if cur_status == "scheduled" and finish_at_ist is not None and now_ist >= finish_at_ist:
            if row.get("id") is not None:
                cur.execute(
                    "UPDATE webinar_bookings SET status = 'finished' WHERE id = %s",
                    (int(row["id"]),),
                )
                conn.commit()
            row["status"] = "finished"

        return _serialize_booking(row, now_override=now_ist)

    @router.get("/api/webinars/status")
    def get_webinar_status(request: Request, user_id: Optional[str] = None):
        user_dict = resolve_user(request, user_id)
        ident_keys = ident_keys_fn(user_dict, user_id or "")
        ent = get_user_entitlements_fn(user_dict)
        plan_tier = normalize_webinar_tier(ent.get("tier"))
        eligible = is_webinar_eligible_tier(plan_tier)
        sched = get_ist_schedule_info()

        conn = get_db()
        cur = conn.cursor()
        try:
            existing = _get_existing_booking(conn, cur, ident_keys)
        finally:
            conn.close()

        return {
            "eligible": eligible,
            "plan_tier": plan_tier,
            "slots": list(WEBINAR_SLOTS),
            "existing_booking": existing,
            **sched,
        }

    @router.post("/api/webinars/book")
    def book_webinar(request: Request, payload: dict, background_tasks: BackgroundTasks):
        user_dict = resolve_user(request, payload.get("user_id"))
        uid = str(user_dict["user_id"])
        ident_keys = ident_keys_fn(user_dict, str(payload.get("user_id") or ""))
        ent = get_user_entitlements_fn(user_dict)
        plan_tier = normalize_webinar_tier(ent.get("tier"))

        if not is_webinar_eligible_tier(plan_tier):
            raise HTTPException(
                status_code=403,
                detail="Live onboarding webinars are exclusive to Plus and Pro subscribers.",
            )

        chosen_date, matched_slot = validate_webinar_date_and_slot(
            payload.get("webinar_date"),
            payload.get("time_slot"),
        )

        merchant_email = str(user_dict.get("email") or "").strip().lower()
        if not merchant_email or "@" not in merchant_email:
            raise HTTPException(status_code=400, detail="A verified registered email is required to book a webinar.")

        base = _public_base_url(request)
        conn = get_db()
        cur = conn.cursor()
        booking_out: Optional[Dict[str, Any]] = None
        store_handle = ""
        store_name = ""
        try:
            existing = _get_existing_booking(conn, cur, ident_keys)
            if existing:
                return JSONResponse(
                    status_code=409,
                    content={
                        "detail": "You have already booked your live onboarding webinar.",
                        "existing_booking": existing,
                    },
                )

            cur.execute(
                """
                SELECT handle, display_name
                FROM creator_stores
                WHERE LOWER(user_id::text) = ANY(%s)
                ORDER BY updated_at DESC NULLS LAST
                LIMIT 1
                """,
                (ident_keys,),
            )
            cs = _row_to_dict(cur, cur.fetchone())
            store_handle = str(cs.get("handle") or "").strip().lstrip("@")
            store_name = str(
                cs.get("display_name")
                or user_dict.get("brand_title")
                or (f"@{store_handle}" if store_handle else "")
            ).strip()
            merchant_name = str(
                user_dict.get("brand_title")
                or store_name
                or merchant_email.split("@")[0]
            ).strip()[:120]

            try:
                cur.execute(
                    """
                    INSERT INTO webinar_bookings (
                        user_id, merchant_email, merchant_name, plan_tier,
                        store_name, store_handle, webinar_date, time_slot, status, admin_notified
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 'scheduled', FALSE)
                    RETURNING *
                    """,
                    (
                        uid,
                        merchant_email,
                        merchant_name,
                        plan_tier,
                        store_name,
                        store_handle,
                        chosen_date,
                        matched_slot,
                    ),
                )
            except Exception:
                conn.rollback()
                existing_after = _get_existing_booking(conn, cur, ident_keys)
                if existing_after:
                    return JSONResponse(
                        status_code=409,
                        content={
                            "detail": "You have already booked your live onboarding webinar.",
                            "existing_booking": existing_after,
                        },
                    )
                raise

            inserted = _row_to_dict(cur, cur.fetchone())
            conn.commit()
            booking_out = _serialize_booking(inserted)
        finally:
            conn.close()

        live_store_url = f"{base}/store/@{urllib.parse.quote(store_handle)}" if store_handle else ""
        req_ts_ist = get_ist_now().strftime("%Y-%m-%d %I:%M:%S %p IST")
        admin_to = get_admin_notify_email()
        subj_admin = (
            f"[Zephyr Webinar Request] {booking_out['merchant_name'] or merchant_email} "
            f"({plan_tier.title()}) — {booking_out['webinar_date']} at {matched_slot}"
        )
        admin_html = render_admin_webinar_email_html(booking_out, live_store_url, req_ts_ist)
        merch_html = render_merchant_webinar_email_html(booking_out)

        # Dispatch admin + merchant notifications asynchronously via FastAPI BackgroundTasks (instant <200ms response!)
        def _send_emails_worker():
            ok_adm = False
            try:
                if is_brevo_configured():
                    ok_adm, _ = send_brevo_recovery_email(admin_to, subj_admin, admin_html, store_name="Zephyr Onboarding")
                    send_brevo_recovery_email(
                        merchant_email,
                        f"Webinar Confirmed (45–60 min): {booking_out['webinar_date']} at {matched_slot}",
                        merch_html,
                        store_name="Zephyr Onboarding",
                    )
            except Exception as ex:
                print(f"[WEBINAR EMAIL NOTICE]: {ex}", flush=True)
            if ok_adm and booking_out.get("id") is not None:
                c2 = None
                try:
                    c2 = get_db()
                    cur2 = c2.cursor()
                    cur2.execute(
                        "UPDATE webinar_bookings SET admin_notified = TRUE WHERE id = %s",
                        (int(booking_out["id"]),),
                    )
                    c2.commit()
                    booking_out["admin_notified"] = True
                except Exception:
                    if c2:
                        try:
                            c2.rollback()
                        except Exception:
                            pass
                finally:
                    if c2:
                        try:
                            c2.close()
                        except Exception:
                            pass

        background_tasks.add_task(_send_emails_worker)

        return {
            "ok": True,
            "duration_label": "45–60 minutes",
            "message": "Webinar link will be sent to your registered email 30 minutes before starting the webinar.",
            "booking": booking_out,
        }

    return router

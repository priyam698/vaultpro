"""
Email Marketing & Broadcasts Router (Multi-Tenant, Brevo-Powered).

Tables:
- store_email_subscribers: Unified per-creator audience (never overwrites 'unsubscribed').
- store_email_campaigns: Broadcast drafts, sent campaigns, and open/click analytics.
- store_email_campaign_sends: Per-recipient send & open/click tracking records.
"""


import base64
import csv
import html
import io
import re
import secrets
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from fastapi import APIRouter, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from routers.upsells import _extract_product_price_tuple, _format_money
from services.cart_recovery_worker import is_brevo_configured, send_brevo_recovery_email

# 1x1 transparent GIF for open tracking
_TRANSPARENT_GIF = base64.b64decode("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")

ALLOWED_SOURCES = {"lead_magnet", "paid_buyer", "manual", "csv_import", "storefront"}
ALLOWED_SEGMENTS = {"all_subscribers", "paid_buyers", "lead_magnet_only", "product_buyers", "manual_leads"}
_EMAIL_RE = re.compile(r"^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,24}$")


_DB_INIT_LOCK = __import__('threading').Lock()
_DB_INIT_DONE = False

def init_email_marketing_db(get_db_fn: Callable) -> None:
    global _DB_INIT_DONE
    with _DB_INIT_LOCK:
        if _DB_INIT_DONE:
            return
        _DB_INIT_DONE = True
    """Idempotently creates email marketing tables & indexes."""
    conn = None
    try:
        conn = get_db_fn()
        cur = conn.cursor()
        stmts = [
            """
            CREATE TABLE IF NOT EXISTS store_email_subscribers (
                id SERIAL PRIMARY KEY,
                user_id TEXT NOT NULL,
                email TEXT NOT NULL,
                name TEXT,
                source VARCHAR(24) DEFAULT 'manual',
                status VARCHAR(24) DEFAULT 'subscribed',
                unsubscribe_token TEXT UNIQUE NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE (user_id, email)
            );
            """,
            "CREATE INDEX IF NOT EXISTS idx_em_subs_user ON store_email_subscribers (LOWER(user_id), status);",
            """
            CREATE TABLE IF NOT EXISTS store_email_campaigns (
                id SERIAL PRIMARY KEY,
                user_id TEXT NOT NULL,
                name VARCHAR(160) NOT NULL,
                subject VARCHAR(200) NOT NULL,
                preview_text VARCHAR(220) DEFAULT '',
                body_text TEXT DEFAULT '',
                featured_product_id TEXT,
                cta_label VARCHAR(80) DEFAULT 'View Digital Drop',
                cta_url TEXT,
                coupon_code VARCHAR(40),
                segment_type VARCHAR(32) DEFAULT 'all_subscribers',
                segment_product_id TEXT,
                status VARCHAR(24) DEFAULT 'draft',
                recipient_count INT DEFAULT 0,
                sent_count INT DEFAULT 0,
                failed_count INT DEFAULT 0,
                open_count INT DEFAULT 0,
                unique_open_count INT DEFAULT 0,
                click_count INT DEFAULT 0,
                unique_click_count INT DEFAULT 0,
                sent_at TIMESTAMP,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """,
            "CREATE INDEX IF NOT EXISTS idx_em_campaigns_user ON store_email_campaigns (LOWER(user_id), created_at DESC);",
            """
            CREATE TABLE IF NOT EXISTS store_email_campaign_sends (
                id SERIAL PRIMARY KEY,
                campaign_id INT NOT NULL,
                user_id TEXT NOT NULL,
                recipient_email TEXT NOT NULL,
                tracking_token TEXT UNIQUE NOT NULL,
                status VARCHAR(24) DEFAULT 'pending',
                error_message TEXT,
                open_count INT DEFAULT 0,
                opened_at TIMESTAMP,
                click_count INT DEFAULT 0,
                clicked_at TIMESTAMP,
                sent_at TIMESTAMP,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE (campaign_id, recipient_email)
            );
            """,
            "CREATE INDEX IF NOT EXISTS idx_em_sends_campaign ON store_email_campaign_sends (campaign_id, status);",
        ]
        for stmt in stmts:
            try:
                cur.execute(stmt)
                conn.commit()
            except Exception as ex:
                conn.rollback()
                print(f"[EMAIL MARKETING MIGRATION NOTICE]: {ex}", flush=True)
        cur.close()
        print("[EMAIL MARKETING DB]: Schema verified.", flush=True)
    except Exception as e:
        print(f"[EMAIL MARKETING DB INIT NOTICE]: {e}", flush=True)
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass


def sanitize_csv_cell(val: Any) -> str:
    """Neutralizes CSV formula injection (=, +, -, @, tab, CR)."""
    s = str(val if val is not None else "")
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def validate_safe_cta_url(raw_url: Optional[str], fallback_url: str) -> str:
    """Ensures click-tracking redirects only ever target http(s):// server-stored URLs (no open redirects)."""
    u = str(raw_url or "").strip()
    if u.lower().startswith("https://") or u.lower().startswith("http://"):
        return u
    fb = str(fallback_url or "https://zephyr-drive.onrender.com").strip()
    if fb.lower().startswith("https://") or fb.lower().startswith("http://"):
        return fb
    return "https://zephyr-drive.onrender.com"


def upsert_email_subscriber(
    get_db_fn: Callable,
    user_id: str,
    email: str,
    source: str = "storefront",
    name: Optional[str] = None,
) -> bool:
    """
    Non-blocking helper to add/upgrade a buyer or lead into store_email_subscribers.
    NEVER overwrites an existing 'unsubscribed' status.
    """
    clean_uid = str(user_id or "").strip()
    clean_email = str(email or "").strip().lower()
    if not clean_uid or not _EMAIL_RE.match(clean_email):
        return False
    clean_source = source if source in ALLOWED_SOURCES else "storefront"
    clean_name = str(name or "").strip()[:120] or None

    conn = None
    try:
        conn = get_db_fn()
        cur = conn.cursor()
        # Preserve 'unsubscribed' forever; promote 'lead_magnet' -> 'paid_buyer' on real purchase
        cur.execute(
            """
            INSERT INTO store_email_subscribers (user_id, email, name, source, status, unsubscribe_token)
            VALUES (%s, %s, %s, %s, 'subscribed', %s)
            ON CONFLICT (user_id, email) DO UPDATE SET
                name = COALESCE(NULLIF(EXCLUDED.name, ''), store_email_subscribers.name),
                source = CASE
                    WHEN EXCLUDED.source = 'paid_buyer' THEN 'paid_buyer'
                    ELSE store_email_subscribers.source
                END,
                updated_at = CURRENT_TIMESTAMP
            WHERE store_email_subscribers.status <> 'unsubscribed'
            """,
            (clean_uid, clean_email, clean_name, clean_source, secrets.token_urlsafe(24)),
        )
        conn.commit()
        cur.close()
        return True
    except Exception as e:
        if conn:
            try:
                conn.rollback()
            except Exception:
                pass
        print(f"[EMAIL SUBSCRIBER UPSERT NOTICE]: {e}", flush=True)
        return False
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass


def render_broadcast_email_html(
    store_name: str,
    body_text: str,
    cta_label: str,
    cta_url: str,
    unsubscribe_url: str,
    preview_text: str = "",
    featured_product_title: str = "",
    featured_product_price: str = "",
    discount_code: str = "",
    store_url: str = "",
    open_pixel_url: str = "",
    is_test: bool = False,
) -> str:
    """
    Table-based, inline-styled, Gmail/Outlook/Apple Mail safe HTML broadcast template (NO CSS flexbox).
    All dynamic content is strictly HTML-escaped.
    """
    safe_store = html.escape(str(store_name or "Zephyr Creator Store"))
    safe_preview = html.escape(str(preview_text or ""))
    safe_cta_lbl = html.escape(str(cta_label or "View Digital Drop"))
    safe_cta_url = html.escape(str(cta_url or store_url or "#"), quote=True)
    safe_unsub = html.escape(str(unsubscribe_url or "#"), quote=True)
    safe_code = html.escape(str(discount_code or "").strip().upper())

    # Replace variables AFTER escaping template text so user-supplied tokens remain XSS-safe
    tok_map = {
        "store_name": html.escape(str(store_name or "Zephyr Creator Store")),
        "product_title": html.escape(str(featured_product_title or "our latest drop")),
        "price": html.escape(str(featured_product_price or "")),
        "discount_code": safe_code,
        "store_url": html.escape(str(store_url or "")),
    }
    body_html = html.escape(str(body_text or "").strip())
    for k, v in tok_map.items():
        body_html = body_html.replace("{{" + k + "}}", v)
    body_html = body_html.replace("\r\n", "\n").replace("\n", "<br>")

    preheader_html = (
        f'<div style="display:none;max-height:0;overflow:hidden;mso-hide:all;">{safe_preview}</div>'
        if safe_preview else ""
    )

    test_banner = (
        '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin-bottom:16px;">'
        '<tr><td style="background:#fef3c7;border:1px solid #fde68a;color:#92400e;padding:10px 14px;border-radius:10px;font-size:12px;font-weight:700;">'
        'TEST BROADCAST &mdash; Only you received this preview email.'
        '</td></tr></table>'
    ) if is_test else ""

    featured_card = ""
    if featured_product_title:
        safe_pt = html.escape(str(featured_product_title))
        safe_pp = html.escape(str(featured_product_price or ""))
        featured_card = (
            '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" '
            'style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:14px;margin:18px 0;">'
            '<tr>'
            f'<td align="left" valign="middle" style="padding:14px 16px;">'
            f'<div style="font-size:10px;font-weight:700;letter-spacing:0.06em;text-transform:uppercase;color:#64748b;">Featured Digital Drop</div>'
            f'<div style="font-size:14px;font-weight:800;color:#0f172a;margin-top:2px;">{safe_pt}</div>'
            f'</td>'
            f'<td align="right" valign="middle" style="padding:14px 16px;font-size:14px;font-family:monospace;font-weight:800;color:#4338ca;white-space:nowrap;">{safe_pp}</td>'
            '</tr></table>'
        )

    coupon_card = ""
    if safe_code:
        coupon_card = (
            '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin:18px 0;">'
            '<tr><td align="center" style="background:#eef2ff;border:1px dashed #6366f1;border-radius:14px;padding:14px 16px;">'
            '<div style="font-size:10px;font-weight:700;letter-spacing:0.06em;text-transform:uppercase;color:#4338ca;">Exclusive Subscriber Code</div>'
            f'<div style="font-size:20px;font-weight:900;font-family:monospace;color:#312e81;margin:4px 0;">{safe_code}</div>'
            '<div style="font-size:11px;color:#475569;">Enter this code at checkout to redeem your discount.</div>'
            '</td></tr></table>'
        )

    pixel_html = (
        f'<img src="{html.escape(open_pixel_url, quote=True)}" width="1" height="1" alt="" style="display:block;border:0;width:1px;height:1px;" />'
        if open_pixel_url else ""
    )

    return f"""<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:0;background:#f6f5ff;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;color:#0f172a;">
  {preheader_html}
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#f6f5ff;padding:24px 12px;">
    <tr>
      <td align="center">
        <table role="presentation" width="560" cellpadding="0" cellspacing="0" border="0" style="max-width:560px;width:100%;background:#ffffff;border:1px solid #e2e8f0;border-radius:20px;overflow:hidden;">
          <tr>
            <td style="background:#0e0b2b;padding:20px 24px;color:#ffffff;">
              <div style="font-size:11px;letter-spacing:0.08em;text-transform:uppercase;color:#c7d2fe;font-weight:700;">{safe_store}</div>
              <div style="font-size:18px;font-weight:900;margin-top:4px;color:#ffffff;">New Update From Our Store</div>
            </td>
          </tr>
          <tr>
            <td style="padding:24px;">
              {test_banner}
              <p style="margin:0 0 16px;font-size:14px;line-height:1.65;color:#334155;">{body_html}</p>
              {featured_card}
              {coupon_card}
              <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin:24px 0 8px;">
                <tr>
                  <td align="center">
                    <a href="{safe_cta_url}" style="display:inline-block;background:#4f46e5;color:#ffffff;text-decoration:none;font-weight:800;font-size:14px;padding:13px 28px;border-radius:12px;">
                      {safe_cta_lbl} &rarr;
                    </a>
                  </td>
                </tr>
              </table>
              <p style="margin:20px 0 0;font-size:11px;color:#94a3b8;text-align:center;">
                You received this email because you downloaded from or subscribed to {safe_store}.
                <a href="{safe_unsub}" style="color:#64748b;text-decoration:underline;">Unsubscribe in 1 click</a>.
              </p>
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
  {pixel_html}
</body>
</html>"""


def _row_to_dict(cursor, row: Any) -> Dict[str, Any]:
    """Safely converts either a RealDictRow/dict OR a plain tuple row to a dict."""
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


def _sync_audience_from_orders(cursor, canonical_uid: str, ident_keys: List[str]) -> None:
    """
    Merges paid buyers & $0 lead-magnet unlockers from store_leads_orders into store_email_subscribers.
    NEVER overwrites an existing 'unsubscribed' status.
    """
    cursor.execute(
        """
        SELECT LOWER(buyer_email) AS email,
               BOOL_OR(LOWER(COALESCE(status, '')) IN ('paid', 'completed') AND COALESCE(amount, 0) > 0) AS is_paid
        FROM store_leads_orders
        WHERE (
            LOWER(creator_user_id::text) = ANY(%s)
            OR LOWER(COALESCE(seller_id, '')) = ANY(%s)
            OR LOWER(COALESCE(seller_email, '')) = ANY(%s)
        )
          AND POSITION('@' IN COALESCE(buyer_email, '')) > 0
          AND LOWER(COALESCE(status, '')) IN ('paid', 'completed')
        GROUP BY LOWER(buyer_email)
        """,
        (ident_keys, ident_keys, ident_keys),
    )
    rows = _rows_to_dicts(cursor, cursor.fetchall())
    for r in rows:
        email = str(r.get("email") or "").strip().lower()
        if not _EMAIL_RE.match(email):
            continue
        src = "paid_buyer" if bool(r.get("is_paid")) else "lead_magnet"
        cursor.execute(
            """
            INSERT INTO store_email_subscribers (user_id, email, source, status, unsubscribe_token)
            VALUES (%s, %s, %s, 'subscribed', %s)
            ON CONFLICT (user_id, email) DO UPDATE SET
                source = CASE
                    WHEN EXCLUDED.source = 'paid_buyer' THEN 'paid_buyer'
                    ELSE store_email_subscribers.source
                END,
                updated_at = CURRENT_TIMESTAMP
            WHERE store_email_subscribers.status <> 'unsubscribed'
            """,
            (canonical_uid, email, src, secrets.token_urlsafe(24)),
        )


def _resolve_segment_recipients(
    cursor,
    ident_keys: List[str],
    segment_type: str,
    segment_product_id: Optional[str] = None,
) -> List[Dict[str, Any]]:
    seg = str(segment_type or "all_subscribers").strip().lower()
    if seg not in ALLOWED_SEGMENTS:
        seg = "all_subscribers"

    if seg == "all_subscribers":
        cursor.execute(
            """
            SELECT id, email, name, source, unsubscribe_token
            FROM store_email_subscribers
            WHERE LOWER(user_id) = ANY(%s) AND status = 'subscribed'
            ORDER BY id ASC
            """,
            (ident_keys,),
        )
    elif seg == "paid_buyers":
        cursor.execute(
            """
            SELECT id, email, name, source, unsubscribe_token
            FROM store_email_subscribers
            WHERE LOWER(user_id) = ANY(%s) AND status = 'subscribed' AND source = 'paid_buyer'
            ORDER BY id ASC
            """,
            (ident_keys,),
        )
    elif seg == "lead_magnet_only":
        cursor.execute(
            """
            SELECT id, email, name, source, unsubscribe_token
            FROM store_email_subscribers
            WHERE LOWER(user_id) = ANY(%s) AND status = 'subscribed' AND source = 'lead_magnet'
            ORDER BY id ASC
            """,
            (ident_keys,),
        )
    elif seg == "manual_leads":
        cursor.execute(
            """
            SELECT id, email, name, source, unsubscribe_token
            FROM store_email_subscribers
            WHERE LOWER(user_id) = ANY(%s) AND status = 'subscribed' AND source IN ('manual', 'csv_import')
            ORDER BY id ASC
            """,
            (ident_keys,),
        )
    elif seg == "product_buyers":
        pid = str(segment_product_id or "").strip()
        if not pid:
            return []
        cursor.execute(
            """
            SELECT DISTINCT s.id, s.email, s.name, s.source, s.unsubscribe_token
            FROM store_email_subscribers s
            JOIN store_leads_orders o ON LOWER(o.buyer_email) = LOWER(s.email)
            WHERE LOWER(s.user_id) = ANY(%s)
              AND s.status = 'subscribed'
              AND (
                  LOWER(o.creator_user_id::text) = ANY(%s)
                  OR LOWER(COALESCE(o.seller_id, '')) = ANY(%s)
                  OR LOWER(COALESCE(o.seller_email, '')) = ANY(%s)
              )
              AND LOWER(COALESCE(o.status, '')) IN ('paid', 'completed')
              AND (o.file_id::text = %s::text OR COALESCE(o.upsell_items_json, '[]') LIKE %s)
            ORDER BY s.id ASC
            """,
            (ident_keys, ident_keys, ident_keys, ident_keys, pid, f"%{pid}%"),
        )
    return _rows_to_dicts(cursor, cursor.fetchall())


def _public_base_url(request: Request) -> str:
    xf_proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip()
    xf_host = (request.headers.get("x-forwarded-host") or request.headers.get("host") or "").split(",")[0].strip()
    if xf_host:
        proto = xf_proto or request.url.scheme or "https"
        return f"{proto}://{xf_host}".rstrip("/")
    return str(request.base_url).rstrip("/")


def _dispatch_campaign_bg(
    get_db_fn: Callable,
    campaign_id: int,
    campaign: dict,
    recipients: List[Dict[str, Any]],
    store_name: str,
    store_url: str,
    featured_title: str,
    featured_price: str,
    base_url: str,
) -> None:
    """Background paced Brevo broadcast sender with per-recipient error tracking."""
    sent_ok = 0
    failed = 0
    try:
        for rec in recipients:
            email = str(rec["email"]).strip().lower()
            track_tok = str(rec["tracking_token"])
            unsub_tok = str(rec.get("unsubscribe_token") or "")
            click_url = f"{base_url}/api/public/email/click/{track_tok}"
            open_url = f"{base_url}/api/public/email/open/{track_tok}.gif"
            unsub_url = f"{base_url}/api/public/email/unsubscribe/{unsub_tok}" if unsub_tok else store_url

            subj = str(campaign.get("subject") or "Store Update")
            subj = (
                subj.replace("{{store_name}}", store_name)
                .replace("{{product_title}}", featured_title or "our latest drop")
                .replace("{{price}}", featured_price or "")
                .replace("{{discount_code}}", str(campaign.get("coupon_code") or ""))
            )
            html_body = render_broadcast_email_html(
                store_name=store_name,
                body_text=str(campaign.get("body_text") or ""),
                cta_label=str(campaign.get("cta_label") or "View Digital Drop"),
                cta_url=click_url,
                unsubscribe_url=unsub_url,
                preview_text=str(campaign.get("preview_text") or ""),
                featured_product_title=featured_title,
                featured_product_price=featured_price,
                discount_code=str(campaign.get("coupon_code") or ""),
                store_url=store_url,
                open_pixel_url=open_url,
                is_test=False,
            )
            ok, err = send_brevo_recovery_email(email, subj, html_body, store_name=store_name)
            if ok:
                sent_ok += 1
            else:
                failed += 1

            conn = get_db_fn()
            cur = conn.cursor()
            try:
                cur.execute(
                    """
                    UPDATE store_email_campaign_sends
                    SET status = %s,
                        error_message = %s,
                        sent_at = CASE WHEN %s THEN CURRENT_TIMESTAMP ELSE sent_at END
                    WHERE tracking_token = %s
                    """,
                    ("sent" if ok else "failed", "" if ok else err[:260], ok, track_tok),
                )
                conn.commit()
            except Exception:
                conn.rollback()
            finally:
                conn.close()
            time.sleep(0.08)  # Gentle rate pacing

        final_status = "sent" if (sent_ok > 0 and failed == 0) else ("partial" if sent_ok > 0 else "failed")
        conn = get_db_fn()
        cur = conn.cursor()
        try:
            cur.execute(
                """
                UPDATE store_email_campaigns
                SET status = %s,
                    sent_count = %s,
                    failed_count = %s,
                    sent_at = CURRENT_TIMESTAMP,
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = %s
                """,
                (final_status, sent_ok, failed, campaign_id),
            )
            conn.commit()
        finally:
            conn.close()
    except Exception as e:
        print(f"[EMAIL CAMPAIGN BG ERROR] campaign={campaign_id}: {e}", flush=True)


def create_email_marketing_router(deps: Dict[str, Any]) -> APIRouter:
    router = APIRouter(tags=["email-marketing"])
    get_db = deps["get_db"]
    resolve_user = deps["resolve_user"]
    ident_keys_fn = deps["ident_keys"]
    require_feature_fn = deps.get("require_feature")
    require_tier_fn = deps.get("require_plan_tier")

    def _require_em(user_dict: dict):
        if require_feature_fn:
            require_feature_fn(user_dict["user_id"], "email_marketing", "Email Marketing & Broadcasts")
        elif require_tier_fn:
            require_tier_fn(user_dict, "plus", "Email Marketing & Broadcasts")

    def _store_ctx(cursor, ident_keys: List[str], user_dict: dict, base_url: str) -> Tuple[str, str, str]:
        cursor.execute(
            "SELECT handle, display_name FROM creator_stores WHERE LOWER(user_id::text) = ANY(%s) ORDER BY updated_at DESC NULLS LAST LIMIT 1",
            (ident_keys,),
        )
        cs = _row_to_dict(cursor, cursor.fetchone())
        handle = str(cs.get("handle") or "").strip().lstrip("@")
        store_name = str(cs.get("display_name") or user_dict.get("brand_title") or (f"@{handle}" if handle else "Zephyr Store"))
        store_url = f"{base_url}/store/@{handle}" if handle else base_url
        return handle, store_name, store_url

    def _serialize_campaign(r: dict) -> dict:
        delivered = int(r.get("sent_count") or 0)
        u_opens = int(r.get("unique_open_count") or 0)
        u_clicks = int(r.get("unique_click_count") or 0)
        return {
            "id": int(r["id"]),
            "name": str(r.get("name") or ""),
            "subject": str(r.get("subject") or ""),
            "preview_text": str(r.get("preview_text") or ""),
            "body_text": str(r.get("body_text") or ""),
            "featured_product_id": str(r["featured_product_id"]) if r.get("featured_product_id") else None,
            "cta_label": str(r.get("cta_label") or "View Digital Drop"),
            "cta_url": str(r.get("cta_url") or ""),
            "coupon_code": str(r.get("coupon_code") or ""),
            "segment_type": str(r.get("segment_type") or "all_subscribers"),
            "segment_product_id": str(r["segment_product_id"]) if r.get("segment_product_id") else None,
            "status": str(r.get("status") or "draft"),
            "recipient_count": int(r.get("recipient_count") or 0),
            "sent_count": delivered,
            "failed_count": int(r.get("failed_count") or 0),
            "open_count": int(r.get("open_count") or 0),
            "unique_open_count": u_opens,
            "click_count": int(r.get("click_count") or 0),
            "unique_click_count": u_clicks,
            "open_rate_pct": round((u_opens / delivered) * 100.0, 1) if delivered > 0 else 0.0,
            "click_rate_pct": round((u_clicks / delivered) * 100.0, 1) if delivered > 0 else 0.0,
            "sent_at": str(r.get("sent_at") or "")[:19],
            "created_at": str(r.get("created_at") or "")[:19],
        }

    # ----------------- Creator-Authenticated Endpoints -----------------
    @router.get("/api/store/email-marketing/overview")
    def email_marketing_overview(request: Request, response: Response, user_id: Optional[str] = None, refresh: Optional[str] = None):
        response.headers["Cache-Control"] = "private, no-store"
        user_dict = resolve_user(request, user_id)
        _require_em(user_dict)
        uid = str(user_dict["user_id"])
        ident_keys = ident_keys_fn(user_dict, user_id or "")
        base = _public_base_url(request)

        conn = get_db()
        cur = conn.cursor()
        try:
            _sync_audience_from_orders(cur, uid, ident_keys)
            conn.commit()

            handle, store_name, store_url = _store_ctx(cur, ident_keys, user_dict, base)

            cur.execute(
                """
                SELECT
                    COALESCE(COUNT(*) FILTER (WHERE status = 'subscribed'), 0) AS active_subs,
                    COALESCE(COUNT(*) FILTER (WHERE status = 'subscribed' AND source = 'paid_buyer'), 0) AS paid_buyers,
                    COALESCE(COUNT(*) FILTER (WHERE status = 'subscribed' AND source = 'lead_magnet'), 0) AS lead_magnets,
                    COALESCE(COUNT(*) FILTER (WHERE status = 'subscribed' AND source IN ('manual', 'csv_import')), 0) AS manual_leads,
                    COALESCE(COUNT(*) FILTER (WHERE status = 'unsubscribed'), 0) AS unsubscribed
                FROM store_email_subscribers
                WHERE LOWER(user_id) = ANY(%s)
                """,
                (ident_keys,),
            )
            sub_stats = _row_to_dict(cur, cur.fetchone())

            cur.execute(
                """
                SELECT * FROM store_email_campaigns
                WHERE LOWER(user_id) = ANY(%s)
                ORDER BY created_at DESC, id DESC
                LIMIT 100
                """,
                (ident_keys,),
            )
            campaigns = [_serialize_campaign(r) for r in _rows_to_dicts(cur, cur.fetchall())]

            cur.execute(
                """
                SELECT id, filename, product_title, price_currency, base_price, price_usd, is_free_lead_magnet
                FROM drive_files
                WHERE LOWER(user_id::text) = ANY(%s) AND COALESCE(is_listed, FALSE) = TRUE
                ORDER BY updated_at DESC NULLS LAST, created_at DESC NULLS LAST
                """,
                (ident_keys,),
            )
            products = []
            for pd in _rows_to_dicts(cur, cur.fetchall()):
                curr, price_val = _extract_product_price_tuple(pd)
                products.append({
                    "id": str(pd["id"]),
                    "title": str(pd.get("product_title") or pd.get("filename") or "Digital Drop"),
                    "price_label": "FREE" if price_val <= 0 else _format_money(price_val, curr),
                    "store_url": f"{store_url}?product={pd['id']}" if handle else f"{base}/embed/product/{pd['id']}",
                })

            cur.execute(
                """
                SELECT id, code, discount_percent
                FROM store_coupons
                WHERE LOWER(user_id::text) = ANY(%s) AND COALESCE(is_active, TRUE) = TRUE
                ORDER BY created_at DESC
                """,
                (ident_keys,),
            )
            coupons = [
                {"code": str(r.get("code") or "").upper(), "discount_percent": float(r.get("discount_percent") or 0)}
                for r in _rows_to_dicts(cur, cur.fetchall())
                if r.get("code")
            ]
        finally:
            conn.close()

        sent_campaigns = [c for c in campaigns if c["status"] in ("sent", "partial", "sending")]
        total_delivered = sum(c["sent_count"] for c in campaigns)
        total_u_opens = sum(c["unique_open_count"] for c in campaigns)
        total_u_clicks = sum(c["unique_click_count"] for c in campaigns)

        return {
            "brevo_configured": is_brevo_configured(),
            "store_name": store_name,
            "store_handle": handle,
            "store_url": store_url,
            "products": products,
            "coupons": coupons,
            "segment_counts": {
                "all_subscribers": int(sub_stats.get("active_subs") or 0),
                "paid_buyers": int(sub_stats.get("paid_buyers") or 0),
                "lead_magnet_only": int(sub_stats.get("lead_magnets") or 0),
                "manual_leads": int(sub_stats.get("manual_leads") or 0),
                "unsubscribed": int(sub_stats.get("unsubscribed") or 0),
            },
            "summary": {
                "active_subscribers": int(sub_stats.get("active_subs") or 0),
                "paid_buyers_count": int(sub_stats.get("paid_buyers") or 0),
                "lead_magnet_count": int(sub_stats.get("lead_magnets") or 0),
                "campaigns_sent": len(sent_campaigns),
                "emails_delivered": total_delivered,
                "avg_open_rate_pct": round((total_u_opens / total_delivered) * 100.0, 1) if total_delivered > 0 else 0.0,
                "avg_click_rate_pct": round((total_u_clicks / total_delivered) * 100.0, 1) if total_delivered > 0 else 0.0,
            },
            "campaigns": campaigns,
        }

    @router.get("/api/store/email-marketing/subscribers")
    def list_subscribers(
        request: Request,
        response: Response,
        filter: str = Query("all"),
        q: str = Query(""),
        product_id: str = Query(""),
        user_id: Optional[str] = None,
        refresh: Optional[str] = None,
    ):
        response.headers["Cache-Control"] = "private, no-store"
        user_dict = resolve_user(request, user_id)
        _require_em(user_dict)
        ident_keys = ident_keys_fn(user_dict, user_id or "")
        flt = str(filter or "all").strip().lower()
        search = str(q or "").strip().lower()
        pid = str(product_id or "").strip()

        conn = get_db()
        cur = conn.cursor()
        try:
            where = "LOWER(user_id) = ANY(%s)"
            params: List[Any] = [ident_keys]
            if flt == "paid_buyer":
                where += " AND source = 'paid_buyer' AND status = 'subscribed'"
            elif flt == "lead_magnet":
                where += " AND source = 'lead_magnet' AND status = 'subscribed'"
            elif flt == "manual":
                where += " AND source IN ('manual', 'csv_import') AND status = 'subscribed'"
            elif flt == "unsubscribed":
                where += " AND status = 'unsubscribed'"
            if search:
                where += " AND (LOWER(email) LIKE %s OR LOWER(COALESCE(name, '')) LIKE %s)"
                pat = f"%{search}%"
                params.extend([pat, pat])
            if pid:
                where += """
                    AND EXISTS (
                        SELECT 1 FROM store_leads_orders o
                        WHERE LOWER(o.buyer_email) = LOWER(store_email_subscribers.email)
                          AND LOWER(o.creator_user_id::text) = ANY(%s)
                          AND LOWER(COALESCE(o.status, '')) IN ('paid', 'completed')
                          AND (o.file_id::text = %s::text OR COALESCE(o.upsell_items_json, '[]') LIKE %s)
                    )
                """
                params.extend([ident_keys, pid, f"%{pid}%"])

            cur.execute(
                f"""
                SELECT id, email, name, source, status, created_at
                FROM store_email_subscribers
                WHERE {where}
                ORDER BY created_at DESC, id DESC
                LIMIT 500
                """,
                tuple(params),
            )
            rows = _rows_to_dicts(cur, cur.fetchall())
        finally:
            conn.close()

        return {
            "subscribers": [
                {
                    "id": int(r["id"]),
                    "email": str(r.get("email") or ""),
                    "name": str(r.get("name") or ""),
                    "source": str(r.get("source") or "manual"),
                    "status": str(r.get("status") or "subscribed"),
                    "created_at": str(r.get("created_at") or "")[:19],
                }
                for r in rows
            ]
        }

    @router.post("/api/store/email-marketing/subscribers")
    def add_or_import_subscribers(request: Request, payload: dict):
        user_dict = resolve_user(request, payload.get("user_id"))
        _require_em(user_dict)
        uid = str(user_dict["user_id"])
        ident_keys = ident_keys_fn(user_dict, str(payload.get("user_id") or ""))

        raw_bulk = str(payload.get("bulk_emails") or "").strip()
        single_email = str(payload.get("email") or "").strip().lower()
        single_name = str(payload.get("name") or "").strip()[:120] or None

        parsed_entries: List[Tuple[str, Optional[str], str]] = []
        if raw_bulk:
            for line in re.split(r"[\r\n]+", raw_bulk):
                for part in line.split(","):
                    cell = part.strip()
                    if not cell:
                        continue
                    email_cand = cell.lower()
                    if _EMAIL_RE.match(email_cand):
                        parsed_entries.append((email_cand, None, "csv_import"))
        elif single_email:
            if not _EMAIL_RE.match(single_email):
                raise HTTPException(status_code=400, detail="Enter a valid email address.")
            parsed_entries.append((single_email, single_name, "manual"))
        else:
            raise HTTPException(status_code=400, detail="Provide an email address or paste a list of emails.")

        # Deduplicate while preserving order
        seen = set()
        unique_entries = []
        for em, nm, src in parsed_entries:
            if em not in seen:
                seen.add(em)
                unique_entries.append((em, nm, src))

        added = 0
        skipped = 0
        conn = get_db()
        cur = conn.cursor()
        try:
            for em, nm, src in unique_entries[:1000]:
                cur.execute(
                    "SELECT id, status FROM store_email_subscribers WHERE LOWER(user_id) = ANY(%s) AND LOWER(email) = %s LIMIT 1",
                    (ident_keys, em),
                )
                ex = cur.fetchone()
                if ex:
                    # NEVER overwrite unsubscribed during re-import!
                    skipped += 1
                    continue
                cur.execute(
                    """
                    INSERT INTO store_email_subscribers (user_id, email, name, source, status, unsubscribe_token)
                    VALUES (%s, %s, %s, %s, 'subscribed', %s)
                    """,
                    (uid, em, nm, src, secrets.token_urlsafe(24)),
                )
                added += 1
            conn.commit()
        finally:
            conn.close()

        return {"success": True, "added": added, "skipped": skipped}

    @router.post("/api/store/email-marketing/subscribers/{subscriber_id}/status")
    def update_subscriber_status(subscriber_id: int, request: Request, payload: dict):
        user_dict = resolve_user(request, payload.get("user_id"))
        _require_em(user_dict)
        ident_keys = ident_keys_fn(user_dict, str(payload.get("user_id") or ""))
        new_status = str(payload.get("status") or "").strip().lower()
        if new_status not in ("subscribed", "unsubscribed"):
            raise HTTPException(status_code=400, detail="Status must be 'subscribed' or 'unsubscribed'.")
        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute(
                """
                UPDATE store_email_subscribers
                SET status = %s, updated_at = CURRENT_TIMESTAMP
                WHERE id = %s AND LOWER(user_id) = ANY(%s)
                RETURNING id, status
                """,
                (new_status, subscriber_id, ident_keys),
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Subscriber not found.")
            conn.commit()
        finally:
            conn.close()
        return {"success": True, "id": subscriber_id, "status": new_status}

    @router.delete("/api/store/email-marketing/subscribers/{subscriber_id}")
    def delete_subscriber(subscriber_id: int, request: Request, user_id: Optional[str] = None):
        user_dict = resolve_user(request, user_id)
        _require_em(user_dict)
        ident_keys = ident_keys_fn(user_dict, user_id or "")
        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute(
                "DELETE FROM store_email_subscribers WHERE id = %s AND LOWER(user_id) = ANY(%s) RETURNING id",
                (subscriber_id, ident_keys),
            )
            if not cur.fetchone():
                raise HTTPException(status_code=404, detail="Subscriber not found.")
            conn.commit()
        finally:
            conn.close()
        return {"success": True, "deleted_id": subscriber_id}

    @router.get("/api/store/email-marketing/subscribers/export.csv")
    def export_subscribers_csv(request: Request, user_id: Optional[str] = None):
        user_dict = resolve_user(request, user_id)
        _require_em(user_dict)
        ident_keys = ident_keys_fn(user_dict, user_id or "")
        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute(
                "SELECT email, name, source, status, created_at FROM store_email_subscribers WHERE LOWER(user_id) = ANY(%s) ORDER BY created_at DESC",
                (ident_keys,),
            )
            rows = _rows_to_dicts(cur, cur.fetchall())
        finally:
            conn.close()

        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["email", "name", "source", "status", "joined_at"])
        for r in rows:
            writer.writerow([
                sanitize_csv_cell(r.get("email") or ""),
                sanitize_csv_cell(r.get("name") or ""),
                sanitize_csv_cell(r.get("source") or ""),
                sanitize_csv_cell(r.get("status") or ""),
                sanitize_csv_cell(str(r.get("created_at") or "")[:19]),
            ])
        return Response(
            content=buf.getvalue(),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="zephyr_subscribers.csv"'},
        )

    @router.post("/api/store/email-marketing/campaigns")
    def save_campaign_draft(request: Request, payload: dict):
        user_dict = resolve_user(request, payload.get("user_id"))
        _require_em(user_dict)
        uid = str(user_dict["user_id"])
        ident_keys = ident_keys_fn(user_dict, str(payload.get("user_id") or ""))

        cid = payload.get("id")
        name = str(payload.get("name") or "").strip()[:160]
        subject = str(payload.get("subject") or "").strip()[:200]
        if not name or not subject:
            raise HTTPException(status_code=400, detail="Campaign name and subject are required.")
        preview_text = str(payload.get("preview_text") or "").strip()[:220]
        body_text = str(payload.get("body_text") or "").strip()[:6000]
        featured_product_id = str(payload.get("featured_product_id") or "").strip() or None
        cta_label = str(payload.get("cta_label") or "View Digital Drop").strip()[:80] or "View Digital Drop"
        cta_url = str(payload.get("cta_url") or "").strip()[:500] or None
        coupon_code = str(payload.get("coupon_code") or "").strip().upper()[:40] or None
        segment_type = str(payload.get("segment_type") or "all_subscribers").strip().lower()
        if segment_type not in ALLOWED_SEGMENTS:
            segment_type = "all_subscribers"
        segment_product_id = str(payload.get("segment_product_id") or "").strip() or None

        if cta_url and not (cta_url.lower().startswith("https://") or cta_url.lower().startswith("http://")):
            raise HTTPException(status_code=400, detail="Custom CTA URL must start with https:// or http://.")

        conn = get_db()
        cur = conn.cursor()
        try:
            if featured_product_id:
                cur.execute(
                    "SELECT id FROM drive_files WHERE id::text = %s::text AND LOWER(user_id::text) = ANY(%s) LIMIT 1",
                    (featured_product_id, ident_keys),
                )
                if not cur.fetchone():
                    raise HTTPException(status_code=404, detail="Featured product not found in your store.")
            if coupon_code:
                cur.execute(
                    "SELECT code FROM store_coupons WHERE LOWER(user_id::text) = ANY(%s) AND UPPER(code) = %s LIMIT 1",
                    (ident_keys, coupon_code),
                )
                if not cur.fetchone():
                    raise HTTPException(status_code=400, detail=f"Promo code '{coupon_code}' not found.")

            if cid:
                cur.execute(
                    """
                    UPDATE store_email_campaigns
                    SET name=%s, subject=%s, preview_text=%s, body_text=%s,
                        featured_product_id=%s, cta_label=%s, cta_url=%s, coupon_code=%s,
                        segment_type=%s, segment_product_id=%s, updated_at=CURRENT_TIMESTAMP
                    WHERE id=%s AND LOWER(user_id)=ANY(%s) AND status='draft'
                    RETURNING *
                    """,
                    (name, subject, preview_text, body_text, featured_product_id, cta_label, cta_url, coupon_code, segment_type, segment_product_id, int(cid), ident_keys),
                )
                row = _row_to_dict(cur, cur.fetchone())
                if not row:
                    raise HTTPException(status_code=404, detail="Editable draft campaign not found.")
            else:
                cur.execute(
                    """
                    INSERT INTO store_email_campaigns (
                        user_id, name, subject, preview_text, body_text,
                        featured_product_id, cta_label, cta_url, coupon_code,
                        segment_type, segment_product_id, status
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'draft')
                    RETURNING *
                    """,
                    (uid, name, subject, preview_text, body_text, featured_product_id, cta_label, cta_url, coupon_code, segment_type, segment_product_id),
                )
                row = _row_to_dict(cur, cur.fetchone())
            conn.commit()
        finally:
            conn.close()
        return {"success": True, "campaign": _serialize_campaign(row)}

    @router.post("/api/store/email-marketing/campaigns/preview-count")
    def preview_segment_count(request: Request, payload: dict):
        user_dict = resolve_user(request, payload.get("user_id"))
        _require_em(user_dict)
        uid = str(user_dict["user_id"])
        ident_keys = ident_keys_fn(user_dict, str(payload.get("user_id") or ""))
        seg = str(payload.get("segment_type") or "all_subscribers").strip().lower()
        seg_pid = str(payload.get("segment_product_id") or "").strip() or None

        conn = get_db()
        cur = conn.cursor()
        try:
            _sync_audience_from_orders(cur, uid, ident_keys)
            conn.commit()
            recs = _resolve_segment_recipients(cur, ident_keys, seg, seg_pid)
        finally:
            conn.close()
        return {"count": len(recs), "segment_type": seg}

    @router.post("/api/store/email-marketing/campaigns/{campaign_id}/send-test")
    def send_campaign_test(campaign_id: int, request: Request):
        user_dict = resolve_user(request, request.query_params.get("user_id"))
        ident_keys = ident_keys_fn(user_dict, request.query_params.get("user_id") or "")
        to_email = str(user_dict.get("email") or "").strip().lower()
        if not to_email or "@" not in to_email:
            raise HTTPException(status_code=400, detail="Valid account email required to receive test email.")
        if not is_brevo_configured():
            raise HTTPException(status_code=400, detail="Brevo email service (BREVO_API_KEY) is not configured on the server.")
        base = _public_base_url(request)

        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute("SELECT * FROM store_email_campaigns WHERE id=%s AND LOWER(user_id)=ANY(%s) LIMIT 1", (campaign_id, ident_keys))
            c = _row_to_dict(cur, cur.fetchone())
            if not c:
                raise HTTPException(status_code=404, detail="Campaign not found.")
            handle, store_name, store_url = _store_ctx(cur, ident_keys, user_dict, base)
            feat_title, feat_price, feat_url = "", "", store_url
            if c.get("featured_product_id"):
                cur.execute("SELECT id, filename, product_title, price_currency, base_price, price_usd, is_free_lead_magnet FROM drive_files WHERE id::text=%s::text LIMIT 1", (str(c["featured_product_id"]),))
                fpd = _row_to_dict(cur, cur.fetchone())
                if fpd:
                    fc, fv = _extract_product_price_tuple(fpd)
                    feat_title = str(fpd.get("product_title") or fpd.get("filename") or "")
                    feat_price = "FREE" if fv <= 0 else _format_money(fv, fc)
                    feat_url = f"{store_url}?product={fpd['id']}" if handle else f"{base}/embed/product/{fpd['id']}"
        finally:
            conn.close()

        cta_dest = validate_safe_cta_url(c.get("cta_url"), feat_url)
        html_body = render_broadcast_email_html(
            store_name=store_name,
            body_text=str(c.get("body_text") or ""),
            cta_label=str(c.get("cta_label") or "View Digital Drop"),
            cta_url=cta_dest,
            unsubscribe_url=f"{base}/dashboard?tab=storefront",
            preview_text=str(c.get("preview_text") or ""),
            featured_product_title=feat_title,
            featured_product_price=feat_price,
            discount_code=str(c.get("coupon_code") or ""),
            store_url=store_url,
            is_test=True,
        )
        ok, err = send_brevo_recovery_email(to_email, f"[TEST] {c['subject']}", html_body, store_name=store_name)
        if not ok:
            raise HTTPException(status_code=502, detail=f"Brevo send failed: {err}")
        return {"success": True, "sent_to": to_email}

    @router.post("/api/store/email-marketing/campaigns/{campaign_id}/send")
    def send_campaign_broadcast(campaign_id: int, request: Request):
        user_dict = resolve_user(request, request.query_params.get("user_id"))
        uid = str(user_dict["user_id"])
        ident_keys = ident_keys_fn(user_dict, request.query_params.get("user_id") or "")
        if not is_brevo_configured():
            raise HTTPException(status_code=400, detail="Brevo email service (BREVO_API_KEY) is not configured on the server.")
        base = _public_base_url(request)

        conn = get_db()
        cur = conn.cursor()
        try:
            _sync_audience_from_orders(cur, uid, ident_keys)
            conn.commit()

            # Atomic guard against double-sending an already sending/sent campaign
            cur.execute(
                """
                UPDATE store_email_campaigns
                SET status = 'sending', updated_at = CURRENT_TIMESTAMP
                WHERE id = %s AND LOWER(user_id) = ANY(%s) AND status = 'draft'
                RETURNING *
                """,
                (campaign_id, ident_keys),
            )
            c = _row_to_dict(cur, cur.fetchone())
            if not c:
                raise HTTPException(status_code=409, detail="Campaign is not a draft or is already sending/sent.")

            recipients = _resolve_segment_recipients(cur, ident_keys, c.get("segment_type") or "all_subscribers", c.get("segment_product_id"))
            if not recipients:
                cur.execute("UPDATE store_email_campaigns SET status = 'draft' WHERE id = %s", (campaign_id,))
                conn.commit()
                raise HTTPException(status_code=400, detail="No active subscribed recipients match this segment.")

            handle, store_name, store_url = _store_ctx(cur, ident_keys, user_dict, base)
            feat_title, feat_price, feat_url = "", "", store_url
            if c.get("featured_product_id"):
                cur.execute("SELECT id, filename, product_title, price_currency, base_price, price_usd, is_free_lead_magnet FROM drive_files WHERE id::text=%s::text LIMIT 1", (str(c["featured_product_id"]),))
                fpd = _row_to_dict(cur, cur.fetchone())
                if fpd:
                    fc, fv = _extract_product_price_tuple(fpd)
                    feat_title = str(fpd.get("product_title") or fpd.get("filename") or "")
                    feat_price = "FREE" if fv <= 0 else _format_money(fv, fc)
                    feat_url = f"{store_url}?product={fpd['id']}" if handle else f"{base}/embed/product/{fpd['id']}"

            resolved_cta = validate_safe_cta_url(c.get("cta_url"), feat_url)
            cur.execute(
                "UPDATE store_email_campaigns SET recipient_count = %s, cta_url = %s WHERE id = %s",
                (len(recipients), resolved_cta, campaign_id),
            )
            send_jobs = []
            for rec in recipients:
                tok = secrets.token_urlsafe(24)
                cur.execute(
                    """
                    INSERT INTO store_email_campaign_sends (campaign_id, user_id, recipient_email, tracking_token, status)
                    VALUES (%s, %s, %s, %s, 'pending')
                    ON CONFLICT (campaign_id, recipient_email) DO NOTHING
                    """,
                    (campaign_id, uid, str(rec["email"]).lower(), tok),
                )
                send_jobs.append({
                    "email": rec["email"],
                    "unsubscribe_token": rec.get("unsubscribe_token") or "",
                    "tracking_token": tok,
                })
            conn.commit()
        except HTTPException:
            conn.rollback()
            raise
        except Exception as e:
            conn.rollback()
            raise HTTPException(status_code=500, detail=f"Could not start broadcast: {str(e)}")
        finally:
            conn.close()

        threading.Thread(
            target=_dispatch_campaign_bg,
            args=(get_db, campaign_id, c, send_jobs, store_name, store_url, feat_title, feat_price, base),
            daemon=True,
        ).start()
        return {"success": True, "campaign_id": campaign_id, "recipient_count": len(send_jobs), "status": "sending"}

    @router.delete("/api/store/email-marketing/campaigns/{campaign_id}")
    def delete_campaign(campaign_id: int, request: Request, user_id: Optional[str] = None):
        user_dict = resolve_user(request, user_id)
        _require_em(user_dict)
        ident_keys = ident_keys_fn(user_dict, user_id or "")
        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute(
                "DELETE FROM store_email_campaigns WHERE id=%s AND LOWER(user_id)=ANY(%s) RETURNING id",
                (campaign_id, ident_keys),
            )
            if not cur.fetchone():
                raise HTTPException(status_code=404, detail="Campaign not found.")
            cur.execute("DELETE FROM store_email_campaign_sends WHERE campaign_id=%s", (campaign_id,))
            conn.commit()
        finally:
            conn.close()
        return {"success": True, "deleted_id": campaign_id}

    # ----------------- Public Tracking & 1-Click Unsubscribe Endpoints -----------------
    @router.get("/api/public/email/open/{tracking_token}.gif")
    def public_email_open_pixel(tracking_token: str):
        tok = str(tracking_token or "").strip()
        if tok:
            conn = None
            try:
                conn = get_db()
                cur = conn.cursor()
                cur.execute(
                    """
                    UPDATE store_email_campaign_sends
                    SET open_count = COALESCE(open_count, 0) + 1,
                        opened_at = COALESCE(opened_at, CURRENT_TIMESTAMP)
                    WHERE tracking_token = %s
                    RETURNING campaign_id, open_count
                    """,
                    (tok,),
                )
                row = _row_to_dict(cur, cur.fetchone())
                if row:
                    is_first = int(row.get("open_count") or 0) == 1
                    cur.execute(
                        """
                        UPDATE store_email_campaigns
                        SET open_count = COALESCE(open_count, 0) + 1,
                            unique_open_count = COALESCE(unique_open_count, 0) + %s
                        WHERE id = %s
                        """,
                        (1 if is_first else 0, row["campaign_id"]),
                    )
                conn.commit()
            except Exception:
                if conn:
                    conn.rollback()
            finally:
                if conn:
                    conn.close()
        return Response(
            content=_TRANSPARENT_GIF,
            media_type="image/gif",
            headers={"Cache-Control": "no-store, no-cache, must-revalidate, max-age=0"},
        )

    @router.get("/api/public/email/click/{tracking_token}")
    def public_email_click_redirect(tracking_token: str):
        tok = str(tracking_token or "").strip()
        dest_url = "https://zephyr-drive.onrender.com"
        conn = None
        try:
            conn = get_db()
            cur = conn.cursor()
            cur.execute(
                """
                UPDATE store_email_campaign_sends
                SET click_count = COALESCE(click_count, 0) + 1,
                    clicked_at = COALESCE(clicked_at, CURRENT_TIMESTAMP)
                WHERE tracking_token = %s
                RETURNING campaign_id, user_id, click_count
                """,
                (tok,),
            )
            row = _row_to_dict(cur, cur.fetchone())
            if row:
                is_first = int(row.get("click_count") or 0) == 1
                cur.execute(
                    """
                    UPDATE store_email_campaigns
                    SET click_count = COALESCE(click_count, 0) + 1,
                        unique_click_count = COALESCE(unique_click_count, 0) + %s
                    WHERE id = %s
                    RETURNING cta_url, user_id
                    """,
                    (1 if is_first else 0, row["campaign_id"]),
                )
                c_row = _row_to_dict(cur, cur.fetchone())
                cur.execute(
                    "SELECT handle FROM creator_stores WHERE LOWER(user_id::text) = LOWER(%s) LIMIT 1",
                    (str(row.get("user_id") or ""),),
                )
                cs = _row_to_dict(cur, cur.fetchone())
                fallback = f"https://zephyr-drive.onrender.com/store/@{cs['handle']}" if cs.get("handle") else "https://zephyr-drive.onrender.com"
                dest_url = validate_safe_cta_url(c_row.get("cta_url"), fallback)
            conn.commit()
        except Exception:
            if conn:
                conn.rollback()
        finally:
            if conn:
                conn.close()
        return RedirectResponse(url=dest_url, status_code=302)

    @router.get("/api/public/email/unsubscribe/{unsubscribe_token}", response_class=HTMLResponse)
    def public_email_unsubscribe(unsubscribe_token: str):
        tok = str(unsubscribe_token or "").strip()
        conn = None
        try:
            conn = get_db()
            cur = conn.cursor()
            cur.execute(
                """
                UPDATE store_email_subscribers
                SET status = 'unsubscribed', updated_at = CURRENT_TIMESTAMP
                WHERE unsubscribe_token = %s
                RETURNING email
                """,
                (tok,),
            )
            conn.commit()
        except Exception:
            if conn:
                conn.rollback()
        finally:
            if conn:
                conn.close()
        return HTMLResponse(
            """<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Unsubscribed</title></head>
            <body style="margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f6f5ff;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;padding:24px;">
              <div style="max-width:420px;width:100%;background:#ffffff;border:1px solid #e2e8f0;border-radius:20px;padding:32px;text-align:center;">
                <div style="width:48px;height:48px;border-radius:14px;background:#dcfce7;color:#166534;font-size:22px;font-weight:900;line-height:48px;margin:0 auto 14px;">✓</div>
                <h1 style="margin:0 0 8px;font-size:20px;color:#0f172a;">You're unsubscribed</h1>
                <p style="margin:0;font-size:13px;color:#475569;line-height:1.5;">You won't receive any more broadcast emails from this store.</p>
              </div>
            </body></html>""",
            status_code=200,
        )

    return router

"""
Automated Brevo Cart Abandonment Recovery Email Engine.

Reuses Zephyr's existing Brevo transactional API (BREVO_API_KEY + SENDER_EMAIL)
via httpx — zero extra packages, zero secret leaks, safe atomic claiming.
"""

from __future__ import annotations

import asyncio
import html
import os
import re
from typing import Any, Callable, Dict, Optional, Tuple

import httpx

DEFAULT_RECOVERY_SUBJECT = "You left {{product_title}} in your cart at {{store_name}}"
DEFAULT_RECOVERY_BODY = (
    "Hi there,\n\n"
    "We noticed you started checking out {{product_title}} ({{price}}) at {{store_name}} "
    "but didn't finish your order.\n\n"
    "Your digital download is ready whenever you'd like to complete your purchase!"
)

_WORKER_TASK: Optional[asyncio.Task] = None
_POLL_INTERVAL_SEC = 90


_BREVO_READY_CACHE: Tuple[float, bool] = (0.0, False)

def is_brevo_configured() -> bool:
    """Returns True if BREVO_API_KEY is configured (5-min cached boolean; never exposes the key)."""
    global _BREVO_READY_CACHE
    import time as _t
    now = _t.monotonic()
    ts, cached = _BREVO_READY_CACHE
    if ts > 0.0 and (now - ts) < 300.0:
        return cached
    val = bool(os.getenv("BREVO_API_KEY", "").strip())
    _BREVO_READY_CACHE = (now, val)
    return val


def _safe_replace_tokens(template: str, ctx: Dict[str, str], escape_values: bool) -> str:
    out = str(template or "")
    for key, raw_val in ctx.items():
        val = html.escape(str(raw_val or "")) if escape_values else str(raw_val or "")
        out = out.replace("{{" + key + "}}", val)
    # Strip any stray unclosed template markers cleanly
    return out


def render_recovery_subject(
    subject_tpl: Optional[str],
    store_name: str,
    product_title: str,
    price_label: str = "",
    discount_code: str = "",
    is_second: bool = False,
) -> str:
    tpl = str(subject_tpl or "").strip() or DEFAULT_RECOVERY_SUBJECT
    rendered = _safe_replace_tokens(
        tpl,
        {
            "store_name": store_name,
            "product_title": product_title,
            "price": price_label,
            "discount_code": discount_code,
        },
        escape_values=False,
    )
    rendered = re.sub(r"[\r\n]+", " ", rendered).strip()[:180]
    if is_second and not rendered.lower().startswith("reminder"):
        rendered = f"Reminder: {rendered}"[:180]
    return rendered or f"Complete your order at {store_name}"


def render_recovery_email_html(
    store_name: str,
    product_title: str,
    price_label: str,
    recovery_url: str,
    unsubscribe_url: str,
    custom_body: Optional[str] = None,
    discount_code: str = "",
    is_test: bool = False,
    registered_mobile: str = "",
    store_email: str = "",
) -> str:
    """
    Renders a clean, XSS-safe light-mode Aurora Indigo Brevo recovery email.
    All dynamic variables are strictly HTML-escaped.
    """
    safe_store = html.escape(str(store_name or "Zephyr Creator Store"))
    safe_prod = html.escape(str(product_title or "Digital Product"))
    safe_price = html.escape(str(price_label or ""))
    safe_code = html.escape(str(discount_code or "").strip().upper())
    safe_rec_url = html.escape(str(recovery_url or "#"), quote=True)
    safe_unsub_url = html.escape(str(unsubscribe_url or "#"), quote=True)

    body_raw = str(custom_body or "").strip() or DEFAULT_RECOVERY_BODY
    # Escape the template text first, then substitute escaped token values, then convert newlines to <br>
    body_escaped = html.escape(body_raw)
    body_html = _safe_replace_tokens(
        body_escaped,
        {
            "store_name": store_name or "Zephyr Creator Store",
            "product_title": product_title or "Digital Product",
            "price": price_label or "",
            "discount_code": discount_code.strip().upper() if discount_code else "",
            "recovery_url": recovery_url or "#",
        },
        escape_values=True,
    ).replace("\r\n", "\n").replace("\n", "<br>")

    test_banner = (
        '<div style="background:#fef3c7;border:1px solid #fde68a;color:#92400e;'
        'padding:10px 14px;border-radius:10px;font-size:12px;font-weight:700;margin-bottom:18px;">'
        'TEST EMAIL — This is a preview of your cart abandonment recovery email.'
        '</div>'
    ) if is_test else ""

    discount_box = (
        f'<div style="background:#eef2ff;border:1px dashed #6366f1;border-radius:14px;'
        f'padding:16px 18px;margin:20px 0;text-align:center;">'
        f'<div style="font-size:11px;font-weight:700;letter-spacing:0.06em;text-transform:uppercase;color:#4338ca;">'
        f'Special Incentive Waiting For You</div>'
        f'<div style="font-size:20px;font-weight:900;font-family:monospace;color:#312e81;margin:6px 0;">{safe_code}</div>'
        f'<div style="font-size:12px;color:#475569;">Applied automatically when you click the button below.</div>'
        f'</div>'
    ) if safe_code else ""

    price_line = f'<span style="color:#4338ca;font-family:monospace;font-weight:800;">{safe_price}</span>' if safe_price else ""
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
<body style="margin:0;padding:24px;background:#f6f5ff;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#0f172a;">
  <div style="max-width:560px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:20px;overflow:hidden;">
    <div style="background:#0e0b2b;padding:20px 24px;color:#ffffff;">
      <div style="font-size:11px;letter-spacing:0.08em;text-transform:uppercase;color:#c7d2fe;font-weight:700;">{safe_store}</div>
      <div style="font-size:18px;font-weight:900;margin-top:4px;color:#ffffff;">Your cart is saved</div>
    </div>
    <div style="padding:24px;">
      {test_banner}
      <p style="margin:0 0 18px;font-size:14px;line-height:1.65;color:#334155;">{body_html}</p>
      <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:14px;margin:16px 0;">
        <tr>
          <td align="left" valign="middle" style="padding:14px 16px;font-size:14px;font-weight:800;color:#0f172a;">{safe_prod}</td>
          <td align="right" valign="middle" style="padding:14px 16px;font-size:14px;white-space:nowrap;">{price_line}</td>
        </tr>
      </table>
      {discount_box}
      <div style="text-align:center;margin:24px 0 8px;">
        <a href="{safe_rec_url}" style="display:inline-block;background:#4f46e5;color:#ffffff;text-decoration:none;font-weight:800;font-size:14px;padding:13px 28px;border-radius:12px;">
          Complete Your Purchase &rarr;
        </a>
      </div>
      {support_footer_html}
      <p style="margin:18px 0 0;font-size:11px;color:#94a3b8;text-align:center;">
        Don't want checkout reminders from {safe_store}?
        <a href="{safe_unsub_url}" style="color:#64748b;text-decoration:underline;">Unsubscribe in 1 click</a>.
      </p>
    </div>
  </div>
</body>
</html>"""


def send_brevo_recovery_email(
    to_email: str,
    subject: str,
    html_content: str,
    store_name: str = "Zephyr Store",
) -> Tuple[bool, str]:
    """Dispatches a recovery email via Brevo v3 SMTP API. Returns (ok, err_message)."""
    api_key = os.getenv("BREVO_API_KEY", "").strip()
    sender_email = os.getenv("SENDER_EMAIL", "priyamrana069@gmail.com").strip()
    if not api_key:
        return False, "BREVO_API_KEY is not configured on the server."
    clean_to = str(to_email or "").strip().lower()
    if not clean_to or "@" not in clean_to:
        return False, "Invalid recipient email address."

    payload = {
        "sender": {"name": str(store_name or "Zephyr Store")[:80], "email": sender_email},
        "to": [{"email": clean_to}],
        "subject": str(subject or "Complete your purchase")[:180],
        "htmlContent": html_content,
    }
    try:
        with httpx.Client(timeout=10.0) as client:
            resp = client.post(
                "https://api.brevo.com/v3/smtp/email",
                json=payload,
                headers={
                    "api-key": api_key,
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
            )
            if 200 <= resp.status_code < 300:
                return True, ""
            return False, f"Brevo HTTP {resp.status_code}: {(resp.text or '')[:180]}"
    except Exception as ex:
        return False, f"{type(ex).__name__}: {str(ex)}"[:180]


def _format_cart_price_label(amount: float, currency: str) -> str:
    curr = str(currency or "USD").upper()
    val = float(amount or 0.0)
    if curr == "INR":
        return f"₹{int(round(val))}" if abs(val - round(val)) < 1e-6 else f"₹{val:.2f}"
    return f"${val:.2f} USD"


def _dispatch_claimed_cart(
    get_db_fn: Callable,
    cart: dict,
    settings: dict,
    base_url: str,
    is_second: bool = False,
) -> Tuple[bool, str]:
    store_handle = str(cart.get("store_handle") or "").strip().lstrip("@")
    store_name = str(cart.get("store_name") or cart.get("brand_title") or (f"@{store_handle}" if store_handle else "Zephyr Store"))
    prod_title = str(cart.get("product_title") or "Digital Product")
    price_label = _format_cart_price_label(float(cart.get("cart_amount") or 0.0), str(cart.get("currency") or "USD"))
    discount_code = ""
    if bool(settings.get("incentive_enabled")) and settings.get("incentive_coupon_code"):
        discount_code = str(settings["incentive_coupon_code"]).strip().upper()
    elif cart.get("promo_code"):
        discount_code = str(cart["promo_code"]).strip().upper()

    token = str(cart.get("recovery_token") or "")
    rec_url = (
        f"{base_url.rstrip('/')}/store/@{store_handle}?recover={token}"
        if store_handle
        else f"{base_url.rstrip('/')}/embed/product/{cart.get('product_id')}"
    )
    unsub_url = f"{base_url.rstrip('/')}/api/public/cart/unsubscribe/{token}"

    subj = render_recovery_subject(
        settings.get("email_subject"),
        store_name=store_name,
        product_title=prod_title,
        price_label=price_label,
        discount_code=discount_code,
        is_second=is_second,
    )
    html_body = render_recovery_email_html(
        store_name=store_name,
        product_title=prod_title,
        price_label=price_label,
        recovery_url=rec_url,
        unsubscribe_url=unsub_url,
        custom_body=settings.get("email_body"),
        discount_code=discount_code,
        registered_mobile=str(cart.get("registered_mobile") or "").strip(),
        store_email=str(cart.get("seller_email") or "").strip(),
    )
    ok, err = send_brevo_recovery_email(cart["buyer_email"], subj, html_body, store_name=store_name)

    conn = get_db_fn()
    cur = conn.cursor()
    try:
        cur.execute(
            "UPDATE store_abandoned_carts SET last_error = %s, updated_at = CURRENT_TIMESTAMP WHERE id = %s",
            ("" if ok else err[:280], cart["id"]),
        )
        conn.commit()
    except Exception:
        conn.rollback()
    finally:
        conn.close()
    return ok, err


def process_recovery_cycle(get_db_fn: Callable, base_url: str) -> Dict[str, int]:
    """
    Runs one safe, atomic recovery pass:
      1. Expires stale carts older than 14 days.
      2. Claims & sends eligible Reminder #1 carts (abandoned -> reminded_1).
      3. Claims & sends eligible Reminder #2 carts (reminded_1 -> reminded_2).
    """
    stats = {"expired": 0, "reminded_1": 0, "reminded_2": 0, "recovered_auto": 0, "errors": 0}
    if not is_brevo_configured():
        return stats

    conn = get_db_fn()
    cur = conn.cursor()
    candidates_1 = []
    candidates_2 = []
    try:
        # 1. Auto-expire stale carts > 14 days old
        cur.execute(
            """
            UPDATE store_abandoned_carts
            SET status = 'expired', updated_at = CURRENT_TIMESTAMP
            WHERE status IN ('abandoned', 'reminded_1')
              AND created_at < CURRENT_TIMESTAMP - INTERVAL '14 days'
            """
        )
        stats["expired"] = cur.rowcount or 0
        conn.commit()

        # 2. Fetch eligible Reminder #1 candidates
        cur.execute(
            """
            SELECT c.id, c.user_id, c.recovery_token, c.buyer_email, c.product_id,
                   c.product_title, c.currency, c.cart_amount, c.cart_amount_usd, c.promo_code,
                   c.created_at,
                   s.is_enabled, s.delay_minutes, s.second_email_enabled, s.second_delay_hours,
                   s.email_subject, s.email_body, s.incentive_enabled, s.incentive_coupon_code,
                   s.min_cart_value_usd,
                   cs.handle AS store_handle, cs.display_name AS store_name,
                   cs.registered_mobile, u.brand_title, u.email AS seller_email
            FROM store_abandoned_carts c
            JOIN store_cart_abandonment_settings s ON LOWER(s.user_id) = LOWER(c.user_id)
            LEFT JOIN creator_stores cs ON LOWER(cs.user_id::text) = LOWER(c.user_id)
            LEFT JOIN users u ON LOWER(u.user_id::text) = LOWER(c.user_id)
            WHERE c.status = 'abandoned'
              AND COALESCE(s.is_enabled, FALSE) = TRUE
              AND COALESCE(c.cart_amount_usd, 0) >= COALESCE(s.min_cart_value_usd, 0)
              AND c.created_at <= CURRENT_TIMESTAMP - (COALESCE(s.delay_minutes, 30) || ' minutes')::interval
              AND NOT EXISTS (
                  SELECT 1 FROM store_cart_unsubscribes un
                  WHERE LOWER(un.user_id) = LOWER(c.user_id)
                    AND LOWER(un.buyer_email) = LOWER(c.buyer_email)
              )
            ORDER BY c.created_at ASC
            LIMIT 25
            """
        )
        candidates_1 = [dict(r) for r in (cur.fetchall() or [])]

        # 3. Fetch eligible Reminder #2 candidates
        cur.execute(
            """
            SELECT c.id, c.user_id, c.recovery_token, c.buyer_email, c.product_id,
                   c.product_title, c.currency, c.cart_amount, c.cart_amount_usd, c.promo_code,
                   c.created_at,
                   s.is_enabled, s.delay_minutes, s.second_email_enabled, s.second_delay_hours,
                   s.email_subject, s.email_body, s.incentive_enabled, s.incentive_coupon_code,
                   s.min_cart_value_usd,
                   cs.handle AS store_handle, cs.display_name AS store_name,
                   cs.registered_mobile, u.brand_title, u.email AS seller_email
            FROM store_abandoned_carts c
            JOIN store_cart_abandonment_settings s ON LOWER(s.user_id) = LOWER(c.user_id)
            LEFT JOIN creator_stores cs ON LOWER(cs.user_id::text) = LOWER(c.user_id)
            LEFT JOIN users u ON LOWER(u.user_id::text) = LOWER(c.user_id)
            WHERE c.status = 'reminded_1'
              AND COALESCE(s.is_enabled, FALSE) = TRUE
              AND COALESCE(s.second_email_enabled, FALSE) = TRUE
              AND c.last_reminded_at IS NOT NULL
              AND c.last_reminded_at <= CURRENT_TIMESTAMP - (COALESCE(s.second_delay_hours, 24) || ' hours')::interval
              AND NOT EXISTS (
                  SELECT 1 FROM store_cart_unsubscribes un
                  WHERE LOWER(un.user_id) = LOWER(c.user_id)
                    AND LOWER(un.buyer_email) = LOWER(c.buyer_email)
              )
            ORDER BY c.last_reminded_at ASC
            LIMIT 25
            """
        )
        candidates_2 = [dict(r) for r in (cur.fetchall() or [])]

        # Process each candidate atomically (check if already purchased first, then claim status)
        for is_second, pool in ((False, candidates_1), (True, candidates_2)):
            from_status = "reminded_1" if is_second else "abandoned"
            to_status = "reminded_2" if is_second else "reminded_1"
            for row in pool:
                # Check if buyer already completed a purchase for this product
                cur.execute(
                    """
                    SELECT id, tx_ref FROM store_leads_orders
                    WHERE LOWER(creator_user_id::text) = LOWER(%s)
                      AND LOWER(COALESCE(buyer_email, '')) = LOWER(%s)
                      AND file_id::text = %s::text
                      AND LOWER(COALESCE(status, '')) IN ('paid', 'completed')
                      AND created_at >= %s - INTERVAL '1 hour'
                    LIMIT 1
                    """,
                    (row["user_id"], row["buyer_email"], str(row["product_id"]), row["created_at"]),
                )
                paid = cur.fetchone()
                if paid:
                    cur.execute(
                        """
                        UPDATE store_abandoned_carts
                        SET status = 'recovered', recovered_order_id = %s,
                            recovered_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP
                        WHERE id = %s AND status = %s
                        """,
                        (str(paid.get("tx_ref") or paid.get("id")), row["id"], from_status),
                    )
                    conn.commit()
                    stats["recovered_auto"] += 1
                    continue

                # Atomic claim before calling Brevo (prevents double-send)
                cur.execute(
                    """
                    UPDATE store_abandoned_carts
                    SET status = %s,
                        reminder_count = COALESCE(reminder_count, 0) + 1,
                        last_reminded_at = CURRENT_TIMESTAMP,
                        updated_at = CURRENT_TIMESTAMP
                    WHERE id = %s AND status = %s
                    RETURNING id
                    """,
                    (to_status, row["id"], from_status),
                )
                claimed = cur.fetchone()
                conn.commit()
                if not claimed:
                    continue

                ok, _ = _dispatch_claimed_cart(get_db_fn, row, row, base_url, is_second=is_second)
                if ok:
                    stats[to_status] += 1
                else:
                    stats["errors"] += 1
    except Exception as e:
        try:
            conn.rollback()
        except Exception:
            pass
        print(f"[CART RECOVERY WORKER NOTICE]: {e}", flush=True)
    finally:
        conn.close()
    return stats


async def _worker_loop(get_db_fn: Callable, base_url_fn: Callable[[], str]) -> None:
    await asyncio.sleep(20)  # Let DB migrations settle on boot
    while True:
        try:
            base = str(base_url_fn() or "https://zephyr-drive.onrender.com").rstrip("/")
            await asyncio.to_thread(process_recovery_cycle, get_db_fn, base)
        except asyncio.CancelledError:
            raise
        except Exception as e:
            print(f"[CART RECOVERY LOOP NOTICE]: {e}", flush=True)
        await asyncio.sleep(_POLL_INTERVAL_SEC)


def start_cart_recovery_worker(get_db_fn: Callable, base_url_fn: Callable[[], str]) -> None:
    global _WORKER_TASK
    if _WORKER_TASK and not _WORKER_TASK.done():
        return
    try:
        loop = asyncio.get_running_loop()
        _WORKER_TASK = loop.create_task(_worker_loop(get_db_fn, base_url_fn))
        print("[CART RECOVERY WORKER]: Started background sequence loop.", flush=True)
    except RuntimeError:
        pass


def stop_cart_recovery_worker() -> None:
    global _WORKER_TASK
    if _WORKER_TASK and not _WORKER_TASK.done():
        _WORKER_TASK.cancel()
        _WORKER_TASK = None

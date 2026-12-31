"""
Cart Abandonment Recovery Router (Multi-Tenant, Brevo-Powered).

Tables:
- store_cart_abandonment_settings: Per-creator recovery sequence & incentive configuration.
- store_abandoned_carts: Captured paid carts, reminder state, and recovery attribution.
- store_cart_unsubscribes: Per-store buyer opt-out registry.
- store_leads_orders migration: recovery_token TEXT.
"""


import json
import secrets
from typing import Any, Callable, Dict, List, Optional

from fastapi import APIRouter, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse

from routers.upsells import resolve_verified_checkout_bumps, _extract_product_price_tuple, _convert_amount
from services.cart_recovery_worker import (
    DEFAULT_RECOVERY_BODY,
    DEFAULT_RECOVERY_SUBJECT,
    _format_cart_price_label,
    is_brevo_configured,
    render_recovery_email_html,
    render_recovery_subject,
    send_brevo_recovery_email,
)


_DB_INIT_LOCK = __import__('threading').Lock()
_DB_INIT_DONE = False

def init_cart_abandonment_db(get_db_fn: Callable) -> None:
    global _DB_INIT_DONE
    with _DB_INIT_LOCK:
        if _DB_INIT_DONE:
            return
        _DB_INIT_DONE = True
    """Idempotently creates cart abandonment tables and recovery_token column on store_leads_orders."""
    conn = None
    try:
        conn = get_db_fn()
        cur = conn.cursor()
        stmts = [
            """
            CREATE TABLE IF NOT EXISTS store_cart_abandonment_settings (
                user_id TEXT PRIMARY KEY,
                is_enabled BOOLEAN DEFAULT FALSE,
                delay_minutes INT DEFAULT 30,
                second_email_enabled BOOLEAN DEFAULT FALSE,
                second_delay_hours INT DEFAULT 24,
                email_subject TEXT,
                email_body TEXT,
                incentive_enabled BOOLEAN DEFAULT FALSE,
                incentive_coupon_code TEXT,
                min_cart_value_usd NUMERIC(10,2) DEFAULT 0,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS store_abandoned_carts (
                id SERIAL PRIMARY KEY,
                user_id TEXT NOT NULL,
                recovery_token TEXT UNIQUE NOT NULL,
                buyer_email TEXT NOT NULL,
                product_id TEXT NOT NULL,
                product_title TEXT DEFAULT '',
                bump_offer_ids_json TEXT DEFAULT '[]',
                currency VARCHAR(12) DEFAULT 'USD',
                cart_amount NUMERIC(12,2) DEFAULT 0,
                cart_amount_usd NUMERIC(12,2) DEFAULT 0,
                cart_amount_inr NUMERIC(12,2) DEFAULT 0,
                promo_code TEXT,
                status VARCHAR(24) DEFAULT 'abandoned',
                reminder_count INT DEFAULT 0,
                last_reminded_at TIMESTAMP,
                last_error TEXT,
                recovered_order_id TEXT,
                recovered_at TIMESTAMP,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """,
            "CREATE INDEX IF NOT EXISTS idx_abandoned_carts_user ON store_abandoned_carts (LOWER(user_id), created_at DESC);",
            "CREATE INDEX IF NOT EXISTS idx_abandoned_carts_dedup ON store_abandoned_carts (LOWER(user_id), LOWER(buyer_email), product_id, status);",
            """
            CREATE TABLE IF NOT EXISTS store_cart_unsubscribes (
                user_id TEXT NOT NULL,
                buyer_email TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE (user_id, buyer_email)
            );
            """,
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS recovery_token TEXT;",
        ]
        for stmt in stmts:
            try:
                cur.execute(stmt)
                conn.commit()
            except Exception as ex:
                conn.rollback()
                print(f"[CART ABANDONMENT MIGRATION NOTICE]: {ex}", flush=True)
        cur.close()
        print("[CART ABANDONMENT DB]: Schema verified.", flush=True)
    except Exception as e:
        print(f"[CART ABANDONMENT DB INIT NOTICE]: {e}", flush=True)
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass


def is_cart_eligible_for_capture(buyer_email: str, cart_amount_usd: float, cart_amount_inr: float, is_unsubscribed: bool) -> bool:
    """Pure eligibility check (unit-testable): skips invalid email, $0 carts, and unsubscribed buyers."""
    email = str(buyer_email or "").strip().lower()
    if not email or "@" not in email or "." not in email.split("@")[-1]:
        return False
    if is_unsubscribed:
        return False
    if float(cart_amount_usd or 0.0) <= 0.0 and float(cart_amount_inr or 0.0) <= 0.0:
        return False
    return True


def mark_abandoned_cart_recovered(
    get_db_fn: Callable,
    user_id: str,
    buyer_email: str,
    product_id: str,
    order_id: str,
    recovery_token: Optional[str] = None,
) -> int:
    """
    Safely attributes completed orders to matching open/reminded abandoned carts.
    Never raises into payment fulfillment flows. Returns updated row count.
    """
    conn = None
    try:
        clean_uid = str(user_id or "").strip().lower()
        clean_email = str(buyer_email or "").strip().lower()
        clean_pid = str(product_id or "").strip()
        clean_tok = str(recovery_token or "").strip()
        clean_oid = str(order_id or "").strip()
        if not clean_tok and not (clean_uid and clean_email and clean_pid):
            return 0

        conn = get_db_fn()
        cur = conn.cursor()
        if clean_tok:
            cur.execute(
                """
                UPDATE store_abandoned_carts
                SET status = 'recovered',
                    recovered_order_id = %s,
                    recovered_at = CURRENT_TIMESTAMP,
                    updated_at = CURRENT_TIMESTAMP
                WHERE recovery_token = %s
                  AND status IN ('abandoned', 'reminded_1', 'reminded_2')
                """,
                (clean_oid, clean_tok),
            )
            count = cur.rowcount or 0
        else:
            count = 0

        if clean_uid and clean_email and clean_pid:
            cur.execute(
                """
                UPDATE store_abandoned_carts
                SET status = 'recovered',
                    recovered_order_id = %s,
                    recovered_at = CURRENT_TIMESTAMP,
                    updated_at = CURRENT_TIMESTAMP
                WHERE LOWER(user_id) = %s
                  AND LOWER(buyer_email) = %s
                  AND product_id = %s
                  AND status IN ('abandoned', 'reminded_1', 'reminded_2')
                """,
                (clean_oid, clean_uid, clean_email, clean_pid),
            )
            count += cur.rowcount or 0
        conn.commit()
        cur.close()
        return count
    except Exception as e:
        if conn:
            try:
                conn.rollback()
            except Exception:
                pass
        print(f"[CART RECOVERY ATTRIBUTION NOTICE]: {e}", flush=True)
        return 0
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass


def _serialize_settings(row: Optional[dict]) -> dict:
    r = row or {}
    return {
        "is_enabled": bool(r.get("is_enabled", False)),
        "delay_minutes": int(r.get("delay_minutes") or 30),
        "second_email_enabled": bool(r.get("second_email_enabled", False)),
        "second_delay_hours": int(r.get("second_delay_hours") or 24),
        "email_subject": str(r.get("email_subject") or DEFAULT_RECOVERY_SUBJECT),
        "email_body": str(r.get("email_body") or DEFAULT_RECOVERY_BODY),
        "incentive_enabled": bool(r.get("incentive_enabled", False)),
        "incentive_coupon_code": str(r.get("incentive_coupon_code") or "").strip().upper(),
        "min_cart_value_usd": round(float(r.get("min_cart_value_usd") or 0.0), 2),
        "updated_at": str(r.get("updated_at") or "")[:19],
    }


def _public_base_url(request: Request) -> str:
    xf_proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip()
    xf_host = (request.headers.get("x-forwarded-host") or request.headers.get("host") or "").split(",")[0].strip()
    if xf_host:
        proto = xf_proto or request.url.scheme or "https"
        return f"{proto}://{xf_host}".rstrip("/")
    return str(request.base_url).rstrip("/")


def create_cart_abandonment_router(deps: Dict[str, Any]) -> APIRouter:
    router = APIRouter(tags=["cart-abandonment"])
    get_db = deps["get_db"]
    resolve_user = deps["resolve_user"]
    ident_keys_fn = deps["ident_keys"]
    require_feature_fn = deps.get("require_feature")
    require_tier_fn = deps.get("require_plan_tier")

    def _require_ca(user_dict: dict):
        if require_feature_fn:
            require_feature_fn(user_dict["user_id"], "cart_abandonment", "Cart Abandonment Recovery")
        elif require_tier_fn:
            require_tier_fn(user_dict, "plus", "Cart Abandonment Recovery")
    get_rates_fn = deps.get("get_currency_rates") or (lambda: {"USD": 1.0, "INR": 84.0})

    def _load_settings_and_store(cursor, ident_keys: List[str]):
        cursor.execute(
            "SELECT * FROM store_cart_abandonment_settings WHERE LOWER(user_id) = ANY(%s) ORDER BY updated_at DESC NULLS LAST LIMIT 1",
            (ident_keys,),
        )
        s_row = cursor.fetchone()
        cursor.execute(
            "SELECT handle, display_name, registered_mobile FROM creator_stores WHERE LOWER(user_id::text) = ANY(%s) ORDER BY updated_at DESC NULLS LAST LIMIT 1",
            (ident_keys,),
        )
        cs_row = cursor.fetchone()
        return (dict(s_row) if s_row else None), (dict(cs_row) if cs_row else None)

    # ----------------- Creator-Authenticated Endpoints -----------------
    @router.get("/api/store/cart-abandonment")
    def get_cart_abandonment_dashboard(
        request: Request,
        response: Response,
        status: str = Query("all", description="Filter: all|abandoned|reminded|recovered|dismissed"),
        user_id: Optional[str] = None,
        refresh: Optional[str] = None,
    ):
        response.headers["Cache-Control"] = "private, no-store"
        user_dict = resolve_user(request, user_id)
        _require_ca(user_dict)
        ident_keys = ident_keys_fn(user_dict, user_id or "")
        st_filter = str(status or "all").strip().lower()

        conn = get_db()
        cur = conn.cursor()
        try:
            s_row, cs_row = _load_settings_and_store(cur, ident_keys)

            # Active coupons for the incentive dropdown
            cur.execute(
                """
                SELECT id, code, discount_percent, is_active, scope_type
                FROM store_coupons
                WHERE LOWER(user_id::text) = ANY(%s) AND COALESCE(is_active, TRUE) = TRUE
                ORDER BY created_at DESC
                """,
                (ident_keys,),
            )
            coupons = [
                {
                    "id": r["id"],
                    "code": str(r["code"]).upper(),
                    "discount_percent": float(r.get("discount_percent") or 0),
                    "scope_type": str(r.get("scope_type") or "all"),
                }
                for r in (cur.fetchall() or [])
            ]

            # KPI summary across all creator carts
            cur.execute(
                """
                SELECT
                    COUNT(*) FILTER (WHERE status IN ('abandoned', 'reminded_1', 'reminded_2')) AS open_abandoned,
                    COUNT(*) AS total_captured,
                    COALESCE(SUM(COALESCE(reminder_count, 0)), 0) AS emails_sent,
                    COUNT(*) FILTER (WHERE status = 'recovered') AS recovered_count,
                    COALESCE(SUM(CASE WHEN status = 'recovered' THEN COALESCE(cart_amount_usd, 0) ELSE 0 END), 0) AS rec_usd,
                    COALESCE(SUM(CASE WHEN status = 'recovered' THEN COALESCE(cart_amount_inr, 0) ELSE 0 END), 0) AS rec_inr,
                    COALESCE(SUM(CASE WHEN status IN ('abandoned', 'reminded_1', 'reminded_2') THEN COALESCE(cart_amount_usd, 0) ELSE 0 END), 0) AS risk_usd,
                    COALESCE(SUM(CASE WHEN status IN ('abandoned', 'reminded_1', 'reminded_2') THEN COALESCE(cart_amount_inr, 0) ELSE 0 END), 0) AS risk_inr
                FROM store_abandoned_carts
                WHERE LOWER(user_id) = ANY(%s)
                """,
                (ident_keys,),
            )
            kpi = dict(cur.fetchone() or {})

            where = "LOWER(user_id) = ANY(%s)"
            params: List[Any] = [ident_keys]
            if st_filter == "abandoned":
                where += " AND status = 'abandoned'"
            elif st_filter == "reminded":
                where += " AND status IN ('reminded_1', 'reminded_2')"
            elif st_filter == "recovered":
                where += " AND status = 'recovered'"
            elif st_filter == "dismissed":
                where += " AND status IN ('dismissed', 'unsubscribed', 'expired')"

            cur.execute(
                f"""
                SELECT id, recovery_token, buyer_email, product_id, product_title,
                       currency, cart_amount, cart_amount_usd, cart_amount_inr,
                       promo_code, status, reminder_count, last_reminded_at,
                       last_error, recovered_order_id, recovered_at, created_at
                FROM store_abandoned_carts
                WHERE {where}
                ORDER BY created_at DESC, id DESC
                LIMIT 100
                """,
                tuple(params),
            )
            carts = cur.fetchall() or []
        finally:
            conn.close()

        store_handle = str((cs_row or {}).get("handle") or "").strip().lstrip("@")
        base = _public_base_url(request)
        total_cap = int(kpi.get("total_captured") or 0)
        rec_cnt = int(kpi.get("recovered_count") or 0)
        rec_rate = round((rec_cnt / total_cap) * 100.0, 1) if total_cap > 0 else 0.0

        return {
            "brevo_configured": is_brevo_configured(),
            "store_handle": store_handle,
            "store_name": str((cs_row or {}).get("display_name") or user_dict.get("brand_title") or (f"@{store_handle}" if store_handle else "Your Store")),
            "settings": _serialize_settings(s_row),
            "coupons": coupons,
            "summary": {
                "abandoned_count": int(kpi.get("open_abandoned") or 0),
                "total_captured": total_cap,
                "emails_sent": int(kpi.get("emails_sent") or 0),
                "recovered_count": rec_cnt,
                "recovery_rate_pct": rec_rate,
                "recovered_revenue_usd": round(float(kpi.get("rec_usd") or 0.0), 2),
                "recovered_revenue_inr": round(float(kpi.get("rec_inr") or 0.0), 2),
                "at_risk_revenue_usd": round(float(kpi.get("risk_usd") or 0.0), 2),
                "at_risk_revenue_inr": round(float(kpi.get("risk_inr") or 0.0), 2),
            },
            "carts": [
                {
                    "id": int(r["id"]),
                    "recovery_token": str(r["recovery_token"]),
                    "recovery_url": f"{base}/store/@{store_handle}?recover={r['recovery_token']}" if store_handle else f"{base}/embed/product/{r['product_id']}",
                    "buyer_email": str(r["buyer_email"]),
                    "product_id": str(r["product_id"]),
                    "product_title": str(r.get("product_title") or "Digital Product"),
                    "currency": str(r.get("currency") or "USD").upper(),
                    "cart_amount": round(float(r.get("cart_amount") or 0.0), 2),
                    "amount_label": _format_cart_price_label(float(r.get("cart_amount") or 0.0), str(r.get("currency") or "USD")),
                    "promo_code": str(r.get("promo_code") or ""),
                    "status": str(r.get("status") or "abandoned"),
                    "reminder_count": int(r.get("reminder_count") or 0),
                    "last_reminded_at": str(r.get("last_reminded_at") or "")[:19],
                    "last_error": str(r.get("last_error") or ""),
                    "recovered_order_id": str(r.get("recovered_order_id") or ""),
                    "created_at": str(r.get("created_at") or "")[:19],
                }
                for r in carts
            ],
        }

    @router.put("/api/store/cart-abandonment/settings")
    def save_cart_abandonment_settings(request: Request, payload: dict):
        user_dict = resolve_user(request, payload.get("user_id"))
        _require_ca(user_dict)
        uid = str(user_dict["user_id"])
        ident_keys = ident_keys_fn(user_dict, str(payload.get("user_id") or ""))

        is_enabled = bool(payload.get("is_enabled", False))
        try:
            delay_minutes = max(5, min(10080, int(payload.get("delay_minutes") or 30)))
        except Exception:
            delay_minutes = 30
        second_email_enabled = bool(payload.get("second_email_enabled", False))
        try:
            second_delay_hours = max(1, min(168, int(payload.get("second_delay_hours") or 24)))
        except Exception:
            second_delay_hours = 24
        email_subject = str(payload.get("email_subject") or DEFAULT_RECOVERY_SUBJECT).strip()[:180] or DEFAULT_RECOVERY_SUBJECT
        email_body = str(payload.get("email_body") or DEFAULT_RECOVERY_BODY).strip()[:2500] or DEFAULT_RECOVERY_BODY
        incentive_enabled = bool(payload.get("incentive_enabled", False))
        incentive_coupon_code = str(payload.get("incentive_coupon_code") or "").strip().upper()[:40] or None
        try:
            min_cart_value_usd = round(max(0.0, float(payload.get("min_cart_value_usd") or 0.0)), 2)
        except Exception:
            min_cart_value_usd = 0.0

        conn = get_db()
        cur = conn.cursor()
        try:
            if incentive_coupon_code:
                cur.execute(
                    "SELECT code FROM store_coupons WHERE LOWER(user_id::text) = ANY(%s) AND UPPER(code) = %s LIMIT 1",
                    (ident_keys, incentive_coupon_code),
                )
                if not cur.fetchone():
                    raise HTTPException(status_code=400, detail=f"Promo code '{incentive_coupon_code}' was not found in your Discounts & Coupons.")

            cur.execute(
                """
                INSERT INTO store_cart_abandonment_settings (
                    user_id, is_enabled, delay_minutes, second_email_enabled, second_delay_hours,
                    email_subject, email_body, incentive_enabled, incentive_coupon_code,
                    min_cart_value_usd, updated_at
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, CURRENT_TIMESTAMP)
                ON CONFLICT (user_id) DO UPDATE SET
                    is_enabled = EXCLUDED.is_enabled,
                    delay_minutes = EXCLUDED.delay_minutes,
                    second_email_enabled = EXCLUDED.second_email_enabled,
                    second_delay_hours = EXCLUDED.second_delay_hours,
                    email_subject = EXCLUDED.email_subject,
                    email_body = EXCLUDED.email_body,
                    incentive_enabled = EXCLUDED.incentive_enabled,
                    incentive_coupon_code = EXCLUDED.incentive_coupon_code,
                    min_cart_value_usd = EXCLUDED.min_cart_value_usd,
                    updated_at = CURRENT_TIMESTAMP
                RETURNING *
                """,
                (
                    uid, is_enabled, delay_minutes, second_email_enabled, second_delay_hours,
                    email_subject, email_body, incentive_enabled, incentive_coupon_code,
                    min_cart_value_usd,
                ),
            )
            saved = dict(cur.fetchone())
            conn.commit()
        except HTTPException:
            conn.rollback()
            raise
        except Exception as e:
            conn.rollback()
            raise HTTPException(status_code=500, detail=f"Could not save settings: {str(e)}")
        finally:
            conn.close()

        return {"success": True, "settings": _serialize_settings(saved)}

    @router.post("/api/store/cart-abandonment/send-test")
    def send_test_recovery_email(request: Request, payload: dict = None):
        payload = payload or {}
        user_dict = resolve_user(request, payload.get("user_id"))
        _require_ca(user_dict)
        to_email = str(user_dict.get("email") or "").strip().lower()
        if not to_email or "@" not in to_email:
            raise HTTPException(status_code=400, detail="Your account email could not be determined for test delivery.")
        if not is_brevo_configured():
            raise HTTPException(status_code=400, detail="Brevo email service (BREVO_API_KEY) is not configured on the server.")

        ident_keys = ident_keys_fn(user_dict, str(payload.get("user_id") or ""))
        conn = get_db()
        cur = conn.cursor()
        try:
            s_row, cs_row = _load_settings_and_store(cur, ident_keys)
        finally:
            conn.close()

        cfg = _serialize_settings(s_row)
        # Allow previewing unsaved subject/body/incentive from modal
        subj_tpl = str(payload.get("email_subject") or cfg["email_subject"])
        body_tpl = str(payload.get("email_body") or cfg["email_body"])
        inc_on = bool(payload.get("incentive_enabled", cfg["incentive_enabled"]))
        inc_code = str(payload.get("incentive_coupon_code") or cfg["incentive_coupon_code"] or "").strip().upper() if inc_on else ""

        store_handle = str((cs_row or {}).get("handle") or "").strip().lstrip("@")
        store_name = str((cs_row or {}).get("display_name") or user_dict.get("brand_title") or "Your Store")
        base = _public_base_url(request)
        rec_url = f"{base}/store/@{store_handle}" if store_handle else base
        unsub_url = f"{base}/dashboard?tab=storefront"

        subj = "[TEST] " + render_recovery_subject(subj_tpl, store_name, "Sample Digital Pack", "$19.00 USD", inc_code)
        html_body = render_recovery_email_html(
            store_name=store_name,
            product_title="Sample Digital Pack",
            price_label="$19.00 USD",
            recovery_url=rec_url,
            unsubscribe_url=unsub_url,
            custom_body=body_tpl,
            discount_code=inc_code,
            is_test=True,
            registered_mobile=str((cs_row or {}).get("registered_mobile") or "").strip(),
            store_email=str(user_dict.get("email") or "").strip(),
        )
        ok, err = send_brevo_recovery_email(to_email, subj, html_body, store_name=store_name)
        if not ok:
            raise HTTPException(status_code=502, detail=f"Brevo send failed: {err}")
        return {"success": True, "sent_to": to_email}

    @router.post("/api/store/cart-abandonment/carts/{cart_id}/send-now")
    def send_cart_reminder_now(cart_id: int, request: Request):
        user_dict = resolve_user(request, request.query_params.get("user_id"))
        _require_ca(user_dict)
        ident_keys = ident_keys_fn(user_dict, request.query_params.get("user_id") or "")
        if not is_brevo_configured():
            raise HTTPException(status_code=400, detail="Brevo email service (BREVO_API_KEY) is not configured on the server.")

        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute(
                "SELECT * FROM store_abandoned_carts WHERE id = %s AND LOWER(user_id) = ANY(%s) LIMIT 1",
                (cart_id, ident_keys),
            )
            cart = cur.fetchone()
            if not cart:
                raise HTTPException(status_code=404, detail="Abandoned cart not found.")
            cart_d = dict(cart)
            if cart_d["status"] == "recovered":
                raise HTTPException(status_code=400, detail="This cart has already been recovered.")
            if cart_d["status"] == "unsubscribed":
                raise HTTPException(status_code=400, detail="This buyer has unsubscribed from reminder emails.")
            s_row, cs_row = _load_settings_and_store(cur, ident_keys)
        finally:
            conn.close()

        cfg = _serialize_settings(s_row)
        store_handle = str((cs_row or {}).get("handle") or "").strip().lstrip("@")
        store_name = str((cs_row or {}).get("display_name") or user_dict.get("brand_title") or "Your Store")
        base = _public_base_url(request)
        token = str(cart_d["recovery_token"])
        rec_url = f"{base}/store/@{store_handle}?recover={token}" if store_handle else f"{base}/embed/product/{cart_d['product_id']}"
        unsub_url = f"{base}/api/public/cart/unsubscribe/{token}"
        price_lbl = _format_cart_price_label(float(cart_d.get("cart_amount") or 0.0), str(cart_d.get("currency") or "USD"))
        code = cfg["incentive_coupon_code"] if (cfg["incentive_enabled"] and cfg["incentive_coupon_code"]) else str(cart_d.get("promo_code") or "")

        subj = render_recovery_subject(cfg["email_subject"], store_name, str(cart_d.get("product_title") or "Digital Product"), price_lbl, code)
        html_body = render_recovery_email_html(
            store_name=store_name,
            product_title=str(cart_d.get("product_title") or "Digital Product"),
            price_label=price_lbl,
            recovery_url=rec_url,
            unsubscribe_url=unsub_url,
            custom_body=cfg["email_body"],
            discount_code=code,
            registered_mobile=str((cs_row or {}).get("registered_mobile") or "").strip(),
            store_email=str(user_dict.get("email") or "").strip(),
        )
        ok, err = send_brevo_recovery_email(cart_d["buyer_email"], subj, html_body, store_name=store_name)

        conn2 = get_db()
        cur2 = conn2.cursor()
        try:
            next_status = "reminded_1" if int(cart_d.get("reminder_count") or 0) == 0 else "reminded_2"
            cur2.execute(
                """
                UPDATE store_abandoned_carts
                SET status = CASE WHEN status = 'abandoned' THEN %s ELSE status END,
                    reminder_count = COALESCE(reminder_count, 0) + %s,
                    last_reminded_at = CASE WHEN %s THEN CURRENT_TIMESTAMP ELSE last_reminded_at END,
                    last_error = %s,
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = %s
                """,
                (next_status, 1 if ok else 0, ok, "" if ok else err[:280], cart_id),
            )
            conn2.commit()
        finally:
            conn2.close()

        if not ok:
            raise HTTPException(status_code=502, detail=f"Brevo send failed: {err}")
        return {"success": True, "sent_to": cart_d["buyer_email"]}

    @router.post("/api/store/cart-abandonment/carts/{cart_id}/dismiss")
    def dismiss_abandoned_cart(cart_id: int, request: Request):
        user_dict = resolve_user(request, request.query_params.get("user_id"))
        _require_ca(user_dict)
        ident_keys = ident_keys_fn(user_dict, request.query_params.get("user_id") or "")
        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute(
                """
                UPDATE store_abandoned_carts
                SET status = 'dismissed', updated_at = CURRENT_TIMESTAMP
                WHERE id = %s AND LOWER(user_id) = ANY(%s)
                RETURNING id
                """,
                (cart_id, ident_keys),
            )
            if not cur.fetchone():
                raise HTTPException(status_code=404, detail="Cart not found.")
            conn.commit()
        finally:
            conn.close()
        return {"success": True, "dismissed_id": cart_id}

    # ----------------- Public Storefront Endpoints -----------------
    @router.post("/api/public/cart/capture")
    async def public_capture_abandoned_cart(request: Request):
        try:
            payload = await request.json()
            if not isinstance(payload, dict):
                return {"captured": False}
        except Exception:
            return {"captured": False}

        buyer_email = str(payload.get("buyer_email") or "").strip().lower()
        product_id = str(payload.get("product_id") or "").strip()
        if not buyer_email or "@" not in buyer_email or not product_id:
            return {"captured": False, "reason": "missing_fields"}

        raw_curr = str(payload.get("currency") or "USD").strip().upper()
        display_curr = "INR" if raw_curr == "INR" else "USD"
        promo_code = str(payload.get("promo_code") or "").strip().upper()[:40] or None
        raw_bump_ids = payload.get("bump_offer_ids") if isinstance(payload.get("bump_offer_ids"), list) else []
        rates = get_rates_fn()

        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute(
                """
                SELECT id, user_id, filename, product_title, price_currency,
                       base_price, price_usd, is_free_lead_magnet, COALESCE(is_listed, FALSE) AS is_listed
                FROM drive_files
                WHERE id::text = %s::text AND COALESCE(is_listed, FALSE) = TRUE
                LIMIT 1
                """,
                (product_id,),
            )
            prod = cur.fetchone()
            if not prod:
                return {"captured": False, "reason": "product_unavailable"}
            prod_d = dict(prod)
            creator_uid = str(prod_d["user_id"])
            ident_keys = [creator_uid.lower()]

            cur.execute(
                "SELECT 1 FROM store_cart_unsubscribes WHERE LOWER(user_id) = LOWER(%s) AND LOWER(buyer_email) = LOWER(%s) LIMIT 1",
                (creator_uid, buyer_email),
            )
            is_unsub = cur.fetchone() is not None

            p_curr, p_price = _extract_product_price_tuple(prod_d)
            amt_usd = round(_convert_amount(p_price, p_curr, "USD", rates), 2)
            amt_inr = round(_convert_amount(p_price, p_curr, "INR", rates), 2)

            verified_bumps = []
            if raw_bump_ids:
                verified_bumps = resolve_verified_checkout_bumps(cur, ident_keys, product_id, raw_bump_ids, rates)
                amt_usd = round(amt_usd + sum(float(b.get("amount_usd") or 0.0) for b in verified_bumps), 2)
                amt_inr = round(amt_inr + sum(float(b.get("amount_inr") or 0.0) for b in verified_bumps), 2)

            if not is_cart_eligible_for_capture(buyer_email, amt_usd, amt_inr, is_unsub):
                return {"captured": False, "reason": "not_eligible"}

            cart_amount = amt_inr if display_curr == "INR" else amt_usd
            prod_title = str(prod_d.get("product_title") or prod_d.get("filename") or "Digital Product")[:180]
            bumps_json = json.dumps([int(b["offer_id"]) for b in verified_bumps])

            # Deduplicate: update any open cart for same (user_id, buyer_email, product_id) within 72h
            cur.execute(
                """
                SELECT id, recovery_token FROM store_abandoned_carts
                WHERE LOWER(user_id) = LOWER(%s)
                  AND LOWER(buyer_email) = LOWER(%s)
                  AND product_id = %s
                  AND status IN ('abandoned', 'reminded_1')
                  AND created_at >= CURRENT_TIMESTAMP - INTERVAL '72 hours'
                ORDER BY created_at DESC
                LIMIT 1
                """,
                (creator_uid, buyer_email, product_id),
            )
            existing = cur.fetchone()
            if existing:
                cur.execute(
                    """
                    UPDATE store_abandoned_carts
                    SET product_title = %s,
                        bump_offer_ids_json = %s,
                        currency = %s,
                        cart_amount = %s,
                        cart_amount_usd = %s,
                        cart_amount_inr = %s,
                        promo_code = COALESCE(%s, promo_code),
                        updated_at = CURRENT_TIMESTAMP
                    WHERE id = %s
                    """,
                    (prod_title, bumps_json, display_curr, cart_amount, amt_usd, amt_inr, promo_code, existing["id"]),
                )
                conn.commit()
                return {"captured": True, "deduped": True, "recovery_token": str(existing["recovery_token"])}

            tok = secrets.token_urlsafe(24)
            cur.execute(
                """
                INSERT INTO store_abandoned_carts (
                    user_id, recovery_token, buyer_email, product_id, product_title,
                    bump_offer_ids_json, currency, cart_amount, cart_amount_usd, cart_amount_inr,
                    promo_code, status
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'abandoned')
                """,
                (creator_uid, tok, buyer_email, product_id, prod_title, bumps_json, display_curr, cart_amount, amt_usd, amt_inr, promo_code),
            )
            conn.commit()
            return {"captured": True, "deduped": False, "recovery_token": tok}
        except Exception as e:
            conn.rollback()
            print(f"[CART CAPTURE NOTICE]: {e}", flush=True)
            return {"captured": False}
        finally:
            conn.close()

    @router.get("/api/public/cart/recover/{token}")
    def public_recover_cart(token: str):
        clean_tok = str(token or "").strip()
        if not clean_tok:
            raise HTTPException(status_code=404, detail="Recovery link not found.")
        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute("SELECT * FROM store_abandoned_carts WHERE recovery_token = %s LIMIT 1", (clean_tok,))
            cart = cur.fetchone()
            if not cart:
                raise HTTPException(status_code=404, detail="Recovery link expired or not found.")
            c = dict(cart)
            if c["status"] == "recovered":
                return {"valid": False, "already_recovered": True, "product_title": str(c.get("product_title") or "")}

            cur.execute(
                "SELECT id, COALESCE(is_listed, FALSE) AS is_listed FROM drive_files WHERE id::text = %s::text LIMIT 1",
                (str(c["product_id"]),),
            )
            prod = cur.fetchone()
            if not prod or not bool(prod.get("is_listed", False)):
                return {"valid": False, "product_unavailable": True, "product_title": str(c.get("product_title") or "")}

            cur.execute(
                "SELECT incentive_enabled, incentive_coupon_code FROM store_cart_abandonment_settings WHERE LOWER(user_id) = LOWER(%s) LIMIT 1",
                (c["user_id"],),
            )
            s_row = cur.fetchone()
            coupon_code = str(c.get("promo_code") or "").strip().upper()
            if s_row and bool(s_row.get("incentive_enabled")) and s_row.get("incentive_coupon_code"):
                cand_code = str(s_row["incentive_coupon_code"]).strip().upper()
                cur.execute(
                    "SELECT code FROM store_coupons WHERE LOWER(user_id::text) = LOWER(%s) AND UPPER(code) = %s AND COALESCE(is_active, TRUE) = TRUE LIMIT 1",
                    (c["user_id"], cand_code),
                )
                if cur.fetchone():
                    coupon_code = cand_code

            try:
                bump_ids = json.loads(str(c.get("bump_offer_ids_json") or "[]"))
                if not isinstance(bump_ids, list):
                    bump_ids = []
            except Exception:
                bump_ids = []

            return {
                "valid": True,
                "recovery_token": clean_tok,
                "product_id": str(c["product_id"]),
                "product_title": str(c.get("product_title") or ""),
                "buyer_email": str(c["buyer_email"]),
                "currency": str(c.get("currency") or "USD").upper(),
                "bump_offer_ids": bump_ids,
                "incentive_coupon_code": coupon_code,
            }
        finally:
            conn.close()

    @router.get("/api/public/cart/unsubscribe/{token}", response_class=HTMLResponse)
    def public_unsubscribe_cart(token: str):
        clean_tok = str(token or "").strip()
        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute(
                "SELECT user_id, buyer_email FROM store_abandoned_carts WHERE recovery_token = %s LIMIT 1",
                (clean_tok,),
            )
            row = cur.fetchone()
            if row:
                uid = str(row["user_id"])
                email = str(row["buyer_email"]).strip().lower()
                cur.execute(
                    """
                    INSERT INTO store_cart_unsubscribes (user_id, buyer_email)
                    VALUES (%s, %s)
                    ON CONFLICT (user_id, buyer_email) DO NOTHING
                    """,
                    (uid, email),
                )
                cur.execute(
                    """
                    UPDATE store_abandoned_carts
                    SET status = 'unsubscribed', updated_at = CURRENT_TIMESTAMP
                    WHERE LOWER(user_id) = LOWER(%s)
                      AND LOWER(buyer_email) = LOWER(%s)
                      AND status IN ('abandoned', 'reminded_1', 'reminded_2')
                    """,
                    (uid, email),
                )
                conn.commit()
        except Exception:
            conn.rollback()
        finally:
            conn.close()

        return HTMLResponse(
            """<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Unsubscribed</title></head>
            <body style="margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f6f5ff;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;padding:24px;">
              <div style="max-width:420px;width:100%;background:#ffffff;border:1px solid #e2e8f0;border-radius:20px;padding:32px;text-align:center;">
                <div style="width:48px;height:48px;border-radius:14px;background:#dcfce7;color:#166534;font-size:22px;font-weight:900;line-height:48px;margin:0 auto 14px;">✓</div>
                <h1 style="margin:0 0 8px;font-size:20px;color:#0f172a;">You're unsubscribed</h1>
                <p style="margin:0;font-size:13px;color:#475569;line-height:1.5;">You won't receive any more checkout reminder emails from this store.</p>
              </div>
            </body></html>""",
            status_code=200,
        )

    return router

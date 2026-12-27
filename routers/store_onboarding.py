"""
Creator Store Onboarding & Getting Started Checklist Router.
Mounted from main.py with zero circular imports via dependency injection.
"""

from datetime import datetime, timedelta
import json
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException, Request, Response


_DB_INIT_LOCK = __import__('threading').Lock()
_DB_INIT_DONE = False

def init_store_onboarding_db(get_db_fn) -> None:
    global _DB_INIT_DONE
    with _DB_INIT_LOCK:
        if _DB_INIT_DONE:
            return
        _DB_INIT_DONE = True
    """Idempotently creates/migrates the store_onboarding table (never drops columns)."""
    conn = None
    try:
        conn = get_db_fn()
        cursor = conn.cursor()
        stmts = [
            """
            CREATE TABLE IF NOT EXISTS store_onboarding (
                user_id TEXT PRIMARY KEY,
                completed BOOLEAN DEFAULT FALSE,
                business_type VARCHAR(80),
                product_categories_json TEXT DEFAULT '[]',
                brand_name VARCHAR(160),
                primary_currency VARCHAR(12) DEFAULT 'USD',
                audience_size VARCHAR(64),
                primary_channel VARCHAR(80),
                monthly_goal VARCHAR(80),
                checklist_dismissed BOOLEAN DEFAULT FALSE,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """,
            "ALTER TABLE store_onboarding ADD COLUMN IF NOT EXISTS completed BOOLEAN DEFAULT FALSE;",
            "ALTER TABLE store_onboarding ADD COLUMN IF NOT EXISTS business_type VARCHAR(80);",
            "ALTER TABLE store_onboarding ADD COLUMN IF NOT EXISTS product_categories_json TEXT DEFAULT '[]';",
            "ALTER TABLE store_onboarding ADD COLUMN IF NOT EXISTS brand_name VARCHAR(160);",
            "ALTER TABLE store_onboarding ADD COLUMN IF NOT EXISTS primary_currency VARCHAR(12) DEFAULT 'USD';",
            "ALTER TABLE store_onboarding ADD COLUMN IF NOT EXISTS audience_size VARCHAR(64);",
            "ALTER TABLE store_onboarding ADD COLUMN IF NOT EXISTS primary_channel VARCHAR(80);",
            "ALTER TABLE store_onboarding ADD COLUMN IF NOT EXISTS monthly_goal VARCHAR(80);",
            "ALTER TABLE store_onboarding ADD COLUMN IF NOT EXISTS checklist_dismissed BOOLEAN DEFAULT FALSE;",
            "ALTER TABLE store_onboarding ADD COLUMN IF NOT EXISTS created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP;",
            "ALTER TABLE store_onboarding ADD COLUMN IF NOT EXISTS updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP;",
        ]
        for stmt in stmts:
            try:
                cursor.execute(stmt)
                conn.commit()
            except Exception as ex:
                conn.rollback()
                print(f"[STORE ONBOARDING MIGRATION NOTICE]: {ex}", flush=True)
        cursor.close()
        print("[STORE ONBOARDING DB]: Schema verified.", flush=True)
    except Exception as e:
        print(f"[STORE ONBOARDING DB INIT NOTICE]: {e}", flush=True)
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass


def _safe_json_list(raw_val: Any) -> List[str]:
    if isinstance(raw_val, list):
        return [str(x).strip() for x in raw_val if str(x).strip()]
    if not raw_val:
        return []
    try:
        parsed = json.loads(str(raw_val))
        if isinstance(parsed, list):
            return [str(x).strip() for x in parsed if str(x).strip()]
    except Exception:
        pass
    return []


def create_store_onboarding_router(deps: Dict[str, Any]) -> APIRouter:
    router = APIRouter(tags=["store-onboarding"])
    get_db = deps["get_db"]
    resolve_user = deps["resolve_user"]
    ident_keys_fn = deps["ident_keys"]
    payout_summary_fn = deps["payout_summary"]
    invalidate_store_cache = deps.get("invalidate_store_cache")

    @router.get("/api/store/onboarding")
    def get_store_onboarding(request: Request, response: Response, user_id: Optional[str] = None, refresh: Optional[str] = None):
        response.headers["Cache-Control"] = "private, no-store"
        user_dict = resolve_user(request, user_id)
        uid = str(user_dict["user_id"])
        ident_keys = ident_keys_fn(user_dict, user_id or "")
        payout = payout_summary_fn(user_dict)

        conn = get_db()
        cursor = conn.cursor()
        try:
            cursor.execute(
                "SELECT * FROM store_onboarding WHERE LOWER(user_id) = ANY(%s) ORDER BY updated_at DESC NULLS LAST LIMIT 1",
                (ident_keys,),
            )
            ob_row = cursor.fetchone()

            cursor.execute(
                "SELECT handle, display_name, is_published FROM creator_stores WHERE LOWER(user_id::text) = ANY(%s) ORDER BY updated_at DESC NULLS LAST LIMIT 1",
                (ident_keys,),
            )
            store_row = cursor.fetchone()

            cursor.execute(
                "SELECT COUNT(*) AS cnt FROM drive_files WHERE LOWER(user_id::text) = ANY(%s) AND COALESCE(is_listed, FALSE) = TRUE",
                (ident_keys,),
            )
            prod_cnt = int((cursor.fetchone() or {}).get("cnt") or 0)

            # Real 30-day daily sales & leads series for the Home overview chart
            cursor.execute(
                """
                SELECT DATE(created_at) AS day,
                       COUNT(*) FILTER (WHERE status IN ('paid', 'completed')) AS orders,
                       COUNT(*) FILTER (WHERE gateway = 'free') AS leads,
                       COALESCE(SUM(CASE WHEN status IN ('paid', 'completed') AND UPPER(COALESCE(currency,'USD')) = 'USD' THEN amount ELSE 0 END), 0) AS rev_usd,
                       COALESCE(SUM(CASE WHEN status IN ('paid', 'completed') AND UPPER(COALESCE(currency,'USD')) = 'INR' THEN amount ELSE 0 END), 0) AS rev_inr
                FROM store_leads_orders
                WHERE (LOWER(creator_user_id::text) = ANY(%s)
                       OR LOWER(COALESCE(seller_id, '')) = ANY(%s)
                       OR LOWER(COALESCE(seller_email, '')) = ANY(%s))
                  AND created_at >= CURRENT_TIMESTAMP - INTERVAL '30 days'
                GROUP BY DATE(created_at)
                ORDER BY DATE(created_at) ASC
                """,
                (ident_keys, ident_keys, ident_keys),
            )
            daily_rows = cursor.fetchall() or []
        finally:
            conn.close()

        day_map = {
            str(r["day"])[:10]: {
                "date": str(r["day"])[:10],
                "orders": int(r.get("orders") or 0),
                "leads": int(r.get("leads") or 0),
                "rev_usd": round(float(r.get("rev_usd") or 0.0), 2),
                "rev_inr": round(float(r.get("rev_inr") or 0.0), 2),
            }
            for r in daily_rows
        }
        today = datetime.utcnow().date()
        daily_series = []
        for offset in range(29, -1, -1):
            d_key = (today - timedelta(days=offset)).isoformat()
            daily_series.append(
                day_map.get(
                    d_key,
                    {"date": d_key, "orders": 0, "leads": 0, "rev_usd": 0.0, "rev_inr": 0.0},
                )
            )

        email_val = str(user_dict.get("email") or "").strip().lower()
        email_verified = bool(email_val and "@" in email_val)
        setup_done = bool(ob_row and ob_row.get("completed"))
        customized = bool(store_row and store_row.get("handle") and store_row.get("display_name"))
        has_product = prod_cnt > 0
        payout_done = bool(payout.get("payout_connected"))
        launched = bool(store_row and store_row.get("handle") and store_row.get("is_published"))

        checklist = [
            {
                "id": "verify_email",
                "title": "Verify your email",
                "description": f"Signed in as {email_val}" if email_verified else "Confirm your creator email to send receipts.",
                "completed": email_verified,
                "action": "settings-login",
                "cta": "Account Security",
            },
            {
                "id": "setup_questions",
                "title": "Answer store setup questions",
                "description": "Tell us what you sell so we can tailor your storefront.",
                "completed": setup_done,
                "action": "open-wizard",
                "cta": "Start Wizard",
            },
            {
                "id": "customize_store",
                "title": "Customize your store",
                "description": "Set your @handle, display name, branding & banner media.",
                "completed": customized,
                "action": "store-builder",
                "cta": "Customize Store",
            },
            {
                "id": "first_product",
                "title": "Add your first product",
                "description": f"{prod_cnt} product{'s' if prod_cnt != 1 else ''} live from your Vault." if has_product else "Publish a Vault file as a free drop or paid product.",
                "completed": has_product,
                "action": "products",
                "cta": "Add Product",
            },
            {
                "id": "connect_payouts",
                "title": "Connect direct payouts",
                "description": "Link Cashfree (INR/UPI) or PayPal (Global) with 0% Zephyr fee.",
                "completed": payout_done,
                "action": "settings-payments",
                "cta": "Connect Payouts",
            },
            {
                "id": "launch_store",
                "title": "Launch & view live store",
                "description": f"Live at /store/@{store_row['handle']}" if launched else "Toggle Store Live and share your link with buyers.",
                "completed": launched,
                "action": "launch-store",
                "cta": "View Live Store" if launched else "Launch Store",
            },
        ]

        done_count = sum(1 for item in checklist if item["completed"])
        total_count = len(checklist)
        progress_pct = int(round((done_count / total_count) * 100)) if total_count else 0

        onboarding_data = {
            "completed": bool(ob_row.get("completed")) if ob_row else False,
            "business_type": (ob_row.get("business_type") or "") if ob_row else "",
            "product_categories": _safe_json_list(ob_row.get("product_categories_json")) if ob_row else [],
            "brand_name": (ob_row.get("brand_name") or "") if ob_row else "",
            "primary_currency": (ob_row.get("primary_currency") or "USD") if ob_row else "USD",
            "audience_size": (ob_row.get("audience_size") or "") if ob_row else "",
            "primary_channel": (ob_row.get("primary_channel") or "") if ob_row else "",
            "monthly_goal": (ob_row.get("monthly_goal") or "") if ob_row else "",
            "checklist_dismissed": bool(ob_row.get("checklist_dismissed")) if ob_row else False,
        }

        return {
            "onboarding": onboarding_data,
            "checklist": checklist,
            "completed_count": done_count,
            "total_count": total_count,
            "progress_pct": progress_pct,
            "checklist_dismissed": onboarding_data["checklist_dismissed"],
            "store_handle": (store_row.get("handle") or "") if store_row else "",
            "store_url": f"/store/@{store_row['handle']}" if (store_row and store_row.get("handle")) else "",
            "daily_series": daily_series,
        }

    @router.post("/api/store/onboarding")
    def save_store_onboarding(request: Request, payload: dict):
        user_dict = resolve_user(request, payload.get("user_id"))
        uid = str(user_dict["user_id"])
        ident_keys = ident_keys_fn(user_dict, str(payload.get("user_id") or ""))

        business_type = str(payload.get("business_type") or "").strip()[:80]
        raw_cats = payload.get("product_categories") or []
        cats = _safe_json_list(raw_cats)[:12]
        brand_name = str(payload.get("brand_name") or "").strip()[:160]
        primary_currency = str(payload.get("primary_currency") or "USD").strip().upper()[:12] or "USD"
        audience_size = str(payload.get("audience_size") or "").strip()[:64]
        primary_channel = str(payload.get("primary_channel") or "").strip()[:80]
        monthly_goal = str(payload.get("monthly_goal") or "").strip()[:80]

        conn = get_db()
        cursor = conn.cursor()
        applied_handle = ""
        try:
            cursor.execute(
                """
                INSERT INTO store_onboarding (
                    user_id, completed, business_type, product_categories_json,
                    brand_name, primary_currency, audience_size, primary_channel,
                    monthly_goal, updated_at
                )
                VALUES (%s, TRUE, %s, %s, %s, %s, %s, %s, %s, CURRENT_TIMESTAMP)
                ON CONFLICT (user_id) DO UPDATE SET
                    completed = TRUE,
                    business_type = EXCLUDED.business_type,
                    product_categories_json = EXCLUDED.product_categories_json,
                    brand_name = EXCLUDED.brand_name,
                    primary_currency = EXCLUDED.primary_currency,
                    audience_size = EXCLUDED.audience_size,
                    primary_channel = EXCLUDED.primary_channel,
                    monthly_goal = EXCLUDED.monthly_goal,
                    updated_at = CURRENT_TIMESTAMP
                """,
                (
                    uid,
                    business_type,
                    json.dumps(cats),
                    brand_name,
                    primary_currency,
                    audience_size,
                    primary_channel,
                    monthly_goal,
                ),
            )

            # Auto-apply brand_name to creator_stores if display_name is currently empty
            if brand_name:
                cursor.execute(
                    """
                    UPDATE creator_stores
                    SET display_name = %s, updated_at = CURRENT_TIMESTAMP
                    WHERE LOWER(user_id::text) = ANY(%s)
                      AND (display_name IS NULL OR TRIM(display_name) = '')
                    RETURNING handle
                    """,
                    (brand_name, ident_keys),
                )
                upd = cursor.fetchone()
                if upd and upd.get("handle"):
                    applied_handle = str(upd["handle"])

            conn.commit()
        except Exception as e:
            conn.rollback()
            raise HTTPException(status_code=500, detail=f"Could not save onboarding answers: {str(e)}")
        finally:
            conn.close()

        if applied_handle and invalidate_store_cache:
            try:
                invalidate_store_cache(applied_handle)
            except Exception:
                pass

        return {
            "success": True,
            "completed": True,
            "brand_name": brand_name,
            "primary_currency": primary_currency,
        }

    @router.post("/api/store/onboarding/dismiss")
    def dismiss_store_onboarding(request: Request, payload: dict):
        user_dict = resolve_user(request, payload.get("user_id"))
        uid = str(user_dict["user_id"])
        dismissed = bool(payload.get("dismissed", True))

        conn = get_db()
        cursor = conn.cursor()
        try:
            cursor.execute(
                """
                INSERT INTO store_onboarding (user_id, checklist_dismissed, updated_at)
                VALUES (%s, %s, CURRENT_TIMESTAMP)
                ON CONFLICT (user_id) DO UPDATE SET
                    checklist_dismissed = EXCLUDED.checklist_dismissed,
                    updated_at = CURRENT_TIMESTAMP
                """,
                (uid, dismissed),
            )
            conn.commit()
        except Exception as e:
            conn.rollback()
            raise HTTPException(status_code=500, detail=f"Could not update checklist preference: {str(e)}")
        finally:
            conn.close()

        return {"success": True, "checklist_dismissed": dismissed}

    return router

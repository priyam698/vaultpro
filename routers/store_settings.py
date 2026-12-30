"""
Creator Store Account Settings (8 Payhip-style tabs) & Shipping Profiles Router.
Mounted from main.py with zero circular imports via dependency injection.
Strictly enforces server-side plan gating (Plus+ / Pro).
"""

import hashlib
import json
import secrets
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException, Request, Response

from services.shipping_zones import (
    COUNTRY_NAME_BY_CODE,
    get_country_default_currency,
    get_country_name,
    get_shipping_registry_payload,
    normalize_country_codes,
    normalize_profile_record,
    normalize_shipping_currency,
    resolve_country_code,
)
from services.webhook_dispatcher import (
    DEFAULT_WEBHOOK_EVENTS,
    deliver_webhook_sync,
    encrypt_webhook_secret,
    generate_standard_webhook_secret,
    init_webhook_db,
    is_legacy_plaintext_secret,
    mask_webhook_secret,
    normalize_webhook_events,
    resolve_usable_webhook_secret,
    validate_webhook_url,
)


_DB_INIT_LOCK = __import__('threading').Lock()
_DB_INIT_DONE = False

def init_store_settings_db(get_db_fn) -> None:
    global _DB_INIT_DONE
    with _DB_INIT_LOCK:
        if _DB_INIT_DONE:
            return
        _DB_INIT_DONE = True
    """Idempotently creates/migrates store_account_settings & store_shipping_profiles."""
    conn = None
    try:
        conn = get_db_fn()
        cursor = conn.cursor()
        stmts = [
            """
            CREATE TABLE IF NOT EXISTS store_account_settings (
                user_id TEXT PRIMARY KEY,
                tax_enabled BOOLEAN DEFAULT FALSE,
                tax_region VARCHAR(80) DEFAULT '',
                default_tax_rate_pct REAL DEFAULT 0.0,
                collect_buyer_tax_id BOOLEAN DEFAULT FALSE,
                tax_inclusive BOOLEAN DEFAULT FALSE,
                local_pickup_enabled BOOLEAN DEFAULT FALSE,
                local_pickup_address TEXT DEFAULT '',
                local_pickup_instructions TEXT DEFAULT '',
                pdf_stamping_enabled BOOLEAN DEFAULT FALSE,
                default_download_limit INT DEFAULT 0,
                notify_on_sale BOOLEAN DEFAULT TRUE,
                notify_low_inventory BOOLEAN DEFAULT FALSE,
                low_inventory_threshold INT DEFAULT 5,
                weight_unit VARCHAR(16) DEFAULT 'metric',
                post_checkout_redirect_url TEXT DEFAULT '',
                custom_receipt_message TEXT DEFAULT '',
                checkout_questions_json TEXT DEFAULT '[]',
                two_factor_enabled BOOLEAN DEFAULT FALSE,
                buyer_portal_login_mode VARCHAR(24) DEFAULT 'email_magic',
                api_key_hash TEXT,
                api_key_prefix VARCHAR(24),
                webhook_secret TEXT,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS store_shipping_profiles (
                id SERIAL PRIMARY KEY,
                user_id TEXT NOT NULL,
                name VARCHAR(120) NOT NULL,
                is_general BOOLEAN DEFAULT FALSE,
                countries_json TEXT DEFAULT '[]',
                base_rate REAL DEFAULT 0.0,
                additional_item_rate REAL DEFAULT 0.0,
                free_shipping_threshold REAL DEFAULT 0.0,
                estimated_delivery VARCHAR(80) DEFAULT '5-7 business days',
                product_ids_json TEXT DEFAULT '[]',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """,
            "CREATE INDEX IF NOT EXISTS idx_shipping_profiles_user ON store_shipping_profiles (LOWER(user_id));",
            "ALTER TABLE store_account_settings ADD COLUMN IF NOT EXISTS buyer_portal_login_mode VARCHAR(24) DEFAULT 'email_magic';",
            "ALTER TABLE store_account_settings ADD COLUMN IF NOT EXISTS api_key_hash TEXT;",
            "ALTER TABLE store_account_settings ADD COLUMN IF NOT EXISTS api_key_prefix VARCHAR(24);",
            "ALTER TABLE store_account_settings ADD COLUMN IF NOT EXISTS webhook_secret TEXT;",
            "ALTER TABLE store_account_settings ADD COLUMN IF NOT EXISTS store_country_code VARCHAR(8);",
            "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS store_country_code VARCHAR(8);",
            "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS header_bg_color TEXT DEFAULT '';",
            "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS page_bg_mode VARCHAR(20) DEFAULT 'default';",
            "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS page_bg_preset VARCHAR(32) DEFAULT 'default';",
            "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS page_bg_color TEXT DEFAULT '';",
            "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS page_bg_image_url TEXT DEFAULT '';",
            "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS page_bg_overlay INT DEFAULT 20;",
            "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS hero_text_color TEXT DEFAULT '';",
            "ALTER TABLE store_shipping_profiles ADD COLUMN IF NOT EXISTS is_worldwide BOOLEAN DEFAULT FALSE;",
            "ALTER TABLE store_shipping_profiles ADD COLUMN IF NOT EXISTS country_codes_json TEXT DEFAULT '[]';",
            "ALTER TABLE store_shipping_profiles ADD COLUMN IF NOT EXISTS currency VARCHAR(10) DEFAULT 'USD';",
            "ALTER TABLE store_shipping_profiles ADD COLUMN IF NOT EXISTS customs_note TEXT DEFAULT '';",
        ]
        for stmt in stmts:
            try:
                cursor.execute(stmt)
                conn.commit()
            except Exception as ex:
                conn.rollback()
                print(f"[STORE SETTINGS MIGRATION NOTICE]: {ex}", flush=True)
        cursor.close()
        print("[STORE SETTINGS DB]: Schema verified.", flush=True)
        init_webhook_db(get_db_fn)
    except Exception as e:
        print(f"[STORE SETTINGS DB INIT NOTICE]: {e}", flush=True)
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass


def _parse_json_list(raw_val: Any) -> List[Any]:
    if isinstance(raw_val, list):
        return raw_val
    if not raw_val:
        return []
    try:
        parsed = json.loads(str(raw_val))
        return parsed if isinstance(parsed, list) else []
    except Exception:
        return []


def _sanitize_questions(raw_questions: Any) -> List[Dict[str, Any]]:
    items = _parse_json_list(raw_questions)
    out: List[Dict[str, Any]] = []
    for q in items[:15]:
        if not isinstance(q, dict):
            continue
        label = str(q.get("label") or "").strip()[:180]
        if not label:
            continue
        qtype = str(q.get("type") or "text").strip().lower()
        if qtype not in ("text", "dropdown", "checkbox"):
            qtype = "text"
        opts = [str(o).strip()[:80] for o in (q.get("options") or []) if str(o).strip()][:12]
        out.append({
            "id": str(q.get("id") or f"q_{len(out)+1}")[:40],
            "label": label,
            "type": qtype,
            "required": bool(q.get("required", False)),
            "options": opts if qtype == "dropdown" else [],
        })
    return out


def _serialize_settings_row(row: Optional[dict]) -> dict:
    r = row or {}
    return {
        "tax_enabled": bool(r.get("tax_enabled", False)),
        "tax_region": str(r.get("tax_region") or ""),
        "default_tax_rate_pct": round(float(r.get("default_tax_rate_pct") or 0.0), 2),
        "collect_buyer_tax_id": bool(r.get("collect_buyer_tax_id", False)),
        "tax_inclusive": bool(r.get("tax_inclusive", False)),
        "local_pickup_enabled": bool(r.get("local_pickup_enabled", False)),
        "local_pickup_address": str(r.get("local_pickup_address") or ""),
        "local_pickup_instructions": str(r.get("local_pickup_instructions") or ""),
        "pdf_stamping_enabled": bool(r.get("pdf_stamping_enabled", False)),
        "default_download_limit": int(r.get("default_download_limit") or 0),
        "notify_on_sale": bool(r.get("notify_on_sale", True)),
        "notify_low_inventory": bool(r.get("notify_low_inventory", False)),
        "low_inventory_threshold": int(r.get("low_inventory_threshold") or 5),
        "weight_unit": "imperial" if str(r.get("weight_unit") or "metric").lower() == "imperial" else "metric",
        "post_checkout_redirect_url": str(r.get("post_checkout_redirect_url") or ""),
        "custom_receipt_message": str(r.get("custom_receipt_message") or ""),
        "checkout_questions": _sanitize_questions(r.get("checkout_questions_json")),
        "two_factor_enabled": bool(r.get("two_factor_enabled", False)),
        "buyer_portal_login_mode": str(r.get("buyer_portal_login_mode") or "email_magic"),
        "developer": {
            "has_api_key": bool(r.get("api_key_hash")),
            "api_key_prefix": str(r.get("api_key_prefix") or ""),
            "has_webhook_secret": bool(r.get("webhook_secret_enc") or r.get("webhook_secret")),
            "webhook_secret_preview": mask_webhook_secret(str(r.get("webhook_secret") or "")) if r.get("webhook_secret") else ("whsec_••••••" if r.get("webhook_secret_enc") else ""),
            "webhook_secret_encrypted": bool(r.get("webhook_secret_enc")),
            "needs_secret_rotation": bool((not r.get("webhook_secret_enc")) and (is_legacy_plaintext_secret(r.get("webhook_secret")) or bool(r.get("webhook_secret")))),
            "webhook_url": str(r.get("webhook_url") or ""),
            "webhook_enabled": bool(r.get("webhook_enabled", False)),
            "webhook_events": normalize_webhook_events(r.get("webhook_events")),
            "mcp_endpoint_url": "/api/mcp/store",
        },
        "updated_at": str(r.get("updated_at") or "")[:19],
    }


def _serialize_shipping_profile(row: dict) -> dict:
    return normalize_profile_record(dict(row))


def create_store_settings_router(deps: Dict[str, Any]) -> APIRouter:
    router = APIRouter(tags=["store-settings"])
    get_db = deps["get_db"]
    resolve_user = deps["resolve_user"]
    ident_keys_fn = deps["ident_keys"]
    resolve_tier_fn = deps["resolve_tier"]
    has_tier_fn = deps["has_plan_tier"]
    require_tier_fn = deps["require_plan_tier"]
    payout_summary_fn = deps["payout_summary"]
    feature_flags_fn = deps["feature_flags"]
    sanitize_url_fn = deps["sanitize_url"]

    def _settings_flags(user_dict: dict) -> dict:
        base = dict(feature_flags_fn(user_dict) or {})
        is_plus = has_tier_fn(user_dict, "plus")
        is_pro = has_tier_fn(user_dict, "pro")
        base.update({
            "taxes": is_plus,
            "shipping_profiles": is_plus,
            "pdf_stamping": is_plus,
            "custom_checkout_questions": is_plus,
            "post_checkout_redirect": is_plus,
            "developer_api": is_pro,
        })
        return base

    def _resolve_merchant_home_country(cursor, ident_keys: List[str]) -> str:
        cs_cc = ""
        try:
            cursor.execute(
                "SELECT store_country_code FROM creator_stores WHERE LOWER(user_id::text) = ANY(%s) ORDER BY updated_at DESC NULLS LAST LIMIT 1",
                (ident_keys,),
            )
            r = cursor.fetchone()
            cs_cc = resolve_country_code((r or {}).get("store_country_code"))
        except Exception:
            cs_cc = ""
        if cs_cc:
            return cs_cc
        try:
            cursor.execute(
                "SELECT store_country_code FROM store_account_settings WHERE LOWER(user_id) = ANY(%s) ORDER BY updated_at DESC NULLS LAST LIMIT 1",
                (ident_keys,),
            )
            r2 = cursor.fetchone()
            return resolve_country_code((r2 or {}).get("store_country_code"))
        except Exception:
            return ""

    @router.get("/api/store/settings/all")
    def get_all_store_settings(request: Request, response: Response, user_id: Optional[str] = None, refresh: Optional[str] = None):
        response.headers["Cache-Control"] = "private, no-store"
        user_dict = resolve_user(request, user_id)
        ident_keys = ident_keys_fn(user_dict, user_id or "")
        tier, quota_bytes, _ = resolve_tier_fn(user_dict)
        ent_live = None
        if "get_user_entitlements" in deps:
            try:
                ent_live = deps["get_user_entitlements"](str(user_dict.get("user_id") or ""))
                if ent_live and ent_live.get("tier"):
                    tier = ent_live["tier"]
                    quota_bytes = ent_live.get("quota_bytes", quota_bytes)
            except Exception:
                ent_live = None
        clean_tier = str(tier or "free").strip().lower()
        plan_label = str((ent_live or {}).get("display_name") or clean_tier.upper())
        payout = payout_summary_fn(user_dict)

        conn = get_db()
        cursor = conn.cursor()
        try:
            cursor.execute(
                "SELECT * FROM store_account_settings WHERE LOWER(user_id) = ANY(%s) ORDER BY updated_at DESC NULLS LAST LIMIT 1",
                (ident_keys,),
            )
            settings_row = cursor.fetchone()

            cursor.execute(
                "SELECT * FROM store_shipping_profiles WHERE LOWER(user_id) = ANY(%s) ORDER BY is_general DESC, created_at ASC",
                (ident_keys,),
            )
            profiles = cursor.fetchall() or []

            cursor.execute(
                "SELECT handle, display_name, headline, bio, custom_domain, is_published, registered_mobile, delivery_conditions, store_country_code, header_bg_color, page_bg_mode, page_bg_preset, page_bg_color, page_bg_image_url, page_bg_overlay, hero_text_color FROM creator_stores WHERE LOWER(user_id::text) = ANY(%s) ORDER BY updated_at DESC NULLS LAST LIMIT 1",
                (ident_keys,),
            )
            store_row = cursor.fetchone()
        finally:
            conn.close()

        settings_dict = dict(settings_row) if settings_row else {}
        store_dict = dict(store_row) if store_row else None
        home_cc = resolve_country_code((store_dict or {}).get("store_country_code")) or resolve_country_code(settings_dict.get("store_country_code"))
        home_name = get_country_name(home_cc) if home_cc else ""
        home_curr = get_country_default_currency(home_cc) if home_cc else "USD"
        if store_dict is not None:
            store_dict["store_country_code"] = home_cc
            store_dict["store_country_name"] = home_name
            store_dict["store_default_currency"] = home_curr

        auth_flags = dict(_settings_flags(user_dict))
        if ent_live and isinstance(ent_live.get("features"), dict):
            lf = ent_live["features"]
            auth_flags.update({
                "taxes": bool(lf.get("taxes", False)),
                "shipping_profiles": bool(lf.get("shipping_profiles", False)),
                "pdf_stamping": bool(lf.get("pdf_stamping", False)),
                "custom_checkout_questions": bool(lf.get("custom_checkout_questions", False)),
                "post_checkout_redirect": bool(lf.get("post_checkout_redirect", False)),
                "developer_api": bool(lf.get("developer_api", False)),
            })
        serialized_settings = _serialize_settings_row(settings_dict if settings_dict else None)
        serialized_settings["store_country_code"] = home_cc
        serialized_settings["store_country_name"] = home_name
        serialized_settings["store_default_currency"] = home_curr
        return {
            "tier": clean_tier,
            "plan_name": plan_label,
            "quota_bytes": int(quota_bytes or 0),
            "email": str(user_dict.get("email") or ""),
            "features": auth_flags,
            "plan": ent_live,
            "entitlements": ent_live,
            "payout": payout,
            "store_country_code": home_cc,
            "store_country_name": home_name,
            "store_default_currency": home_curr,
            "store": store_dict,
            "settings": serialized_settings,
            "shipping_profiles": [_serialize_shipping_profile(dict(p)) for p in profiles],
            "shipping_registry": get_shipping_registry_payload(),
        }

    @router.post("/api/store/settings/save")
    def save_store_settings(request: Request, payload: dict):
        user_dict = resolve_user(request, payload.get("user_id"))
        uid = str(user_dict["user_id"])
        ident_keys = ident_keys_fn(user_dict, str(payload.get("user_id") or ""))
        is_plus = has_tier_fn(user_dict, "plus")

        # Load current row so partial tab saves never wipe other tabs
        conn = get_db()
        cursor = conn.cursor()
        try:
            cursor.execute(
                "SELECT * FROM store_account_settings WHERE LOWER(user_id) = ANY(%s) ORDER BY updated_at DESC NULLS LAST LIMIT 1",
                (ident_keys,),
            )
            cur = dict(cursor.fetchone() or {})
        finally:
            conn.close()

        # Server-side plan-gating on Plus+ fields when actively enabling/modifying them
        tax_enabled = bool(payload.get("tax_enabled", cur.get("tax_enabled", False)))
        tax_region = str(payload.get("tax_region", cur.get("tax_region") or "")).strip()[:80]
        try:
            default_tax_rate_pct = round(max(0.0, min(50.0, float(payload.get("default_tax_rate_pct", cur.get("default_tax_rate_pct") or 0.0)))), 2)
        except Exception:
            raise HTTPException(status_code=400, detail="Invalid default tax rate percentage.")
        collect_buyer_tax_id = bool(payload.get("collect_buyer_tax_id", cur.get("collect_buyer_tax_id", False)))
        tax_inclusive = bool(payload.get("tax_inclusive", cur.get("tax_inclusive", False)))
        if not is_plus and (
            ("tax_enabled" in payload and tax_enabled)
            or ("collect_buyer_tax_id" in payload and collect_buyer_tax_id)
            or ("tax_inclusive" in payload and tax_inclusive)
        ):
            require_tier_fn(user_dict, "plus", "Automated Taxes (VAT / GST / Sales Tax)")

        local_pickup_enabled = bool(payload.get("local_pickup_enabled", cur.get("local_pickup_enabled", False)))
        local_pickup_address = str(payload.get("local_pickup_address", cur.get("local_pickup_address") or "")).strip()[:500]
        local_pickup_instructions = str(payload.get("local_pickup_instructions", cur.get("local_pickup_instructions") or "")).strip()[:800]
        has_delivery_conditions = "delivery_conditions" in payload
        delivery_conditions_val = str(payload.get("delivery_conditions") or "").strip()[:4000] if has_delivery_conditions else None
        has_registered_mobile = "registered_mobile" in payload
        registered_mobile_val = str(payload.get("registered_mobile") or "").strip()[:40] if has_registered_mobile else None
        has_store_country = "store_country_code" in payload
        store_country_val = None
        if has_store_country:
            raw_scc = str(payload.get("store_country_code") or "").strip()
            if raw_scc:
                resolved_scc = resolve_country_code(raw_scc)
                if not resolved_scc:
                    raise HTTPException(status_code=400, detail="Please select a valid ISO-2 Store Home Country.")
                store_country_val = resolved_scc
            else:
                store_country_val = ""
        if not is_plus and "local_pickup_enabled" in payload and local_pickup_enabled:
            require_tier_fn(user_dict, "plus", "Shipping & Local Pickup")

        pdf_stamping_enabled = bool(payload.get("pdf_stamping_enabled", cur.get("pdf_stamping_enabled", False)))
        if not is_plus and "pdf_stamping_enabled" in payload and pdf_stamping_enabled:
            require_tier_fn(user_dict, "plus", "PDF Buyer Watermark Stamping")

        post_checkout_redirect_url = str(
            payload.get("post_checkout_redirect_url", cur.get("post_checkout_redirect_url") or "")
        ).strip()
        if post_checkout_redirect_url:
            post_checkout_redirect_url = sanitize_url_fn(post_checkout_redirect_url)
            if not is_plus and "post_checkout_redirect_url" in payload:
                require_tier_fn(user_dict, "plus", "Post-Checkout Redirect URLs")

        if "checkout_questions" in payload:
            checkout_questions = _sanitize_questions(payload.get("checkout_questions"))
            if not is_plus and checkout_questions:
                require_tier_fn(user_dict, "plus", "Custom Checkout Questions")
        else:
            checkout_questions = _sanitize_questions(cur.get("checkout_questions_json"))

        try:
            default_download_limit = max(0, min(1000, int(payload.get("default_download_limit", cur.get("default_download_limit") or 0))))
        except Exception:
            default_download_limit = 0
        try:
            low_inventory_threshold = max(1, min(1000, int(payload.get("low_inventory_threshold", cur.get("low_inventory_threshold") or 5))))
        except Exception:
            low_inventory_threshold = 5

        notify_on_sale = bool(payload.get("notify_on_sale", cur.get("notify_on_sale", True)))
        notify_low_inventory = bool(payload.get("notify_low_inventory", cur.get("notify_low_inventory", False)))
        weight_unit = "imperial" if str(payload.get("weight_unit", cur.get("weight_unit") or "metric")).lower() == "imperial" else "metric"
        custom_receipt_message = str(payload.get("custom_receipt_message", cur.get("custom_receipt_message") or "")).strip()[:1200]
        two_factor_enabled = bool(payload.get("two_factor_enabled", cur.get("two_factor_enabled", False)))
        buyer_portal_login_mode = str(payload.get("buyer_portal_login_mode", cur.get("buyer_portal_login_mode") or "email_magic")).strip().lower()
        if buyer_portal_login_mode not in ("email_magic", "guest_only", "password_optional"):
            buyer_portal_login_mode = "email_magic"

        conn = get_db()
        cursor = conn.cursor()
        try:
            cursor.execute(
                """
                INSERT INTO store_account_settings (
                    user_id, tax_enabled, tax_region, default_tax_rate_pct,
                    collect_buyer_tax_id, tax_inclusive, local_pickup_enabled,
                    local_pickup_address, local_pickup_instructions,
                    pdf_stamping_enabled, default_download_limit,
                    notify_on_sale, notify_low_inventory, low_inventory_threshold,
                    weight_unit, post_checkout_redirect_url, custom_receipt_message,
                    checkout_questions_json, two_factor_enabled, buyer_portal_login_mode,
                    store_country_code, updated_at
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, CURRENT_TIMESTAMP)
                ON CONFLICT (user_id) DO UPDATE SET
                    tax_enabled = EXCLUDED.tax_enabled,
                    tax_region = EXCLUDED.tax_region,
                    default_tax_rate_pct = EXCLUDED.default_tax_rate_pct,
                    collect_buyer_tax_id = EXCLUDED.collect_buyer_tax_id,
                    tax_inclusive = EXCLUDED.tax_inclusive,
                    local_pickup_enabled = EXCLUDED.local_pickup_enabled,
                    local_pickup_address = EXCLUDED.local_pickup_address,
                    local_pickup_instructions = EXCLUDED.local_pickup_instructions,
                    pdf_stamping_enabled = EXCLUDED.pdf_stamping_enabled,
                    default_download_limit = EXCLUDED.default_download_limit,
                    notify_on_sale = EXCLUDED.notify_on_sale,
                    notify_low_inventory = EXCLUDED.notify_low_inventory,
                    low_inventory_threshold = EXCLUDED.low_inventory_threshold,
                    weight_unit = EXCLUDED.weight_unit,
                    post_checkout_redirect_url = EXCLUDED.post_checkout_redirect_url,
                    custom_receipt_message = EXCLUDED.custom_receipt_message,
                    checkout_questions_json = EXCLUDED.checkout_questions_json,
                    two_factor_enabled = EXCLUDED.two_factor_enabled,
                    buyer_portal_login_mode = EXCLUDED.buyer_portal_login_mode,
                    store_country_code = CASE WHEN %s THEN EXCLUDED.store_country_code ELSE store_account_settings.store_country_code END,
                    updated_at = CURRENT_TIMESTAMP
                RETURNING *
                """,
                (
                    uid, tax_enabled, tax_region, default_tax_rate_pct,
                    collect_buyer_tax_id, tax_inclusive, local_pickup_enabled,
                    local_pickup_address, local_pickup_instructions,
                    pdf_stamping_enabled, default_download_limit,
                    notify_on_sale, notify_low_inventory, low_inventory_threshold,
                    weight_unit, post_checkout_redirect_url, custom_receipt_message,
                    json.dumps(checkout_questions), two_factor_enabled, buyer_portal_login_mode,
                    (store_country_val or None) if has_store_country else cur.get("store_country_code"),
                    has_store_country,
                ),
            )
            saved = dict(cursor.fetchone())
            saved_store_handle = None
            if has_delivery_conditions or has_registered_mobile or has_store_country:
                cursor.execute(
                    "SELECT handle FROM creator_stores WHERE LOWER(user_id::text) = ANY(%s) ORDER BY updated_at DESC NULLS LAST LIMIT 1",
                    (ident_keys,),
                )
                sh_row = cursor.fetchone()
                if sh_row and sh_row.get("handle"):
                    saved_store_handle = sh_row["handle"]
                    sets = []
                    vals = []
                    if has_delivery_conditions:
                        sets.append("delivery_conditions = %s")
                        vals.append(delivery_conditions_val)
                    if has_registered_mobile:
                        sets.append("registered_mobile = %s")
                        vals.append(registered_mobile_val)
                    if has_store_country:
                        sets.append("store_country_code = %s")
                        vals.append(store_country_val or None)
                    sets.append("updated_at = CURRENT_TIMESTAMP")
                    vals.append(ident_keys)
                    cursor.execute(
                        f"UPDATE creator_stores SET {', '.join(sets)} WHERE LOWER(user_id::text) = ANY(%s)",
                        tuple(vals),
                    )
            conn.commit()
        except HTTPException:
            conn.rollback()
            raise
        except Exception as e:
            conn.rollback()
            raise HTTPException(status_code=500, detail=f"Could not save store settings: {str(e)}")
        finally:
            conn.close()

        if saved_store_handle and "invalidate_store_cache" in deps:
            try:
                deps["invalidate_store_cache"](saved_store_handle)
            except Exception:
                pass

        eff_cc = resolve_country_code(store_country_val if has_store_country else saved.get("store_country_code"))
        return {
            "success": True,
            "settings": _serialize_settings_row(saved),
            "delivery_conditions": delivery_conditions_val if has_delivery_conditions else None,
            "registered_mobile": registered_mobile_val if has_registered_mobile else None,
            "store_country_code": eff_cc if has_store_country else None,
            "store_country_name": get_country_name(eff_cc) if (has_store_country and eff_cc) else "",
            "store_default_currency": get_country_default_currency(eff_cc) if eff_cc else "USD",
        }

    # ----------------- Shipping Profiles CRUD (Plus+) -----------------
    @router.get("/api/store/settings/shipping-profiles")
    def list_shipping_profiles(request: Request, user_id: Optional[str] = None):
        user_dict = resolve_user(request, user_id)
        ident_keys = ident_keys_fn(user_dict, user_id or "")
        conn = get_db()
        cursor = conn.cursor()
        try:
            home_cc = _resolve_merchant_home_country(cursor, ident_keys)
            cursor.execute(
                "SELECT * FROM store_shipping_profiles WHERE LOWER(user_id) = ANY(%s) ORDER BY is_general DESC, created_at ASC",
                (ident_keys,),
            )
            rows = cursor.fetchall() or []
        finally:
            conn.close()
        return {
            "store_country_code": home_cc,
            "store_country_name": get_country_name(home_cc) if home_cc else "",
            "store_default_currency": get_country_default_currency(home_cc) if home_cc else "USD",
            "shipping_profiles": [_serialize_shipping_profile(dict(r)) for r in rows],
            "shipping_registry": get_shipping_registry_payload(),
        }

    def _validate_shipping_payload(payload: dict, merchant_home_cc: str) -> tuple:
        name = str(payload.get("name") or "").strip()[:120]
        if not name:
            raise HTTPException(status_code=400, detail="Shipping profile name is required.")
        is_general = bool(payload.get("is_general", False))
        # Strict global domestic-only binding: ALWAYS bind to merchant's Store Home Country!
        store_cc = resolve_country_code(merchant_home_cc)
        if not store_cc:
            raise HTTPException(
                status_code=400,
                detail="Please set your Store Home Country first before creating or editing shipping profiles.",
            )
        is_worldwide = False
        country_codes = [store_cc]
        countries_display = [COUNTRY_NAME_BY_CODE.get(store_cc, store_cc)]
        default_curr = get_country_default_currency(store_cc)
        currency = normalize_shipping_currency(payload.get("currency") or default_curr, fallback=default_curr)
        customs_note = str(payload.get("customs_note") or "").strip()[:500]
        product_ids = [str(p).strip()[:80] for p in _parse_json_list(payload.get("product_ids")) if str(p).strip()][:200]
        try:
            base_rate = round(max(0.0, float(payload.get("base_rate") or 0.0)), 2)
            add_rate = round(max(0.0, float(payload.get("additional_item_rate") or 0.0)), 2)
            free_thresh = round(max(0.0, float(payload.get("free_shipping_threshold") or 0.0)), 2)
        except Exception:
            raise HTTPException(status_code=400, detail="Shipping rates must be valid numbers.")
        est = str(payload.get("estimated_delivery") or "5-7 business days").strip()[:80]
        return name, is_general, is_worldwide, country_codes, countries_display, currency, customs_note, base_rate, add_rate, free_thresh, est, product_ids

    @router.post("/api/store/settings/shipping-profiles")
    def create_shipping_profile(request: Request, payload: dict):
        user_dict = resolve_user(request, payload.get("user_id"))
        require_tier_fn(user_dict, "plus", "Shipping Profiles")
        uid = str(user_dict["user_id"])
        ident_keys = ident_keys_fn(user_dict, str(payload.get("user_id") or ""))

        conn = get_db()
        cursor = conn.cursor()
        try:
            home_cc = _resolve_merchant_home_country(cursor, ident_keys)
            name, is_general, is_worldwide, country_codes, countries_display, currency, customs_note, base_rate, add_rate, free_thresh, est, product_ids = _validate_shipping_payload(payload, home_cc)
            cursor.execute(
                """
                INSERT INTO store_shipping_profiles (
                    user_id, name, is_general, is_worldwide, country_codes_json, countries_json,
                    currency, customs_note,
                    base_rate, additional_item_rate, free_shipping_threshold,
                    estimated_delivery, product_ids_json
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING *
                """,
                (uid, name, is_general, is_worldwide, json.dumps(country_codes), json.dumps(countries_display), currency, customs_note, base_rate, add_rate, free_thresh, est, json.dumps(product_ids)),
            )
            saved = dict(cursor.fetchone())
            conn.commit()
        except HTTPException:
            conn.rollback()
            raise
        except Exception as e:
            conn.rollback()
            raise HTTPException(status_code=500, detail=f"Could not create shipping profile: {str(e)}")
        finally:
            conn.close()
        return {"success": True, "profile": _serialize_shipping_profile(saved)}

    @router.put("/api/store/settings/shipping-profiles/{profile_id}")
    def update_shipping_profile(profile_id: int, request: Request, payload: dict):
        user_dict = resolve_user(request, payload.get("user_id"))
        require_tier_fn(user_dict, "plus", "Shipping Profiles")
        ident_keys = ident_keys_fn(user_dict, str(payload.get("user_id") or ""))

        conn = get_db()
        cursor = conn.cursor()
        try:
            home_cc = _resolve_merchant_home_country(cursor, ident_keys)
            name, is_general, is_worldwide, country_codes, countries_display, currency, customs_note, base_rate, add_rate, free_thresh, est, product_ids = _validate_shipping_payload(payload, home_cc)
            cursor.execute(
                """
                UPDATE store_shipping_profiles
                SET name = %s,
                    is_general = %s,
                    is_worldwide = %s,
                    country_codes_json = %s,
                    countries_json = %s,
                    currency = %s,
                    customs_note = %s,
                    base_rate = %s,
                    additional_item_rate = %s,
                    free_shipping_threshold = %s,
                    estimated_delivery = %s,
                    product_ids_json = %s
                WHERE id = %s AND LOWER(user_id) = ANY(%s)
                RETURNING *
                """,
                (name, is_general, is_worldwide, json.dumps(country_codes), json.dumps(countries_display), currency, customs_note, base_rate, add_rate, free_thresh, est, json.dumps(product_ids), profile_id, ident_keys),
            )
            row = cursor.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Shipping profile not found.")
            saved = dict(row)
            conn.commit()
        except HTTPException:
            conn.rollback()
            raise
        except Exception as e:
            conn.rollback()
            raise HTTPException(status_code=500, detail=f"Could not update shipping profile: {str(e)}")
        finally:
            conn.close()
        return {"success": True, "profile": _serialize_shipping_profile(saved)}

    @router.delete("/api/store/settings/shipping-profiles/{profile_id}")
    def delete_shipping_profile(profile_id: int, request: Request, user_id: Optional[str] = None):
        user_dict = resolve_user(request, user_id)
        require_tier_fn(user_dict, "plus", "Shipping Profiles")
        ident_keys = ident_keys_fn(user_dict, user_id or "")

        conn = get_db()
        cursor = conn.cursor()
        try:
            cursor.execute(
                "DELETE FROM store_shipping_profiles WHERE id = %s AND LOWER(user_id) = ANY(%s) RETURNING id",
                (profile_id, ident_keys),
            )
            if not cursor.fetchone():
                raise HTTPException(status_code=404, detail="Shipping profile not found.")
            conn.commit()
        except HTTPException:
            conn.rollback()
            raise
        finally:
            conn.close()
        return {"success": True, "deleted_id": profile_id}

    # ----------------- Developer API Key & Webhook Secret (Pro Only) -----------------
    async def _read_optional_dev_payload(request: Request) -> dict:
        try:
            raw = await request.body()
            if not raw or not raw.strip():
                return {}
            parsed = json.loads(raw.decode("utf-8"))
            return parsed if isinstance(parsed, dict) else {}
        except Exception:
            return {}

    def _resolve_existing_settings_uid(cursor, ident_keys: List[str], fallback_uid: str) -> str:
        cursor.execute(
            "SELECT user_id FROM store_account_settings WHERE LOWER(user_id) = ANY(%s) ORDER BY updated_at DESC NULLS LAST LIMIT 1",
            (ident_keys,),
        )
        existing_row = cursor.fetchone()
        if existing_row and existing_row.get("user_id"):
            return str(existing_row["user_id"])
        return fallback_uid

    @router.post("/api/store/settings/developer/api-key")
    async def generate_developer_api_key(request: Request, user_id: Optional[str] = None):
        payload = await _read_optional_dev_payload(request)
        req_uid = payload.get("user_id") or user_id
        user_dict = resolve_user(request, req_uid)
        require_tier_fn(user_dict, "pro", "Developer API Keys")
        uid = str(user_dict["user_id"])
        ident_keys = ident_keys_fn(user_dict, str(req_uid or ""))

        raw_key = f"zph_live_{secrets.token_urlsafe(28)}"
        key_prefix = raw_key[:14]
        key_hash = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()

        conn = get_db()
        cursor = conn.cursor()
        try:
            target_uid = _resolve_existing_settings_uid(cursor, ident_keys, uid)
            cursor.execute(
                """
                INSERT INTO store_account_settings (user_id, api_key_hash, api_key_prefix, updated_at)
                VALUES (%s, %s, %s, CURRENT_TIMESTAMP)
                ON CONFLICT (user_id) DO UPDATE SET
                    api_key_hash = EXCLUDED.api_key_hash,
                    api_key_prefix = EXCLUDED.api_key_prefix,
                    updated_at = CURRENT_TIMESTAMP
                """,
                (target_uid, key_hash, key_prefix),
            )
            conn.commit()
        except Exception as e:
            conn.rollback()
            print(f"[STORE SETTINGS DEV ERROR] generate_api_key failed: {e}", flush=True)
            raise HTTPException(status_code=500, detail=f"Could not generate API key: {str(e)}")
        finally:
            conn.close()

        return {
            "success": True,
            "api_key": raw_key,
            "api_key_prefix": key_prefix,
            "has_api_key": True,
        }

    @router.delete("/api/store/settings/developer/api-key")
    async def revoke_developer_api_key(request: Request, user_id: Optional[str] = None):
        payload = await _read_optional_dev_payload(request)
        req_uid = user_id or payload.get("user_id")
        user_dict = resolve_user(request, req_uid)
        require_tier_fn(user_dict, "pro", "Developer API Keys")
        ident_keys = ident_keys_fn(user_dict, str(req_uid or ""))

        conn = get_db()
        cursor = conn.cursor()
        revoked_rows = []
        try:
            cursor.execute(
                """
                UPDATE store_account_settings
                SET api_key_hash = NULL,
                    api_key_prefix = NULL,
                    updated_at = CURRENT_TIMESTAMP
                WHERE LOWER(user_id) = ANY(%s)
                RETURNING user_id
                """,
                (ident_keys,),
            )
            revoked_rows = cursor.fetchall() or []
            conn.commit()
        except Exception as e:
            conn.rollback()
            print(f"[STORE SETTINGS DEV ERROR] revoke_api_key failed: {e}", flush=True)
            raise HTTPException(status_code=500, detail=f"Could not revoke API key: {str(e)}")
        finally:
            conn.close()
        return {
            "success": True,
            "revoked": bool(revoked_rows),
            "revoked_count": len(revoked_rows),
            "has_api_key": False,
            "api_key_prefix": "",
        }

    @router.post("/api/store/settings/developer/webhook-secret")
    async def rotate_developer_webhook_secret(request: Request, user_id: Optional[str] = None):
        payload = await _read_optional_dev_payload(request)
        req_uid = payload.get("user_id") or user_id
        user_dict = resolve_user(request, req_uid)
        require_tier_fn(user_dict, "pro", "Webhook Signing Secrets")
        uid = str(user_dict["user_id"])
        ident_keys = ident_keys_fn(user_dict, str(req_uid or ""))

        new_secret = generate_standard_webhook_secret()
        preview = mask_webhook_secret(new_secret)
        encrypted_secret = encrypt_webhook_secret(new_secret)
        conn = get_db()
        cursor = conn.cursor()
        try:
            target_uid = _resolve_existing_settings_uid(cursor, ident_keys, uid)
            cursor.execute(
                """
                INSERT INTO store_account_settings (user_id, webhook_secret, webhook_secret_enc, updated_at)
                VALUES (%s, %s, %s, CURRENT_TIMESTAMP)
                ON CONFLICT (user_id) DO UPDATE SET
                    webhook_secret = EXCLUDED.webhook_secret,
                    webhook_secret_enc = EXCLUDED.webhook_secret_enc,
                    updated_at = CURRENT_TIMESTAMP
                """,
                (target_uid, preview, encrypted_secret),
            )
            conn.commit()
        except Exception as e:
            conn.rollback()
            print(f"[STORE SETTINGS DEV ERROR] rotate_webhook_secret failed: {e}", flush=True)
            raise HTTPException(status_code=500, detail=f"Could not rotate webhook secret: {str(e)}")
        finally:
            conn.close()

        return {
            "success": True,
            "webhook_secret": new_secret,
            "has_webhook_secret": True,
            "webhook_secret_preview": preview,
            "webhook_secret_encrypted": True,
            "needs_secret_rotation": False,
        }

    @router.post("/api/store/settings/developer/webhook")
    async def save_developer_webhook_config(request: Request, user_id: Optional[str] = None):
        payload = await _read_optional_dev_payload(request)
        req_uid = payload.get("user_id") or user_id
        user_dict = resolve_user(request, req_uid)
        require_tier_fn(user_dict, "pro", "Outgoing Webhooks")
        uid = str(user_dict["user_id"])
        ident_keys = ident_keys_fn(user_dict, str(req_uid or ""))

        raw_url = str(payload.get("webhook_url") or "").strip()
        webhook_enabled = bool(payload.get("webhook_enabled", False))
        webhook_events = normalize_webhook_events(payload.get("webhook_events", DEFAULT_WEBHOOK_EVENTS))

        if raw_url:
            try:
                raw_url = validate_webhook_url(raw_url)
            except ValueError as ve:
                raise HTTPException(status_code=400, detail=str(ve))
        elif webhook_enabled:
            raise HTTPException(status_code=400, detail="Enter a valid https:// webhook destination URL before enabling webhooks.")

        conn = get_db()
        cursor = conn.cursor()
        try:
            target_uid = _resolve_existing_settings_uid(cursor, ident_keys, uid)
            cursor.execute(
                """
                INSERT INTO store_account_settings (user_id, webhook_url, webhook_enabled, webhook_events, updated_at)
                VALUES (%s, %s, %s, %s, CURRENT_TIMESTAMP)
                ON CONFLICT (user_id) DO UPDATE SET
                    webhook_url = EXCLUDED.webhook_url,
                    webhook_enabled = EXCLUDED.webhook_enabled,
                    webhook_events = EXCLUDED.webhook_events,
                    updated_at = CURRENT_TIMESTAMP
                RETURNING webhook_url, webhook_enabled, webhook_events, webhook_secret, webhook_secret_enc
                """,
                (target_uid, raw_url, webhook_enabled, json.dumps(webhook_events)),
            )
            saved = dict(cursor.fetchone() or {})
            conn.commit()
        except HTTPException:
            conn.rollback()
            raise
        except Exception as e:
            conn.rollback()
            print(f"[STORE SETTINGS DEV ERROR] save_webhook_config failed: {e}", flush=True)
            raise HTTPException(status_code=500, detail=f"Could not save webhook settings: {str(e)}")
        finally:
            conn.close()

        usable, needs_rot = resolve_usable_webhook_secret(saved)
        return {
            "success": True,
            "webhook_url": str(saved.get("webhook_url") or ""),
            "webhook_enabled": bool(saved.get("webhook_enabled", False)),
            "webhook_events": normalize_webhook_events(saved.get("webhook_events")),
            "has_webhook_secret": bool(usable or saved.get("webhook_secret")),
            "needs_secret_rotation": needs_rot,
        }

    @router.get("/api/store/settings/developer/webhook-deliveries")
    def list_developer_webhook_deliveries(request: Request, response: Response, user_id: Optional[str] = None, refresh: Optional[str] = None):
        response.headers["Cache-Control"] = "private, no-store"
        user_dict = resolve_user(request, user_id)
        require_tier_fn(user_dict, "pro", "Outgoing Webhooks")
        ident_keys = ident_keys_fn(user_dict, user_id or "")

        conn = get_db()
        cursor = conn.cursor()
        try:
            cursor.execute(
                """
                SELECT id, event_type, webhook_id, target_url, status_code, success, response_snippet, created_at
                FROM webhook_deliveries
                WHERE LOWER(user_id) = ANY(%s)
                ORDER BY created_at DESC, id DESC
                LIMIT 15
                """,
                (ident_keys,),
            )
            rows = cursor.fetchall() or []
        except Exception as e:
            print(f"[STORE SETTINGS DEV ERROR] list_webhook_deliveries failed: {e}", flush=True)
            raise HTTPException(status_code=500, detail=f"Could not load webhook deliveries: {str(e)}")
        finally:
            conn.close()

        return {
            "deliveries": [
                {
                    "id": r["id"],
                    "event_type": str(r.get("event_type") or ""),
                    "webhook_id": str(r.get("webhook_id") or ""),
                    "target_url": str(r.get("target_url") or ""),
                    "status_code": r.get("status_code"),
                    "success": bool(r.get("success", False)),
                    "response_snippet": str(r.get("response_snippet") or ""),
                    "created_at": str(r.get("created_at") or "")[:19],
                }
                for r in rows
            ]
        }

    @router.post("/api/store/settings/developer/webhook-test")
    async def send_developer_test_webhook(request: Request, user_id: Optional[str] = None):
        payload = await _read_optional_dev_payload(request)
        req_uid = payload.get("user_id") or user_id
        user_dict = resolve_user(request, req_uid)
        require_tier_fn(user_dict, "pro", "Outgoing Webhooks")
        uid = str(user_dict["user_id"])

        test_data = {
            "message": "Hello from Zephyr! Your webhook endpoint is receiving Standard Webhooks v1.0.0 signed events.",
            "user_id": uid,
            "test": True,
        }
        import asyncio
        result = await asyncio.to_thread(deliver_webhook_sync, get_db, uid, "webhook.test", test_data, True)
        if not result.get("dispatched"):
            raise HTTPException(status_code=400, detail=result.get("reason") or "Could not dispatch test webhook.")
        return result

    return router

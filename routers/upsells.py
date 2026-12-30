"""
Storefront Upsells & Order Bumps Router (Multi-Tenant, Server-Verified Pricing).

Tables:
- store_upsell_offers: Creator-configured checkout order bumps & post-purchase upsells.
- store_upsell_events: View and conversion analytics events.
- store_leads_orders migrations: upsell_items_json, bump_offer_ids_json, upsell_offer_id, upsell_conversions_recorded.
"""


import json
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from fastapi import APIRouter, HTTPException, Query, Request, Response

# Lightweight per-(IP, offer_id) view debounce so rapid refreshes don't inflate view counts
_VIEW_LOCK = threading.Lock()
_VIEW_COOLDOWN: Dict[str, float] = {}
_VIEW_COOLDOWN_SEC = 15.0

ZERO_DECIMAL_CURRENCIES = {"JPY", "HUF", "TWD"}


def round_offer_amount(amount: float, currency: str) -> float:
    curr = str(currency or "USD").upper()
    val = max(0.0, float(amount or 0.0))
    if curr in ZERO_DECIMAL_CURRENCIES:
        return float(round(val))
    return round(val, 2)


def compute_discounted_offer_price(base_price: float, discount_percent: float, currency: str) -> Tuple[float, float]:
    """
    Pure server-side pricing helper.
    Clamps discount_percent to [0, 95] and returns (offer_price, savings_amount).
    """
    orig = round_offer_amount(max(0.0, float(base_price or 0.0)), currency)
    pct = max(0.0, min(95.0, float(discount_percent or 0.0)))
    raw_discounted = orig * (1.0 - pct / 100.0)
    offer_price = round_offer_amount(raw_discounted, currency)
    savings = round_offer_amount(max(0.0, orig - offer_price), currency)
    return offer_price, savings


_DB_INIT_LOCK = __import__('threading').Lock()
_DB_INIT_DONE = False

def init_upsells_db(get_db_fn: Callable) -> None:
    global _DB_INIT_DONE
    with _DB_INIT_LOCK:
        if _DB_INIT_DONE:
            return
        _DB_INIT_DONE = True
    """Idempotently creates store_upsell_offers, store_upsell_events, and order tracking columns."""
    conn = None
    try:
        conn = get_db_fn()
        cur = conn.cursor()
        stmts = [
            """
            CREATE TABLE IF NOT EXISTS store_upsell_offers (
                id SERIAL PRIMARY KEY,
                user_id TEXT NOT NULL,
                offer_type VARCHAR(24) NOT NULL,
                trigger_product_id TEXT,
                offer_product_id TEXT NOT NULL,
                headline VARCHAR(160) NOT NULL,
                description TEXT DEFAULT '',
                badge_text VARCHAR(60) DEFAULT 'ONE-TIME OFFER',
                discount_percent NUMERIC(5,2) DEFAULT 0,
                is_active BOOLEAN DEFAULT TRUE,
                views_count INT DEFAULT 0,
                conversions_count INT DEFAULT 0,
                revenue_usd NUMERIC(12,2) DEFAULT 0,
                revenue_inr NUMERIC(12,2) DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """,
            "CREATE INDEX IF NOT EXISTS idx_upsell_offers_user ON store_upsell_offers (LOWER(user_id));",
            "CREATE INDEX IF NOT EXISTS idx_upsell_offers_lookup ON store_upsell_offers (LOWER(user_id), offer_type, is_active);",
            """
            CREATE TABLE IF NOT EXISTS store_upsell_events (
                id SERIAL PRIMARY KEY,
                offer_id INT NOT NULL,
                user_id TEXT NOT NULL,
                order_id TEXT,
                event_type VARCHAR(24) NOT NULL,
                amount_usd NUMERIC(12,2) DEFAULT 0,
                amount_inr NUMERIC(12,2) DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """,
            "CREATE INDEX IF NOT EXISTS idx_upsell_events_offer ON store_upsell_events (offer_id, event_type);",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS upsell_items_json TEXT DEFAULT '[]';",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS bump_offer_ids_json TEXT DEFAULT '[]';",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS upsell_offer_id INT;",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS upsell_conversions_recorded BOOLEAN DEFAULT FALSE;",
        ]
        for stmt in stmts:
            try:
                cur.execute(stmt)
                conn.commit()
            except Exception as ex:
                conn.rollback()
                print(f"[UPSELLS DB MIGRATION NOTICE]: {ex}", flush=True)
        cur.close()
        print("[UPSELLS DB]: Schema verified.", flush=True)
    except Exception as e:
        print(f"[UPSELLS DB INIT NOTICE]: {e}", flush=True)
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass


def _safe_parse_json_list(raw: Any) -> List[Any]:
    if isinstance(raw, list):
        return raw
    if not raw:
        return []
    try:
        parsed = json.loads(str(raw))
        return parsed if isinstance(parsed, list) else []
    except Exception:
        return []


def _format_money(amount: float, currency: str) -> str:
    code = str(currency or "USD").upper()
    sym_map = {"INR": "₹", "USD": "$", "EUR": "€", "GBP": "£", "CAD": "C$", "AUD": "A$", "SGD": "S$", "JPY": "¥"}
    sym = sym_map.get(code, f"{code} ")
    val = float(amount or 0.0)
    if code in ZERO_DECIMAL_CURRENCIES or (code == "INR" and abs(val - round(val)) < 1e-6):
        return f"{sym}{int(round(val))}"
    return f"{sym}{val:.2f}"


def _extract_product_price_tuple(prod_row: dict) -> Tuple[str, float]:
    curr = str(prod_row.get("price_currency") or "USD").strip().upper()
    is_free = bool(prod_row.get("is_free_lead_magnet"))
    if is_free:
        return curr, 0.0
    raw_base = prod_row.get("base_price")
    if raw_base is not None:
        return curr, round_offer_amount(float(raw_base or 0.0), curr)
    return "USD", round_offer_amount(float(prod_row.get("price_usd") or 0.0), "USD")


def _convert_amount(amount: float, src_curr: str, dst_curr: str, rates: Dict[str, float]) -> float:
    s = str(src_curr or "USD").upper()
    d = str(dst_curr or "USD").upper()
    if s == d:
        return float(amount or 0.0)
    sr = float(rates.get(s) or (1.0 if s == "USD" else 1.0))
    dr = float(rates.get(d) or (1.0 if d == "USD" else 1.0))
    usd_val = float(amount or 0.0) / (sr if sr > 0 else 1.0)
    return usd_val * dr


def deduplicate_prioritize_offers(
    offers: List[Dict[str, Any]],
    primary_product_id: str,
    excluded_product_ids: Optional[set] = None,
    limit: int = 3,
) -> List[Dict[str, Any]]:
    """
    Filters & deduplicates offers by offer_product_id:
      1. Excludes primary_product_id and any ID in excluded_product_ids.
      2. Excludes offers whose offer product is explicitly unpublished/missing.
      3. When multiple offers target the same offer_product_id, prioritizes
         product-specific triggers (trigger_product_id == primary_product_id)
         over wildcard triggers (trigger_product_id IS NULL / '').
    """
    prim = str(primary_product_id or "").strip()
    excluded = {str(x).strip() for x in (excluded_product_ids or set()) if str(x).strip()}
    if prim:
        excluded.add(prim)

    best_by_product: Dict[str, Tuple[int, int, Dict[str, Any]]] = {}
    for o in (offers or []):
        pid = str(o.get("offer_product_id") or "").strip()
        if not pid or pid in excluded:
            continue
        if o.get("offer_product_is_listed") is False:
            continue
        trig = str(o.get("trigger_product_id") or "").strip()
        if trig and trig != prim:
            continue
        is_specific = 0 if (trig and trig == prim) else 1  # 0 wins over 1 (wildcard)
        oid = int(o.get("id") or 0)
        prev = best_by_product.get(pid)
        if prev is None or (is_specific, oid) < (prev[0], prev[1]):
            best_by_product[pid] = (is_specific, oid, o)

    ranked = sorted(best_by_product.values(), key=lambda t: (t[0], t[1]))
    return [t[2] for t in ranked[: max(1, int(limit or 3))]]


def _serialize_offer_with_pricing(row: dict, offer_prod: Optional[dict], trigger_prod: Optional[dict], rates: Dict[str, float]) -> dict:
    offer_exists = bool(offer_prod and offer_prod.get("id") is not None)
    offer_listed = bool(offer_exists and offer_prod.get("is_listed", False))
    trig_id = str(row["trigger_product_id"]) if row.get("trigger_product_id") else None
    trig_exists = (not trig_id) or bool(trigger_prod and trigger_prod.get("id") is not None)
    trig_listed = (not trig_id) or bool(trig_exists and trigger_prod.get("is_listed", False))

    warning = ""
    if not offer_exists:
        warning = "Offer product was deleted — hidden from storefront."
    elif not offer_listed:
        warning = "Offer product is unpublished — hidden from storefront."
    elif trig_id and not trig_exists:
        warning = "Trigger product was deleted — hidden from storefront."
    elif trig_id and not trig_listed:
        warning = "Trigger product is unpublished — hidden from storefront."

    p = offer_prod or {}
    curr, orig_price = _extract_product_price_tuple(p)
    disc_pct = max(0.0, min(95.0, float(row.get("discount_percent") or 0.0)))
    offer_price, savings = compute_discounted_offer_price(orig_price, disc_pct, curr)

    orig_usd = round(_convert_amount(orig_price, curr, "USD", rates), 2)
    offer_usd = round(_convert_amount(offer_price, curr, "USD", rates), 2)
    orig_inr = round(_convert_amount(orig_price, curr, "INR", rates), 2)
    offer_inr = round(_convert_amount(offer_price, curr, "INR", rates), 2)

    views = int(row.get("views_count") or 0)
    convs = int(row.get("conversions_count") or 0)
    attach_rate = round((convs / views) * 100.0, 1) if views > 0 else 0.0

    return {
        "id": int(row["id"]),
        "offer_type": str(row.get("offer_type") or "order_bump"),
        "trigger_product_id": trig_id,
        "trigger_product_title": str((trigger_prod or {}).get("product_title") or (trigger_prod or {}).get("filename") or ("Deleted Product" if (trig_id and not trig_exists) else "All Store Products")) if trig_id else "All Store Products",
        "offer_product_id": str(row.get("offer_product_id") or ""),
        "offer_product_title": str(p.get("product_title") or p.get("filename") or ("Deleted Product" if not offer_exists else "Product")),
        "offer_product_cover": str(p.get("cover_image_url") or ""),
        "offer_product_ext": (str(p.get("filename") or "").rsplit(".", 1)[-1].upper() if "." in str(p.get("filename") or "") else "FILE"),
        "offer_product_exists": offer_exists,
        "offer_product_is_listed": offer_listed,
        "trigger_product_exists": trig_exists,
        "trigger_product_is_listed": trig_listed,
        "eligibility_warning": warning,
        "headline": str(row.get("headline") or ""),
        "description": str(row.get("description") or ""),
        "badge_text": str(row.get("badge_text") or "ONE-TIME OFFER"),
        "discount_percent": round(disc_pct, 2),
        "is_active": bool(row.get("is_active", True)),
        "currency": curr,
        "original_price": orig_price,
        "offer_price": offer_price,
        "savings": savings,
        "original_label": _format_money(orig_price, curr),
        "offer_label": _format_money(offer_price, curr),
        "savings_label": _format_money(savings, curr),
        "original_usd": orig_usd,
        "offer_usd": offer_usd,
        "original_inr": orig_inr,
        "offer_inr": offer_inr,
        "views_count": views,
        "conversions_count": convs,
        "attach_rate_pct": attach_rate,
        "revenue_usd": round(float(row.get("revenue_usd") or 0.0), 2),
        "revenue_inr": round(float(row.get("revenue_inr") or 0.0), 2),
        "created_at": str(row.get("created_at") or "")[:19],
        "updated_at": str(row.get("updated_at") or "")[:19],
    }


def resolve_verified_checkout_bumps(
    cursor,
    ident_keys: List[str],
    primary_file_id: str,
    bump_offer_ids: List[int],
    rates: Dict[str, float],
) -> List[Dict[str, Any]]:
    """
    Recomputes order bump prices strictly from DB offers + drive_files.
    Never trusts any client-supplied price.
    """
    clean_ids: List[int] = []
    for raw in (bump_offer_ids or []):
        try:
            oid = int(raw)
            if oid > 0 and oid not in clean_ids:
                clean_ids.append(oid)
        except Exception:
            continue
    if not clean_ids:
        return []

    cursor.execute(
        """
        SELECT o.id, o.user_id, o.offer_type, o.trigger_product_id, o.offer_product_id,
               o.headline, o.discount_percent, o.is_active,
               df.filename, df.product_title, df.price_currency, df.base_price, df.price_usd, df.is_free_lead_magnet,
               COALESCE(df.is_listed, FALSE) AS offer_product_is_listed
        FROM store_upsell_offers o
        JOIN drive_files df ON df.id::text = o.offer_product_id::text
        WHERE o.id = ANY(%s)
          AND LOWER(o.user_id) = ANY(%s)
          AND o.offer_type = 'order_bump'
          AND COALESCE(o.is_active, TRUE) = TRUE
          AND COALESCE(df.is_listed, FALSE) = TRUE
          AND o.offer_product_id::text <> %s::text
          AND (o.trigger_product_id IS NULL OR o.trigger_product_id = '' OR o.trigger_product_id::text = %s::text)
        ORDER BY CASE WHEN o.trigger_product_id::text = %s::text THEN 0 ELSE 1 END, o.id ASC
        """,
        (clean_ids, ident_keys, str(primary_file_id), str(primary_file_id), str(primary_file_id)),
    )
    rows = [dict(r) for r in (cursor.fetchall() or [])]
    rows = deduplicate_prioritize_offers(rows, str(primary_file_id), limit=10)
    verified: List[Dict[str, Any]] = []
    for rd in rows:
        pid = str(rd["offer_product_id"])
        curr, orig_price = _extract_product_price_tuple(rd)
        disc_pct = max(0.0, min(95.0, float(rd.get("discount_percent") or 0.0)))
        offer_price, savings = compute_discounted_offer_price(orig_price, disc_pct, curr)
        verified.append({
            "offer_id": int(rd["id"]),
            "offer_type": "order_bump",
            "product_id": pid,
            "title": str(rd.get("product_title") or rd.get("filename") or "Order Bump"),
            "filename": str(rd.get("filename") or ""),
            "currency": curr,
            "original_price": orig_price,
            "offer_price": offer_price,
            "savings": savings,
            "discount_percent": round(disc_pct, 2),
            "amount_usd": round(_convert_amount(offer_price, curr, "USD", rates), 2),
            "amount_inr": round(_convert_amount(offer_price, curr, "INR", rates), 2),
        })
    return verified


def resolve_verified_post_purchase_upsell(
    cursor,
    ident_keys: List[str],
    upsell_offer_id: Any,
    file_id: str,
    rates: Dict[str, float],
) -> Optional[Dict[str, Any]]:
    """Verifies a post-purchase upsell offer server-side and returns discounted pricing."""
    try:
        oid = int(upsell_offer_id)
    except Exception:
        return None
    if oid <= 0:
        return None

    cursor.execute(
        """
        SELECT o.id, o.user_id, o.offer_type, o.offer_product_id, o.discount_percent, o.is_active,
               df.filename, df.product_title, df.price_currency, df.base_price, df.price_usd, df.is_free_lead_magnet
        FROM store_upsell_offers o
        JOIN drive_files df ON df.id::text = o.offer_product_id::text
        WHERE o.id = %s
          AND LOWER(o.user_id) = ANY(%s)
          AND o.offer_type = 'post_purchase'
          AND COALESCE(o.is_active, TRUE) = TRUE
          AND COALESCE(df.is_listed, FALSE) = TRUE
          AND o.offer_product_id::text = %s::text
        LIMIT 1
        """,
        (oid, ident_keys, str(file_id)),
    )
    row = cursor.fetchone()
    if not row:
        return None
    rd = dict(row)
    curr, orig_price = _extract_product_price_tuple(rd)
    disc_pct = max(0.0, min(95.0, float(rd.get("discount_percent") or 0.0)))
    offer_price, savings = compute_discounted_offer_price(orig_price, disc_pct, curr)
    return {
        "offer_id": int(rd["id"]),
        "offer_type": "post_purchase",
        "product_id": str(rd["offer_product_id"]),
        "title": str(rd.get("product_title") or rd.get("filename") or "Special Offer"),
        "currency": curr,
        "original_price": orig_price,
        "offer_price": offer_price,
        "savings": savings,
        "discount_percent": round(disc_pct, 2),
        "amount_usd": round(_convert_amount(offer_price, curr, "USD", rates), 2),
        "amount_inr": round(_convert_amount(offer_price, curr, "INR", rates), 2),
    }


def record_upsell_conversions_sync(cursor, order_row: dict, rates: Optional[Dict[str, float]] = None) -> None:
    """
    Idempotently records bump & post-purchase upsell conversions + revenue inside the order transaction.
    Safe to call from both escrow webhook AND return-URL redirect.
    """
    if not order_row or not order_row.get("id"):
        return
    if bool(order_row.get("upsell_conversions_recorded", False)):
        return

    order_id = order_row["id"]
    creator_uid = str(order_row.get("creator_user_id") or "")
    cursor.execute(
        """
        UPDATE store_leads_orders
        SET upsell_conversions_recorded = TRUE
        WHERE id = %s AND COALESCE(upsell_conversions_recorded, FALSE) = FALSE
        RETURNING upsell_items_json, upsell_offer_id, amount, currency
        """,
        (order_id,),
    )
    locked = cursor.fetchone()
    if not locked:
        return

    r = rates or {"USD": 1.0, "INR": 84.0}
    items = _safe_parse_json_list(locked.get("upsell_items_json"))
    recorded_offer_ids = set()

    for it in items:
        if not isinstance(it, dict):
            continue
        try:
            oid = int(it.get("offer_id") or 0)
        except Exception:
            continue
        if oid <= 0 or oid in recorded_offer_ids:
            continue
        recorded_offer_ids.add(oid)
        amt_usd = round(float(it.get("amount_usd") or 0.0), 2)
        amt_inr = round(float(it.get("amount_inr") or 0.0), 2)
        cursor.execute(
            """
            UPDATE store_upsell_offers
            SET conversions_count = COALESCE(conversions_count, 0) + 1,
                revenue_usd = COALESCE(revenue_usd, 0) + %s,
                revenue_inr = COALESCE(revenue_inr, 0) + %s,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = %s
            """,
            (amt_usd, amt_inr, oid),
        )
        cursor.execute(
            """
            INSERT INTO store_upsell_events (offer_id, user_id, order_id, event_type, amount_usd, amount_inr)
            VALUES (%s, %s, %s, 'conversion', %s, %s)
            """,
            (oid, creator_uid, str(order_id), amt_usd, amt_inr),
        )

    pp_offer_id = locked.get("upsell_offer_id")
    if pp_offer_id:
        try:
            pp_oid = int(pp_offer_id)
        except Exception:
            pp_oid = 0
        if pp_oid > 0 and pp_oid not in recorded_offer_ids:
            o_amt = float(locked.get("amount") or 0.0)
            o_curr = str(locked.get("currency") or "USD").upper()
            amt_usd = round(_convert_amount(o_amt, o_curr, "USD", r), 2)
            amt_inr = round(_convert_amount(o_amt, o_curr, "INR", r), 2)
            cursor.execute(
                """
                UPDATE store_upsell_offers
                SET conversions_count = COALESCE(conversions_count, 0) + 1,
                    revenue_usd = COALESCE(revenue_usd, 0) + %s,
                    revenue_inr = COALESCE(revenue_inr, 0) + %s,
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = %s
                """,
                (amt_usd, amt_inr, pp_oid),
            )
            cursor.execute(
                """
                INSERT INTO store_upsell_events (offer_id, user_id, order_id, event_type, amount_usd, amount_inr)
                VALUES (%s, %s, %s, 'conversion', %s, %s)
                """,
                (pp_oid, creator_uid, str(order_id), amt_usd, amt_inr),
            )


def _resolve_creator_ident_keys_public(cursor, creator_ref: str) -> Tuple[Optional[str], List[str]]:
    clean = str(creator_ref or "").strip().lstrip("@")
    if not clean:
        return None, []
    cursor.execute(
        "SELECT user_id FROM creator_stores WHERE LOWER(handle) = LOWER(%s) LIMIT 1",
        (clean,),
    )
    cs = cursor.fetchone()
    uid = str(cs["user_id"]) if cs else clean
    keys = [uid.lower()]
    cursor.execute(
        "SELECT user_id, email FROM users WHERE LOWER(user_id::text) = LOWER(%s) OR LOWER(COALESCE(email, '')) = LOWER(%s) LIMIT 1",
        (uid, uid),
    )
    u = cursor.fetchone()
    if u:
        for k in (u.get("user_id"), u.get("email")):
            v = str(k or "").strip().lower()
            if v and v not in keys:
                keys.append(v)
        return str(u["user_id"]), keys
    return uid, keys


def create_upsells_router(deps: Dict[str, Any]) -> APIRouter:
    router = APIRouter(tags=["upsells"])
    get_db = deps["get_db"]
    resolve_user = deps["resolve_user"]
    ident_keys_fn = deps["ident_keys"]
    require_feature_fn = deps.get("require_feature")
    require_tier_fn = deps.get("require_plan_tier")
    get_rates_fn = deps.get("get_currency_rates") or (lambda: {"USD": 1.0, "INR": 84.0})

    def _require_upsells(user_dict: dict):
        if require_feature_fn:
            require_feature_fn(user_dict["user_id"], "upsells", "Upsells & Order Bumps")
        elif require_tier_fn:
            require_tier_fn(user_dict, "plus", "Upsells & Order Bumps")

    def _expand_upsell_ident_keys(cur, base_keys: List[str]) -> List[str]:
        keys = []
        for k in (base_keys or []):
            s = str(k or "").strip().lower()
            if s and s not in keys:
                keys.append(s)
        emails = [k for k in keys if "@" in k]
        if emails:
            try:
                cur.execute(
                    "SELECT user_id, email FROM users WHERE LOWER(COALESCE(email, '')) = ANY(%s)",
                    (emails,),
                )
                for row in (cur.fetchall() or []):
                    for k in (row.get("user_id"), row.get("email")):
                        s = str(k or "").strip().lower()
                        if s and s not in keys:
                            keys.append(s)
            except Exception:
                pass
        return keys or [""]

    def _sanitize_text(val: Any, max_len: int) -> str:
        return str(val or "").replace("\r", " ").strip()[:max_len]

    def _validate_offer_payload(cursor, ident_keys: List[str], payload: dict, existing: Optional[dict] = None) -> dict:
        offer_type = str(payload.get("offer_type") if "offer_type" in payload else (existing or {}).get("offer_type") or "order_bump").strip().lower()
        if offer_type not in ("order_bump", "post_purchase"):
            raise HTTPException(status_code=400, detail="offer_type must be 'order_bump' or 'post_purchase'.")

        raw_trigger = payload.get("trigger_product_id") if "trigger_product_id" in payload else (existing or {}).get("trigger_product_id")
        trigger_product_id = str(raw_trigger).strip() if raw_trigger not in (None, "", "all", "ALL") else None

        raw_offer = payload.get("offer_product_id") if "offer_product_id" in payload else (existing or {}).get("offer_product_id")
        offer_product_id = str(raw_offer or "").strip()
        if not offer_product_id:
            raise HTTPException(status_code=400, detail="Select an offer product.")

        if trigger_product_id and trigger_product_id == offer_product_id:
            raise HTTPException(status_code=400, detail="Offer product cannot be the same as the trigger product.")

        # Validate ownership & published eligibility of newly selected offer_product_id / trigger_product_id
        # (Allow pausing/updating text on existing offers whose products were later unpublished.)
        product_changed = (existing is None) or (
            offer_product_id != str((existing or {}).get("offer_product_id") or "")
        ) or (
            trigger_product_id != (str(existing["trigger_product_id"]) if (existing or {}).get("trigger_product_id") else None)
        )
        check_ids = [offer_product_id] + ([trigger_product_id] if trigger_product_id else [])
        cursor.execute(
            "SELECT id::text AS id, COALESCE(is_listed, FALSE) AS is_listed FROM drive_files WHERE id::text = ANY(%s) AND LOWER(user_id::text) = ANY(%s)",
            (check_ids, ident_keys),
        )
        owned_map = {str(r["id"]): bool(r.get("is_listed", False)) for r in (cursor.fetchall() or [])}
        if offer_product_id not in owned_map:
            if existing is None or offer_product_id != str(existing.get("offer_product_id") or ""):
                raise HTTPException(status_code=404, detail="Selected offer product not found in your Vault.")
        elif product_changed and not owned_map[offer_product_id]:
            raise HTTPException(status_code=400, detail="Offer product must be published on your storefront before attaching to an offer.")
        if trigger_product_id:
            if trigger_product_id not in owned_map:
                if existing is None or trigger_product_id != (str(existing["trigger_product_id"]) if existing.get("trigger_product_id") else None):
                    raise HTTPException(status_code=404, detail="Selected trigger product not found in your Vault.")
            elif product_changed and not owned_map[trigger_product_id]:
                raise HTTPException(status_code=400, detail="Trigger product must be published on your storefront (or choose 'All Store Products').")

        headline = _sanitize_text(payload.get("headline") if "headline" in payload else (existing or {}).get("headline") or "", 160)
        if not headline:
            raise HTTPException(status_code=400, detail="Offer headline is required.")
        description = _sanitize_text(payload.get("description") if "description" in payload else (existing or {}).get("description") or "", 600)
        badge_text = _sanitize_text(payload.get("badge_text") if "badge_text" in payload else (existing or {}).get("badge_text") or "ONE-TIME OFFER", 60) or "ONE-TIME OFFER"

        try:
            raw_disc = payload.get("discount_percent") if "discount_percent" in payload else (existing or {}).get("discount_percent")
            discount_percent = round(max(0.0, min(95.0, float(raw_disc or 0.0))), 2)
        except Exception:
            raise HTTPException(status_code=400, detail="discount_percent must be a number between 0 and 95.")

        is_active = bool(payload.get("is_active") if "is_active" in payload else (existing or {}).get("is_active", True))
        return {
            "offer_type": offer_type,
            "trigger_product_id": trigger_product_id,
            "offer_product_id": offer_product_id,
            "headline": headline,
            "description": description,
            "badge_text": badge_text,
            "discount_percent": discount_percent,
            "is_active": is_active,
        }

    # ----------------- Creator-Authenticated Endpoints -----------------
    @router.get("/api/store/upsells")
    def list_creator_upsells(request: Request, response: Response, user_id: Optional[str] = None, refresh: Optional[str] = None):
        response.headers["Cache-Control"] = "private, no-store"
        user_dict = resolve_user(request, user_id)
        _require_upsells(user_dict)
        ident_keys = ident_keys_fn(user_dict, user_id or "")
        rates = get_rates_fn()

        conn = get_db()
        cur = conn.cursor()
        try:
            ident_keys = _expand_upsell_ident_keys(cur, ident_keys)
            cur.execute(
                """
                SELECT id, filename, product_title, cover_image_url, price_currency,
                       base_price, price_usd, is_free_lead_magnet, is_listed
                FROM drive_files
                WHERE LOWER(user_id::text) = ANY(%s)
                ORDER BY COALESCE(is_listed, FALSE) DESC, updated_at DESC NULLS LAST, created_at DESC NULLS LAST
                """,
                (ident_keys,),
            )
            prod_rows = [dict(r) for r in (cur.fetchall() or [])]
            prod_map = {str(p["id"]): p for p in prod_rows}

            cur.execute(
                """
                SELECT * FROM store_upsell_offers
                WHERE LOWER(user_id) = ANY(%s)
                ORDER BY created_at DESC, id DESC
                """,
                (ident_keys,),
            )
            offer_rows = [dict(r) for r in (cur.fetchall() or [])]

            cur.execute(
                """
                SELECT
                    COUNT(*) FILTER (WHERE LOWER(COALESCE(status, '')) IN ('paid', 'completed')) AS paid_orders,
                    COALESCE(SUM(CASE WHEN LOWER(COALESCE(status, '')) IN ('paid', 'completed') AND UPPER(COALESCE(currency, 'USD')) = 'USD' THEN COALESCE(amount, 0) ELSE 0 END), 0) AS total_rev_usd,
                    COALESCE(SUM(CASE WHEN LOWER(COALESCE(status, '')) IN ('paid', 'completed') AND UPPER(COALESCE(currency, 'USD')) = 'INR' THEN COALESCE(amount, 0) ELSE 0 END), 0) AS total_rev_inr
                FROM store_leads_orders
                WHERE LOWER(creator_user_id::text) = ANY(%s)
                   OR LOWER(COALESCE(seller_id, '')) = ANY(%s)
                   OR LOWER(COALESCE(seller_email, '')) = ANY(%s)
                """,
                (ident_keys, ident_keys, ident_keys),
            )
            order_stats = dict(cur.fetchone() or {})
        finally:
            conn.close()

        offers = [
            _serialize_offer_with_pricing(
                o,
                prod_map.get(str(o.get("offer_product_id") or "")),
                prod_map.get(str(o.get("trigger_product_id") or "")) if o.get("trigger_product_id") else None,
                rates,
            )
            for o in offer_rows
        ]
        active_offers = sum(1 for o in offers if o["is_active"])
        total_views = sum(o["views_count"] for o in offers)
        total_conversions = sum(o["conversions_count"] for o in offers)
        attach_rate = round((total_conversions / total_views) * 100.0, 1) if total_views > 0 else 0.0
        extra_usd = round(sum(o["revenue_usd"] for o in offers), 2)
        extra_inr = round(sum(o["revenue_inr"] for o in offers), 2)

        total_rev_usd_equiv = float(order_stats.get("total_rev_usd") or 0.0) + _convert_amount(float(order_stats.get("total_rev_inr") or 0.0), "INR", "USD", rates)
        extra_usd_equiv = extra_usd + _convert_amount(extra_inr, "INR", "USD", rates)
        base_usd_equiv = max(0.0, total_rev_usd_equiv - extra_usd_equiv)
        aov_lift = round((extra_usd_equiv / base_usd_equiv) * 100.0, 1) if (base_usd_equiv > 0 and extra_usd_equiv > 0) else 0.0

        # Dashboard dropdowns ONLY list valid, published storefront products (never unpublished Vault files/drafts)
        products_out = []
        for p in prod_rows:
            if not bool(p.get("is_listed", False)):
                continue
            curr, price_val = _extract_product_price_tuple(p)
            products_out.append({
                "id": str(p["id"]),
                "title": str(p.get("product_title") or p.get("filename") or "Untitled"),
                "price": price_val,
                "currency": curr,
                "price_label": "FREE" if price_val <= 0 else _format_money(price_val, curr),
                "is_listed": True,
                "is_free": price_val <= 0,
            })

        return {
            "offers": offers,
            "products": products_out,
            "summary": {
                "active_offers": active_offers,
                "total_offers": len(offers),
                "total_views": total_views,
                "total_conversions": total_conversions,
                "attach_rate_pct": attach_rate,
                "extra_revenue_usd": extra_usd,
                "extra_revenue_inr": extra_inr,
                "aov_lift_pct": aov_lift,
            },
        }

    @router.post("/api/store/upsells")
    def create_creator_upsell(request: Request, payload: dict):
        user_dict = resolve_user(request, payload.get("user_id"))
        _require_upsells(user_dict)
        uid = str(user_dict["user_id"])
        ident_keys = ident_keys_fn(user_dict, str(payload.get("user_id") or ""))
        rates = get_rates_fn()

        conn = get_db()
        cur = conn.cursor()
        try:
            clean = _validate_offer_payload(cur, ident_keys, payload)
            cur.execute(
                """
                INSERT INTO store_upsell_offers (
                    user_id, offer_type, trigger_product_id, offer_product_id,
                    headline, description, badge_text, discount_percent, is_active
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING *
                """,
                (
                    uid, clean["offer_type"], clean["trigger_product_id"], clean["offer_product_id"],
                    clean["headline"], clean["description"], clean["badge_text"],
                    clean["discount_percent"], clean["is_active"],
                ),
            )
            saved = dict(cur.fetchone())
            cur.execute("SELECT * FROM drive_files WHERE id::text = %s::text LIMIT 1", (clean["offer_product_id"],))
            offer_prod = dict(cur.fetchone() or {})
            trig_prod = None
            if clean["trigger_product_id"]:
                cur.execute("SELECT * FROM drive_files WHERE id::text = %s::text LIMIT 1", (clean["trigger_product_id"],))
                tr = cur.fetchone()
                trig_prod = dict(tr) if tr else None
            conn.commit()
        except HTTPException:
            conn.rollback()
            raise
        except Exception as e:
            conn.rollback()
            raise HTTPException(status_code=500, detail=f"Could not create upsell offer: {str(e)}")
        finally:
            conn.close()

        return {"success": True, "offer": _serialize_offer_with_pricing(saved, offer_prod, trig_prod, rates)}

    @router.patch("/api/store/upsells/{offer_id}")
    def update_creator_upsell(offer_id: int, request: Request, payload: dict):
        user_dict = resolve_user(request, payload.get("user_id"))
        _require_upsells(user_dict)
        ident_keys = ident_keys_fn(user_dict, str(payload.get("user_id") or ""))
        rates = get_rates_fn()

        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute(
                "SELECT * FROM store_upsell_offers WHERE id = %s AND LOWER(user_id) = ANY(%s) LIMIT 1",
                (offer_id, ident_keys),
            )
            existing = cur.fetchone()
            if not existing:
                raise HTTPException(status_code=404, detail="Offer not found.")
            clean = _validate_offer_payload(cur, ident_keys, payload, existing=dict(existing))
            cur.execute(
                """
                UPDATE store_upsell_offers
                SET offer_type = %s,
                    trigger_product_id = %s,
                    offer_product_id = %s,
                    headline = %s,
                    description = %s,
                    badge_text = %s,
                    discount_percent = %s,
                    is_active = %s,
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = %s AND LOWER(user_id) = ANY(%s)
                RETURNING *
                """,
                (
                    clean["offer_type"], clean["trigger_product_id"], clean["offer_product_id"],
                    clean["headline"], clean["description"], clean["badge_text"],
                    clean["discount_percent"], clean["is_active"],
                    offer_id, ident_keys,
                ),
            )
            saved = dict(cur.fetchone())
            cur.execute("SELECT * FROM drive_files WHERE id::text = %s::text LIMIT 1", (clean["offer_product_id"],))
            offer_prod = dict(cur.fetchone() or {})
            trig_prod = None
            if clean["trigger_product_id"]:
                cur.execute("SELECT * FROM drive_files WHERE id::text = %s::text LIMIT 1", (clean["trigger_product_id"],))
                tr = cur.fetchone()
                trig_prod = dict(tr) if tr else None
            conn.commit()
        except HTTPException:
            conn.rollback()
            raise
        except Exception as e:
            conn.rollback()
            raise HTTPException(status_code=500, detail=f"Could not update upsell offer: {str(e)}")
        finally:
            conn.close()

        return {"success": True, "offer": _serialize_offer_with_pricing(saved, offer_prod, trig_prod, rates)}

    @router.delete("/api/store/upsells/{offer_id}")
    def delete_creator_upsell(offer_id: int, request: Request, user_id: Optional[str] = None):
        user_dict = resolve_user(request, user_id)
        _require_upsells(user_dict)
        ident_keys = ident_keys_fn(user_dict, user_id or "")

        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute(
                "DELETE FROM store_upsell_offers WHERE id = %s AND LOWER(user_id) = ANY(%s) RETURNING id",
                (offer_id, ident_keys),
            )
            if not cur.fetchone():
                raise HTTPException(status_code=404, detail="Offer not found.")
            conn.commit()
        except HTTPException:
            conn.rollback()
            raise
        finally:
            conn.close()
        return {"success": True, "deleted_id": offer_id}

    # ----------------- Public Storefront Endpoints -----------------
    @router.get("/api/public/upsells/checkout")
    def public_checkout_bumps(
        creator: str = Query(..., description="Store handle or creator user_id"),
        product_id: str = Query(..., description="Primary product file_id"),
    ):
        rates = get_rates_fn()
        conn = get_db()
        cur = conn.cursor()
        try:
            _, ident_keys = _resolve_creator_ident_keys_public(cur, creator)
            if not ident_keys:
                return {"offers": []}
            cur.execute(
                """
                SELECT o.*,
                       df.id AS _op_id, df.filename AS _op_filename, df.product_title AS _op_title,
                       df.cover_image_url AS _op_cover, df.price_currency AS _op_curr,
                       df.base_price AS _op_base_price, df.price_usd AS _op_price_usd,
                       df.is_free_lead_magnet AS _op_is_free,
                       COALESCE(df.is_listed, FALSE) AS _op_is_listed
                FROM store_upsell_offers o
                JOIN drive_files df ON df.id::text = o.offer_product_id::text
                LEFT JOIN drive_files tdf ON tdf.id::text = o.trigger_product_id::text
                WHERE LOWER(o.user_id) = ANY(%s)
                  AND o.offer_type = 'order_bump'
                  AND COALESCE(o.is_active, TRUE) = TRUE
                  AND COALESCE(df.is_listed, FALSE) = TRUE
                  AND o.offer_product_id::text <> %s::text
                  AND (
                      o.trigger_product_id IS NULL
                      OR o.trigger_product_id = ''
                      OR (o.trigger_product_id::text = %s::text AND COALESCE(tdf.is_listed, FALSE) = TRUE)
                  )
                ORDER BY CASE WHEN o.trigger_product_id::text = %s::text THEN 0 ELSE 1 END, o.id ASC
                """,
                (ident_keys, str(product_id), str(product_id), str(product_id)),
            )
            rows = cur.fetchall() or []
        finally:
            conn.close()

        serialized = []
        for r in rows:
            rd = dict(r)
            op = {
                "id": rd.get("_op_id"),
                "filename": rd.get("_op_filename"),
                "product_title": rd.get("_op_title"),
                "cover_image_url": rd.get("_op_cover"),
                "price_currency": rd.get("_op_curr"),
                "base_price": rd.get("_op_base_price"),
                "price_usd": rd.get("_op_price_usd"),
                "is_free_lead_magnet": rd.get("_op_is_free"),
                "is_listed": bool(rd.get("_op_is_listed", False)),
            }
            serialized.append(_serialize_offer_with_pricing(rd, op, None, rates))
        offers = deduplicate_prioritize_offers(serialized, str(product_id), limit=3)
        return {"offers": offers}

    @router.get("/api/public/upsells/post-purchase")
    def public_post_purchase_upsells(
        creator: str = Query(..., description="Store handle or creator user_id"),
        product_id: str = Query(..., description="Primary product file_id just purchased"),
        order_id: str = Query("", description="Optional order ID or tx_ref"),
        unlock_token: str = Query("", description="Optional unlock_token for free unlocks"),
        purchased_product_ids: str = Query("", description="Optional comma-separated purchased product IDs"),
    ):
        rates = get_rates_fn()
        excluded = {str(product_id).strip()}
        for pid in str(purchased_product_ids or "").split(","):
            if pid.strip():
                excluded.add(pid.strip())

        conn = get_db()
        cur = conn.cursor()
        try:
            _, ident_keys = _resolve_creator_ident_keys_public(cur, creator)
            if not ident_keys:
                return {"offers": []}
            if order_id or unlock_token:
                cur.execute(
                    """
                    SELECT file_id, upsell_items_json
                    FROM store_leads_orders
                    WHERE (
                        (%s <> '' AND (id::text = %s::text OR tx_ref = %s))
                        OR (%s <> '' AND unlock_token = %s)
                    )
                      AND LOWER(creator_user_id::text) = ANY(%s)
                    LIMIT 1
                    """,
                    (str(order_id), str(order_id), str(order_id), str(unlock_token), str(unlock_token), ident_keys),
                )
                o_row = cur.fetchone()
                if o_row:
                    if o_row.get("file_id"):
                        excluded.add(str(o_row["file_id"]))
                    for it in _safe_parse_json_list(o_row.get("upsell_items_json")):
                        if isinstance(it, dict) and it.get("product_id"):
                            excluded.add(str(it["product_id"]))

            cur.execute(
                """
                SELECT o.*,
                       df.id AS _op_id, df.filename AS _op_filename, df.product_title AS _op_title,
                       df.cover_image_url AS _op_cover, df.price_currency AS _op_curr,
                       df.base_price AS _op_base_price, df.price_usd AS _op_price_usd,
                       df.is_free_lead_magnet AS _op_is_free,
                       COALESCE(df.is_listed, FALSE) AS _op_is_listed
                FROM store_upsell_offers o
                JOIN drive_files df ON df.id::text = o.offer_product_id::text
                LEFT JOIN drive_files tdf ON tdf.id::text = o.trigger_product_id::text
                WHERE LOWER(o.user_id) = ANY(%s)
                  AND o.offer_type = 'post_purchase'
                  AND COALESCE(o.is_active, TRUE) = TRUE
                  AND COALESCE(df.is_listed, FALSE) = TRUE
                  AND NOT (o.offer_product_id::text = ANY(%s))
                  AND (
                      o.trigger_product_id IS NULL
                      OR o.trigger_product_id = ''
                      OR (o.trigger_product_id::text = %s::text AND COALESCE(tdf.is_listed, FALSE) = TRUE)
                  )
                ORDER BY CASE WHEN o.trigger_product_id::text = %s::text THEN 0 ELSE 1 END, o.id ASC
                """,
                (ident_keys, list(excluded), str(product_id), str(product_id)),
            )
            rows = cur.fetchall() or []
        finally:
            conn.close()

        serialized = []
        for r in rows:
            rd = dict(r)
            op = {
                "id": rd.get("_op_id"),
                "filename": rd.get("_op_filename"),
                "product_title": rd.get("_op_title"),
                "cover_image_url": rd.get("_op_cover"),
                "price_currency": rd.get("_op_curr"),
                "base_price": rd.get("_op_base_price"),
                "price_usd": rd.get("_op_price_usd"),
                "is_free_lead_magnet": rd.get("_op_is_free"),
                "is_listed": bool(rd.get("_op_is_listed", False)),
            }
            serialized.append(_serialize_offer_with_pricing(rd, op, None, rates))
        offers = deduplicate_prioritize_offers(serialized, str(product_id), excluded_product_ids=excluded, limit=2)
        return {"offers": offers}

    @router.post("/api/public/upsells/{offer_id}/view")
    def record_upsell_view(offer_id: int, request: Request):
        client_ip = (request.headers.get("x-forwarded-for") or "").split(",")[0].strip() or (request.client.host if request.client else "unknown")
        key = f"{client_ip}:{offer_id}"
        now = time.monotonic()
        with _VIEW_LOCK:
            last = _VIEW_COOLDOWN.get(key, 0.0)
            if now - last < _VIEW_COOLDOWN_SEC:
                return {"ok": True, "deduped": True}
            _VIEW_COOLDOWN[key] = now
            # Simple bounded cleanup
            if len(_VIEW_COOLDOWN) > 5000:
                cutoff = now - _VIEW_COOLDOWN_SEC
                for k in [k for k, v in list(_VIEW_COOLDOWN.items()) if v < cutoff]:
                    _VIEW_COOLDOWN.pop(k, None)

        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute(
                """
                UPDATE store_upsell_offers o
                SET views_count = COALESCE(views_count, 0) + 1
                FROM drive_files df
                WHERE o.id = %s
                  AND COALESCE(o.is_active, TRUE) = TRUE
                  AND df.id::text = o.offer_product_id::text
                  AND COALESCE(df.is_listed, FALSE) = TRUE
                RETURNING o.user_id
                """,
                (offer_id,),
            )
            row = cur.fetchone()
            if row:
                cur.execute(
                    "INSERT INTO store_upsell_events (offer_id, user_id, event_type) VALUES (%s, %s, 'view')",
                    (offer_id, str(row["user_id"])),
                )
            conn.commit()
        except Exception:
            conn.rollback()
        finally:
            conn.close()
        return {"ok": True}

    return router

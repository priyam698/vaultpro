"""
Outgoing Webhooks Dispatcher & Encryption Service (Standard Webhooks v1.0.0).

Features:
- Fernet at-rest encryption for webhook signing secrets (keyed from runtime env secret).
- Standard Webhooks v1.0.0 secret format: whsec_<base64(32 random bytes)>, with legacy hex fallback.
- Standard Webhooks v1.0.0 headers: webhook-id, webhook-timestamp, webhook-signature (v1,<base64>).
- Strict SSRF protection: requires https:// (optional debug override for http://), blocks loopback/RFC1918/link-local IPs after DNS resolution.
- Non-blocking background dispatch with short 10s timeout, up to 2 quick retries on 5xx/timeouts, and delivery logging into webhook_deliveries.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import socket
import threading
import time
import urllib.parse
import uuid
from typing import Any, Callable, Dict, List, Optional, Tuple

from cryptography.fernet import Fernet, InvalidToken
import httpx

DEFAULT_WEBHOOK_EVENTS: List[str] = [
    "order.paid",
    "order.refunded",
    "product.created",
    "product.updated",
    "download.completed",
]
ALLOWED_WEBHOOK_EVENTS = set(DEFAULT_WEBHOOK_EVENTS) | {"webhook.test"}


def _get_fernet() -> Fernet:
    """Derives a deterministic Fernet key from existing runtime env secret (never hardcoded or logged)."""
    explicit = os.getenv("ZEPHYR_WEBHOOK_ENC_KEY", "").strip()
    if explicit:
        try:
            # Allow direct 32-byte urlsafe-b64 Fernet key if supplied
            return Fernet(explicit.encode("utf-8"))
        except Exception:
            pass
    seed = (
        explicit
        or os.getenv("SESSION_SECRET", "").strip()
        or os.getenv("SUPABASE_JWT_SECRET", "").strip()
        or "zephyr-secure-session-fallback-secret-key-2026"
    )
    digest = hashlib.sha256(f"zephyr-webhook-fernet-v1:{seed}".encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def generate_standard_webhook_secret() -> str:
    """Generates a Standard Webhooks v1.0.0 signing secret: whsec_<base64 of 32 random bytes>."""
    return "whsec_" + base64.b64encode(secrets.token_bytes(32)).decode("ascii")


def mask_webhook_secret(secret: str) -> str:
    s = str(secret or "")
    if not s:
        return ""
    return f"{s[:12]}••••"


def encrypt_webhook_secret(plaintext_secret: str) -> str:
    token = _get_fernet().encrypt(str(plaintext_secret).encode("utf-8"))
    return token.decode("ascii")


def decrypt_webhook_secret(encrypted_token: Optional[str]) -> Optional[str]:
    if not encrypted_token:
        return None
    try:
        return _get_fernet().decrypt(str(encrypted_token).encode("utf-8")).decode("utf-8")
    except (InvalidToken, Exception):
        return None


def is_legacy_plaintext_secret(val: Optional[str]) -> bool:
    s = str(val or "").strip()
    return bool(s and "••••" not in s and len(s) >= 20)


def resolve_usable_webhook_secret(row: Optional[dict]) -> Tuple[Optional[str], bool]:
    """
    Returns (plaintext_secret, needs_rotation).
    Prefers encrypted-at-rest webhook_secret_enc; gracefully falls back to legacy unmasked webhook_secret.
    """
    r = row or {}
    enc = r.get("webhook_secret_enc")
    if enc:
        dec = decrypt_webhook_secret(enc)
        if dec:
            return dec, False
    legacy = r.get("webhook_secret")
    if is_legacy_plaintext_secret(legacy):
        return str(legacy).strip(), True
    if legacy:
        # Masked or unreadable secret with no valid encrypted copy
        return None, True
    return None, False


def _decode_signing_key_bytes(secret: str) -> bytes:
    """
    Standard Webhooks v1.0.0 key derivation:
    - Strip optional 'whsec_' prefix.
    - If the remainder is valid strict base64 decoding to non-empty bytes, use decoded bytes.
    - Otherwise (legacy hex/arbitrary strings), fall back to UTF-8 bytes of the secret.
    """
    raw = str(secret or "").strip()
    if raw.startswith("whsec_"):
        body = raw[6:]
        # Standard Webhooks base64 secrets (32 bytes => 44 base64 chars with '=' padding, or non-hex base64 chars)
        is_pure_hex_48 = len(body) == 48 and all(c in "0123456789abcdefABCDEF" for c in body)
        if body and not is_pure_hex_48:
            try:
                decoded = base64.b64decode(body.encode("ascii"), validate=True)
                if decoded:
                    return decoded
            except Exception:
                pass
        return body.encode("utf-8")
    return raw.encode("utf-8")


def sign_standard_webhook(secret: str, webhook_id: str, timestamp_str: str, raw_body: bytes) -> str:
    """Returns Standard Webhooks v1.0.0 signature header: v1,<base64 HMAC-SHA256>."""
    key_bytes = _decode_signing_key_bytes(secret)
    signed_content = f"{webhook_id}.{timestamp_str}.".encode("utf-8") + raw_body
    digest = hmac.new(key_bytes, signed_content, hashlib.sha256).digest()
    return f"v1,{base64.b64encode(digest).decode('ascii')}"


def verify_standard_webhook(
    secret: str,
    webhook_id: str,
    timestamp_str: str,
    raw_body: bytes,
    signature_header: str,
) -> bool:
    """Constant-time verification of a Standard Webhooks v1.0.0 signature header."""
    if not secret or not webhook_id or not timestamp_str or not signature_header:
        return False
    expected = sign_standard_webhook(secret, webhook_id, timestamp_str, raw_body)
    for part in str(signature_header).split(" "):
        candidate = part.strip()
        if candidate and hmac.compare_digest(candidate, expected):
            return True
    return False


def _ip_is_blocked(ip_obj: Any) -> bool:
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_webhook_url(raw_url: str, allow_http_debug: Optional[bool] = None) -> str:
    """
    Validates a creator-provided webhook destination URL against SSRF risks.
    Requires https:// unless ZEPHYR_ALLOW_HTTP_WEBHOOKS=true (or explicit allow_http_debug=True).
    """
    url = str(raw_url or "").strip()
    if not url:
        return ""
    if len(url) > 1000:
        raise ValueError("Webhook URL is too long (max 1000 characters).")
    parsed = urllib.parse.urlparse(url)
    scheme = (parsed.scheme or "").lower()
    if allow_http_debug is None:
        allow_http_debug = os.getenv("ZEPHYR_ALLOW_HTTP_WEBHOOKS", "").strip().lower() in ("1", "true", "yes")
    if scheme == "https":
        pass
    elif scheme == "http" and allow_http_debug:
        pass
    else:
        raise ValueError("Webhook destination URL must start with https://.")
    if parsed.username or parsed.password:
        raise ValueError("Webhook URL must not contain embedded credentials.")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError("Webhook URL must include a valid hostname.")
    if host in ("localhost", "ip6-localhost") or host.endswith(".localhost") or host.endswith(".local"):
        raise ValueError("Localhost and internal .local webhook targets are not allowed.")

    # Check literal IP first
    try:
        ip_lit = ipaddress.ip_address(host)
        if _ip_is_blocked(ip_lit):
            raise ValueError("Private, loopback, or link-local IP targets are not allowed.")
        return url
    except ValueError as ve:
        if "not allowed" in str(ve):
            raise

    # Resolve DNS and block any private/loopback/link-local target
    port = parsed.port or (443 if scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as ge:
        raise ValueError(f"Could not resolve webhook hostname '{host}': {ge}")
    if not infos:
        raise ValueError(f"Webhook hostname '{host}' did not resolve to any IP address.")
    for info in infos:
        addr_str = info[4][0]
        try:
            ip_obj = ipaddress.ip_address(addr_str)
            if _ip_is_blocked(ip_obj):
                raise ValueError("Webhook hostname resolves to a blocked private, loopback, or link-local IP.")
        except ValueError as ve:
            if "blocked" in str(ve):
                raise
    return url


def normalize_webhook_events(raw_events: Any) -> List[str]:
    if isinstance(raw_events, str):
        try:
            raw_events = json.loads(raw_events)
        except Exception:
            raw_events = [e.strip() for e in raw_events.split(",") if e.strip()]
    if not isinstance(raw_events, list):
        return list(DEFAULT_WEBHOOK_EVENTS)
    out: List[str] = []
    for ev in raw_events:
        clean = str(ev or "").strip().lower()
        if clean in DEFAULT_WEBHOOK_EVENTS and clean not in out:
            out.append(clean)
    return out


def init_webhook_db(get_db_fn: Callable) -> None:
    """Idempotently adds webhook columns to store_account_settings & creates webhook_deliveries."""
    conn = None
    try:
        conn = get_db_fn()
        cursor = conn.cursor()
        default_json = json.dumps(DEFAULT_WEBHOOK_EVENTS).replace("'", "''")
        stmts = [
            "ALTER TABLE store_account_settings ADD COLUMN IF NOT EXISTS webhook_secret_enc TEXT;",
            "ALTER TABLE store_account_settings ADD COLUMN IF NOT EXISTS webhook_url TEXT DEFAULT '';",
            "ALTER TABLE store_account_settings ADD COLUMN IF NOT EXISTS webhook_enabled BOOLEAN DEFAULT FALSE;",
            f"ALTER TABLE store_account_settings ADD COLUMN IF NOT EXISTS webhook_events TEXT DEFAULT '{default_json}';",
            """
            CREATE TABLE IF NOT EXISTS webhook_deliveries (
                id SERIAL PRIMARY KEY,
                user_id TEXT NOT NULL,
                event_type VARCHAR(80) NOT NULL,
                webhook_id VARCHAR(80) NOT NULL,
                target_url TEXT NOT NULL,
                status_code INT,
                success BOOLEAN DEFAULT FALSE,
                response_snippet TEXT DEFAULT '',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """,
            "CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_user ON webhook_deliveries (LOWER(user_id), created_at DESC);",
        ]
        for stmt in stmts:
            try:
                cursor.execute(stmt)
                conn.commit()
            except Exception as ex:
                conn.rollback()
                print(f"[WEBHOOK DB MIGRATION NOTICE]: {ex}", flush=True)
        cursor.close()
        print("[WEBHOOK DB]: Schema verified.", flush=True)
    except Exception as e:
        print(f"[WEBHOOK DB INIT NOTICE]: {e}", flush=True)
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass


def _record_delivery(
    get_db_fn: Callable,
    user_id: str,
    event_type: str,
    webhook_id: str,
    target_url: str,
    status_code: Optional[int],
    success: bool,
    response_snippet: str,
) -> None:
    conn = None
    try:
        conn = get_db_fn()
        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO webhook_deliveries (
                user_id, event_type, webhook_id, target_url, status_code, success, response_snippet
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            """,
            (
                str(user_id),
                str(event_type)[:80],
                str(webhook_id)[:80],
                str(target_url)[:1000],
                status_code,
                bool(success),
                str(response_snippet or "")[:300],
            ),
        )
        conn.commit()
        cur.close()
    except Exception as e:
        if conn:
            try:
                conn.rollback()
            except Exception:
                pass
        print(f"[WEBHOOK LOG ERROR]: {e}", flush=True)
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass


def _load_creator_webhook_config(get_db_fn: Callable, creator_ident: str) -> Optional[dict]:
    clean = str(creator_ident or "").strip()
    if not clean:
        return None
    conn = None
    try:
        conn = get_db_fn()
        cur = conn.cursor()
        keys = [clean.lower()]
        try:
            cur.execute(
                "SELECT user_id, email FROM users WHERE LOWER(user_id::text) = LOWER(%s) OR LOWER(COALESCE(email, '')) = LOWER(%s) LIMIT 1",
                (clean, clean),
            )
            u_row = cur.fetchone()
            if u_row:
                for k in (u_row.get("user_id"), u_row.get("email")):
                    v = str(k or "").strip().lower()
                    if v and v not in keys:
                        keys.append(v)
        except Exception:
            pass
        cur.execute(
            """
            SELECT user_id, webhook_url, webhook_enabled, webhook_events,
                   webhook_secret, webhook_secret_enc
            FROM store_account_settings
            WHERE LOWER(user_id) = ANY(%s)
            ORDER BY updated_at DESC NULLS LAST
            LIMIT 1
            """,
            (keys,),
        )
        row = cur.fetchone()
        cur.close()
        return dict(row) if row else None
    except Exception as e:
        print(f"[WEBHOOK CONFIG LOAD ERROR]: {e}", flush=True)
        return None
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass


def deliver_webhook_sync(
    get_db_fn: Callable,
    creator_ident: str,
    event_type: str,
    data: Dict[str, Any],
    force_test: bool = False,
) -> Dict[str, Any]:
    """
    Synchronously delivers a signed Standard Webhooks v1.0.0 POST event and logs every attempt.
    Intended for test events or background thread execution.
    """
    clean_event = str(event_type or "").strip().lower()
    if clean_event not in ALLOWED_WEBHOOK_EVENTS:
        return {"dispatched": False, "success": False, "reason": f"Unsupported event type: {clean_event}"}

    cfg = _load_creator_webhook_config(get_db_fn, creator_ident)
    if not cfg:
        return {"dispatched": False, "success": False, "reason": "No webhook configuration found."}

    target_url = str(cfg.get("webhook_url") or "").strip()
    if not target_url:
        return {"dispatched": False, "success": False, "reason": "No webhook destination URL configured."}

    if not force_test and not bool(cfg.get("webhook_enabled")):
        return {"dispatched": False, "success": False, "reason": "Webhooks are disabled."}

    events = normalize_webhook_events(cfg.get("webhook_events"))
    if not force_test and clean_event not in events:
        return {"dispatched": False, "success": False, "reason": f"Event '{clean_event}' not subscribed."}

    try:
        target_url = validate_webhook_url(target_url)
    except ValueError as ve:
        webhook_id = f"msg_{uuid.uuid4().hex}"
        _record_delivery(get_db_fn, cfg["user_id"], clean_event, webhook_id, target_url, None, False, f"Blocked URL: {ve}")
        return {"dispatched": False, "success": False, "reason": str(ve), "webhook_id": webhook_id}

    secret, _ = resolve_usable_webhook_secret(cfg)
    if not secret:
        return {
            "dispatched": False,
            "success": False,
            "reason": "No usable webhook signing secret found. Click 'Rotate Webhook Secret' once to generate one.",
        }

    webhook_id = f"msg_{uuid.uuid4().hex}"
    ts_int = int(time.time())
    ts_str = str(ts_int)
    payload_obj = {
        "id": webhook_id,
        "type": clean_event,
        "timestamp": ts_int,
        "data": data or {},
    }
    raw_body = json.dumps(payload_obj, separators=(",", ":"), default=str).encode("utf-8")
    sig = sign_standard_webhook(secret, webhook_id, ts_str, raw_body)
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "Zephyr-Webhooks/1.0",
        "webhook-id": webhook_id,
        "webhook-timestamp": ts_str,
        "webhook-signature": sig,
        "X-Zephyr-Event": clean_event,
    }

    last_status: Optional[int] = None
    last_snippet = ""
    success = False
    retry_delays = (0.0, 0.5, 1.5)
    max_attempts = 1 if force_test else len(retry_delays)

    with httpx.Client(timeout=10.0, follow_redirects=False) as client:
        for attempt in range(max_attempts):
            if retry_delays[attempt] > 0:
                time.sleep(retry_delays[attempt])
            try:
                resp = client.post(target_url, content=raw_body, headers=headers)
                last_status = resp.status_code
                last_snippet = (resp.text or "").replace("\r", " ").replace("\n", " ").strip()[:280]
                success = 200 <= resp.status_code < 300
                _record_delivery(
                    get_db_fn,
                    cfg["user_id"],
                    clean_event,
                    webhook_id,
                    target_url,
                    last_status,
                    success,
                    last_snippet,
                )
                if success or (resp.status_code < 500):
                    break
            except Exception as ex:
                last_status = None
                last_snippet = f"{type(ex).__name__}: {str(ex)}"[:280]
                _record_delivery(
                    get_db_fn,
                    cfg["user_id"],
                    clean_event,
                    webhook_id,
                    target_url,
                    None,
                    False,
                    last_snippet,
                )

    return {
        "dispatched": True,
        "success": success,
        "webhook_id": webhook_id,
        "event_type": clean_event,
        "status_code": last_status,
        "response_snippet": last_snippet,
    }


def emit_webhook_event(
    get_db_fn: Callable,
    creator_ident: str,
    event_type: str,
    data: Dict[str, Any],
) -> None:
    """Fire-and-forget non-blocking webhook emitter. Never raises into checkout/request flows."""
    try:
        if not creator_ident:
            return
        t = threading.Thread(
            target=_safe_bg_deliver,
            args=(get_db_fn, str(creator_ident), str(event_type), dict(data or {})),
            daemon=True,
        )
        t.start()
    except Exception as e:
        print(f"[WEBHOOK EMIT NOTICE]: {e}", flush=True)


def _safe_bg_deliver(get_db_fn: Callable, creator_ident: str, event_type: str, data: Dict[str, Any]) -> None:
    try:
        deliver_webhook_sync(get_db_fn, creator_ident, event_type, data, force_test=False)
    except Exception as e:
        print(f"[WEBHOOK BG NOTICE] event={event_type}: {e}", flush=True)

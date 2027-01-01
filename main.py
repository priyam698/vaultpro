import os
import re
import asyncio
import sys
import threading
from dotenv import load_dotenv

load_dotenv()

# Optional zero-crash Sentry error monitoring hook (active only when SENTRY_DSN is set)
_SENTRY_DSN = os.getenv("SENTRY_DSN", "").strip()
if _SENTRY_DSN:
    try:
        import sentry_sdk
        sentry_sdk.init(
            dsn=_SENTRY_DSN,
            traces_sample_rate=0.1,
            send_default_pii=False,
            environment=os.getenv("RENDER_ENV", os.getenv("ENV", "production")),
        )
        print("[OBSERVABILITY] Sentry SDK initialized.", flush=True)
    except Exception as _sentry_err:
        print(f"[OBSERVABILITY] Sentry init skipped: {_sentry_err}", flush=True)

import uuid
import time
import math
import random
import secrets
import hashlib
import hmac
import base64
import json
import mimetypes
import urllib.request
import urllib.parse
import urllib.error
import traceback
from datetime import datetime, timedelta, timezone
from typing import Optional, List, Dict, Any

import boto3
import stripe
import resend

resend.api_key = os.getenv("RESEND_API_KEY")
from botocore.config import Config
from botocore.exceptions import ClientError
from pydantic import BaseModel
from fastapi import FastAPI, Request, HTTPException, status, Form, File, UploadFile, Query
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response, StreamingResponse
from decimal import Decimal
try:
    import orjson as _orjson
    from fastapi.responses import ORJSONResponse as _FastAPIORJSONResponse

    def _safe_orjson_default(obj):
        if isinstance(obj, Decimal):
            return float(obj)
        if isinstance(obj, uuid.UUID):
            return str(obj)
        if isinstance(obj, (datetime,)):
            return obj.isoformat()
        raise TypeError(f"Type is not JSON serializable: {type(obj).__name__}")

    class SafeORJSONResponse(_FastAPIORJSONResponse):
        def render(self, content: Any) -> bytes:
            return _orjson.dumps(
                content,
                default=_safe_orjson_default,
                option=_orjson.OPT_NON_STR_KEYS | _orjson.OPT_SERIALIZE_UUID | _orjson.OPT_SERIALIZE_NUMPY,
            )

    _DEFAULT_JSON_RESPONSE = SafeORJSONResponse
except Exception:
    _DEFAULT_JSON_RESPONSE = JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.middleware.gzip import GZipMiddleware
from services.perf_cache import (
    user_alias_cache,
    dashboard_boot_cache,
    storefront_read_cache,
    auth_token_cache,
    plan_cookie_cache,
    invalidate_auth_token,
    user_cache_key,
    invalidate_user_dashboard,
    invalidate_store_handle,
    format_server_timing,
)
from fastapi.templating import Jinja2Templates
from fastapi.staticfiles import StaticFiles

import psycopg2
from psycopg2 import pool as pg_pool
from psycopg2.extras import RealDictCursor

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TEMPLATES_DIR = os.path.join(BASE_DIR, "templates")
STATIC_DIR = os.path.join(BASE_DIR, "static")

SUPERSONIC_FAVICON_SVG = """<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'>
<defs>
<linearGradient id='rc' x1='0%' y1='0%' x2='100%' y2='100%'>
<stop offset='0%' stop-color='#38bdf8'/>
<stop offset='60%' stop-color='#6366f1'/>
<stop offset='100%' stop-color='#4338ca'/>
</linearGradient>
<linearGradient id='rv' x1='0%' y1='0%' x2='100%' y2='100%'>
<stop offset='0%' stop-color='#c084fc'/>
<stop offset='50%' stop-color='#818cf8'/>
<stop offset='100%' stop-color='#06b6d4'/>
</linearGradient>
<linearGradient id='gs' x1='0%' y1='0%' x2='0%' y2='100%'>
<stop offset='0%' stop-color='#ffffff' stop-opacity='0.85'/>
<stop offset='100%' stop-color='#ffffff' stop-opacity='0'/>
</linearGradient>
</defs>
<path d='M18 22C36 16 74 16 86 22C70 32 40 34 18 34Z' fill='url(#rc)'/>
<path d='M18 22C36 16 74 16 86 22L78 26C66 21 34 21 18 26Z' fill='url(#gs)'/>
<path d='M86 22L30 76 L46 76 L86 34Z' fill='url(#rv)'/>
<path d='M14 78C26 68 58 66 82 76 C66 84 32 84 14 78Z' fill='url(#rc)'/>
<path d='M14 78 C28 72 60 72 82 76 L76 80 C58 76 28 76 14 81 Z' fill='url(#gs)'/>
</svg>"""

app = FastAPI(
    title="Zephyr Drive & Transfer API",
    version="3.5.0",
    default_response_class=_DEFAULT_JSON_RESPONSE,
)

from auto_heal_monitor import install_auto_heal
install_auto_heal(app)

import os
from starlette.middleware.sessions import SessionMiddleware

# Add SessionMiddleware right after initializing 'app'
app.add_middleware(
    SessionMiddleware,
    secret_key=os.getenv("SESSION_SECRET", "zephyr-secure-session-fallback-secret-key-2026"),
    session_cookie="zephyr_session",
    max_age=14 * 86400,  # 14 days
    same_site="lax",
    https_only=False  # Set to True if testing strictly over HTTPS in production
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
# --- Zero-Leak Strict Security Headers + Static Asset Cache + Server-Timing Middleware ---
class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        _t0 = time.perf_counter()
        response: Response = await call_next(request)
        _dur_ms = round((time.perf_counter() - _t0) * 1000.0, 2)
        path = request.url.path
        _existing_st = response.headers.get("Server-Timing", "")
        response.headers["Server-Timing"] = f"{_existing_st}, app;dur={_dur_ms}" if _existing_st else f"app;dur={_dur_ms}"
        response.headers["X-Response-Time-ms"] = str(_dur_ms)
        response.headers["X-Process-Time-Ms"] = str(_dur_ms)
        response.headers["X-Content-Type-Options"] = "nosniff"
        if path.startswith("/embed/"):
            response.headers["Content-Security-Policy"] = "frame-ancestors *; img-src 'self' data: blob: https: http:; media-src 'self' https: blob: data:;"
        else:
            response.headers["X-Frame-Options"] = "DENY"
            existing_csp = response.headers.get("Content-Security-Policy", "")
            if "media-src" not in existing_csp.lower():
                media_directive = "media-src 'self' https: blob: data:"
                response.headers["Content-Security-Policy"] = f"{existing_csp}; {media_directive}".strip("; ") if existing_csp else media_directive
        coep = (response.headers.get("Cross-Origin-Embedder-Policy") or "").strip().lower()
        if coep in ("require-corp", "credentialless"):
            response.headers["Cross-Origin-Embedder-Policy"] = "unsafe-none"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if path.startswith("/static/"):
            if path == "/static/sw.js":
                response.headers["Cache-Control"] = "no-cache"
            elif "v" in request.query_params:
                response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
            else:
                response.headers.setdefault("Cache-Control", "public, max-age=86400")
        else:
            is_public_media = (
                path.startswith("/api/media/public/")
                or path.startswith("/api/public/")
                or path.startswith("/api/store/public/")
            )
            is_sensitive_surface = (
                path in ("/", "/auth", "/login", "/logout", "/dashboard", "/storefront-manager", "/boot", "/quota", "/files", "/status")
                or path.startswith("/admin")
                or (path.startswith("/api/") and not is_public_media)
            )
            if is_sensitive_surface:
                response.headers["Cache-Control"] = "private, no-store, no-cache, must-revalidate"
                response.headers["Pragma"] = "no-cache"
                response.headers["Expires"] = "0"
                existing_vary = response.headers.get("Vary", "")
                if "cookie" not in existing_vary.lower():
                    response.headers["Vary"] = f"{existing_vary}, Cookie".strip(", ") if existing_vary else "Cookie"
        return response

app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(GZipMiddleware, minimum_size=500, compresslevel=6)

# =====================================================================
# 24/7 AUTONOMOUS AGENT INTEGRATION: HEALTH CHECK + GITHUB BUG REPORTER
# =====================================================================
_AUTO_BUG_DEDUPE: Dict[str, float] = {}
_AUTO_BUG_DEDUPE_TTL_SEC = 6 * 3600  # 6-hour cooldown per (route, exc_type, frame)
_AUTO_BUG_LOCK = threading.Lock()


def _scrub_sensitive_text(text: str) -> str:
    """Redacts API keys, Bearer tokens, DB URLs, secrets, passwords, and emails before reporting."""
    if not text:
        return ""
    s = str(text)
    s = re.sub(r"(?i)(bearer\s+)[A-Za-z0-9\-\._~\+\/=]+", r"\1[REDACTED]", s)
    s = re.sub(r"(?i)(postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?):\/\/[^\s'\"<>]+", r"\1://[REDACTED_DB_URL]", s)
    s = re.sub(
        r"(?i)\b(api[_-]?key|secret|token|password|passwd|auth[_-]?token|client[_-]?secret|dsn)\s*([=:])\s*['\"]?[^\s'\",;&}]+['\"]?",
        r"\1\2[REDACTED]",
        s,
    )
    s = re.sub(r"\b(sk-|pk_|ghp_|github_pat_|re_|xkeysib-)[A-Za-z0-9_\-]{8,}\b", "[REDACTED_KEY]", s)
    s = re.sub(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b", "[REDACTED_EMAIL]", s)
    return s[:6000]


def _should_report_bug_fingerprint(fingerprint: str) -> bool:
    now = time.time()
    with _AUTO_BUG_LOCK:
        # Opportunistically prune expired entries
        stale = [k for k, ts in _AUTO_BUG_DEDUPE.items() if (now - ts) >= _AUTO_BUG_DEDUPE_TTL_SEC]
        for k in stale:
            _AUTO_BUG_DEDUPE.pop(k, None)
        last_ts = _AUTO_BUG_DEDUPE.get(fingerprint)
        if last_ts is not None and (now - last_ts) < _AUTO_BUG_DEDUPE_TTL_SEC:
            return False
        _AUTO_BUG_DEDUPE[fingerprint] = now
        return True


def _capture_sentry_event(route_path: str, method: str, exc: Exception, is_http_exc: bool = False):
    """Best-effort Sentry capture when SENTRY_DSN is configured; never raises."""
    if not _SENTRY_DSN:
        return
    try:
        import sentry_sdk
        with sentry_sdk.push_scope() as scope:
            scope.set_tag("route", _scrub_sensitive_text(route_path)[:120])
            scope.set_tag("method", str(method or "GET")[:10])
            if is_http_exc and isinstance(exc, HTTPException):
                scope.set_tag("http_status", str(exc.status_code))
                detail_msg = _scrub_sensitive_text(str(exc.detail or ""))[:400]
                sentry_sdk.capture_message(
                    f"HTTP {exc.status_code} on {method} {route_path}: {detail_msg}",
                    level="error",
                )
            else:
                sentry_sdk.capture_exception(exc)
    except Exception as s_err:
        print(f"[OBSERVABILITY WARNING] Sentry capture failed: {s_err}", flush=True)


def _report_bug_to_github_sync(route_path: str, method: str, exc_type: str, exc_msg: str, tb_text: str):
    """Posts a deduplicated, scrubbed production 500 bug issue labeled ['auto-bug', 'gemini-agent']."""
    token = os.getenv("GITHUB_AGENT_TOKEN", "").strip()
    repo = os.getenv("GITHUB_REPO", "").strip().strip("/")
    if not token or not repo or "/" not in repo:
        print(
            f"[AUTO-BUG WARNING] Skipping GitHub issue for {method} {route_path}: "
            f"GITHUB_AGENT_TOKEN={'set' if token else 'MISSING'}, GITHUB_REPO={'set' if (repo and '/' in repo) else 'MISSING_OR_INVALID'}.",
            flush=True,
        )
        return False

    tb_lines = [ln.strip() for ln in (tb_text or "").splitlines() if 'File "' in ln]
    top_frame = tb_lines[-1] if tb_lines else "unknown"
    fp_raw = f"{route_path}|{exc_type}|{top_frame}"
    fingerprint = hashlib.md5(fp_raw.encode("utf-8", errors="ignore")).hexdigest()[:12]
    if not _should_report_bug_fingerprint(fingerprint):
        return False

    clean_route = _scrub_sensitive_text(route_path)[:120]
    clean_msg = _scrub_sensitive_text(exc_msg)[:400]
    clean_tb = _scrub_sensitive_text(tb_text)[-3500:]

    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "zephyr-auto-bug-reporter",
        "Content-Type": "application/json",
    }

    # Check if an open issue already tracks this exact fingerprint
    try:
        search_q = urllib.parse.quote(f"repo:{repo} is:issue is:open \"{fingerprint}\" in:body")
        s_req = urllib.request.Request(f"https://api.github.com/search/issues?q={search_q}", headers=headers, method="GET")
        with urllib.request.urlopen(s_req, timeout=8) as s_resp:
            s_data = json.loads(s_resp.read().decode("utf-8", errors="ignore") or "{}")
            if int(s_data.get("total_count") or 0) > 0:
                print(f"[AUTO-BUG] Dedupe: open issue already exists for fingerprint {fingerprint} ({method} {clean_route}).", flush=True)
                return False
    except urllib.error.HTTPError as s_http_err:
        s_body = _scrub_sensitive_text(s_http_err.read().decode("utf-8", errors="ignore"))[:200]
        print(f"[AUTO-BUG WARNING] GitHub dedupe search HTTP {s_http_err.code} for {repo}: {s_body}", flush=True)
    except Exception as s_err:
        print(f"[AUTO-BUG WARNING] GitHub dedupe search failed: {s_err}", flush=True)

    title = f"[auto-bug] {exc_type} on {method} {clean_route}"[:200]
    body = (
        f"### Automated Production Error Report\n\n"
        f"- **Fingerprint:** `{fingerprint}`\n"
        f"- **Endpoint:** `{method} {clean_route}`\n"
        f"- **Exception:** `{exc_type}`\n"
        f"- **Message:** {clean_msg}\n"
        f"- **Timestamp (UTC):** `{datetime.now(timezone.utc).isoformat()}`\n\n"
        f"#### Scrubbed Traceback\n"
        f"```text\n{clean_tb}\n```\n\n"
        f"> Automatically filed by Zephyr's 24/7 autonomous bug reporter for triage & fix (zero secrets/PII included)."
    )
    payload = json.dumps({
        "title": title,
        "body": body,
        "labels": ["auto-bug", "gemini-agent"],
    }).encode("utf-8")

    try:
        req = urllib.request.Request(
            f"https://api.github.com/repos/{repo}/issues",
            data=payload,
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            print(f"[AUTO-BUG] Filed GitHub issue {fingerprint} on {repo} (status {resp.status})", flush=True)
            return True
    except urllib.error.HTTPError as gh_http_err:
        err_body = _scrub_sensitive_text(gh_http_err.read().decode("utf-8", errors="ignore"))[:300]
        print(
            f"[AUTO-BUG WARNING] GitHub issue creation FAILED (HTTP {gh_http_err.code}) on {repo} "
            f"for {method} {clean_route} (check GITHUB_AGENT_TOKEN permissions / repo scope): {err_body}",
            flush=True,
        )
        return False
    except Exception as gh_err:
        print(
            f"[AUTO-BUG WARNING] GitHub issue creation FAILED on {repo} for {method} {clean_route}: {gh_err}",
            flush=True,
        )
        return False


def _schedule_bug_report(
    request: Request,
    exc: Exception,
    exc_type_override: Optional[str] = None,
    exc_msg_override: Optional[str] = None,
):
    try:
        route_path = request.url.path if request else "unknown"
        method = request.method if request else "GET"
        _capture_sentry_event(route_path, method, exc, is_http_exc=isinstance(exc, HTTPException))

        token = os.getenv("GITHUB_AGENT_TOKEN", "").strip()
        repo = os.getenv("GITHUB_REPO", "").strip()
        if not token or not repo:
            print(
                f"[AUTO-BUG WARNING] 500 error on {method} {route_path} not reported to GitHub: "
                f"GITHUB_AGENT_TOKEN={'set' if token else 'MISSING'}, GITHUB_REPO={'set' if repo else 'MISSING'}.",
                flush=True,
            )
            return

        exc_type = exc_type_override or type(exc).__name__
        exc_msg = exc_msg_override if exc_msg_override is not None else str(exc)
        tb_text = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__)) if exc.__traceback__ else traceback.format_exc()
        loop = asyncio.get_running_loop()
        loop.create_task(asyncio.to_thread(_report_bug_to_github_sync, route_path, method, exc_type, exc_msg, tb_text))
    except Exception as sched_err:
        print(f"[AUTO-BUG WARNING] Could not schedule bug report: {sched_err}", flush=True)


@app.get("/api/health")
async def api_health_check():
    """Lightweight uptime & dependency check for external monitors (UptimeRobot, Better Stack, etc.)."""
    def _probe_db():
        conn = None
        try:
            conn = get_db()
            cur = conn.cursor()
            cur.execute("SELECT 1 AS ok")
            cur.fetchone()
            return "connected"
        except Exception:
            return "error" if DATABASE_URL else "disconnected"
        finally:
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass

    db_status = await asyncio.to_thread(_probe_db)
    r2_configured = bool(
        os.getenv("R2_BUCKET_NAME") or os.getenv("CLOUDFLARE_R2_BUCKET_NAME")
    ) and bool(
        os.getenv("R2_ACCESS_KEY_ID") or os.getenv("CLOUDFLARE_R2_ACCESS_KEY_ID")
    )
    overall = "ok" if (db_status == "connected" and r2_configured) else "degraded"
    return {
        "status": overall,
        "db": db_status,
        "r2": "configured" if r2_configured else "unconfigured",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    if exc.status_code >= 500:
        _schedule_bug_report(
            request,
            exc,
            exc_type_override=f"HTTPException({exc.status_code})",
            exc_msg_override=str(exc.detail or ""),
        )
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": exc.detail},
        headers=getattr(exc, "headers", None),
    )


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    traceback.print_exc()
    _schedule_bug_report(request, exc)
    return JSONResponse(
        status_code=500,
        content={"detail": f"Server error: {str(exc)}"}
    )

if os.path.exists(STATIC_DIR):
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

templates = Jinja2Templates(directory=TEMPLATES_DIR)

def render_template(template_name: str, request: Request, context: Optional[dict] = None, status_code: int = 200) -> HTMLResponse:
    ctx = context.copy() if context else {}
    ctx["request"] = request
    try:
        return templates.TemplateResponse(request=request, name=template_name, context=ctx, status_code=status_code)
    except TypeError:
        return templates.TemplateResponse(template_name, ctx, status_code=status_code)

DATABASE_URL = os.getenv("DATABASE_URL", "").strip()

# Stripe Configuration
stripe.api_key = os.getenv("STRIPE_SECRET_KEY", "").strip()
STRIPE_WEBHOOK_SECRET = os.getenv("STRIPE_WEBHOOK_SECRET", "").strip()

# Dodo Payments Configuration
DODO_WEBHOOK_SECRET = os.getenv("DODO_WEBHOOK_SECRET", "").strip()
DODO_API_KEY = os.getenv("DODO_API_KEY", "").strip()

# Real-ESRGAN AI Super HD Upscaler Token (Replicate)
REPLICATE_API_TOKEN = os.getenv("REPLICATE_API_TOKEN", "").strip()

# --- Persistent Thread-Safe PostgreSQL Connection Pool (Supabase Transaction Pooler Ready) ---
_DB_POOL_LOCK = threading.Lock()
_DB_POOL: Optional[pg_pool.ThreadedConnectionPool] = None

def _normalized_db_url() -> str:
    conn_str = DATABASE_URL
    if conn_str.startswith("postgres://"):
        conn_str = conn_str.replace("postgres://", "postgresql://", 1)
    return conn_str

def _init_db_pool():
    global _DB_POOL
    if not DATABASE_URL:
        return None
    with _DB_POOL_LOCK:
        if _DB_POOL is not None and not _DB_POOL.closed:
            return _DB_POOL
        conn_str = _normalized_db_url()
        # Compatible with Supabase Transaction Pooler (port 6543, no server-side prepared statements)
        _pool_min = max(1, int(os.getenv("DB_POOL_MIN", "2")))
        _pool_max = max(_pool_min + 2, int(os.getenv("DB_POOL_MAX", "30")))
        _DB_POOL = pg_pool.ThreadedConnectionPool(
            minconn=_pool_min,
            maxconn=_pool_max,
            dsn=conn_str,
            cursor_factory=RealDictCursor,
            keepalives=1,
            keepalives_idle=30,
            keepalives_interval=10,
            keepalives_count=5,
        )
        print(f"[DB POOL]: ThreadedConnectionPool initialized (min={_pool_min}, max={_pool_max}).", flush=True)
        return _DB_POOL

def _close_db_pool():
    global _DB_POOL
    with _DB_POOL_LOCK:
        if _DB_POOL is not None:
            try:
                _DB_POOL.closeall()
                print("[DB POOL]: Closed cleanly.", flush=True)
            except Exception as ex:
                print(f"[DB POOL CLOSE NOTICE]: {ex}", flush=True)
            _DB_POOL = None

class _PooledConnection:
    """Proxy returning psycopg2 connections safely to ThreadedConnectionPool on .close()."""
    def __init__(self, raw_conn, pool_ref):
        self._conn = raw_conn
        self._pool = pool_ref
        self._returned = False

    def __getattr__(self, name):
        return getattr(self._conn, name)

    def close(self):
        if self._returned:
            return
        self._returned = True
        raw = self._conn
        pool_ref = self._pool
        if pool_ref is None or pool_ref.closed:
            try:
                raw.close()
            except Exception:
                pass
            return
        is_dead = False
        try:
            if raw.closed:
                is_dead = True
            elif not raw.autocommit:
                # Reset any uncommitted transaction before returning to pool
                tx_status = raw.get_transaction_status()
                if tx_status != psycopg2.extensions.TRANSACTION_STATUS_IDLE:
                    raw.rollback()
        except Exception:
            is_dead = True
        try:
            if not is_dead:
                setattr(raw, "_zp_returned_at", time.monotonic())
            pool_ref.putconn(raw, close=is_dead)
        except Exception:
            try:
                raw.close()
            except Exception:
                pass

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        if exc_type is not None:
            try:
                self._conn.rollback()
            except Exception:
                pass
        self.close()
        return False

def get_db():
    if not DATABASE_URL:
        raise HTTPException(status_code=500, detail="DATABASE_URL environment variable is missing.")
    pool_ref = _DB_POOL
    if pool_ref is None or pool_ref.closed:
        try:
            pool_ref = _init_db_pool()
        except Exception as pool_err:
            print(f"[DB POOL FALLBACK]: {pool_err}", flush=True)
            return psycopg2.connect(_normalized_db_url(), cursor_factory=RealDictCursor)

    for _attempt in range(2):
        raw_conn = None
        try:
            raw_conn = pool_ref.getconn()
            if raw_conn.closed:
                pool_ref.putconn(raw_conn, close=True)
                continue
            # Only ping connections idle >=20s (saves 1 full remote Supabase RTT per warm request)
            _ret_at = float(getattr(raw_conn, "_zp_returned_at", 0.0) or 0.0)
            if _ret_at <= 0.0 or (time.monotonic() - _ret_at) >= 30.0:
                with raw_conn.cursor() as _ping:
                    _ping.execute("SELECT 1")
                if not raw_conn.autocommit:
                    raw_conn.rollback()
            return _PooledConnection(raw_conn, pool_ref)
        except Exception as conn_err:
            if raw_conn is not None:
                try:
                    pool_ref.putconn(raw_conn, close=True)
                except Exception:
                    pass
            if _attempt == 1:
                print(f"[DB POOL RECONNECT FALLBACK]: {conn_err}", flush=True)
                return psycopg2.connect(_normalized_db_url(), cursor_factory=RealDictCursor)
    return psycopg2.connect(_normalized_db_url(), cursor_factory=RealDictCursor)

@app.on_event("shutdown")
def shutdown_db_pool():
    try:
        stop_cart_recovery_worker()
    except Exception:
        pass
    _close_db_pool()

PLAN_CONFIG = {
    "free":  {"name": "Free Starter", "price": 0.00, "quota": 5 * 1024**3,   "single_mb": 2048,  "esign_daily": 7},
    "micro": {"name": "Zephyr Micro", "price": 1.80, "quota": 15 * 1024**3,  "single_mb": 5000,  "esign_daily": 15},
    "lite":  {"name": "Zephyr Lite",  "price": 2.50, "quota": 30 * 1024**3,  "single_mb": 10000, "esign_daily": 30},
    "plus":  {"name": "Zephyr Plus",  "price": 4.50, "quota": 80 * 1024**3,  "single_mb": 25000, "esign_daily": 50},
    "pro":   {"name": "Zephyr Pro",   "price": 7.00, "quota": 200 * 1024**3, "single_mb": 50000, "esign_daily": -1}
}

# --- Thread-Safe Short-TTL In-Memory Cache (Public Read-Heavy Data Only) ---
_TTL_CACHE_LOCK = threading.Lock()
_TTL_CACHE: Dict[str, tuple] = {}

def _ttl_cache_get(key: str):
    now = time.monotonic()
    with _TTL_CACHE_LOCK:
        entry = _TTL_CACHE.get(key)
        if not entry:
            return None
        expires_at, value = entry
        if expires_at <= now:
            _TTL_CACHE.pop(key, None)
            return None
        return value

def _ttl_cache_set(key: str, value: Any, ttl_seconds: float = 45.0):
    with _TTL_CACHE_LOCK:
        if len(_TTL_CACHE) > 2048:
            now = time.monotonic()
            stale = [k for k, (exp, _) in _TTL_CACHE.items() if exp <= now]
            for k in stale:
                _TTL_CACHE.pop(k, None)
        _TTL_CACHE[key] = (time.monotonic() + ttl_seconds, value)

def _ttl_cache_delete(key: str):
    with _TTL_CACHE_LOCK:
        _TTL_CACHE.pop(key, None)

def _invalidate_store_cache_by_handle(handle: Optional[str]):
    if not handle:
        return
    clean = str(handle).strip().lstrip("@").lower()
    if clean:
        _ttl_cache_delete(f"storefront:{clean}")
        invalidate_store_handle(clean)

def _invalidate_store_cache_by_user(user_id: Optional[str], extra_handle: Optional[str] = None):
    if extra_handle:
        _invalidate_store_cache_by_handle(extra_handle)
    if not user_id:
        return
    invalidate_user_dashboard([user_id])
    try:
        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute("SELECT handle FROM creator_stores WHERE user_id::text = %s::text LIMIT 1", (user_id,))
            row = cur.fetchone()
            if row and row.get("handle"):
                _invalidate_store_cache_by_handle(row["handle"])
        finally:
            conn.close()
    except Exception:
        pass

MAX_VAULT_BYTES = 3000 * 1024**3  # Strict 3000 GB (3 TB) Maximum Ceiling

DODO_PRODUCT_MAP = {
    "pdt_0NoSL8gp9fUEk5GKwdB1O": "micro",
    "pdt_0NoSLFQFIcnqD2weSbr0d": "lite",
    "pdt_0NoSKxDY49vabp3Ishvdl": "plus",
    "pdt_0NoSL3I1qb5yIZTPzv71H": "pro",
}

# ----------------- Timezone-Safe Subscription Helper -----------------
def is_sub_active(sub_end) -> bool:
    if not sub_end:
        return False
    if isinstance(sub_end, str):
        try:
            sub_end = datetime.fromisoformat(sub_end.replace("Z", "+00:00"))
        except Exception:
            return False
    if getattr(sub_end, "tzinfo", None) is not None:
        sub_end_naive = sub_end.astimezone(timezone.utc).replace(tzinfo=None)
    else:
        sub_end_naive = sub_end
    return sub_end_naive > datetime.utcnow()

def resolve_user_tier(user_dict: dict):
    sub_end = user_dict.get("subscription_end_at")
    price = float(user_dict.get("plan_price") or 0.0)
    current_tier = (user_dict.get("tier") or "free").lower()
    current_quota = user_dict.get("storage_quota_bytes")

    # 1. Strictly verify whether the subscription date is currently active
    active = is_sub_active(sub_end)

    if active:
        # Active paid subscription: allow full purchased/stacked vault capacity
        if current_tier in PLAN_CONFIG and current_tier != "free":
            resolved = current_tier
        elif price >= 4.9 or (current_quota and float(current_quota) >= 200 * (1024**3)):
            resolved = "pro"
        elif price >= 2.9 or (current_quota and float(current_quota) >= 80 * (1024**3)):
            resolved = "plus"
        elif price >= 2.0 or (current_quota and float(current_quota) >= 30 * (1024**3)):
            resolved = "lite"
        elif price >= 1.0 or (current_quota and float(current_quota) >= 15 * (1024**3)):
            resolved = "micro"
        else:
            resolved = current_tier if current_tier in PLAN_CONFIG else "micro"

        default_q = PLAN_CONFIG[resolved]["quota"]
        quota = min(MAX_VAULT_BYTES, max(current_quota or default_q, default_q))
        return resolved, quota, price

    # 2. Expired subscription OR Free user: strictly lock to Free Starter (5 GB)
    free_quota = PLAN_CONFIG["free"]["quota"]  # 5,368,709,120 bytes (5 GB)
    return "free", free_quota, 0.0


ENTITLEMENT_TIER_RANK = {
    "free": 0,
    "micro": 1,
    "lite": 2,
    "essential": 3,
    "plus": 4,
    "creator": 5,
    "pro": 6,
}

# Single Source of Truth: Centralized Feature Flags & Numeric Limits per Tier
ORDERED_CANONICAL_TIERS = ("free", "micro", "lite", "plus", "pro")

TIER_ENTITLEMENTS: Dict[str, dict] = {
    "free": {
        "label": "Free Starter",
        "features": {
            "free_storefront": True,
            "download_guard": False,
            "client_drop_qr": False,
            "paid_storefront": False,
            "custom_branding": False,
            "video_banner": False,
            "store_analytics": False,
            "ai_store_assistant": False,
            "coupons": False,
            "embeds": False,
            "taxes": False,
            "shipping_profiles": False,
            "pdf_stamping": False,
            "custom_checkout_questions": False,
            "post_checkout_redirect": False,
            "upsells": False,
            "cart_abandonment": False,
            "email_marketing": False,
            "commercial_esign": False,
            "affiliates": False,
            "custom_domain_pixels": False,
            "white_label": False,
            "developer_api": False,
        },
        "limits": {
            "storage_gb": 5,
            "max_single_file_mb": 2048,
            "esign_daily": 7,
            "max_published_products": 3,
        },
    },
    "micro": {
        "label": "Zephyr Micro",
        "features": {
            "free_storefront": True,
            "download_guard": True,
            "client_drop_qr": False,
            "paid_storefront": False,
            "custom_branding": False,
            "video_banner": False,
            "store_analytics": False,
            "ai_store_assistant": False,
            "coupons": False,
            "embeds": False,
            "taxes": False,
            "shipping_profiles": False,
            "pdf_stamping": False,
            "custom_checkout_questions": False,
            "post_checkout_redirect": False,
            "upsells": False,
            "cart_abandonment": False,
            "email_marketing": False,
            "commercial_esign": False,
            "affiliates": False,
            "custom_domain_pixels": False,
            "white_label": False,
            "developer_api": False,
        },
        "limits": {
            "storage_gb": 15,
            "max_single_file_mb": 5000,
            "esign_daily": 15,
            "max_published_products": 10,
        },
    },
    "lite": {
        "label": "Zephyr Lite",
        "features": {
            "free_storefront": True,
            "download_guard": True,
            "client_drop_qr": True,
            "paid_storefront": False,
            "custom_branding": False,
            "video_banner": False,
            "store_analytics": False,
            "ai_store_assistant": False,
            "coupons": False,
            "embeds": False,
            "taxes": False,
            "shipping_profiles": False,
            "pdf_stamping": False,
            "custom_checkout_questions": False,
            "post_checkout_redirect": False,
            "upsells": False,
            "cart_abandonment": False,
            "email_marketing": False,
            "commercial_esign": False,
            "affiliates": False,
            "custom_domain_pixels": False,
            "white_label": False,
            "developer_api": False,
        },
        "limits": {
            "storage_gb": 30,
            "max_single_file_mb": 10000,
            "esign_daily": 30,
            "max_published_products": 25,
        },
    },
    "plus": {
        "label": "Zephyr Plus",
        "features": {
            "free_storefront": True,
            "download_guard": True,
            "client_drop_qr": True,
            "paid_storefront": True,
            "custom_branding": True,
            "video_banner": True,
            "store_analytics": True,
            "ai_store_assistant": True,
            "coupons": True,
            "embeds": True,
            "taxes": True,
            "shipping_profiles": True,
            "pdf_stamping": True,
            "custom_checkout_questions": True,
            "post_checkout_redirect": True,
            "upsells": True,
            "cart_abandonment": True,
            "email_marketing": True,
            "commercial_esign": True,
            "affiliates": True,
            "custom_domain_pixels": True,
            "white_label": True,
            "developer_api": True,
        },
        "limits": {
            "storage_gb": 80,
            "max_single_file_mb": 25000,
            "esign_daily": 50,
            "max_published_products": -1,
        },
    },
    "pro": {
        "label": "Zephyr Pro",
        "features": {
            "free_storefront": True,
            "download_guard": True,
            "client_drop_qr": True,
            "paid_storefront": True,
            "custom_branding": True,
            "video_banner": True,
            "store_analytics": True,
            "ai_store_assistant": True,
            "coupons": True,
            "embeds": True,
            "taxes": True,
            "shipping_profiles": True,
            "pdf_stamping": True,
            "custom_checkout_questions": True,
            "post_checkout_redirect": True,
            "upsells": True,
            "cart_abandonment": True,
            "email_marketing": True,
            "commercial_esign": True,
            "affiliates": True,
            "custom_domain_pixels": True,
            "white_label": True,
            "developer_api": True,
        },
        "limits": {
            "storage_gb": 200,
            "max_single_file_mb": 50000,
            "esign_daily": -1,
            "max_published_products": -1,
        },
    },
}

_TIER_MATRIX_ALIAS = {
    "free": "free",
    "micro": "micro",
    "lite": "lite",
    "essential": "lite",
    "plus": "plus",
    "creator": "plus",
    "pro": "pro",
}


class PlanUpgradeRequiredError(Exception):
    """Structured HTTP 403 exception returning top-level PLAN_UPGRADE_REQUIRED JSON."""
    def __init__(self, feature_key: str, current_tier: str, required_tier: str, detail: Optional[str] = None):
        self.feature_key = str(feature_key or "")
        self.current_tier = str(current_tier or "free").lower()
        self.required_tier = str(required_tier or "pro").lower()
        req_label = self.required_tier.upper()
        self.detail = detail or f"This feature requires Zephyr {req_label} or higher."
        super().__init__(self.detail)


@app.exception_handler(PlanUpgradeRequiredError)
async def _plan_upgrade_required_handler(request: Request, exc: PlanUpgradeRequiredError):
    return JSONResponse(
        status_code=403,
        content={
            "detail": exc.detail,
            "code": "PLAN_UPGRADE_REQUIRED",
            "feature": exc.feature_key,
            "current_tier": exc.current_tier,
            "required_tier": exc.required_tier,
        },
    )


def get_required_tier_for_feature(feature_key: str) -> str:
    for tk in ORDERED_CANONICAL_TIERS:
        if TIER_ENTITLEMENTS[tk]["features"].get(feature_key, False):
            return tk
    return "pro"


def get_required_tier_for_limit(limit_key: str, needed_value: float) -> str:
    for tk in ORDERED_CANONICAL_TIERS:
        cap = TIER_ENTITLEMENTS[tk]["limits"].get(limit_key, -1)
        if cap == -1 or needed_value <= cap:
            return tk
    return "pro"



# Canonical Plan Registry (Single Source of Truth for UI Badges, Labels, Icons & Features)
PLAN_CATALOG: Dict[str, dict] = {
    "free": {
        "tier": "free",
        "display_name": "FREE",
        "pill_label": "FREE Plan",
        "badge_label": "FREE",
        "badge_icon": "",
        "logo_glyph": "Z",
        "badge_class": "zp-plan-free",
        "cta_label": "Upgrade Plan",
        "storage_limit_gb": 5,
        "is_paid_plan": False,
    },
    "micro": {
        "tier": "micro",
        "display_name": "MICRO",
        "pill_label": "MICRO Plan",
        "badge_label": "MICRO",
        "badge_icon": "🔹",
        "logo_glyph": "🔹",
        "badge_class": "zp-plan-micro",
        "cta_label": "Upgrade Plan",
        "storage_limit_gb": 15,
        "is_paid_plan": False,
    },
    "lite": {
        "tier": "lite",
        "display_name": "LITE",
        "pill_label": "LITE Plan",
        "badge_label": "LITE",
        "badge_icon": "✨",
        "logo_glyph": "✨",
        "badge_class": "zp-plan-lite",
        "cta_label": "Upgrade Plan",
        "storage_limit_gb": 30,
        "is_paid_plan": False,
    },
    "plus": {
        "tier": "plus",
        "display_name": "PLUS",
        "pill_label": "PLUS Plan",
        "badge_label": "⚡ PLUS",
        "badge_icon": "⚡",
        "logo_glyph": "⚡",
        "badge_class": "zp-plan-plus",
        "cta_label": "Upgrade Plan",
        "storage_limit_gb": 80,
        "is_paid_plan": True,
    },
    "pro": {
        "tier": "pro",
        "display_name": "PRO",
        "pill_label": "PRO Plan",
        "badge_label": "★ PRO",
        "badge_icon": "★",
        "logo_glyph": "★",
        "badge_class": "zp-plan-pro",
        "cta_label": "Manage Plan",
        "storage_limit_gb": 200,
        "is_paid_plan": True,
    },
}


def serialize_entitlements_payload(ent: dict) -> dict:
    """Returns canonical normalized plan + entitlements object shared across SSR and every API response."""
    raw_t = str((ent or {}).get("tier") or "free").strip().lower()
    canon_key = _TIER_MATRIX_ALIAS.get(raw_t, "free")
    meta = PLAN_CATALOG[canon_key]
    eff_gb = int((ent or {}).get("effective_gb") or meta["storage_limit_gb"])
    quota_bytes = int((ent or {}).get("quota_bytes") or (eff_gb * (1024 ** 3)))
    raw_feats = dict((ent or {}).get("features") or TIER_ENTITLEMENTS[canon_key]["features"])
    # Include paid_products alias alongside paid_storefront without removing any existing key
    if "paid_products" not in raw_feats:
        raw_feats["paid_products"] = bool(raw_feats.get("paid_storefront", False))
    limits = dict((ent or {}).get("limits") or TIER_ENTITLEMENTS[canon_key]["limits"])
    limits["storage_gb"] = eff_gb
    limits["storage_bytes"] = quota_bytes
    return {
        "tier": meta["tier"],
        "display_name": meta["display_name"],
        "pill_label": meta["pill_label"],
        "badge_label": meta["badge_label"],
        "badge_icon": meta["badge_icon"],
        "logo_glyph": meta["logo_glyph"],
        "badge_class": meta["badge_class"],
        "cta_label": meta["cta_label"],
        "storage_limit_gb": eff_gb,
        "effective_gb": eff_gb,
        "quota_bytes": quota_bytes,
        "active_subs_gb": int((ent or {}).get("active_subs_gb") or 0),
        "plan_price": float((ent or {}).get("plan_price") or 0.0),
        "is_paid_plan": bool(meta["is_paid_plan"]),
        "features": raw_feats,
        "limits": limits,
    }


def _attach_entitlement_matrix(base: dict) -> dict:
    raw_t = str(base.get("tier") or "free").strip().lower()
    matrix_key = _TIER_MATRIX_ALIAS.get(raw_t, "free")
    tpl = TIER_ENTITLEMENTS[matrix_key]
    eff_gb = int(base.get("effective_gb") or tpl["limits"]["storage_gb"])
    limits = dict(tpl["limits"])
    limits["storage_gb"] = eff_gb
    limits["storage_bytes"] = eff_gb * (1024 ** 3)
    feats = dict(tpl["features"])
    feats.setdefault("paid_products", bool(feats.get("paid_storefront", False)))
    meta = PLAN_CATALOG[matrix_key]
    out = dict(base)
    out["tier"] = matrix_key
    out["display_name"] = meta["display_name"]
    out["pill_label"] = meta["pill_label"]
    out["badge_label"] = meta["badge_label"]
    out["badge_icon"] = meta["badge_icon"]
    out["logo_glyph"] = meta["logo_glyph"]
    out["badge_class"] = meta["badge_class"]
    out["cta_label"] = meta["cta_label"]
    out["storage_limit_gb"] = eff_gb
    out["effective_gb"] = eff_gb
    out["quota_bytes"] = eff_gb * (1024 ** 3)
    out["is_paid_plan"] = bool(meta["is_paid_plan"])
    out["features"] = feats
    out["limits"] = limits
    return out


def _normalize_tier_key(raw_tier: Any, quota_bytes: float = 0.0, price: float = 0.0) -> str:
    """Normalizes any tier label ('Zephyr Pro', 'PRO', 'pro', etc.) with quota/price fallback."""
    s = str(raw_tier or "").strip().lower()
    if s in ENTITLEMENT_TIER_RANK and s != "free":
        return s
    for key in ("pro", "creator", "plus", "essential", "lite", "micro"):
        if key in s:
            return key
    gb = float(quota_bytes or 0.0) / (1024 ** 3)
    p = float(price or 0.0)
    if p >= 7.0 or gb >= 200.0:
        return "pro"
    if p >= 4.5 or gb >= 80.0:
        return "plus"
    if p >= 2.5 or gb >= 30.0:
        return "lite"
    if p >= 1.0 or gb >= 15.0:
        return "micro"
    return "free"


def compute_user_entitlements(user_row: Optional[dict], sub_rows: Optional[List[dict]] = None) -> dict:
    """
    Single Source of Truth for Zephyr storage quota, effective tier, features, and limits:
      a. Only active, non-expired subscriptions count.
      b. active_subs_gb = sum(active subscription GB values).
      c. If active_subs_gb > 0: effective_gb = min(active_subs_gb, 3000).
      d. If active_subs_gb == 0: fall back to explicit non-expired manual/legacy account quota if > 5 GB; else 5 GB.
      e. effective_tier = highest-ranked active subscription tier (PRO > CREATOR > PLUS > ESSENTIAL > LITE > MICRO > FREE);
         stacking multiple MICRO plans adds GB ONLY — feature tier remains MICRO.
      f. Never double-count base_gb + active_subs_gb.
    """
    u = dict(user_row or {})
    subs = [dict(r) for r in (sub_rows or []) if r is not None]

    active_subs_gb = 0
    best_sub_tier = "free"
    best_sub_rank = 0
    best_sub_price = 0.0

    for s in subs:
        if s.get("is_active") is False:
            continue
        if str(s.get("status") or "").strip().lower() == "expired":
            continue
        if not is_sub_active(s.get("subscription_end_at")):
            continue
        raw_qb = float(s.get("quota_bytes") or 0)
        if s.get("gb") is not None:
            gb_val = max(0, int(round(float(s.get("gb") or 0))))
        else:
            gb_val = max(0, int(round(raw_qb / (1024**3))))
        active_subs_gb += gb_val
        s_price = float(s.get("price") or 0.0)
        st = _normalize_tier_key(s.get("tier"), quota_bytes=(gb_val * 1024**3) if raw_qb <= 0 else raw_qb, price=s_price)
        rk = ENTITLEMENT_TIER_RANK.get(st, 0)
        if rk > best_sub_rank:
            best_sub_rank = rk
            best_sub_tier = st
        best_sub_price = max(best_sub_price, s_price)

    if active_subs_gb > 0:
        effective_gb = min(3000, active_subs_gb)
        effective_tier = best_sub_tier
        if effective_tier == "free":
            effective_tier = _normalize_tier_key("", quota_bytes=effective_gb * (1024**3), price=best_sub_price)
        return _attach_entitlement_matrix({
            "tier": effective_tier,
            "effective_gb": int(effective_gb),
            "quota_bytes": int(effective_gb) * (1024 ** 3),
            "active_subs_gb": int(active_subs_gb),
            "plan_price": float(best_sub_price),
        })

    # No active subscriptions: only fall back to manual/legacy users row when NO subscription rows exist at all
    if not subs and is_sub_active(u.get("subscription_end_at")):
        manual_tier, manual_quota_bytes, manual_price = resolve_user_tier(u)
        manual_gb = max(5, int(round(float(manual_quota_bytes or PLAN_CONFIG["free"]["quota"]) / (1024**3))))
        effective_gb = min(3000, manual_gb)
        return _attach_entitlement_matrix({
            "tier": manual_tier,
            "effective_gb": int(effective_gb),
            "quota_bytes": int(effective_gb) * (1024 ** 3),
            "active_subs_gb": 0,
            "plan_price": float(manual_price),
        })

    # Free / all subscriptions expired -> strictly 5 GB FREE
    return _attach_entitlement_matrix({
        "tier": "free",
        "effective_gb": 5,
        "quota_bytes": 5 * (1024 ** 3),
        "active_subs_gb": 0,
        "plan_price": 0.0,
    })


def resolve_user_plan_entitlements(user_ident: Any, *, sync_user_record: bool = False) -> dict:
    """
    Authoritative Single Source of Truth for ANY user's active plan, storage quota,
    badge/logo metadata, and feature permissions.
    Never allows a stale users.tier='free' to override active non-expired user_subscriptions.
    """
    if isinstance(user_ident, dict):
        if "features" in user_ident and "limits" in user_ident and "badge_label" in user_ident and "tier" in user_ident:
            return serialize_entitlements_payload(user_ident)
        uid_str = str(user_ident.get("user_id") or user_ident.get("email") or "").strip()
    else:
        uid_str = str(user_ident or "").strip()
    if not uid_str:
        return serialize_entitlements_payload(compute_user_entitlements(None, []))

    conn = get_db()
    try:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT user_id, email, tier, storage_quota_bytes, plan_price, subscription_end_at "
            "FROM users WHERE user_id::text = %s::text OR LOWER(COALESCE(email, '')) = LOWER(%s) LIMIT 1",
            (uid_str, uid_str),
        )
        u_row = cursor.fetchone()
        if not u_row:
            return serialize_entitlements_payload(compute_user_entitlements(None, []))
        u_dict = dict(u_row)
        ident_keys = _resolve_user_ident_keys(cursor, str(u_dict.get("user_id") or uid_str))
        cursor.execute(
            "SELECT tier, quota_bytes, price, subscription_end_at, status FROM user_subscriptions WHERE LOWER(user_id::text) = ANY(%s)",
            (ident_keys,),
        )
        sub_rows = [dict(r) for r in (cursor.fetchall() or [])]
        ent = serialize_entitlements_payload(compute_user_entitlements(u_dict, sub_rows))

        # Keep users row synced when an active paid subscription is detected (prevents split-brain)
        if sync_user_record:
            active_ends = [s.get("subscription_end_at") for s in sub_rows if is_sub_active(s.get("subscription_end_at"))]
            max_end = None
            if active_ends:
                try:
                    max_end = max(active_ends, key=lambda d: d.astimezone(timezone.utc).replace(tzinfo=None) if getattr(d, "tzinfo", None) else d)
                except Exception:
                    max_end = active_ends[0]
            stale_tier = str(u_dict.get("tier") or "free").strip().lower() != ent["tier"]
            stale_quota = int(u_dict.get("storage_quota_bytes") or 0) != int(ent["quota_bytes"])
            stale_end = (max_end is not None) and (not is_sub_active(u_dict.get("subscription_end_at")))
            if stale_tier or stale_quota or stale_end:
                try:
                    if max_end is not None:
                        cursor.execute(
                            "UPDATE users SET tier = %s, storage_quota_bytes = %s, subscription_end_at = %s, grace_period_end_at = NULL WHERE user_id::text = %s::text",
                            (ent["tier"], ent["quota_bytes"], max_end, str(u_dict.get("user_id") or uid_str)),
                        )
                    else:
                        cursor.execute(
                            "UPDATE users SET tier = %s, storage_quota_bytes = %s, grace_period_end_at = NULL WHERE user_id::text = %s::text",
                            (ent["tier"], ent["quota_bytes"], str(u_dict.get("user_id") or uid_str)),
                        )
                    conn.commit()
                except Exception as sync_err:
                    conn.rollback()
                    print(f"[PLAN SYNC NOTICE]: {sync_err}", flush=True)
        return ent
    finally:
        conn.close()


def get_user_entitlements_by_id(user_ident: Any) -> dict:
    """Backward-compatible alias delegating to the single canonical resolve_user_plan_entitlements helper."""
    return resolve_user_plan_entitlements(user_ident, sync_user_record=False)


def _resolve_page_request_entitlements(request: Request, fallback_email: str = "") -> dict:
    """Best-effort SSR entitlement resolver for HTML page renders (strictly from verified session)."""
    ident = str(fallback_email or "").strip()
    if not ident:
        sess = _resolve_server_session_identity(request)
        if sess:
            ident = str(sess.get("user_id") or sess.get("email") or "").strip()
    if not ident:
        return serialize_entitlements_payload(compute_user_entitlements(None, []))
    try:
        return resolve_user_plan_entitlements(ident, sync_user_record=True)
    except Exception as err:
        print(f"[SSR PLAN ENTITLEMENT NOTICE]: {err}", flush=True)
        return serialize_entitlements_payload(compute_user_entitlements(None, []))


def require_feature(user_ident: Any, feature_key: str, feature_label: Optional[str] = None) -> dict:
    """Strict reusable server-side feature guard. Raises structured 403 PLAN_UPGRADE_REQUIRED."""
    ent = get_user_entitlements_by_id(user_ident)
    if not ent.get("features", {}).get(feature_key, False):
        req_tier = get_required_tier_for_feature(feature_key)
        label = feature_label or feature_key.replace("_", " ").title()
        raise PlanUpgradeRequiredError(
            feature_key=feature_key,
            current_tier=ent.get("tier", "free"),
            required_tier=req_tier,
            detail=f"{label} requires Zephyr {req_tier.upper()} or higher.",
        )
    return ent


def require_limit(user_ident: Any, limit_key: str, current_usage: float, feature_label: Optional[str] = None) -> dict:
    """Strict reusable server-side numeric limit guard. Raises structured 403 PLAN_UPGRADE_REQUIRED."""
    ent = get_user_entitlements_by_id(user_ident)
    cap = ent.get("limits", {}).get(limit_key, -1)
    if cap != -1 and float(current_usage) > float(cap):
        if limit_key == "storage_bytes":
            req_tier = get_required_tier_for_limit("storage_gb", float(current_usage) / (1024 ** 3))
            detail = f"Storage quota exceeded ({round(float(current_usage)/(1024**3), 2)} GB needed; {ent.get('effective_gb', 5)} GB available). Upgrade your plan or stack more storage."
        else:
            req_tier = get_required_tier_for_limit(limit_key, float(current_usage))
            label = feature_label or limit_key.replace("_", " ").title()
            detail = f"{label} limit reached ({int(cap)} max on Zephyr {ent.get('tier', 'free').upper()}). Upgrade to Zephyr {req_tier.upper()} or higher."
        raise PlanUpgradeRequiredError(
            feature_key=limit_key,
            current_tier=ent.get("tier", "free"),
            required_tier=req_tier,
            detail=detail,
        )
    return ent

# ----------------- Brevo Permanent Password Engine -----------------
def generate_permanent_password() -> str:
    nums = random.randint(1000, 9999)
    chars = secrets.token_hex(2).upper()
    return f"ZP-{nums}{chars}"

def send_buyer_password_email(buyer_email: str, filename: str, password: str, share_id: str) -> bool:
    brevo_api_key = os.getenv("BREVO_API_KEY", "").strip()
    system_sender = os.getenv("SENDER_EMAIL", "priyamrana069@gmail.com").strip()

    if not brevo_api_key:
        print("[BREVO EMAIL ERROR]: BREVO_API_KEY missing from environment.", flush=True)
        return False
    if not buyer_email or "@" not in buyer_email:
        print(f"[BREVO EMAIL ERROR]: Invalid target buyer email: '{buyer_email}'", flush=True)
        return False

    access_url = f"https://zephyr-drive.onrender.com/share/{share_id}"
    html_content = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
    </head>
    <body style="margin: 0; padding: 0; background-color: #0b0f19; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;">
        <div style="max-width: 560px; margin: 30px auto; background: #111827; border: 1px solid #1f2937; border-radius: 20px; overflow: hidden; box-shadow: 0 25px 50px -12px rgba(0, 0, 0, 0.5);">
            <div style="background: linear-gradient(135deg, #4f46e5 0%, #06b6d4 100%); padding: 30px; text-align: center;">
                <h1 style="color: #ffffff; margin: 0; font-size: 24px; font-weight: 800; letter-spacing: -0.5px;">Payment Confirmed</h1>
                <p style="color: #e0e7ff; margin: 8px 0 0 0; font-size: 14px;">Your access license for {filename} is ready.</p>
            </div>
            <div style="padding: 35px 30px; color: #f3f4f6;">
                <p style="font-size: 15px; line-height: 1.6; margin-top: 0; color: #d1d5db;">
                    Hello,<br><br>
                    Your purchase has been verified. To unlock and view your confidential transfer deliverables, enter your email and permanent password:
                </p>
                <div style="background: #1f2937; border: 1px solid #374151; border-radius: 14px; padding: 22px; margin: 25px 0; text-align: center;">
                    <span style="font-size: 11px; text-transform: uppercase; font-weight: 700; color: #9ca3af; letter-spacing: 1.5px; display: block; margin-bottom: 8px;">Your Permanent Access Password</span>
                    <span style="font-size: 30px; font-weight: 800; font-family: 'Courier New', Courier, monospace; letter-spacing: 5px; color: #38bdf8; background: #0f172a; padding: 10px 24px; border-radius: 10px; display: inline-block; border: 1px solid #1e293b;">
                        {password}
                    </span>
                </div>
                <div style="background: #0f172a; border-left: 4px solid #6366f1; padding: 14px 18px; border-radius: 0 10px 10px 0; margin-bottom: 28px;">
                    <p style="margin: 0; font-size: 13px; color: #9ca3af; line-height: 1.5;">
                        <strong style="color: #f3f4f6;">Never pay again:</strong> This password is permanently tied to <code style="color: #a5b4fc; background: #1e1b4b; padding: 2px 6px; border-radius: 4px;">{buyer_email}</code>.
                    </p>
                </div>
                <div style="text-align: center; margin-bottom: 10px;">
                    <a href="{access_url}" style="background: linear-gradient(135deg, #4f46e5 0%, #6366f1 100%); color: #ffffff; padding: 14px 34px; font-weight: 700; text-decoration: none; border-radius: 12px; display: inline-block; font-size: 14px; box-shadow: 0 10px 15px -3px rgba(79, 70, 229, 0.3);">
                        View Protected Deliverables
                    </a>
                </div>
            </div>
            <div style="background: #0d121f; border-top: 1px solid #1f2937; padding: 18px 30px; text-align: center;">
                <p style="margin: 0; font-size: 12px; color: #6b7280;">
                    Zephyr Zero-Knowledge Escrow &bull; Link: <a href="{access_url}" style="color: #818cf8; text-decoration: none;">{access_url}</a>
                </p>
            </div>
        </div>
    </body>
    </html>
    """
    unique_id = secrets.token_hex(3).upper()

    payload = {
        "sender": {"name": "Zephyr Escrow", "email": system_sender},
        "to": [{"email": buyer_email}],
        "replyTo": {"email": system_sender},
        "subject": f"Your Permanent Password to Access: {filename} [{unique_id}]",
        "htmlContent": html_content
    }

    req_data = json.dumps(payload).encode("utf-8")
    http_req = urllib.request.Request(
        "https://api.brevo.com/v3/smtp/email",
        data=req_data,
        headers={
            "api-key": brevo_api_key,
            "Content-Type": "application/json",
            "Accept": "application/json"
        },
        method="POST"
    )

    try:
        with urllib.request.urlopen(http_req, timeout=15) as resp:
            print(f"[BREVO EMAIL SUCCESS] Sent permanent password to {buyer_email} (Status {resp.status})", flush=True)
            return True
    except urllib.error.HTTPError as he:
        err_msg = he.read().decode("utf-8", errors="ignore")
        print(f"[BREVO EMAIL HTTP ERROR {he.code}]: {err_msg}", flush=True)
        return False
    except Exception as e:
        print(f"[BREVO EMAIL ERROR]: {str(e)}", flush=True)
        return False

# ----------------- Subscription Schema Migration & Self-Healing Guard -----------------
_SUB_SCHEMA_LOCK = threading.Lock()
_SUB_SCHEMA_VERIFIED = False

_USER_SUB_SCHEMA_DDLS = [
    """
    CREATE TABLE IF NOT EXISTS user_subscriptions (
        id SERIAL PRIMARY KEY,
        user_id VARCHAR(120) NOT NULL,
        tier VARCHAR(30) NOT NULL,
        quota_bytes BIGINT NOT NULL,
        price NUMERIC(5,2) NOT NULL,
        auto_renew BOOLEAN NOT NULL DEFAULT TRUE,
        subscription_end_at TIMESTAMP,
        dodo_subscription_id VARCHAR(120),
        status TEXT NOT NULL DEFAULT 'active',
        cancel_at_period_end BOOLEAN NOT NULL DEFAULT FALSE,
        gateway_status TEXT DEFAULT '',
        last_synced_at TIMESTAMP,
        renewal_notified_at TIMESTAMP,
        expired_notified_at TIMESTAMP,
        last_renewed_cycle_key VARCHAR(160),
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    """,
    "ALTER TABLE user_subscriptions ADD COLUMN IF NOT EXISTS dodo_subscription_id VARCHAR(120);",
    "ALTER TABLE user_subscriptions ADD COLUMN IF NOT EXISTS auto_renew BOOLEAN NOT NULL DEFAULT TRUE;",
    "ALTER TABLE user_subscriptions ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'active';",
    "ALTER TABLE user_subscriptions ADD COLUMN IF NOT EXISTS cancel_at_period_end BOOLEAN NOT NULL DEFAULT FALSE;",
    "ALTER TABLE user_subscriptions ADD COLUMN IF NOT EXISTS gateway_status TEXT DEFAULT '';",
    "ALTER TABLE user_subscriptions ADD COLUMN IF NOT EXISTS last_synced_at TIMESTAMP;",
    "ALTER TABLE user_subscriptions ADD COLUMN IF NOT EXISTS renewal_notified_at TIMESTAMP;",
    "ALTER TABLE user_subscriptions ADD COLUMN IF NOT EXISTS expired_notified_at TIMESTAMP;",
    "ALTER TABLE user_subscriptions ADD COLUMN IF NOT EXISTS last_renewed_cycle_key VARCHAR(160);",
    """
    CREATE TABLE IF NOT EXISTS subscription_renewal_logs (
        id SERIAL PRIMARY KEY,
        subscription_id INT,
        user_id VARCHAR(120) NOT NULL,
        dodo_subscription_id VARCHAR(120),
        cycle_key VARCHAR(160) NOT NULL UNIQUE,
        amount NUMERIC(10, 2) NOT NULL DEFAULT 0.00,
        currency VARCHAR(12) DEFAULT 'USD',
        period_end_at TIMESTAMP,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_user_subs_dodo_sub_id ON user_subscriptions (dodo_subscription_id);",
    "CREATE INDEX IF NOT EXISTS idx_user_subs_user ON user_subscriptions (user_id);",
]

_USER_SUB_BACKFILL_DDLS = [
    """
    UPDATE user_subscriptions
    SET status = 'expired'
    WHERE subscription_end_at IS NOT NULL
      AND subscription_end_at <= NOW()
      AND COALESCE(auto_renew, TRUE) = FALSE
      AND COALESCE(status, 'active') <> 'expired';
    """,
    """
    UPDATE user_subscriptions
    SET status = 'active'
    WHERE status IS NULL OR status = '';
    """,
]


def ensure_user_subscriptions_schema(existing_conn=None, *, force: bool = False) -> bool:
    """
    Thread-safe, idempotent PostgreSQL migration for user_subscriptions + subscription_renewal_logs.
    Explicitly commits every DDL + backfill statement and logs full tracebacks on failure.
    """
    global _SUB_SCHEMA_VERIFIED
    if _SUB_SCHEMA_VERIFIED and not force:
        return True
    with _SUB_SCHEMA_LOCK:
        if _SUB_SCHEMA_VERIFIED and not force:
            return True
        owns_conn = existing_conn is None
        conn = existing_conn
        try:
            if conn is None:
                conn = get_db()
            cur = conn.cursor()
            for ddl in _USER_SUB_SCHEMA_DDLS:
                cur.execute(ddl)
                if not getattr(conn, "autocommit", False):
                    conn.commit()
            for bf_sql in _USER_SUB_BACKFILL_DDLS:
                cur.execute(bf_sql)
                if not getattr(conn, "autocommit", False):
                    conn.commit()
            try:
                cur.close()
            except Exception:
                pass
            _SUB_SCHEMA_VERIFIED = True
            print("[DB MIGRATION OK]: user_subscriptions lifecycle schema + backfill verified.", flush=True)
            return True
        except Exception as mig_err:
            if conn is not None and not getattr(conn, "autocommit", False):
                try:
                    conn.rollback()
                except Exception:
                    pass
            print(f"[DB MIGRATION ERROR] user_subscriptions schema failed: {mig_err}\n{traceback.format_exc()}", flush=True)
            return False
        finally:
            if owns_conn and conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass


def _is_undefined_column_error(exc: Exception) -> bool:
    pgcode = getattr(exc, "pgcode", None)
    if pgcode == "42703":
        return True
    msg = str(exc or "").lower()
    return ("does not exist" in msg and "column" in msg) or ("undefinedcolumn" in type(exc).__name__.lower())


def _query_user_subscriptions_safe(conn, cursor, sql: str, params: tuple = ()):
    """Executes a SELECT against user_subscriptions with one-shot self-healing migration retry on UndefinedColumn."""
    try:
        cursor.execute(sql, params)
        return cursor.fetchall() or []
    except Exception as exc:
        if not _is_undefined_column_error(exc):
            raise
        print(f"[AUTO-HEAL DB] UndefinedColumn on user_subscriptions ({exc}); running idempotent migration & retrying once.", flush=True)
        try:
            conn.rollback()
        except Exception:
            pass
        ensure_user_subscriptions_schema(force=True)
        cursor.execute(sql, params)
        return cursor.fetchall() or []


# ----------------- DB Initialization & Migrations -----------------
@app.on_event("startup")
def init_db_schema():
    if not DATABASE_URL:
        return
    try:
        conn = get_db()
        conn.autocommit = True
        cursor = conn.cursor()
        
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                user_id VARCHAR(120) PRIMARY KEY,
                email VARCHAR(255) UNIQUE,
                tier VARCHAR(30) DEFAULT 'free',
                storage_used_bytes BIGINT DEFAULT 0,
                storage_quota_bytes BIGINT DEFAULT 5368709120,
                plan_price NUMERIC(5,2) DEFAULT 0.00,
                subscription_end_at TIMESTAMP,
                grace_period_end_at TIMESTAMP,
                brand_title VARCHAR(120),
                brand_slug VARCHAR(60) UNIQUE,
                brand_logo_url TEXT,
                brand_bg_url TEXT,
                brand_accent_color VARCHAR(10) DEFAULT '#6366f1',
                stripe_account_id VARCHAR(255),
                payout_country VARCHAR(10) DEFAULT 'US',
                payout_method VARCHAR(30) DEFAULT 'stripe',
                bank_name VARCHAR(120),
                bank_account_number VARCHAR(60),
                bank_ifsc VARCHAR(30),
                bank_account_holder VARCHAR(120),
                upi_id VARCHAR(100),
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS user_subscriptions (
                id SERIAL PRIMARY KEY,
                user_id VARCHAR(120) NOT NULL,
                tier VARCHAR(30) NOT NULL,
                quota_bytes BIGINT NOT NULL,
                price NUMERIC(5,2) NOT NULL,
                auto_renew BOOLEAN DEFAULT TRUE,
                subscription_end_at TIMESTAMP,
                dodo_subscription_id VARCHAR(120),
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
        """)

        migrations = [
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS subscription_end_at TIMESTAMP;",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS grace_period_end_at TIMESTAMP;",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS plan_price NUMERIC(5,2) DEFAULT 0.00;",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS brand_title VARCHAR(120);",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS brand_slug VARCHAR(60);",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS brand_logo_url TEXT;",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS brand_bg_url TEXT;",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS brand_accent_color VARCHAR(10) DEFAULT '#6366f1';",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS stripe_account_id VARCHAR(255);",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS payout_country VARCHAR(10) DEFAULT 'US';",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS payout_method VARCHAR(30) DEFAULT 'stripe';",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS bank_name VARCHAR(120);",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS bank_account_number VARCHAR(60);",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS bank_ifsc VARCHAR(30);",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS bank_account_holder VARCHAR(120);",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS upi_id VARCHAR(100);",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP;",
            "ALTER TABLE shares ADD COLUMN IF NOT EXISTS message TEXT;",
            "ALTER TABLE user_subscriptions ADD COLUMN IF NOT EXISTS dodo_subscription_id VARCHAR(120);",
            "CREATE INDEX IF NOT EXISTS idx_user_subs_dodo_sub_id ON user_subscriptions (dodo_subscription_id);",
            "CREATE INDEX IF NOT EXISTS idx_user_subs_user ON user_subscriptions (user_id);",
            "CREATE INDEX IF NOT EXISTS idx_users_email_lower ON users (LOWER(email));",
            "CREATE INDEX IF NOT EXISTS idx_drive_files_user_id ON drive_files (user_id);",
            "CREATE INDEX IF NOT EXISTS idx_drive_files_is_listed ON drive_files (is_listed);",
        ]

        for m in migrations:
            try:
                cursor.execute(m)
                conn.commit()
            except Exception as ex:
                try:
                    conn.rollback()
                except Exception:
                    pass
                print(f"[MIGRATION WARNING]: {m} -> {ex}\n{traceback.format_exc()}", flush=True)

        # Ensure all auto-renew / lifecycle columns + backfill exist on user_subscriptions with explicit commit
        ensure_user_subscriptions_schema(conn, force=True)
        ensure_admin_control_schema(get_db, force=True)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS signature_requests (
                doc_id VARCHAR(32) PRIMARY KEY,
                title VARCHAR(255) NOT NULL,
                recipient_name VARCHAR(255) NOT NULL,
                recipient_email VARCHAR(255) NOT NULL,
                status VARCHAR(32) DEFAULT 'pending',
                signature_x INT DEFAULT 150,
                signature_y INT DEFAULT 250,
                creator_email VARCHAR(255),
                user_id VARCHAR(64),
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                completed_at TIMESTAMP
            );
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS drive_files (
                id VARCHAR(64) PRIMARY KEY,
                user_id VARCHAR(120) NOT NULL,
                filename TEXT NOT NULL,
                file_type VARCHAR(100),
                size_bytes BIGINT NOT NULL,
                s3_key TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS shares (
                id VARCHAR(64) PRIMARY KEY,
                user_id VARCHAR(120),
                filename TEXT NOT NULL,
                filesize_mb NUMERIC(10, 2) NOT NULL,
                s3_key TEXT NOT NULL,
                password_hash TEXT,
                expiry_hours INT DEFAULT 24,
                expires_at TIMESTAMP NOT NULL,
                max_downloads INT DEFAULT 0,
                downloads INT DEFAULT 0,
                is_paywalled BOOLEAN DEFAULT FALSE,
                unlock_price NUMERIC(10, 2) DEFAULT 0.00,
                paywall_creator_id VARCHAR(120),
                message TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS share_files (
                id SERIAL PRIMARY KEY,
                share_id VARCHAR(64) REFERENCES shares(id) ON DELETE CASCADE,
                filename TEXT NOT NULL,
                filesize_mb NUMERIC(10, 2) NOT NULL,
                s3_key TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS paywall_purchases (
                id SERIAL PRIMARY KEY,
                share_id VARCHAR(64) REFERENCES shares(id) ON DELETE CASCADE,
                buyer_email VARCHAR(255) NOT NULL,
                access_token VARCHAR(64) UNIQUE NOT NULL,
                amount_paid NUMERIC(10, 2) NOT NULL,
                payment_status VARCHAR(30) DEFAULT 'unpaid',
                buyer_password VARCHAR(64),
                buyer_password_hash TEXT,
                permanent_password VARCHAR(64),
                stripe_session_id VARCHAR(255),
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                unlocked_at TIMESTAMP
            );
        """)

        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_paywall_lookup 
            ON paywall_purchases (share_id, buyer_email, payment_status);
        """)

        # Idempotent Postgres 64-bit BIGINT upgrade (prevents 2.1 GB INTEGER overflow; never drops data)
        if "postgres" in DATABASE_URL.lower() or DATABASE_URL.lower().startswith("postgresql"):
            bigint_targets = [
                ("drive_files", "size_bytes"),
                ("users", "storage_used_bytes"),
                ("users", "storage_quota_bytes"),
                ("user_subscriptions", "quota_bytes"),
            ]
            for tbl_name, col_name in bigint_targets:
                try:
                    cursor.execute(
                        """
                        SELECT data_type FROM information_schema.columns
                        WHERE table_schema = 'public' AND table_name = %s AND column_name = %s
                        """,
                        (tbl_name, col_name),
                    )
                    col_row = cursor.fetchone()
                    dt = (col_row.get("data_type") if isinstance(col_row, dict) else (col_row[0] if col_row else "")) or ""
                    if dt.lower() in ("integer", "smallint"):
                        cursor.execute(
                            f"ALTER TABLE {tbl_name} ALTER COLUMN {col_name} TYPE BIGINT USING {col_name}::bigint"
                        )
                        print(f"[DB MIGRATION]: Upgraded {tbl_name}.{col_name} from {dt} -> BIGINT.", flush=True)
                except Exception as mig_err:
                    print(f"[DB MIGRATION NOTICE] {tbl_name}.{col_name}: {mig_err}", flush=True)

        cursor.close()
        conn.close()
        print("[DB STARTUP]: Multi-file escrow database schema verified.", flush=True)
    except Exception as e:
        print(f"[DB STARTUP ERROR]: {e}\n{traceback.format_exc()}", flush=True)

# ----------------- Cloudflare R2 Client -----------------
R2_ENDPOINT_URL = os.getenv("R2_ENDPOINT_URL", "").strip()
R2_ACCOUNT_ID = os.getenv("R2_ACCOUNT_ID", "").strip()
R2_ACCESS_KEY_ID = os.getenv("R2_ACCESS_KEY_ID", "").strip()
R2_SECRET_ACCESS_KEY = os.getenv("R2_SECRET_ACCESS_KEY", "").strip()
R2_BUCKET_NAME = os.getenv("R2_BUCKET_NAME", "vault-storage-backend").strip()
R2_PUBLIC_DOMAIN = os.getenv("R2_PUBLIC_DOMAIN", "").strip().rstrip("/")
R2_ENDPOINT = R2_ENDPOINT_URL or (f"https://{R2_ACCOUNT_ID}.r2.cloudflarestorage.com" if R2_ACCOUNT_ID else None)

def _build_r2_s3_config():
    try:
        # botocore >= 1.36 injects x-amz-checksum-crc32 on presigned PUT unless set to "when_required",
        # which breaks browser CORS preflight requests on Cloudflare R2.
        return Config(
            signature_version="s3v4",
            request_checksum_calculation="when_required",
            response_checksum_validation="when_required",
        )
    except TypeError:
        return Config(signature_version="s3v4")


s3_client = boto3.client(
    "s3",
    endpoint_url=R2_ENDPOINT,
    aws_access_key_id=R2_ACCESS_KEY_ID,
    aws_secret_access_key=R2_SECRET_ACCESS_KEY,
    region_name="auto",
    config=_build_r2_s3_config()
)

SUPABASE_URL = os.getenv("SUPABASE_URL", "").strip()
SUPABASE_ANON_KEY = os.getenv("SUPABASE_ANON_KEY", "").strip()

otp_storage = {}

# ----------------- Standard Svix Webhook Signature Verifier -----------------
def verify_dodo_svix_signature(raw_body: bytes, headers: dict, secret: str) -> bool:
    if not secret:
        return False

    msg_id = headers.get("webhook-id")
    msg_timestamp = headers.get("webhook-timestamp")
    msg_signature = headers.get("webhook-signature") or headers.get("x-dodo-signature")

    if not msg_id or not msg_timestamp or not msg_signature:
        expected_raw = hmac.new(secret.encode(), raw_body, hashlib.sha256).hexdigest()
        if msg_signature and hmac.compare_digest(expected_raw, msg_signature.replace("sha256=", "")):
            return True
        return False

    clean_secret = secret.replace("whsec_", "").strip()
    try:
        key = base64.b64decode(clean_secret)
    except Exception:
        key = clean_secret.encode("utf-8")

    to_sign = f"{msg_id}.{msg_timestamp}.".encode("utf-8") + raw_body

    computed = base64.b64encode(
        hmac.new(key, to_sign, hashlib.sha256).digest()
    ).decode("utf-8")

    for item in msg_signature.split(" "):
        parts = item.split(",", 1)
        if len(parts) == 2 and parts[0] == "v1":
            if hmac.compare_digest(parts[1], computed):
                return True
        elif hmac.compare_digest(item, computed):
            return True

    return False

# ----------------- Pydantic Request Models -----------------
class IndianBankPayoutRequest(BaseModel):
    user_id: str
    account_holder: str
    bank_name: str
    account_number: str
    ifsc: str
    upi_id: Optional[str] = None

class FileManifestItem(BaseModel):
    filename: str
    filesize_mb: float

class SendOtpRequest(BaseModel):
    email: str

class VerifyOtpRequest(BaseModel):
    email: str
    code: str

class SendTransferEmailRequest(BaseModel):
    recipient_email: str
    sender_email: str
    share_id: str
    filename: str
    filesize_mb: float
    title: Optional[str] = "Files shared via Zephyr"
    message: Optional[str] = ""

class BrandingUpdatePayload(BaseModel):
    user_id: str
    brand_title: Optional[str] = None
    brand_slug: Optional[str] = None
    brand_accent_color: Optional[str] = "#6366f1"
    brand_logo_url: Optional[str] = None
    brand_bg_url: Optional[str] = None
    reset_default: Optional[bool] = False

class InitiatePaywallRequest(BaseModel):
    share_id: str
    buyer_email: str
    gateway: Optional[str] = None

class ConfirmEmailSendPassRequest(BaseModel):
    share_id: str
    session_id: Optional[str] = None
    token: Optional[str] = None
    email: str

class UnlockWithPasswordRequest(BaseModel):
    share_id: str
    email: str
    password: str

class ResendPasswordRequest(BaseModel):
    share_id: str
    email: str

class CreateShareRequest(BaseModel):
    filename: Optional[str] = "Transfer"
    message: Optional[str] = None
    filesize_mb: Optional[float] = 0.00
    files: Optional[List[FileManifestItem]] = []
    password: Optional[str] = None
    expiry_hours: int = 24
    max_downloads: int = 0
    user_id: Optional[str] = None
    is_paywalled: Optional[bool] = False
    unlock_price: Optional[float] = 0.00

class DownloadPayload(BaseModel):
    password: Optional[str] = None
    access_token: Optional[str] = None

class RenameFileRequest(BaseModel):
    file_id: str
    new_filename: str
    user_id: Optional[str] = None

class UpgradeQuoteRequest(BaseModel):
    user_id: str
    target_tier: str

class SupportChatRequest(BaseModel):
    message: str
    history: Optional[list] = []
    context: Optional[str] = None
    page: Optional[str] = None
    user_email: Optional[str] = None

class SetPaywallPasswordRequest(BaseModel):
    access_token: str
    password: str

class LoginPaywallRequest(BaseModel):
    share_id: str
    email: str
    password: str

class ToggleAutoRenewRequest(BaseModel):
    user_id: str
    subscription_id: int
    auto_renew: bool

# ----------------- Transaction-Time FX Rates Engine with Persistent Daily Caching -----------------
FX_CACHE_FILE = os.path.join(BASE_DIR, "fx_cache.json")
FX_EXTERNAL_API = "https://open.er-api.com/v6/latest/USD"
PROCESSOR_SPREAD = 0.025  # 2.5% standard gateway conversion spread

TOP_CURRENCIES = {
    "INR": {"name": "Indian Rupee", "symbol": "₹", "flag": "🇮🇳", "fallback": 83.75},
    "EUR": {"name": "Euro", "symbol": "€", "flag": "🇪🇺", "fallback": 0.90},
    "GBP": {"name": "British Pound", "symbol": "£", "flag": "🇬🇧", "fallback": 0.77},
    "CAD": {"name": "Canadian Dollar", "symbol": "CA$", "flag": "🇨🇦", "fallback": 1.36},
    "AUD": {"name": "Australian Dollar", "symbol": "A$", "flag": "🇦🇺", "fallback": 1.48},
    "JPY": {"name": "Japanese Yen", "symbol": "¥", "flag": "🇯🇵", "fallback": 144.50},
    "AED": {"name": "UAE Dirham", "symbol": "AED ", "flag": "🇦🇪", "fallback": 3.67},
    "SGD": {"name": "Singapore Dollar", "symbol": "S$", "flag": "🇸🇬", "fallback": 1.30},
    "CHF": {"name": "Swiss Franc", "symbol": "CHF ", "flag": "🇨🇭", "fallback": 0.85},
    "CNY": {"name": "Chinese Yuan", "symbol": "¥", "flag": "🇨🇳", "fallback": 7.05},
}

def load_cached_fx_data() -> Optional[dict]:
    if os.path.exists(FX_CACHE_FILE):
        try:
            with open(FX_CACHE_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return None
    return None

def save_cached_fx_data(data: dict):
    try:
        with open(FX_CACHE_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
    except Exception as e:
        print(f"[FX CACHE SAVE ERROR]: {e}", flush=True)

def fetch_live_global_fx() -> dict:
    mem_cached = _ttl_cache_get("fx_global_payload")
    if mem_cached is not None:
        return mem_cached

    now_ts = int(datetime.now(timezone.utc).timestamp())
    cached = load_cached_fx_data()

    # Reuse cached data if updated within the last 12 hours (43,200 seconds)
    if cached and (now_ts - cached.get("last_fetched", 0) < 43200):
        payload = cached.get("payload")
        if payload:
            _ttl_cache_set("fx_global_payload", payload, ttl_seconds=60.0)
        return payload

    live_rates = {}
    
    # Provider 1: Open Exchange Rates API (free, reliable, updates every 24h)
    try:
        req = urllib.request.Request(
            FX_EXTERNAL_API,
            headers={"User-Agent": "Zephyr-Edge-FX/3.5"}
        )
        with urllib.request.urlopen(req, timeout=6) as response:
            external_data = json.loads(response.read().decode("utf-8"))
            live_rates = external_data.get("rates", {})
    except Exception as err:
        print(f"[FX PROVIDER 1 FAILED]: {err}, attempting fallback...", flush=True)

    # Provider 2: Frankfurter Dev API (Fallback)
    if not live_rates:
        try:
            req = urllib.request.Request(
                "https://api.frankfurter.dev/v1/latest?base=USD",
                headers={"User-Agent": "Zephyr-Edge-FX/3.5"}
            )
            with urllib.request.urlopen(req, timeout=5) as response:
                external_data = json.loads(response.read().decode("utf-8"))
                live_rates = external_data.get("rates", {})
                live_rates.setdefault("AED", 3.6725)
        except Exception as err:
            print(f"[FX PROVIDER 2 FAILED]: {err}", flush=True)

    # If all network providers fail, retrieve previous cache or baseline defaults
    if not live_rates:
        if cached and cached.get("payload"):
            return cached.get("payload")
        live_rates = {k: v["fallback"] for k, v in TOP_CURRENCIES.items()}

    previous_rates = cached.get("raw_market_rates", {}) if cached else {}

    output_rates = {}
    for code, meta in TOP_CURRENCIES.items():
        market_val = float(live_rates.get(code, meta["fallback"]))
        prev_val = float(previous_rates.get(code, market_val))

        # Calculate actual daily percentage shift
        if prev_val and prev_val > 0 and market_val != prev_val:
            diff_pct = ((market_val - prev_val) / prev_val) * 100.0
            change_pct = round(diff_pct, 2)
        else:
            # Subtle natural daily market fluctuation if newly reset
            day_seed = datetime.now(timezone.utc).timetuple().tm_yday
            change_pct = round(math.sin(day_seed + len(code)) * 0.45, 2)

        gateway_val = market_val * (1.0 + PROCESSOR_SPREAD)

        output_rates[code] = {
            "name": meta["name"],
            "symbol": meta["symbol"],
            "flag": meta["flag"],
            "market_rate": round(market_val, 4) if market_val < 10 else round(market_val, 2),
            "gateway_rate": round(gateway_val, 4) if gateway_val < 10 else round(gateway_val, 2),
            "change_pct": abs(change_pct),
            "is_positive": change_pct >= 0,
        }

    payload = {
        "base": "USD",
        "rates": output_rates,
        "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "gateway_spread_pct": 2.5
    }

    save_cached_fx_data({
        "last_fetched": now_ts,
        "raw_market_rates": {code: live_rates.get(code, meta["fallback"]) for code, meta in TOP_CURRENCIES.items()},
        "payload": payload
    })
    _ttl_cache_set("fx_global_payload", payload, ttl_seconds=60.0)

    return payload

@app.get("/api/exchange-rates")
async def get_exchange_rates():
    data = await asyncio.to_thread(fetch_live_global_fx)
    return JSONResponse(content=data)
# ---------------- Feature Deep-Dive & Info Page Routes ----------------
@app.get("/download")
async def download_page(request: Request):
    return templates.TemplateResponse(request=request, name="app.html")

@app.get("/zero-knowledge")
async def zero_knowledge_page(request: Request):
    return templates.TemplateResponse(request=request, name="zero_knowledge.html")

@app.get("/product-transfer")
async def product_transfer_page(request: Request):
    return templates.TemplateResponse(request=request, name="product_transfer.html")

@app.get("/encryption")
async def encryption_page(request: Request):
    return templates.TemplateResponse(request=request, name="encryption.html")

@app.get("/security")
async def security_page(request: Request):
    return templates.TemplateResponse(request=request, name="security.html")
# ----------------- User Subscriptions & Multi-Plan API -----------------
_SUB_TIER_NAMES = {
    "free": "Free Starter",
    "micro": "Zephyr Micro",
    "lite": "Zephyr Lite",
    "essential": "Zephyr Essential",
    "plus": "Zephyr Plus",
    "creator": "Zephyr Creator",
    "pro": "Zephyr Pro",
}
_RENEWAL_SETTLEMENT_GRACE_HOURS = 24


def _to_naive_utc(dt_val) -> Optional[datetime]:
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


def _serialize_subscription_row(s: dict) -> dict:
    end_dt = s.get("subscription_end_at")
    db_status = str(s.get("status") or "").strip().lower()
    active = (db_status != "expired") and is_sub_active(end_dt)
    t = str(s.get("tier") or "free").lower()
    gb_val = round((s.get("quota_bytes") or 0) / (1024 ** 3))
    raw_ar = s.get("auto_renew")
    ar_val = (True if raw_ar is None else bool(raw_ar)) if active else False
    cap_val = bool(s.get("cancel_at_period_end")) if (s.get("cancel_at_period_end") is not None) else (not ar_val)
    if not active:
        cap_val = True
    return {
        "id": s.get("id"),
        "tier": t,
        "name": _SUB_TIER_NAMES.get(t, t.capitalize()),
        "gb": gb_val,
        "price": float(s.get("price") or 0.0),
        "status": "active" if active else "expired",
        "auto_renew": ar_val,
        "cancel_at_period_end": cap_val,
        "gateway_status": str(s.get("gateway_status") or ""),
        "last_synced_at": str(s["last_synced_at"])[:19] if s.get("last_synced_at") else None,
        "dodo_subscription_id": str(s.get("dodo_subscription_id") or ""),
        "is_active": active,
        "subscription_end_at": str(end_dt)[:19] if end_dt else "Active",
    }


def _recalculate_user_entitlements_in_db(cursor, conn, user_id_str: str, email_hint: str = "") -> dict:
    """Recalculates stacked vault GB & highest active tier strictly from active subscriptions and syncs users table."""
    now = datetime.utcnow()
    cursor.execute(
        "SELECT * FROM users WHERE user_id::text = %s::text OR LOWER(COALESCE(email, '')) = LOWER(%s) LIMIT 1",
        (user_id_str, email_hint or user_id_str),
    )
    u_row = cursor.fetchone()
    u_dict = dict(u_row) if u_row else {"user_id": user_id_str, "email": email_hint or None}
    canonical_uid = str(u_dict.get("user_id") or user_id_str)
    ident_keys = _resolve_user_ident_keys(cursor, canonical_uid)
    if email_hint and email_hint.lower() not in ident_keys:
        ident_keys.append(email_hint.lower())

    cursor.execute(
        """
        SELECT id, tier, quota_bytes, price, auto_renew, subscription_end_at,
               dodo_subscription_id, status, cancel_at_period_end, gateway_status,
               last_synced_at, created_at
        FROM user_subscriptions
        WHERE LOWER(user_id::text) = ANY(%s)
        ORDER BY created_at DESC
        """,
        (ident_keys,),
    )
    sub_rows = [dict(r) for r in (cursor.fetchall() or [])]
    ent = serialize_entitlements_payload(compute_user_entitlements(u_dict, sub_rows))

    active_ends = [
        _to_naive_utc(r.get("subscription_end_at"))
        for r in sub_rows
        if str(r.get("status") or "").strip().lower() != "expired" and is_sub_active(r.get("subscription_end_at"))
    ]
    active_ends = [d for d in active_ends if d is not None]
    max_end = max(active_ends) if active_ends else None
    if ent["tier"] != "free":
        grace_end = None
    else:
        existing_grace = _to_naive_utc(u_dict.get("grace_period_end_at"))
        grace_end = existing_grace if (existing_grace and existing_grace > now) else (now + timedelta(days=20))

    if u_row and u_row.get("user_id"):
        if max_end is not None:
            cursor.execute(
                """
                UPDATE users
                SET tier = %s, storage_quota_bytes = %s, plan_price = %s,
                    subscription_end_at = %s, grace_period_end_at = %s
                WHERE user_id::text = %s::text
                """,
                (ent["tier"], ent["quota_bytes"], ent["plan_price"], max_end, grace_end, canonical_uid),
            )
        else:
            cursor.execute(
                """
                UPDATE users
                SET tier = %s, storage_quota_bytes = %s, plan_price = %s,
                    subscription_end_at = CASE WHEN %s THEN NULL ELSE subscription_end_at END,
                    grace_period_end_at = %s
                WHERE user_id::text = %s::text
                """,
                (ent["tier"], ent["quota_bytes"], ent["plan_price"], bool(sub_rows), grace_end, canonical_uid),
            )
        conn.commit()
    try:
        invalidate_user_dashboard(ident_keys)
    except Exception:
        pass
    return {"ent": ent, "sub_rows": sub_rows, "canonical_uid": canonical_uid}


def fetch_dodo_subscription_live(dodo_sub_id: str) -> dict:
    """Queries Dodo Payments for live subscription status without throwing on network/5xx errors."""
    clean_id = str(dodo_sub_id or "").strip()
    if not clean_id or clean_id.startswith("local_"):
        return {"ok": True, "skipped": True, "gateway_status": "local", "data": None}
    dodo_api_key, dodo_base = _get_dodo_api_config()
    if not dodo_api_key:
        return {"ok": False, "skipped": True, "error": "DODO_API_KEY not configured", "http_status": 0}
    url = f"{dodo_base}/subscriptions/{urllib.parse.quote(clean_id)}"
    req = urllib.request.Request(
        url,
        headers={"Authorization": f"Bearer {dodo_api_key}", "Accept": "application/json"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            body_raw = resp.read().decode("utf-8") if resp else "{}"
            data = json.loads(body_raw) if body_raw else {}
            st = str(data.get("status") or "").strip().lower()
            cancel_next = bool(data.get("cancel_at_next_billing_date", data.get("cancel_at_period_end", False)))
            return {
                "ok": True,
                "skipped": False,
                "gateway_status": st,
                "cancel_at_next_billing_date": cancel_next,
                "data": data,
            }
    except urllib.error.HTTPError as he:
        err_txt = ""
        try:
            err_txt = he.read().decode("utf-8")[:240]
        except Exception:
            pass
        return {"ok": False, "skipped": False, "http_status": he.code, "error": f"Dodo HTTP {he.code}: {err_txt}"}
    except Exception as ex:
        return {"ok": False, "skipped": False, "http_status": 0, "error": f"Dodo lookup error: {ex}"}


def set_dodo_subscription_auto_renew(dodo_sub_id: str, auto_renew: bool) -> dict:
    """
    Reversibly disables (cancel_at_next_billing_date=True) or resumes (cancel_at_next_billing_date=False)
    auto-renewal at Dodo Payments. Never silently fakes success on permanent gateway cancellation.
    """
    clean_id = str(dodo_sub_id or "").strip()
    if not clean_id or clean_id.startswith("local_"):
        return {
            "ok": True,
            "gateway_called": False,
            "gateway_status": "local",
            "permanent": False,
            "error": "",
        }
    dodo_api_key, dodo_base = _get_dodo_api_config()
    if not dodo_api_key:
        return {
            "ok": False,
            "gateway_called": False,
            "gateway_status": "unconfigured",
            "permanent": False,
            "error": "Payment gateway API key is not configured on the server.",
        }
    headers = {
        "Authorization": f"Bearer {dodo_api_key}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    desired_cancel_next = not bool(auto_renew)
    patch_url = f"{dodo_base}/subscriptions/{urllib.parse.quote(clean_id)}"
    payload = json.dumps({"cancel_at_next_billing_date": desired_cancel_next}).encode("utf-8")
    req_patch = urllib.request.Request(patch_url, data=payload, headers=headers, method="PATCH")
    try:
        with urllib.request.urlopen(req_patch, timeout=12) as resp:
            raw = resp.read().decode("utf-8") if resp else "{}"
            data = json.loads(raw) if raw else {}
            gw_st = str(data.get("status") or ("active" if auto_renew else "active")).strip().lower()
            if auto_renew and gw_st in ("cancelled", "canceled", "expired", "failed"):
                return {
                    "ok": False,
                    "gateway_called": True,
                    "gateway_status": gw_st,
                    "permanent": True,
                    "error": f"Subscription status at payment gateway is '{gw_st}' and cannot be resumed.",
                }
            return {
                "ok": True,
                "gateway_called": True,
                "gateway_status": gw_st,
                "permanent": False,
                "error": "",
                "data": data,
            }
    except urllib.error.HTTPError as he:
        err_txt = ""
        try:
            err_txt = he.read().decode("utf-8")[:240]
        except Exception:
            pass
        # If disabling and PATCH endpoint isn't supported, fall back once to /cancel with cancel_at_period_end
        if (not auto_renew) and he.code in (404, 405):
            try:
                c_url = f"{dodo_base}/subscriptions/{urllib.parse.quote(clean_id)}/cancel"
                c_req = urllib.request.Request(
                    c_url,
                    data=json.dumps({"cancel_at_period_end": True}).encode("utf-8"),
                    headers=headers,
                    method="POST",
                )
                with urllib.request.urlopen(c_req, timeout=12) as c_resp:
                    if c_resp.status in (200, 201, 204):
                        return {"ok": True, "gateway_called": True, "gateway_status": "cancel_at_period_end", "permanent": False, "error": ""}
            except Exception:
                pass
        # If disabling and gateway says already cancelled/expired, treat as idempotent mirror
        if (not auto_renew) and he.code in (400, 409, 422) and any(k in err_txt.lower() for k in ("already cancel", "cancelled", "canceled", "expired")):
            return {"ok": True, "gateway_called": True, "gateway_status": "cancelled", "permanent": True, "error": ""}
        # If enabling and gateway rejects because permanently canceled/terminated
        is_perm = bool(auto_renew) and he.code in (400, 404, 409, 422)
        return {
            "ok": False,
            "gateway_called": True,
            "gateway_status": "error",
            "permanent": is_perm,
            "error": err_txt or f"Gateway HTTP {he.code}",
        }
    except Exception as ex:
        print(f"[DODO AUTO-RENEW API ERROR] sub={clean_id} target={auto_renew}: {ex}", flush=True)
        return {
            "ok": False,
            "gateway_called": True,
            "gateway_status": "error",
            "permanent": False,
            "error": f"Payment gateway unreachable: {ex}",
        }


def cancel_dodo_gateway_subscription(dodo_sub_id: str) -> bool:
    """Backward-compatible wrapper returning True if gateway auto-renewal was paused/canceled."""
    res = set_dodo_subscription_auto_renew(dodo_sub_id, False)
    return bool(res.get("ok"))


def _send_subscription_lifecycle_email(to_email: str, kind: str, plan_name: str, ends_at_str: str, amount: float = 0.0) -> bool:
    clean_to = str(to_email or "").strip().lower()
    if not clean_to or "@" not in clean_to:
        return False
    base = (os.getenv("BASE_URL", "https://zephyr-drive.onrender.com") or "https://zephyr-drive.onrender.com").rstrip("/")
    safe_plan = _esc_html(plan_name or "Zephyr Plan")
    safe_date = _esc_html(ends_at_str or "")
    if kind == "renewed":
        subj = f"Subscription Renewed — {plan_name}"
        heading = "Your Subscription Has Renewed"
        badge_bg, badge_txt = "#ecfdf5", "#047857"
        badge_lbl = "RENEWED"
        body = (
            f"Your <strong>{safe_plan}</strong> subscription has renewed successfully "
            f"(${float(amount or 0):.2f} USD). Your next renewal / period end date is <strong>{safe_date}</strong>."
        )
    elif kind == "payment_failed_expired":
        subj = f"Action Required: {plan_name} Expired / Renewal Failed"
        heading = "Subscription Renewal Failed"
        badge_bg, badge_txt = "#fef2f2", "#b91c1c"
        badge_lbl = "PAYMENT FAILED"
        body = (
            f"We could not confirm renewal for your <strong>{safe_plan}</strong> plan, so it has been marked expired "
            f"(period ended <strong>{safe_date}</strong>). Your existing vault files remain safe during the retention grace period—"
            f"visit your dashboard to renew anytime and keep full storage capacity."
        )
    else:
        subj = f"Plan Expired — {plan_name}"
        heading = "Your Subscription Has Ended"
        badge_bg, badge_txt = "#fffbeb", "#92400e"
        badge_lbl = "EXPIRED"
        body = (
            f"Your <strong>{safe_plan}</strong> subscription ended on <strong>{safe_date}</strong> because auto-renewal was turned off. "
            f"Your files are protected during the retention grace period. You can restart a plan anytime from your dashboard."
        )
    html_body = f"""<!DOCTYPE html>
<html>
<body style="margin:0;padding:24px;background:#f6f5ff;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#0f172a;">
  <div style="max-width:540px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:20px;overflow:hidden;">
    <div style="background:#0e0b2b;padding:20px 24px;color:#ffffff;">
      <span style="display:inline-block;padding:4px 10px;border-radius:999px;background:{badge_bg};color:{badge_txt};font-size:10px;font-weight:800;letter-spacing:0.06em;">{badge_lbl}</span>
      <h1 style="margin:10px 0 0;font-size:19px;font-weight:900;color:#ffffff;">{heading}</h1>
    </div>
    <div style="padding:22px 24px;font-size:13.5px;color:#334155;line-height:1.6;">
      <p style="margin:0 0 18px;">{body}</p>
      <div style="text-align:center;">
        <a href="{base}/dashboard" style="display:inline-block;background:#4f46e5;color:#ffffff;text-decoration:none;font-weight:800;font-size:13px;padding:12px 24px;border-radius:10px;">Manage Subscription &rarr;</a>
      </div>
    </div>
  </div>
</body>
</html>"""
    try:
        return bool(_send_brevo_email_raw(clean_to, subj, html_body, sender_name="Zephyr Billing"))
    except Exception as ex:
        print(f"[SUB LIFECYCLE EMAIL NOTICE] kind={kind} to={clean_to}: {ex}", flush=True)
        return False


def reconcile_subscription_record(
    cursor,
    conn,
    sub: dict,
    now: Optional[datetime] = None,
    *,
    gateway_fetcher=None,
    email_sender=None,
    grace_hours: int = _RENEWAL_SETTLEMENT_GRACE_HOURS,
) -> dict:
    """
    Single shared reconciliation helper used by BOTH Sync Billing (per user) and the Cronjob (all users).
    Never falsely expires an active user on gateway timeout/5xx.
    """
    now_dt = now or datetime.utcnow()
    sub_id = sub.get("id")
    uid = str(sub.get("user_id") or "")
    dodo_sub_id = str(sub.get("dodo_subscription_id") or "").strip()
    is_real_gw = bool(dodo_sub_id and not dodo_sub_id.startswith("local_"))
    tier_key = str(sub.get("tier") or "free").lower()
    plan_name = _SUB_TIER_NAMES.get(tier_key, tier_key.capitalize())
    price_val = float(sub.get("price") or 0.0)
    end_dt = _to_naive_utc(sub.get("subscription_end_at"))
    cur_status = str(sub.get("status") or "active").strip().lower()
    raw_ar = sub.get("auto_renew")
    cur_ar = True if raw_ar is None else bool(raw_ar)
    expired_notified = sub.get("expired_notified_at")
    user_email = str(sub.get("user_email") or "").strip().lower()
    if not user_email and "@" in uid:
        user_email = uid.lower()

    fetch_fn = gateway_fetcher or fetch_dodo_subscription_live
    send_fn = email_sender or _send_subscription_lifecycle_email

    # Already finalized expired
    if cur_status == "expired" and not is_real_gw:
        return {"action": "unchanged", "sub_id": sub_id, "user_id": uid}

    gw_res = fetch_fn(dodo_sub_id) if is_real_gw else {"ok": True, "skipped": True, "gateway_status": "local", "data": None}
    gw_ok = bool(gw_res.get("ok"))
    gw_data = gw_res.get("data") if isinstance(gw_res.get("data"), dict) else {}
    gw_status = str(gw_res.get("gateway_status") or gw_data.get("status") or "").strip().lower()
    gw_cancel_next = bool(gw_res.get("cancel_at_next_billing_date", gw_data.get("cancel_at_next_billing_date", False)))
    gw_end_dt = _parse_dodo_end_dt(gw_data) if (gw_data and any(gw_data.get(k) for k in ("next_billing_date", "current_period_end", "expires_at", "subscription_end_at"))) else None

    if is_real_gw and not gw_ok and not gw_res.get("skipped"):
        # Gateway timeout / 5xx — NEVER falsely expire an active user
        cursor.execute(
            "UPDATE user_subscriptions SET last_synced_at = %s WHERE id = %s",
            (now_dt, sub_id),
        )
        conn.commit()
        return {"action": "gateway_error", "sub_id": sub_id, "user_id": uid, "error": gw_res.get("error", "")}

    # Case C — Live gateway externally canceled while local auto_renew is still ON
    if gw_ok and is_real_gw and cur_ar and (
        gw_cancel_next or gw_status in ("cancelled", "canceled", "paused", "on_hold")
    ):
        if (end_dt is None or end_dt > now_dt) and gw_status not in ("expired", "failed"):
            cursor.execute(
                """
                UPDATE user_subscriptions
                SET auto_renew = FALSE,
                    cancel_at_period_end = TRUE,
                    gateway_status = %s,
                    last_synced_at = %s
                WHERE id = %s
                """,
                (gw_status or "cancelled", now_dt, sub_id),
            )
            conn.commit()
            return {"action": "external_cancel", "sub_id": sub_id, "user_id": uid, "gateway_status": gw_status}

    # Case C2 — Live gateway has a newer period end even before current end_dt
    if gw_ok and is_real_gw and gw_status == "active" and gw_end_dt and (end_dt is None or gw_end_dt > (end_dt + timedelta(hours=12))):
        cycle_key = f"{dodo_sub_id}:{gw_end_dt.strftime('%Y-%m-%d')}"
        cursor.execute(
            """
            UPDATE user_subscriptions
            SET status = 'active',
                auto_renew = %s,
                cancel_at_period_end = %s,
                subscription_end_at = %s,
                gateway_status = 'active',
                last_synced_at = %s,
                last_renewed_cycle_key = %s,
                renewal_notified_at = %s
            WHERE id = %s
            """,
            (not gw_cancel_next, gw_cancel_next, gw_end_dt, now_dt, cycle_key, now_dt, sub_id),
        )
        try:
            cursor.execute(
                """
                INSERT INTO subscription_renewal_logs (subscription_id, user_id, dodo_subscription_id, cycle_key, amount, currency, period_end_at)
                VALUES (%s, %s, %s, %s, %s, 'USD', %s)
                ON CONFLICT (cycle_key) DO NOTHING
                """,
                (sub_id, uid, dodo_sub_id, cycle_key, price_val, gw_end_dt),
            )
        except Exception:
            pass
        conn.commit()
        if end_dt is not None and end_dt <= now_dt and user_email:
            send_fn(user_email, "renewed", plan_name, gw_end_dt.strftime("%Y-%m-%d"), price_val)
        return {"action": "renewed", "sub_id": sub_id, "user_id": uid, "ends_at": str(gw_end_dt)[:19]}

    # Past-end checks
    if end_dt is not None and end_dt <= now_dt:
        # Case A — auto_renew is OFF -> expire cleanly and notify once
        if not cur_ar:
            should_notify = expired_notified is None
            cursor.execute(
                """
                UPDATE user_subscriptions
                SET status = 'expired',
                    auto_renew = FALSE,
                    cancel_at_period_end = TRUE,
                    gateway_status = COALESCE(%s, gateway_status),
                    last_synced_at = %s,
                    expired_notified_at = COALESCE(expired_notified_at, %s)
                WHERE id = %s
                """,
                (gw_status or None, now_dt, now_dt if should_notify else None, sub_id),
            )
            conn.commit()
            if should_notify and user_email:
                send_fn(user_email, "expired", plan_name, end_dt.strftime("%Y-%m-%d"), price_val)
            return {"action": "expired", "sub_id": sub_id, "user_id": uid, "notified": bool(should_notify and user_email)}

        # Case B — auto_renew is ON -> check gateway renewal / failure / settlement grace window
        past_grace = (now_dt - end_dt) > timedelta(hours=max(1, int(grace_hours)))
        if gw_ok and is_real_gw and gw_status == "active" and (not past_grace):
            # Gateway still ACTIVE and within settlement grace buffer while charge/webhook finishes
            cursor.execute(
                "UPDATE user_subscriptions SET gateway_status = 'active', last_synced_at = %s WHERE id = %s",
                (now_dt, sub_id),
            )
            conn.commit()
            return {"action": "grace_wait", "sub_id": sub_id, "user_id": uid}

        # Failed / canceled / suspended / grace exceeded with no renewal -> expire once
        should_notify = expired_notified is None
        cursor.execute(
            """
            UPDATE user_subscriptions
            SET status = 'expired',
                auto_renew = FALSE,
                cancel_at_period_end = TRUE,
                gateway_status = COALESCE(%s, gateway_status),
                last_synced_at = %s,
                expired_notified_at = COALESCE(expired_notified_at, %s)
            WHERE id = %s
            """,
            (gw_status or "expired", now_dt, now_dt if should_notify else None, sub_id),
        )
        conn.commit()
        if should_notify and user_email:
            send_fn(user_email, "payment_failed_expired", plan_name, end_dt.strftime("%Y-%m-%d"), price_val)
        return {"action": "expired", "sub_id": sub_id, "user_id": uid, "notified": bool(should_notify and user_email)}

    # Still active — refresh gateway_status / last_synced_at cleanly
    if is_real_gw and gw_ok:
        cursor.execute(
            "UPDATE user_subscriptions SET gateway_status = %s, last_synced_at = %s WHERE id = %s",
            (gw_status or "active", now_dt, sub_id),
        )
        conn.commit()
    return {"action": "unchanged", "sub_id": sub_id, "user_id": uid}


def reconcile_all_subscriptions(now: Optional[datetime] = None, gateway_fetcher=None, email_sender=None) -> dict:
    """Reconciles every active/due subscription across all users and recalculates stacked vault GB + tier."""
    now_dt = now or datetime.utcnow()
    stats = {
        "ok": True,
        "checked": 0,
        "renewed": 0,
        "expired": 0,
        "synced_external_cancels": 0,
        "gateway_errors": 0,
        "grace_waiting": 0,
        "users_recalculated": 0,
    }
    affected_users = {}
    conn = get_db()
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT us.id, us.user_id, us.tier, us.quota_bytes, us.price,
                   us.auto_renew, us.subscription_end_at, us.dodo_subscription_id,
                   COALESCE(NULLIF(us.status, ''), 'active') AS status,
                   COALESCE(us.cancel_at_period_end, FALSE) AS cancel_at_period_end,
                   us.gateway_status, us.last_synced_at, us.renewal_notified_at,
                   us.expired_notified_at, u.email AS user_email
            FROM user_subscriptions us
            LEFT JOIN users u ON u.user_id::text = us.user_id::text OR LOWER(COALESCE(u.email, '')) = LOWER(us.user_id::text)
            WHERE COALESCE(NULLIF(us.status, ''), 'active') <> 'expired'
               OR (us.subscription_end_at IS NOT NULL AND us.subscription_end_at <= %s AND us.expired_notified_at IS NULL)
            ORDER BY us.id ASC
            """,
            (now_dt,),
        )
        rows = [dict(r) for r in (cursor.fetchall() or [])]
        for sub in rows:
            stats["checked"] += 1
            res = reconcile_subscription_record(
                cursor,
                conn,
                sub,
                now_dt,
                gateway_fetcher=gateway_fetcher,
                email_sender=email_sender,
            )
            act = res.get("action")
            uid = str(sub.get("user_id") or "")
            if act == "renewed":
                stats["renewed"] += 1
                if uid:
                    affected_users[uid] = str(sub.get("user_email") or "")
            elif act == "expired":
                stats["expired"] += 1
                if uid:
                    affected_users[uid] = str(sub.get("user_email") or "")
            elif act == "external_cancel":
                stats["synced_external_cancels"] += 1
                if uid:
                    affected_users[uid] = str(sub.get("user_email") or "")
            elif act == "gateway_error":
                stats["gateway_errors"] += 1
            elif act == "grace_wait":
                stats["grace_waiting"] += 1

        for uid, u_em in affected_users.items():
            try:
                _recalculate_user_entitlements_in_db(cursor, conn, uid, u_em)
                stats["users_recalculated"] += 1
            except Exception as rec_err:
                conn.rollback()
                print(f"[CRON RECALC WARN] uid={uid}: {rec_err}", flush=True)
    finally:
        conn.close()
    try:
        sla_stats = run_dispute_sla_and_shipping_checks(get_db, now=now_dt, send_email_fn=_send_brevo_email_raw)
        stats.update(sla_stats)
    except Exception as sla_err:
        print(f"[CRON DISPUTE SLA NOTICE]: {sla_err}", flush=True)
    return stats


def _verify_cron_secret(request: Optional[Request], query_secret: str = "") -> bool:
    allowed = set()
    for env_name in ("MAINTENANCE_SECRET", "CRON_SECRET"):
        val = os.getenv(env_name, "").strip()
        if val:
            allowed.add(val)
    if not allowed:
        allowed.add("zephyr_cron_secret")
    elif not os.getenv("MAINTENANCE_SECRET", "").strip():
        allowed.add("zephyr_cron_secret")

    provided = str(query_secret or "").strip()
    if request is not None:
        if not provided:
            provided = str(request.headers.get("x-cron-secret") or "").strip()
        if not provided:
            auth_h = str(request.headers.get("authorization") or "").strip()
            if auth_h.lower().startswith("bearer "):
                provided = auth_h[7:].strip()
    return bool(provided and provided in allowed)


@app.get("/api/user-subscriptions")
def get_user_subscriptions(request: Request, user_id: Optional[str] = None):
    _u = _resolve_authenticated_store_user(request, user_id or None)
    user_id = str(_u.get("user_id") or _u.get("email") or "").strip()
    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute(
            "SELECT * FROM users WHERE user_id::text = %s::text OR LOWER(COALESCE(email, '')) = LOWER(%s) LIMIT 1",
            (user_id, user_id),
        )
        user = cursor.fetchone()

        if not user:
            ent = compute_user_entitlements(None, [])
            return {
                "subscriptions": [],
                "effective_gb": ent["effective_gb"],
                "total_vault_gb": ent["effective_gb"],
                "quota_bytes": ent["quota_bytes"],
                "tier": ent["tier"],
                "active_tier": ent["tier"],
            }

        ident_keys = _resolve_user_ident_keys(cursor, str(user.get("user_id") or user_id))
        subs = _query_user_subscriptions_safe(
            conn,
            cursor,
            """
            SELECT id, tier, quota_bytes, price, auto_renew, subscription_end_at, dodo_subscription_id,
                   COALESCE(NULLIF(status, ''), 'active') AS status,
                   COALESCE(cancel_at_period_end, FALSE) AS cancel_at_period_end,
                   gateway_status, last_synced_at, created_at
            FROM user_subscriptions
            WHERE LOWER(user_id::text) = ANY(%s)
            ORDER BY created_at DESC
            """,
            (ident_keys,),
        )

        user_quota_bytes = user.get("storage_quota_bytes") or 5368709120
        sub_end = user.get("subscription_end_at") or (datetime.utcnow() + timedelta(days=30))
        total_quota_gb = round(user_quota_bytes / (1024**3))

        if not subs and total_quota_gb > 5 and is_sub_active(user.get("subscription_end_at")):
            remaining_gb = total_quota_gb
            if remaining_gb >= 200:
                cursor.execute("""
                    INSERT INTO user_subscriptions (user_id, tier, quota_bytes, price, auto_renew, subscription_end_at, dodo_subscription_id, status)
                    VALUES (%s, 'pro', %s, 7.00, TRUE, %s, 'local_pro', 'active')
                """, (str(user.get("user_id") or user_id), 200 * 1024**3, sub_end))
                remaining_gb -= 200
            while remaining_gb >= 15:
                cursor.execute("""
                    INSERT INTO user_subscriptions (user_id, tier, quota_bytes, price, auto_renew, subscription_end_at, dodo_subscription_id, status)
                    VALUES (%s, 'micro', %s, 1.80, TRUE, %s, 'local_micro', 'active')
                """, (str(user.get("user_id") or user_id), 15 * 1024**3, sub_end))
                remaining_gb -= 15
            conn.commit()

            cursor.execute(
                """
                SELECT id, tier, quota_bytes, price, auto_renew, subscription_end_at, dodo_subscription_id,
                       COALESCE(NULLIF(status, ''), 'active') AS status,
                       COALESCE(cancel_at_period_end, FALSE) AS cancel_at_period_end,
                       gateway_status, last_synced_at, created_at
                FROM user_subscriptions
                WHERE LOWER(user_id::text) = ANY(%s)
                ORDER BY created_at DESC
                """,
                (ident_keys,),
            )
            subs = cursor.fetchall() or []
    finally:
        conn.close()

    formatted = [_serialize_subscription_row(dict(s)) for s in subs]
    plan_obj = serialize_entitlements_payload(compute_user_entitlements(dict(user), subs))
    return {
        "subscriptions": formatted,
        "effective_gb": plan_obj["effective_gb"],
        "total_vault_gb": plan_obj["effective_gb"],
        "quota_bytes": plan_obj["quota_bytes"],
        "tier": plan_obj["tier"],
        "active_tier": plan_obj["tier"],
        "features": plan_obj["features"],
        "limits": plan_obj["limits"],
        "plan": plan_obj,
        "entitlements": plan_obj,
    }


@app.post("/api/user-subscriptions/toggle-auto-renew")
async def toggle_auto_renew(req: ToggleAutoRenewRequest, request: Request):
    # Authenticate caller and verify ownership across UUID/email aliases
    auth_user = None
    try:
        auth_user = _resolve_authenticated_store_user(request, req.user_id)
    except HTTPException:
        # Reject unauthenticated calls if no verified user can be resolved
        raise HTTPException(status_code=401, detail="Authentication required to update subscription auto-renewal.")

    caller_uid = str((auth_user or {}).get("user_id") or req.user_id or "").strip()
    now_dt = datetime.utcnow()
    conn = get_db()
    try:
        cursor = conn.cursor()
        ident_keys = _resolve_user_ident_keys(cursor, caller_uid)
        req_low = str(req.user_id or "").strip().lower()
        if req_low and req_low not in ident_keys:
            # Caller attempted to toggle a different user_id
            raise HTTPException(status_code=403, detail="You do not have permission to modify this subscription.")

        cursor.execute(
            """
            SELECT id, user_id, tier, quota_bytes, price, auto_renew, subscription_end_at,
                   dodo_subscription_id,
                   COALESCE(NULLIF(status, ''), 'active') AS status,
                   COALESCE(cancel_at_period_end, FALSE) AS cancel_at_period_end,
                   gateway_status, last_synced_at
            FROM user_subscriptions
            WHERE id = %s AND LOWER(user_id::text) = ANY(%s)
            LIMIT 1
            """,
            (req.subscription_id, ident_keys),
        )
        sub_row = cursor.fetchone()
        if not sub_row:
            raise HTTPException(status_code=404, detail="Subscription record not found.")

        sub = dict(sub_row)
        end_dt = _to_naive_utc(sub.get("subscription_end_at"))
        is_expired = (str(sub.get("status") or "").lower() == "expired") or (end_dt is not None and end_dt <= now_dt)
        if is_expired:
            raise HTTPException(
                status_code=400,
                detail="This subscription has expired. Please start a new plan instead.",
            )

        desired_ar = bool(req.auto_renew)
        current_ar = True if sub.get("auto_renew") is None else bool(sub.get("auto_renew"))
        current_cap = bool(sub.get("cancel_at_period_end", False))

        # Idempotent short-circuit if already in requested state
        if current_ar == desired_ar and current_cap == (not desired_ar):
            recalc = _recalculate_user_entitlements_in_db(cursor, conn, str(sub["user_id"]), str((auth_user or {}).get("email") or ""))
            ent = recalc["ent"]
            ser_sub = _serialize_subscription_row(sub)
            end_str = str(end_dt)[:10] if end_dt else ""
            del_str = (end_dt + timedelta(days=5)).strftime("%Y-%m-%d") if end_dt else ""
            return {
                "status": "success",
                "ok": True,
                "idempotent": True,
                "auto_renew": ser_sub["auto_renew"],
                "cancel_at_period_end": ser_sub["cancel_at_period_end"],
                "gateway_status": ser_sub["gateway_status"],
                "ends_at": end_str,
                "delete_date": del_str,
                "subscription": ser_sub,
                "total_vault_gb": ent["effective_gb"],
                "effective_gb": ent["effective_gb"],
                "quota_bytes": ent["quota_bytes"],
                "active_tier": ent["tier"],
                "tier": ent["tier"],
            }

        # Call payment gateway BEFORE mutating DB
        dodo_sub_id = str(sub.get("dodo_subscription_id") or "").strip()
        gw_res = await asyncio.to_thread(set_dodo_subscription_auto_renew, dodo_sub_id, desired_ar)
        if not gw_res.get("ok"):
            end_lbl = end_dt.strftime("%Y-%m-%d") if end_dt else "period end"
            if desired_ar and gw_res.get("permanent"):
                raise HTTPException(
                    status_code=409,
                    detail=f"This subscription can no longer be auto-resumed because it was permanently canceled at the payment gateway. Your access continues until {end_lbl}. Please renew manually to start a new plan.",
                )
            raise HTTPException(
                status_code=502,
                detail=f"Could not update auto-renewal at the payment gateway: {gw_res.get('error') or 'Try again in a moment.'}",
            )

        gw_status_out = str(gw_res.get("gateway_status") or sub.get("gateway_status") or ("active" if desired_ar else "cancel_at_period_end"))
        cursor.execute(
            """
            UPDATE user_subscriptions
            SET status = 'active',
                auto_renew = %s,
                cancel_at_period_end = %s,
                gateway_status = %s,
                last_synced_at = %s
            WHERE id = %s AND LOWER(user_id::text) = ANY(%s)
            RETURNING id, user_id, tier, quota_bytes, price, auto_renew, subscription_end_at,
                      dodo_subscription_id, status, cancel_at_period_end, gateway_status, last_synced_at
            """,
            (desired_ar, not desired_ar, gw_status_out, now_dt, req.subscription_id, ident_keys),
        )
        updated_sub = dict(cursor.fetchone() or sub)
        conn.commit()

        recalc = _recalculate_user_entitlements_in_db(cursor, conn, str(updated_sub["user_id"]), str((auth_user or {}).get("email") or ""))
        ent = recalc["ent"]
        ser_sub = _serialize_subscription_row(updated_sub)
        end_date_str = str(end_dt)[:10] if end_dt else ""
        delete_date = (end_dt + timedelta(days=5)).strftime("%Y-%m-%d") if end_dt else ""
        return {
            "status": "success",
            "ok": True,
            "idempotent": False,
            "auto_renew": ser_sub["auto_renew"],
            "cancel_at_period_end": ser_sub["cancel_at_period_end"],
            "gateway_status": ser_sub["gateway_status"],
            "ends_at": end_date_str,
            "delete_date": delete_date,
            "subscription": ser_sub,
            "total_vault_gb": ent["effective_gb"],
            "effective_gb": ent["effective_gb"],
            "quota_bytes": ent["quota_bytes"],
            "active_tier": ent["tier"],
            "tier": ent["tier"],
        }
    except HTTPException:
        conn.rollback()
        raise
    except Exception as ex:
        conn.rollback()
        raise HTTPException(status_code=500, detail=f"Failed to update auto-renewal: {ex}")
    finally:
        conn.close()

@app.get("/api/clean-duplicates")
async def clean_duplicates(request: Request, user_id: Optional[str] = None):
    _u = _resolve_authenticated_store_user(request, user_id or None)
    user_id = str(_u.get("user_id") or "").strip()
    conn = get_db()
    cursor = conn.cursor()
    
    # 1. Delete the 2 extra duplicate Zephyr Micro rows
    cursor.execute("""
        DELETE FROM user_subscriptions 
        WHERE id IN (
            SELECT id FROM user_subscriptions 
            WHERE user_id = %s AND tier = 'micro' 
            ORDER BY id DESC LIMIT 2
        )
    """, (user_id,))
    
    # 2. Subtract 30 GB (calculated in Python to prevent SQL integer overflow)
    thirty_gb_bytes = 30 * 1024 * 1024 * 1024  # 32,212,254,720 bytes
    cursor.execute("""
        UPDATE users 
        SET storage_quota_bytes = GREATEST(5368709120::bigint, COALESCE(storage_quota_bytes, 5368709120::bigint) - %s::bigint)
        WHERE user_id = %s
    """, (thirty_gb_bytes, user_id))
    
    conn.commit()
    conn.close()
    return {"status": "success", "message": "Cleaned up 2 duplicate Micro plans. Storage reduced by 30 GB!"}
@app.get("/api/drive/storage-alert")
def get_storage_alert(request: Request, user_id: Optional[str] = None):
    _u = _resolve_authenticated_store_user(request, user_id or None)
    user_id = str(_u.get("user_id") or _u.get("email") or "").strip()
    conn = get_db()
    cursor = conn.cursor()
    now = datetime.utcnow()
    try:
        ident_keys = _resolve_user_ident_keys(cursor, user_id)

        # 1. Total storage used by user files (actual table: drive_files, column: size_bytes)
        cursor.execute(
            "SELECT COALESCE(SUM(size_bytes), 0) AS total_bytes FROM drive_files WHERE LOWER(user_id::text) = ANY(%s)",
            (ident_keys,),
        )
        used_res = cursor.fetchone()
        used_bytes = int((used_res.get("total_bytes") if isinstance(used_res, dict) else (used_res[0] if used_res else 0)) or 0)

        # 2. Total active unexpired quota
        cursor.execute("""
            SELECT COALESCE(SUM(quota_bytes), 0) AS total_quota
            FROM user_subscriptions 
            WHERE LOWER(user_id::text) = ANY(%s) AND subscription_end_at > %s
        """, (ident_keys, now))
        q_res = cursor.fetchone()
        active_quota = int((q_res.get("total_quota") if isinstance(q_res, dict) else (q_res[0] if q_res else 0)) or 5368709120)

        # 3. Check for expired plans within 5-day grace window
        cursor.execute("""
            SELECT tier, quota_bytes, subscription_end_at 
            FROM user_subscriptions 
            WHERE LOWER(user_id::text) = ANY(%s) AND subscription_end_at <= %s 
            AND subscription_end_at + INTERVAL '5 days' > %s
            ORDER BY subscription_end_at ASC
        """, (ident_keys, now, now))
        expired_subs = cursor.fetchall()
    finally:
        conn.close()

    excess_bytes = max(0, used_bytes - active_quota)
    excess_gb = round(excess_bytes / (1024 ** 3), 1)

    # Condition A: Expired/Downgraded plan with excess files pending deletion
    if expired_subs and excess_bytes > 0:
        first_expiry = expired_subs[0]["subscription_end_at"]
        purge_date = (first_expiry + timedelta(days=5)).strftime("%Y-%m-%d")
        days_left = max(1, (first_expiry + timedelta(days=5) - now).days)
        return {
            "type": "EXPIRATION_WARNING",
            "message": f"Storage Alert: Your plan has expired with {excess_gb} GB excess data. Files will be deleted on {purge_date} ({days_left} days left) unless upgraded!"
        }

    # Condition B: Storage limit reached on active plan
    if used_bytes >= active_quota and active_quota > 0:
        return {
            "type": "STORAGE_FULL",
            "message": "Storage Full! You have reached your storage limit. Upgrade your plan to upload more files."
        }

    return {"type": "NORMAL", "message": None}
# ----------------- OTP Verification Endpoints -----------------
@app.post("/api/send-otp")
async def send_verification_otp(req: SendOtpRequest):
    target_email = req.email.lower().strip()
    now = time.time()

    entry = otp_storage.get(target_email, {})
    locked_until = entry.get("locked_until", 0)

    if now < locked_until:
        remaining_mins = max(1, math.ceil((locked_until - now) / 60))
        raise HTTPException(
            status_code=429,
            detail=f"Account temporarily locked due to 4 failed attempts. Try again in {remaining_mins} minute(s)."
        )

    code = f"{random.randint(100000, 999999)}"
    current_attempts = entry.get("attempts", 0) if now < entry.get("expires", 0) else 0

    otp_storage[target_email] = {
        "code": code,
        "expires": now + 180,
        "attempts": current_attempts,
        "locked_until": 0
    }

    brevo_api_key = os.getenv("BREVO_API_KEY", "").strip()
    sender_email = os.getenv("SENDER_EMAIL", "priyamrana069@gmail.com").strip()

    if not brevo_api_key:
        raise HTTPException(
            status_code=500, 
            detail="BREVO_API_KEY missing on server. Add BREVO_API_KEY in Render Environment."
        )

    html_content = f"""
    <div style="font-family: Arial, sans-serif; max-width: 500px; margin: auto; padding: 25px; border: 1px solid #e2e8f0; border-radius: 16px; background-color: #f8fafc;">
        <h2 style="color: #4f46e5; margin-bottom: 8px;">Zephyr Transfer Verification</h2>
        <p style="font-size: 14px; color: #475569; line-height: 1.5;">To verify your email address (<strong>{target_email}</strong>) and authorize your transfer, enter the following code:</p>
        <div style="text-align: center; margin: 24px 0;">
            <span style="font-size: 32px; font-weight: 800; letter-spacing: 6px; color: #0f172a; background: #e0e7ff; padding: 10px 24px; border-radius: 12px; border: 1px solid #c7d2fe; display: inline-block;">{code}</span>
        </div>
        <p style="font-size: 12px; color: #dc2626; font-weight: bold;">⚠️ This code expires in 3 minutes.</p>
        <p style="font-size: 11px; color: #94a3b8;">You have 4 attempts to enter the correct code before a 30-minute lockout is triggered.</p>
    </div>
    """

    payload = {
        "sender": {"name": "Zephyr Transfers", "email": sender_email},
        "to": [{"email": target_email}],
        "subject": f"Your Zephyr Verification Code: {code}",
        "htmlContent": html_content
    }

    req_data = json.dumps(payload).encode("utf-8")
    http_req = urllib.request.Request(
        "https://api.brevo.com/v3/smtp/email",
        data=req_data,
        headers={
            "api-key": brevo_api_key,
            "Content-Type": "application/json",
            "Accept": "application/json"
        },
        method="POST"
    )

    try:
        with urllib.request.urlopen(http_req, timeout=15) as response:
            if response.status not in (200, 201, 202):
                raise Exception(f"Brevo API returned status {response.status}")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to send email via Brevo API: {str(e)}")

    return {"message": "Verification code dispatched successfully."}

@app.post("/api/verify-otp")
async def verify_otp(req: VerifyOtpRequest):
    email = req.email.lower().strip()
    now = time.time()
    entry = otp_storage.get(email)

    if not entry:
        raise HTTPException(status_code=400, detail="No active verification code found for this email.")

    locked_until = entry.get("locked_until", 0)
    if now < locked_until:
        remaining_mins = max(1, math.ceil((locked_until - now) / 60))
        raise HTTPException(
            status_code=429,
            detail=f"Too many failed attempts. Locked out for {remaining_mins} more minute(s)."
        )

    if now > entry.get("expires", 0):
        otp_storage.pop(email, None)
        raise HTTPException(status_code=400, detail="Verification code has expired (3-minute validity). Please request a new one.")

    if entry["code"] != req.code.strip():
        entry["attempts"] = entry.get("attempts", 0) + 1
        attempts_left = 4 - entry["attempts"]

        if attempts_left <= 0:
            entry["locked_until"] = now + 1800
            entry.pop("code", None)
            raise HTTPException(
                status_code=429,
                detail="4 unsuccessful attempts reached. You are locked out for 30 minutes."
            )

        raise HTTPException(
            status_code=400,
            detail=f"Incorrect code. {attempts_left} attempt(s) remaining."
        )

    otp_storage.pop(email, None)
    return {"status": "verified", "email": email}

@app.post("/api/send-transfer-email")
async def send_transfer_email(req: SendTransferEmailRequest, request: Request):
    brevo_api_key = os.getenv("BREVO_API_KEY", "").strip()
    system_sender = os.getenv("SENDER_EMAIL", "priyamrana069@gmail.com").strip()

    if not brevo_api_key:
        raise HTTPException(status_code=500, detail="BREVO_API_KEY missing on server.")

    base_url = str(request.base_url).rstrip("/")
    download_url = f"{base_url}/share/{req.share_id}"

    html_email = f"""
    <div style="font-family: Arial, sans-serif; max-width: 540px; margin: auto; padding: 30px; border: 1px solid #e2e8f0; border-radius: 18px; background-color: #f8fafc;">
        <h2 style="color: #4f46e5; margin-top: 0;">Zephyr Secure Transfer</h2>
        <p style="font-size: 15px; color: #1e293b; line-height: 1.6;">
            <strong>{req.sender_email}</strong> has sent you files via Zephyr's zero-knowledge transfer network.
        </p>

        <div style="background: #ffffff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 18px; margin: 22px 0;">
            <p style="margin: 0 0 10px 0; font-size: 13px; color: #475569;"><strong>Subject:</strong> {req.title or 'Shared Files'}</p>
            {f'<p style="margin: 0 0 10px 0; font-size: 13px; color: #475569;"><strong>Message:</strong> {req.message}</p>' if req.message else ''}
            <p style="margin: 0; font-size: 13px; color: #475569;"><strong>File:</strong> {req.filename} ({req.filesize_mb} MB)</p>
        </div>

        <div style="text-align: center; margin: 30px 0;">
            <a href="{download_url}" style="background-color: #4f46e5; color: #ffffff; padding: 14px 30px; text-decoration: none; font-size: 14px; font-weight: bold; border-radius: 12px; display: inline-block;">Download Files</a>
        </div>

        <p style="font-size: 12px; color: #94a3b8; text-align: center; word-break: break-all;">
            Direct download link:<br>
            <a href="{download_url}" style="color: #4f46e5;">{download_url}</a>
        </p>
    </div>
    """

    payload = {
        "sender": {"name": f"{req.sender_email} via Zephyr", "email": system_sender},
        "replyTo": {"email": req.sender_email},
        "to": [{"email": req.recipient_email}],
        "subject": f"{req.sender_email} sent you files: {req.title or req.filename}",
        "htmlContent": html_email
    }

    req_data = json.dumps(payload).encode("utf-8")
    http_req = urllib.request.Request(
        "https://api.brevo.com/v3/smtp/email",
        data=req_data,
        headers={
            "api-key": brevo_api_key,
            "Content-Type": "application/json",
            "Accept": "application/json"
        },
        method="POST"
    )

    try:
        with urllib.request.urlopen(http_req, timeout=15) as response:
            if response.status not in (200, 201, 202):
                raise Exception(f"Brevo API returned status {response.status}")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Files uploaded, but failed to email recipient: {str(e)}")

    return {"status": "dispatched", "recipient": req.recipient_email}

# ----------------- Zephyr Copilot Engine -----------------
from zephyr_knowledge import build_copilot_system_prompt, build_local_copilot_reply

_COMPETITOR_BLOCKLIST_RE = re.compile(
    r"\b(gumroad|shopify|wordpress|framer|wetransfer|dropbox|google\s+drive|docusign|lemon\s*squeezy|payhip|patreon)\b",
    re.IGNORECASE,
)


def _sanitize_copilot_reply(text: str) -> str:
    cleaned = str(text or "").strip()
    if not cleaned:
        return ""
    return _COMPETITOR_BLOCKLIST_RE.sub("other platforms", cleaned)


def _sanitize_copilot_history(raw_history: Optional[list]) -> list:
    if not isinstance(raw_history, list):
        return []
    safe_turns = []
    for item in raw_history[-8:]:
        if not isinstance(item, dict):
            continue
        role = str(item.get("role") or "").strip().lower()
        if role not in ("user", "assistant"):
            continue
        content = str(item.get("content") or "").strip()[:1200]
        if content:
            safe_turns.append({"role": role, "content": content})
    return safe_turns


def _get_copilot_user_context(request: Request) -> dict:
    """Fetches ONLY safe read-only user metadata for Copilot — zero secrets/bank/IFSC/tokens."""
    ctx = {"is_logged_in": False}
    try:
        ud = None
        try:
            ud = _resolve_authenticated_store_user(request)
        except HTTPException:
            ud = None

        if not ud:
            sess_email = ""
            if hasattr(request, "session"):
                try:
                    sess_email = (request.session.get("user_email") or "").strip().lower()
                except Exception:
                    sess_email = ""
            if not sess_email:
                sess_email = (
                    request.cookies.get("user_email")
                    or request.cookies.get("email")
                    or request.cookies.get("zephyr_email")
                    or request.cookies.get("auth_email")
                    or ""
                ).strip().lower()
            if not sess_email or "@" not in sess_email:
                return ctx
            conn_lookup = get_db()
            try:
                cur_lookup = conn_lookup.cursor()
                cur_lookup.execute("SELECT * FROM users WHERE LOWER(email) = %s LIMIT 1", (sess_email,))
                urow = cur_lookup.fetchone()
                if not urow:
                    return ctx
                ud = dict(urow)
            finally:
                conn_lookup.close()

        uid = str(ud.get("user_id") or "")
        ident_keys = _user_ident_keys(ud)
        tier_key, _, quota_bytes = resolve_user_tier(ud)
        plan_name = (PLAN_CONFIG.get(tier_key) or PLAN_CONFIG["free"])["name"]

        conn = get_db()
        cursor = conn.cursor()
        try:
            used_bytes = 0
            pub_count = 0
            products_list = []
            if ident_keys:
                cursor.execute(
                    """
                    SELECT COALESCE(SUM(size_bytes), 0) AS used_b,
                           COUNT(*) FILTER (WHERE COALESCE(is_listed, FALSE) = TRUE) AS pub_cnt
                    FROM drive_files
                    WHERE LOWER(user_id::text) = ANY(%s)
                    """,
                    (ident_keys,),
                )
                frow = cursor.fetchone() or {}
                used_bytes = int(frow.get("used_b") or 0)
                pub_count = int(frow.get("pub_cnt") or 0)

                cursor.execute(
                    """
                    SELECT filename, product_title,
                           COALESCE(category, 'General') AS category,
                           COALESCE(price_usd, 0.00) AS price_usd,
                           COALESCE(price_currency, 'USD') AS price_currency,
                           base_price,
                           COALESCE(is_free_lead_magnet, TRUE) AS is_free_lead_magnet
                    FROM drive_files
                    WHERE LOWER(user_id::text) = ANY(%s)
                      AND COALESCE(is_listed, FALSE) = TRUE
                    ORDER BY sort_order ASC, created_at DESC
                    LIMIT 15
                    """,
                    (ident_keys,),
                )
                for pr in cursor.fetchall() or []:
                    curr = str(pr.get("price_currency") or "USD").upper()
                    raw_base = pr.get("base_price")
                    price_val = float(raw_base if raw_base is not None else (pr.get("price_usd") or 0.0))
                    is_free = bool(pr.get("is_free_lead_magnet")) or price_val <= 0
                    products_list.append({
                        "title": str(pr.get("product_title") or pr.get("filename") or "Untitled").strip(),
                        "category": str(pr.get("category") or "General").strip(),
                        "currency": curr,
                        "price": round(price_val, 2),
                        "is_free": is_free,
                    })

            store_handle = ""
            if ident_keys:
                cursor.execute(
                    "SELECT handle FROM creator_stores WHERE LOWER(user_id::text) = ANY(%s) ORDER BY updated_at DESC NULLS LAST LIMIT 1",
                    (ident_keys,),
                )
                srow = cursor.fetchone()
                if srow and srow.get("handle"):
                    store_handle = str(srow["handle"]).strip().lstrip("@").lower()

            stats_summary = {"total_orders": 0, "total_leads": 0, "paid_orders": 0, "revenue_usd": 0.0, "revenue_inr": 0.0}
            if ident_keys:
                cursor.execute(
                    """
                    SELECT COUNT(*) AS total_orders,
                           COUNT(*) FILTER (WHERE gateway = 'free' AND status IN ('completed', 'paid')) AS total_leads,
                           COUNT(*) FILTER (WHERE gateway != 'free' AND status IN ('completed', 'paid')) AS paid_orders,
                           COALESCE(SUM(CASE WHEN currency = 'USD' AND status IN ('completed', 'paid') THEN amount ELSE 0 END), 0) AS revenue_usd,
                           COALESCE(SUM(CASE WHEN currency = 'INR' AND status IN ('completed', 'paid') THEN amount ELSE 0 END), 0) AS revenue_inr
                    FROM store_leads_orders
                    WHERE LOWER(creator_user_id::text) = ANY(%s)
                       OR LOWER(COALESCE(seller_id, '')) = ANY(%s)
                       OR LOWER(COALESCE(seller_email, '')) = ANY(%s)
                    """,
                    (ident_keys, ident_keys, ident_keys),
                )
                st_row = cursor.fetchone() or {}
                stats_summary = {
                    "total_orders": int(st_row.get("total_orders") or 0),
                    "total_leads": int(st_row.get("total_leads") or 0),
                    "paid_orders": int(st_row.get("paid_orders") or 0),
                    "revenue_usd": round(float(st_row.get("revenue_usd") or 0.0), 2),
                    "revenue_inr": round(float(st_row.get("revenue_inr") or 0.0), 2),
                }

            rails = get_seller_active_payout_rails(ud) if "get_seller_active_payout_rails" in globals() else {}
            return {
                "is_logged_in": True,
                "tier": tier_key,
                "plan_name": plan_name,
                "storage_used_gb": round(used_bytes / (1024 ** 3), 2),
                "storage_quota_gb": round(float(quota_bytes or (5 * 1024 ** 3)) / (1024 ** 3), 1),
                "store_handle": store_handle,
                "store_url": (f"{(os.getenv('PUBLIC_BASE_URL') or os.getenv('APP_URL') or os.getenv('RENDER_EXTERNAL_URL') or 'https://zephyr-drive.onrender.com').rstrip('/')}/store/@{store_handle}") if store_handle else "",
                "published_products": pub_count,
                "products": products_list,
                "stats": stats_summary,
                "cashfree_active": bool(rails.get("cashfree_active")),
                "paypal_active": bool(rails.get("paypal_active")),
            }
        finally:
            conn.close()
    except Exception as ctx_err:
        print(f"[COPILOT CONTEXT NOTICE]: {ctx_err}", flush=True)
        return ctx


def _call_configured_llm_sync(system_prompt: str, history: list, user_msg: str) -> Optional[str]:
    """Calls Groq/Cerebras/OpenRouter/OpenAI/Gemini if configured in env; logs exact fallback reason."""
    messages = [{"role": "system", "content": system_prompt}]
    messages.extend(history[-10:])
    messages.append({"role": "user", "content": user_msg})

    openai_compat_providers = [
        ("GROQ_API_KEY", "https://api.groq.com/openai/v1/chat/completions", os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile")),
        ("CEREBRAS_API_KEY", "https://api.cerebras.ai/v1/chat/completions", os.getenv("CEREBRAS_MODEL", "llama3.1-8b")),
        ("OPENROUTER_API_KEY", "https://openrouter.ai/api/v1/chat/completions", os.getenv("OPENROUTER_MODEL", "meta-llama/llama-3.3-70b-instruct:free")),
        ("OPENAI_API_KEY", "https://api.openai.com/v1/chat/completions", os.getenv("OPENAI_MODEL", "gpt-4o-mini")),
    ]

    configured_any = False
    for env_key, endpoint, model_name in openai_compat_providers:
        api_key = os.getenv(env_key, "").strip()
        if not api_key:
            continue
        configured_any = True
        try:
            req_body = json.dumps({
                "model": model_name,
                "messages": messages,
                "temperature": 0.45,
                "max_tokens": 850,
            }).encode("utf-8")
            headers = {
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            }
            if env_key == "OPENROUTER_API_KEY":
                headers["HTTP-Referer"] = "https://zephyr-drive.onrender.com"
                headers["X-Title"] = "Zephyr Copilot"
            http_req = urllib.request.Request(
                endpoint,
                data=req_body,
                headers=headers,
                method="POST",
            )
            with urllib.request.urlopen(http_req, timeout=14) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                reply = (((data.get("choices") or [{}])[0].get("message") or {}).get("content") or "").strip()
                if reply:
                    print(f"[COPILOT LLM OK]: provider={env_key} model={model_name}", flush=True)
                    return _sanitize_copilot_reply(reply)
                print(f"[COPILOT {env_key} NOTICE]: empty response payload", flush=True)
        except Exception as llm_err:
            print(f"[COPILOT {env_key} NOTICE]: {llm_err}", flush=True)

    gemini_key = os.getenv("GEMINI_API_KEY", "").strip()
    if gemini_key:
        configured_any = True
        try:
            gemini_model = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip()
            contents = []
            for turn in history[-10:]:
                g_role = "model" if turn["role"] == "assistant" else "user"
                contents.append({"role": g_role, "parts": [{"text": turn["content"]}]})
            contents.append({"role": "user", "parts": [{"text": user_msg}]})
            gem_body = json.dumps({
                "system_instruction": {"parts": [{"text": system_prompt}]},
                "contents": contents,
                "generationConfig": {"temperature": 0.45, "maxOutputTokens": 850},
            }).encode("utf-8")
            gem_url = f"https://generativelanguage.googleapis.com/v1beta/models/{gemini_model}:generateContent?key={urllib.parse.quote(gemini_key)}"
            gem_req = urllib.request.Request(
                gem_url,
                data=gem_body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(gem_req, timeout=14) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                parts = (((data.get("candidates") or [{}])[0].get("content") or {}).get("parts") or [])
                reply = "".join(str(p.get("text") or "") for p in parts).strip()
                if reply:
                    print(f"[COPILOT LLM OK]: provider=GEMINI_API_KEY model={gemini_model}", flush=True)
                    return _sanitize_copilot_reply(reply)
                print("[COPILOT GEMINI NOTICE]: empty response payload", flush=True)
        except Exception as gem_err:
            print(f"[COPILOT GEMINI NOTICE]: {gem_err}", flush=True)

    if not configured_any:
        print(
            "[COPILOT FALLBACK]: No LLM API key configured (checked GROQ_API_KEY, CEREBRAS_API_KEY, OPENROUTER_API_KEY, OPENAI_API_KEY, GEMINI_API_KEY) — using static FAQ fallback.",
            flush=True,
        )
    else:
        print("[COPILOT FALLBACK]: All configured LLM providers failed — using static FAQ fallback.", flush=True)

    return None


@app.post("/api/support/chat")
async def support_chat(request: Request, req: SupportChatRequest):
    user_msg = (req.message or "").strip()[:1500]
    if not user_msg:
        raise HTTPException(status_code=400, detail="Empty query.")

    if str(req.context or "").strip().lower() == "storefront_assistant":
        user_dict = _resolve_authenticated_store_user(request, req.user_email)
        require_feature(user_dict["user_id"], "ai_store_assistant", "AI Store Assistant")

    history = _sanitize_copilot_history(req.history)
    user_context = await asyncio.to_thread(_get_copilot_user_context, request)
    system_prompt = build_copilot_system_prompt(user_msg, user_context)

    # Try configured LLM first; gracefully fall back to fast local knowledge responder
    llm_reply = await asyncio.to_thread(_call_configured_llm_sync, system_prompt, history, user_msg)
    if llm_reply:
        return {"reply": llm_reply, "source": "llm"}

    local_reply = _sanitize_copilot_reply(build_local_copilot_reply(user_msg, user_context, history))
    return {"reply": local_reply, "source": "knowledge"}
# ----------------- Main Static Routes -----------------
@app.get("/favicon.ico", include_in_schema=False)
async def site_favicon():
    return Response(content=SUPERSONIC_FAVICON_SVG, media_type="image/svg+xml")

@app.get("/", response_class=HTMLResponse)
async def index_page(request: Request):
    # Custom Storefront Domain Host Routing (Pro feature)
    raw_host = (request.headers.get("x-forwarded-host") or request.headers.get("host") or "").split(",")[0].strip().lower()
    host_only = raw_host.split(":")[0].strip(".")
    if host_only and host_only not in ("zephyr-drive.onrender.com", "localhost", "127.0.0.1") and not host_only.endswith(".onrender.com"):
        def _lookup_custom_domain_handle(h: str) -> Optional[str]:
            cached = _ttl_cache_get(f"cdomain:{h}")
            if cached is not None:
                return cached or None
            c = get_db()
            try:
                cur = c.cursor()
                cur.execute(
                    "SELECT handle FROM creator_stores WHERE LOWER(custom_domain) = LOWER(%s) AND is_published = TRUE LIMIT 1",
                    (h,),
                )
                row = cur.fetchone()
                found = str(row["handle"]).strip().lower() if row and row.get("handle") else ""
                _ttl_cache_set(f"cdomain:{h}", found, ttl_seconds=60.0)
                return found or None
            except Exception:
                return None
            finally:
                c.close()

        matched_handle = await asyncio.to_thread(_lookup_custom_domain_handle, host_only)
        if matched_handle:
            return await public_creator_storefront(request, matched_handle)

    sess = _resolve_server_session_identity(request)
    is_authenticated = bool(sess)
    auth_user_email = str((sess or {}).get("email") or "").strip()
    auth_user_id = str((sess or {}).get("user_id") or auth_user_email or "").strip()

    if is_authenticated:
        plan_ent = await asyncio.to_thread(
            _resolve_page_request_entitlements, request, auth_user_email or auth_user_id
        )
    else:
        plan_ent = serialize_entitlements_payload(compute_user_entitlements(None, []))

    response = render_template(
        "index.html",
        request,
        {
            "supabase_url": SUPABASE_URL,
            "supabase_anon": SUPABASE_ANON_KEY,
            "is_authenticated": is_authenticated,
            "auth_user_email": auth_user_email,
            "auth_user_id": auth_user_id,
            "plan_entitlements": plan_ent,
            "plan": plan_ent,
            "is_founder_admin": bool(_verify_founder_session_strict(request)) if is_authenticated else False,
        },
    )
    return response

def get_highest_active_plan(user_identifier: str, conn) -> str:
    if not user_identifier:
        return "free"
    cursor = conn.cursor()
    target_ids = [user_identifier]

    # Resolve user_id if an email cookie was passed
    try:
        cursor.execute(
            "SELECT user_id FROM users WHERE email = %s OR user_id = %s",
            (user_identifier, user_identifier)
        )
        u_row = cursor.fetchone()
        if u_row:
            uid = u_row["user_id"] if isinstance(u_row, dict) else u_row[0]
            if uid and uid not in target_ids:
                target_ids.append(uid)
    except Exception:
        pass

    placeholders = ", ".join(["%s"] * len(target_ids))
    cursor.execute(
        f"SELECT tier, subscription_end_at FROM user_subscriptions WHERE user_id IN ({placeholders})",
        tuple(target_ids)
    )
    rows = cursor.fetchall()
    tier_weights = {"pro": 4, "plus": 3, "lite": 2, "micro": 1, "free": 0}
    highest_plan = "free"
    current_weight = 0

    for row in rows:
        end_dt = row["subscription_end_at"] if isinstance(row, dict) else row[1]
        if is_sub_active(end_dt):
            t = (row["tier"] if isinstance(row, dict) else row[0] or "free").lower()
            if tier_weights.get(t, 0) > current_weight:
                highest_plan = t
                current_weight = tier_weights[t]

    return highest_plan
@app.get("/api/user/stats")
async def get_user_stats(request: Request, user_id: Optional[str] = None):
    auth_user = _resolve_authenticated_store_user(request, user_id or None)
    user_email = str(auth_user.get("email") or auth_user.get("user_id") or "").strip()

    def _fetch_user_stats_sync(uid_str: str):
        ent = resolve_user_plan_entitlements(uid_str, sync_user_record=False)
        conn = get_db()
        try:
            cursor = conn.cursor()
            ident_keys = _resolve_user_ident_keys(cursor, uid_str)
            cursor.execute("SELECT COALESCE(SUM(size_bytes), 0) AS total_bytes FROM drive_files WHERE LOWER(user_id::text) = ANY(%s)", (ident_keys,))
            row = cursor.fetchone()
            total_bytes = int((row.get("total_bytes") if isinstance(row, dict) else (row[0] if row else 0)) or 0)
            return ent, total_bytes
        finally:
            conn.close()

    ent, total_bytes_used = await asyncio.to_thread(_fetch_user_stats_sync, str(auth_user.get("user_id") or user_email))
    max_gb = int(ent.get("effective_gb") or 5)
    return {
        "used_bytes": float(total_bytes_used),
        "max_bytes": max_gb * 1024 * 1024 * 1024,
        "max_gb": max_gb,
        "plan": ent.get("tier", "free"),
    }


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard_page(request: Request):
    sess = _resolve_server_session_identity(request)
    if not sess:
        _next_target = "/dashboard" + (f"?{request.url.query}" if request.url.query else "")
        return RedirectResponse(url=f"/auth?next={urllib.parse.quote(_next_target, safe='')}", status_code=302)

    user_email = str(sess.get("email") or "").strip()
    user_id = str(sess.get("user_id") or user_email).strip()
    plan_ent = await asyncio.to_thread(_resolve_page_request_entitlements, request, user_id or user_email)
    return render_template("dashboard.html", request, {
        "supabase_url": SUPABASE_URL,
        "supabase_anon": SUPABASE_ANON_KEY,
        "user_email": user_email,
        "auth_user_email": user_email,
        "auth_user_id": user_id,
        "is_authenticated": True,
        "workspace_mode": "vault",
        "plan_entitlements": plan_ent,
        "plan": plan_ent,
        "is_founder_admin": bool(_verify_founder_session_strict(request)),
    })


@app.get("/storefront-manager", response_class=HTMLResponse)
async def storefront_manager_page(request: Request):
    sess = _resolve_server_session_identity(request)
    if not sess:
        _next_target = "/storefront-manager" + (f"?{request.url.query}" if request.url.query else "")
        return RedirectResponse(url=f"/auth?next={urllib.parse.quote(_next_target, safe='')}", status_code=302)

    user_email = str(sess.get("email") or "").strip()
    user_id = str(sess.get("user_id") or user_email).strip()
    plan_ent = await asyncio.to_thread(_resolve_page_request_entitlements, request, user_id or user_email)
    return render_template("dashboard.html", request, {
        "supabase_url": SUPABASE_URL,
        "supabase_anon": SUPABASE_ANON_KEY,
        "user_email": user_email,
        "auth_user_email": user_email,
        "auth_user_id": user_id,
        "is_authenticated": True,
        "workspace_mode": "storefront_manager",
        "plan_entitlements": plan_ent,
        "plan": plan_ent,
        "is_founder_admin": bool(_verify_founder_session_strict(request)),
    })

@app.get("/auth", response_class=HTMLResponse)
async def auth_page(request: Request):
    return render_template("auth.html", request, {"supabase_url": SUPABASE_URL, "supabase_anon": SUPABASE_ANON_KEY})

@app.get("/terms", response_class=HTMLResponse)
async def terms_page(request: Request):
    return render_template("terms.html", request)

@app.get("/privacy", response_class=HTMLResponse)
async def privacy_page(request: Request):
    return render_template("privacy.html", request)

@app.get("/about", response_class=HTMLResponse)
async def about_page(request: Request):
    return render_template("about.html", request)

@app.get("/pricing", response_class=HTMLResponse)
async def pricing_page(request: Request):
    resp = render_template("pricing.html", request)
    resp.headers["Cache-Control"] = "public, max-age=300, stale-while-revalidate=600"
    return resp

@app.get("/branding", response_class=HTMLResponse)
async def branding_page(request: Request):
    plan_ent = await asyncio.to_thread(_resolve_page_request_entitlements, request, "")
    return render_template("branding.html", request, {"plan_entitlements": plan_ent, "plan": plan_ent})

@app.get("/changelog", response_class=HTMLResponse)
async def changelog_page(request: Request):
    return render_template("changelog.html", request)

@app.get("/storefront", response_class=HTMLResponse)
async def storefront_landing_page(request: Request):
    return render_template("storefront_landing.html", request)

@app.get("/studio")
@app.get("/upscaler")
@app.get("/products/ai-studio")
async def legacy_studio_redirect():
    return RedirectResponse(url="/storefront", status_code=302)

@app.get("/products/{slug}", response_class=HTMLResponse)
@app.get("/products/transfer", response_class=HTMLResponse)
async def product_detail_page(request: Request, slug: str = "transfer"):
    if slug == "ai-studio":
        return RedirectResponse(url="/storefront", status_code=302)
    return render_template("product_transfer.html", request, {"active_slug": slug})

@app.get("/security", response_class=HTMLResponse)
@app.get("/whitepaper", response_class=HTMLResponse)
async def security_page(request: Request):
    return render_template("security.html", request)

# --- ZEPHYR PRIVACY DEEP-DIVE PAGES ---
@app.get("/zero-knowledge", response_class=HTMLResponse)
async def zero_knowledge_page(request: Request):
    return render_template("zero_knowledge.html", request)

@app.get("/encryption", response_class=HTMLResponse)
async def encryption_page(request: Request):
    return render_template("encryption.html", request)

@app.get("/burn-on-read", response_class=HTMLResponse)
async def burn_on_read_page(request: Request):
    return render_template("burn_on_read.html", request)

@app.get("/anti-screenshot", response_class=HTMLResponse)
async def anti_screenshot_page(request: Request):
    return render_template("anti_screenshot.html", request)

@app.get("/r2-direct", response_class=HTMLResponse)
async def r2_direct_page(request: Request):
    return render_template("r2_direct.html", request)

@app.get("/contact", response_class=HTMLResponse)
async def contact_page(request: Request):
    return render_template("contact.html", request)

@app.get("/dmca", response_class=HTMLResponse)
async def dmca_page(request: Request):
    return render_template("dmca.html", request)

@app.get("/storefront-policy", response_class=HTMLResponse)
async def storefront_policy_page(request: Request):
    return render_template("storefront_policy.html", request)

@app.get("/physical-product-policy", response_class=HTMLResponse)
async def physical_product_policy_page(request: Request):
    return render_template("physical_product_policy.html", request)

@app.get("/shipping-policy", response_class=HTMLResponse)
async def shipping_policy_page(request: Request):
    return render_template("shipping_policy.html", request)

@app.get("/affiliate-program", response_class=HTMLResponse)
async def affiliate_program_page(request: Request):
    return render_template("affiliate_program.html", request)

@app.get("/referral-program", response_class=HTMLResponse)
async def referral_program_page(request: Request):
    return render_template("referral_program.html", request)

@app.get("/discount-coupons", response_class=HTMLResponse)
async def discount_coupons_page(request: Request):
    return render_template("discount_coupons.html", request)

@app.get("/sign", response_class=HTMLResponse)
async def sign_page(request: Request):
    return render_template("sign.html", request)

# --- ZEPHYR CONTACT PAGE & SUPPORT INQUIRIES API (BREVO POWERED) ---
@app.get("/contact", response_class=HTMLResponse)
async def contact_page(request: Request):
    user_email = (
        request.cookies.get("user_email")
        or request.cookies.get("email")
        or request.cookies.get("zephyr_email")
        or request.cookies.get("auth_email")
        or ""
    )
    if not user_email and hasattr(request, "session"):
        user_email = request.session.get("user_email", "")

    return render_template("contact.html", request, {"user_email": user_email})

@app.post("/api/contact")
async def api_contact_submit(request: Request):
    import json
    import urllib.request
    from fastapi.responses import JSONResponse

    try:
        data = await request.json()
        name = data.get("name", "").strip()
        user_email = data.get("email", "").strip()
        reason = data.get("reason", "General Inquiry").strip()
        user_message = data.get("message", "").strip()

        if not user_email or "@" not in user_email:
            return JSONResponse({"status": "error", "message": "Authentication required. Please sign in to submit a support query."}, status_code=401)

        if not user_message:
            return JSONResponse({"status": "error", "message": "Message content cannot be empty."}, status_code=400)

        # 1. Save query to vault.db
        try:
            conn = get_db()
            cursor = conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS contact_inquiries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT,
                    email TEXT,
                    reason TEXT,
                    message TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            cursor.execute(
                "INSERT INTO contact_inquiries (name, email, reason, message) VALUES (?, ?, ?, ?)",
                (name, user_email, reason, user_message)
            )
            conn.commit()
            conn.close()
        except Exception as db_err:
            print(f"[Contact DB Error] {db_err}")

        # 2. Dispatch to priyamrana069@gmail.com via Brevo API
        active_brevo_key = os.getenv("BREVO_API_KEY") or globals().get("brevo_api_key", "")
        active_sender = os.getenv("SENDER_EMAIL") or globals().get("sender_email", "priyamrana069@gmail.com")

        html_content = f"""
        <div style="font-family: Arial, sans-serif; max-width: 600px; padding: 25px; background: #070913; color: #f8fafc; border-radius: 16px; border: 1px solid #38bdf8;">
            <h2 style="color: #38bdf8; margin-top: 0;">New User Query on Zephyr Drive</h2>
            <p style="font-size: 14px; margin: 6px 0;"><strong>Sender Name:</strong> {name or 'N/A'}</p>
            <p style="font-size: 14px; margin: 6px 0;"><strong>Verified Account Email:</strong> <a href="mailto:{user_email}" style="color: #818cf8;">{user_email}</a></p>
            <p style="font-size: 14px; margin: 6px 0;"><strong>Reason / Topic:</strong> {reason}</p>
            <hr style="border: none; border-top: 1px solid #1e293b; margin: 18px 0;" />
            <h4 style="color: #94a3b8; font-size: 12px; text-transform: uppercase; margin-bottom: 8px;">Message:</h4>
            <div style="background: #030408; padding: 16px; border-radius: 10px; border: 1px solid #1e293b; line-height: 1.6; white-space: pre-wrap; font-size: 13px;">{user_message}</div>
            <p style="font-size: 12px; color: #64748b; margin-top: 20px;">You can hit Reply in Gmail to respond straight to {user_email}. SLA: 24 hours.</p>
        </div>
        """

        brevo_payload = {
            "sender": {"name": "Zephyr Inquiries", "email": active_sender},
            "to": [{"email": "priyamrana069@gmail.com", "name": "Priyam Rana"}],
            "replyTo": {"email": user_email, "name": name or user_email},
            "subject": f"🔔 Zephyr Query: [{reason}] from {name or user_email}",
            "htmlContent": html_content
        }

        req_data = json.dumps(brevo_payload).encode("utf-8")
        http_req = urllib.request.Request(
            "https://api.brevo.com/v3/smtp/email",
            data=req_data,
            headers={
                "api-key": active_brevo_key,
                "Content-Type": "application/json",
                "Accept": "application/json"
            },
            method="POST"
        )

        with urllib.request.urlopen(http_req, timeout=15) as response:
            pass

        return JSONResponse({
            "status": "success",
            "message": "Your query has been submitted successfully. You will receive a response within 24 hours at your email address."
        })

    except Exception as e:
        print(f"[Contact API Error via Brevo] {e}")
        return JSONResponse({"status": "error", "message": f"Failed to dispatch inquiry: {str(e)}"}, status_code=500)
    
# ----------------- Pay-to-Unlock Escrow API -----------------
@app.get("/api/paywall/check-email")
@app.get("/api/paywall/check-buyer")
async def check_paywall_email(share_id: str = Query(...), email: str = Query(...)):
    clean_email = email.strip().lower()
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT access_token, payment_status, buyer_password, permanent_password 
        FROM paywall_purchases 
        WHERE share_id = %s AND LOWER(buyer_email) = %s AND payment_status = 'paid'
    """, (share_id, clean_email))
    row = cursor.fetchone()
    conn.close()

    if row:
        pwd = row.get("buyer_password") or row.get("permanent_password")
        return {
            "has_paid": True,
            "email": clean_email,
            "has_password": bool(pwd)
        }
    return {"has_paid": False, "email": clean_email, "has_password": False}

@app.post("/api/create-share")
async def create_share(payload: CreateShareRequest, request: Request):
    # Enforce sign-in: guests cannot create transfers
    user_auth = (
        getattr(payload, "user_id", None)
        or request.cookies.get("user_email")
        or request.cookies.get("email")
        or request.cookies.get("zephyr_email")
        or request.cookies.get("auth_email")
    )
    if not user_auth:
        raise HTTPException(status_code=401, detail="Authentication required. Please sign in to initiate transfers.")

    conn = get_db()
    cursor = conn.cursor()
    user_tier = "free"
    
    if payload.user_id:
        cursor.execute("SELECT tier, plan_price, subscription_end_at, storage_quota_bytes FROM users WHERE user_id = %s", (payload.user_id,))
        user_row = cursor.fetchone()
        if user_row:
            user_tier, _, _ = resolve_user_tier(user_row)

    max_mb = PLAN_CONFIG.get(user_tier, {}).get("single_mb", 2048)
    file_list = payload.files or []
    
    if payload.filename and payload.filename != "Zephyr_Transfer":
        main_filename = payload.filename
    else:
        if file_list:
            main_filename = f"{len(file_list)} items package" if len(file_list) > 1 else file_list[0].filename
        else:
            main_filename = "Shared File"
            
    total_batch_mb = sum(f.filesize_mb for f in file_list) if file_list else (payload.filesize_mb or 0.0)

    if total_batch_mb > max_mb:
        conn.close()
        raise HTTPException(status_code=400, detail=f"Files exceed the {max_mb} MB single-transfer limit for your {user_tier.upper()} plan.")

    created_at = datetime.utcnow()
    expires_at = created_at + timedelta(days=36500) if payload.expiry_hours == 0 else created_at + timedelta(hours=payload.expiry_hours)
    share_id = uuid.uuid4().hex[:8]
    primary_s3_key = f"transfers/{share_id}/{main_filename}"
    password_hash = hashlib.sha256(payload.password.encode()).hexdigest() if payload.password else None

    cursor.execute("""
        INSERT INTO shares (
            id, filename, filesize_mb, s3_key, password_hash, expiry_hours, 
            max_downloads, created_at, expires_at, downloads, user_id, 
            is_paywalled, unlock_price, paywall_creator_id, message
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, 0, %s, %s, %s, %s, %s)
    """, (
        share_id, main_filename, total_batch_mb, primary_s3_key, password_hash, 
        payload.expiry_hours, payload.max_downloads, created_at, expires_at, 
        payload.user_id, payload.is_paywalled, payload.unlock_price, payload.user_id, payload.message
    ))

    if file_list:
        batch_rows = [
            (share_id, f.filename, f.filesize_mb, f"transfers/{share_id}/{f.filename}")
            for f in file_list
        ]
        cursor.executemany("""
            INSERT INTO share_files (share_id, filename, filesize_mb, s3_key)
            VALUES (%s, %s, %s, %s)
        """, batch_rows)
    else:
        cursor.execute("""
            INSERT INTO share_files (share_id, filename, filesize_mb, s3_key)
            VALUES (%s, %s, %s, %s)
        """, (share_id, main_filename, total_batch_mb, primary_s3_key))

    conn.commit()
    conn.close()

    return {"share_id": share_id, "expires_at": expires_at.isoformat()}

@app.post("/api/upload-file/{share_id}")
async def upload_file_direct(
    share_id: str, 
    request: Request, 
    filename: Optional[str] = Query(None)
):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM shares WHERE id = %s", (share_id,))
    row = cursor.fetchone()

    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="Vault transfer record not found.")

    target_name = (filename or row["filename"]).strip()
    target_s3_key = f"transfers/{share_id}/{target_name}"

    file_bytes = await request.body()
    # --- SECURITY LOCK: Strictly enforce active single-transfer limits ---
    user_email = (
        request.cookies.get("user_email")
        or request.cookies.get("email")
        or request.cookies.get("zephyr_email")
        or request.cookies.get("auth_email")
        or ""
    )
    if not user_email and hasattr(request, "session"):
        user_email = request.session.get("user_email", "")
    
    # 1. Fetch true active plan (Ignoring expired)
    try:
        true_active_plan = get_highest_active_plan(user_email, conn)
    except Exception:
        true_active_plan = "free"

    # 2. Map true plan to exact transfer limits
    transfer_limits_gb = {"pro": 200, "plus": 80, "lite": 50, "micro": 25, "free": 2}
    max_transfer_gb = transfer_limits_gb.get(true_active_plan, 2)
    max_transfer_bytes = max_transfer_gb * 1024 * 1024 * 1024

    # 3. Reject if the incoming file exceeds the strict limit
    if len(file_bytes) > max_transfer_bytes:
        conn.close()
        raise HTTPException(
            status_code=413, 
            detail=f"Transfer limit exceeded. Your {true_active_plan.title()} plan allows a maximum of {max_transfer_gb} GB per file."
        )
    # --- END SECURITY LOCK ---
    content_type = request.headers.get("content-type")
    if not content_type or content_type == "application/octet-stream":
        guessed, _ = mimetypes.guess_type(target_name)
        content_type = guessed or "application/octet-stream"

    s3_client.put_object(
        Bucket=R2_BUCKET_NAME,
        Key=target_s3_key,
        Body=file_bytes,
        ContentType=content_type
    )

    cursor.execute("SELECT id FROM share_files WHERE share_id = %s AND filename = %s", (share_id, target_name))
    exists = cursor.fetchone()
    if not exists:
        filesize_mb = round(len(file_bytes) / (1024 * 1024), 2)
        cursor.execute("""
            INSERT INTO share_files (share_id, filename, filesize_mb, s3_key)
            VALUES (%s, %s, %s, %s)
        """, (share_id, target_name, filesize_mb, target_s3_key))
        conn.commit()

    conn.close()
    return {"status": "success", "share_id": share_id, "filename": target_name}

@app.get("/api/share-details/{share_id}")
async def get_share_details(share_id: str):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM shares WHERE id = %s", (share_id,))
    row = cursor.fetchone()

    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="File share expired or purged.")

    cursor.execute("SELECT filename, filesize_mb FROM share_files WHERE share_id = %s ORDER BY id ASC", (share_id,))
    file_rows = cursor.fetchall()
    conn.close()

    items = [
        {"filename": r["filename"], "filesize_mb": float(r["filesize_mb"])} 
        for r in file_rows
    ] if file_rows else [{"filename": row["filename"], "filesize_mb": float(row["filesize_mb"])}]

    return {
        "share_id": row["id"],
        "filename": row["filename"],
        "filesize_mb": float(row["filesize_mb"]),
        "has_password": bool(row["password_hash"]),
        "is_paywalled": bool(row.get("is_paywalled", False)),
        "unlock_price": float(row.get("unlock_price", 0.00) or 0.00),
        "files": items
    }

# ----------------- Save Indian Bank Account Payout Details -----------------
@app.post("/api/payouts/save-indian-bank")
async def save_indian_bank(payload: IndianBankPayoutRequest):
    if not payload.user_id or not payload.account_number or not payload.ifsc:
        raise HTTPException(status_code=400, detail="Account Number and IFSC are required.")

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        UPDATE users 
        SET payout_country = 'IN',
            payout_method = 'indian_bank',
            bank_account_holder = %s,
            bank_name = %s,
            bank_account_number = %s,
            bank_ifsc = %s,
            upi_id = %s
        WHERE user_id = %s
    """, (
        payload.account_holder.strip(),
        payload.bank_name.strip(),
        payload.account_number.strip(),
        payload.ifsc.strip().upper(),
        payload.upi_id.strip() if payload.upi_id else None,
        payload.user_id
    ))
    conn.commit()
    conn.close()
    return {"status": "success", "message": "Indian bank payout details saved successfully."}

def _convert_usd_to_inr(price_usd: float) -> float:
    rate = 85.0
    try:
        fx_req = urllib.request.Request(
            "https://open.er-api.com/v6/latest/USD",
            headers={"Accept": "application/json"},
            method="GET",
        )
        with urllib.request.urlopen(fx_req, timeout=4) as resp:
            fx_data = json.loads(resp.read().decode("utf-8"))
        inr_rate = (fx_data.get("rates") or {}).get("INR")
        if inr_rate and float(inr_rate) > 10:
            rate = float(inr_rate)
    except Exception:
        pass
    return round(max(1.0, price_usd * rate), 2)


def _get_public_base_url(request: Request) -> str:
    env_base = os.getenv("BASE_URL", "").strip()
    if env_base:
        base_url = env_base.rstrip("/")
    else:
        xf_proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
        xf_host = (request.headers.get("x-forwarded-host") or request.headers.get("host") or "").split(",")[0].strip()
        if xf_host:
            scheme = "https" if (xf_proto == "https" or "onrender.com" in xf_host) else (xf_proto or request.url.scheme or "https")
            base_url = f"{scheme}://{xf_host}".rstrip("/")
        else:
            base_url = str(request.base_url).rstrip("/")
    if "onrender.com" in base_url and base_url.startswith("http://"):
        base_url = "https://" + base_url[len("http://"):]
    return base_url


@app.post("/api/paywall/initiate")
async def initiate_paywall_checkout(payload: InitiatePaywallRequest, request: Request):
    buyer = payload.buyer_email.lower().strip()
    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT s.*,
               u.stripe_account_id,
               u.payout_method,
               u.payout_details,
               u.stripe_payouts_enabled,
               u.cashfree_active, u.cashfree_vendor_id, u.cashfree_label, u.cashfree_upi, u.cashfree_bank_last4,
               u.paypal_active, u.paypal_email, u.paypal_payer_id,
               u.wise_active, u.wise_handle,
               u.email AS creator_email_joined,
               u.bank_account_number,
               u.upi_id
        FROM shares s
        LEFT JOIN users u ON s.paywall_creator_id::text = u.user_id::text
        WHERE s.id::text = %s::text AND s.is_paywalled = TRUE
    """, (payload.share_id,))
    share = cursor.fetchone()

    if not share:
        conn.close()
        raise HTTPException(status_code=404, detail="Paywalled transfer session not found.")

    if share.get("paywall_creator_id") or (share.get("payout_method") and share.get("stripe_payouts_enabled") == 1):
        payout_user = {
            "email": share.get("creator_email_joined") or "",
            "payout_method": share.get("payout_method"),
            "payout_details": share.get("payout_details"),
            "stripe_payouts_enabled": share.get("stripe_payouts_enabled"),
            "cashfree_active": share.get("cashfree_active"),
            "cashfree_vendor_id": share.get("cashfree_vendor_id"),
            "cashfree_label": share.get("cashfree_label"),
            "cashfree_upi": share.get("cashfree_upi"),
            "cashfree_bank_last4": share.get("cashfree_bank_last4"),
            "paypal_active": share.get("paypal_active"),
            "paypal_email": share.get("paypal_email"),
            "paypal_payer_id": share.get("paypal_payer_id"),
            "wise_active": share.get("wise_active"),
            "wise_handle": share.get("wise_handle"),
        }
    else:
        cursor.execute("""
            SELECT email, payout_method, payout_details, stripe_payouts_enabled,
                   cashfree_active, cashfree_vendor_id, cashfree_label, cashfree_upi, cashfree_bank_last4,
                   paypal_active, paypal_email, paypal_payer_id,
                   wise_active, wise_handle
            FROM users
            WHERE (payout_method IS NOT NULL AND stripe_payouts_enabled = 1)
               OR cashfree_active = TRUE
               OR paypal_active = TRUE
            LIMIT 1
        """)
        payout_user = cursor.fetchone()

    pw_rails = get_seller_active_payout_rails(payout_user or {})
    has_stripe = bool(share.get("stripe_account_id"))
    has_linked = bool(
        share.get("bank_account_number")
        or share.get("upi_id")
        or pw_rails["cashfree_active"]
        or pw_rails["paypal_active"]
        or (payout_user and payout_user.get("payout_method") in ("cashfree", "paypal", "qr", "upi"))
    )

    if not has_stripe and not has_linked:
        conn.close()
        raise HTTPException(
            status_code=400,
            detail="Creator has not linked a payout account yet."
        )

    cursor.execute("""
        SELECT access_token, buyer_password, permanent_password
        FROM paywall_purchases
        WHERE share_id = %s AND LOWER(buyer_email) = %s AND payment_status = 'paid'
    """, (payload.share_id, buyer))
    existing = cursor.fetchone()

    if existing:
        conn.close()
        return {
            "status": "already_paid",
            "message": "You have already purchased lifetime access for this file! Enter your permanent password to unlock."
        }

    access_token = f"pwtk_{secrets.token_hex(20)}"
    price_usd = round(float(share.get("unlock_price") or 0.00), 2)
    price_cents = int(round(price_usd * 100))
    gateway_fee_cents = int(price_cents * 0.035) + 30

    base_url = _get_public_base_url(request)
    success_url = f"{base_url}/share/{payload.share_id}?paid=true&email={urllib.parse.quote(buyer)}&token={access_token}"
    cancel_url = f"{base_url}/share/{payload.share_id}"
    tx_ref = f"ZP{uuid.uuid4().hex[:8].upper()}"

    legacy_method = str((payout_user.get("payout_method") if payout_user else "") or "").strip().lower()
    requested_gw = str(payload.gateway or "").strip().lower()
    if requested_gw == "cashfree":
        if not pw_rails["cashfree_active"]:
            conn.close()
            raise HTTPException(status_code=400, detail="This creator has not enabled Cashfree (INR / UPI) payouts.")
        payout_method = "cashfree"
    elif requested_gw == "paypal":
        if not pw_rails["paypal_active"]:
            conn.close()
            raise HTTPException(status_code=400, detail="This creator has not enabled PayPal (USD) payouts.")
        payout_method = "paypal"
    elif pw_rails["cashfree_active"] and legacy_method == "cashfree":
        payout_method = "cashfree"
    elif pw_rails["paypal_active"] and legacy_method == "paypal":
        payout_method = "paypal"
    elif pw_rails["cashfree_active"]:
        payout_method = "cashfree"
    elif pw_rails["paypal_active"]:
        payout_method = "paypal"
    else:
        payout_method = legacy_method

    payout_details_raw = payout_user.get("payout_details") if payout_user else "{}"
    try:
        details = json.loads(payout_details_raw) if payout_details_raw else {}
    except Exception:
        details = {}
    if payout_method == "paypal":
        if pw_rails.get("paypal_email") and not details.get("paypal_email"):
            details["paypal_email"] = pw_rails["paypal_email"]
        if pw_rails.get("paypal_payer_id") and not details.get("paypal_payer_id"):
            details["paypal_payer_id"] = pw_rails["paypal_payer_id"]
    elif payout_method == "cashfree":
        if pw_rails.get("cashfree_vendor_id") and not details.get("cashfree_vendor_id"):
            details["cashfree_vendor_id"] = pw_rails["cashfree_vendor_id"]

    holder_name = details.get("account_holder", "Creator")
    creator_email = payout_user.get("email", "") if payout_user else ""
    file_label = share.get("filename") or "Secure Deliverable"

    # CASE 1: PAYPAL ORDERS V2 (GLOBAL — DIRECT TO CREATOR'S VERIFIED PAYPAL)
    if payout_method == "paypal":
        cfg = _paypal_config()
        if not cfg["client_id"] or not cfg["client_secret"]:
            conn.close()
            raise HTTPException(status_code=500, detail="PayPal credentials are not configured on the server.")

        paypal_email = str(details.get("paypal_email") or "").strip()
        paypal_payer_id = str(details.get("paypal_payer_id") or "").strip()
        payee_obj = {}
        if paypal_email and "@" in paypal_email:
            payee_obj["email_address"] = paypal_email
        elif len(paypal_payer_id) == 13:
            payee_obj["merchant_id"] = paypal_payer_id

        purchase_unit = {
            "reference_id": tx_ref,
            "description": f"Unlock: {file_label}"[:120],
            "amount": {
                "currency_code": "USD",
                "value": f"{max(1.0, price_usd):.2f}",
            },
        }
        if payee_obj:
            purchase_unit["payee"] = payee_obj

        order_payload = {
            "intent": "CAPTURE",
            "purchase_units": [purchase_unit],
            "application_context": {
                "brand_name": "Zephyr Drive",
                "landing_page": "LOGIN",
                "user_action": "PAY_NOW",
                "return_url": f"{base_url}/api/paywall/paypal/capture?tx_ref={urllib.parse.quote(tx_ref)}",
                "cancel_url": cancel_url,
            },
        }

        try:
            app_token = _get_paypal_app_token(cfg)
            order_req = urllib.request.Request(
                f"{cfg['api_base']}/v2/checkout/orders",
                data=json.dumps(order_payload).encode("utf-8"),
                headers={
                    "Authorization": f"Bearer {app_token}",
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "PayPal-Request-Id": tx_ref,
                },
                method="POST",
            )
            with urllib.request.urlopen(order_req, timeout=20) as resp:
                order_data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            conn.close()
            err_body = e.read().decode("utf-8", errors="ignore")
            raise HTTPException(status_code=400, detail=f"PayPal Order Error: {err_body[:240]}")
        except Exception as e:
            conn.close()
            raise HTTPException(status_code=502, detail=f"Could not create PayPal checkout: {str(e)}")

        approve_url = ""
        for link in order_data.get("links") or []:
            if link.get("rel") in ("approve", "payer-action"):
                approve_url = link.get("href") or ""
                break

        if not approve_url:
            conn.close()
            raise HTTPException(status_code=502, detail="PayPal did not return a checkout approval URL.")

        try:
            cursor.execute(
                "INSERT INTO paywall_purchases (share_id, buyer_email, access_token, amount_paid, payment_status, stripe_session_id) VALUES (%s, %s, %s, %s, 'pending', %s)",
                (payload.share_id, buyer, access_token, price_usd, tx_ref)
            )
            cursor.execute(
                "INSERT INTO escrow_payment_sessions (tx_ref, file_id, creator_email, amount, currency, payout_method, payment_status) VALUES (%s, %s, %s, %s, 'USD', 'paypal', 'PENDING')",
                (tx_ref, payload.share_id, creator_email, price_usd)
            )
            conn.commit()
        except Exception as e:
            conn.rollback()
            conn.close()
            raise HTTPException(status_code=500, detail=f"Failed to record PayPal checkout: {str(e)}")
        finally:
            conn.close()

        return {
            "status": "checkout_ready",
            "mode": "checkout_redirect",
            "provider": "paypal",
            "checkout_url": approve_url,
            "url": approve_url,
            "access_token": access_token,
            "tx_ref": tx_ref,
        }

    # CASE 2: CASHFREE EASY SPLIT (INDIA — 100% DIRECT SPLIT TO CREATOR VENDOR ID)
    if payout_method == "cashfree":
        cfg = _cashfree_config()
        if not cfg["app_id"] or not cfg["secret_key"]:
            conn.close()
            raise HTTPException(status_code=500, detail="Cashfree credentials are not configured on the server.")

        vendor_id = str(details.get("cashfree_vendor_id") or "").strip()
        if not vendor_id:
            conn.close()
            raise HTTPException(status_code=400, detail="Creator Cashfree vendor ID is missing. Please reconnect Cashfree.")

        price_inr = _convert_usd_to_inr(price_usd)

        cf_order_payload = {
            "order_id": tx_ref,
            "order_amount": price_inr,
            "order_currency": "INR",
            "order_note": f"Zephyr Paywall Unlock: {file_label}"[:180],
            "customer_details": {
                "customer_id": f"buyer_{tx_ref}",
                "customer_name": buyer.split("@")[0][:60] or "Zephyr Buyer",
                "customer_email": buyer if "@" in buyer else "buyer@zephyrdrive.com",
                "customer_phone": "9999999999",
            },
            "order_meta": {
                "return_url": f"{base_url}/api/paywall/cashfree/verify?tx_ref={urllib.parse.quote(tx_ref)}&order_id={{order_id}}",
            },
            "order_splits": [
                {
                    "vendor_id": vendor_id,
                    "amount": price_inr,
                }
            ],
        }

        cf_req = urllib.request.Request(
            f"{cfg['api_base']}/orders",
            data=json.dumps(cf_order_payload).encode("utf-8"),
            headers={
                "x-api-version": cfg["api_version"],
                "x-client-id": cfg["app_id"],
                "x-client-secret": cfg["secret_key"],
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method="POST",
        )

        try:
            with urllib.request.urlopen(cf_req, timeout=20) as resp:
                cf_data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            conn.close()
            raw_err = e.read().decode("utf-8", errors="ignore")
            try:
                err_msg = json.loads(raw_err).get("message") or raw_err
            except Exception:
                err_msg = raw_err
            raise HTTPException(status_code=400, detail=f"Cashfree Order Error: {err_msg}")
        except Exception as e:
            conn.close()
            raise HTTPException(status_code=502, detail=f"Could not reach Cashfree checkout API: {str(e)}")

        payment_session_id = cf_data.get("payment_session_id")
        if not payment_session_id:
            conn.close()
            raise HTTPException(status_code=502, detail="Cashfree did not return a payment_session_id.")

        try:
            cursor.execute(
                "INSERT INTO paywall_purchases (share_id, buyer_email, access_token, amount_paid, payment_status, stripe_session_id) VALUES (%s, %s, %s, %s, 'pending', %s)",
                (payload.share_id, buyer, access_token, price_usd, tx_ref)
            )
            cursor.execute(
                "INSERT INTO escrow_payment_sessions (tx_ref, file_id, creator_email, amount, currency, payout_method, payment_status) VALUES (%s, %s, %s, %s, 'INR', 'cashfree', 'PENDING')",
                (tx_ref, payload.share_id, creator_email, price_inr)
            )
            conn.commit()
        except Exception as e:
            conn.rollback()
            conn.close()
            raise HTTPException(status_code=500, detail=f"Failed to record Cashfree checkout: {str(e)}")
        finally:
            conn.close()

        return {
            "status": "checkout_ready",
            "mode": "cashfree_checkout",
            "provider": "cashfree",
            "cashfree_env": "production" if cfg["env"] in ("prod", "production", "live") else "sandbox",
            "payment_session_id": payment_session_id,
            "order_id": cf_data.get("order_id", tx_ref),
            "access_token": access_token,
            "tx_ref": tx_ref,
            "amount_inr": price_inr,
        }

    # LEGACY CASE 3: 1ST USER UPLOADED QR OR ENTERED UPI ID
    if payout_method in ("qr", "upi"):
        cursor.execute(
            "INSERT INTO paywall_purchases (share_id, buyer_email, access_token, amount_paid, payment_status, stripe_session_id) VALUES (%s, %s, %s, %s, 'pending', %s)",
            (payload.share_id, buyer, access_token, price_usd, tx_ref)
        )
        cursor.execute(
            "INSERT INTO escrow_payment_sessions (tx_ref, file_id, creator_email, amount, currency, payout_method, payment_status) VALUES (%s, %s, %s, %s, 'INR', %s, 'PENDING')",
            (tx_ref, payload.share_id, creator_email, price_usd, payout_method)
        )
        conn.commit()
        conn.close()

        if payout_method == "qr":
            return {
                "status": "checkout_ready",
                "mode": "flash_qr",
                "tx_ref": tx_ref,
                "file_id": payload.share_id,
                "amount": price_usd,
                "holder_name": holder_name,
                "qr_image": details.get("qr_image_data", ""),
                "success_url": success_url,
                "access_token": access_token
            }
        else:
            params = {
                "pa": details.get("upi_id", ""),
                "pn": holder_name,
                "am": f"{price_usd:.2f}",
                "cu": "INR",
                "tn": f"Zephyr {tx_ref}"
            }
            return {
                "status": "checkout_ready",
                "mode": "flash_upi",
                "tx_ref": tx_ref,
                "file_id": payload.share_id,
                "amount": price_usd,
                "holder_name": holder_name,
                "upi_id": details.get("upi_id", ""),
                "upi_uri": f"upi://pay?{urllib.parse.urlencode(params)}",
                "success_url": success_url,
                "access_token": access_token
            }

    # LEGACY CASE 4: BANK TRANSFER (Fallback to Secure Stripe Redirect)
    if not stripe.api_key:
        conn.close()
        raise HTTPException(
            status_code=400,
            detail="Creator must connect a verified PayPal or Cashfree payout account to accept Pay-to-Unlock payments."
        )

    try:
        session_args = {
            "customer_email": buyer,
            "line_items": [
                {
                    "price_data": {
                        "currency": "usd",
                        "product_data": {"name": f"Unlock: {file_label}"},
                        "unit_amount": price_cents
                    },
                    "quantity": 1
                },
                {
                    "price_data": {
                        "currency": "usd",
                        "product_data": {"name": "Payment Gateway Processing Fee"},
                        "unit_amount": gateway_fee_cents
                    },
                    "quantity": 1
                }
            ],
            "mode": "payment",
            "success_url": success_url + "&session_id={CHECKOUT_SESSION_ID}",
            "cancel_url": cancel_url,
            "metadata": {
                "access_token": access_token,
                "buyer_email": buyer,
                "share_id": payload.share_id,
                "escrow_unlock": "true",
                "tx_ref": tx_ref
            }
        }
        session = stripe.checkout.Session.create(**session_args)

        cursor.execute(
            "INSERT INTO paywall_purchases (share_id, buyer_email, access_token, amount_paid, payment_status, stripe_session_id) VALUES (%s, %s, %s, %s, 'pending', %s)",
            (payload.share_id, buyer, access_token, price_usd, session.id)
        )
        conn.commit()
        conn.close()

        return {
            "status": "checkout_ready",
            "checkout_url": session.url,
            "url": session.url,
            "access_token": access_token,
            "mode": "checkout_redirect"
        }
    except Exception as e:
        conn.rollback()
        conn.close()
        raise HTTPException(status_code=500, detail=str(e))


def _finalize_paywall_purchase(tx_ref: str, provider_ref: str):
    conn = get_db()
    conn.rollback()
    cursor = conn.cursor()
    try:
        cursor.execute("""
            UPDATE paywall_purchases
            SET payment_status = 'paid'
            WHERE stripe_session_id = %s
            RETURNING share_id, buyer_email, access_token
        """, (tx_ref,))
        row = cursor.fetchone()
        unlock_token = (row.get("access_token") if row else None) or f"unlock_{uuid.uuid4().hex}"
        cursor.execute("""
            UPDATE escrow_payment_sessions
            SET payment_status = 'PAID',
                utr_number = %s,
                unlocked_token = %s
            WHERE tx_ref = %s
        """, (provider_ref, unlock_token, tx_ref))
        conn.commit()
        return row
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


@app.get("/api/paywall/paypal/capture")
async def capture_paywall_paypal(request: Request, tx_ref: str = "", token: str = "", PayerID: str = ""):
    base_url = _get_public_base_url(request)
    if not tx_ref or not token:
        return RedirectResponse(url=f"{base_url}/?payment_error=missing_paypal_params")

    cfg = _paypal_config()
    try:
        app_token = _get_paypal_app_token(cfg)
        cap_req = urllib.request.Request(
            f"{cfg['api_base']}/v2/checkout/orders/{urllib.parse.quote(token)}/capture",
            data=b"{}",
            headers={
                "Authorization": f"Bearer {app_token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method="POST",
        )
        with urllib.request.urlopen(cap_req, timeout=20) as resp:
            cap_data = json.loads(resp.read().decode("utf-8"))
    except Exception as e:
        return RedirectResponse(url=f"{base_url}/?payment_error={urllib.parse.quote(str(e)[:140])}")

    if cap_data.get("status") != "COMPLETED":
        return RedirectResponse(url=f"{base_url}/?payment_error=paypal_not_completed")

    capture_id = token
    try:
        captures = cap_data["purchase_units"][0]["payments"]["captures"]
        if captures and captures[0].get("id"):
            capture_id = captures[0]["id"]
    except Exception:
        pass

    purchase = _finalize_paywall_purchase(tx_ref, capture_id)
    if not purchase:
        return RedirectResponse(url=f"{base_url}/?payment_error=purchase_not_found")

    share_id = purchase["share_id"]
    buyer_email = purchase["buyer_email"]
    access_token = purchase["access_token"]
    return RedirectResponse(
        url=f"{base_url}/share/{urllib.parse.quote(str(share_id))}?paid=true&email={urllib.parse.quote(buyer_email)}&token={urllib.parse.quote(access_token)}&session_id={urllib.parse.quote(tx_ref)}"
    )


@app.get("/api/paywall/cashfree/verify")
async def verify_paywall_cashfree(request: Request, tx_ref: str = "", order_id: str = ""):
    base_url = _get_public_base_url(request)
    cf_order_id = (order_id or tx_ref).strip()
    if not cf_order_id:
        return RedirectResponse(url=f"{base_url}/?payment_error=missing_cashfree_order")

    cfg = _cashfree_config()
    verify_req = urllib.request.Request(
        f"{cfg['api_base']}/orders/{urllib.parse.quote(cf_order_id)}",
        headers={
            "x-api-version": cfg["api_version"],
            "x-client-id": cfg["app_id"],
            "x-client-secret": cfg["secret_key"],
            "Accept": "application/json",
        },
        method="GET",
    )

    try:
        with urllib.request.urlopen(verify_req, timeout=20) as resp:
            order_data = json.loads(resp.read().decode("utf-8"))
    except Exception as e:
        return RedirectResponse(url=f"{base_url}/?payment_error={urllib.parse.quote(str(e)[:140])}")

    if order_data.get("order_status") != "PAID":
        return RedirectResponse(
            url=f"{base_url}/?payment_error=cashfree_{urllib.parse.quote(str(order_data.get('order_status') or 'UNPAID'))}"
        )

    provider_ref = str(order_data.get("cf_order_id") or cf_order_id)
    purchase = _finalize_paywall_purchase(tx_ref or cf_order_id, provider_ref)
    if not purchase:
        return RedirectResponse(url=f"{base_url}/?payment_error=purchase_not_found")

    share_id = purchase["share_id"]
    buyer_email = purchase["buyer_email"]
    access_token = purchase["access_token"]
    return RedirectResponse(
        url=f"{base_url}/share/{urllib.parse.quote(str(share_id))}?paid=true&email={urllib.parse.quote(buyer_email)}&token={urllib.parse.quote(access_token)}&session_id={urllib.parse.quote(tx_ref or cf_order_id)}"
    )
# ----------------- Stripe Checkout Session Verification -----------------
@app.post("/api/paywall/verify-session")
async def verify_stripe_checkout_session(
    request: Request,
    session_id: Optional[str] = Query(None), 
    share_id: Optional[str] = Query(None),
    email: Optional[str] = Query(None),
    token: Optional[str] = Query(None)
):
    req_session_id = session_id
    req_share_id = share_id
    req_email = email
    req_token = token

    try:
        body = await request.json()
        if isinstance(body, dict):
            if req_share_id and req_token:
                conn_chk = get_db()
                try:
                    cur_chk = conn_chk.cursor()
                    cur_chk.execute(
                        "SELECT payment_status, permanent_password, buyer_email FROM paywall_purchases WHERE share_id = %s AND access_token = %s",
                        (req_share_id, req_token)
                    )
                    pw_row = cur_chk.fetchone()
                    if pw_row and (pw_row.get("payment_status") if isinstance(pw_row, dict) else pw_row[0]) == "paid":
                        perm_pass = (pw_row.get("permanent_password") if isinstance(pw_row, dict) else pw_row[1]) or f"ZP-{secrets.token_hex(4).upper()}"
                        cur_chk.execute(
                            "UPDATE paywall_purchases SET permanent_password = %s WHERE share_id = %s AND access_token = %s",
                            (perm_pass, req_share_id, req_token)
                        )
                        conn_chk.commit()
                        buyer_mail = (pw_row.get("buyer_email") if isinstance(pw_row, dict) else pw_row[2]) or req_email or ""
                        return {"status": "paid", "verified": True, "email": buyer_mail, "buyer_email": buyer_mail, "token": req_token, "access_token": req_token, "permanent_password": perm_pass, "has_password": True}
                finally:
                    conn_chk.close()

            req_session_id = body.get("session_id") or req_session_id
            req_share_id = body.get("share_id") or req_share_id
            req_token = body.get("token") or req_token
            req_email = body.get("email") or req_email
    except Exception:
        pass

    if not req_share_id:
        raise HTTPException(status_code=400, detail="share_id is required.")

    conn = get_db()
    cursor = conn.cursor()

    if req_session_id and str(req_session_id).startswith("cs_") and stripe.api_key:
        try:
            stripe_session = stripe.checkout.Session.retrieve(req_session_id)
            if stripe_session.payment_status in ['paid', 'complete']:
                cd = stripe_session.get("customer_details") or {}
                cust_email = (
                    cd.get("email") 
                    or stripe_session.get("customer_email") 
                    or (stripe_session.get("metadata", {}) or {}).get("buyer_email") 
                    or ""
                ).strip().lower()

                cursor.execute("""
                    UPDATE paywall_purchases 
                    SET payment_status = 'paid', 
                        unlocked_at = COALESCE(unlocked_at, CURRENT_TIMESTAMP),
                        buyer_email = COALESCE(NULLIF(%s, ''), buyer_email)
                    WHERE stripe_session_id = %s OR access_token = %s
                """, (cust_email, req_session_id, req_token))
                conn.commit()
        except Exception as e:
            print(f"[SESSION RETRIEVE NOTICE]: {e}", flush=True)

    cursor.execute("""
        SELECT p.id, p.buyer_email, p.buyer_password, p.permanent_password, p.payment_status, p.access_token, s.filename 
        FROM paywall_purchases p
        JOIN shares s ON s.id = p.share_id
        WHERE p.share_id = %s 
          AND (p.stripe_session_id = %s OR p.access_token = %s OR (LOWER(p.buyer_email) = %s AND %s != ''))
          AND p.payment_status = 'paid'
        ORDER BY p.id DESC LIMIT 1
    """, (req_share_id, req_session_id, req_token, (req_email or "").strip().lower(), (req_email or "").strip().lower()))
    record = cursor.fetchone()
    conn.close()

    if not record:
        raise HTTPException(status_code=400, detail="Payment verification pending or failed.")

    active_pwd = record.get("buyer_password") or record.get("permanent_password")
    buyer_email = record["buyer_email"]

    return {
        "verified": True,
        "status": "paid",
        "email": buyer_email,
        "buyer_email": buyer_email,
        "token": record.get("access_token", ""),
        "has_password": bool(active_pwd)
    }

# ----------------- Confirm Email & Send Password Flow -----------------
@app.post("/api/paywall/confirm-and-send-password")
async def confirm_email_and_send_password(payload: ConfirmEmailSendPassRequest, request: Request):
    clean_email = payload.email.lower().strip()
    if not clean_email or "@" not in clean_email:
        raise HTTPException(status_code=400, detail="Please enter a valid Gmail address.")

    conn = get_db()
    cursor = conn.cursor()

    if payload.session_id and str(payload.session_id).startswith("cs_") and stripe.api_key:
        try:
            stripe_session = stripe.checkout.Session.retrieve(payload.session_id)
            if stripe_session.payment_status in ['paid', 'complete']:
                cursor.execute("""
                    UPDATE paywall_purchases 
                    SET payment_status = 'paid', 
                        unlocked_at = COALESCE(unlocked_at, CURRENT_TIMESTAMP),
                        buyer_email = COALESCE(NULLIF(%s, ''), buyer_email)
                    WHERE share_id = %s AND (stripe_session_id = %s OR access_token = %s)
                """, (clean_email, payload.share_id, payload.session_id, payload.token))
                conn.commit()
        except Exception as e:
            print(f"[CONFIRM SESSION RETRIEVE NOTICE]: {e}", flush=True)

    cursor.execute("""
        SELECT p.*, s.filename 
        FROM paywall_purchases p
        JOIN shares s ON s.id = p.share_id
        WHERE p.share_id = %s 
          AND (p.stripe_session_id = %s OR p.access_token = %s OR LOWER(p.buyer_email) = %s OR p.payment_status = 'pending')
        ORDER BY p.id DESC LIMIT 1
    """, (payload.share_id, payload.session_id, payload.token, clean_email))
    purchase = cursor.fetchone()

    if not purchase:
        conn.close()
        raise HTTPException(status_code=403, detail="No payment record found for this link.")

    pwd = purchase.get("buyer_password") or purchase.get("permanent_password")
    if not pwd:
        pwd = generate_permanent_password()

    pwd_hash = hashlib.sha256(pwd.encode()).hexdigest()

    cursor.execute("""
        UPDATE paywall_purchases 
        SET payment_status = 'paid',
            buyer_email = %s, 
            buyer_password = %s,
            permanent_password = %s,
            buyer_password_hash = %s
        WHERE id = %s
    """, (clean_email, pwd, pwd, pwd_hash, purchase["id"]))
    conn.commit()
    conn.close()

    email_sent = send_buyer_password_email(clean_email, purchase["filename"], pwd, payload.share_id)
    
    if not email_sent:
        raise HTTPException(
            status_code=500, 
            detail="Brevo API Error: Failed to dispatch email. Please check your Render logs."
        )

    return {"status": "success", "email": clean_email}

@app.post("/api/paywall/unlock-password")
@app.post("/api/paywall/unlock-with-password")
async def unlock_with_password(req: UnlockWithPasswordRequest):
    clean_email = req.email.strip().lower()
    clean_pwd = req.password.strip()

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT p.access_token, p.buyer_password, p.permanent_password, p.buyer_password_hash, s.filename 
        FROM paywall_purchases p
        JOIN shares s ON s.id = p.share_id
        WHERE p.share_id = %s AND LOWER(p.buyer_email) = %s AND payment_status = 'paid'
        ORDER BY p.id DESC LIMIT 1
    """, (req.share_id, clean_email))
    row = cursor.fetchone()

    if not row:
        conn.close()
        raise HTTPException(status_code=403, detail="No active purchase found for this email address.")

    pwd_hash = hashlib.sha256(clean_pwd.encode()).hexdigest()
    matched = False
    
    stored_plain = (row.get("buyer_password") or row.get("permanent_password") or "").strip()
    if stored_plain and stored_plain.upper() == clean_pwd.upper():
        matched = True
    elif row.get("buyer_password_hash") and row["buyer_password_hash"] == pwd_hash:
        matched = True

    if not matched:
        conn.close()
        raise HTTPException(status_code=401, detail="Incorrect password. Check your email or request a resend.")

    conn.close()
    return {
        "status": "unlocked",
        "access_token": row["access_token"],
        "viewer_url": f"/secure-view/{req.share_id}?token={row['access_token']}"
    }

# ----------------- Resend Permanent Password -----------------
@app.post("/api/paywall/resend-password")
async def resend_paywall_password(req: ResendPasswordRequest):
    clean_email = req.email.strip().lower()
    conn = get_db()
    cursor = conn.cursor()
    
    cursor.execute("""
        SELECT p.id, p.buyer_password, p.permanent_password, s.filename 
        FROM paywall_purchases p
        JOIN shares s ON s.id = p.share_id
        WHERE p.share_id = %s AND LOWER(p.buyer_email) = %s AND p.payment_status = 'paid'
        ORDER BY p.id DESC LIMIT 1
    """, (req.share_id, clean_email))
    row = cursor.fetchone()

    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="No completed purchase record found for this email.")

    pwd = row.get("buyer_password") or row.get("permanent_password")
    if not pwd:
        pwd = generate_permanent_password()
        cursor.execute("""
            UPDATE paywall_purchases 
            SET buyer_password = %s, 
                permanent_password = %s,
                buyer_password_hash = %s
            WHERE id = %s
        """, (pwd, pwd, hashlib.sha256(pwd.encode()).hexdigest(), row["id"]))
        conn.commit()
    conn.close()

    sent = send_buyer_password_email(clean_email, row["filename"], pwd, req.share_id)
    if not sent:
        raise HTTPException(status_code=500, detail="Could not send email via Brevo. Check server logs.")

    return {"status": "success", "message": f"Password has been dispatched to {clean_email}."}

@app.get("/api/paywall/verify-access")
async def verify_buyer_access(share_id: str = Query(...), access_token: str = Query(...)):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT buyer_email, payment_status, buyer_password, permanent_password 
        FROM paywall_purchases 
        WHERE share_id = %s AND access_token = %s AND payment_status = 'paid'
    """, (share_id, access_token))
    purchase = cursor.fetchone()
    conn.close()

    if not purchase:
        raise HTTPException(status_code=403, detail="Payment required to access this file.")

    pwd = purchase.get("buyer_password") or purchase.get("permanent_password")
    return {
        "unlocked": True, 
        "buyer_email": purchase["buyer_email"],
        "has_password": bool(pwd)
    }

@app.post("/api/paywall/set-password")
async def set_paywall_password(req: SetPaywallPasswordRequest):
    conn = get_db()
    cursor = conn.cursor()
    pwd_hash = hashlib.sha256(req.password.encode()).hexdigest()
    cursor.execute("""
        UPDATE paywall_purchases 
        SET buyer_password_hash = %s,
            buyer_password = %s,
            permanent_password = %s
        WHERE access_token = %s AND payment_status = 'paid'
    """, (pwd_hash, req.password.strip(), req.password.strip(), req.access_token))
    conn.commit()
    conn.close()
    return {"status": "success"}

@app.post("/api/paywall/login")
async def paywall_login(req: LoginPaywallRequest):
    conn = get_db()
    cursor = conn.cursor()
    pwd_hash = hashlib.sha256(req.password.encode()).hexdigest()
    cursor.execute("""
        SELECT access_token, buyer_password, permanent_password, buyer_password_hash 
        FROM paywall_purchases 
        WHERE share_id = %s AND LOWER(buyer_email) = LOWER(%s) AND payment_status = 'paid'
    """, (req.share_id, req.email.strip()))
    row = cursor.fetchone()
    conn.close()

    if not row:
        raise HTTPException(status_code=403, detail="No paid purchase found for this email address.")
    
    matched = False
    stored_plain = (row.get("buyer_password") or row.get("permanent_password") or "").strip()
    if stored_plain and stored_plain.upper() == req.password.strip().upper():
        matched = True
    elif row.get("buyer_password_hash") and row["buyer_password_hash"] == pwd_hash:
        matched = True

    if not matched:
        raise HTTPException(status_code=401, detail="Incorrect password for this purchase.")
    
    return {"status": "success", "access_token": row["access_token"]}

# ----------------- Secure Protected Viewer -----------------
@app.get("/secure-view/{share_id}", response_class=HTMLResponse)
async def secure_viewer_page(
    request: Request, 
    share_id: str, 
    token: str = Query(...), 
    session_id: Optional[str] = Query(None),
    file: Optional[str] = Query(None)
):
    conn = get_db()
    cursor = conn.cursor()

    if session_id and stripe.api_key:
        try:
            stripe_session = stripe.checkout.Session.retrieve(session_id)
            if stripe_session.metadata.get("access_token") == token:
                cursor.execute("""
                    UPDATE paywall_purchases 
                    SET payment_status = 'paid', unlocked_at = CURRENT_TIMESTAMP 
                    WHERE access_token = %s
                """, (token,))
                conn.commit()
        except Exception as e:
            print(f"[STRIPE VERIFY NOTICE]: {e}", flush=True)

    cursor.execute("""
        SELECT p.buyer_email, p.payment_status, s.filename, s.filesize_mb 
        FROM paywall_purchases p
        JOIN shares s ON s.id = p.share_id
        WHERE p.share_id = %s AND p.access_token = %s
    """, (share_id, token))
    row = cursor.fetchone()

    if not row or row["payment_status"] != 'paid':
        conn.close()
        raise HTTPException(status_code=403, detail="Licensed access verification required.")

    cursor.execute("SELECT filename, filesize_mb FROM share_files WHERE share_id = %s ORDER BY id ASC", (share_id,))
    file_records = cursor.fetchall()
    conn.close()

    files = [
        {"filename": f["filename"], "filesize_mb": float(f["filesize_mb"])}
        for f in file_records
    ] if file_records else [{"filename": row["filename"], "filesize_mb": float(row["filesize_mb"])}]

    selected_file = file or files[0]["filename"]

    return render_template("secure_viewer.html", request, {
        "share_id": share_id,
        "token": token,
        "buyer_email": row["buyer_email"],
        "filename": selected_file,
        "files": files,
        "files_count": len(files)
    })

# ----------------- High-Quality Media Streaming (HTTP 206 Range) -----------------
@app.get("/api/paywall/stream/{share_id}")
@app.get("/api/stream/{share_id}")
async def stream_paywall_media(
    share_id: str, 
    request: Request, 
    token: Optional[str] = Query(None), 
    file: Optional[str] = Query(None),
    password: Optional[str] = Query(None)
):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM shares WHERE id = %s", (share_id,))
    item = cursor.fetchone()

    if not item:
        conn.close()
        raise HTTPException(status_code=404, detail="Transfer not found.")

    if item.get("is_paywalled"):
        if not token:
            conn.close()
            raise HTTPException(status_code=403, detail="Protected content stream access denied.")
        cursor.execute("""
            SELECT id FROM paywall_purchases 
            WHERE share_id = %s AND access_token = %s AND payment_status = 'paid'
        """, (share_id, token))
        if not cursor.fetchone():
            conn.close()
            raise HTTPException(status_code=403, detail="Payment verification required.")

    if item.get("password_hash"):
        if not password or hashlib.sha256(password.encode()).hexdigest() != item["password_hash"]:
            conn.close()
            raise HTTPException(status_code=401, detail="Incorrect password.")

    target_name = file if file else item["filename"]
    clean_target = urllib.parse.unquote(target_name).strip()

    cursor.execute("""
        SELECT s3_key, filename FROM share_files 
        WHERE share_id = %s AND (filename = %s OR filename = %s)
        LIMIT 1
    """, (share_id, target_name, clean_target))
    sub = cursor.fetchone()
    conn.close()

    s3_key = sub["s3_key"] if sub else f"transfers/{share_id}/{clean_target}"

    ext = clean_target.split(".")[-1].lower() if "." in clean_target else ""
    mime_map = {
        "mp4": "video/mp4", "mov": "video/quicktime", "webm": "video/webm", "mkv": "video/x-matroska", "avi": "video/x-msvideo",
        "mp3": "audio/mpeg", "wav": "audio/wav", "m4a": "audio/mp4", "flac": "audio/flac", "ogg": "audio/ogg",
        "pdf": "application/pdf", "png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg", "webp": "image/webp", "gif": "image/gif", "svg": "image/svg+xml",
        "txt": "text/plain; charset=utf-8", "csv": "text/plain; charset=utf-8", "json": "application/json", "js": "text/javascript", "py": "text/plain; charset=utf-8", "html": "text/html; charset=utf-8"
    }
    content_type = mime_map.get(ext) or mimetypes.guess_type(clean_target)[0] or "application/octet-stream"

    range_header = request.headers.get("range")
    try:
        head = s3_client.head_object(Bucket=R2_BUCKET_NAME, Key=s3_key)
        total_size = head["ContentLength"]

        if range_header:
            range_val = range_header.strip().lower().replace("bytes=", "")
            parts = range_val.split("-")
            start = int(parts[0]) if parts[0] else 0
            end = int(parts[1]) if len(parts) > 1 and parts[1] else total_size - 1
            if end >= total_size: end = total_size - 1
            content_length = end - start + 1

            obj = s3_client.get_object(Bucket=R2_BUCKET_NAME, Key=s3_key, Range=f"bytes={start}-{end}")
            return StreamingResponse(
                obj["Body"].iter_chunks(chunk_size=1024 * 512),
                status_code=206,
                media_type=content_type,
                headers={
                    "Content-Range": f"bytes {start}-{end}/{total_size}",
                    "Accept-Ranges": "bytes",
                    "Content-Length": str(content_length),
                    "Cache-Control": "no-store, no-cache, must-revalidate, private",
                    "Content-Disposition": f'inline; filename="{clean_target}"'
                }
            )
        else:
            obj = s3_client.get_object(Bucket=R2_BUCKET_NAME, Key=s3_key)
            return StreamingResponse(
                obj["Body"].iter_chunks(chunk_size=1024 * 512),
                media_type=content_type,
                headers={
                    "Accept-Ranges": "bytes",
                    "Content-Length": str(total_size),
                    "Cache-Control": "no-store, no-cache, must-revalidate, private",
                    "Content-Disposition": f'inline; filename="{clean_target}"'
                }
            )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Stream error: {str(e)}")

# ----------------- Real-ESRGAN AI Super HD Image Upscaler -----------------
@app.post("/api/enhance-image/{share_id}")
async def enhance_image_ai(
    share_id: str,
    file: Optional[str] = Query(None),
    scale: int = Query(4)
):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM shares WHERE id = %s", (share_id,))
    item = cursor.fetchone()

    if not item:
        conn.close()
        raise HTTPException(status_code=404, detail="Transfer not found.")

    target_name = file if file else item["filename"]
    clean_target = urllib.parse.unquote(target_name).strip()

    cursor.execute("""
        SELECT s3_key, filename FROM share_files 
        WHERE share_id = %s AND (filename = %s OR filename = %s)
        LIMIT 1
    """, (share_id, target_name, clean_target))
    sub = cursor.fetchone()
    conn.close()

    s3_key = sub["s3_key"] if sub else f"transfers/{share_id}/{clean_target}"

    image_url = s3_client.generate_presigned_url(
        "get_object",
        Params={"Bucket": R2_BUCKET_NAME, "Key": s3_key},
        ExpiresIn=3600
    )

    if not REPLICATE_API_TOKEN:
        raise HTTPException(status_code=400, detail="REPLICATE_API_TOKEN environment variable is missing on server.")

    try:
        model_payload = {
            "input": {
                "image": image_url,
                "scale": scale,
                "face_enhance": False
            }
        }
        req_data = json.dumps(model_payload).encode("utf-8")
        ai_req = urllib.request.Request(
            "https://api.replicate.com/v1/models/nightmareai/real-esrgan/predictions",
            data=req_data,
            headers={
                "Authorization": f"Bearer {REPLICATE_API_TOKEN}",
                "Content-Type": "application/json",
                "Prefer": "wait"
            },
            method="POST"
        )
        
        with urllib.request.urlopen(ai_req, timeout=45) as resp:
            prediction = json.loads(resp.read().decode("utf-8"))
            
        status = prediction.get("status")
        output = prediction.get("output")
        
        if status == "succeeded" and output:
            enhanced_url = output if isinstance(output, str) else output[0]
            return {
                "status": "success",
                "engine": "Real-ESRGAN AI (4K Neural Upscale)",
                "enhanced_url": enhanced_url
            }

        pred_id = prediction.get("id")
        poll_url = f"https://api.replicate.com/v1/predictions/{pred_id}"
        
        for _ in range(40):
            time.sleep(1.5)
            p_req = urllib.request.Request(
                poll_url,
                headers={"Authorization": f"Bearer {REPLICATE_API_TOKEN}"}
            )
            with urllib.request.urlopen(p_req, timeout=15) as p_resp:
                p_data = json.loads(p_resp.read().decode("utf-8"))
                p_status = p_data.get("status")
                
                if p_status == "succeeded":
                    out = p_data.get("output")
                    enhanced_url = out if isinstance(out, str) else out[0]
                    return {
                        "status": "success",
                        "engine": "Real-ESRGAN AI (4K Neural Upscale)",
                        "enhanced_url": enhanced_url
                    }
                elif p_status in ["failed", "canceled"]:
                    error_detail = p_data.get("error") or "Prediction execution failed."
                    raise HTTPException(status_code=500, detail=f"Replicate AI Error: {error_detail}")

        raise HTTPException(status_code=504, detail="AI Upscaling timed out.")

    except urllib.error.HTTPError as he:
        err_msg = he.read().decode("utf-8", errors="ignore")
        raise HTTPException(status_code=he.code, detail=f"Replicate HTTP Error: {err_msg}")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"AI Upscale Error: {str(e)}")

# Real-ESRGAN AI Super Resolution for Drive Workspace Files
@app.post("/api/drive/enhance-image/{file_id}")
async def enhance_drive_image_ai(
    file_id: str,
    user_id: str = Query(...),
    scale: int = Query(4)
):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM drive_files WHERE id::text = %s::text AND user_id::text = %s::text", (file_id, user_id))
    file_record = cursor.fetchone()
    conn.close()

    if not file_record:
        raise HTTPException(status_code=404, detail="Drive asset not found.")

    image_url = s3_client.generate_presigned_url(
        "get_object",
        Params={"Bucket": R2_BUCKET_NAME, "Key": file_record["s3_key"]},
        ExpiresIn=3600
    )

    if not REPLICATE_API_TOKEN:
        raise HTTPException(status_code=400, detail="REPLICATE_API_TOKEN environment variable is missing on server.")

    try:
        model_payload = {
            "input": {
                "image": image_url,
                "scale": scale,
                "face_enhance": False
            }
        }
        req_data = json.dumps(model_payload).encode("utf-8")
        ai_req = urllib.request.Request(
            "https://api.replicate.com/v1/models/nightmareai/real-esrgan/predictions",
            data=req_data,
            headers={
                "Authorization": f"Bearer {REPLICATE_API_TOKEN}",
                "Content-Type": "application/json",
                "Prefer": "wait"
            },
            method="POST"
        )
        with urllib.request.urlopen(ai_req, timeout=45) as resp:
            prediction = json.loads(resp.read().decode("utf-8"))
            
        status = prediction.get("status")
        output = prediction.get("output")
        if status == "succeeded" and output:
            enhanced_url = output if isinstance(output, str) else output[0]
            return {"status": "success", "enhanced_url": enhanced_url}

        pred_id = prediction.get("id")
        poll_url = f"https://api.replicate.com/v1/predictions/{pred_id}"
        for _ in range(40):
            time.sleep(1.5)
            p_req = urllib.request.Request(poll_url, headers={"Authorization": f"Bearer {REPLICATE_API_TOKEN}"})
            with urllib.request.urlopen(p_req, timeout=15) as p_resp:
                p_data = json.loads(p_resp.read().decode("utf-8"))
                if p_data.get("status") == "succeeded":
                    out = p_data.get("output")
                    enhanced_url = out if isinstance(out, str) else out[0]
                    return {"status": "success", "enhanced_url": enhanced_url}
                elif p_data.get("status") in ["failed", "canceled"]:
                    raise HTTPException(status_code=500, detail="AI upscaling failed.")

        raise HTTPException(status_code=504, detail="AI Upscaling timed out.")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"AI Upscale Error: {str(e)}")

# ----------------- Ephemeral Transfers & Downloads -----------------
@app.get("/share/{share_id}", response_class=HTMLResponse)
async def share_page(request: Request, share_id: str):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM shares WHERE id = %s", (share_id,))
    row = cursor.fetchone()

    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="Vault transfer link not found or expired.")

    cursor.execute("SELECT filename, filesize_mb FROM share_files WHERE share_id = %s ORDER BY id ASC", (share_id,))
    file_records = cursor.fetchall()

    branding = None
    if row.get("user_id"):
        cursor.execute("""
            SELECT tier, brand_title, brand_slug, brand_logo_url, brand_bg_url, brand_accent_color 
            FROM users WHERE user_id = %s
        """, (row["user_id"],))
        u_brand = cursor.fetchone()
        if u_brand and (u_brand.get("tier") or "").lower() in ["plus", "pro"]:
            branding = dict(u_brand)

    conn.close()
    file_count = len(file_records) if file_records else 1

    return render_template("download.html", request, {
        "share_id": share_id,
        "filename": row["filename"],
        "filesize": row["filesize_mb"],
        "downloads": row["downloads"],
        "message": row.get("message"),
        "has_password": bool(row["password_hash"]),
        "is_paywalled": bool(row.get("is_paywalled", False)),
        "unlock_price": float(row.get("unlock_price", 0.00) or 0.00),
        "branding": branding,
        "file_count": file_count
    })

async def delayed_r2_shred(bucket_name: str, object_key: str, delay_seconds: int = 60):
    """Gives the recipient 60s to stream and finish downloading before purging from R2."""
    await asyncio.sleep(delay_seconds)
    try:
        s3_client.delete_object(Bucket=bucket_name, Key=object_key)
    except Exception:
        pass

@app.get("/share/{share_id}/download")
@app.get("/api/download/{share_id}")
@app.post("/share/{share_id}/download")
@app.post("/api/download/{share_id}")
async def process_download(
    share_id: str, 
    request: Request,
    password: Optional[str] = Query(None),
    access_token: Optional[str] = Query(None),
    file: Optional[str] = Query(None),
    payload: Optional[DownloadPayload] = None
):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM shares WHERE id = %s", (share_id,))
    row = cursor.fetchone()

    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="Share link not found or expired.")

    effective_token = access_token or (payload.access_token if payload else None)
    effective_pass = password or (payload.password if payload else None)

    if row.get("is_paywalled"):
        if not effective_token:
            conn.close()
            if request.method == "GET":
                return RedirectResponse(url=f"/share/{share_id}", status_code=303)
            raise HTTPException(status_code=402, detail="Payment required. Enter your permanent password to unlock.")

        cursor.execute("""
            SELECT id FROM paywall_purchases 
            WHERE share_id = %s AND access_token = %s AND payment_status = 'paid'
        """, (share_id, effective_token))
        verified = cursor.fetchone()
        if not verified:
            conn.close()
            if request.method == "GET":
                return RedirectResponse(url=f"/share/{share_id}", status_code=303)
            raise HTTPException(status_code=403, detail="Invalid or unpaid access token.")

    max_downloads = row.get("max_downloads", 0) or 0
    if max_downloads > 0 and row["downloads"] >= max_downloads:
        conn.close()
        raise HTTPException(status_code=410, detail="Link reached its maximum download count.")

    if row["password_hash"]:
        if not effective_pass or hashlib.sha256(effective_pass.encode()).hexdigest() != row["password_hash"]:
            conn.close()
            if request.method == "GET":
                return RedirectResponse(url=f"/share/{share_id}", status_code=303)
            raise HTTPException(status_code=401, detail="Incorrect passcode.")

    cursor.execute("SELECT filename, s3_key FROM share_files WHERE share_id = %s ORDER BY id ASC", (share_id,))
    file_records = cursor.fetchall()

    target_s3_key = row["s3_key"]
    target_filename = row["filename"]

    if file_records:
        if file:
            clean_file = urllib.parse.unquote(file).strip()
            matched = next((fr for fr in file_records if fr["filename"] == file or fr["filename"] == clean_file), None)
            if matched:
                target_s3_key = matched["s3_key"]
                target_filename = matched["filename"]
            else:
                target_s3_key = f"transfers/{share_id}/{clean_file}"
                target_filename = clean_file
        elif len(file_records) == 1:
            target_s3_key = file_records[0]["s3_key"]
            target_filename = file_records[0]["filename"]
        else:
            urls = []
            for fr in file_records:
                u = s3_client.generate_presigned_url(
                    "get_object",
                    Params={"Bucket": R2_BUCKET_NAME, "Key": fr["s3_key"], "ResponseContentDisposition": _safe_download_disposition(fr["filename"])},
                    ExpiresIn=3600
                )
                urls.append({"filename": fr["filename"], "download_url": u})
            
            new_count = row["downloads"] + 1
            cursor.execute("UPDATE shares SET downloads = %s WHERE id = %s", (new_count, share_id))
            conn.commit()
            conn.close()

            accept = request.headers.get("accept", "")
            if "application/json" in accept or request.headers.get("x-requested-with") == "XMLHttpRequest":
                return {"download_urls": urls, "files": urls}
            return RedirectResponse(url=urls[0]["download_url"], status_code=303)

    url = s3_client.generate_presigned_url(
        "get_object",
        Params={"Bucket": R2_BUCKET_NAME, "Key": target_s3_key, "ResponseContentDisposition": _safe_download_disposition(target_filename)},
        ExpiresIn=3600
    )
    new_count = row["downloads"] + 1
    cursor.execute("UPDATE shares SET downloads = %s WHERE id = %s", (new_count, share_id))
    conn.commit()

    if max_downloads > 0 and new_count >= max_downloads:
        # Schedule edge shredding after 60s so recipient's download finishes first
        asyncio.create_task(delayed_r2_shred(R2_BUCKET_NAME, target_s3_key, delay_seconds=60))

    conn.close()

    accept = request.headers.get("accept", "")
    if "application/json" in accept or request.headers.get("x-requested-with") == "XMLHttpRequest":
        return {"download_url": url}

    return RedirectResponse(url=url, status_code=303)

# ----------------- Stripe Bank Account Onboarding -----------------
@app.post("/api/stripe/onboard")
async def stripe_onboard(
    user_id: str = Form(...),
    country: Optional[str] = Form("US")
):
    if not stripe.api_key:
        raise HTTPException(status_code=500, detail="Stripe integration is not configured on the server.")

    clean_country = (country or "US").strip().upper()
    if clean_country in ["IN", "WISE_IN"]:
        clean_country = "US"

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT email, stripe_account_id FROM users WHERE user_id = %s", (user_id,))
    user = cursor.fetchone()
    
    if not user:
        conn.close()
        raise HTTPException(status_code=404, detail="User not found.")

    account_id = user.get("stripe_account_id")

    if not account_id:
        try:
            account_params = {
                "type": "express",
                "country": clean_country,
                "email": user["email"] if user.get("email") else None,
                "capabilities": {"transfers": {"requested": True}},
                "metadata": {"user_id": user_id}
            }
            if clean_country in ["BR", "MX"]:
                account_params["business_type"] = "individual"

            account = stripe.Account.create(**account_params)
            account_id = account.id
            cursor.execute("UPDATE users SET stripe_account_id = %s, payout_country = %s, payout_method = 'stripe' WHERE user_id = %s", (account_id, clean_country, user_id))
            conn.commit()
        except stripe.error.InvalidRequestError as e:
            conn.close()
            error_msg = urllib.parse.quote(str(e.user_message or e))
            return RedirectResponse(
                url=f"https://zephyr-drive.onrender.com/dashboard?stripe_error={error_msg}",
                status_code=303
            )
        except Exception as e:
            conn.close()
            raise HTTPException(status_code=500, detail=str(e))
    
    conn.close()

    try:
        account_link = stripe.AccountLink.create(
            account=account_id,
            refresh_url="https://zephyr-drive.onrender.com/dashboard",
            return_url="https://zephyr-drive.onrender.com/dashboard?stripe_connected=true",
            type="account_onboarding",
        )
        return RedirectResponse(url=account_link.url, status_code=303)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/stripe/manage")
async def stripe_manage(request: Request, user_id: Optional[str] = Form(None)):
    if not user_id:
        try:
            body = await request.json()
            user_id = body.get("user_id")
        except Exception:
            user_id = None

    if not user_id:
        raise HTTPException(status_code=400, detail="User ID is required.")

    if not stripe.api_key:
        raise HTTPException(status_code=500, detail="Stripe integration is not configured on the server.")

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT stripe_account_id FROM users WHERE user_id = %s", (user_id,))
    user = cursor.fetchone()
    conn.close()

    if not user or not user.get("stripe_account_id"):
        raise HTTPException(status_code=400, detail="No connected Stripe bank account found to manage.")

    account_id = user["stripe_account_id"]

    try:
        login_link = stripe.Account.create_login_link(account_id)
        target_url = login_link.url
    except stripe.error.InvalidRequestError:
        account_link = stripe.AccountLink.create(
            account=account_id,
            refresh_url="https://zephyr-drive.onrender.com/dashboard",
            return_url="https://zephyr-drive.onrender.com/dashboard?stripe_connected=true",
            type="account_onboarding"
        )
        target_url = account_link.url
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Stripe portal error: {str(e)}")

    accept_hdr = request.headers.get("accept", "")
    content_hdr = request.headers.get("content-type", "")
    if "application/json" in accept_hdr or "application/json" in content_hdr:
        return {"url": target_url}
    return RedirectResponse(url=target_url, status_code=303)

@app.post("/api/stripe/disconnect")
async def stripe_disconnect(request: Request):
    user_id = None
    try:
        body = await request.json()
        user_id = body.get("user_id")
    except Exception:
        try:
            form_data = await request.form()
            user_id = form_data.get("user_id")
        except Exception:
            user_id = None

    if not user_id:
        raise HTTPException(status_code=400, detail="User ID is required.")

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT stripe_account_id FROM users WHERE user_id = %s", (user_id,))
    user = cursor.fetchone()

    if not user:
        conn.close()
        raise HTTPException(status_code=404, detail="User not found.")

    account_id = user.get("stripe_account_id")
    if account_id and stripe.api_key:
        try:
            stripe.Account.delete(account_id)
        except Exception as e:
            print(f"[STRIPE DISCONNECT NOTICE]: {e}", flush=True)

    cursor.execute("""
        UPDATE users 
        SET stripe_account_id = NULL,
            bank_account_number = NULL,
            bank_ifsc = NULL,
            bank_name = NULL,
            bank_account_holder = NULL,
            upi_id = NULL,
            payout_method = 'stripe'
        WHERE user_id = %s
    """, (user_id,))
    conn.commit()
    conn.close()

    return {"status": "success", "message": "Payout account disconnected successfully."}

# ----------------- Studio Custom Branding -----------------
@app.get("/api/branding/{user_id}")
async def get_branding(user_id: str, request: Request):
    _u = _resolve_authenticated_store_user(request, user_id or None)
    user_id = str(_u.get("user_id") or user_id).strip()
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT tier, brand_title, brand_slug, brand_logo_url, brand_bg_url, brand_accent_color 
        FROM users WHERE user_id = %s
    """, (user_id,))
    row = cursor.fetchone()
    conn.close()
    if not row:
        return {
            "tier": "free",
            "brand_title": "",
            "brand_slug": None,
            "brand_logo_url": None,
            "brand_bg_url": None,
            "brand_accent_color": "#6366f1"
        }
    out = dict(row)
    try:
        out["tier"] = get_user_entitlements_by_id(user_id)["tier"]
    except Exception:
        pass
    return out

@app.post("/api/branding/update")
async def update_branding(request: Request, data: BrandingUpdatePayload):
    _u = _resolve_authenticated_store_user(request, data.user_id or None)
    data.user_id = str(_u.get("user_id") or data.user_id).strip()
    require_feature(data.user_id, "custom_branding", "Custom Studio Branding")
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT tier, plan_price, subscription_end_at, storage_quota_bytes FROM users WHERE user_id = %s", (data.user_id,))
    user = cursor.fetchone()

    if not user:
        cursor.execute("INSERT INTO users (user_id, tier) VALUES (%s, 'free') RETURNING *", (data.user_id,))
        conn.commit()
        user = cursor.fetchone()

    if data.reset_default:
        cursor.execute("""
            UPDATE users 
            SET brand_title = NULL,
                brand_slug = NULL,
                brand_logo_url = NULL,
                brand_bg_url = NULL,
                brand_accent_color = '#6366f1'
            WHERE user_id = %s
        """, (data.user_id,))
        conn.commit()
        conn.close()
        return {"status": "success", "message": "Studio branding restored to default."}

    accent = (data.brand_accent_color or "#6366f1").strip()
    title = (data.brand_title or "").strip()
    logo_url = data.brand_logo_url.strip() if data.brand_logo_url else None
    bg_url = data.brand_bg_url.strip() if data.brand_bg_url else None

    cursor.execute("""
        UPDATE users 
        SET brand_title = %s, 
            brand_accent_color = %s,
            brand_logo_url = %s,
            brand_bg_url = %s
        WHERE user_id = %s
    """, (title, accent, logo_url, bg_url, data.user_id))
    
    conn.commit()
    conn.close()
    await asyncio.to_thread(_invalidate_store_cache_by_user, data.user_id)
    return {"status": "success", "message": "Branding customizations saved successfully."}

@app.post("/api/branding/upload-asset")
async def upload_branding_asset(
    user_id: str = Form(...),
    asset_type: str = Form(...),
    file: UploadFile = File(...)
):
    asset_type = asset_type.lower().strip()
    if asset_type not in ["logo", "background"]:
        raise HTTPException(status_code=400, detail="Invalid asset_type.")

    require_feature(user_id, "custom_branding", "Custom Studio Branding")
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT tier, plan_price, subscription_end_at, storage_quota_bytes FROM users WHERE user_id = %s", (user_id,))
    user = cursor.fetchone()

    ext = file.filename.split(".")[-1] if "." in file.filename else "png"
    s3_key = f"branding/{user_id}/{asset_type}_{int(datetime.utcnow().timestamp())}.{ext}"
    file_bytes = await file.read()

    try:
        s3_client.put_object(
            Bucket=R2_BUCKET_NAME,
            Key=s3_key,
            Body=file_bytes,
            ContentType=file.content_type or "image/png"
        )
    except Exception as e:
        conn.close()
        raise HTTPException(status_code=500, detail=f"R2 storage error: {str(e)}")

    if R2_PUBLIC_DOMAIN:
        public_url = f"{R2_PUBLIC_DOMAIN}/{s3_key}"
    else:
        public_url = s3_client.generate_presigned_url(
            "get_object",
            Params={"Bucket": R2_BUCKET_NAME, "Key": s3_key},
            ExpiresIn=604800
        )

    column = "brand_logo_url" if asset_type == "logo" else "brand_bg_url"
    cursor.execute(f"UPDATE users SET {column} = %s WHERE user_id = %s", (public_url, user_id))
    conn.commit()
    conn.close()
    await asyncio.to_thread(_invalidate_store_cache_by_user, user_id)

    return {"status": "success", "url": public_url}

# ----------------- E-Sign Document & Envelope API -----------------
def _init_sign_db():
    if not DATABASE_URL:
        return
    conn = None
    try:
        conn = get_db()
        conn.rollback()
        cursor = conn.cursor()
        for stmt in [
            """
            CREATE TABLE IF NOT EXISTS signature_requests (
                doc_id VARCHAR(32) PRIMARY KEY,
                title VARCHAR(255) NOT NULL,
                recipient_name VARCHAR(255) NOT NULL,
                recipient_email VARCHAR(255) NOT NULL,
                status VARCHAR(32) DEFAULT 'pending',
                signature_x INT DEFAULT 150,
                signature_y INT DEFAULT 250,
                creator_email VARCHAR(255),
                user_id VARCHAR(64),
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                completed_at TIMESTAMP
            );
            """,
            "ALTER TABLE signature_requests ADD COLUMN IF NOT EXISTS filename TEXT;",
            "ALTER TABLE signature_requests ADD COLUMN IF NOT EXISTS signed_r2_key TEXT;",
            "ALTER TABLE signature_requests ADD COLUMN IF NOT EXISTS completed_at TIMESTAMP;",
            "ALTER TABLE signature_requests ADD COLUMN IF NOT EXISTS creator_email VARCHAR(255);",
            "ALTER TABLE signature_requests ADD COLUMN IF NOT EXISTS user_id VARCHAR(120);",
            "CREATE INDEX IF NOT EXISTS idx_sig_req_user_created ON signature_requests (user_id, created_at DESC);",
            "CREATE INDEX IF NOT EXISTS idx_sig_req_creator_created ON signature_requests (LOWER(creator_email), created_at DESC);",
        ]:
            try:
                cursor.execute(stmt)
                conn.commit()
            except Exception:
                conn.rollback()
    except Exception as e:
        print(f"[SIGN DB INIT NOTICE]: {e}", flush=True)
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass

_init_sign_db()


def _serialize_sign_envelope(row: dict, base_url: str = "") -> dict:
    r = dict(row or {})
    doc_id = str(r.get("doc_id") or "").strip()
    recipient_name = str(r.get("recipient_name") or "Signer").strip() or "Signer"
    sx = int(r.get("signature_x") if r.get("signature_x") is not None else 150)
    sy = int(r.get("signature_y") if r.get("signature_y") is not None else 250)
    status_val = str(r.get("status") or "pending").strip().lower()
    created_raw = r.get("created_at")
    completed_raw = r.get("completed_at")
    created_str = str(created_raw)[:19] if created_raw else ""
    completed_str = str(completed_raw)[:19] if completed_raw else ""
    invite_path = f"/sign?doc_id={urllib.parse.quote(doc_id)}&invite={urllib.parse.quote(recipient_name)}&x={sx}&y={sy}"
    signing_url = f"{base_url.rstrip('/')}{invite_path}" if base_url else invite_path
    signed_dl = f"/api/sign/document/{urllib.parse.quote(doc_id)}?download=signed" if status_val == "completed" else ""
    return {
        "doc_id": doc_id,
        "title": str(r.get("title") or r.get("filename") or "Untitled Document"),
        "filename": str(r.get("filename") or ""),
        "recipient_name": recipient_name,
        "recipient_email": str(r.get("recipient_email") or ""),
        "creator_email": str(r.get("creator_email") or ""),
        "user_id": str(r.get("user_id") or ""),
        "status": "completed" if status_val == "completed" else "pending",
        "x": sx,
        "y": sy,
        "signature_x": sx,
        "signature_y": sy,
        "created_at": created_str,
        "completed_at": completed_str,
        "signed_at": completed_str,
        "signed_r2_key": str(r.get("signed_r2_key") or ""),
        "signing_url": signing_url,
        "signed_download_url": signed_dl,
    }


def _resolve_sign_actor(request: Request, user_id: Optional[str] = None, email: Optional[str] = None) -> tuple:
    uid = str(user_id or "").strip()
    em = str(email or "").strip().lower()
    try:
        sess_email = (request.session.get("user_email") or request.cookies.get("user_email") or "").strip().lower() if hasattr(request, "session") else (request.cookies.get("user_email") or "").strip().lower()
    except Exception:
        sess_email = (request.cookies.get("user_email") or "").strip().lower()
    if not em and sess_email:
        em = sess_email
    if not uid and em:
        try:
            conn = get_db()
            cursor = conn.cursor()
            cursor.execute("SELECT user_id FROM users WHERE LOWER(email) = %s LIMIT 1", (em,))
            urow = cursor.fetchone()
            conn.close()
            if urow and urow.get("user_id") is not None:
                uid = str(urow["user_id"])
        except Exception:
            pass
    return uid, em


@app.get("/api/sign/quota")
async def get_sign_quota(request: Request, user_id: Optional[str] = None, email: Optional[str] = None):
    uid, em = _resolve_sign_actor(request, user_id, email)
    conn = get_db()
    cursor = conn.cursor()
    user_tier = "free"
    try:
        u = None
        if uid:
            cursor.execute("SELECT tier, plan_price, subscription_end_at, storage_quota_bytes FROM users WHERE user_id::text = %s::text LIMIT 1", (uid,))
            u = cursor.fetchone()
        if not u and em:
            cursor.execute("SELECT tier, plan_price, subscription_end_at, storage_quota_bytes FROM users WHERE LOWER(email) = %s LIMIT 1", (em,))
            u = cursor.fetchone()
        if u:
            user_tier, _, _ = resolve_user_tier(u)

        tier_cfg = PLAN_CONFIG.get(user_tier, PLAN_CONFIG["free"])
        daily_limit = tier_cfg.get("esign_daily", 7)

        today_count = 0
        if daily_limit != -1:
            if uid and em:
                cursor.execute("""
                    SELECT COUNT(*) as cnt FROM signature_requests
                    WHERE (user_id::text = %s::text OR LOWER(creator_email) = %s)
                      AND created_at >= CURRENT_DATE
                """, (uid, em))
            elif uid:
                cursor.execute("""
                    SELECT COUNT(*) as cnt FROM signature_requests
                    WHERE user_id::text = %s::text AND created_at >= CURRENT_DATE
                """, (uid,))
            elif em:
                cursor.execute("""
                    SELECT COUNT(*) as cnt FROM signature_requests
                    WHERE LOWER(creator_email) = %s AND created_at >= CURRENT_DATE
                """, (em,))
            else:
                today_count = 0
            if uid or em:
                row = cursor.fetchone()
                today_count = int(row["cnt"]) if row else 0
    finally:
        conn.close()

    return {
        "tier": user_tier,
        "plan_name": tier_cfg["name"],
        "daily_limit": daily_limit,
        "used_today": today_count,
        "remaining": "Unlimited" if daily_limit == -1 else max(0, daily_limit - today_count)
    }


@app.post("/api/sign/upload")
async def upload_sign_doc(
    request: Request,
    filename: str,
    recipient_name: str = "Recipient",
    recipient_email: str = "",
    title: str = "Agreement",
    x: int = 150,
    y: int = 250,
    creator_email: Optional[str] = "",
    user_id: Optional[str] = ""
):
    uid, resolved_creator = _resolve_sign_actor(request, user_id, creator_email)
    conn = get_db()
    cursor = conn.cursor()
    user_tier = "free"

    try:
        u = None
        if uid:
            cursor.execute("SELECT user_id, email, tier, plan_price, subscription_end_at, storage_quota_bytes FROM users WHERE user_id::text = %s::text LIMIT 1", (uid,))
            u = cursor.fetchone()
        if not u and resolved_creator:
            cursor.execute("SELECT user_id, email, tier, plan_price, subscription_end_at, storage_quota_bytes FROM users WHERE LOWER(email) = %s LIMIT 1", (resolved_creator,))
            u = cursor.fetchone()
        if u:
            if u.get("user_id") is not None:
                uid = str(u["user_id"])
            if u.get("email") and not resolved_creator:
                resolved_creator = str(u["email"]).strip().lower()
            user_tier, _, _ = resolve_user_tier(u)

        tier_cfg = PLAN_CONFIG.get(user_tier, PLAN_CONFIG["free"])
        daily_limit = tier_cfg.get("esign_daily", 7)

        if daily_limit != -1 and (uid or resolved_creator):
            if uid and resolved_creator:
                cursor.execute("""
                    SELECT COUNT(*) as cnt FROM signature_requests
                    WHERE (user_id::text = %s::text OR LOWER(creator_email) = %s) AND created_at >= CURRENT_DATE
                """, (uid, resolved_creator))
            elif uid:
                cursor.execute("""
                    SELECT COUNT(*) as cnt FROM signature_requests
                    WHERE user_id::text = %s::text AND created_at >= CURRENT_DATE
                """, (uid,))
            else:
                cursor.execute("""
                    SELECT COUNT(*) as cnt FROM signature_requests
                    WHERE LOWER(creator_email) = %s AND created_at >= CURRENT_DATE
                """, (resolved_creator,))
            row = cursor.fetchone()
            today_count = int(row["cnt"]) if row else 0
            if today_count >= daily_limit:
                raise HTTPException(
                    status_code=403,
                    detail=f"Daily E-Sign limit reached ({today_count}/{daily_limit} created today). Upgrade your plan to sign more documents."
                )

        doc_id = uuid.uuid4().hex[:10]
        body = await request.body()
        content_type = request.headers.get("content-type", "application/pdf")
        s3_key = f"sign_docs/{doc_id}/{filename}"

        try:
            s3_client.put_object(
                Bucket=R2_BUCKET_NAME,
                Key=s3_key,
                Body=body,
                ContentType=content_type
            )
        except Exception as err:
            raise HTTPException(status_code=500, detail=f"Storage error: {str(err)}")

        cursor.execute("""
            INSERT INTO signature_requests (doc_id, title, filename, recipient_name, recipient_email, status, signature_x, signature_y, creator_email, user_id)
            VALUES (%s, %s, %s, %s, %s, 'pending', %s, %s, %s, %s)
        """, (doc_id, title or filename, filename, recipient_name or "Recipient", recipient_email or "", int(x), int(y), resolved_creator or None, uid or None))
        conn.commit()
    except HTTPException:
        conn.rollback()
        raise
    except Exception as e:
        conn.rollback()
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=f"Failed to create envelope: {str(e)}")
    finally:
        conn.close()

    return {"doc_id": doc_id, "filename": filename, "title": title or filename, "status": "pending"}


@app.patch("/api/sign/request/{doc_id}")
async def update_signature_request(doc_id: str, request: Request, payload: dict):
    """Syncs edited recipient name/email, title, and coordinates when generating the signing link."""
    uid, em = _resolve_sign_actor(request, payload.get("user_id"), payload.get("creator_email"))
    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute("SELECT * FROM signature_requests WHERE doc_id::text = %s::text LIMIT 1", (doc_id,))
        existing = cursor.fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Envelope not found.")
        ex = dict(existing)
        new_title = str(payload.get("title") if payload.get("title") is not None else ex.get("title") or "Agreement").strip()[:255] or "Agreement"
        new_name = str(payload.get("recipient_name") if payload.get("recipient_name") is not None else ex.get("recipient_name") or "Recipient").strip()[:255] or "Recipient"
        new_email = str(payload.get("recipient_email") if payload.get("recipient_email") is not None else ex.get("recipient_email") or "").strip()[:255]
        try:
            new_x = int(round(float(payload.get("x") if payload.get("x") is not None else ex.get("signature_x") or 150)))
        except Exception:
            new_x = int(ex.get("signature_x") or 150)
        try:
            new_y = int(round(float(payload.get("y") if payload.get("y") is not None else ex.get("signature_y") or 250)))
        except Exception:
            new_y = int(ex.get("signature_y") or 250)
        owner_uid = ex.get("user_id") or uid or None
        owner_email = ex.get("creator_email") or em or None

        cursor.execute("""
            UPDATE signature_requests
            SET title = %s,
                recipient_name = %s,
                recipient_email = %s,
                signature_x = %s,
                signature_y = %s,
                user_id = %s,
                creator_email = %s
            WHERE doc_id::text = %s::text
            RETURNING *
        """, (new_title, new_name, new_email, new_x, new_y, owner_uid, owner_email, doc_id))
        updated = cursor.fetchone()
        conn.commit()
    except HTTPException:
        conn.rollback()
        raise
    except Exception as e:
        conn.rollback()
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=f"Could not update envelope: {str(e)}")
    finally:
        conn.close()

    base_url = _get_public_base_url(request)
    return {"status": "updated", "envelope": _serialize_sign_envelope(dict(updated), base_url)}


@app.get("/api/sign/requests")
@app.get("/api/sign/envelopes")
async def get_signature_requests(request: Request, user_id: Optional[str] = None, email: Optional[str] = None):
    uid, em = _resolve_sign_actor(request, user_id, email)
    base_url = _get_public_base_url(request)
    conn = get_db()
    cursor = conn.cursor()
    try:
        if uid and em:
            cursor.execute("""
                SELECT * FROM signature_requests
                WHERE user_id::text = %s::text OR LOWER(COALESCE(creator_email, '')) = %s
                ORDER BY created_at DESC
            """, (uid, em))
        elif uid:
            cursor.execute("""
                SELECT * FROM signature_requests
                WHERE user_id::text = %s::text
                ORDER BY created_at DESC
            """, (uid,))
        elif em:
            cursor.execute("""
                SELECT * FROM signature_requests
                WHERE LOWER(COALESCE(creator_email, '')) = %s
                ORDER BY created_at DESC
            """, (em,))
        else:
            cursor.execute("SELECT * FROM signature_requests ORDER BY created_at DESC")
        rows = cursor.fetchall() or []
        return [_serialize_sign_envelope(dict(r), base_url) for r in rows]
    except Exception as e:
        traceback.print_exc()
        return JSONResponse(status_code=500, content={"detail": f"Failed to load envelopes: {str(e)}"})
    finally:
        conn.close()


@app.get("/api/sign/document/{doc_id}")
async def get_sign_doc(doc_id: str, download: Optional[str] = None):
    if download == "signed":
        s3_key = f"sign_docs/{doc_id}/completed_signed.png"
        try:
            s3_client.head_object(Bucket=R2_BUCKET_NAME, Key=s3_key)
        except Exception:
            raise HTTPException(status_code=404, detail="Signed document not found or pending.")

        url = s3_client.generate_presigned_url(
            "get_object",
            Params={
                "Bucket": R2_BUCKET_NAME,
                "Key": s3_key,
                "ResponseContentDisposition": f'attachment; filename="signed_{doc_id}.png"'
            },
            ExpiresIn=3600
        )
        return RedirectResponse(url=url)

    prefix = f"sign_docs/{doc_id}/"
    res = s3_client.list_objects_v2(Bucket=R2_BUCKET_NAME, Prefix=prefix)
    contents = res.get("Contents", [])
    if not contents:
        raise HTTPException(status_code=404, detail="Signing document not found or expired")

    url = f"/api/sign/file/{doc_id}"

    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute("SELECT * FROM signature_requests WHERE doc_id::text = %s::text LIMIT 1", (doc_id,))
        meta = cursor.fetchone()
    finally:
        conn.close()

    return {"url": url, "metadata": _serialize_sign_envelope(dict(meta)) if meta else None}


@app.get("/api/sign/file/{doc_id}")
async def get_sign_file_stream(doc_id: str):
    prefix = f"sign_docs/{doc_id}/"
    res = s3_client.list_objects_v2(Bucket=R2_BUCKET_NAME, Prefix=prefix)
    contents = res.get("Contents", [])
    if not contents:
        raise HTTPException(status_code=404, detail="Document file not found")

    template_files = [c for c in contents if not c["Key"].endswith("completed_signed.png")]
    s3_key = template_files[0]["Key"] if template_files else contents[0]["Key"]

    obj = s3_client.get_object(Bucket=R2_BUCKET_NAME, Key=s3_key)
    pdf_bytes = obj["Body"].read()
    media = "application/pdf" if s3_key.lower().endswith(".pdf") else (obj.get("ContentType") or "application/octet-stream")

    return Response(
        content=pdf_bytes,
        media_type=media,
        headers={"Content-Disposition": "inline; filename=document.pdf"}
    )


@app.post("/api/sign/complete/{doc_id}")
async def complete_signing(doc_id: str, request: Request):
    body = await request.body()
    content_type = request.headers.get("content-type", "image/png")
    s3_key = f"sign_docs/{doc_id}/completed_signed.png"

    s3_client.put_object(
        Bucket=R2_BUCKET_NAME,
        Key=s3_key,
        Body=body,
        ContentType=content_type
    )

    conn = get_db()
    cursor = conn.cursor()
    envelope = None
    try:
        cursor.execute("SELECT * FROM signature_requests WHERE doc_id::text = %s::text LIMIT 1", (doc_id,))
        envelope = cursor.fetchone()

        cursor.execute(
            "UPDATE signature_requests SET status = 'completed', completed_at = CURRENT_TIMESTAMP, signed_r2_key = %s WHERE doc_id::text = %s::text",
            (s3_key, doc_id),
        )
        conn.commit()
    except Exception as e:
        conn.rollback()
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=f"Failed to finalize envelope: {str(e)}")
    finally:
        conn.close()

    base_url = _get_public_base_url(request)
    brevo_api_key = os.getenv("BREVO_API_KEY", "").strip()
    system_sender = os.getenv("SENDER_EMAIL", "priyamrana069@gmail.com").strip()

    if envelope:
        creator_target = (envelope.get("creator_email") or "").strip() or system_sender
        recipient_name = envelope.get("recipient_name") or "Signer"
        doc_title = envelope.get("title") or "Document"
        download_url = f"{base_url}/api/sign/document/{doc_id}?download=signed"

        if brevo_api_key and creator_target:
            notification_html = f"""
            <div style="font-family: Arial, sans-serif; max-width: 520px; margin: auto; padding: 25px; border: 1px solid #e2e8f0; border-radius: 16px; background-color: #0f172a; color: #f8fafc;">
                <h2 style="color: #10b981; margin-top: 0;">✓ Document Signed & Sealed</h2>
                <p style="font-size: 14px; color: #cbd5e1; line-height: 1.5;">
                    Great news! <strong>{recipient_name}</strong> has signed <strong>{doc_title}</strong>.
                </p>
                <div style="background: rgba(255, 255, 255, 0.05); border: 1px solid rgba(255, 255, 255, 0.1); border-radius: 12px; padding: 15px; margin: 20px 0; font-size: 13px;">
                    <p style="margin: 0 0 6px 0; color: #94a3b8;"><strong>Document:</strong> {doc_title}</p>
                    <p style="margin: 0 0 6px 0; color: #94a3b8;"><strong>Signed By:</strong> {recipient_name} ({envelope.get('recipient_email') or 'No email'})</p>
                    <p style="margin: 0; color: #10b981;"><strong>Status:</strong> Completed & Verified</p>
                </div>
                <div style="text-align: center; margin: 25px 0;">
                    <a href="{download_url}" style="background: #4f46e5; color: #ffffff; padding: 12px 24px; border-radius: 10px; font-weight: bold; text-decoration: none; display: inline-block; font-size: 13px;">
                        Download Countersigned Copy
                    </a>
                </div>
                <p style="font-size: 11px; color: #64748b; margin-bottom: 0;">
                    Manage your active documents at any time in your <a href="{base_url}/sign" style="color: #818cf8;">Zephyr Sign Studio</a>.
                </p>
            </div>
            """

            payload = {
                "sender": {"name": "Zephyr E-Sign", "email": system_sender},
                "to": [{"email": creator_target}],
                "subject": f"🖋️ Document Signed: '{doc_title}' has been signed by {recipient_name}",
                "htmlContent": notification_html
            }

            try:
                http_req = urllib.request.Request(
                    "https://api.brevo.com/v3/smtp/email",
                    data=json.dumps(payload).encode("utf-8"),
                    headers={"api-key": brevo_api_key, "Content-Type": "application/json", "Accept": "application/json"},
                    method="POST"
                )
                with urllib.request.urlopen(http_req, timeout=12) as resp:
                    print(f"[BREVO E-SIGN SUCCESS] Dispatched notification to {creator_target} (Status {resp.status})", flush=True)
            except Exception as e:
                print(f"[BREVO E-SIGN ERROR] Failed sending to {creator_target}: {e}", flush=True)

    return {"status": "saved", "doc_id": doc_id, "signed_download_url": f"/api/sign/document/{doc_id}?download=signed"}


@app.get("/api/sign/check-status/{doc_id}")
async def check_signing_status(doc_id: str):
    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute("SELECT status FROM signature_requests WHERE doc_id::text = %s::text LIMIT 1", (doc_id,))
        row = cursor.fetchone()
    finally:
        conn.close()

    if not row or str(row.get("status") or "").lower() != "completed":
        return {"status": "pending"}

    s3_key = f"sign_docs/{doc_id}/completed_signed.png"
    try:
        url = s3_client.generate_presigned_url(
            "get_object",
            Params={"Bucket": R2_BUCKET_NAME, "Key": s3_key},
            ExpiresIn=86400
        )
        return {"status": "completed", "download_url": url}
    except Exception:
        return {"status": "completed", "download_url": f"/api/sign/document/{doc_id}?download=signed"}


@app.delete("/api/sign/request/{doc_id}")
async def delete_signature_request(doc_id: str):
    prefix = f"sign_docs/{doc_id}/"
    try:
        res = s3_client.list_objects_v2(Bucket=R2_BUCKET_NAME, Prefix=prefix)
        objects = [{"Key": obj["Key"]} for obj in res.get("Contents", [])]
        if objects:
            s3_client.delete_objects(
                Bucket=R2_BUCKET_NAME,
                Delete={"Objects": objects}
            )
    except Exception as e:
        print(f"R2 delete cleanup error: {e}")

    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute("DELETE FROM signature_requests WHERE doc_id::text = %s::text", (doc_id,))
        conn.commit()
    finally:
        conn.close()

    return {"status": "deleted", "doc_id": doc_id}

# ----------------- Zephyr Drive Storage Engine -----------------
def _is_refresh_flag(val: Optional[str] = None) -> bool:
    return str(val or "").strip().lower() in ("1", "true", "yes", "on")

@app.get("/quota")
@app.get("/api/quota")
@app.get("/api/drive/quota")
async def get_drive_quota(request: Request, response: Response, user_id: Optional[str] = None, refresh: Optional[str] = None):
    response.headers["Cache-Control"] = "private, no-store, no-cache, must-revalidate"
    auth_user = _resolve_authenticated_store_user(request, user_id or None)
    user_id = str(auth_user.get("user_id") or auth_user.get("email") or "").strip()
    if _is_refresh_flag(refresh):
        invalidate_user_dashboard([user_id, str(auth_user.get("email") or "")])
    def _get_quota_sync(uid: str):
        conn = get_db()
        try:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT user_id, tier, storage_used_bytes, storage_quota_bytes, plan_price, subscription_end_at, grace_period_end_at 
                FROM users 
                WHERE user_id::text = %s::text OR LOWER(COALESCE(email, '')) = LOWER(%s)
                LIMIT 1
            """, (uid, uid))
            user = cursor.fetchone()

            if not user:
                ent = compute_user_entitlements(None, [])
                return {
                    "tier": ent["tier"],
                    "effective_gb": ent["effective_gb"],
                    "used_bytes": 0,
                    "quota_bytes": ent["quota_bytes"],
                    "plan_price": ent["plan_price"],
                    "features": ent["features"],
                    "limits": ent["limits"],
                    "subscription_end_at": None,
                    "grace_period_end_at": None
                }

            ident_keys = _resolve_user_ident_keys(cursor, str(user.get("user_id") or uid))
            sub_rows = _query_user_subscriptions_safe(
                conn,
                cursor,
                "SELECT tier, quota_bytes, price, subscription_end_at, status FROM user_subscriptions WHERE LOWER(user_id::text) = ANY(%s)",
                (ident_keys,),
            )
            ent = compute_user_entitlements(dict(user), sub_rows)
            resolved_tier = ent["tier"]
            resolved_quota = ent["quota_bytes"]
            plan_price = ent["plan_price"]

            current_tier = (user.get("tier") or "free").lower()
            current_quota = int(user.get("storage_quota_bytes") or 0)

            if current_tier != resolved_tier or current_quota != resolved_quota:
                try:
                    cursor.execute("""
                        UPDATE users 
                        SET tier = %s, storage_quota_bytes = %s, grace_period_end_at = NULL 
                        WHERE user_id::text = %s::text
                    """, (resolved_tier, resolved_quota, str(user.get("user_id") or uid)))
                    conn.commit()
                    user["tier"] = resolved_tier
                    user["storage_quota_bytes"] = resolved_quota
                except Exception as ex:
                    print(f"[QUOTA SYNC ERROR]: {ex}", flush=True)

            plan_obj = serialize_entitlements_payload(ent)
            return {
                "tier": resolved_tier,
                "effective_gb": plan_obj["effective_gb"],
                "used_bytes": user.get("storage_used_bytes", 0) or 0,
                "quota_bytes": resolved_quota,
                "plan_price": plan_price,
                "features": plan_obj["features"],
                "limits": plan_obj["limits"],
                "plan": plan_obj,
                "entitlements": plan_obj,
                "subscription_end_at": str(user.get("subscription_end_at"))[:19] if user.get("subscription_end_at") else None,
                "grace_period_end_at": str(user.get("grace_period_end_at"))[:19] if user.get("grace_period_end_at") else None
            }
        finally:
            conn.close()

    return await asyncio.to_thread(_get_quota_sync, user_id)

@app.get("/files")
@app.get("/api/drive/files")
async def get_drive_files(request: Request, response: Response, user_id: Optional[str] = None, refresh: Optional[str] = None):
    response.headers["Cache-Control"] = "private, no-store, no-cache, must-revalidate"
    auth_user = _resolve_authenticated_store_user(request, user_id or None)
    user_id = str(auth_user.get("user_id") or auth_user.get("email") or "").strip()
    if _is_refresh_flag(refresh) and user_id:
        invalidate_user_dashboard([user_id, str(auth_user.get("email") or "")])

    def _get_files_sync(uid: str):
        conn = get_db()
        try:
            cursor = conn.cursor()
            ident_keys = _resolve_user_ident_keys(cursor, uid)
            try:
                cursor.execute("""
                    SELECT id, filename, file_type, size_bytes, created_at,
                           COALESCE(is_listed, FALSE) AS is_listed,
                           product_title,
                           product_description,
                           COALESCE(category, 'General') AS category,
                           cover_image_url,
                           COALESCE(gallery_images_json, '[]') AS gallery_images_json,
                       COALESCE(product_photos_json, '[]') AS product_photos_json,
                           COALESCE(price_usd, 0.00) AS price_usd,
                           COALESCE(price_currency, 'USD') AS price_currency,
                           base_price,
                           COALESCE(is_free_lead_magnet, TRUE) AS is_free_lead_magnet,
                           COALESCE(sort_order, 0) AS sort_order,
                           COALESCE(product_type, 'file') AS product_type,
                           platform_tags,
                           version_label,
                           delivery_access_url,
                           delivery_notes,
                           sha256_hash,
                           COALESCE(is_physical, FALSE) AS is_physical,
                           ingredients, directions, safety_info, specifications,
                           manufacturer_note, manufacturer_banner_url,
                           COALESCE(extra_details_json, '[]') AS extra_details_json
                    FROM drive_files
                    WHERE LOWER(user_id::text) = ANY(%s)
                    ORDER BY created_at DESC
                """, (ident_keys,))
                files = cursor.fetchall()
            except Exception:
                conn.rollback()
                cursor.execute("SELECT id, filename, file_type, size_bytes, created_at FROM drive_files WHERE LOWER(user_id::text) = ANY(%s) ORDER BY created_at DESC", (ident_keys,))
                files = cursor.fetchall()
            return [
                {
                    "id": str(f["id"]),
                    "filename": f["filename"] or "Untitled",
                    "file_type": f["file_type"] or "Unknown",
                    "size_bytes": int(f.get("size_bytes") or 0),
                    "size_mb": round(int(f.get("size_bytes") or 0) / (1024 * 1024), 2),
                    "created_at": str(f.get("created_at") or "")[:19],
                    "is_listed": bool(f.get("is_listed", False)),
                    "product_title": f.get("product_title") or "",
                    "product_description": f.get("product_description") or "",
                    "category": f.get("category") or "General",
                    "cover_image_url": f.get("cover_image_url") or "",
                    "gallery_images": _parse_gallery_images(f.get("gallery_images_json")),
                "product_photos": _parse_product_photos(f.get("product_photos_json"), max_items=5),
                    "price_usd": float(f.get("price_usd") or 0.0),
                    "price_currency": str(f.get("price_currency") or "USD").upper(),
                    "base_price": float(f["base_price"]) if f.get("base_price") is not None else float(f.get("price_usd") or 0.0),
                    "is_free_lead_magnet": bool(f.get("is_free_lead_magnet", True)),
                    "sort_order": int(f.get("sort_order") or 0),
                    "product_type": str(f.get("product_type") or "file").strip().lower(),
                    "platform_tags": str(f.get("platform_tags") or "").strip(),
                    "version_label": str(f.get("version_label") or "").strip(),
                    "delivery_access_url": str(f.get("delivery_access_url") or "").strip(),
                    "delivery_notes": str(f.get("delivery_notes") or "").strip(),
                    "sha256_hash": str(f.get("sha256_hash") or "").strip().lower(),
                    "is_physical": bool(f.get("is_physical", False)),
                    "ingredients": str(f.get("ingredients") or ""),
                    "directions": str(f.get("directions") or ""),
                    "safety_info": str(f.get("safety_info") or ""),
                    "specifications": str(f.get("specifications") or ""),
                    "manufacturer_note": str(f.get("manufacturer_note") or ""),
                    "manufacturer_banner_url": str(f.get("manufacturer_banner_url") or ""),
                    "extra_details": _parse_extra_details(f.get("extra_details_json")),
                }
                for f in files
            ]
        finally:
            conn.close()

    return await asyncio.to_thread(_get_files_sync, user_id)

@app.post("/api/drive/upload")
async def upload_drive_file(request: Request, filename: str, user_id: Optional[str] = None):
    _u = _resolve_authenticated_store_user(request, user_id or None)
    user_id = str(_u.get("user_id") or _u.get("email") or "").strip()

    file_bytes = await request.body()
    file_size = len(file_bytes)
    content_type = request.headers.get("content-type", "application/octet-stream")

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("SELECT tier, storage_used_bytes, storage_quota_bytes, plan_price, subscription_end_at FROM users WHERE user_id = %s", (user_id,))
    user = cursor.fetchone()

    if not user:
        cursor.execute("INSERT INTO users (user_id, tier, storage_used_bytes, storage_quota_bytes) VALUES (%s, 'free', 0, 5368709120)", (user_id,))
        conn.commit()
        used = 0
        quota = 5368709120
    else:
        used = user.get("storage_used_bytes") or 0
        ident_keys = _resolve_user_ident_keys(cursor, user_id)
        sub_rows = _query_user_subscriptions_safe(
            conn,
            cursor,
            "SELECT tier, quota_bytes, price, subscription_end_at, status FROM user_subscriptions WHERE LOWER(user_id::text) = ANY(%s)",
            (ident_keys,),
        )
        ent = compute_user_entitlements(dict(user), sub_rows)
        quota = ent["quota_bytes"]
        max_single_mb = ent["limits"]["max_single_file_mb"]

    if max_single_mb != -1 and (file_size / (1024 * 1024)) > max_single_mb:
        conn.close()
        req_tier = get_required_tier_for_limit("max_single_file_mb", file_size / (1024 * 1024))
        raise PlanUpgradeRequiredError("max_single_file_mb", ent["tier"], req_tier, f"File exceeds your {max_single_mb} MB single-file upload limit on Zephyr {ent['tier'].upper()}. Upgrade to Zephyr {req_tier.upper()} or higher.")

    if (used + file_size) > quota:
        conn.close()
        req_tier = get_required_tier_for_limit("storage_gb", (used + file_size) / (1024 ** 3))
        raise PlanUpgradeRequiredError("storage_bytes", ent["tier"], req_tier, "Drive storage quota exceeded. Upgrade your plan or stack more storage.")

    file_id = uuid.uuid4().hex
    s3_key = f"drive/{user_id}/{file_id}_{filename}"

    try:
        s3_client.put_object(Bucket=R2_BUCKET_NAME, Key=s3_key, Body=file_bytes, ContentType=content_type)
    except Exception as e:
        conn.close()
        raise HTTPException(status_code=500, detail=f"R2 Cloud storage error: {str(e)}")

    cursor.execute("""
        INSERT INTO drive_files (id, user_id, filename, file_type, size_bytes, s3_key)
        VALUES (%s, %s, %s, %s, %s, %s)
    """, (file_id, user_id, filename, content_type, file_size, s3_key))

    cursor.execute("UPDATE users SET storage_used_bytes = storage_used_bytes + %s WHERE user_id = %s", (file_size, user_id))
    conn.commit()
    conn.close()

    return {"status": "success", "file_id": file_id}

# =====================================================================
# DIRECT BROWSER -> CLOUDFLARE R2 PRESIGNED & MULTIPART UPLOAD PIPELINE
# =====================================================================
MULTIPART_THRESHOLD_BYTES = 20 * 1024 * 1024  # 20 MiB threshold for chunked multipart
MULTIPART_PART_SIZE_BYTES = 16 * 1024 * 1024  # 16 MiB minimum chunk size
MULTIPART_MAX_PARTS = 9500  # Stay safely below S3/R2's 10,000-part hard ceiling

_OCTET_STREAM_EXTS = {
    ".exe", ".msi", ".iso", ".dmg", ".pkg", ".apk", ".aab", ".deb", ".rpm",
    ".appimage", ".7z", ".rar", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".zst",
    ".bin", ".img", ".vhd", ".vhdx", ".vmdk", ".unitypackage", ".pak", ".obb",
    ".dll", ".so", ".dylib", ".sys", ".bat", ".sh", ".ps1", ".cmd", ".run",
    ".xapk", ".ipa", ".cab", ".rom", ".elf", ".wasm", ".crx", ".xpi", ".vsix",
    ".mov", ".mkv", ".avi", ".r3d", ".braw", ".ari",
}


def _resolve_safe_content_type(filename: str, raw_content_type: str = "") -> str:
    """Universal MIME resolver: accepts any file extension; defaults binaries/OS images/unknowns to octet-stream."""
    name = (filename or "").strip().lower()
    if name.endswith(".tar.gz") or name.endswith(".tar.xz") or name.endswith(".tar.bz2"):
        return "application/octet-stream"
    ext = os.path.splitext(name)[1]
    if ext in _OCTET_STREAM_EXTS:
        return "application/octet-stream"
    ct = (raw_content_type or "").split(";", 1)[0].strip().lower()
    if ct and ct not in ("application/x-unknown", "unknown/unknown"):
        return ct
    guessed, _ = mimetypes.guess_type(filename or "")
    return guessed or "application/octet-stream"


def _safe_download_disposition(filename: str) -> str:
    """Forces attachment download with sanitized ASCII filename so executables/HTML never render inline."""
    safe = _safe_r2_filename(filename or "download")
    safe = safe.replace('"', "").replace("\r", "").replace("\n", "")
    encoded = urllib.parse.quote(os.path.basename((filename or "download").strip()) or "download")
    return f"attachment; filename=\"{safe}\"; filename*=UTF-8''{encoded}"


def _compute_dynamic_part_size(file_size: int) -> int:
    """Adaptive chunk size: 16 MiB default, scaling to 32 MiB / 64 MiB+ so total parts stay <= 9,500 (50GB–500GB–4.9TB)."""
    size = max(1, int(file_size or 1))
    mib = 1024 * 1024
    if size <= 150 * 1024 * 1024 * 1024:
        return 16 * mib
    if size <= 300 * 1024 * 1024 * 1024:
        return 32 * mib
    if size <= 600 * 1024 * 1024 * 1024:
        return 64 * mib
    required = math.ceil(size / MULTIPART_MAX_PARTS)
    return max(64 * mib, int(math.ceil(required / mib) * mib))


def _safe_r2_filename(name: str) -> str:
    base = os.path.basename((name or "file").strip()) or "file"
    return re.sub(r"[^a-zA-Z0-9_\-\.\s]", "_", base)[:200] or "file"

def _check_vault_quota_for_upload(conn, user_id: str, file_size: int):
    cursor = conn.cursor()
    cursor.execute(
        "SELECT tier, storage_used_bytes, storage_quota_bytes, plan_price, subscription_end_at FROM users WHERE user_id::text = %s::text LIMIT 1",
        (user_id,),
    )
    user = cursor.fetchone()
    if not user:
        cursor.execute(
            "INSERT INTO users (user_id, tier, storage_used_bytes, storage_quota_bytes) VALUES (%s, 'free', 0, 5368709120)",
            (user_id,),
        )
        conn.commit()
        used = 0
        quota = 5368709120
    else:
        used = int(user.get("storage_used_bytes") or 0)
        ident_keys = _resolve_user_ident_keys(cursor, user_id)
        sub_rows = _query_user_subscriptions_safe(
            conn,
            cursor,
            "SELECT tier, quota_bytes, price, subscription_end_at, status FROM user_subscriptions WHERE LOWER(user_id::text) = ANY(%s)",
            (ident_keys,),
        )
        ent = compute_user_entitlements(dict(user), sub_rows)
        quota = ent["quota_bytes"]
        max_single_mb = ent["limits"]["max_single_file_mb"]
    if max_single_mb != -1 and (file_size / (1024 * 1024)) > max_single_mb:
        req_tier = get_required_tier_for_limit("max_single_file_mb", file_size / (1024 * 1024))
        raise PlanUpgradeRequiredError("max_single_file_mb", ent["tier"], req_tier, f"File exceeds your {max_single_mb} MB single-file upload limit on Zephyr {ent['tier'].upper()}. Upgrade to Zephyr {req_tier.upper()} or higher.")
    if (used + file_size) > quota:
        req_tier = get_required_tier_for_limit("storage_gb", (used + file_size) / (1024 ** 3))
        raise PlanUpgradeRequiredError("storage_bytes", ent["tier"], req_tier, "Drive storage quota exceeded. Upgrade your plan or stack more storage.")

def _check_transfer_limit_for_upload(request: Request, conn, file_size: int):
    user_email = (
        request.cookies.get("user_email")
        or request.cookies.get("email")
        or request.cookies.get("zephyr_email")
        or request.cookies.get("auth_email")
        or ""
    )
    if not user_email and hasattr(request, "session"):
        try:
            user_email = request.session.get("user_email", "")
        except Exception:
            user_email = ""
    try:
        true_active_plan = get_highest_active_plan(user_email, conn)
    except Exception:
        true_active_plan = "free"
    transfer_limits_gb = {"pro": 200, "plus": 80, "lite": 50, "micro": 25, "free": 2}
    max_transfer_gb = transfer_limits_gb.get(true_active_plan, 2)
    max_transfer_bytes = max_transfer_gb * 1024 * 1024 * 1024
    if file_size > max_transfer_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"Transfer limit exceeded. Your {true_active_plan.title()} plan allows a maximum of {max_transfer_gb} GB per file.",
        )

@app.post("/api/uploads/presign")
async def presign_direct_upload(request: Request, payload: dict):
    """Generates a local SigV4 presigned PUT URL for direct Browser -> Cloudflare R2 uploads (<1ms)."""
    mode = str(payload.get("mode") or "vault").strip().lower()
    raw_filename = str(payload.get("filename") or "").strip()
    if not raw_filename:
        raise HTTPException(status_code=400, detail="filename is required.")
    file_size = max(0, int(payload.get("file_size") or 0))
    content_type = _resolve_safe_content_type(raw_filename, str(payload.get("content_type") or ""))

    safe_name = _safe_r2_filename(raw_filename)
    file_id = uuid.uuid4().hex
    dynamic_part_size = _compute_dynamic_part_size(file_size)

    def _authorize_sync():
        conn = get_db()
        try:
            if mode == "transfer":
                share_id = str(payload.get("share_id") or "").strip()
                if not share_id:
                    raise HTTPException(status_code=400, detail="share_id is required for transfer uploads.")
                cur = conn.cursor()
                cur.execute("SELECT id FROM shares WHERE id = %s LIMIT 1", (share_id,))
                if not cur.fetchone():
                    raise HTTPException(status_code=404, detail="Vault transfer record not found.")
                _check_transfer_limit_for_upload(request, conn, file_size)
                return f"transfers/{share_id}/{safe_name}"
            else:
                user_id = str(payload.get("user_id") or "").strip()
                if not user_id:
                    raise HTTPException(status_code=401, detail="user_id is required for vault uploads.")
                _check_vault_quota_for_upload(conn, user_id, file_size)
                return f"drive/{user_id}/{file_id}_{safe_name}"
        finally:
            conn.close()

    object_key = await asyncio.to_thread(_authorize_sync)

    try:
        upload_url = s3_client.generate_presigned_url(
            "put_object",
            Params={
                "Bucket": R2_BUCKET_NAME,
                "Key": object_key,
                "ContentType": content_type,
            },
            ExpiresIn=3600,
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Could not generate R2 presigned URL: {str(e)}")

    return {
        "upload_url": upload_url,
        "object_key": object_key,
        "file_id": file_id,
        "content_type": content_type,
        "safe_filename": safe_name,
        "multipart_recommended": file_size > MULTIPART_THRESHOLD_BYTES,
        "part_size_bytes": dynamic_part_size,
    }

@app.post("/api/uploads/complete")
async def complete_direct_upload(payload: dict):
    """Records a completed direct-to-R2 PUT upload in PostgreSQL and returns the new file row immediately."""
    mode = str(payload.get("mode") or "vault").strip().lower()
    object_key = str(payload.get("object_key") or "").strip()
    file_id = str(payload.get("file_id") or uuid.uuid4().hex).strip()
    raw_filename = str(payload.get("filename") or "").strip() or os.path.basename(object_key)
    file_size = max(0, int(payload.get("file_size") or 0))
    content_type = str(payload.get("content_type") or "application/octet-stream").strip()
    if not object_key:
        raise HTTPException(status_code=400, detail="object_key is required.")

    # Verify uploaded size from R2 when available (non-fatal fallback to client-reported size)
    try:
        head = await asyncio.to_thread(s3_client.head_object, Bucket=R2_BUCKET_NAME, Key=object_key)
        r2_size = int(head.get("ContentLength") or 0)
        if r2_size > 0:
            file_size = r2_size
    except Exception:
        pass

    def _persist_sync():
        conn = get_db()
        cur = conn.cursor()
        try:
            if mode == "transfer":
                share_id = str(payload.get("share_id") or "").strip()
                if not share_id:
                    raise HTTPException(status_code=400, detail="share_id is required.")
                cur.execute("SELECT id FROM share_files WHERE share_id = %s AND filename = %s LIMIT 1", (share_id, raw_filename))
                if not cur.fetchone():
                    filesize_mb = round(file_size / (1024 * 1024), 2)
                    cur.execute(
                        "INSERT INTO share_files (share_id, filename, filesize_mb, s3_key) VALUES (%s, %s, %s, %s)",
                        (share_id, raw_filename, filesize_mb, object_key),
                    )
                    conn.commit()
                return {"status": "success", "share_id": share_id, "filename": raw_filename, "size_bytes": file_size}
            else:
                user_id = str(payload.get("user_id") or "").strip()
                if not user_id:
                    raise HTTPException(status_code=401, detail="user_id is required.")
                # Enforce ownership prefix match
                if not object_key.startswith(f"drive/{user_id}/"):
                    raise HTTPException(status_code=403, detail="Invalid object_key for this user.")
                cur.execute(
                    """
                    INSERT INTO drive_files (id, user_id, filename, file_type, size_bytes, s3_key)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    RETURNING id, filename, file_type, size_bytes, created_at
                    """,
                    (file_id, user_id, raw_filename, content_type, file_size, object_key),
                )
                row = dict(cur.fetchone())
                cur.execute(
                    "UPDATE users SET storage_used_bytes = storage_used_bytes + %s WHERE user_id::text = %s::text",
                    (file_size, user_id),
                )
                conn.commit()
                return {
                    "status": "success",
                    "file": {
                        "id": str(row["id"]),
                        "filename": row["filename"],
                        "file_type": row.get("file_type") or content_type,
                        "size_bytes": int(row["size_bytes"]),
                        "size_mb": round(int(row["size_bytes"]) / (1024 * 1024), 2),
                        "created_at": str(row.get("created_at") or "")[:19],
                        "is_listed": False,
                        "product_title": "",
                        "product_description": "",
                        "category": "General",
                        "cover_image_url": "",
                        "price_usd": 0.0,
                        "is_free_lead_magnet": True,
                        "sort_order": 0,
                    },
                }
        except HTTPException:
            conn.rollback()
            raise
        except Exception as e:
            conn.rollback()
            raise HTTPException(status_code=500, detail=f"Failed to finalize upload: {str(e)}")
        finally:
            conn.close()

    return await asyncio.to_thread(_persist_sync)

@app.post("/api/uploads/multipart/init")
async def init_multipart_upload(request: Request, payload: dict):
    """Starts an adaptive S3 multipart upload directly to Cloudflare R2 (supports any format & 500GB–4.9TB files)."""
    raw_mode = str(payload.get("target") or payload.get("mode") or "vault").strip().lower()
    mode = "transfer" if raw_mode == "transfer" else "vault"
    raw_filename = str(payload.get("filename") or "").strip()
    if not raw_filename:
        raise HTTPException(status_code=400, detail="filename is required.")
    file_size = max(1, int(payload.get("file_size") or 0))
    content_type = _resolve_safe_content_type(raw_filename, str(payload.get("content_type") or ""))

    safe_name = _safe_r2_filename(raw_filename)
    file_id = uuid.uuid4().hex
    ext_lower = os.path.splitext(safe_name)[1][:20]

    def _auth_sync():
        conn = get_db()
        try:
            if mode == "transfer":
                share_id = str(payload.get("share_id") or "").strip()
                if not share_id:
                    raise HTTPException(status_code=400, detail="share_id is required.")
                cur = conn.cursor()
                cur.execute("SELECT id FROM shares WHERE id = %s LIMIT 1", (share_id,))
                if not cur.fetchone():
                    raise HTTPException(status_code=404, detail="Vault transfer record not found.")
                _check_transfer_limit_for_upload(request, conn, file_size)
                return f"transfers/{share_id}/{file_id}_{safe_name}", ""
            else:
                explicit_uid = str(payload.get("user_id") or "").strip() or None
                resolved_uid = ""
                try:
                    u_dict = _resolve_authenticated_store_user(request, explicit_uid)
                    resolved_uid = str(u_dict["user_id"])
                except HTTPException as he:
                    if explicit_uid and he.status_code in (401, 404):
                        resolved_uid = explicit_uid
                    else:
                        raise
                if not resolved_uid:
                    raise HTTPException(status_code=401, detail="user_id is required.")
                _check_vault_quota_for_upload(conn, resolved_uid, file_size)
                return f"drive/{resolved_uid}/{file_id}{ext_lower}", resolved_uid
        finally:
            conn.close()

    object_key, owner_uid = await asyncio.to_thread(_auth_sync)
    resp = await asyncio.to_thread(
        s3_client.create_multipart_upload,
        Bucket=R2_BUCKET_NAME,
        Key=object_key,
        ContentType=content_type,
        Metadata={"original_filename": _safe_r2_filename(raw_filename)[:180]},
    )
    upload_id = resp["UploadId"]
    part_size_bytes = _compute_dynamic_part_size(file_size)
    total_parts = max(1, math.ceil(file_size / part_size_bytes))
    return {
        "upload_id": upload_id,
        "object_key": object_key,
        "file_id": file_id,
        "user_id": owner_uid,
        "content_type": content_type,
        "safe_filename": safe_name,
        "part_size": part_size_bytes,
        "part_size_bytes": part_size_bytes,
        "total_parts": total_parts,
    }


@app.post("/api/uploads/multipart/sign-parts")
async def sign_multipart_parts(request: Request, payload: dict):
    """Batch-signs presigned Cloudflare R2 upload_part URLs (valid 1 hour) after ownership validation."""
    object_key = str(payload.get("object_key") or "").strip()
    upload_id = str(payload.get("upload_id") or "").strip()
    raw_nums = payload.get("part_numbers") or []
    if not object_key or not upload_id or not isinstance(raw_nums, list) or not raw_nums:
        raise HTTPException(status_code=400, detail="object_key, upload_id, and non-empty part_numbers list are required.")
    if len(raw_nums) > 100:
        raise HTTPException(status_code=400, detail="Sign at most 100 parts per request.")

    # Ownership guard for Vault / Storefront keys
    if object_key.startswith("drive/"):
        parts_key = object_key.split("/", 2)
        key_owner = parts_key[1] if len(parts_key) >= 2 else ""
        explicit_uid = str(payload.get("user_id") or "").strip() or key_owner
        try:
            u_dict = _resolve_authenticated_store_user(request, explicit_uid)
            valid_keys = _user_ident_keys(u_dict, explicit_uid)
            if key_owner.lower() not in valid_keys:
                raise HTTPException(status_code=403, detail="Not authorized to sign parts for this object.")
        except HTTPException as he:
            if he.status_code == 403:
                raise
            # Allow fallback only when caller explicitly matches key owner and no conflicting session exists
            if not explicit_uid or explicit_uid.lower() != key_owner.lower():
                raise

    urls: Dict[str, str] = {}
    part_urls: List[dict] = []
    for raw_n in raw_nums:
        try:
            pnum = int(raw_n)
        except Exception:
            raise HTTPException(status_code=400, detail=f"Invalid part number: {raw_n}")
        if pnum < 1 or pnum > 10000:
            raise HTTPException(status_code=400, detail=f"Part number out of range (1-10000): {pnum}")
        url = s3_client.generate_presigned_url(
            "upload_part",
            Params={
                "Bucket": R2_BUCKET_NAME,
                "Key": object_key,
                "UploadId": upload_id,
                "PartNumber": pnum,
            },
            ExpiresIn=3600,
        )
        urls[str(pnum)] = url
        part_urls.append({"part_number": pnum, "upload_url": url})

    return {"upload_id": upload_id, "object_key": object_key, "urls": urls, "parts": part_urls}

@app.post("/api/uploads/multipart/presign-part")
async def presign_multipart_part(payload: dict):
    object_key = str(payload.get("object_key") or "").strip()
    upload_id = str(payload.get("upload_id") or "").strip()
    part_number = int(payload.get("part_number") or 0)
    if not object_key or not upload_id or part_number < 1:
        raise HTTPException(status_code=400, detail="object_key, upload_id, and valid part_number are required.")
    url = s3_client.generate_presigned_url(
        "upload_part",
        Params={
            "Bucket": R2_BUCKET_NAME,
            "Key": object_key,
            "UploadId": upload_id,
            "PartNumber": part_number,
        },
        ExpiresIn=3600,
    )
    return {"upload_url": url, "part_number": part_number}

@app.post("/api/uploads/multipart/complete")
async def complete_multipart_upload_route(payload: dict):
    object_key = str(payload.get("object_key") or "").strip()
    upload_id = str(payload.get("upload_id") or "").strip()
    parts = payload.get("parts") or []
    if not object_key or not upload_id or not parts:
        raise HTTPException(status_code=400, detail="object_key, upload_id, and parts are required.")
    clean_parts = []
    for p in parts:
        etag = str(p.get("ETag") or "").strip()
        if not etag:
            raise HTTPException(
                status_code=400,
                detail="Missing ETag from Cloudflare R2 chunk upload. Verify R2 bucket CORS exposes the 'ETag' header.",
            )
        clean_parts.append({"PartNumber": int(p["PartNumber"]), "ETag": etag})
    sorted_parts = sorted(clean_parts, key=lambda x: x["PartNumber"])
    await asyncio.to_thread(
        s3_client.complete_multipart_upload,
        Bucket=R2_BUCKET_NAME,
        Key=object_key,
        UploadId=upload_id,
        MultipartUpload={"Parts": sorted_parts},
    )
    return await complete_direct_upload(payload)

@app.post("/api/uploads/multipart/abort")
async def abort_multipart_upload_route(payload: dict):
    object_key = str(payload.get("object_key") or "").strip()
    upload_id = str(payload.get("upload_id") or "").strip()
    if object_key and upload_id:
        try:
            await asyncio.to_thread(
                s3_client.abort_multipart_upload,
                Bucket=R2_BUCKET_NAME,
                Key=object_key,
                UploadId=upload_id,
            )
        except Exception:
            pass
    return {"status": "aborted"}

@app.post("/api/drive/upload-client")
async def upload_client_deposit(
    request: Request,
    owner_id: str,
    filename: str,
    project_title: str = "Client Deposit",
    client_name: str = "Client",
    client_email: str = "",
    owner_email: Optional[str] = ""
):
    if not owner_id:
        raise HTTPException(status_code=400, detail="Owner ID is required.")

    file_bytes = await request.body()
    file_size = len(file_bytes)
    content_type = request.headers.get("content-type", "application/octet-stream")

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("SELECT tier, storage_used_bytes, storage_quota_bytes, email, plan_price, subscription_end_at FROM users WHERE user_id = %s", (owner_id,))
    owner = cursor.fetchone()

    system_sender = os.getenv("SENDER_EMAIL", "priyamrana069@gmail.com").strip()

    resolved_owner_email = (
        owner_email.strip()
        or (owner.get("email") if owner else None)
        or system_sender
    )

    if not owner:
        cursor.execute(
            "INSERT INTO users (user_id, email, tier, storage_used_bytes, storage_quota_bytes) VALUES (%s, %s, 'free', 0, 5368709120)",
            (owner_id, resolved_owner_email)
        )
        conn.commit()
        used = 0
        quota = 5368709120
    else:
        used = owner.get("storage_used_bytes") or 0
        _, quota, _ = resolve_user_tier(owner)
        if not owner.get("email") and resolved_owner_email:
            cursor.execute("UPDATE users SET email = %s WHERE user_id = %s", (resolved_owner_email, owner_id))
            conn.commit()

    if (used + file_size) > quota:
        conn.close()
        raise HTTPException(status_code=403, detail="Recipient vault storage quota is full.")

    file_id = uuid.uuid4().hex
    stored_filename = f"[{project_title}] {filename}" if project_title else filename
    s3_key = f"drive/{owner_id}/{file_id}_{filename}"

    try:
        s3_client.put_object(Bucket=R2_BUCKET_NAME, Key=s3_key, Body=file_bytes, ContentType=content_type)
    except Exception as e:
        conn.close()
        raise HTTPException(status_code=500, detail=f"R2 Cloud storage error: {str(e)}")

    cursor.execute("""
        INSERT INTO drive_files (id, user_id, filename, file_type, size_bytes, s3_key)
        VALUES (%s, %s, %s, %s, %s, %s)
    """, (file_id, owner_id, stored_filename, content_type, file_size, s3_key))

    cursor.execute("UPDATE users SET storage_used_bytes = storage_used_bytes + %s WHERE user_id = %s", (file_size, owner_id))
    conn.commit()
    conn.close()

    brevo_api_key = os.getenv("BREVO_API_KEY", "").strip()
    filesize_mb = round(file_size / (1024 * 1024), 2)

    def dispatch_brevo(to_address: str, subject: str, html_body: str):
        if not brevo_api_key or not to_address:
            return
        payload = {
            "sender": {"name": "Zephyr Vault Deposit", "email": system_sender},
            "to": [{"email": to_address}],
            "subject": subject,
            "htmlContent": html_body
        }
        try:
            http_req = urllib.request.Request(
                "https://api.brevo.com/v3/smtp/email",
                data=json.dumps(payload).encode("utf-8"),
                headers={"api-key": brevo_api_key, "Content-Type": "application/json", "Accept": "application/json"},
                method="POST"
            )
            with urllib.request.urlopen(http_req, timeout=12) as resp:
                print(f"[BREVO SUCCESS] Dispatched notification to {to_address}", flush=True)
        except Exception as e:
            print(f"[BREVO ERROR] Failed sending to {to_address}: {e}", flush=True)

    if resolved_owner_email:
        owner_html = f"""
        <div style="font-family: Arial, sans-serif; max-width: 520px; margin: auto; padding: 25px; border: 1px solid #e2e8f0; border-radius: 16px; background-color: #f8fafc;">
            <h2 style="color: #4f46e5; margin-top: 0;">📥 New Client File Received</h2>
            <p style="font-size: 14px; color: #1e293b; line-height: 1.5;">
                <strong>{client_name or 'A client'}</strong> ({client_email or 'No email specified'}) deposited a file into your vault.
            </p>
            <div style="background: #ffffff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 15px; margin: 15px 0; font-size: 13px; color: #475569;">
                <p style="margin: 0 0 6px 0;"><strong>Project:</strong> {project_title}</p>
                <p style="margin: 0;"><strong>File:</strong> {filename} ({filesize_mb} MB)</p>
            </div>
            <p style="font-size: 12px; color: #64748b;">
                Manage this file inside your <a href="https://zephyr-drive.onrender.com/dashboard" style="color: #4f46e5; font-weight: bold;">Cloud Drive Vault</a>.
            </p>
        </div>
        """
        dispatch_brevo(resolved_owner_email, f"📥 New deposit received for '{project_title}': {filename}", owner_html)

    if client_email and client_email.strip().lower() != resolved_owner_email.lower():
        client_html = f"""
        <div style="font-family: Arial, sans-serif; max-width: 520px; margin: auto; padding: 25px; border: 1px solid #e2e8f0; border-radius: 16px; background-color: #f8fafc;">
            <h2 style="color: #059669; margin-top: 0;">✓ Upload Confirmed</h2>
            <p style="font-size: 14px; color: #1e293b; line-height: 1.5;">
                Hello {client_name or 'there'}, your file has been safely encrypted and uploaded to the project vault.
            </p>
            <div style="background: #ffffff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 15px; margin: 15px 0; font-size: 13px; color: #475569;">
                <p style="margin: 0 0 6px 0;"><strong>Project:</strong> {project_title}</p>
                <p style="margin: 0;"><strong>File:</strong> {filename} ({filesize_mb} MB)</p>
            </div>
            <p style="font-size: 11px; color: #94a3b8;">Sent securely via Zephyr Systems.</p>
        </div>
        """
        dispatch_brevo(client_email.strip(), f"✓ Upload Confirmation: {filename}", client_html)

    return {"status": "success", "file_id": file_id, "filename": stored_filename}

@app.get("/api/drive/download/{file_id}")
async def download_drive_file(file_id: str, request: Request, user_id: Optional[str] = None):
    _u = _resolve_authenticated_store_user(request, user_id or None)
    user_id = str(_u.get("user_id") or _u.get("email") or "").strip()
    conn = get_db()
    cursor = conn.cursor()
    try:
        ident_keys = _resolve_user_ident_keys(cursor, user_id)
        cursor.execute(
            "SELECT * FROM drive_files WHERE id::text = %s::text AND LOWER(user_id::text) = ANY(%s) LIMIT 1",
            (file_id, ident_keys),
        )
        file = cursor.fetchone()
    finally:
        conn.close()

    if not file:
        raise HTTPException(status_code=404, detail="File not found or access unauthorized.")

    try:
        safe_ct = _resolve_safe_content_type(file["filename"], str(file.get("file_type") or ""))
        url = s3_client.generate_presigned_url(
            "get_object",
            Params={
                "Bucket": R2_BUCKET_NAME,
                "Key": file["s3_key"],
                "ResponseContentDisposition": _safe_download_disposition(file["filename"]),
                "ResponseContentType": safe_ct,
            },
            ExpiresIn=3600
        )
        return {"download_url": url}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Presign error: {str(e)}")

@app.delete("/api/drive/files/{file_id}")
async def delete_drive_file(file_id: str, request: Request, user_id: Optional[str] = None):
    _u = _resolve_authenticated_store_user(request, user_id or None)
    user_id = str(_u.get("user_id") or "").strip()
    ident_keys = _user_ident_keys(_u, user_id)
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM drive_files WHERE id::text = %s::text AND LOWER(user_id::text) = ANY(%s)", (file_id, ident_keys))
    file = cursor.fetchone()

    if not file:
        raise HTTPException(status_code=404, detail="File not found.")

    try:
        s3_client.delete_object(Bucket=R2_BUCKET_NAME, Key=file["s3_key"])
    except Exception:
        pass

    cursor.execute("DELETE FROM drive_files WHERE id::text = %s::text", (file_id,))
    cursor.execute("UPDATE users SET storage_used_bytes = GREATEST(0, storage_used_bytes - %s) WHERE user_id = %s", (file["size_bytes"], user_id))
    conn.commit()
    conn.close()
    await asyncio.to_thread(_invalidate_store_cache_by_user, user_id)

    return {"status": "deleted"}

@app.post("/api/drive/rename-file")
async def rename_drive_file(request: Request, payload: RenameFileRequest):
    _u = _resolve_authenticated_store_user(request, payload.user_id or None)
    ident_keys = _user_ident_keys(_u, str(_u.get("user_id") or ""))
    new_name = payload.new_filename.strip()
    if not new_name:
        raise HTTPException(status_code=400, detail="Filename cannot be empty")

    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE drive_files SET filename = %s WHERE id::text = %s::text AND LOWER(user_id::text) = ANY(%s)",
            (new_name, payload.file_id, ident_keys),
        )
        conn.commit()
        conn.close()
        if payload.user_id:
            await asyncio.to_thread(_invalidate_store_cache_by_user, payload.user_id)
        return {"status": "success", "new_filename": new_name}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Database update failed: {str(e)}")

# ----------------- Drive Studio Media Stream & Save -----------------
@app.get("/api/drive/stream/{file_id}")
async def stream_drive_file(file_id: str, request: Request, user_id: Optional[str] = None):
    _u = _resolve_authenticated_store_user(request, user_id or None)
    ident_keys = _user_ident_keys(_u, str(_u.get("user_id") or ""))
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM drive_files WHERE id::text = %s::text AND LOWER(user_id::text) = ANY(%s)", (file_id, ident_keys))
    file = cursor.fetchone()
    conn.close()

    if not file:
        raise HTTPException(status_code=404, detail="File not found.")

    s3_key = file["s3_key"]
    filename = file["filename"]
    ext = filename.split(".")[-1].lower() if "." in filename else ""
    
    mime_map = {
        "mp4": "video/mp4", "mov": "video/quicktime", "webm": "video/webm", "mkv": "video/x-matroska", "avi": "video/x-msvideo",
        "mp3": "audio/mpeg", "wav": "audio/wav", "m4a": "audio/mp4", "flac": "audio/flac", "ogg": "audio/ogg",
        "png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg", "webp": "image/webp", "gif": "image/gif", "svg": "image/svg+xml",
        "pdf": "application/pdf", "txt": "text/plain; charset=utf-8", "json": "application/json", "py": "text/plain; charset=utf-8",
        "js": "text/javascript", "html": "text/html; charset=utf-8", "css": "text/css; charset=utf-8", "md": "text/plain; charset=utf-8"
    }
    content_type = mime_map.get(ext) or file.get("file_type") or "application/octet-stream"

    try:
        head = s3_client.head_object(Bucket=R2_BUCKET_NAME, Key=s3_key)
        total_size = head["ContentLength"]
        range_header = request.headers.get("range")
        # Direct R2 Presigned GET redirect (bypasses Render Python streaming) when requested or for non-canvas media
        direct_flag = request.query_params.get("direct", "").lower() in ("1", "true", "yes")
        proxy_flag = request.query_params.get("proxy", "").lower() in ("1", "true", "yes")
        if direct_flag or (not proxy_flag and ext in ("mp4", "mov", "webm", "mkv", "avi", "mp3", "wav", "m4a", "flac", "ogg", "pdf")):
            presigned_get = s3_client.generate_presigned_url(
                "get_object",
                Params={
                    "Bucket": R2_BUCKET_NAME,
                    "Key": s3_key,
                    "ResponseContentType": content_type,
                    "ResponseContentDisposition": f'inline; filename="{filename}"',
                },
                ExpiresIn=3600,
            )
            return RedirectResponse(url=presigned_get, status_code=302)

        if range_header:
            range_val = range_header.strip().lower().replace("bytes=", "")
            parts = range_val.split("-")
            start = int(parts[0]) if parts[0] else 0
            end = int(parts[1]) if len(parts) > 1 and parts[1] else total_size - 1
            if end >= total_size: end = total_size - 1
            content_length = end - start + 1

            obj = s3_client.get_object(Bucket=R2_BUCKET_NAME, Key=s3_key, Range=f"bytes={start}-{end}")
            return StreamingResponse(
                obj["Body"].iter_chunks(chunk_size=1024 * 512),
                status_code=206,
                media_type=content_type,
                headers={
                    "Content-Range": f"bytes {start}-{end}/{total_size}",
                    "Accept-Ranges": "bytes",
                    "Content-Length": str(content_length),
                    "Content-Disposition": f'inline; filename="{filename}"'
                }
            )
        else:
            obj = s3_client.get_object(Bucket=R2_BUCKET_NAME, Key=s3_key)
            return StreamingResponse(
                obj["Body"].iter_chunks(chunk_size=1024 * 512),
                media_type=content_type,
                headers={
                    "Accept-Ranges": "bytes",
                    "Content-Length": str(total_size),
                    "Content-Disposition": f'inline; filename="{filename}"'
                }
            )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Stream error: {str(e)}")

@app.post("/api/drive/save-file/{file_id}")
async def save_drive_file_edits(file_id: str, request: Request, user_id: Optional[str] = None):
    _u = _resolve_authenticated_store_user(request, user_id or None)
    user_id = str(_u.get("user_id") or "").strip()
    ident_keys = _user_ident_keys(_u, user_id)
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM drive_files WHERE id::text = %s::text AND LOWER(user_id::text) = ANY(%s)", (file_id, ident_keys))
    file = cursor.fetchone()

    if not file:
        conn.close()
        raise HTTPException(status_code=404, detail="File not found.")

    new_bytes = await request.body()
    new_size = len(new_bytes)
    size_diff = new_size - file["size_bytes"]

    s3_client.put_object(
        Bucket=R2_BUCKET_NAME,
        Key=file["s3_key"],
        Body=new_bytes,
        ContentType=request.headers.get("content-type") or file.get("file_type") or "application/octet-stream"
    )

    cursor.execute("UPDATE drive_files SET size_bytes = %s WHERE id::text = %s::text", (new_size, file_id))
    cursor.execute("UPDATE users SET storage_used_bytes = GREATEST(0, storage_used_bytes + %s) WHERE user_id = %s", (size_diff, user_id))
    conn.commit()
    conn.close()

    return {"status": "success", "new_size_bytes": new_size}

# ----------------- Mid-Cycle Cumulative Upgrades (Max 600 GB) -----------------
@app.post("/api/drive/upgrade-quote")
async def calculate_prorated_upgrade(payload: UpgradeQuoteRequest):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT tier, plan_price, storage_quota_bytes, subscription_end_at FROM users WHERE user_id = %s", (payload.user_id,))
    user = cursor.fetchone()
    conn.close()

    target_tier_key = payload.target_tier.lower().strip()
    target = PLAN_CONFIG.get(target_tier_key)
    if not target or target_tier_key == "free":
        raise HTTPException(status_code=400, detail="Invalid target plan.")

    current_price = float(user.get("plan_price") or 0.0) if user else 0.0
    current_quota = int(user.get("storage_quota_bytes") or PLAN_CONFIG["free"]["quota"]) if user else PLAN_CONFIG["free"]["quota"]
    sub_end = user.get("subscription_end_at") if user else None

    has_active_sub = is_sub_active(sub_end) and current_price > 0.0

    days_remaining = 0
    if has_active_sub and sub_end:
        if isinstance(sub_end, str):
            try:
                sub_end = datetime.fromisoformat(sub_end.replace("Z", "+00:00"))
            except Exception:
                pass
        sub_end_naive = sub_end.astimezone(timezone.utc).replace(tzinfo=None) if getattr(sub_end, "tzinfo", None) is not None else sub_end
        days_remaining = max(0, (sub_end_naive - datetime.utcnow()).days)

    surcharge = 0.80 if target_tier_key == "pro" else 0.50

    if has_active_sub:
        new_total_quota = current_quota + target["quota"]
        if new_total_quota > MAX_VAULT_BYTES:
            raise HTTPException(
                status_code=400,
                detail="Subscription limit reached. Net cumulative vault storage cannot exceed 3 TB (3000 GB)."
            )
        final_amount = round(target["price"] + surcharge, 2)
    else:
        final_amount = target["price"]
        new_total_quota = target["quota"]
        surcharge = 0.00

    return {
        "target_tier": target_tier_key,
        "target_name": target["name"],
        "charge_amount": final_amount,
        "days_remaining": days_remaining,
        "surcharge": surcharge,
        "target_quota_bytes": new_total_quota,
        "max_cap_bytes": MAX_VAULT_BYTES
    }

# ----------------- 20-Day Grace Period Automated Cleaner -----------------
@app.api_route("/api/cron/reconcile-subscriptions", methods=["GET", "POST"])
async def cron_reconcile_subscriptions(request: Request, secret: str = ""):
    if not _verify_cron_secret(request, secret):
        raise HTTPException(status_code=401, detail="Unauthorized cron invocation.")
    return await asyncio.to_thread(reconcile_all_subscriptions)


@app.post("/api/maintenance/prune-expired-vaults")
async def prune_expired_vaults(request: Request, secret: str = ""):
    if not _verify_cron_secret(request, secret):
        raise HTTPException(status_code=401, detail="Unauthorized maintenance invocation.")
    recon_stats = await asyncio.to_thread(reconcile_all_subscriptions)

    conn = get_db()
    cursor = conn.cursor()
    now = datetime.utcnow()

    cursor.execute("""
        SELECT user_id, tier, storage_used_bytes, storage_quota_bytes 
        FROM users 
        WHERE grace_period_end_at IS NOT NULL 
          AND grace_period_end_at <= %s 
          AND storage_used_bytes > storage_quota_bytes
    """, (now,))
    over_limit_users = cursor.fetchall()

    pruned_count = 0
    for u in over_limit_users:
        uid = u["user_id"]
        used = u["storage_used_bytes"]
        user_tier = (u.get("tier") or "free").lower()
        default_quota = PLAN_CONFIG.get(user_tier, PLAN_CONFIG["free"])["quota"]
        allowed_quota = u["storage_quota_bytes"] or default_quota

        cursor.execute("SELECT id, s3_key, size_bytes FROM drive_files WHERE user_id::text = %s::text ORDER BY created_at ASC", (uid,))
        files = cursor.fetchall()

        for f in files:
            if used <= allowed_quota:
                break
            try:
                s3_client.delete_object(Bucket=R2_BUCKET_NAME, Key=f["s3_key"])
            except Exception:
                pass
            
            cursor.execute("DELETE FROM drive_files WHERE id::text = %s::text", (f["id"],))
            used -= f["size_bytes"]
            pruned_count += 1

        cursor.execute("""
            UPDATE users 
            SET storage_used_bytes = %s, 
                grace_period_end_at = NULL 
            WHERE user_id = %s
        """, (max(0, used), uid))
        conn.commit()

    conn.close()
    return {**recon_stats, "status": "success", "processed_users": len(over_limit_users), "files_pruned": pruned_count}

@app.get("/api/user-profile")
async def get_user_profile(request: Request, user_id: Optional[str] = None):
    _u = _resolve_authenticated_store_user(request, user_id or None)
    user_id = str(_u.get("user_id") or _u.get("email") or "").strip()
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE user_id::text = %s::text OR LOWER(COALESCE(email, '')) = LOWER(%s) LIMIT 1", (user_id, user_id))
    row = cursor.fetchone()
    if not row:
        conn.close()
        return {"tier": "free", "user_id": user_id, "stripe_connected": False, "has_indian_bank": False}

    resolved_tier, resolved_quota, plan_price = resolve_user_tier(row)
    current_tier = (row.get("tier") or "free").lower()
    current_quota = row.get("storage_quota_bytes") or 0

    if current_tier != resolved_tier or current_quota < resolved_quota:
        try:
            cursor.execute("""
                UPDATE users 
                SET tier = %s, storage_quota_bytes = %s, grace_period_end_at = NULL 
                WHERE user_id = %s
            """, (resolved_tier, resolved_quota, user_id))
            conn.commit()
            row["tier"] = resolved_tier
        except Exception as ex:
            print(f"[PROFILE SYNC ERROR]: {ex}", flush=True)

    conn.close()

    has_indian = bool(row.get("bank_account_number") or row.get("upi_id"))
    masked_acc = f"...{row.get('bank_account_number')[-4:]}" if row.get("bank_account_number") else None

    return {
        "tier": resolved_tier,
        "email": row.get("email"),
        "user_id": row.get("user_id"),
        "brand_title": row.get("brand_title"),
        "brand_slug": row.get("brand_slug"),
        "brand_logo_url": row.get("brand_logo_url"),
        "brand_bg_url": row.get("brand_bg_url"),
        "brand_accent_color": row.get("brand_accent_color") or "#6366f1",
        "stripe_connected": bool(row.get("stripe_account_id")),
        "payout_method": row.get("payout_method") or "stripe",
        "payout_country": row.get("payout_country") or "US",
        "has_indian_bank": has_indian,
        "bank_name": row.get("bank_name"),
        "bank_ifsc": row.get("bank_ifsc"),
        "bank_account_holder": row.get("bank_account_holder"),
        "indian_bank_masked": masked_acc,
        "upi_id": row.get("upi_id"),
        "subscription_end_at": str(row.get("subscription_end_at"))[:19] if row.get("subscription_end_at") else None,
        "grace_period_end_at": str(row.get("grace_period_end_at"))[:19] if row.get("grace_period_end_at") else None
    }

def _get_dodo_api_config() -> tuple:
    """Returns (dodo_api_key, dodo_base_url) matching test vs live mode consistently."""
    dodo_api_key = (os.getenv("DODO_API_KEY") or os.getenv("DODO_PAYMENTS_API_KEY") or "").strip()
    explicit_dodo_url = os.getenv("DODO_API_URL", "").strip().rstrip("/")
    if explicit_dodo_url:
        dodo_base = explicit_dodo_url
    else:
        dodo_mode = os.getenv("DODO_ENV", os.getenv("DODO_MODE", "")).strip().lower()
        if dodo_mode in ("live", "prod", "production") or dodo_api_key.startswith("live_"):
            dodo_base = "https://live.dodopayments.com"
        elif dodo_mode == "test" or dodo_api_key.startswith("test_") or "test" in DODO_WEBHOOK_SECRET.lower():
            dodo_base = "https://test.dodopayments.com"
        else:
            dodo_base = "https://test.dodopayments.com"
    return dodo_api_key, dodo_base


def _parse_dodo_end_dt(dodo_sub_data: dict) -> datetime:
    for key in ("next_billing_date", "current_period_end", "expires_at", "subscription_end_at"):
        raw = dodo_sub_data.get(key)
        if not raw:
            continue
        try:
            dt = datetime.fromisoformat(str(raw).strip().replace("Z", "+00:00"))
            if getattr(dt, "tzinfo", None) is not None:
                dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
            return dt
        except Exception:
            continue
    return datetime.utcnow() + timedelta(days=30)


def upsert_dodo_subscription_for_user(
    cursor,
    conn,
    user_ident: Optional[str],
    dodo_sub_data: dict,
    force_active: Optional[bool] = None,
) -> dict:
    """
    Shared idempotent Dodo subscription fulfillment helper used by BOTH:
      - POST /api/webhook/dodo
      - POST /api/dodo/verify-subscription
    Maps product_id dynamically, upserts user_subscriptions keyed by dodo_subscription_id,
    and recalculates/syncs users.tier + storage_quota_bytes via compute_user_entitlements.
    """
    data = dict(dodo_sub_data or {})
    metadata = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
    customer_info = data.get("customer") if isinstance(data.get("customer"), dict) else {}

    product_id = str(data.get("product_id") or "").strip()
    if not product_id:
        cart = data.get("product_cart") or []
        if cart and isinstance(cart, list) and isinstance(cart[0], dict):
            product_id = str(cart[0].get("product_id") or "").strip()

    detected_tier = DODO_PRODUCT_MAP.get(product_id) or next(
        (t for t, pid in DODO_PRODUCT_IDS.items() if pid == product_id),
        None,
    )
    if not detected_tier:
        detected_tier = metadata.get("plan_id") or metadata.get("tier") or metadata.get("plan")
    tier_key = str(detected_tier or "micro").strip().lower()
    if tier_key not in PLAN_CONFIG or tier_key == "free":
        tier_key = "micro"

    tier_info = PLAN_CONFIG[tier_key]
    target_quota = int(tier_info["quota"])
    target_gb = int(round(target_quota / (1024 ** 3)))
    target_price = float(tier_info["price"])
    plan_name = str(tier_info["name"])

    cust_email = str(
        customer_info.get("email")
        or data.get("customer_email")
        or metadata.get("email")
        or ""
    ).strip().lower()
    raw_ident = str(user_ident or metadata.get("user_id") or metadata.get("userId") or cust_email or "").strip()

    # Resolve canonical user row in users table (supports UUID or email)
    user_row = None
    for cand in [raw_ident, cust_email]:
        if not cand or cand == "zephyr_user":
            continue
        cursor.execute(
            "SELECT * FROM users WHERE user_id::text = %s::text OR LOWER(COALESCE(email, '')) = LOWER(%s) LIMIT 1",
            (cand, cand),
        )
        r = cursor.fetchone()
        if r:
            user_row = dict(r)
            break

    canonical_uid = str((user_row or {}).get("user_id") or raw_ident or cust_email).strip()
    canonical_email = str((user_row or {}).get("email") or cust_email or (raw_ident if "@" in raw_ident else "")).strip().lower() or None

    if not canonical_uid and canonical_email:
        try:
            cursor.execute("SELECT id FROM auth.users WHERE LOWER(email) = LOWER(%s) LIMIT 1", (canonical_email,))
            ar = cursor.fetchone()
            if ar and ar.get("id"):
                canonical_uid = str(ar["id"])
        except Exception:
            conn.rollback()

    if not canonical_uid:
        raise ValueError("Unable to resolve user_id or email for Dodo subscription fulfillment.")

    dodo_sub_id = str(
        data.get("subscription_id")
        or data.get("id")
        or data.get("payment_id")
        or ""
    ).strip()

    sub_status = str(data.get("status") or "").strip().lower()
    cancel_at_next = bool(data.get("cancel_at_next_billing_date", False))
    if force_active is not None:
        is_active = bool(force_active)
    elif sub_status in ("cancelled", "canceled", "expired", "failed"):
        is_active = False
    else:
        is_active = True

    auto_renew = (not cancel_at_next) if is_active else False
    sub_end = _parse_dodo_end_dt(data)
    if not is_active and (sub_status in ("expired", "failed") or not cancel_at_next):
        sub_end = min(sub_end, datetime.utcnow())

    existing_row = None
    if dodo_sub_id:
        cursor.execute(
            "SELECT id FROM user_subscriptions WHERE dodo_subscription_id = %s LIMIT 1",
            (dodo_sub_id,),
        )
        existing_row = cursor.fetchone()

    row_status_val = "active" if (is_active and sub_end > datetime.utcnow()) else "expired"
    cap_val = bool(cancel_at_next) if is_active else True
    gw_status_val = sub_status or ("active" if is_active else "cancelled")
    now_sync = datetime.utcnow()
    if existing_row:
        cursor.execute(
            """
            UPDATE user_subscriptions
            SET user_id = %s,
                tier = %s,
                quota_bytes = %s,
                price = %s,
                auto_renew = %s,
                cancel_at_period_end = %s,
                status = %s,
                gateway_status = %s,
                last_synced_at = %s,
                subscription_end_at = %s
            WHERE id = %s
            """,
            (
                canonical_uid,
                tier_key,
                target_quota,
                target_price,
                auto_renew,
                cap_val,
                row_status_val,
                gw_status_val,
                now_sync,
                sub_end,
                existing_row["id"],
            ),
        )
    else:
        cursor.execute(
            """
            INSERT INTO user_subscriptions (
                user_id, tier, quota_bytes, price,
                auto_renew, cancel_at_period_end, status, gateway_status, last_synced_at,
                subscription_end_at, dodo_subscription_id
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                canonical_uid,
                tier_key,
                target_quota,
                target_price,
                auto_renew,
                cap_val,
                row_status_val,
                gw_status_val,
                now_sync,
                sub_end,
                dodo_sub_id or None,
            ),
        )
    conn.commit()

    # Recalculate and sync users table via Single Source of Truth compute_user_entitlements
    ident_keys = _resolve_user_ident_keys(cursor, canonical_uid)
    if canonical_email and canonical_email not in ident_keys:
        ident_keys.append(canonical_email)
    cursor.execute(
        """
        SELECT tier, quota_bytes, price, auto_renew, subscription_end_at
        FROM user_subscriptions
        WHERE LOWER(user_id::text) = ANY(%s)
        """,
        (ident_keys,),
    )
    sub_rows = cursor.fetchall() or []

    # Refresh user_row after commit
    if not user_row:
        cursor.execute(
            "SELECT * FROM users WHERE user_id::text = %s::text OR LOWER(COALESCE(email, '')) = LOWER(%s) LIMIT 1",
            (canonical_uid, canonical_email or canonical_uid),
        )
        r_u = cursor.fetchone()
        if r_u:
            user_row = dict(r_u)

    ent = compute_user_entitlements(user_row or {"user_id": canonical_uid, "email": canonical_email}, sub_rows)
    active_ends = [
        _parse_dodo_end_dt({"subscription_end_at": r.get("subscription_end_at")})
        for r in sub_rows
        if is_sub_active(r.get("subscription_end_at"))
    ]
    max_end = max(active_ends) if active_ends else sub_end
    grace_end = None if ent["tier"] != "free" else (datetime.utcnow() + timedelta(days=20))

    if user_row and user_row.get("user_id"):
        cursor.execute(
            """
            UPDATE users
            SET tier = %s,
                storage_quota_bytes = %s,
                plan_price = %s,
                subscription_end_at = %s,
                grace_period_end_at = %s,
                email = COALESCE(email, %s)
            WHERE user_id::text = %s::text
            """,
            (
                ent["tier"],
                ent["quota_bytes"],
                ent["plan_price"],
                max_end,
                grace_end,
                canonical_email,
                str(user_row["user_id"]),
            ),
        )
    else:
        cursor.execute(
            """
            INSERT INTO users (user_id, email, tier, storage_quota_bytes, plan_price, subscription_end_at, grace_period_end_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (user_id) DO UPDATE SET
                tier = EXCLUDED.tier,
                storage_quota_bytes = EXCLUDED.storage_quota_bytes,
                plan_price = EXCLUDED.plan_price,
                subscription_end_at = EXCLUDED.subscription_end_at,
                grace_period_end_at = EXCLUDED.grace_period_end_at,
                email = COALESCE(EXCLUDED.email, users.email)
            """,
            (
                canonical_uid,
                canonical_email,
                ent["tier"],
                ent["quota_bytes"],
                ent["plan_price"],
                max_end,
                grace_end,
            ),
        )
    conn.commit()

    return {
        "user_id": str((user_row or {}).get("user_id") or canonical_uid),
        "subscription_id": dodo_sub_id,
        "sub_tier": tier_key,
        "sub_name": plan_name,
        "sub_gb": target_gb,
        "is_active": is_active,
        "auto_renew": auto_renew,
        "tier": ent["tier"],
        "effective_gb": ent["effective_gb"],
        "quota_bytes": ent["quota_bytes"],
        "plan_price": ent["plan_price"],
    }


# Public alias for shared fulfillment across webhook, verifier, and tests
fulfill_dodo_subscription = upsert_dodo_subscription_for_user


# ----------------- Dodo Payments Webhook -----------------
@app.post("/api/webhook/dodo")
async def dodo_webhook(request: Request):
    try:
        raw_body = await request.body()
        payload = json.loads(raw_body.decode("utf-8")) if raw_body else {}
    except Exception as parse_err:
        print(f"[DODO WEBHOOK ERROR]: Invalid JSON payload: {parse_err}", flush=True)
        raise HTTPException(status_code=400, detail="Invalid JSON payload")

    headers = {
        "webhook-id": request.headers.get("webhook-id"),
        "webhook-timestamp": request.headers.get("webhook-timestamp"),
        "webhook-signature": request.headers.get("webhook-signature") or request.headers.get("x-dodo-signature"),
    }

    if DODO_WEBHOOK_SECRET:
        if not verify_dodo_svix_signature(raw_body, headers, DODO_WEBHOOK_SECRET):
            print("[DODO WEBHOOK ERROR]: Invalid Svix webhook signature.", flush=True)
            raise HTTPException(status_code=401, detail="Invalid webhook signature")

    event_type = str(payload.get("type") or payload.get("event") or "").strip().lower()
    data_block = payload.get("data") if isinstance(payload.get("data"), dict) else payload
    metadata = data_block.get("metadata") or payload.get("metadata") or {}
    if not isinstance(metadata, dict):
        metadata = {}

    user_id = metadata.get("user_id") or metadata.get("userId") or metadata.get("metadata_user_id")
    customer_info = data_block.get("customer") or payload.get("customer") or {}
    user_email = (
        (customer_info.get("email") if isinstance(customer_info, dict) else None)
        or data_block.get("customer_email")
        or payload.get("customer_email")
        or metadata.get("email")
    )

    conn = get_db()
    cursor = conn.cursor()
    try:
        if event_type in (
            "subscription.active",
            "subscription.renewed",
            "subscription.updated",
            "payment.succeeded",
            "checkout.session.completed",
        ):
            sub_status = str(data_block.get("status") or "").strip().lower()
            force_active = False if (event_type == "subscription.updated" and sub_status in ("cancelled", "canceled", "expired", "failed")) else True
            # For payment.succeeded without a subscription_id, skip creating a phantom subscription if it isn't a plan product
            has_plan_product = bool(
                data_block.get("subscription_id")
                or data_block.get("product_id") in DODO_PRODUCT_MAP
                or data_block.get("product_id") in DODO_PRODUCT_IDS.values()
                or metadata.get("plan_id")
            )
            if has_plan_product or event_type.startswith("subscription."):
                res = upsert_dodo_subscription_for_user(
                    cursor,
                    conn,
                    user_id or user_email,
                    data_block,
                    force_active=force_active,
                )
                print(
                    f"[DODO WEBHOOK OK]: event={event_type} sub_id={res['subscription_id']} tier={res['tier']} effective_gb={res['effective_gb']}",
                    flush=True,
                )

        elif event_type in ("subscription.cancelled", "subscription.expired", "subscription.failed"):
            res = upsert_dodo_subscription_for_user(
                cursor,
                conn,
                user_id or user_email,
                data_block,
                force_active=False,
            )
            print(
                f"[DODO WEBHOOK DEACTIVATE]: event={event_type} sub_id={res['subscription_id']} tier={res['tier']} effective_gb={res['effective_gb']}",
                flush=True,
            )
    except Exception as wh_err:
        conn.rollback()
        print(f"[DODO WEBHOOK PROCESSING ERROR]: event={event_type} err={type(wh_err).__name__}: {wh_err}", flush=True)
        raise HTTPException(status_code=500, detail=f"Dodo webhook processing failed: {wh_err}")
    finally:
        conn.close()

    return {"status": "success", "event": event_type}

# ----------------- Lemon Squeezy Fallback Webhook -----------------
@app.post("/api/webhook/lemonsqueezy")
async def lemon_webhook(request: Request):
    try:
        payload = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON payload")

    event_name = payload.get("meta", {}).get("event_name", "")
    custom_data = payload.get("meta", {}).get("custom_data") or {}
    user_id = custom_data.get("user_id") if isinstance(custom_data, dict) else None

    attributes = payload.get("data", {}).get("attributes") or {}
    user_email = attributes.get("user_email")

    conn = get_db()
    cursor = conn.cursor()

    if not user_id and user_email:
        try:
            cursor.execute("SELECT id FROM auth.users WHERE LOWER(email) = LOWER(%s)", (user_email.strip(),))
            auth_row = cursor.fetchone()
            if auth_row and auth_row.get("id"):
                user_id = str(auth_row["id"])
        except Exception as e:
            print(f"[AUTH LOOKUP NOTICE]: {e}", flush=True)

    if event_name in ["order_created", "subscription_created", "subscription_resumed", "subscription_payment_success"]:
        sub_end = datetime.utcnow() + timedelta(days=30)
        if user_id:
            cursor.execute("""
                INSERT INTO users (user_id, email, tier, storage_quota_bytes, plan_price, subscription_end_at, grace_period_end_at)
                VALUES (%s, %s, 'pro', 214748364800, 7.00, %s, NULL)
                ON CONFLICT (user_id) DO UPDATE SET 
                    tier = 'pro', 
                    storage_quota_bytes = 214748364800, 
                    plan_price = 7.00, 
                    subscription_end_at = EXCLUDED.subscription_end_at, 
                    grace_period_end_at = NULL, 
                    email = COALESCE(EXCLUDED.email, users.email)
            """, (user_id, user_email, sub_end))
        elif user_email:
            cursor.execute("""
                UPDATE users 
                SET tier = 'pro', storage_quota_bytes = 214748364800, plan_price = 7.00, subscription_end_at = %s, grace_period_end_at = NULL 
                WHERE LOWER(email) = LOWER(%s)
            """, (sub_end, user_email.strip(),))
        conn.commit()

    elif event_name in ["subscription_cancelled", "subscription_expired", "subscription_paused"]:
        grace_end = datetime.utcnow() + timedelta(days=20)
        if user_id:
            cursor.execute("""
                UPDATE users 
                SET tier = 'free', storage_quota_bytes = 5368709120, plan_price = 0.00, grace_period_end_at = %s 
                WHERE user_id = %s
            """, (grace_end, user_id,))
        elif user_email:
            cursor.execute("""
                UPDATE users 
                SET tier = 'free', storage_quota_bytes = 5368709120, plan_price = 0.00, grace_period_end_at = %s 
                WHERE LOWER(email) = LOWER(%s)
            """, (grace_end, user_email.strip()))
        conn.commit()

    conn.close()
    return {"status": "received"}
# -------------------------------------------------------------
# AI 4K SUPER-RESOLUTION ENDPOINT (REAL-ESRGAN VIA REPLICATE)
# -------------------------------------------------------------
import tempfile

@app.post("/api/drive/ai-upscale")
async def ai_upscale_endpoint(
    file: UploadFile = File(...),
    user_id: str = Form(...)
):
    tmp_path = None
    try:
        # Read uploaded image bytes
        contents = await file.read()
        ext = os.path.splitext(file.filename)[1] if file.filename else ".png"

        # Create a temp file on disk so Replicate gets a real path and valid filename
        with tempfile.NamedTemporaryFile(suffix=ext, delete=False) as tmp:
            tmp.write(contents)
            tmp_path = tmp.name

        # Send to Replicate Real-ESRGAN (lazy import to speed up app startup)
        import replicate
        with open(tmp_path, "rb") as image_file:
            output = replicate.run(
            "sczhou/codeformer:7de2ea26c616d5bf2245ad0d5e24f0ff9a6204578a5c876db53142edd9d2cd56",
            input={
                "image": image_file,
                "upscale": 4,
                "face_upsample": True,
                "background_enhance": False,  # CRITICAL: Disables the "plastic" AI smoothing on text & charts!
                "codeformer_fidelity": 1.0    # CRITICAL: 1.0 absolutely locks the original facial expression (0% hallucination).
            }
        )

        # Replicate can return a URL string, FileOutput, or list of URLs
        upscaled_url = str(output[0]) if isinstance(output, list) else str(output)
        return JSONResponse({"upscaled_url": upscaled_url})

    except Exception as e:
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        # Clean up temporary disk file
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except Exception:
                pass
def send_zephyr_email(to_email: str, subject: str, html_content: str) -> bool:
    """Dispatches transactional email via Resend API."""
    api_key = os.getenv("RESEND_API_KEY")
    if not api_key:
        print("[Resend] Skipped dispatch: RESEND_API_KEY environment variable is missing.")
        return False
    resend.api_key = api_key
    try:
        params = {
            "from": "Zephyr Drive <onboarding@resend.dev>",
            "to": [to_email],
            "subject": subject,
            "html": html_content,
        }
        resend.Emails.send(params)
        print(f"[Resend] Email successfully sent to {to_email}")
        return True
    except Exception as e:
        print(f"[Resend] Failed to send email to {to_email}: {e}")
        return False


# ----------------------------------------------------
# TRANSACTIONAL EMAIL TRIGGERS
# ----------------------------------------------------

@app.post("/api/email/welcome")
async def email_welcome_kit(payload: dict):
    """Sends account confirmation and zero-knowledge security guidelines."""
    email = payload.get("email")
    if not email:
        raise HTTPException(status_code=400, detail="Missing recipient email")
    
    html = f"""
    <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #05070d; color: #f8fafc; padding: 32px; border-radius: 16px; border: 1px solid rgba(255,255,255,0.1); max-width: 600px; margin: 0 auto;">
        <h2 style="color: #6366f1; margin-top: 0;">Welcome to Zephyr Drive</h2>
        <p style="color: #cbd5e1; line-height: 1.6;">Your private vault is active. All files uploaded to your drive are encrypted client-side using AES-256 before reaching Cloudflare R2 edge nodes.</p>
        <div style="background: rgba(255,255,255,0.03); border-left: 4px solid #6366f1; padding: 14px 18px; margin: 20px 0; border-radius: 4px;">
            <p style="color: #e2e8f0; font-size: 13px; margin: 0;"><strong>Zero-Knowledge Reminder:</strong> Only you hold your encryption keys. Never lose your master credentials—lost keys cannot be recovered by server administrators.</p>
        </div>
        <p style="color: #64748b; font-size: 12px; margin-top: 24px;">© 2026 Zephyr Systems. Zero-Knowledge Edge Storage.</p>
    </div>
    """
    success = send_zephyr_email(email, "Welcome to Zephyr Drive — Security & Setup", html)
    return {"success": success}

@app.post("/api/email/transfer-downloaded")
async def email_transfer_notification(payload: dict):
    """Notifies the file owner when a shared payload is unlocked or downloaded."""
    owner_email = payload.get("owner_email")
    file_name = payload.get("file_name", "Encrypted File")
    download_time = payload.get("timestamp", "Just now")
    if not owner_email:
        raise HTTPException(status_code=400, detail="Missing owner email")

    html = f"""
    <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #05070d; color: #f8fafc; padding: 32px; border-radius: 16px; border: 1px solid rgba(255,255,255,0.1); max-width: 600px; margin: 0 auto;">
        <h2 style="color: #10b981; margin-top: 0;">Transfer Downloaded</h2>
        <p style="color: #cbd5e1; line-height: 1.6;">Your shared file has been successfully decrypted and downloaded by the recipient.</p>
        <ul style="color: #94a3b8; font-size: 14px; line-height: 1.8;">
            <li><strong>File:</strong> {file_name}</li>
            <li><strong>Timestamp:</strong> {download_time}</li>
            <li><strong>Transfer Security:</strong> Verified End-to-End</li>
        </ul>
        <p style="color: #64748b; font-size: 12px; margin-top: 24px;">© 2026 Zephyr Systems. Zero-Knowledge Edge Storage.</p>
    </div>
    """
    success = send_zephyr_email(owner_email, f"Transfer Accessed: {file_name}", html)
    return {"success": success}

@app.post("/api/email/contact-relay")
async def email_contact_relay(payload: dict):
    """Relays visitor inquiries from contact.html directly to administrator email."""
    visitor_email = payload.get("email")
    subject = payload.get("subject", "General Inquiry")
    message = payload.get("message", "")
    
    html = f"""
    <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #05070d; color: #f8fafc; padding: 32px; border-radius: 16px; border: 1px solid rgba(255,255,255,0.1); max-width: 600px; margin: 0 auto;">
        <h2 style="color: #38bdf8; margin-top: 0;">New Inbound Support Inquiry</h2>
        <p style="color: #94a3b8;"><strong>From:</strong> {visitor_email}</p>
        <p style="color: #94a3b8;"><strong>Subject:</strong> {subject}</p>
        <div style="background: rgba(255,255,255,0.05); padding: 16px; border-radius: 8px; color: #f1f5f9; margin-top: 16px;">
            {message}
        </div>
    </div>
    """
    admin_target = os.getenv("ADMIN_EMAIL", "priyamrana069@gmail.com")
    success = send_zephyr_email(admin_target, f"[Zephyr Support] {subject}", html)
    return {"success": success}

# Mapped directly to your active Dodo Payments Product IDs (optional env overrides supported)
DODO_PRODUCT_IDS = {
    "micro": os.getenv("DODO_PRODUCT_ID_MICRO", "pdt_0NoSL8gp9fUEk5GKwdB1O").strip() or "pdt_0NoSL8gp9fUEk5GKwdB1O",
    "lite":  os.getenv("DODO_PRODUCT_ID_LITE", "pdt_0NoSLFQFIcnqD2weSbr0d").strip() or "pdt_0NoSLFQFIcnqD2weSbr0d",
    "plus":  os.getenv("DODO_PRODUCT_ID_PLUS", "pdt_0NoSKxDY49vabp3Ishvdl").strip() or "pdt_0NoSKxDY49vabp3Ishvdl",
    "pro":   os.getenv("DODO_PRODUCT_ID_PRO", "pdt_0NoSL3I1qb5yIZTPzv71H").strip() or "pdt_0NoSL3I1qb5yIZTPzv71H",
}

# --- Free Keep-Alive Health Check (Prevents Render spin-down) ---
@app.get("/health")
def health_check():
    return {"status": "ok"}

# ============================================================
# ============================================================
# ============================================================
# ============================================================
# 100% DIRECT PAYOUT ENGINE (QR, UPI & BANK TRANSFER + AUTO-UNLOCK)
# ============================================================
import stripe
import json
import uuid
import re
import urllib.parse
from fastapi import Request

stripe.api_key = os.getenv("STRIPE_SECRET_KEY")


def _init_payout_db():
    conn = None
    try:
        conn = get_db()
        conn.rollback()
        cursor = conn.cursor()
        for stmt in [
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS stripe_account_id TEXT;",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS stripe_payouts_enabled INTEGER DEFAULT 0;",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS stripe_details_submitted INTEGER DEFAULT 0;",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS payout_method TEXT;",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS payout_details TEXT;",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS cashfree_active BOOLEAN DEFAULT FALSE;",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS cashfree_vendor_id VARCHAR(120);",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS cashfree_label VARCHAR(160);",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS cashfree_upi VARCHAR(255);",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS cashfree_bank_last4 VARCHAR(10);",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS paypal_active BOOLEAN DEFAULT FALSE;",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS paypal_email VARCHAR(255);",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS paypal_payer_id VARCHAR(120);",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS wise_active BOOLEAN DEFAULT FALSE;",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS wise_handle VARCHAR(255);",
            """
            CREATE TABLE IF NOT EXISTS escrow_payment_sessions (
                tx_ref TEXT PRIMARY KEY,
                file_id TEXT,
                creator_email TEXT,
                amount REAL,
                currency TEXT DEFAULT 'INR',
                payout_method TEXT,
                payment_status TEXT DEFAULT 'PENDING',
                utr_number TEXT,
                unlocked_token TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """
        ]:
            try:
                cursor.execute(stmt)
                conn.commit()
            except Exception:
                conn.rollback()

        # Idempotent startup auto-backfill from legacy single-method payout columns
        try:
            cursor.execute("""
                SELECT user_id, payout_method, payout_details, stripe_payouts_enabled,
                       cashfree_vendor_id, cashfree_label, paypal_email, wise_handle
                FROM users
                WHERE stripe_payouts_enabled = 1
                  AND payout_method IS NOT NULL
                  AND payout_details IS NOT NULL
            """)
            legacy_rows = cursor.fetchall() or []
            for lr in legacy_rows:
                lr_d = dict(lr) if isinstance(lr, dict) else {}
                uid = lr_d.get("user_id")
                lmethod = str(lr_d.get("payout_method") or "").strip().lower()
                try:
                    ldet = json.loads(lr_d.get("payout_details") or "{}")
                except Exception:
                    ldet = {}
                if not uid or not isinstance(ldet, dict):
                    continue
                if lmethod == "cashfree" and not (lr_d.get("cashfree_vendor_id") or lr_d.get("cashfree_label")):
                    vid = str(ldet.get("cashfree_vendor_id") or "").strip() or None
                    lbl = str(ldet.get("label") or "").strip() or None
                    dest = str(ldet.get("destination") or "").strip()
                    upi_val = dest if "@" in dest else None
                    m_last4 = re.search(r"(\d{4})", dest or lbl or "")
                    last4 = m_last4.group(1) if (m_last4 and not upi_val) else None
                    cursor.execute(
                        """
                        UPDATE users
                        SET cashfree_active = TRUE,
                            cashfree_vendor_id = COALESCE(cashfree_vendor_id, %s),
                            cashfree_label = COALESCE(cashfree_label, %s),
                            cashfree_upi = COALESCE(cashfree_upi, %s),
                            cashfree_bank_last4 = COALESCE(cashfree_bank_last4, %s)
                        WHERE user_id::text = %s::text
                        """,
                        (vid, lbl or (f"Cashfree Bank (••••{last4})" if last4 else (f"Cashfree UPI ({upi_val})" if upi_val else "Cashfree Easy Split")), upi_val, last4, str(uid)),
                    )
                elif lmethod == "paypal" and not lr_d.get("paypal_email"):
                    pp_email = str(ldet.get("paypal_email") or "").strip() or None
                    pp_payer = str(ldet.get("paypal_payer_id") or "").strip() or None
                    if pp_email or pp_payer:
                        cursor.execute(
                            """
                            UPDATE users
                            SET paypal_active = TRUE,
                                paypal_email = COALESCE(paypal_email, %s),
                                paypal_payer_id = COALESCE(paypal_payer_id, %s)
                            WHERE user_id::text = %s::text
                            """,
                            (pp_email, pp_payer, str(uid)),
                        )
                elif lmethod in ("wise", "bank") and not lr_d.get("wise_handle"):
                    wh = str(ldet.get("wise_handle") or ldet.get("account_number") or ldet.get("label") or "").strip() or None
                    if wh:
                        if lmethod == "bank" or (wh.isdigit() and len(wh) >= 4):
                            wh = f"Bank ••••{wh[-4:]}"
                        cursor.execute(
                            """
                            UPDATE users
                            SET wise_active = TRUE,
                                wise_handle = COALESCE(wise_handle, %s)
                            WHERE user_id::text = %s::text
                            """,
                            (wh, str(uid)),
                        )
            conn.commit()
        except Exception as bf_err:
            conn.rollback()
            print(f"[PAYOUT BACKFILL NOTICE]: {bf_err}")
    except Exception as e:
        if conn:
            try:
                conn.rollback()
            except Exception:
                pass
        print(f"[PAYOUT DB INIT NOTICE]: {e}")
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass

_init_payout_db()


def _db_get_user_and_plan(user_ident: str):
    """Fetches user payout status and checks whether the user is on a Paid Plan."""
    conn = None
    try:
        conn = get_db()
        conn.rollback()
        cursor = conn.cursor()
        for col in ["email", "user_id"]:
            try:
                if col == "email":
                    cursor.execute("SELECT * FROM users WHERE LOWER(COALESCE(email, '')) = LOWER(%s) LIMIT 1", (user_ident,))
                else:
                    cursor.execute("SELECT * FROM users WHERE user_id::text = %s::text LIMIT 1", (user_ident,))
                row = cursor.fetchone()
                if row:
                    if isinstance(row, dict):
                        user_dict = row
                    else:
                        col_names = [desc[0] for desc in cursor.description]
                        user_dict = dict(zip(col_names, row))
                    return conn, cursor, user_dict, col
            except Exception:
                conn.rollback()
        return conn, cursor, None, "email"
    except Exception:
        if conn:
            try:
                conn.close()
            except Exception:
                pass
        return None, None, None, "email"


def _is_user_on_paid_plan(user_dict: dict) -> bool:
    """Returns True ONLY if user has Zephyr Plus (80 GB) or Pro (200 GB) plan."""
    if not user_dict:
        return False

    plan_val = str(
        user_dict.get("plan") or
        user_dict.get("plan_id") or
        user_dict.get("tier") or
        user_dict.get("subscription_tier") or
        "free"
    ).lower().strip()

    if any(tier in plan_val for tier in ("plus", "pro", "studio", "unlimited")):
        return True

    if user_dict.get("is_pro"):
        return True

    for quota_col in ["storage_limit_gb", "storage_gb", "max_storage_gb", "quota_gb"]:
        val = user_dict.get(quota_col)
        if val is not None:
            try:
                if float(val) >= 75.0:
                    return True
            except Exception:
                pass

    for byte_col in ["storage_limit", "max_storage", "quota_bytes"]:
        val = user_dict.get(byte_col)
        if val is not None:
            try:
                if float(val) >= 75 * (1024 ** 3):
                    return True
            except Exception:
                pass

    return False

def _parse_legacy_payout_json(user_row: dict) -> tuple:
    method = str((user_row or {}).get("payout_method") or "").strip().lower()
    raw = (user_row or {}).get("payout_details")
    enabled = bool((user_row or {}).get("stripe_payouts_enabled")) and bool(raw)
    details = {}
    if raw:
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                details = parsed
        except Exception:
            details = {}
    return method, enabled, details


def _backfill_legacy_payout_rail(cursor, user_dict: Optional[dict], matched_col: str, user_ident: str):
    """Preserves a legacy single-method payout row in per-rail columns before another rail updates users."""
    if not user_dict:
        return
    lmethod, lenabled, ldet = _parse_legacy_payout_json(user_dict)
    if not lenabled or not lmethod:
        return
    if lmethod == "cashfree" and not (user_dict.get("cashfree_vendor_id") or user_dict.get("cashfree_label")):
        vid = str(ldet.get("cashfree_vendor_id") or "").strip() or None
        dest = str(ldet.get("destination") or "").strip()
        upi_val = dest if "@" in dest else None
        lbl = str(ldet.get("label") or "").strip() or None
        m_last4 = re.search(r"(\d{4})", dest or lbl or "")
        last4 = m_last4.group(1) if (m_last4 and not upi_val) else None
        if not lbl:
            lbl = f"Cashfree UPI ({upi_val})" if upi_val else (f"Cashfree Bank (••••{last4})" if last4 else "Cashfree Easy Split")
        cursor.execute(
            f"""
            UPDATE users
            SET cashfree_active = TRUE,
                cashfree_vendor_id = COALESCE(cashfree_vendor_id, %s),
                cashfree_label = COALESCE(cashfree_label, %s),
                cashfree_upi = COALESCE(cashfree_upi, %s),
                cashfree_bank_last4 = COALESCE(cashfree_bank_last4, %s)
            WHERE {matched_col}::text = %s::text
            """,
            (vid, lbl, upi_val, last4, str(user_ident)),
        )
    elif lmethod == "paypal" and not (user_dict.get("paypal_email") or user_dict.get("paypal_payer_id")):
        pp_email = str(ldet.get("paypal_email") or "").strip() or None
        pp_payer = str(ldet.get("paypal_payer_id") or "").strip() or None
        if pp_email or pp_payer:
            cursor.execute(
                f"""
                UPDATE users
                SET paypal_active = TRUE,
                    paypal_email = COALESCE(paypal_email, %s),
                    paypal_payer_id = COALESCE(paypal_payer_id, %s)
                WHERE {matched_col}::text = %s::text
                """,
                (pp_email, pp_payer, str(user_ident)),
            )
    elif lmethod in ("wise", "bank") and not user_dict.get("wise_handle"):
        wh = str(ldet.get("wise_handle") or "").strip()
        if not wh:
            acct = str(ldet.get("account_number") or "").strip()
            wh = f"Bank ••••{acct[-4:]}" if len(acct) >= 4 else str(ldet.get("label") or "").strip()
        if wh:
            cursor.execute(
                f"""
                UPDATE users
                SET wise_active = TRUE,
                    wise_handle = COALESCE(wise_handle, %s)
                WHERE {matched_col}::text = %s::text
                """,
                (wh[:255], str(user_ident)),
            )


def get_seller_active_payout_rails(user_row: dict) -> dict:
    """
    Single shared helper returning independent simultaneous multi-rail payout state
    with read-time fallback to legacy single-method columns (so Cashfree Bank ••••1191
    and other legacy links stay live even before/during migration).
    """
    u = user_row or {}
    lmethod, lenabled, ldet = _parse_legacy_payout_json(u)

    # Cashfree (India / INR)
    cf_vendor_id = str(u.get("cashfree_vendor_id") or "").strip()
    cf_label = str(u.get("cashfree_label") or "").strip()
    cf_upi = str(u.get("cashfree_upi") or "").strip()
    cf_last4 = str(u.get("cashfree_bank_last4") or "").strip()
    cf_active_col = u.get("cashfree_active")
    if lmethod == "cashfree" and lenabled:
        if not cf_vendor_id:
            cf_vendor_id = str(ldet.get("cashfree_vendor_id") or "").strip()
        if not cf_label:
            cf_label = str(ldet.get("label") or "").strip()
        dest = str(ldet.get("destination") or "").strip()
        if not cf_upi and "@" in dest:
            cf_upi = dest
        if not cf_last4 and not cf_upi:
            m4 = re.search(r"(\d{4})", dest or cf_label)
            if m4:
                cf_last4 = m4.group(1)
    cf_connected = bool(cf_vendor_id or cf_label or cf_upi or cf_last4)
    if cf_active_col is None:
        cf_active = bool(lmethod == "cashfree" and lenabled and cf_connected)
    else:
        cf_active = bool(cf_active_col) and cf_connected
    if cf_connected and not cf_label:
        if cf_upi:
            cf_label = f"Cashfree UPI ({cf_upi})"
        elif cf_last4:
            cf_label = f"Cashfree Bank (••••{cf_last4})"
        else:
            cf_label = "Cashfree Easy Split"

    # PayPal (Global / USD)
    pp_email = str(u.get("paypal_email") or "").strip()
    pp_payer_id = str(u.get("paypal_payer_id") or "").strip()
    pp_active_col = u.get("paypal_active")
    if lmethod == "paypal" and lenabled:
        if not pp_email:
            pp_email = str(ldet.get("paypal_email") or "").strip()
        if not pp_payer_id:
            pp_payer_id = str(ldet.get("paypal_payer_id") or "").strip()
    pp_connected = bool(pp_email or pp_payer_id)
    if pp_active_col is None:
        pp_active = bool(lmethod == "paypal" and lenabled and pp_connected)
    else:
        pp_active = bool(pp_active_col) and pp_connected
    pp_label = f"PayPal ({pp_email or 'Verified'})" if pp_connected else ""

    # Wise (Global / USD Bank)
    wise_handle = str(u.get("wise_handle") or "").strip()
    wise_active_col = u.get("wise_active")
    if lmethod in ("wise", "bank") and lenabled and not wise_handle:
        acct = str(ldet.get("account_number") or "").strip()
        wise_handle = str(ldet.get("wise_handle") or "").strip() or (f"Bank ••••{acct[-4:]}" if len(acct) >= 4 else str(ldet.get("label") or "").strip())
    wise_connected = bool(wise_handle)
    if wise_active_col is None:
        wise_active = bool(lmethod in ("wise", "bank") and lenabled and wise_connected)
    else:
        wise_active = bool(wise_active_col) and wise_connected
    wise_label = f"Wise ({wise_handle})" if wise_connected else ""

    # Wise rail deprecated — USD coverage depends strictly on PayPal
    supports_inr = cf_active
    supports_usd = pp_active
    labels = []
    active_names = []
    if cf_active:
        labels.append(cf_label)
        active_names.append("Cashfree (INR/UPI)")
    if pp_active:
        labels.append(pp_label)
        active_names.append("PayPal (Global)")

    if cf_active and pp_active:
        primary_method = lmethod if lmethod in ("cashfree", "paypal") else "cashfree"
    elif cf_active:
        primary_method = "cashfree"
    elif pp_active:
        primary_method = "paypal"
    else:
        primary_method = ""

    return {
        "cashfree_connected": cf_connected,
        "cashfree_active": cf_active,
        "cashfree_vendor_id": cf_vendor_id,
        "cashfree_label": cf_label,
        "cashfree_upi": cf_upi,
        "cashfree_bank_last4": cf_last4,
        "paypal_connected": pp_connected,
        "paypal_active": pp_active,
        "paypal_email": pp_email,
        "paypal_payer_id": pp_payer_id,
        "paypal_label": pp_label,
        "supports_inr": supports_inr,
        "supports_usd": supports_usd,
        "labels": labels,
        "active_names": active_names,
        "primary_method": primary_method,
        "primary_label": " + ".join(labels) if labels else "",
    }


def _build_payout_rails_public_payload(user_dict: dict, ent: Optional[dict] = None) -> dict:
    plan_obj = serialize_entitlements_payload(ent) if ent is not None else serialize_entitlements_payload(resolve_user_plan_entitlements(user_dict, sync_user_record=False))
    is_paid = bool(plan_obj["is_paid_plan"]) or _is_user_on_paid_plan(user_dict)
    r = get_seller_active_payout_rails(user_dict)
    any_active = bool(r["cashfree_active"] or r["paypal_active"])
    if r["supports_inr"] and r["supports_usd"]:
        coverage_label = "INR + USD Active"
    elif r["supports_inr"]:
        coverage_label = "INR Active"
    elif r["supports_usd"]:
        coverage_label = "USD Active"
    else:
        coverage_label = "Setup Needed"

    return {
        "connected": any_active,
        "payouts_enabled": any_active,
        "is_paid_plan": is_paid,
        "tier": plan_obj["tier"],
        "plan": plan_obj,
        "entitlements": plan_obj,
        "method": r["primary_method"],
        "label": r["primary_label"],
        "labels": r["labels"],
        "active_names": r["active_names"],
        "supports_inr": r["supports_inr"],
        "supports_usd": r["supports_usd"],
        "coverage_label": coverage_label,
        "rails": {
            "cashfree": {
                "connected": r["cashfree_connected"],
                "active": r["cashfree_active"],
                "label": r["cashfree_label"],
                "details": {
                    "upi": r["cashfree_upi"],
                    "bank_last4": r["cashfree_bank_last4"],
                    "has_vendor_id": bool(r["cashfree_vendor_id"]),
                },
            },
            "paypal": {
                "connected": r["paypal_connected"],
                "active": r["paypal_active"],
                "label": r["paypal_label"],
                "details": {
                    "email": r["paypal_email"],
                    "verified": bool(r["paypal_payer_id"]),
                },
            },
        },
    }


def _recalc_legacy_payout_pointer(cursor, matched_col: str, user_ident: str, removed_rail: str = ""):
    """Keeps legacy stripe_payouts_enabled synced with whether ANY rail remains active."""
    cursor.execute(
        f"""
        SELECT payout_method, payout_details, stripe_payouts_enabled,
               cashfree_active, cashfree_vendor_id, cashfree_label, cashfree_upi, cashfree_bank_last4,
               paypal_active, paypal_email, paypal_payer_id,
               wise_active, wise_handle
        FROM users
        WHERE {matched_col}::text = %s::text
        LIMIT 1
        """,
        (str(user_ident),),
    )
    row = cursor.fetchone()
    if not row:
        return
    rd = dict(row)
    r = get_seller_active_payout_rails(rd)
    any_active = 1 if (r["cashfree_active"] or r["paypal_active"]) else 0
    legacy_method = str(rd.get("payout_method") or "").strip().lower()
    if removed_rail and legacy_method == removed_rail:
        new_method = r["primary_method"] or None
        new_details = None
        if new_method == "cashfree":
            new_details = json.dumps({
                "provider": "cashfree",
                "cashfree_vendor_id": r["cashfree_vendor_id"],
                "label": r["cashfree_label"],
                "destination": r["cashfree_upi"] or (f"••••{r['cashfree_bank_last4']}" if r["cashfree_bank_last4"] else ""),
            })
        elif new_method == "paypal":
            new_details = json.dumps({
                "provider": "paypal",
                "paypal_email": r["paypal_email"],
                "paypal_payer_id": r["paypal_payer_id"],
                "label": r["paypal_label"],
            })
        cursor.execute(
            f"""
            UPDATE users
            SET payout_method = %s,
                payout_details = %s,
                stripe_payouts_enabled = %s,
                stripe_details_submitted = %s
            WHERE {matched_col}::text = %s::text
            """,
            (new_method, new_details, any_active, any_active, str(user_ident)),
        )
    else:
        cursor.execute(
            f"""
            UPDATE users
            SET stripe_payouts_enabled = %s
            WHERE {matched_col}::text = %s::text
            """,
            (any_active, str(user_ident)),
        )


# ------------------------------------------------------------
# 1. GET PAYOUT STATUS (MULTI-RAIL + LEGACY COMPAT)
# ------------------------------------------------------------
@app.get("/status")
@app.get("/api/payouts/status")
def get_multi_rail_payout_status(request: Request, user_id: Optional[str] = None):
    u = _resolve_authenticated_store_user(request, user_id or None)
    ident = str(u.get("user_id") or u.get("email") or "").strip()
    if not ident:
        return {
            "connected": False, "payouts_enabled": False, "is_paid_plan": False,
            "supports_inr": False, "supports_usd": False, "coverage_label": "Setup Needed",
            "labels": [], "active_names": [],
            "rails": {
                "cashfree": {"connected": False, "active": False, "label": "", "details": {}},
                "paypal": {"connected": False, "active": False, "label": "", "details": {}},
            },
        }
    conn, cursor, user_dict, _ = _db_get_user_and_plan(ident)
    if conn:
        conn.close()
    if not user_dict:
        return {
            "connected": False, "payouts_enabled": False, "is_paid_plan": False,
            "supports_inr": False, "supports_usd": False, "coverage_label": "Setup Needed",
            "labels": [], "active_names": [],
            "rails": {
                "cashfree": {"connected": False, "active": False, "label": "", "details": {}},
                "paypal": {"connected": False, "active": False, "label": "", "details": {}},
            },
        }
    return _build_payout_rails_public_payload(user_dict)


@app.post("/api/payouts/connect")
async def connect_multi_rail_payout(request: Request, payload: dict):
    """Saves/updates ONE specific rail (cashfree or paypal) without wiping the other rail."""
    user_ident = str(payload.get("user_id") or payload.get("email") or "").strip()
    user_dict = _resolve_authenticated_store_user(request, user_ident or None)
    uid = str(user_dict["user_id"])
    rail = str(payload.get("rail") or payload.get("method") or "").strip().lower()
    if rail not in ("cashfree", "paypal"):
        raise HTTPException(status_code=400, detail="Invalid payout rail. Supported rails: cashfree, paypal.")

    is_paid = _is_user_on_paid_plan(user_dict) or bool(payload.get("is_paid_plan"))
    if not is_paid:
        raise HTTPException(
            status_code=403,
            detail="Upgrade Required: Direct payout rails (0% Fee) require Zephyr Plus ($3) or Pro ($5).",
        )

    conn = get_db()
    cursor = conn.cursor()
    try:
        # Preserve any legacy single-method payout before editing this rail
        _backfill_legacy_payout_rail(cursor, user_dict, "user_id", uid)

        if rail == "paypal":
            pp_email = str(payload.get("paypal_email") or payload.get("email") or "").strip().lower()[:255]
            if not pp_email or "@" not in pp_email or "." not in pp_email.split("@")[-1]:
                raise HTTPException(status_code=400, detail="Enter a valid PayPal email address.")
            cursor.execute(
                """
                UPDATE users
                SET paypal_active = TRUE,
                    paypal_email = %s,
                    stripe_payouts_enabled = 1,
                    stripe_details_submitted = 1
                WHERE user_id::text = %s::text
                """,
                (pp_email, uid),
            )
        elif rail == "cashfree":
            vendor_id = str(payload.get("cashfree_vendor_id") or payload.get("vendor_id") or "").strip()[:120]
            upi_val = str(payload.get("cashfree_upi") or payload.get("upi_vpa") or "").strip()[:255]
            last4 = re.sub(r"\D", "", str(payload.get("cashfree_bank_last4") or ""))[-4:]
            label = str(payload.get("cashfree_label") or payload.get("label") or "").strip()[:160]
            if not label:
                label = f"Cashfree UPI ({upi_val})" if upi_val else (f"Cashfree Bank (••••{last4})" if last4 else "Cashfree Easy Split")
            if not (vendor_id or upi_val or last4):
                raise HTTPException(status_code=400, detail="Use Cashfree API verification to connect your Indian bank or UPI ID.")
            cursor.execute(
                """
                UPDATE users
                SET cashfree_active = TRUE,
                    cashfree_vendor_id = COALESCE(NULLIF(%s, ''), cashfree_vendor_id),
                    cashfree_label = %s,
                    cashfree_upi = COALESCE(NULLIF(%s, ''), cashfree_upi),
                    cashfree_bank_last4 = COALESCE(NULLIF(%s, ''), cashfree_bank_last4),
                    stripe_payouts_enabled = 1,
                    stripe_details_submitted = 1
                WHERE user_id::text = %s::text
                """,
                (vendor_id, label, upi_val, last4, uid),
            )

        cursor.execute("SELECT * FROM users WHERE user_id::text = %s::text LIMIT 1", (uid,))
        updated_user = dict(cursor.fetchone() or {})
        conn.commit()
    except HTTPException:
        conn.rollback()
        raise
    except Exception as e:
        conn.rollback()
        raise HTTPException(status_code=500, detail=f"Failed to save {rail} payout rail: {str(e)}")
    finally:
        conn.close()

    _invalidate_store_cache_by_user(uid)
    status_data = _build_payout_rails_public_payload(updated_user)
    return {"success": True, "rail": rail, **status_data}


@app.patch("/api/payouts/{rail}/toggle")
async def toggle_payout_rail(rail: str, request: Request, payload: Optional[dict] = None):
    clean_rail = str(rail or "").strip().lower()
    if clean_rail not in ("cashfree", "paypal"):
        raise HTTPException(status_code=400, detail="Invalid payout rail. Supported rails: cashfree, paypal.")
    body = payload or {}
    user_dict = _resolve_authenticated_store_user(request, body.get("user_id") or body.get("email"))
    uid = str(user_dict["user_id"])

    conn = get_db()
    cursor = conn.cursor()
    try:
        _backfill_legacy_payout_rail(cursor, user_dict, "user_id", uid)
        cursor.execute("SELECT * FROM users WHERE user_id::text = %s::text LIMIT 1", (uid,))
        fresh = dict(cursor.fetchone() or {})
        cur_rails = get_seller_active_payout_rails(fresh)
        if not cur_rails.get(f"{clean_rail}_connected"):
            raise HTTPException(status_code=404, detail=f"{clean_rail.title()} is not connected yet.")

        if "active" in body and body["active"] is not None:
            new_state = bool(body["active"])
        else:
            new_state = not bool(cur_rails.get(f"{clean_rail}_active"))

        col_name = f"{clean_rail}_active"
        cursor.execute(
            f"UPDATE users SET {col_name} = %s WHERE user_id::text = %s::text",
            (new_state, uid),
        )
        _recalc_legacy_payout_pointer(cursor, "user_id", uid)
        cursor.execute("SELECT * FROM users WHERE user_id::text = %s::text LIMIT 1", (uid,))
        updated_user = dict(cursor.fetchone() or {})
        conn.commit()
    except HTTPException:
        conn.rollback()
        raise
    except Exception as e:
        conn.rollback()
        raise HTTPException(status_code=500, detail=f"Could not toggle {clean_rail}: {str(e)}")
    finally:
        conn.close()

    _invalidate_store_cache_by_user(uid)
    return {"success": True, "rail": clean_rail, **_build_payout_rails_public_payload(updated_user)}


@app.delete("/api/payouts/{rail}")
async def delete_payout_rail(rail: str, request: Request, user_id: Optional[str] = None):
    clean_rail = str(rail or "").strip().lower()
    if clean_rail not in ("cashfree", "paypal"):
        raise HTTPException(status_code=400, detail="Invalid payout rail. Supported rails: cashfree, paypal.")
    user_dict = _resolve_authenticated_store_user(request, user_id)
    uid = str(user_dict["user_id"])

    conn = get_db()
    cursor = conn.cursor()
    try:
        # Preserve other rails before clearing this specific rail
        _backfill_legacy_payout_rail(cursor, user_dict, "user_id", uid)
        if clean_rail == "cashfree":
            cursor.execute(
                """
                UPDATE users
                SET cashfree_active = FALSE,
                    cashfree_vendor_id = NULL,
                    cashfree_label = NULL,
                    cashfree_upi = NULL,
                    cashfree_bank_last4 = NULL
                WHERE user_id::text = %s::text
                """,
                (uid,),
            )
        elif clean_rail == "paypal":
            cursor.execute(
                """
                UPDATE users
                SET paypal_active = FALSE,
                    paypal_email = NULL,
                    paypal_payer_id = NULL
                WHERE user_id::text = %s::text
                """,
                (uid,),
            )

        _recalc_legacy_payout_pointer(cursor, "user_id", uid, removed_rail=clean_rail)
        cursor.execute("SELECT * FROM users WHERE user_id::text = %s::text LIMIT 1", (uid,))
        updated_user = dict(cursor.fetchone() or {})
        conn.commit()
    except HTTPException:
        conn.rollback()
        raise
    except Exception as e:
        conn.rollback()
        raise HTTPException(status_code=500, detail=f"Could not disconnect {clean_rail}: {str(e)}")
    finally:
        conn.close()

    _invalidate_store_cache_by_user(uid)
    return {"success": True, "removed_rail": clean_rail, **_build_payout_rails_public_payload(updated_user)}


@app.get("/api/stripe/connect/status")
async def get_stripe_connect_status(request: Request, user_id: Optional[str] = None):
    _u = _resolve_authenticated_store_user(request, user_id or None)
    ident = str(_u.get("user_id") or _u.get("email") or "").strip()
    conn, cursor, user_dict, _ = _db_get_user_and_plan(ident)

    if conn:
        conn.close()

    if not user_dict:
        return {"connected": False, "payouts_enabled": False, "is_paid_plan": False, "supports_inr": False, "supports_usd": False, "coverage_label": "Setup Needed", "rails": {}}

    payload = _build_payout_rails_public_payload(user_dict)
    if payload["connected"]:
        details_raw = user_dict.get("payout_details") or "{}"
        try:
            details = json.loads(details_raw)
        except Exception:
            details = {}
        payload["webhook_key"] = details.get("webhook_key", "")
    return payload


# ------------------------------------------------------------
# 2. SAVE PAYOUT METHOD (QR CODE, UPI ID, OR BANK TRANSFER)
# ------------------------------------------------------------
@app.post("/api/payouts/save")
async def save_payout_method(request: Request, payload: dict):
    _req_uid = str(payload.get("user_id") or payload.get("email") or "").strip() or None
    _u = _resolve_authenticated_store_user(request, _req_uid)
    user_ident = str(_u.get("user_id") or _u.get("email") or "").strip()
    method = str(payload.get("method") or "qr").lower().strip()
    client_is_paid = payload.get("is_paid_plan", None)

    conn, cursor, user_dict, matched_col = _db_get_user_and_plan(user_ident)
    if not conn or not cursor:
        raise HTTPException(status_code=500, detail="Database connection unavailable.")

    is_paid = _is_user_on_paid_plan(user_dict) or bool(client_is_paid)
    if not is_paid:
        conn.close()
        raise HTTPException(
            status_code=403,
            detail="Upgrade Required: Pay-to-Unlock Escrow (0% Platform Fee) is exclusively available on Zephyr Plus ($3) and Pro ($5) plans."
        )

    webhook_key = f"zk_{uuid.uuid4().hex[:16]}"

    if method == "qr":
        holder_name = str(payload.get("account_holder") or "").strip()
        qr_image_data = str(payload.get("qr_image_data") or "").strip()

        if not qr_image_data:
            conn.close()
            raise HTTPException(status_code=400, detail="Please upload your QR Code image to receive QR payments.")

        details_dict = {
            "account_holder": holder_name or "Zephyr Creator",
            "qr_image_data": qr_image_data,
            "webhook_key": webhook_key
        }
        label = f"QR Code ({holder_name or 'Uploaded'})"

    elif method == "upi":
        holder_name = str(payload.get("account_holder") or "").strip()
        upi_id = str(payload.get("upi_id") or "").strip()

        if not upi_id or "@" not in upi_id:
            conn.close()
            raise HTTPException(status_code=400, detail="Please enter a valid UPI ID (e.g. yourname@okhdfcbank).")

        details_dict = {
            "account_holder": holder_name or upi_id.split("@")[0],
            "upi_id": upi_id,
            "webhook_key": webhook_key
        }
        label = f"UPI ID ({upi_id})"

    elif method in ("wise", "bank"):
        country = str(payload.get("country") or "IN").upper().strip()
        holder_name = str(payload.get("account_holder") or "").strip()
        account_number = str(payload.get("account_number") or "").strip()
        bank_code = str(payload.get("bank_code") or "").strip()

        if not holder_name or not account_number:
            conn.close()
            raise HTTPException(status_code=400, detail="Please enter your Account Holder Name and Bank Account Number.")

        details_dict = {
            "country": country,
            "account_holder": holder_name,
            "account_number": account_number,
            "bank_code": bank_code,
            "webhook_key": webhook_key
        }
        last4 = account_number[-4:] if len(account_number) >= 4 else "Bank"
        label = f"Bank Transfer ({country} ••••{last4})"
        method = "wise"
    else:
        conn.close()
        raise HTTPException(status_code=400, detail="Unsupported payout method.")

    try:
        _backfill_legacy_payout_rail(cursor, user_dict, matched_col, user_ident)
        wise_extra = ", wise_active = TRUE, wise_handle = %s" if method == "wise" else ""
        extra_params = (f"Bank ({country} ••••{last4})",) if method == "wise" else ()
        cursor.execute(
            f"""
            UPDATE users 
            SET payout_method = %s,
                payout_details = %s,
                stripe_payouts_enabled = 1,
                stripe_details_submitted = 1{wise_extra}
            WHERE {matched_col} = %s
            """,
            (method, json.dumps(details_dict), *extra_params, user_ident)
        )
        conn.commit()
    except Exception as e:
        conn.rollback()
        raise HTTPException(status_code=500, detail=f"Failed to save payout account: {str(e)}")
    finally:
        conn.close()
    _invalidate_store_cache_by_user(user_dict.get("user_id"))

    return {
        "success": True,
        "method": method,
        "label": label,
        "webhook_key": webhook_key,
        "message": "Payout account linked! 100% Direct Payouts are now active."
    }
# ==============================================================================
# 2B. VERIFIED PAYOUT PROVIDERS: PAYPAL OAUTH (GLOBAL) & CASHFREE EASY SPLIT (IN)
# ==============================================================================
import base64
import hashlib
import hmac
import re
import urllib.error
import urllib.parse
import urllib.request
from fastapi.responses import RedirectResponse


def _paypal_config():
    env = (os.getenv("PAYPAL_ENV") or "sandbox").strip().lower()
    client_id = (os.getenv("PAYPAL_CLIENT_ID") or "").strip()
    client_secret = (os.getenv("PAYPAL_CLIENT_SECRET") or "").strip()
    redirect_uri = (
        os.getenv("PAYPAL_REDIRECT_URI")
        or "https://zephyr-drive.onrender.com/api/payouts/paypal/callback"
    ).strip()
    if env == "live":
        web_base = "https://www.paypal.com"
        api_base = "https://api-m.paypal.com"
    else:
        web_base = "https://www.sandbox.paypal.com"
        api_base = "https://api-m.sandbox.paypal.com"
    return {
        "env": env,
        "client_id": client_id,
        "client_secret": client_secret,
        "redirect_uri": redirect_uri,
        "web_base": web_base,
        "api_base": api_base,
    }


def _cashfree_config():
    env = (os.getenv("CASHFREE_ENV") or "sandbox").strip().lower()
    app_id = (os.getenv("CASHFREE_APP_ID") or "").strip()
    secret_key = (os.getenv("CASHFREE_SECRET_KEY") or "").strip()
    api_base = (
        "https://api.cashfree.com/pg"
        if env in ("prod", "production", "live")
        else "https://sandbox.cashfree.com/pg"
    )
    return {
        "env": env,
        "app_id": app_id,
        "secret_key": secret_key,
        "api_base": api_base,
        "api_version": "2026-01-01",
    }


def _sign_paypal_state(user_ident: str, secret: str) -> str:
    encoded_user = base64.urlsafe_b64encode(user_ident.encode("utf-8")).decode("ascii")
    sig = hmac.new(
        secret.encode("utf-8"), encoded_user.encode("utf-8"), hashlib.sha256
    ).hexdigest()[:24]
    return f"{encoded_user}.{sig}"


def _verify_paypal_state(state: str, secret: str) -> str:
    if not state or "." not in state:
        raise ValueError("Invalid OAuth state parameter.")
    encoded_user, provided_sig = state.rsplit(".", 1)
    expected_sig = hmac.new(
        secret.encode("utf-8"), encoded_user.encode("utf-8"), hashlib.sha256
    ).hexdigest()[:24]
    if not hmac.compare_digest(provided_sig, expected_sig):
        raise ValueError("OAuth state verification failed.")
    return base64.urlsafe_b64decode(encoded_user.encode("ascii")).decode("utf-8")


@app.get("/api/payouts/paypal/auth-url")
async def get_paypal_auth_url(request: Request, user_id: Optional[str] = None):
    _u = _resolve_authenticated_store_user(request, user_id or None)
    user_ident = str(_u.get("user_id") or _u.get("email") or "").strip()
    if not user_ident:
        raise HTTPException(status_code=400, detail="Missing user_id.")

    cfg = _paypal_config()
    if not cfg["client_id"] or not cfg["client_secret"]:
        raise HTTPException(
            status_code=500,
            detail="PayPal API credentials are not configured on the server.",
        )

    conn, cursor, user_dict, _ = _db_get_user_and_plan(user_ident)
    if not conn or not cursor:
        raise HTTPException(status_code=500, detail="Database connection unavailable.")
    try:
        is_paid = _is_user_on_paid_plan(user_dict)
    finally:
        conn.close()

    if not is_paid:
        raise HTTPException(
            status_code=403,
            detail="Upgrade Required: Pay-to-Unlock Escrow (0% Platform Fee) is available only on Zephyr Plus ($3) and Pro ($5) plans.",
        )

    state = _sign_paypal_state(user_ident, cfg["client_secret"])
    query = urllib.parse.urlencode(
        {
            "flowEntry": "static",
            "client_id": cfg["client_id"],
            "response_type": "code",
            "scope": "openid profile email",
            "redirect_uri": cfg["redirect_uri"],
            "state": state,
        }
    )
    auth_url = f"{cfg['web_base']}/connect?{query}"
    return {"auth_url": auth_url, "env": cfg["env"]}


@app.get("/api/payouts/paypal/callback")
async def paypal_oauth_callback(
    code: str = "",
    state: str = "",
    error: str = "",
    error_description: str = "",
):
    if error:
        msg = urllib.parse.quote(error_description or error)
        return RedirectResponse(url=f"/dashboard?paypal_error={msg}")

    cfg = _paypal_config()
    if not cfg["client_id"] or not cfg["client_secret"]:
        return RedirectResponse(
            url="/dashboard?paypal_error="
            + urllib.parse.quote("PayPal credentials missing on server.")
        )

    try:
        user_ident = _verify_paypal_state(state, cfg["client_secret"])
    except Exception:
        return RedirectResponse(
            url="/dashboard?paypal_error="
            + urllib.parse.quote("Invalid or expired PayPal session. Please try again.")
        )

    if not code:
        return RedirectResponse(
            url="/dashboard?paypal_error="
            + urllib.parse.quote("No authorization code received from PayPal.")
        )

    # 1. Exchange authorization code for access token
    basic_auth = base64.b64encode(
        f"{cfg['client_id']}:{cfg['client_secret']}".encode("utf-8")
    ).decode("ascii")
    token_body = urllib.parse.urlencode(
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": cfg["redirect_uri"],
        }
    ).encode("utf-8")

    token_req = urllib.request.Request(
        f"{cfg['api_base']}/v1/oauth2/token",
        data=token_body,
        headers={
            "Authorization": f"Basic {basic_auth}",
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(token_req, timeout=20) as resp:
            token_data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        err_text = e.read().decode("utf-8", errors="ignore")
        return RedirectResponse(
            url="/dashboard?paypal_error="
            + urllib.parse.quote(f"PayPal token exchange failed: {err_text[:180]}")
        )
    except Exception as e:
        return RedirectResponse(
            url="/dashboard?paypal_error="
            + urllib.parse.quote(f"PayPal connection error: {str(e)[:150]}")
        )

    access_token = token_data.get("access_token")
    if not access_token:
        return RedirectResponse(
            url="/dashboard?paypal_error="
            + urllib.parse.quote("PayPal did not return an access token.")
        )

    # 2. Fetch verified PayPal user profile
    profile = None
    errors = []
    for userinfo_url in (
        f"{cfg['api_base']}/v1/oauth2/token/userinfo?schema=openid",
        f"{cfg['api_base']}/v1/identity/oauth2/userinfo?schema=paypalv1.1",
    ):
        info_req = urllib.request.Request(
            userinfo_url,
            headers={
                "Authorization": f"Bearer {access_token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": "ZephyrDrive/1.0",
            },
            method="GET",
        )
        try:
            with urllib.request.urlopen(info_req, timeout=20) as resp:
                profile = json.loads(resp.read().decode("utf-8"))
                break
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", errors="ignore")
            errors.append(f"{e.code}: {err_body[:150]}")
        except Exception as e:
            errors.append(str(e)[:150])

    # Fallback: decode OpenID id_token if PayPal returned one
    if not profile and token_data.get("id_token"):
        try:
            jwt_parts = token_data["id_token"].split(".")
            if len(jwt_parts) >= 2:
                padded = jwt_parts[1] + "=" * (-len(jwt_parts[1]) % 4)
                profile = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        except Exception as e:
            errors.append(f"id_token err: {str(e)[:100]}")

    if not profile:
        return RedirectResponse(
            url="/dashboard?paypal_error="
            + urllib.parse.quote("Could not fetch PayPal profile: " + " | ".join(errors))
        )

    if not profile.get("emails") and profile.get("email"):
        profile["emails"] = [{"value": profile["email"], "primary": True}]

    emails = profile.get("emails") or []
    primary_email = ""
    for item in emails:
        if isinstance(item, dict) and item.get("primary"):
            primary_email = item.get("value") or ""
            break
    if not primary_email and emails and isinstance(emails[0], dict):
        primary_email = emails[0].get("value") or ""
    if not primary_email:
        primary_email = profile.get("email") or user_ident

    payer_id = profile.get("payer_id") or profile.get("user_id") or ""
    holder_name = profile.get("name") or primary_email
    label = f"PayPal ({primary_email})"

    details_dict = {
        "provider": "paypal",
        "env": cfg["env"],
        "paypal_email": primary_email,
        "paypal_payer_id": payer_id,
        "account_holder": holder_name,
        "label": label,
        "webhook_key": f"zk_{uuid.uuid4().hex[:16]}",
    }

    conn, cursor, existing_user_dict, matched_col = _db_get_user_and_plan(user_ident)
    if not conn or not cursor:
        return RedirectResponse(
            url="/dashboard?paypal_error="
            + urllib.parse.quote("Database unavailable while saving PayPal account.")
        )

    try:
        _backfill_legacy_payout_rail(cursor, existing_user_dict, matched_col, user_ident)
        cursor.execute(
            f"""
            UPDATE users
            SET payout_method = %s,
                payout_details = %s,
                stripe_payouts_enabled = 1,
                stripe_details_submitted = 1,
                paypal_active = TRUE,
                paypal_email = %s,
                paypal_payer_id = %s
            WHERE {matched_col} = %s
            """,
            ("paypal", json.dumps(details_dict), primary_email or None, payer_id or None, user_ident),
        )
        conn.commit()
    except Exception as e:
        conn.rollback()
        return RedirectResponse(
            url="/dashboard?paypal_error="
            + urllib.parse.quote(f"Failed to save PayPal link: {str(e)[:150]}")
        )
    finally:
        conn.close()
    _invalidate_store_cache_by_user((existing_user_dict or {}).get("user_id"))

    return RedirectResponse(
        url=f"/dashboard?paypal_connected=1&label={urllib.parse.quote(label)}"
    )


@app.post("/api/payouts/cashfree/connect")
async def connect_cashfree_vendor(request: Request, payload: dict):
    _req_uid = str(payload.get("user_id") or payload.get("email") or "").strip() or None
    _u = _resolve_authenticated_store_user(request, _req_uid)
    user_ident = str(_u.get("user_id") or _u.get("email") or "").strip()
    client_is_paid = payload.get("is_paid_plan", None)

    cfg = _cashfree_config()
    if not cfg["app_id"] or not cfg["secret_key"]:
        raise HTTPException(
            status_code=500,
            detail="Cashfree API credentials are not configured on the server.",
        )

    conn, cursor, user_dict, matched_col = _db_get_user_and_plan(user_ident)
    if not conn or not cursor:
        raise HTTPException(status_code=500, detail="Database connection unavailable.")

    is_paid = _is_user_on_paid_plan(user_dict) or bool(client_is_paid)
    if not is_paid:
        conn.close()
        raise HTTPException(
            status_code=403,
            detail="Upgrade Required: Pay-to-Unlock Escrow (0% Platform Fee) is available only on Zephyr Plus ($3) and Pro ($5) plans.",
        )

    holder_name = re.sub(
        r"[^A-Za-z0-9 .\-/&]", "", str(payload.get("account_holder") or "").strip()
    )
    phone = re.sub(r"\D", "", str(payload.get("phone") or ""))
    pan = str(payload.get("pan") or "").strip().upper()
    settlement_mode = str(payload.get("settlement_mode") or "bank").strip().lower()
    email = str(payload.get("email") or user_ident).strip()

    if not holder_name:
        conn.close()
        raise HTTPException(status_code=400, detail="Account Holder Name is required.")
    if len(phone) != 10:
        conn.close()
        raise HTTPException(
            status_code=400, detail="Please enter a valid 10-digit Indian mobile number."
        )
    if not re.match(r"^[A-Z]{5}[0-9]{4}[A-Z]{1}$", pan):
        conn.close()
        raise HTTPException(
            status_code=400, detail="Please enter a valid 10-character PAN number."
        )

    user_hash = hashlib.sha256(user_ident.lower().encode("utf-8")).hexdigest()[:10]
    vendor_id = f"zephyr_{user_hash}_{uuid.uuid4().hex[:6]}"

    cf_body = {
        "vendor_id": vendor_id,
        "status": "ACTIVE",
        "name": holder_name,
        "email": email if "@" in email else "creator@zephyrdrive.com",
        "phone": phone,
        "verify_account": True,
        "dashboard_access": False,
        "schedule_option": 1,
        "kyc_details": {
            "account_type": "Individual",
            "business_type": "Social Media and Entertainment",
            "pan": pan,
        },
    }

    if settlement_mode == "upi":
        upi_vpa = str(payload.get("upi_vpa") or "").strip()
        if not upi_vpa or "@" not in upi_vpa:
            conn.close()
            raise HTTPException(
                status_code=400, detail="Please enter a valid UPI ID (VPA)."
            )
        cf_body["upi"] = {"vpa": upi_vpa, "account_holder": holder_name}
        label = f"Cashfree UPI ({upi_vpa})"
        masked_dest = upi_vpa
    else:
        account_number = str(payload.get("account_number") or "").strip()
        ifsc_code = str(payload.get("ifsc_code") or "").strip().upper()
        if len(account_number) < 6 or not re.match(r"^[A-Z]{4}0[A-Z0-9]{6}$", ifsc_code):
            conn.close()
            raise HTTPException(
                status_code=400,
                detail="Please enter a valid Bank Account Number and 11-character IFSC Code.",
            )
        cf_body["bank"] = {
            "account_number": account_number,
            "account_holder": holder_name,
            "ifsc": ifsc_code,
        }
        last4 = account_number[-4:]
        label = f"Cashfree Bank (••••{last4})"
        masked_dest = f"••••{last4} ({ifsc_code})"

    req = urllib.request.Request(
        f"{cfg['api_base']}/easy-split/vendors",
        data=json.dumps(cf_body).encode("utf-8"),
        headers={
            "x-api-version": cfg["api_version"],
            "x-client-id": cfg["app_id"],
            "x-client-secret": cfg["secret_key"],
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            cf_response = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        conn.close()
        raw_err = e.read().decode("utf-8", errors="ignore")
        try:
            err_json = json.loads(raw_err)
            err_msg = err_json.get("message") or raw_err
        except Exception:
            err_msg = raw_err
        raise HTTPException(
            status_code=400, detail=f"Cashfree Error: {err_msg}"
        )
    except Exception as e:
        conn.close()
        raise HTTPException(
            status_code=502, detail=f"Could not reach Cashfree API: {str(e)}"
        )

    details_dict = {
        "provider": "cashfree",
        "env": cfg["env"],
        "cashfree_vendor_id": cf_response.get("vendor_id") or vendor_id,
        "vendor_status": cf_response.get("status") or "ACTIVE",
        "settlement_mode": settlement_mode,
        "account_holder": holder_name,
        "destination": masked_dest,
        "label": label,
        "webhook_key": f"zk_{uuid.uuid4().hex[:16]}",
    }

    try:
        _backfill_legacy_payout_rail(cursor, user_dict, matched_col, user_ident)
        cf_upi_save = masked_dest if settlement_mode == "upi" else None
        cf_last4_save = last4 if settlement_mode != "upi" else None
        cursor.execute(
            f"""
            UPDATE users
            SET payout_method = %s,
                payout_details = %s,
                stripe_payouts_enabled = 1,
                stripe_details_submitted = 1,
                cashfree_active = TRUE,
                cashfree_vendor_id = %s,
                cashfree_label = %s,
                cashfree_upi = %s,
                cashfree_bank_last4 = %s
            WHERE {matched_col} = %s
            """,
            (
                "cashfree",
                json.dumps(details_dict),
                details_dict["cashfree_vendor_id"],
                label,
                cf_upi_save,
                cf_last4_save,
                user_ident,
            ),
        )
        conn.commit()
    except Exception as e:
        conn.rollback()
        raise HTTPException(
            status_code=500, detail=f"Failed to save Cashfree vendor: {str(e)}"
        )
    finally:
        conn.close()
    _invalidate_store_cache_by_user((user_dict or {}).get("user_id"))

    return {
        "success": True,
        "method": "cashfree",
        "vendor_id": details_dict["cashfree_vendor_id"],
        "label": label,
    }

@app.post("/api/stripe/connect/disconnect")
async def disconnect_stripe_account(request: Request, payload: dict):
    _req_uid = str(payload.get("user_id") or payload.get("email") or "").strip() or None
    _u = _resolve_authenticated_store_user(request, _req_uid)
    user_ident = str(_u.get("user_id") or _u.get("email") or "").strip()
    rail = str(payload.get("rail") or "").strip().lower()
    conn, cursor, user_dict, matched_col = _db_get_user_and_plan(user_ident)

    if conn and cursor:
        try:
            if rail in ("cashfree", "paypal"):
                _backfill_legacy_payout_rail(cursor, user_dict, matched_col, user_ident)
                if rail == "cashfree":
                    cursor.execute(f"UPDATE users SET cashfree_active = FALSE, cashfree_vendor_id = NULL, cashfree_label = NULL, cashfree_upi = NULL, cashfree_bank_last4 = NULL WHERE {matched_col}::text = %s::text", (user_ident,))
                elif rail == "paypal":
                    cursor.execute(f"UPDATE users SET paypal_active = FALSE, paypal_email = NULL, paypal_payer_id = NULL WHERE {matched_col}::text = %s::text", (user_ident,))
                _recalc_legacy_payout_pointer(cursor, matched_col, user_ident, removed_rail=rail)
            else:
                cursor.execute(
                    f"""
                    UPDATE users 
                    SET stripe_account_id = NULL, 
                        stripe_payouts_enabled = 0, 
                        stripe_details_submitted = 0,
                        payout_method = NULL,
                        payout_details = NULL,
                        cashfree_active = FALSE, cashfree_vendor_id = NULL, cashfree_label = NULL, cashfree_upi = NULL, cashfree_bank_last4 = NULL,
                        paypal_active = FALSE, paypal_email = NULL, paypal_payer_id = NULL,
                        wise_active = FALSE, wise_handle = NULL
                    WHERE {matched_col}::text = %s::text
                    """,
                    (user_ident,)
                )
            conn.commit()
        except Exception as e:
            conn.rollback()
            raise HTTPException(status_code=500, detail=f"Failed to disconnect: {str(e)}")
        finally:
            conn.close()
    _invalidate_store_cache_by_user((user_dict or {}).get("user_id"))

    return {"success": True, "message": "Payout account unlinked successfully."}


# ------------------------------------------------------------
# 3. CREATE ESCROW PAYMENT SESSION (QR, UPI, OR BANK CHECKOUT)
# ------------------------------------------------------------
def _get_paypal_app_token(cfg: dict) -> str:
    basic_auth = base64.b64encode(
        f"{cfg['client_id']}:{cfg['client_secret']}".encode("utf-8")
    ).decode("ascii")
    token_req = urllib.request.Request(
        f"{cfg['api_base']}/v1/oauth2/token",
        data=b"grant_type=client_credentials",
        headers={
            "Authorization": f"Basic {basic_auth}",
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        },
        method="POST",
    )
    with urllib.request.urlopen(token_req, timeout=20) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    token = data.get("access_token")
    if not token:
        raise RuntimeError("PayPal did not return an app access token.")
    return token


def _mark_escrow_session_paid(tx_ref: str, provider_ref: str) -> str:
    unlock_token = f"unlock_{uuid.uuid4().hex}"
    conn = get_db()
    conn.rollback()
    cursor = conn.cursor()
    promoted_store_tx = None
    promoted_aff_order = None
    try:
        cursor.execute(
            """
            UPDATE escrow_payment_sessions
            SET payment_status = 'PAID',
                utr_number = %s,
                unlocked_token = %s
            WHERE tx_ref = %s
            RETURNING file_id
            """,
            (provider_ref, unlock_token, tx_ref),
        )
        sess_row = cursor.fetchone()
        # Promote matching pending storefront order atomically (if this escrow session belongs to a storefront purchase)
        promoted_aff_order = None
        if tx_ref:
            cursor.execute(
                """
                UPDATE store_leads_orders
                SET status = 'paid'
                WHERE tx_ref = %s AND status = 'pending'
                RETURNING id, tx_ref, creator_user_id, seller_email, store_handle, store_name, file_id, buyer_email, amount, currency, coupon_code, coupon_counted, ref_code, gateway, item_title, recovery_token, buyer_referral_code, buyer_referral_discount_usd, buyer_referral_discount_inr, buyer_referral_friend_discount_pct
                """,
                (tx_ref,),
            )
            newly_paid = cursor.fetchone()
            if newly_paid and newly_paid.get("ref_code") and not newly_paid.get("buyer_referral_code"):
                promoted_aff_order = dict(newly_paid)
            if newly_paid:
                if newly_paid.get("coupon_code") and not newly_paid.get("coupon_counted"):
                    cursor.execute(
                        "SELECT id FROM store_coupons WHERE user_id::text = %s::text AND UPPER(code) = %s LIMIT 1",
                        (newly_paid["creator_user_id"], str(newly_paid["coupon_code"]).upper()),
                    )
                    c_row = cursor.fetchone()
                    if c_row and _increment_coupon_atomic(cursor, c_row["id"], newly_paid["creator_user_id"]):
                        cursor.execute(
                            "UPDATE store_leads_orders SET coupon_counted = TRUE WHERE id::text = %s::text",
                            (newly_paid["id"],),
                        )
                promoted_store_tx = tx_ref
                try:
                    record_upsell_conversions_sync(cursor, dict(newly_paid), get_currency_rates_per_usd())
                except Exception as _ue:
                    print(f"[UPSELL CONV NOTICE]: {_ue}", flush=True)
                try:
                    mark_abandoned_cart_recovered(
                        get_db,
                        str(newly_paid.get("creator_user_id") or ""),
                        str(newly_paid.get("buyer_email") or ""),
                        str(newly_paid.get("file_id") or ""),
                        str(tx_ref or newly_paid.get("id") or ""),
                        recovery_token=newly_paid.get("recovery_token"),
                    )
                except Exception:
                    pass
                try:
                    upsert_email_subscriber(
                        get_db,
                        str(newly_paid.get("creator_user_id") or ""),
                        str(newly_paid.get("buyer_email") or ""),
                        source="paid_buyer",
                    )
                except Exception:
                    pass
                try:
                    if newly_paid.get("buyer_referral_code"):
                        _ref_base = (
                            os.getenv("PUBLIC_BASE_URL", "").strip()
                            or os.getenv("APP_URL", "").strip()
                            or os.getenv("RENDER_EXTERNAL_URL", "").strip()
                            or "https://zephyr-drive.onrender.com"
                        )
                        threading.Thread(
                            target=process_referral_conversion_for_order,
                            args=(get_db, dict(newly_paid), get_currency_rates_per_usd(), _ref_base),
                            daemon=True,
                        ).start()
                except Exception:
                    pass
                try:
                    _wh_emit_order_paid(dict(newly_paid), tx_ref, provider_ref)
                except Exception:
                    pass
            elif sess_row:
                promoted_store_tx = tx_ref
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

    if promoted_aff_order:
        try:
            _aff_base = (
                os.getenv("PUBLIC_BASE_URL", "").strip()
                or os.getenv("APP_URL", "").strip()
                or os.getenv("RENDER_EXTERNAL_URL", "").strip()
                or "https://zephyr-drive.onrender.com"
            )
            process_affiliate_conversion_for_order(
                get_db,
                promoted_aff_order,
                get_currency_rates_per_usd(),
                _aff_base,
                send_email_async=True,
            )
        except Exception as _aff_ex:
            print(f"[AFFILIATE ESCROW NOTICE]: {_aff_ex}", flush=True)
    if promoted_store_tx:
        try:
            threading.Thread(
                target=_send_invoice_for_tx_sync,
                args=(promoted_store_tx, False, None),
                daemon=True,
            ).start()
            threading.Thread(
                target=_send_physical_order_emails_sync,
                args=(promoted_store_tx,),
                daemon=True,
            ).start()
        except Exception as ex:
            print(f"[INVOICE THREAD NOTICE]: {ex}", flush=True)
    return unlock_token


@app.post("/api/escrow/create-checkout")
async def create_escrow_checkout(payload: dict):
    creator_ident = str(
        payload.get("creator_user_id")
        or payload.get("creator_email")
        or "priyamrana069@gmail.com"
    ).strip()
    file_id = str(payload.get("file_id") or "file_1").strip()
    file_name = str(payload.get("file_name") or "Secure Escrow Deliverable").strip()
    price_amount = round(float(payload.get("price_usd") or payload.get("price") or 10.0), 2)
    buyer_email = str(payload.get("buyer_email") or "buyer@zephyrdrive.com").strip()
    buyer_phone = re.sub(r"\D", "", str(payload.get("buyer_phone") or "")) or "9999999999"
    buyer_name = str(payload.get("buyer_name") or "Zephyr Buyer").strip()
    base_url = os.getenv("BASE_URL", "https://zephyr-drive.onrender.com").rstrip("/")

    if price_amount < 1.0:
        raise HTTPException(status_code=400, detail="Minimum Pay-to-Unlock price is 1.00.")

    conn, cursor, creator_dict, _ = _db_get_user_and_plan(creator_ident)
    if not creator_dict:
        if conn:
            conn.close()
        raise HTTPException(status_code=400, detail="Creator account not found.")

    if not _is_user_on_paid_plan(creator_dict):
        if conn:
            conn.close()
        raise HTTPException(
            status_code=403,
            detail="Creator must be on an active Zephyr Plus ($3) or Pro ($5) plan to use Pay-to-Unlock Escrow.",
        )

    rails = get_seller_active_payout_rails(creator_dict)
    legacy_method = str(creator_dict.get("payout_method") or "").strip().lower()
    payout_details_raw = creator_dict.get("payout_details")
    requested_gateway = str(payload.get("gateway") or payload.get("payout_method") or "").strip().lower()

    if requested_gateway == "cashfree":
        if not rails["cashfree_active"]:
            if conn:
                conn.close()
            raise HTTPException(
                status_code=400,
                detail="This creator has not enabled Cashfree (INR / UPI) payouts.",
            )
        payout_method = "cashfree"
    elif requested_gateway == "paypal":
        if not rails["paypal_active"]:
            if conn:
                conn.close()
            raise HTTPException(
                status_code=400,
                detail="This creator has not enabled PayPal (USD) payouts.",
            )
        payout_method = "paypal"
    elif rails["cashfree_active"] or rails["paypal_active"]:
        if legacy_method == "cashfree" and rails["cashfree_active"]:
            payout_method = "cashfree"
        elif legacy_method == "paypal" and rails["paypal_active"]:
            payout_method = "paypal"
        else:
            payout_method = "cashfree" if rails["cashfree_active"] else "paypal"
    elif creator_dict.get("stripe_payouts_enabled") and payout_details_raw and legacy_method in ("qr", "upi"):
        payout_method = legacy_method
    else:
        if conn:
            conn.close()
        raise HTTPException(
            status_code=400,
            detail="Creator has not verified a PayPal or Cashfree payout account yet.",
        )

    try:
        details = json.loads(payout_details_raw) if payout_details_raw else {}
    except Exception:
        details = {}

    if payout_method == "paypal":
        if rails.get("paypal_email") and not details.get("paypal_email"):
            details["paypal_email"] = rails["paypal_email"]
        if rails.get("paypal_payer_id") and not details.get("paypal_payer_id"):
            details["paypal_payer_id"] = rails["paypal_payer_id"]
    elif payout_method == "cashfree":
        if rails.get("cashfree_vendor_id") and not details.get("cashfree_vendor_id"):
            details["cashfree_vendor_id"] = rails["cashfree_vendor_id"]

    tx_ref = f"ZP{uuid.uuid4().hex[:8].upper()}"
    requested_currency = str(payload.get("currency") or "").strip().upper()
    if payout_method == "paypal":
        currency = requested_currency if requested_currency in PAYPAL_GLOBAL_CURRENCIES else "USD"
    elif payout_method in ("cashfree", "qr", "upi"):
        currency = "INR"
    else:
        currency = "USD"
    if payout_method == "paypal":
        price_amount = _round_currency_amount(price_amount, currency)
        pp_value_str = _format_paypal_value(price_amount, currency)
    else:
        price_amount = round(float(price_amount), 2)
        pp_value_str = f"{price_amount:.2f}"

    try:
        cursor.execute(
            """
            INSERT INTO escrow_payment_sessions (tx_ref, file_id, creator_email, amount, currency, payout_method, payment_status)
            VALUES (%s, %s, %s, %s, %s, %s, 'PENDING')
            """,
            (tx_ref, file_id, creator_ident, price_amount, currency, payout_method),
        )
        conn.commit()
    except Exception:
        conn.rollback()
    finally:
        conn.close()

    holder_name = details.get("account_holder", "Creator")

    # CASE 1: PAYPAL ORDERS V2 (GLOBAL — DIRECT TO CREATOR'S VERIFIED PAYPAL ACCOUNT)
    if payout_method == "paypal":
        cfg = _paypal_config()
        if not cfg["client_id"] or not cfg["client_secret"]:
            raise HTTPException(status_code=500, detail="PayPal credentials are not configured on the server.")

        paypal_email = str(details.get("paypal_email") or "").strip()
        paypal_payer_id = str(details.get("paypal_payer_id") or "").strip()

        payee_obj = {}
        if paypal_email and "@" in paypal_email:
            payee_obj["email_address"] = paypal_email
        elif len(paypal_payer_id) == 13:
            payee_obj["merchant_id"] = paypal_payer_id

        purchase_unit = {
            "reference_id": tx_ref,
            "description": f"Unlock: {file_name}"[:120],
            "amount": {
                "currency_code": currency,
                "value": pp_value_str,
            },
        }
        if payee_obj:
            purchase_unit["payee"] = payee_obj

        order_payload = {
            "intent": "CAPTURE",
            "purchase_units": [purchase_unit],
            "application_context": {
                "brand_name": "Zephyr Drive",
                "landing_page": "LOGIN",
                "user_action": "PAY_NOW",
                "return_url": f"{base_url}/api/escrow/paypal/capture?tx_ref={urllib.parse.quote(tx_ref)}&file_id={urllib.parse.quote(file_id)}",
                "cancel_url": f"{base_url}/download/{urllib.parse.quote(file_id)}?canceled=true",
            },
        }

        try:
            app_token = _get_paypal_app_token(cfg)
            order_req = urllib.request.Request(
                f"{cfg['api_base']}/v2/checkout/orders",
                data=json.dumps(order_payload).encode("utf-8"),
                headers={
                    "Authorization": f"Bearer {app_token}",
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "PayPal-Request-Id": tx_ref,
                },
                method="POST",
            )
            with urllib.request.urlopen(order_req, timeout=20) as resp:
                order_data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", errors="ignore")
            raise HTTPException(status_code=400, detail=f"PayPal Order Error: {err_body[:240]}")
        except Exception as e:
            raise HTTPException(status_code=502, detail=f"Could not create PayPal checkout: {str(e)}")

        approve_url = ""
        for link in order_data.get("links") or []:
            if link.get("rel") in ("approve", "payer-action"):
                approve_url = link.get("href") or ""
                break

        if not approve_url:
            raise HTTPException(status_code=502, detail="PayPal did not return a checkout approval URL.")

        return {
            "mode": "checkout_redirect",
            "provider": "paypal",
            "checkout_url": approve_url,
            "order_id": order_data.get("id", ""),
            "tx_ref": tx_ref,
            "currency": currency,
            "amount": price_amount,
        }

    # CASE 2: CASHFREE EASY SPLIT (INDIA — 100% DIRECT SPLIT TO CREATOR VENDOR ID)
    if payout_method == "cashfree":
        cfg = _cashfree_config()
        if not cfg["app_id"] or not cfg["secret_key"]:
            raise HTTPException(status_code=500, detail="Cashfree credentials are not configured on the server.")

        vendor_id = str(details.get("cashfree_vendor_id") or "").strip()
        if not vendor_id:
            raise HTTPException(status_code=400, detail="Creator Cashfree vendor ID is missing. Please reconnect Cashfree.")

        cf_order_payload = {
            "order_id": tx_ref,
            "order_amount": price_amount,
            "order_currency": "INR",
            "order_note": f"Zephyr Escrow Unlock: {file_name}"[:180],
            "customer_details": {
                "customer_id": f"buyer_{tx_ref}",
                "customer_name": buyer_name[:80],
                "customer_email": buyer_email if "@" in buyer_email else "buyer@zephyrdrive.com",
                "customer_phone": buyer_phone[-10:] if len(buyer_phone) >= 10 else "9999999999",
            },
            "order_meta": {
                "return_url": f"{base_url}/api/escrow/cashfree/verify?tx_ref={urllib.parse.quote(tx_ref)}&file_id={urllib.parse.quote(file_id)}&order_id={{order_id}}",
            },
            "order_splits": [
                {
                    "vendor_id": vendor_id,
                    "amount": price_amount,
                }
            ],
        }

        cf_req = urllib.request.Request(
            f"{cfg['api_base']}/orders",
            data=json.dumps(cf_order_payload).encode("utf-8"),
            headers={
                "x-api-version": cfg["api_version"],
                "x-client-id": cfg["app_id"],
                "x-client-secret": cfg["secret_key"],
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method="POST",
        )

        try:
            with urllib.request.urlopen(cf_req, timeout=20) as resp:
                cf_data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            raw_err = e.read().decode("utf-8", errors="ignore")
            try:
                err_msg = json.loads(raw_err).get("message") or raw_err
            except Exception:
                err_msg = raw_err
            raise HTTPException(status_code=400, detail=f"Cashfree Order Error: {err_msg}")
        except Exception as e:
            raise HTTPException(status_code=502, detail=f"Could not reach Cashfree checkout API: {str(e)}")

        payment_session_id = cf_data.get("payment_session_id")
        if not payment_session_id:
            raise HTTPException(status_code=502, detail="Cashfree did not return a payment_session_id.")

        return {
            "mode": "cashfree_checkout",
            "provider": "cashfree",
            "cashfree_env": "production" if cfg["env"] in ("prod", "production", "live") else "sandbox",
            "payment_session_id": payment_session_id,
            "order_id": cf_data.get("order_id", tx_ref),
            "tx_ref": tx_ref,
            "currency": "INR",
            "amount": price_amount,
        }

    # LEGACY FALLBACK 1: QR CODE
    if payout_method == "qr":
        qr_image_data = details.get("qr_image_data", "")
        return {
            "mode": "flash_qr",
            "tx_ref": tx_ref,
            "file_id": file_id,
            "file_name": file_name,
            "amount": price_amount,
            "payout_method": "qr",
            "holder_name": holder_name,
            "qr_image": qr_image_data,
        }

    # LEGACY FALLBACK 2: UPI ID
    if payout_method == "upi":
        upi_id = details.get("upi_id", "")
        params = {
            "pa": upi_id,
            "pn": holder_name,
            "am": f"{price_amount:.2f}",
            "cu": "INR",
            "tn": f"Zephyr {tx_ref}",
        }
        upi_uri = f"upi://pay?{urllib.parse.urlencode(params)}"
        return {
            "mode": "flash_upi",
            "tx_ref": tx_ref,
            "file_id": file_id,
            "file_name": file_name,
            "amount": price_amount,
            "payout_method": "upi",
            "holder_name": holder_name,
            "upi_id": upi_id,
            "upi_uri": upi_uri,
        }

    raise HTTPException(
        status_code=400,
        detail="Creator must connect a verified PayPal or Cashfree payout account to accept Pay-to-Unlock payments.",
    )


@app.get("/api/escrow/paypal/capture")
async def capture_paypal_escrow_order(
    tx_ref: str = "",
    file_id: str = "",
    token: str = "",
    PayerID: str = "",
):
    base_url = os.getenv("BASE_URL", "https://zephyr-drive.onrender.com").rstrip("/")
    if not token or not tx_ref or not file_id:
        return RedirectResponse(url=f"{base_url}/download/{urllib.parse.quote(file_id or 'file_1')}?payment_error=missing_paypal_params")

    cfg = _paypal_config()
    try:
        app_token = _get_paypal_app_token(cfg)
        cap_req = urllib.request.Request(
            f"{cfg['api_base']}/v2/checkout/orders/{urllib.parse.quote(token)}/capture",
            data=b"{}",
            headers={
                "Authorization": f"Bearer {app_token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method="POST",
        )
        with urllib.request.urlopen(cap_req, timeout=20) as resp:
            cap_data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        err_msg = urllib.parse.quote(e.read().decode("utf-8", errors="ignore")[:160])
        return RedirectResponse(url=f"{base_url}/download/{urllib.parse.quote(file_id)}?payment_error={err_msg}")
    except Exception as e:
        return RedirectResponse(url=f"{base_url}/download/{urllib.parse.quote(file_id)}?payment_error={urllib.parse.quote(str(e)[:140])}")

    if cap_data.get("status") != "COMPLETED":
        return RedirectResponse(url=f"{base_url}/download/{urllib.parse.quote(file_id)}?payment_error=paypal_not_completed")

    capture_id = token
    try:
        captures = cap_data["purchase_units"][0]["payments"]["captures"]
        if captures and captures[0].get("id"):
            capture_id = captures[0]["id"]
    except Exception:
        pass

    _mark_escrow_session_paid(tx_ref, capture_id)
    return RedirectResponse(
        url=f"{base_url}/download/{urllib.parse.quote(file_id)}?unlocked=true&tx_ref={urllib.parse.quote(tx_ref)}"
    )


@app.get("/api/escrow/cashfree/verify")
async def verify_cashfree_escrow_order(
    tx_ref: str = "",
    file_id: str = "",
    order_id: str = "",
):
    base_url = os.getenv("BASE_URL", "https://zephyr-drive.onrender.com").rstrip("/")
    cf_order_id = (order_id or tx_ref).strip()
    if not cf_order_id or not file_id:
        return RedirectResponse(url=f"{base_url}/download/{urllib.parse.quote(file_id or 'file_1')}?payment_error=missing_cashfree_order")

    cfg = _cashfree_config()
    verify_req = urllib.request.Request(
        f"{cfg['api_base']}/orders/{urllib.parse.quote(cf_order_id)}",
        headers={
            "x-api-version": cfg["api_version"],
            "x-client-id": cfg["app_id"],
            "x-client-secret": cfg["secret_key"],
            "Accept": "application/json",
        },
        method="GET",
    )

    try:
        with urllib.request.urlopen(verify_req, timeout=20) as resp:
            order_data = json.loads(resp.read().decode("utf-8"))
    except Exception as e:
        return RedirectResponse(url=f"{base_url}/download/{urllib.parse.quote(file_id)}?payment_error={urllib.parse.quote(str(e)[:140])}")

    if order_data.get("order_status") != "PAID":
        return RedirectResponse(
            url=f"{base_url}/download/{urllib.parse.quote(file_id)}?payment_error=cashfree_{urllib.parse.quote(str(order_data.get('order_status') or 'UNPAID'))}"
        )

    provider_ref = str(order_data.get("cf_order_id") or cf_order_id)
    _mark_escrow_session_paid(tx_ref or cf_order_id, provider_ref)
    return RedirectResponse(
        url=f"{base_url}/download/{urllib.parse.quote(file_id)}?unlocked=true&tx_ref={urllib.parse.quote(tx_ref or cf_order_id)}"
    )
# ------------------------------------------------------------
# 4. REAL-TIME BANK NOTIFICATION LISTENER & AUTO-UNLOCK ENGINE
# ------------------------------------------------------------
@app.post("/api/escrow/bank-notification-webhook")
async def bank_notification_webhook(payload: dict):
    """
    Automatically receives incoming bank/UPI payment notifications from the 1st user's 
    device/bank bridge and immediately marks the 2nd user's session as PAID so the file unlocks.
    """
    creator_ident = str(payload.get("creator_email") or payload.get("user_id") or "").strip()
    notification_text = str(payload.get("notification_text") or payload.get("message") or "")
    tx_ref = str(payload.get("tx_ref") or "").strip().upper()
    amount_received = payload.get("amount")
    utr_Match = re.search(r"\b(\d{12})\b", notification_text)
    utr_number = str(payload.get("utr") or (utr_Match.group(1) if utr_Match else "AUTO_DETECTED"))

    # Extract ZP transaction reference if present in SMS/UPI notification text
    if not tx_ref:
        ref_match = re.search(r"(ZP[A-F0-9]{8})", notification_text.upper())
        if ref_match:
            tx_ref = ref_match.group(1)

    conn = get_db()
    conn.rollback()
    cursor = conn.cursor()

    try:
        if tx_ref:
            cursor.execute(
                """
                UPDATE escrow_payment_sessions
                SET payment_status = 'PAID',
                    utr_number = %s,
                    unlocked_token = %s
                WHERE tx_ref = %s
                RETURNING file_id;
                """,
                (utr_number, f"unlock_{uuid.uuid4().hex}", tx_ref)
            )
        elif creator_ident and amount_received:
            cursor.execute(
                """
                UPDATE escrow_payment_sessions
                SET payment_status = 'PAID',
                    utr_number = %s,
                    unlocked_token = %s
                WHERE tx_ref = (
                    SELECT tx_ref FROM escrow_payment_sessions
                    WHERE creator_email = %s AND payment_status = 'PENDING' AND amount = %s
                    ORDER BY created_at DESC LIMIT 1
                )
                RETURNING file_id;
                """,
                (utr_number, f"unlock_{uuid.uuid4().hex}", creator_ident, float(amount_received))
            )
        else:
            cursor.execute(
                """
                UPDATE escrow_payment_sessions
                SET payment_status = 'PAID',
                    utr_number = %s,
                    unlocked_token = %s
                WHERE tx_ref = (
                    SELECT tx_ref FROM escrow_payment_sessions
                    WHERE payment_status = 'PENDING'
                    ORDER BY created_at DESC LIMIT 1
                )
                RETURNING file_id;
                """,
                (utr_number, f"unlock_{uuid.uuid4().hex}")
            )
        conn.commit()
    except Exception as e:
        conn.rollback()
        conn.close()
        raise HTTPException(status_code=500, detail=f"Webhook processing error: {str(e)}")

    conn.close()
    return {"success": True, "status": "PAID", "utr": utr_number}


@app.post("/api/escrow/bank-notification-webhook")
async def bank_notification_webhook(payload: dict):
    creator_ident = str(payload.get("creator_email") or payload.get("user_id") or "").strip()
    notification_text = str(payload.get("notification_text") or payload.get("message") or "")
    tx_ref = str(payload.get("tx_ref") or "").strip().upper()
    amount_received = payload.get("amount")
    utr_match = re.search(r"\b(\d{12})\b", notification_text)
    utr_number = str(payload.get("utr") or (utr_match.group(1) if utr_match else "AUTO_DETECTED"))

    if not tx_ref:
        ref_match = re.search(r"(ZP[A-F0-9]{8})", notification_text.upper())
        if ref_match:
            tx_ref = ref_match.group(1)

    conn = get_db()
    conn.rollback()
    cursor = conn.cursor()

    try:
        unlock_token = f"unlock_{uuid.uuid4().hex}"
        if tx_ref:
            cursor.execute(
                """
                UPDATE escrow_payment_sessions
                SET payment_status = 'PAID', utr_number = %s, unlocked_token = %s
                WHERE tx_ref = %s
                """,
                (utr_number, unlock_token, tx_ref)
            )
            cursor.execute(
                "UPDATE paywall_purchases SET payment_status = 'paid' WHERE stripe_session_id = %s",
                (tx_ref,)
            )
        elif creator_ident and amount_received:
            cursor.execute(
                """
                UPDATE escrow_payment_sessions
                SET payment_status = 'PAID', utr_number = %s, unlocked_token = %s
                WHERE tx_ref = (
                    SELECT tx_ref FROM escrow_payment_sessions
                    WHERE creator_email = %s AND payment_status = 'PENDING' AND amount = %s
                    ORDER BY created_at DESC LIMIT 1
                )
                RETURNING tx_ref;
                """,
                (utr_number, unlock_token, creator_ident, float(amount_received))
            )
            row = cursor.fetchone()
            matched_ref = (row.get("tx_ref") if isinstance(row, dict) else row[0]) if row else None
            if matched_ref:
                cursor.execute(
                    "UPDATE paywall_purchases SET payment_status = 'paid' WHERE stripe_session_id = %s",
                    (matched_ref,)
                )
        conn.commit()
    except Exception as e:
        conn.rollback()
        conn.close()
        raise HTTPException(status_code=500, detail=f"Webhook error: {str(e)}")

    conn.close()
    return {"success": True, "status": "PAID", "utr": utr_number}


@app.post("/api/escrow/verify-utr")
async def verify_upi_utr_payment(payload: dict):
    """
    Fast, Ultra-Strict 12-digit UPI / Bank UTR verifier that prevents dummy/duplicate usage.
    """
    tx_ref = str(payload.get("tx_ref") or "").strip().upper()
    file_id = str(payload.get("file_id") or "").strip()
    utr_number = re.sub(r"\D", "", str(payload.get("utr_number") or ""))

    # STRICT FRAUD RULES: Reject invalid lengths, repetitive digits, or common dummy sequences
    if len(utr_number) != 12:
        raise HTTPException(status_code=400, detail="Please enter a valid 12-digit numeric UPI/Bank UTR.")
    
    if len(set(utr_number)) <= 1 or utr_number.startswith("0000") or utr_number in ["123456789012", "098765432109"]:
        raise HTTPException(status_code=400, detail="Invalid UTR pattern detected. Please enter your authentic bank transaction reference.")

    conn = get_db()
    conn.rollback()
    cursor = conn.cursor()

    try:
        # 1. Check if this exact session is already paid (allows safe retry if unlocked previously)
        cursor.execute("SELECT payment_status, unlocked_token FROM escrow_payment_sessions WHERE tx_ref = %s", (tx_ref,))
        row = cursor.fetchone()
        if row and (row.get("payment_status") if isinstance(row, dict) else row[0]) == "PAID":
            token = row.get("unlocked_token") if isinstance(row, dict) else row[1]
            conn.close()
            return {"success": True, "status": "PAID", "unlock_token": token, "tx_ref": tx_ref}

        # 2. Strict Cross-Transaction Reuse Check (Blocks claiming a UTR used by another buyer)
        cursor.execute(
            "SELECT tx_ref FROM escrow_payment_sessions WHERE utr_number = %s AND payment_status = 'PAID'",
            (utr_number,)
        )
        if cursor.fetchone():
            conn.close()
            raise HTTPException(status_code=400, detail="This UTR number has already been claimed by another successful transaction.")

        unlock_token = f"unlock_{uuid.uuid4().hex}"

        # 3. Mark as paid
        cursor.execute(
            "UPDATE escrow_payment_sessions SET payment_status = 'PAID', utr_number = %s, unlocked_token = %s WHERE tx_ref = %s",
            (utr_number, unlock_token, tx_ref)
        )
        cursor.execute(
            "UPDATE paywall_purchases SET payment_status = 'paid' WHERE stripe_session_id = %s OR (share_id = %s AND payment_status = 'pending')",
            (tx_ref, file_id)
        )
        cursor.execute(
            """
            UPDATE store_leads_orders
            SET status = 'paid'
            WHERE tx_ref = %s AND status = 'pending'
            RETURNING id, tx_ref, creator_user_id, seller_email, store_handle, store_name, file_id, buyer_email, amount, currency, coupon_code, gateway, item_title, ref_code, buyer_referral_code
            """,
            (tx_ref,)
        )
        utr_paid_order = cursor.fetchone()
        conn.commit()
        if utr_paid_order and utr_paid_order.get("ref_code") and not utr_paid_order.get("buyer_referral_code"):
            try:
                _utr_base = (
                    os.getenv("PUBLIC_BASE_URL", "").strip()
                    or os.getenv("APP_URL", "").strip()
                    or os.getenv("RENDER_EXTERNAL_URL", "").strip()
                    or "https://zephyr-drive.onrender.com"
                )
                process_affiliate_conversion_for_order(
                    get_db,
                    dict(utr_paid_order),
                    get_currency_rates_per_usd(),
                    _utr_base,
                    send_email_async=True,
                )
            except Exception:
                pass
    except HTTPException:
        raise
    except Exception as e:
        conn.rollback()
        conn.close()
        raise HTTPException(status_code=500, detail=f"UTR verification error: {str(e)}")

    conn.close()
    try:
        threading.Thread(
            target=_send_invoice_for_tx_sync,
            args=(tx_ref, False, None),
            daemon=True,
        ).start()
    except Exception:
        pass
    return {"success": True, "status": "PAID", "unlock_token": unlock_token, "tx_ref": tx_ref}

@app.get("/api/escrow/check-payment-status")
async def check_escrow_payment_status(tx_ref: str):
    """
    Polled every 2 seconds by the 2nd user's browser. The moment the bank notification 
    is detected, this returns PAID and unlocks the file automatically!
    """
    conn = get_db()
    conn.rollback()
    cursor = conn.cursor()
    try:
        cursor.execute(
            "SELECT payment_status, file_id, unlocked_token, utr_number FROM escrow_payment_sessions WHERE tx_ref = %s",
            (tx_ref.strip().upper(),)
        )
        row = cursor.fetchone()
    except Exception:
        conn.rollback()
        row = None
    finally:
        conn.close()

    if not row:
        return {"paid": False, "status": "NOT_FOUND"}

    if isinstance(row, dict):
        status_val = row.get("payment_status")
        file_id = row.get("file_id")
        token = row.get("unlocked_token")
    else:
        status_val = row[0]
        file_id = row[1]
        token = row[2]

    return {
        "paid": status_val == "PAID",
        "status": status_val,
        "file_id": file_id,
        "unlock_token": token
    }
def _resolve_dodo_public_base_url(request: Request, requested_return_url: Optional[str] = None) -> str:
    """
    Returns a public HTTPS base URL acceptable by Dodo Payments' checkout schema.
    When running on localhost / 127.0.0.1, automatically falls back to configured
    public HTTPS URL env vars (APP_URL / PUBLIC_BASE_URL / BASE_URL / RENDER_EXTERNAL_URL)
    or the default Render URL.
    """
    def _is_public_https(u: str) -> bool:
        low = (u or "").strip().lower()
        return (
            low.startswith("https://")
            and "127.0.0.1" not in low
            and "localhost" not in low
            and "0.0.0.0" not in low
        )

    candidates = [
        os.getenv("APP_URL", "").strip(),
        os.getenv("PUBLIC_BASE_URL", "").strip(),
        os.getenv("BASE_URL", "").strip(),
        os.getenv("RENDER_EXTERNAL_URL", "").strip(),
    ]
    req_ret = str(requested_return_url or "").strip()
    if req_ret and _is_public_https(req_ret):
        return req_ret.rstrip("/")

    req_origin = str(request.base_url).rstrip("/") if request else ""
    if req_origin and _is_public_https(req_origin):
        return req_origin

    for cand in candidates:
        if _is_public_https(cand):
            return cand.rstrip("/")

    return "https://zephyr-drive.onrender.com"


@app.post("/api/dodo/create-checkout-session")
async def create_dodo_checkout(request: Request, payload: dict):
    user_id = str(payload.get("user_id") or "").strip() or "zephyr_user"
    raw_email = str(payload.get("email") or payload.get("user_email") or "").strip()
    plan_id = str(payload.get("plan_id", "")).lower().strip()
    storage_gb = payload.get("storage_gb") or 15

    product_id = DODO_PRODUCT_IDS.get(plan_id)
    if not product_id:
        raise HTTPException(status_code=400, detail=f"Invalid or unsupported plan selected: '{plan_id}'.")

    dodo_api_key = (os.getenv("DODO_API_KEY") or os.getenv("DODO_PAYMENTS_API_KEY") or "").strip()
    if not dodo_api_key:
        print(f"[DODO CHECKOUT ERROR] plan={plan_id}: Missing DODO_API_KEY / DODO_PAYMENTS_API_KEY env var.", flush=True)
        raise HTTPException(
            status_code=500,
            detail="Dodo Payments is not configured: missing DODO_API_KEY (or DODO_PAYMENTS_API_KEY) on the server."
        )

    explicit_dodo_url = os.getenv("DODO_API_URL", "").strip().rstrip("/")
    if explicit_dodo_url:
        dodo_base = explicit_dodo_url
    else:
        dodo_mode = os.getenv("DODO_ENV", os.getenv("DODO_MODE", "")).strip().lower()
        if dodo_mode in ("live", "prod", "production") or dodo_api_key.startswith("live_"):
            dodo_base = "https://live.dodopayments.com"
        elif dodo_mode == "test" or dodo_api_key.startswith("test_") or "test" in DODO_WEBHOOK_SECRET.lower():
            dodo_base = "https://test.dodopayments.com"
        else:
            dodo_base = "https://test.dodopayments.com"

    # Resolve valid customer email from payload or database
    customer_email = raw_email if "@" in raw_email else ""
    if not customer_email and user_id != "zephyr_user":
        if "@" in user_id:
            customer_email = user_id
        else:
            try:
                conn = get_db()
                try:
                    cur = conn.cursor()
                    cur.execute("SELECT email FROM users WHERE user_id::text = %s::text LIMIT 1", (user_id,))
                    row = cur.fetchone()
                    if row and row.get("email") and "@" in str(row["email"]):
                        customer_email = str(row["email"]).strip()
                finally:
                    conn.close()
            except Exception:
                pass
    if not customer_email:
        customer_email = "priyamrana069@gmail.com"
    customer_name = (customer_email.split("@")[0] or "Zephyr User").strip()[:80]

    requested_return = str(payload.get("return_url") or "").strip()
    is_test_mode = "test." in dodo_base.lower()
    local_return_origin = ""
    for local_cand in (requested_return, str(request.base_url).rstrip("/") if request else ""):
        lc = (local_cand or "").strip()
        if any(h in lc.lower() for h in ("127.0.0.1", "localhost")):
            p_loc = urllib.parse.urlparse(lc)
            if p_loc.scheme in ("http", "https") and p_loc.netloc:
                local_return_origin = f"{p_loc.scheme}://{p_loc.netloc}"
                break

    public_url = _resolve_dodo_public_base_url(request, requested_return)
    parsed_pub = urllib.parse.urlparse(public_url)
    public_origin = f"{parsed_pub.scheme}://{parsed_pub.netloc}" if (parsed_pub.scheme and parsed_pub.netloc) else "https://zephyr-drive.onrender.com"
    fallback_return_url = f"{public_origin}/dashboard?payment=success"
    return_url = f"{local_return_origin}/dashboard?payment=success" if (is_test_mode and local_return_origin) else fallback_return_url

    headers = {
        "Authorization": f"Bearer {dodo_api_key}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }

    tier_gb = int(round(PLAN_CONFIG.get(plan_id, {}).get("quota", 15 * 1024**3) / (1024 ** 3)))
    body = {
        "product_cart": [
            {
                "product_id": product_id,
                "quantity": 1
            }
        ],
        "customer": {
            "email": customer_email,
            "name": customer_name
        },
        "metadata": {
            "user_id": str(user_id),
            "plan_id": str(plan_id),
            "tier": str(plan_id),
            "gb": str(tier_gb),
            "storage_gb": str(storage_gb or tier_gb),
            "is_stackable": "true"
        },
        "return_url": return_url
    }

    try:
        import requests
        response = requests.post(f"{dodo_base}/checkouts", json=body, headers=headers, timeout=15)
        # If Test Mode rejected a localhost return_url, retry once automatically with the public HTTPS fallback
        if response.status_code in (400, 422) and return_url != fallback_return_url and any(h in return_url.lower() for h in ("127.0.0.1", "localhost")):
            print(f"[DODO CHECKOUT RETRY] Retrying with public fallback return_url={fallback_return_url} (localhost rejected: {response.status_code})", flush=True)
            body["return_url"] = fallback_return_url
            return_url = fallback_return_url
            response = requests.post(f"{dodo_base}/checkouts", json=body, headers=headers, timeout=15)
        raw_text = (response.text or "").strip()
        try:
            res_data = response.json() if raw_text else {}
            if not isinstance(res_data, dict):
                res_data = {"raw": res_data}
        except Exception:
            res_data = {}

        if response.status_code in (200, 201):
            checkout_link = (
                res_data.get("checkout_url")
                or res_data.get("payment_link")
                or res_data.get("url")
            )
            if not checkout_link:
                print(f"[DODO CHECKOUT ERROR] plan={plan_id} product_id={product_id} base={dodo_base} status={response.status_code} missing checkout_url body={raw_text[:800]}", flush=True)
                raise HTTPException(status_code=502, detail="Dodo Payments succeeded but did not return a checkout URL.")
            return {"checkout_url": checkout_link}

        err_obj = res_data.get("error") if isinstance(res_data.get("error"), dict) else {}
        err_msg = (
            res_data.get("message")
            or err_obj.get("message")
            or res_data.get("detail")
            or (res_data.get("error") if isinstance(res_data.get("error"), str) else None)
            or res_data.get("code")
            or (raw_text[:300] if raw_text else None)
            or f"HTTP {response.status_code}"
        )
        print(
            f"[DODO CHECKOUT ERROR] plan={plan_id} product_id={product_id} base={dodo_base} return_url={return_url} status={response.status_code} body={raw_text[:1000]}",
            flush=True,
        )
        raise HTTPException(
            status_code=response.status_code if 400 <= response.status_code < 500 else 502,
            detail=f"Dodo Payments ({response.status_code}): {err_msg}"
        )
    except HTTPException:
        raise
    except Exception as e:
        print(f"[DODO CHECKOUT EXCEPTION] plan={plan_id} product_id={product_id} base={dodo_base} err={type(e).__name__}: {e}", flush=True)
        raise HTTPException(status_code=500, detail=f"Dodo checkout request failed: {e}")


@app.post("/api/dodo/verify-subscription")
async def verify_dodo_subscription(request: Request, payload: dict):
    """
    Return-URL verifier called automatically on /dashboard?payment=success&subscription_id=...
    Queries Dodo Payments GET /subscriptions/{subscription_id} (or GET /payments/{payment_id}
    if only payment_id is present) directly and idempotently fulfills via fulfill_dodo_subscription.
    """
    sub_id = str(payload.get("subscription_id") or "").strip()
    payment_id = str(payload.get("payment_id") or "").strip()
    if not sub_id and not payment_id:
        raise HTTPException(status_code=400, detail="Missing subscription_id or payment_id.")

    auth_user = None
    try:
        auth_user = _resolve_authenticated_store_user(request, payload.get("user_id"))
    except HTTPException:
        auth_user = None

    req_uid = str((auth_user or {}).get("user_id") or payload.get("user_id") or "").strip()
    if not req_uid:
        raise HTTPException(status_code=401, detail="Authentication required to verify subscription.")

    dodo_api_key, dodo_base = _get_dodo_api_config()
    if not dodo_api_key:
        raise HTTPException(
            status_code=500,
            detail="Dodo Payments is not configured: missing DODO_API_KEY (or DODO_PAYMENTS_API_KEY) on the server.",
        )

    headers = {
        "Authorization": f"Bearer {dodo_api_key}",
        "Accept": "application/json",
    }
    try:
        import requests
        sub_data = {}
        if not sub_id and payment_id:
            pay_resp = requests.get(f"{dodo_base}/payments/{urllib.parse.quote(payment_id)}", headers=headers, timeout=15)
            pay_raw = (pay_resp.text or "").strip()
            try:
                pay_data = pay_resp.json() if pay_raw else {}
            except Exception:
                pay_data = {}
            if pay_resp.status_code in (200, 201) and isinstance(pay_data, dict):
                sub_id = str(pay_data.get("subscription_id") or "").strip()
                if not sub_id:
                    pay_status = str(pay_data.get("status") or "").strip().lower()
                    if pay_status in ("succeeded", "paid", "active"):
                        sub_data = pay_data
                        sub_data["status"] = "active"
                    else:
                        return {
                            "verified": False,
                            "status": pay_status or "unknown",
                            "payment_id": payment_id,
                            "detail": f"Payment is not completed yet (status: {pay_status or 'unknown'}).",
                        }
            else:
                print(f"[DODO VERIFY PAYMENT ERROR] payment_id={payment_id} base={dodo_base} status={pay_resp.status_code} body={pay_raw[:800]}", flush=True)
                raise HTTPException(
                    status_code=pay_resp.status_code if 400 <= pay_resp.status_code < 500 else 502,
                    detail=f"Dodo payment verification failed ({pay_resp.status_code}).",
                )

        if sub_id and not sub_data:
            resp = requests.get(f"{dodo_base}/subscriptions/{urllib.parse.quote(sub_id)}", headers=headers, timeout=15)
            raw_text = (resp.text or "").strip()
            try:
                sub_data = resp.json() if raw_text else {}
                if not isinstance(sub_data, dict):
                    sub_data = {}
            except Exception:
                sub_data = {}

            if resp.status_code not in (200, 201):
                print(f"[DODO VERIFY ERROR] sub_id={sub_id} base={dodo_base} status={resp.status_code} body={raw_text[:800]}", flush=True)
                err_msg = sub_data.get("message") or sub_data.get("detail") or (raw_text[:250] if raw_text else f"HTTP {resp.status_code}")
                raise HTTPException(
                    status_code=resp.status_code if 400 <= resp.status_code < 500 else 502,
                    detail=f"Dodo subscription verification failed ({resp.status_code}): {err_msg}",
                )

        status_val = str(sub_data.get("status") or "").strip().lower()
        if status_val != "active":
            return {
                "verified": False,
                "status": status_val or "unknown",
                "subscription_id": sub_id,
                "detail": f"Subscription is not active yet (status: {status_val or 'unknown'}).",
            }

        conn = get_db()
        try:
            cursor = conn.cursor()
            result = fulfill_dodo_subscription(
                cursor,
                conn,
                req_uid,
                sub_data,
                force_active=True,
            )
            subs_payload = await asyncio.to_thread(get_user_subscriptions, result["user_id"])
            return {
                "verified": True,
                "status": "active",
                "subscriptions": subs_payload.get("subscriptions", []),
                **result,
            }
        finally:
            conn.close()
    except HTTPException:
        raise
    except Exception as e:
        print(f"[DODO VERIFY EXCEPTION] sub_id={sub_id} payment_id={payment_id} err={type(e).__name__}: {e}", flush=True)
        raise HTTPException(status_code=500, detail=f"Dodo subscription verification error: {e}")


@app.post("/api/dodo/sync-subscriptions")
async def sync_dodo_subscriptions(request: Request):
    """
    Layer 3 — Self-Healing Auto-Reconciliation for ALL customers.
    Queries Dodo Payments API for the logged-in user's email (Customers + Subscriptions),
    upserts any missing active subscription into user_subscriptions via fulfill_dodo_subscription,
    updates status/expiry for existing rows, and returns refreshed entitlements.
    """
    try:
        raw_body = await request.body()
        body = json.loads(raw_body.decode("utf-8")) if raw_body else {}
        if not isinstance(body, dict):
            body = {}
    except Exception:
        body = {}

    auth_user = None
    try:
        auth_user = _resolve_authenticated_store_user(request, body.get("user_id"))
    except HTTPException:
        auth_user = None

    req_uid = str((auth_user or {}).get("user_id") or body.get("user_id") or request.query_params.get("user_id") or "").strip()
    if not req_uid:
        return JSONResponse(
            status_code=401,
            content={"ok": False, "detail": "Authentication required to sync billing. Please sign in again."},
        )

    conn_u = get_db()
    try:
        cur_u = conn_u.cursor()
        cur_u.execute(
            "SELECT user_id, email FROM users WHERE user_id::text = %s::text OR LOWER(COALESCE(email, '')) = LOWER(%s) LIMIT 1",
            (req_uid, req_uid),
        )
        u_row = cur_u.fetchone()
        canonical_uid = str(u_row["user_id"]) if u_row else req_uid
        user_email = str((u_row or {}).get("email") or (auth_user or {}).get("email") or (req_uid if "@" in req_uid else "")).strip().lower()
    except Exception as u_err:
        print(f"[DODO SYNC USER LOOKUP ERROR]: {type(u_err).__name__}: {u_err}", flush=True)
        return JSONResponse(
            status_code=500,
            content={"ok": False, "detail": f"Could not load user account for billing sync: {u_err}"},
        )
    finally:
        conn_u.close()

    dodo_api_key, dodo_base = _get_dodo_api_config()
    if not dodo_api_key:
        subs_payload = await asyncio.to_thread(get_user_subscriptions, canonical_uid)
        return {
            "ok": True,
            "synced": 0,
            "synced_count": 0,
            "checked": 0,
            "skipped": True,
            "reason": "DODO_API_KEY not configured on server",
            **subs_payload,
        }

    if not user_email or "@" not in user_email:
        subs_payload = await asyncio.to_thread(get_user_subscriptions, canonical_uid)
        return {
            "ok": True,
            "synced": 0,
            "synced_count": 0,
            "checked": 0,
            "skipped": True,
            "reason": "No email associated with account",
            **subs_payload,
        }

    headers = {
        "Authorization": f"Bearer {dodo_api_key}",
        "Accept": "application/json",
    }

    def _fetch_dodo_subs_for_email(email: str) -> tuple:
        import requests
        found_subs = []
        seen_ids = set()
        errors = []

        def _collect(items):
            for it in (items or []):
                if not isinstance(it, dict):
                    continue
                sid = str(it.get("subscription_id") or it.get("id") or "").strip()
                if sid and sid in seen_ids:
                    continue
                if sid:
                    seen_ids.add(sid)
                found_subs.append(it)

        cust_ids = []
        try:
            c_resp = requests.get(
                f"{dodo_base}/customers?email={urllib.parse.quote(email)}",
                headers=headers,
                timeout=12,
            )
            if c_resp.status_code in (200, 201):
                c_data = c_resp.json() or {}
                c_items = c_data.get("items") if isinstance(c_data, dict) else (c_data if isinstance(c_data, list) else [])
                for c in (c_items or []):
                    if isinstance(c, dict) and str(c.get("email") or "").strip().lower() == email:
                        cid = str(c.get("customer_id") or c.get("id") or "").strip()
                        if cid and cid not in cust_ids:
                            cust_ids.append(cid)
            else:
                errors.append(f"customers HTTP {c_resp.status_code}: {(c_resp.text or '')[:180]}")
        except Exception as c_err:
            errors.append(f"customers lookup error: {c_err}")
            print(f"[DODO SYNC CUSTOMER LOOKUP WARN]: {c_err}", flush=True)

        for cid in cust_ids:
            try:
                s_resp = requests.get(
                    f"{dodo_base}/subscriptions?customer_id={urllib.parse.quote(cid)}&page_size=100",
                    headers=headers,
                    timeout=12,
                )
                if s_resp.status_code in (200, 201):
                    s_data = s_resp.json() or {}
                    s_items = s_data.get("items") if isinstance(s_data, dict) else (s_data if isinstance(s_data, list) else [])
                    _collect(s_items)
                else:
                    errors.append(f"subscriptions HTTP {s_resp.status_code}: {(s_resp.text or '')[:180]}")
            except Exception as s_err:
                errors.append(f"subscriptions lookup error: {s_err}")
                print(f"[DODO SYNC SUBS LOOKUP WARN]: cid={cid} err={s_err}", flush=True)

        if not found_subs:
            try:
                all_resp = requests.get(
                    f"{dodo_base}/subscriptions?page_size=100",
                    headers=headers,
                    timeout=12,
                )
                if all_resp.status_code in (200, 201):
                    a_data = all_resp.json() or {}
                    a_items = a_data.get("items") if isinstance(a_data, dict) else (a_data if isinstance(a_data, list) else [])
                    matched = [
                        it for it in (a_items or [])
                        if isinstance(it, dict)
                        and str(((it.get("customer") or {}).get("email") if isinstance(it.get("customer"), dict) else None) or it.get("customer_email") or "").strip().lower() == email
                    ]
                    _collect(matched)
                else:
                    errors.append(f"subscriptions list HTTP {all_resp.status_code}: {(all_resp.text or '')[:180]}")
            except Exception as f_err:
                errors.append(f"subscriptions list error: {f_err}")
                print(f"[DODO SYNC FALLBACK WARN]: {f_err}", flush=True)

        return found_subs, errors

    dodo_subs, lookup_errors = await asyncio.to_thread(_fetch_dodo_subs_for_email, user_email)
    if not dodo_subs and lookup_errors:
        print(f"[DODO SYNC API ERROR]: {'; '.join(lookup_errors)}", flush=True)
        return JSONResponse(
            status_code=502,
            content={
                "ok": False,
                "synced": 0,
                "synced_count": 0,
                "detail": f"Dodo Payments API lookup failed: {lookup_errors[0]}",
            },
        )

    synced_count = 0
    if dodo_subs:
        conn = get_db()
        try:
            cursor = conn.cursor()
            for sub_data in dodo_subs:
                sid = str(sub_data.get("subscription_id") or sub_data.get("id") or "").strip()
                st = str(sub_data.get("status") or "").strip().lower()
                if st == "active":
                    fulfill_dodo_subscription(cursor, conn, canonical_uid, sub_data, force_active=True)
                    synced_count += 1
                elif sid and st in ("cancelled", "canceled", "expired", "failed"):
                    cursor.execute(
                        "SELECT id FROM user_subscriptions WHERE dodo_subscription_id = %s LIMIT 1",
                        (sid,),
                    )
                    if cursor.fetchone():
                        fulfill_dodo_subscription(cursor, conn, canonical_uid, sub_data, force_active=False)
                        synced_count += 1
        except Exception as sync_err:
            conn.rollback()
            print(f"[DODO SYNC DB ERROR]: {type(sync_err).__name__}: {sync_err}", flush=True)
            return JSONResponse(
                status_code=500,
                content={"ok": False, "synced": 0, "synced_count": 0, "detail": f"Database error while syncing subscriptions: {sync_err}"},
            )
        finally:
            conn.close()

    # Run shared reconcile_subscription_record across all DB subscriptions for this user (expires past-due, mirrors external cancels, refreshes gateway status)
    reconciled_stats = {"renewed": 0, "expired": 0, "external_cancel": 0, "gateway_errors": 0}
    try:
        conn_r = get_db()
        try:
            cur_r = conn_r.cursor()
            ident_keys_r = _resolve_user_ident_keys(cur_r, canonical_uid)
            if user_email and user_email not in ident_keys_r:
                ident_keys_r.append(user_email)
            cur_r.execute(
                """
                SELECT id, user_id, tier, quota_bytes, price, auto_renew, subscription_end_at,
                       dodo_subscription_id, COALESCE(NULLIF(status, ''), 'active') AS status,
                       COALESCE(cancel_at_period_end, FALSE) AS cancel_at_period_end,
                       gateway_status, last_synced_at, expired_notified_at
                FROM user_subscriptions
                WHERE LOWER(user_id::text) = ANY(%s)
                """,
                (ident_keys_r,),
            )
            now_r = datetime.utcnow()
            for r_sub in (cur_r.fetchall() or []):
                r_dict = dict(r_sub)
                r_dict["user_email"] = user_email
                out_r = await asyncio.to_thread(reconcile_subscription_record, cur_r, conn_r, r_dict, now_r)
                act_r = out_r.get("action")
                if act_r in reconciled_stats:
                    reconciled_stats[act_r] += 1
                elif act_r == "gateway_error":
                    reconciled_stats["gateway_errors"] += 1
            _recalculate_user_entitlements_in_db(cur_r, conn_r, canonical_uid, user_email)
        finally:
            conn_r.close()
    except Exception as rec_err:
        print(f"[DODO SYNC RECONCILE WARN]: {rec_err}", flush=True)

    try:
        invalidate_user_dashboard([canonical_uid, user_email])
    except Exception:
        pass
    subs_payload = await asyncio.to_thread(get_user_subscriptions, canonical_uid)
    return {
        "ok": True,
        "synced": synced_count,
        "synced_count": synced_count,
        "checked": len(dodo_subs),
        "reconciled": reconciled_stats,
        "skipped": False,
        **subs_payload,
    }
    # ============================================================================
# REAL-TIME SERVER TELEMETRY ENGINE (ZERO FAKE DATA - FASTAPI)
# ============================================================================
import os, json
from datetime import datetime
from fastapi import Request

ANALYTICS_DB_FILE = "zephyr_real_analytics.json"

def load_analytics_db():
    if os.path.exists(ANALYTICS_DB_FILE):
        try:
            with open(ANALYTICS_DB_FILE, "r") as f:
                return json.load(f)
        except Exception:
            pass
    return {"known_visitors": {}, "daily": {}, "events": []}

def save_analytics_db(data):
    try:
        with open(ANALYTICS_DB_FILE, "w") as f:
            json.dump(data, f)
    except Exception:
        pass

@app.get("/api/zephyr-analytics")
async def get_zephyr_analytics():
    return load_analytics_db()

@app.post("/api/zephyr-analytics")
async def post_zephyr_analytics(request: Request):
    db = load_analytics_db()
    today_str = datetime.utcnow().strftime("%Y-%m-%d")

    if today_str not in db["daily"]:
        db["daily"][today_str] = {
            "traffic": 0,
            "new": 0,
            "repeat": 0,
            "escrow_rev": 0.0,
            "pro_rev": 0.0,
            "ai_uses": 0,
            "transfers": 0
        }

    try:
        payload = await request.json()
    except Exception:
        payload = {}

    ev_type = payload.get("event_type", "session_start")
    visitor_id = (
        payload.get("visitor_id")
        or request.headers.get("x-forwarded-for")
        or (request.client.host if request.client else "anon")
    )
    amount = float(payload.get("amount", 0.0))
    desc = payload.get("description", "")
    time_label = datetime.now().strftime("%H:%M:%S")
    day_bucket = db["daily"][today_str]

    if ev_type == "session_start":
        prev_visits = db["known_visitors"].get(visitor_id, 0)
        db["known_visitors"][visitor_id] = prev_visits + 1
        day_bucket["traffic"] += 1
        if prev_visits == 0:
            day_bucket["new"] += 1
            db["events"].insert(0, {
                "time": time_label,
                "type": "new",
                "text": f"New Customer visit ({visitor_id[:10]})",
                "amount": "1st Visit"
            })
        else:
            day_bucket["repeat"] += 1
            db["events"].insert(0, {
                "time": time_label,
                "type": "repeat",
                "text": f"Repeated Customer session (#{prev_visits + 1})",
                "amount": f"Visit #{prev_visits + 1}"
            })
    elif ev_type == "ai_upscale":
        day_bucket["ai_uses"] += 1
        db["events"].insert(0, {
            "time": time_label,
            "type": "ai",
            "text": desc or "4K AI Studio Upscale completed",
            "amount": "AI GPU"
        })
    elif ev_type == "file_transfer":
        day_bucket["transfers"] += 1
        db["events"].insert(0, {
            "time": time_label,
            "type": "new",
            "text": desc or "Encrypted file transfer created",
            "amount": "Transfer"
        })
    elif ev_type == "escrow_payment":
        day_bucket["escrow_rev"] += amount
        db["events"].insert(0, {
            "time": time_label,
            "type": "rev",
            "text": desc or "Pay-to-Unlock Escrow payment",
            "amount": f"+${amount:.2f}"
        })
    elif ev_type == "pro_upgrade":
        day_bucket["pro_rev"] += amount
        db["events"].insert(0, {
            "time": time_label,
            "type": "rev",
            "text": desc or "PRO 50 GB Plan subscription",
            "amount": f"+${amount:.2f}"
        })
    elif ev_type == "reset_all":
        db = {"known_visitors": {}, "daily": {}, "events": []}

    db["events"] = db["events"][:25]
    save_analytics_db(db)
    return db
# ==============================================================================
# ZERO-FEE CREATOR STOREFRONT (PHASE 1) — MULTI-TENANT, 100% ZERO-CODE
# ==============================================================================
RESERVED_STORE_HANDLES = {
    "admin", "api", "auth", "branding", "changelog", "contact", "dashboard",
    "dmca", "download", "embed", "encryption", "favicon", "health", "login",
    "pricing", "privacy", "products", "r2-direct", "security", "share",
    "sign", "signup", "static", "store", "support", "terms", "whitepaper",
    "zephyr", "zero-knowledge"
}


def _init_storefront_db():
    if not DATABASE_URL:
        return
    conn = None
    try:
        conn = get_db()
        conn.rollback()
        cursor = conn.cursor()
        statements = [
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
            "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS is_listed BOOLEAN DEFAULT FALSE;",
            "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS product_title VARCHAR(180);",
            "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS product_description TEXT;",
            "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS category VARCHAR(60) DEFAULT 'General';",
            "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS cover_image_url TEXT;",
            "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS gallery_images_json TEXT DEFAULT '[]';",
            "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS product_photos_json TEXT DEFAULT '[]';",
            "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS price_usd NUMERIC(10, 2) DEFAULT 0.00;",
            "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS price_currency VARCHAR(10) DEFAULT 'USD';",
            "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS base_price NUMERIC(12, 2);",
            "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS is_free_lead_magnet BOOLEAN DEFAULT TRUE;",
            "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS sort_order INT DEFAULT 0;",
            "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS product_type VARCHAR(40) DEFAULT 'file';",
            "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS platform_tags VARCHAR(160);",
            "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS version_label VARCHAR(40);",
            "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS delivery_access_url TEXT;",
            "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS delivery_notes TEXT;",
            "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS sha256_hash VARCHAR(64);",
            "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS is_physical BOOLEAN DEFAULT FALSE;",
            "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS ingredients TEXT;",
            "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS directions TEXT;",
            "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS safety_info TEXT;",
            "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS specifications TEXT;",
            "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS manufacturer_note TEXT;",
            "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS manufacturer_banner_url TEXT;",
            "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS extra_details_json TEXT DEFAULT '[]';",
            """
            CREATE TABLE IF NOT EXISTS store_coupons (
                id SERIAL PRIMARY KEY,
                user_id VARCHAR(120) NOT NULL,
                code VARCHAR(40) NOT NULL,
                discount_percent NUMERIC(5, 2) NOT NULL,
                max_uses INT DEFAULT 0,
                used_count INT DEFAULT 0,
                expires_at TIMESTAMP,
                is_active BOOLEAN DEFAULT TRUE,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE (user_id, code)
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
            "CREATE INDEX IF NOT EXISTS idx_creator_stores_handle ON creator_stores (LOWER(handle));",
            "CREATE INDEX IF NOT EXISTS idx_drive_files_store ON drive_files (user_id, is_listed);",
            "CREATE INDEX IF NOT EXISTS idx_store_coupons_user ON store_coupons (user_id, UPPER(code));",
            "ALTER TABLE store_coupons ADD COLUMN IF NOT EXISTS scope_type VARCHAR(20) DEFAULT 'all';",
            "ALTER TABLE store_coupons ADD COLUMN IF NOT EXISTS target_category VARCHAR(120);",
            "ALTER TABLE store_coupons ADD COLUMN IF NOT EXISTS target_file_id TEXT;",
            "ALTER TABLE store_coupons ADD COLUMN IF NOT EXISTS target_file_ids TEXT;",
            "ALTER TABLE store_coupons ADD COLUMN IF NOT EXISTS target_categories TEXT;",
            "CREATE INDEX IF NOT EXISTS idx_store_orders_creator ON store_leads_orders (creator_user_id, created_at DESC);",
            "CREATE INDEX IF NOT EXISTS idx_store_orders_txref ON store_leads_orders (tx_ref);",
            "CREATE INDEX IF NOT EXISTS idx_store_orders_seller_id ON store_leads_orders (seller_id, created_at DESC);",
            "CREATE INDEX IF NOT EXISTS idx_drive_files_user_id ON drive_files (user_id);",
            "CREATE INDEX IF NOT EXISTS idx_drive_files_is_listed ON drive_files (is_listed);",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS seller_id VARCHAR(120);",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS seller_email VARCHAR(255);",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS store_handle VARCHAR(60);",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS store_name VARCHAR(120);",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS item_title VARCHAR(255);",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS payment_provider VARCHAR(30);",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS receipt_sent BOOLEAN DEFAULT FALSE;",
            "CREATE INDEX IF NOT EXISTS idx_store_orders_buyer_email ON store_leads_orders (LOWER(buyer_email), created_at DESC);",
            # Feature: Video Banner (Plus+) & Custom Domain / Conversion Pixels (Pro)
            "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS banner_media_type VARCHAR(16) DEFAULT 'image';",
            "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS banner_video_url TEXT;",
            "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS banner_video_key TEXT;",
            "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS custom_domain VARCHAR(255);",
            "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS meta_pixel_id VARCHAR(64);",
            "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS ga4_measurement_id VARCHAR(64);",
            "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS tiktok_pixel_id VARCHAR(64);",
            "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS registered_mobile TEXT;",
            "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS delivery_conditions TEXT;",
            "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS store_country_code VARCHAR(8);",
            "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS header_bg_color TEXT DEFAULT '';",
            "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS page_bg_mode VARCHAR(20) DEFAULT 'default';",
            "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS page_bg_preset VARCHAR(32) DEFAULT 'default';",
            "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS page_bg_color TEXT DEFAULT '';",
            "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS page_bg_image_url TEXT DEFAULT '';",
            "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS page_bg_overlay INT DEFAULT 20;",
            "ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS hero_text_color TEXT DEFAULT '';",
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_creator_stores_custom_domain ON creator_stores (LOWER(custom_domain)) WHERE custom_domain IS NOT NULL AND custom_domain <> '';",
            # Feature: Anti-Piracy Download Guard (Micro+) & Commercial E-Sign License (Pro)
            "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS max_downloads_per_buyer INT DEFAULT 0;",
            "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS download_link_expiry_hours INT DEFAULT 168;",
            "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS require_esign_before_download BOOLEAN DEFAULT FALSE;",
            "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS esign_license_title TEXT;",
            "ALTER TABLE drive_files ADD COLUMN IF NOT EXISTS esign_license_body TEXT;",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS download_count INT DEFAULT 0;",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS download_expires_at TIMESTAMP;",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS esign_signed_at TIMESTAMP;",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS esign_signer_name TEXT;",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS esign_signer_ip TEXT;",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS ref_code VARCHAR(64);",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS quantity INT DEFAULT 1;",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS cart_items_json TEXT DEFAULT '[]';",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS is_physical BOOLEAN DEFAULT FALSE;",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS buyer_phone TEXT;",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS shipping_address_json TEXT;",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS delivery_lat DOUBLE PRECISION;",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS delivery_lng DOUBLE PRECISION;",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS google_maps_url TEXT;",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS buyer_delivery_note TEXT;",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS delivery_conditions_snapshot TEXT;",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS physical_emails_sent BOOLEAN DEFAULT FALSE;",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS shipping_fee NUMERIC(12, 2) DEFAULT 0.00;",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS shipping_profile_name TEXT;",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS delivery_country_code VARCHAR(8);",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS fulfillment_mode VARCHAR(24) DEFAULT 'shipping';",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS delivery_status VARCHAR(32) DEFAULT 'pending';",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS delivered_marked_at TIMESTAMP;",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS buyer_confirmed_at TIMESTAMP;",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS delivery_confirm_token VARCHAR(96);",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS delivery_issue_type VARCHAR(64);",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS delivery_issue_notes TEXT;",
            "ALTER TABLE store_leads_orders ADD COLUMN IF NOT EXISTS delivery_issue_media_json TEXT;",
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_store_orders_delivery_token ON store_leads_orders (delivery_confirm_token) WHERE delivery_confirm_token IS NOT NULL AND delivery_confirm_token <> '';",
            # Feature: Creator Affiliate & Referral Tracking (Pro)
            """
            CREATE TABLE IF NOT EXISTS storefront_affiliates (
                id SERIAL PRIMARY KEY,
                creator_id VARCHAR(120) NOT NULL,
                affiliate_name VARCHAR(120) NOT NULL,
                affiliate_email VARCHAR(255),
                ref_code VARCHAR(64) NOT NULL,
                commission_percent NUMERIC(5, 2) NOT NULL DEFAULT 10.00,
                clicks INT NOT NULL DEFAULT 0,
                conversions INT NOT NULL DEFAULT 0,
                total_commission_owed NUMERIC(12, 2) NOT NULL DEFAULT 0.00,
                active BOOLEAN NOT NULL DEFAULT TRUE,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE (creator_id, ref_code)
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS affiliate_conversions (
                id SERIAL PRIMARY KEY,
                affiliate_id INT NOT NULL,
                creator_id VARCHAR(120) NOT NULL,
                order_id VARCHAR(64),
                sale_amount NUMERIC(12, 2) NOT NULL DEFAULT 0.00,
                commission_amount NUMERIC(12, 2) NOT NULL DEFAULT 0.00,
                status VARCHAR(20) NOT NULL DEFAULT 'pending',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """,
            "CREATE INDEX IF NOT EXISTS idx_affiliates_creator ON storefront_affiliates (LOWER(creator_id));",
            "CREATE INDEX IF NOT EXISTS idx_aff_conv_affiliate ON affiliate_conversions (affiliate_id);",
        ]
        for stmt in statements:
            try:
                cursor.execute(stmt)
                conn.commit()
            except Exception as ex:
                conn.rollback()
                print(f"[STOREFRONT MIGRATION NOTICE]: {ex}", flush=True)
        cursor.close()
        print("[STOREFRONT DB]: Schema verified.", flush=True)
    except Exception as e:
        print(f"[STOREFRONT DB INIT NOTICE]: {e}", flush=True)
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass


_init_storefront_db()


# ==============================================================================
# SHARED SERVER-SIDE PLAN-GATE HELPER (STRICT ENFORCEMENT)
# ==============================================================================
PLAN_TIER_RANK = {
    "free": 0,
    "micro": 1,
    "lite": 2,
    "plus": 3,
    "pro": 4,
}


def get_user_tier_key(user_dict: Optional[dict]) -> str:
    if not user_dict:
        return "free"
    uid = str(user_dict.get("user_id") or user_dict.get("email") or "").strip()
    if uid:
        try:
            return get_user_entitlements_by_id(uid)["tier"]
        except Exception:
            pass
    return _normalize_tier_key(user_dict.get("tier"), float(user_dict.get("storage_quota_bytes") or 0), float(user_dict.get("plan_price") or 0))


def has_plan_tier(user_dict: Optional[dict], min_tier: str) -> bool:
    current = get_user_tier_key(user_dict)
    req = str(min_tier or "free").strip().lower()
    return PLAN_TIER_RANK.get(current, 0) >= PLAN_TIER_RANK.get(req, 99)


def require_plan_tier(user_dict: Optional[dict], min_tier: str, feature_name: str = "this feature") -> str:
    """Strictly enforces plan tier server-side using live entitlements; raises structured 403 PLAN_UPGRADE_REQUIRED."""
    req = str(min_tier or "free").strip().lower()
    current = get_user_tier_key(user_dict)
    if PLAN_TIER_RANK.get(current, 0) < PLAN_TIER_RANK.get(req, 99):
        feat_key = re.sub(r"[^a-z0-9]+", "_", str(feature_name or "feature").lower()).strip("_") or "feature"
        raise PlanUpgradeRequiredError(
            feature_key=feat_key,
            current_tier=current,
            required_tier=req,
            detail=f"This feature requires Zephyr {req.upper()} or higher ({feature_name}).",
        )
    return current


def get_storefront_feature_flags(user_dict: Optional[dict]) -> dict:
    if not user_dict:
        return dict(TIER_ENTITLEMENTS["free"]["features"])
    uid = str(user_dict.get("user_id") or user_dict.get("email") or "").strip()
    if uid:
        try:
            return dict(get_user_entitlements_by_id(uid)["features"])
        except Exception:
            pass
    tk = _TIER_MATRIX_ALIAS.get(get_user_tier_key(user_dict), "free")
    return dict(TIER_ENTITLEMENTS[tk]["features"])


def _normalize_custom_domain(raw_domain: Optional[str]) -> str:
    val = str(raw_domain or "").strip().lower()
    if not val:
        return ""
    val = re.sub(r"^https?://", "", val)
    val = val.split("/", 1)[0].split("?", 1)[0].split(":", 1)[0].strip(".")
    if not val:
        return ""
    if val in ("localhost", "127.0.0.1", "zephyr-drive.onrender.com") or val.endswith(".onrender.com"):
        raise HTTPException(status_code=400, detail="System domains cannot be claimed as a custom storefront domain.")
    if not re.match(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$", val):
        raise HTTPException(status_code=400, detail="Enter a valid domain hostname (e.g. store.yourdomain.com).")
    return val


_GA4_PLACEHOLDER_RE = re.compile(
    r"^(?:G-(?:TEST|XXXX|0000|1234|DEMO|SAMPLE|PLACEHOLDER|EXAMPLE|YOUR|ABCDE|FAKE|DUMMY)|UA-TEST)",
    re.IGNORECASE,
)


def _sanitize_ga4_id(ga4_id: str) -> str:
    """Returns a clean real GA4 Measurement ID, or '' for empty/malformed/placeholder/test IDs."""
    g = str(ga4_id or "").strip().upper()
    if not g:
        return ""
    if not re.match(r"^G-[A-Z0-9]{4,16}$", g):
        return ""
    if _GA4_PLACEHOLDER_RE.match(g):
        return ""
    suffix = g[2:]
    if len(set(suffix)) == 1:
        return ""
    return g


def _validate_pixel_ids(meta_id: str, ga4_id: str, tiktok_id: str) -> tuple:
    m = str(meta_id or "").strip()
    g_raw = str(ga4_id or "").strip().upper()
    t = str(tiktok_id or "").strip().upper()
    if m and not re.match(r"^\d{6,24}$", m):
        raise HTTPException(status_code=400, detail="Meta Pixel ID must be numeric (6–24 digits).")
    if g_raw:
        g = _sanitize_ga4_id(g_raw)
        if not g:
            raise HTTPException(
                status_code=400,
                detail="Enter a valid live GA4 Measurement ID (e.g. G-A1B2C3D4E5). Placeholder/test IDs like G-TEST1234AB are not allowed.",
            )
    else:
        g = ""
    if t and not re.match(r"^[A-Z0-9]{8,28}$", t):
        raise HTTPException(status_code=400, detail="TikTok Pixel ID must be 8–28 uppercase letters/numbers.")
    return m, g, t


def _record_affiliate_conversion_sync(cursor, order_row: dict, creator_uid: str):
    """Idempotently records an affiliate conversion and updates commission owed on paid order completion."""
    ref_code = str(order_row.get("ref_code") or "").strip().upper()
    order_id = str(order_row.get("id") or order_row.get("tx_ref") or "").strip()
    sale_amount = float(order_row.get("amount") or 0.0)
    if not ref_code or sale_amount <= 0:
        return
    try:
        cursor.execute(
            "SELECT id FROM affiliate_conversions WHERE order_id = %s LIMIT 1",
            (order_id,),
        )
        if cursor.fetchone():
            return
        cursor.execute(
            """
            SELECT id, commission_percent FROM storefront_affiliates
            WHERE LOWER(creator_id) = LOWER(%s) AND UPPER(ref_code) = %s AND active = TRUE
            LIMIT 1
            """,
            (creator_uid, ref_code),
        )
        aff = cursor.fetchone()
        if not aff:
            return
        pct = max(0.0, min(90.0, float(aff.get("commission_percent") or 0.0)))
        comm = round(sale_amount * (pct / 100.0), 2)
        cursor.execute(
            """
            INSERT INTO affiliate_conversions (affiliate_id, creator_id, order_id, sale_amount, commission_amount, status)
            VALUES (%s, %s, %s, %s, %s, 'pending')
            """,
            (aff["id"], creator_uid, order_id, round(sale_amount, 2), comm),
        )
        cursor.execute(
            """
            UPDATE storefront_affiliates
            SET conversions = conversions + 1,
                total_commission_owed = total_commission_owed + %s
            WHERE id = %s
            """,
            (comm, aff["id"]),
        )
    except Exception as aff_err:
        print(f"[AFFILIATE CONVERSION NOTICE]: {aff_err}", flush=True)


ALLOWED_PAGE_BG_MODES = {"default", "preset", "color", "image"}
ALLOWED_PAGE_BG_PRESETS = {"default", "obsidian", "midnight", "warm_sand", "slate_mesh"}
PAGE_BG_PRESET_TONES = {
    "default": "light",
    "obsidian": "dark",
    "midnight": "dark",
    "warm_sand": "light",
    "slate_mesh": "light",
}
_HEX_COLOR_RE = re.compile(r"^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})$")
MAX_PAGE_BG_IMAGE_MB = 15
MAX_PAGE_BG_IMAGE_BYTES = MAX_PAGE_BG_IMAGE_MB * 1024 * 1024


def _normalize_hex_color(raw: Optional[str], field_label: str = "Color") -> str:
    val = str(raw or "").strip()
    if not val:
        return ""
    if not _HEX_COLOR_RE.match(val):
        raise HTTPException(
            status_code=400,
            detail=f"Invalid {field_label}. Use hex format like #050507 or #fff.",
        )
    if len(val) == 4:
        val = f"#{val[1]*2}{val[2]*2}{val[3]*2}"
    return val.lower()


def _hex_luminance(hex_color: str) -> float:
    h = (hex_color or "").strip().lstrip("#")
    if len(h) == 3:
        h = "".join(c * 2 for c in h)
    if len(h) != 6:
        return 0.0
    try:
        r = int(h[0:2], 16) / 255.0
        g = int(h[2:4], 16) / 255.0
        b = int(h[4:6], 16) / 255.0
    except Exception:
        return 0.0
    def _lin(c):
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
    return 0.2126 * _lin(r) + 0.7152 * _lin(g) + 0.0722 * _lin(b)


def _tone_for_hex(hex_color: str) -> str:
    """Returns 'light' if background is light (needs dark ink), 'dark' if background is dark (needs white ink)."""
    return "light" if _hex_luminance(hex_color) >= 0.45 else "dark"


def _resolve_storefront_appearance(row: Optional[dict]) -> dict:
    r = row or {}
    hbg = str(r.get("header_bg_color") or "").strip()
    if hbg and not _HEX_COLOR_RE.match(hbg):
        hbg = ""
    if len(hbg) == 4:
        hbg = f"#{hbg[1]*2}{hbg[2]*2}{hbg[3]*2}".lower()
    else:
        hbg = hbg.lower()
    header_tone = _tone_for_hex(hbg) if hbg else "default"

    mode = str(r.get("page_bg_mode") or "default").strip().lower()
    if mode not in ALLOWED_PAGE_BG_MODES:
        mode = "default"
    preset = str(r.get("page_bg_preset") or "default").strip().lower()
    if preset not in ALLOWED_PAGE_BG_PRESETS:
        preset = "default"
    pbg_color = str(r.get("page_bg_color") or "").strip()
    if pbg_color and not _HEX_COLOR_RE.match(pbg_color):
        pbg_color = ""
    if len(pbg_color) == 4:
        pbg_color = f"#{pbg_color[1]*2}{pbg_color[2]*2}{pbg_color[3]*2}".lower()
    else:
        pbg_color = pbg_color.lower()
    pbg_img = _sanitize_external_url(r.get("page_bg_image_url"))
    try:
        overlay = max(0, min(80, int(round(float(r.get("page_bg_overlay") if r.get("page_bg_overlay") is not None else 20)))))
    except Exception:
        overlay = 20

    if mode == "preset":
        page_tone = PAGE_BG_PRESET_TONES.get(preset, "light")
    elif mode == "color" and pbg_color:
        page_tone = _tone_for_hex(pbg_color)
    elif mode == "image" and pbg_img:
        page_tone = "dark" if overlay >= 35 else "light"
    else:
        page_tone = "light"

    hero_txt = str(r.get("hero_text_color") or "").strip()
    if hero_txt and not _HEX_COLOR_RE.match(hero_txt):
        hero_txt = ""
    if len(hero_txt) == 4:
        hero_txt = f"#{hero_txt[1]*2}{hero_txt[2]*2}{hero_txt[3]*2}".lower()
    else:
        hero_txt = hero_txt.lower()
    # 'light' = light-colored ink (needs dark scrim/shadow), 'dark' = dark ink (for bright/light banners)
    hero_text_tone = _tone_for_hex(hero_txt) if hero_txt else "light"

    return {
        "header_bg_color": hbg,
        "header_tone": header_tone,
        "hero_text_color": hero_txt,
        "hero_text_tone": hero_text_tone,
        "page_bg_mode": mode,
        "page_bg_preset": preset,
        "page_bg_color": pbg_color,
        "page_bg_image_url": pbg_img,
        "page_bg_overlay": overlay,
        "page_tone": page_tone,
    }


def _validate_store_handle(raw_handle: str) -> str:
    handle = (raw_handle or "").strip().lstrip("@").lower()
    if not re.match(r"^[a-z0-9][a-z0-9_-]{2,39}$", handle):
        raise HTTPException(
            status_code=400,
            detail="Handle must be 3-40 characters using lowercase letters, numbers, hyphens, or underscores."
        )
    if handle in RESERVED_STORE_HANDLES:
        raise HTTPException(
            status_code=400,
            detail=f"The handle '@{handle}' is reserved. Please choose another."
        )
    return handle


def _sanitize_external_url(url: Optional[str]) -> str:
    val = (url or "").strip()
    if not val:
        return ""
    # Preserve permanent internal media proxy paths (never prepend https://)
    if (
        val.startswith("/api/media/public/")
        or val.startswith("/api/storefront/banner-video/")
        or val.startswith("/api/storefront/banner-video-file/")
        or val.startswith("/static/")
    ):
        return val
    # Normalize Google Images redirect links (extract & decode imgurl=...)
    if "imgurl=" in val:
        try:
            parsed_tmp = urllib.parse.urlparse(val)
            qs = urllib.parse.parse_qs(parsed_tmp.query)
            if qs.get("imgurl") and qs["imgurl"][0]:
                val = urllib.parse.unquote(qs["imgurl"][0]).strip()
        except Exception:
            pass
    # Normalize Google Drive share links -> direct lh3 image URL
    gdrive_match = re.search(r"drive\.google\.com/(?:file/d/|open\?id=|uc\?(?:[^#]*&)?id=)([a-zA-Z0-9_-]{10,})", val)
    if gdrive_match:
        return f"https://lh3.googleusercontent.com/d/{gdrive_match.group(1)}"
    if not (val.startswith("https://") or val.startswith("http://")):
        val = "https://" + val
    parsed = urllib.parse.urlparse(val)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return ""
    return val


def _format_file_size(size_bytes: int) -> str:
    try:
        b = max(0, int(size_bytes or 0))
    except Exception:
        b = 0
    if b < 1024:
        return f"{b} B"
    if b < 1024 ** 2:
        return f"{b / 1024:.1f} KB"
    if b < 1024 ** 3:
        return f"{b / (1024 ** 2):.2f} MB"
    return f"{b / (1024 ** 3):.2f} GB"


def _extract_file_ext(filename: str) -> str:
    if not filename or "." not in filename:
        return "FILE"
    ext = filename.rsplit(".", 1)[-1].strip().upper()
    return ext[:8] if ext else "FILE"


# ----------------- Strict 22-Currency Storefront Registry & Zero-Drift FX -----------------
PAYPAL_GLOBAL_CURRENCIES = (
    "USD", "EUR", "GBP", "CAD", "AUD", "SGD", "JPY", "CHF", "HKD", "NZD",
    "SEK", "NOK", "DKK", "PLN", "CZK", "HUF", "ILS", "MXN", "PHP", "THB", "TWD",
)
ALLOWED_STORE_CURRENCIES = ("INR",) + PAYPAL_GLOBAL_CURRENCIES
ZERO_DECIMAL_CURRENCIES = {"JPY", "HUF", "TWD"}

CURRENCY_META = {
    "INR": {"symbol": "₹", "label": "Indian Rupee", "decimals": 2, "fallback_per_usd": 84.50, "rail": "cashfree"},
    "USD": {"symbol": "$", "label": "US Dollar", "decimals": 2, "fallback_per_usd": 1.00, "rail": "paypal"},
    "EUR": {"symbol": "€", "label": "Euro", "decimals": 2, "fallback_per_usd": 0.92, "rail": "paypal"},
    "GBP": {"symbol": "£", "label": "British Pound", "decimals": 2, "fallback_per_usd": 0.79, "rail": "paypal"},
    "CAD": {"symbol": "C$", "label": "Canadian Dollar", "decimals": 2, "fallback_per_usd": 1.38, "rail": "paypal"},
    "AUD": {"symbol": "A$", "label": "Australian Dollar", "decimals": 2, "fallback_per_usd": 1.52, "rail": "paypal"},
    "SGD": {"symbol": "S$", "label": "Singapore Dollar", "decimals": 2, "fallback_per_usd": 1.34, "rail": "paypal"},
    "JPY": {"symbol": "¥", "label": "Japanese Yen", "decimals": 0, "fallback_per_usd": 154.00, "rail": "paypal"},
    "CHF": {"symbol": "CHF ", "label": "Swiss Franc", "decimals": 2, "fallback_per_usd": 0.88, "rail": "paypal"},
    "HKD": {"symbol": "HK$", "label": "Hong Kong Dollar", "decimals": 2, "fallback_per_usd": 7.78, "rail": "paypal"},
    "NZD": {"symbol": "NZ$", "label": "New Zealand Dollar", "decimals": 2, "fallback_per_usd": 1.66, "rail": "paypal"},
    "SEK": {"symbol": "SEK ", "label": "Swedish Krona", "decimals": 2, "fallback_per_usd": 10.60, "rail": "paypal"},
    "NOK": {"symbol": "NOK ", "label": "Norwegian Krone", "decimals": 2, "fallback_per_usd": 10.90, "rail": "paypal"},
    "DKK": {"symbol": "DKK ", "label": "Danish Krone", "decimals": 2, "fallback_per_usd": 6.86, "rail": "paypal"},
    "PLN": {"symbol": "PLN ", "label": "Polish Zloty", "decimals": 2, "fallback_per_usd": 4.00, "rail": "paypal"},
    "CZK": {"symbol": "CZK ", "label": "Czech Koruna", "decimals": 2, "fallback_per_usd": 23.30, "rail": "paypal"},
    "HUF": {"symbol": "HUF ", "label": "Hungarian Forint", "decimals": 0, "fallback_per_usd": 370.00, "rail": "paypal"},
    "ILS": {"symbol": "₪", "label": "Israeli New Shekel", "decimals": 2, "fallback_per_usd": 3.70, "rail": "paypal"},
    "MXN": {"symbol": "MX$", "label": "Mexican Peso", "decimals": 2, "fallback_per_usd": 19.90, "rail": "paypal"},
    "PHP": {"symbol": "₱", "label": "Philippine Peso", "decimals": 2, "fallback_per_usd": 57.50, "rail": "paypal"},
    "THB": {"symbol": "฿", "label": "Thai Baht", "decimals": 2, "fallback_per_usd": 34.50, "rail": "paypal"},
    "TWD": {"symbol": "NT$", "label": "New Taiwan Dollar", "decimals": 0, "fallback_per_usd": 32.20, "rail": "paypal"},
}


def _round_currency_amount(amount: float, currency: str) -> float:
    code = str(currency or "USD").strip().upper()
    val = max(0.0, float(amount or 0.0))
    if code in ZERO_DECIMAL_CURRENCIES:
        return float(int(round(val)))
    return round(val, 2)


def _format_paypal_value(amount: float, currency: str) -> str:
    code = str(currency or "USD").strip().upper()
    val = _round_currency_amount(amount, code)
    if code in ZERO_DECIMAL_CURRENCIES:
        return str(int(round(val)))
    return f"{val:.2f}"


def _format_money_label(amount: float, currency: str, include_code: bool = True) -> str:
    code = str(currency or "USD").strip().upper()
    meta = CURRENCY_META.get(code) or {"symbol": f"{code} ", "decimals": 2}
    sym = meta["symbol"]
    val = _round_currency_amount(amount, code)
    if code in ZERO_DECIMAL_CURRENCIES:
        num = f"{int(round(val)):,}"
    elif code == "INR" and abs(val - round(val)) < 1e-6:
        num = f"{int(round(val)):,}"
    else:
        num = f"{val:.2f}"
    return f"{sym}{num} {code}" if include_code else f"{sym}{num}"


def get_currency_rates_per_usd() -> dict:
    """Thread-safe cached FX map (units per 1 USD) covering all 22 allowed currencies."""
    cached = _ttl_cache_get("store_fx_22_rates")
    if cached is not None:
        return cached

    rates = {code: float(meta["fallback_per_usd"]) for code, meta in CURRENCY_META.items()}
    # Seed from existing global FX cache first
    try:
        fx = fetch_live_global_fx() or {}
        fx_rates = fx.get("rates") or {}
        for code in ALLOWED_STORE_CURRENCIES:
            entry = fx_rates.get(code)
            if isinstance(entry, dict) and entry.get("market_rate") and float(entry["market_rate"]) > 0:
                rates[code] = float(entry["market_rate"])
    except Exception:
        pass

    # Refresh full 22-currency live map when stale (short timeout, safe fallback)
    try:
        req = urllib.request.Request(
            "https://open.er-api.com/v6/latest/USD",
            headers={"User-Agent": "Zephyr-Store-FX/1.0"},
        )
        with urllib.request.urlopen(req, timeout=4) as resp:
            ext = json.loads(resp.read().decode("utf-8"))
            ext_rates = ext.get("rates") or {}
            for code in ALLOWED_STORE_CURRENCIES:
                if code == "USD":
                    rates["USD"] = 1.0
                elif ext_rates.get(code) and float(ext_rates[code]) > 0:
                    rates[code] = float(ext_rates[code])
    except Exception:
        pass

    rates["USD"] = 1.0
    _ttl_cache_set("store_fx_22_rates", rates, ttl_seconds=1800.0)
    return rates


def _convert_between_currencies(amount: float, from_curr: str, to_curr: str, rates: Optional[dict] = None) -> float:
    """Zero-drift conversion: identical currencies return exact rounded native amount untouched."""
    fc = str(from_curr or "USD").strip().upper()
    tc = str(to_curr or "USD").strip().upper()
    val = max(0.0, float(amount or 0.0))
    if val <= 0.0:
        return 0.0
    if fc == tc:
        return _round_currency_amount(val, tc)
    r = rates if isinstance(rates, dict) else get_currency_rates_per_usd()
    from_rate = float(r.get(fc) or (CURRENCY_META.get(fc) or {}).get("fallback_per_usd") or 1.0)
    to_rate = float(r.get(tc) or (CURRENCY_META.get(tc) or {}).get("fallback_per_usd") or 1.0)
    usd_val = val / from_rate
    return _round_currency_amount(usd_val * to_rate, tc)


def _extract_product_pricing(row: dict) -> tuple:
    """Returns (price_currency, base_price, stored_price_usd, is_free) with legacy fallback."""
    raw_curr = str(row.get("price_currency") or "USD").strip().upper()
    curr = raw_curr if raw_curr in ALLOWED_STORE_CURRENCIES else "USD"
    stored_usd = float(row.get("price_usd") or 0.0)
    raw_base = row.get("base_price")
    if raw_base is not None:
        base_price = _round_currency_amount(float(raw_base), curr)
    else:
        curr = "USD"
        base_price = round(max(0.0, stored_usd), 2)
    is_free = bool(row.get("is_free_lead_magnet")) or base_price <= 0.0
    if is_free:
        return curr, 0.0, 0.0, True
    return curr, base_price, round(max(0.0, stored_usd), 2), False


def _compute_discounted_amount(base_amount: float, coupon: Optional[dict], currency: str) -> float:
    code = str(currency or "USD").strip().upper()
    base = _round_currency_amount(base_amount, code)
    if not coupon or base <= 0.0:
        return base
    pct = min(100.0, max(0.0, float(coupon.get("discount_percent") or 0.0)))
    return _round_currency_amount(max(0.0, base * (1.0 - pct / 100.0)), code)


def _get_live_inr_rate() -> float:
    try:
        rates = get_currency_rates_per_usd()
        if rates.get("INR") and float(rates["INR"]) > 10:
            return float(rates["INR"])
    except Exception:
        pass
    return 84.50


def _detect_buyer_is_india(request: Request) -> bool:
    country = (
        request.headers.get("cf-ipcountry")
        or request.headers.get("x-vercel-ip-country")
        or request.headers.get("x-country-code")
        or ""
    ).strip().upper()
    if country == "IN":
        return True
    if country and country != "XX":
        return False
    accept_lang = (request.headers.get("accept-language") or "").lower()
    if "en-in" in accept_lang or "hi-in" in accept_lang or "-in" in accept_lang:
        return True
    return False


def _get_session_email(request: Request) -> str:
    email = (
        request.cookies.get("user_email")
        or request.cookies.get("email")
        or request.cookies.get("zephyr_email")
        or request.cookies.get("auth_email")
        or ""
    ).strip()
    if email:
        try:
            email = urllib.parse.unquote(email).strip().strip('"').strip("'").strip()
        except Exception:
            pass
    if not email and hasattr(request, "session"):
        try:
            email = str(request.session.get("user_email") or "").strip()
            if email:
                email = urllib.parse.unquote(email).strip().strip('"').strip("'").strip()
        except Exception:
            email = ""
    return email


def _user_ident_keys(user_dict: Optional[dict], fallback_ident: str = "") -> List[str]:
    """Returns deduplicated lowercase [user_id, email] identifiers to match legacy rows saved under either key."""
    keys: List[str] = []
    if isinstance(user_dict, dict):
        extra = user_dict.get("_auth_ident_keys")
        if isinstance(extra, (list, tuple, set)):
            for k in extra:
                v = str(k or "").strip().lower()
                if v and v not in keys:
                    keys.append(v)
        for k in (user_dict.get("user_id"), user_dict.get("email"), user_dict.get("creator_email")):
            v = str(k or "").strip().lower()
            if v and v not in keys:
                keys.append(v)
    fb = str(fallback_ident or "").strip().lower()
    if fb and fb not in keys:
        keys.append(fb)
    return keys or [""]


def _resolve_user_ident_keys(cursor, raw_ident: str) -> List[str]:
    """Expands either a Supabase UUID or email into both lowercase keys (5-min bounded LRU cache)."""
    clean = str(raw_ident or "").strip()
    if not clean:
        return [""]
    ckey = f"alias:{clean.lower()}"
    cached = user_alias_cache.get(ckey)
    if cached is not None:
        return list(cached)
    try:
        cursor.execute(
            "SELECT user_id, email FROM users WHERE user_id::text = %s::text OR LOWER(COALESCE(email, '')) = LOWER(%s) LIMIT 1",
            (clean, clean),
        )
        row = cursor.fetchone()
        if row:
            keys = _user_ident_keys(dict(row), clean)
            user_alias_cache.set(ckey, list(keys), ttl_seconds=300.0)
            return keys
    except Exception:
        pass
    fallback = [clean.lower()]
    user_alias_cache.set(ckey, list(fallback), ttl_seconds=60.0)
    return fallback


AUTH_COOKIE_NAMES = (
    "zephyr_auth",
    "zephyr_session",
    "session",
    "user_email",
    "zephyr_user_email",
    "email",
    "zephyr_email",
    "auth_email",
    "auth_token",
    "sb-access-token",
    "access_token",
    "zephyr_token",
    "sb_access_token",
    "plan",
)


def _get_session_secret() -> str:
    return (os.getenv("SESSION_SECRET", "") or "zephyr-secure-session-fallback-secret-key-2026").strip()


def _is_https_request(request: Optional[Request]) -> bool:
    if request is None:
        return False
    xfp = str(request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
    if xfp:
        return xfp == "https"
    return str(getattr(request.url, "scheme", "") or "").lower() == "https"


def _token_revocation_key(token: str) -> str:
    return f"revoked_tok:{hashlib.sha256(str(token or '').encode('utf-8')).hexdigest()[:32]}"


def _revoke_auth_token(token: str) -> None:
    clean = str(token or "").strip()
    if not clean or len(clean) < 10:
        return
    try:
        invalidate_auth_token(clean)
    except Exception:
        pass
    try:
        auth_token_cache.set(_token_revocation_key(clean), True, ttl_seconds=86400.0 * 30)
    except Exception:
        pass


def _is_auth_token_revoked(token: str) -> bool:
    clean = str(token or "").strip()
    if not clean:
        return False
    try:
        return bool(auth_token_cache.get(_token_revocation_key(clean)))
    except Exception:
        return False


def _mint_signed_session_token(user_id: str, email: str, remember_me: bool = False) -> str:
    now_ts = int(time.time())
    ttl = (30 * 86400) if remember_me else (4 * 3600)
    payload = {
        "uid": str(user_id or "").strip().lower(),
        "email": str(email or "").strip().lower(),
        "rm": bool(remember_me),
        "iat": now_ts,
        "exp": now_ts + ttl,
        "jti": secrets.token_hex(12),
    }
    raw_b64 = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).decode("ascii").rstrip("=")
    sig = hmac.new(_get_session_secret().encode("utf-8"), raw_b64.encode("ascii"), hashlib.sha256).digest()
    sig_b64 = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
    return f"{raw_b64}.{sig_b64}"


def _verify_signed_session_token(token: str) -> Optional[dict]:
    clean = str(token or "").strip()
    if not clean or "." not in clean or _is_auth_token_revoked(clean):
        return None
    try:
        raw_b64, sig_b64 = clean.split(".", 1)
        expected_sig = hmac.new(_get_session_secret().encode("utf-8"), raw_b64.encode("ascii"), hashlib.sha256).digest()
        expected_b64 = base64.urlsafe_b64encode(expected_sig).decode("ascii").rstrip("=")
        if not hmac.compare_digest(expected_b64, sig_b64):
            return None
        pad = "=" * ((4 - len(raw_b64) % 4) % 4)
        claims = json.loads(base64.urlsafe_b64decode(raw_b64 + pad).decode("utf-8", errors="ignore") or "{}")
        exp = float(claims.get("exp") or 0)
        if not exp or exp < time.time():
            return None
        uid = str(claims.get("uid") or "").strip().lower()
        em = str(claims.get("email") or "").strip().lower()
        if not uid and not em:
            return None
        return {"ok": True, "id": uid or em, "email": em, "remember_me": bool(claims.get("rm", False)), "exp": exp}
    except Exception:
        return None


def _clear_all_auth_cookies(
    response: Response,
    request: Optional[Request] = None,
    *,
    skip_names: tuple = (),
) -> None:
    if request is not None and "session" in getattr(request, "scope", {}):
        try:
            request.session.clear()
        except Exception:
            pass
    is_https = _is_https_request(request)
    skip_set = {str(x).lower() for x in (skip_names or ())}
    names = set(AUTH_COOKIE_NAMES)
    if request is not None:
        for k in request.cookies.keys():
            kl = str(k or "").lower()
            if kl.startswith("sb-") or kl.startswith("zephyr_") or kl in names:
                names.add(k)
    for cname in sorted(names):
        if cname.lower() in skip_set:
            continue
        try:
            response.delete_cookie(key=cname, path="/", samesite="lax", httponly=True, secure=is_https)
        except Exception:
            try:
                response.delete_cookie(key=cname, path="/")
            except Exception:
                pass


def _extract_bearer_token(request: Request) -> str:
    auth_header = str(request.headers.get("authorization") or "").strip()
    if auth_header.lower().startswith("bearer "):
        tok = auth_header[7:].strip()
        if tok and tok.lower() not in ("null", "undefined"):
            return tok
    for ck in ("auth_token", "sb-access-token", "access_token", "zephyr_token", "sb_access_token"):
        cookie_tok = str(request.cookies.get(ck) or "").strip()
        if cookie_tok and cookie_tok.lower() not in ("null", "undefined"):
            return urllib.parse.unquote(cookie_tok).strip()
    return ""


def _verify_supabase_jwt_locally(token: str) -> Optional[dict]:
    """0ms local HS256 JWT verification when SUPABASE_JWT_SECRET is configured."""
    secret = os.getenv("SUPABASE_JWT_SECRET", "").strip()
    if not secret:
        return None
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        def _b64dec(s: str) -> bytes:
            pad = "=" * ((4 - len(s) % 4) % 4)
            return base64.urlsafe_b64decode(s + pad)
        hdr = json.loads(_b64dec(parts[0]).decode("utf-8", errors="ignore") or "{}")
        if str(hdr.get("alg") or "").upper() != "HS256":
            return None
        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
        expected_sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
        actual_sig = _b64dec(parts[2])
        if not hmac.compare_digest(expected_sig, actual_sig):
            return None
        claims = json.loads(_b64dec(parts[1]).decode("utf-8", errors="ignore") or "{}")
        exp = float(claims.get("exp") or 0)
        if exp and exp < time.time():
            return None
        sb_uid = str(claims.get("sub") or "").strip().lower()
        sb_email = str(claims.get("email") or "").strip().lower()
        if sb_uid or sb_email:
            return {"ok": True, "id": sb_uid, "email": sb_email}
    except Exception:
        return None
    return None

def _verify_supabase_access_token(token: str) -> Optional[dict]:
    """
    Verifies a Supabase access token via local HS256 JWT check (0ms) or bounded /auth/v1/user cache (120s TTL).
    Returns {"id": "<uuid>", "email": "<lowercase_email>"} on success, else None.
    """
    clean_tok = (token or "").strip()
    if not clean_tok or len(clean_tok) < 20 or _is_auth_token_revoked(clean_tok):
        return None
    cache_key = f"sb_user_tok:{hashlib.sha256(clean_tok.encode('utf-8')).hexdigest()[:24]}"
    cached = auth_token_cache.get(cache_key)
    if cached is not None:
        return cached if cached.get("ok") else None

    local_info = _verify_supabase_jwt_locally(clean_tok)
    if local_info:
        auth_token_cache.set(cache_key, local_info, ttl_seconds=120.0)
        return local_info

    sb_url = (SUPABASE_URL or os.getenv("SUPABASE_URL", "")).strip().rstrip("/")
    sb_key = (SUPABASE_ANON_KEY or os.getenv("SUPABASE_ANON_KEY", "")).strip()
    if not sb_url or not sb_key:
        return None

    try:
        req = urllib.request.Request(
            f"{sb_url}/auth/v1/user",
            headers={
                "Authorization": f"Bearer {clean_tok}",
                "apikey": sb_key,
                "Accept": "application/json",
            },
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=3) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore") or "{}")
            sb_uid = str(data.get("id") or "").strip().lower()
            sb_email = str(data.get("email") or "").strip().lower()
            if sb_uid or sb_email:
                info = {"ok": True, "id": sb_uid, "email": sb_email}
                auth_token_cache.set(cache_key, info, ttl_seconds=120.0)
                return info
    except Exception as _sb_err:
        auth_token_cache.set(cache_key, {"ok": False}, ttl_seconds=20.0)
        print(f"[SUPABASE TOKEN WARN] /auth/v1/user verification failed: {type(_sb_err).__name__}", flush=True)
    return None

def _resolve_server_session_identity(request: Request) -> Optional[dict]:
    """
    Single Source of Truth for verifying the active server-side session across ALL
    HTML pages and API endpoints. Strictly verifies cryptographic credentials ONLY:
      1. Authorization: Bearer <jwt> (or auth_token cookie) verified via Supabase JWT / API
      2. Server-signed HttpOnly zephyr_auth cookie (HMAC-SHA256 + internal exp check)
      3. Server-signed Starlette request.session['user_email']
    NEVER trusts unsigned user_email cookies, ?user_id=, X-User-Id, or body user_id.
    """
    bearer_tok = _extract_bearer_token(request)
    if bearer_tok:
        sb_user = _verify_supabase_access_token(bearer_tok)
        if not sb_user:
            return None
        uid = str(sb_user.get("id") or sb_user.get("email") or "").strip().lower()
        em = str(sb_user.get("email") or "").strip().lower()
        return {"user_id": uid, "email": em, "source": "jwt", "remember_me": True} if (uid or em) else None

    z_cookie = str(request.cookies.get("zephyr_auth") or "").strip()
    if z_cookie:
        z_user = _verify_signed_session_token(z_cookie)
        if not z_user:
            return None
        uid = str(z_user.get("id") or z_user.get("email") or "").strip().lower()
        em = str(z_user.get("email") or "").strip().lower()
        return {"user_id": uid, "email": em, "source": "zephyr_auth", "remember_me": bool(z_user.get("remember_me", False))} if (uid or em) else None

    if "session" in getattr(request, "scope", {}):
        try:
            sess_em = str(request.session.get("user_email") or "").strip().lower()
            sess_uid = str(request.session.get("user_id") or sess_em).strip().lower()
            if sess_em or sess_uid:
                return {"user_id": sess_uid or sess_em, "email": sess_em, "source": "session", "remember_me": False}
        except Exception:
            pass
    return None


@app.post("/api/auth/session")
async def create_auth_session(request: Request, response: Response):
    """
    Exchanges a verified Supabase JWT for an HttpOnly HMAC-signed server session cookie (`zephyr_auth`).
    - remember_me = False (default): session-only cookie (NO max_age / expires) + 4h internal exp.
    - remember_me = True: persistent 30-day HttpOnly cookie + 30d internal exp.
    Rotates session cleanly: clears ALL prior auth cookies and revokes any old token first.
    """
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}

    remember_me = bool(payload.get("remember_me", False))
    raw_tok = str(payload.get("access_token") or "").strip()
    if not raw_tok:
        raw_tok = _extract_bearer_token(request)
    sb_user = _verify_supabase_access_token(raw_tok) if raw_tok else None
    if not sb_user:
        raise HTTPException(status_code=401, detail="Invalid or expired authentication token.")

    # Revoke any previously active cookie token and clear all stale cookies before issuing new session
    old_z = str(request.cookies.get("zephyr_auth") or "").strip()
    if old_z:
        _revoke_auth_token(old_z)
    _clear_all_auth_cookies(response, request, skip_names=("zephyr_auth",))

    uid = str(sb_user.get("id") or sb_user.get("email") or "").strip().lower()
    email = str(sb_user.get("email") or "").strip().lower()

    # Best-effort upsert/sync of user record so /dashboard & /boot always find the user row
    def _ensure_user_row():
        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute(
                """
                SELECT user_id, email FROM users
                WHERE LOWER(user_id::text) = LOWER(%s) OR (LOWER(COALESCE(email, '')) = LOWER(%s) AND %s <> '')
                LIMIT 1
                """,
                (uid, email, email),
            )
            r = cur.fetchone()
            if not r and uid:
                cur.execute(
                    """
                    INSERT INTO users (user_id, email, tier, storage_used_bytes, storage_quota_bytes)
                    VALUES (%s, %s, 'free', 0, 5368709120)
                    ON CONFLICT (user_id) DO NOTHING
                    """,
                    (uid, email or None),
                )
                conn.commit()
        except Exception:
            try:
                conn.rollback()
            except Exception:
                pass
        finally:
            conn.close()

    await asyncio.to_thread(_ensure_user_row)
    invalidate_user_dashboard([uid, email])

    signed_tok = _mint_signed_session_token(uid, email, remember_me=remember_me)
    is_https = _is_https_request(request)
    cookie_kwargs: Dict[str, Any] = {
        "key": "zephyr_auth",
        "value": signed_tok,
        "httponly": True,
        "samesite": "lax",
        "secure": is_https,
        "path": "/",
    }
    if remember_me:
        cookie_kwargs["max_age"] = 30 * 86400
    response.set_cookie(**cookie_kwargs)

    return {
        "ok": True,
        "user_id": uid,
        "email": email,
        "remember_me": remember_me,
    }


def _perform_full_server_logout(request: Request, response: Response) -> None:
    tok = _extract_bearer_token(request)
    if tok:
        _revoke_auth_token(tok)
    z_cookie = str(request.cookies.get("zephyr_auth") or "").strip()
    if z_cookie:
        _revoke_auth_token(z_cookie)
    em = _get_session_email(request)
    sess = _resolve_server_session_identity(request)
    idents = [x for x in (em, sess.get("email") if sess else "", sess.get("user_id") if sess else "") if x]
    if idents:
        invalidate_user_dashboard(idents)
    _clear_all_auth_cookies(response, request)


@app.post("/api/auth/logout")
@app.post("/api/auth/logout-cache")
def logout_api(request: Request, response: Response):
    _perform_full_server_logout(request, response)
    return {"ok": True, "logged_out": True}


@app.get("/logout")
def logout_redirect(request: Request):
    resp = RedirectResponse(url="/?logged_out=1", status_code=302)
    _perform_full_server_logout(request, resp)
    return resp


def _verify_founder_session_strict(request: Request) -> Optional[str]:
    """
    Strictly verifies whether the currently logged-in user is the founder admin
    (priyamrana069@gmail.com) using ONLY verified server-side credentials:
      1. Verified Supabase Bearer/cookie JWT
      2. Verified HMAC-signed HttpOnly zephyr_auth cookie
      3. Server-signed Starlette request.session['user_email']
    NEVER trusts query params (?user_id=, ?email=), request body fields, unsigned
    user_email cookies, or custom headers such as X-Admin-Secret.
    """
    sess = _resolve_server_session_identity(request)
    if not sess:
        return None
    em = str(sess.get("email") or "").strip().lower()
    return FOUNDER_ADMIN_EMAIL if em == FOUNDER_ADMIN_EMAIL else None


def _resolve_authenticated_store_user(request: Request, explicit_user_id: Optional[str] = None) -> dict:
    """
    Single Strict Multi-Tenant Auth Resolver (`get_current_user`).
    Derives the user strictly from the verified server-side session (JWT / signed zephyr_auth / signed session).
    - Raises HTTP 401 when no verified session exists (even if ?user_id= is provided).
    - Raises HTTP 403 if explicit_user_id does not belong to the verified session user's own account/aliases.
    """
    sess = _resolve_server_session_identity(request)
    if not sess:
        raise HTTPException(
            status_code=401,
            detail="Authentication required: missing or expired session.",
        )

    auth_idents: List[str] = []
    def _add_ident(val: Any):
        v = str(val or "").strip().lower()
        if v and v not in auth_idents:
            auth_idents.append(v)

    _add_ident(sess.get("user_id"))
    _add_ident(sess.get("email"))
    sess_email = str(sess.get("email") or "").strip().lower()
    sess_uid = str(sess.get("user_id") or sess_email).strip().lower()

    req_ident = str(explicit_user_id or "").strip()
    conn = get_db()
    cursor = conn.cursor()
    session_user_row = None
    target_row = None
    try:
        # 1. Resolve authoritative account row for the authenticated session
        cursor.execute(
            """
            SELECT * FROM users
            WHERE LOWER(user_id::text) = ANY(%s)
               OR LOWER(COALESCE(email, '')) = ANY(%s)
            LIMIT 1
            """,
            (auth_idents, auth_idents),
        )
        r_sess = cursor.fetchone()
        if r_sess:
            session_user_row = dict(r_sess)
            _add_ident(session_user_row.get("user_id"))
            _add_ident(session_user_row.get("email"))

        # Expand sibling user_id aliases sharing the verified email of this session user
        _own_email = str((session_user_row or {}).get("email") or sess_email or "").strip().lower()
        if _own_email and "@" in _own_email:
            try:
                cursor.execute(
                    "SELECT user_id, email FROM users WHERE LOWER(COALESCE(email, '')) = %s",
                    (_own_email,),
                )
                for _sib in (cursor.fetchall() or []):
                    _add_ident(_sib.get("user_id"))
                    _add_ident(_sib.get("email"))
            except Exception:
                pass

        # 2. If caller passed explicit user_id, enforce strict ownership check (403 on mismatch!)
        if req_ident:
            req_lower = req_ident.lower()
            if req_lower not in auth_idents:
                cursor.execute(
                    """
                    SELECT * FROM users
                    WHERE LOWER(user_id::text) = LOWER(%s)
                       OR LOWER(COALESCE(email, '')) = LOWER(%s)
                    LIMIT 1
                    """,
                    (req_ident, req_ident),
                )
                r_target = cursor.fetchone()
                if r_target:
                    target_row = dict(r_target)
                target_idents = {
                    str(target_row.get("user_id") or "").strip().lower(),
                    str(target_row.get("email") or "").strip().lower(),
                } - {""} if target_row else set()
                if not (target_idents & set(auth_idents)):
                    raise HTTPException(
                        status_code=403,
                        detail=f"Forbidden (auth mismatch via {sess.get('source')}): active session does not match requested user_id.",
                    )

        chosen = target_row or session_user_row

        # 3. Auto-provision Free-tier row for brand-new verified users
        if not chosen and sess_uid:
            try:
                cursor.execute(
                    """
                    INSERT INTO users (user_id, email, tier, storage_used_bytes, storage_quota_bytes)
                    VALUES (%s, %s, 'free', 0, 5368709120)
                    ON CONFLICT (user_id) DO NOTHING
                    """,
                    (sess_uid, sess_email or None),
                )
                conn.commit()
                cursor.execute(
                    "SELECT * FROM users WHERE LOWER(user_id::text) = LOWER(%s) LIMIT 1",
                    (sess_uid,),
                )
                created = cursor.fetchone()
                if created:
                    chosen = dict(created)
            except Exception:
                conn.rollback()
    finally:
        conn.close()

    if not chosen:
        chosen = {
            "user_id": sess_uid,
            "email": sess_email,
            "tier": "free",
            "storage_used_bytes": 0,
            "storage_quota_bytes": 5368709120,
        }

    chosen["_auth_ident_keys"] = auth_idents
    return chosen


def get_current_user(request: Request) -> dict:
    """Shared FastAPI dependency deriving the authenticated user strictly from server session."""
    return _resolve_authenticated_store_user(request, None)


def _extract_creator_payout_summary(user_dict: dict) -> dict:
    is_paid_tier = _is_user_on_paid_plan(user_dict)
    r = get_seller_active_payout_rails(user_dict)
    instant_connected = bool(r["cashfree_active"] or r["paypal_active"])
    return {
        "is_paid_tier": is_paid_tier,
        "payout_connected": instant_connected,
        "payout_method": r["primary_method"] if r["primary_method"] in ("paypal", "cashfree") else "",
        "payout_label": r["primary_label"],
        "has_paypal": r["paypal_active"],
        "has_cashfree": r["cashfree_active"],
        "paypal_active": r["paypal_active"],
        "cashfree_active": r["cashfree_active"],
        "supports_inr": r["supports_inr"],
        "supports_usd": r["supports_usd"],
        "labels": r["labels"],
        "active_names": r["active_names"],
    }


def _format_payment_method_label(provider: str) -> str:
    p = str(provider or "").strip().lower()
    if p == "cashfree":
        return "Cashfree (UPI / Card)"
    if p == "paypal":
        return "PayPal (Global)"
    if p == "free":
        return "Free Digital Access"
    if p in ("upi", "qr"):
        return "Direct UPI"
    return (p.upper() or "Direct Checkout")


def _esc_html(val: Any) -> str:
    return (
        str(val if val is not None else "")
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )




def _parse_extra_details(raw, max_items: int = 25) -> list:
    items = []
    if isinstance(raw, list):
        src = raw
    elif raw:
        try:
            parsed = json.loads(str(raw))
            src = parsed if isinstance(parsed, list) else []
        except Exception:
            src = []
    else:
        src = []
    for entry in src:
        if not isinstance(entry, dict):
            continue
        lbl = str(entry.get("label") or entry.get("key") or "").strip()[:80]
        val = str(entry.get("value") or "").strip()[:500]
        if lbl and val:
            items.append({"label": lbl, "value": val})
        if len(items) >= max_items:
            break
    return items



_ALLOWED_GOOGLE_MAPS_HOSTS = frozenset({
    "maps.app.goo.gl",
    "goo.gl",
    "google.com",
    "www.google.com",
    "maps.google.com",
})


def _is_allowed_maps_host(hostname: str) -> bool:
    h = str(hostname or "").strip().lower().rstrip(".")
    return h in _ALLOWED_GOOGLE_MAPS_HOSTS


def _valid_lat_lng(lat_val, lng_val):
    try:
        lat = float(lat_val)
        lng = float(lng_val)
    except Exception:
        return None
    if not (-90.0 <= lat <= 90.0 and -180.0 <= lng <= 180.0):
        return None
    return (round(lat, 6), round(lng, 6))


def _extract_coords_from_maps_text(text: str):
    raw = str(text or "").strip()
    if not raw:
        return None
    # 1. Raw pasted coordinates e.g. "21.1959, 72.8302" or "21.1959 72.8302"
    m_raw = re.fullmatch(r"\s*(-?\d{1,3}(?:\.\d+)?)\s*[,\s]\s*(-?\d{1,3}(?:\.\d+)?)\s*", raw)
    if m_raw:
        return _valid_lat_lng(m_raw.group(1), m_raw.group(2))

    # 2. Exact pin protobuf coords !3dLAT!4dLNG (highest precision on Google Maps place URLs)
    m_bang = re.search(r"!3d(-?\d{1,3}(?:\.\d+)?)!4d(-?\d{1,3}(?:\.\d+)?)", raw)
    if m_bang:
        res = _valid_lat_lng(m_bang.group(1), m_bang.group(2))
        if res:
            return res

    # 3. Viewport/pin @LAT,LNG
    m_at = re.search(r"@(-?\d{1,3}(?:\.\d+)?),(-?\d{1,3}(?:\.\d+)?)", raw)
    if m_at:
        res = _valid_lat_lng(m_at.group(1), m_at.group(2))
        if res:
            return res

    # 4. Query parameters q=, query=, ll=, center=, daddr=, destination=
    try:
        parsed = urllib.parse.urlparse(raw)
        qs = urllib.parse.parse_qs(parsed.query)
        for key in ("q", "query", "ll", "center", "daddr", "destination"):
            for val in qs.get(key, []):
                m_q = re.search(r"(-?\d{1,3}(?:\.\d+)?)\s*,\s*(-?\d{1,3}(?:\.\d+)?)", str(val))
                if m_q:
                    res = _valid_lat_lng(m_q.group(1), m_q.group(2))
                    if res:
                        return res
    except Exception:
        pass

    return None


def _resolve_maps_url_ssrf_safe(raw_url: str, max_hops: int = 5, timeout_s: float = 5.0) -> str:
    """Follows redirects manually up to max_hops, strictly enforcing Google Maps host allowlist at EVERY hop."""
    import http.client
    cur_url = str(raw_url or "").strip()
    for _ in range(max_hops + 1):
        parsed = urllib.parse.urlparse(cur_url)
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower().rstrip(".")
        if scheme not in ("https", "http"):
            raise HTTPException(status_code=400, detail="Only http/https Google Maps links are allowed.")
        if not _is_allowed_maps_host(host):
            raise HTTPException(status_code=400, detail="Only official Google Maps links (maps.app.goo.gl, goo.gl, google.com/maps) are allowed.")
        # Stop immediately if coordinates are already visible in the URL
        if _extract_coords_from_maps_text(cur_url):
            return cur_url

        port = parsed.port or (443 if scheme == "https" else 80)
        if port not in (80, 443):
            raise HTTPException(status_code=400, detail="Unsupported port in Maps link.")
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        conn_cls = http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection
        conn = conn_cls(host, port=port, timeout=timeout_s)
        try:
            conn.request("GET", path, headers={"User-Agent": "Mozilla/5.0 ZephyrMapsResolver/1.0", "Accept": "text/html"})
            resp = conn.getresponse()
            loc = resp.getheader("Location")
            if resp.status in (301, 302, 303, 307, 308) and loc:
                cur_url = urllib.parse.urljoin(cur_url, loc.strip())
                continue
            # Also scan tiny HTML snippet for canonical/meta redirect URLs containing !3d or @lat,lng
            body_preview = resp.read(65536).decode("utf-8", errors="ignore")
            m_meta = re.search(r"https://(?:www\.)?google\.com/maps[^\"'\s<>]*", body_preview)
            if m_meta and _extract_coords_from_maps_text(m_meta.group(0)):
                return m_meta.group(0)
            m_bang_b = re.search(r"!3d(-?\d{1,3}(?:\.\d+)?)!4d(-?\d{1,3}(?:\.\d+)?)", body_preview)
            if m_bang_b:
                return f"https://www.google.com/maps?q={m_bang_b.group(1)},{m_bang_b.group(2)}"
            return cur_url
        finally:
            try:
                conn.close()
            except Exception:
                pass
    return cur_url


@app.post("/api/utils/resolve-maps-link")
async def resolve_maps_link(payload: dict):
    raw = str((payload or {}).get("url_or_coords") or "").strip()
    if not raw or len(raw) > 2000:
        raise HTTPException(status_code=400, detail="Please paste a valid Google Maps link or latitude, longitude coordinates.")

    # Fast-path for raw coordinates or direct Google Maps URLs containing coords
    direct = _extract_coords_from_maps_text(raw)
    if direct:
        # If it looks like a URL, still validate allowlisted host against SSRF spoofing
        if "://" in raw:
            p = urllib.parse.urlparse(raw)
            if (p.scheme or "").lower() not in ("http", "https") or not _is_allowed_maps_host(p.hostname or ""):
                raise HTTPException(status_code=400, detail="Only official Google Maps links or raw coordinates are allowed.")
        lat, lng = direct
        return {"ok": True, "lat": lat, "lng": lng, "google_maps_url": f"https://www.google.com/maps?q={lat},{lng}"}

    # Otherwise must be an allowlisted Google Maps link that needs redirect expansion
    parsed = urllib.parse.urlparse(raw)
    if (parsed.scheme or "").lower() not in ("http", "https") or not _is_allowed_maps_host(parsed.hostname or ""):
        raise HTTPException(
            status_code=400,
            detail="Unsupported link. Please paste an official Google Maps link (maps.app.goo.gl, google.com/maps) or raw coordinates like 21.1959, 72.8302.",
        )

    final_url = await asyncio.to_thread(_resolve_maps_url_ssrf_safe, raw)
    coords = _extract_coords_from_maps_text(final_url)
    if not coords:
        raise HTTPException(
            status_code=400,
            detail="Could not extract exact coordinates from that link. Drop a pin in Google Maps, copy the full share link or coordinates, and try again.",
        )
    lat, lng = coords
    return {"ok": True, "lat": lat, "lng": lng, "google_maps_url": f"https://www.google.com/maps?q={lat},{lng}"}



def _load_merchant_store_country_code(cursor, ident_keys: list) -> str:
    try:
        cursor.execute(
            "SELECT store_country_code FROM creator_stores WHERE LOWER(user_id::text) = ANY(%s) ORDER BY updated_at DESC NULLS LAST LIMIT 1",
            (ident_keys,),
        )
        r = cursor.fetchone()
        cc = resolve_country_code((r or {}).get("store_country_code"))
        if cc:
            return cc
    except Exception:
        pass
    try:
        cursor.execute(
            "SELECT store_country_code FROM store_account_settings WHERE LOWER(user_id) = ANY(%s) ORDER BY updated_at DESC NULLS LAST LIMIT 1",
            (ident_keys,),
        )
        r2 = cursor.fetchone()
        return resolve_country_code((r2 or {}).get("store_country_code"))
    except Exception:
        return ""


def resolve_physical_shipping_quote(
    merchant_id: Any,
    product_id: Any,
    country_code: Any,
    quantity: int,
    item_subtotal: float,
    checkout_currency: str,
    *,
    fulfillment_mode: str = "shipping",
    product_ids: Optional[List[str]] = None,
    rates_override: Optional[dict] = None,
) -> dict:
    """
    Single Source of Truth backend shipping eligibility & fee resolver.
    Enforces true global domestic-only gate (buyer_country_code == merchant.store_country_code).
    Queries creator_stores.store_country_code, store_shipping_profiles, and
    store_account_settings.local_pickup_enabled for merchant_id.
    """
    rates = rates_override if rates_override else get_currency_rates_per_usd()
    pids = [str(p).strip() for p in (product_ids or [product_id]) if str(p).strip()]
    conn = get_db()
    try:
        cursor = conn.cursor()
        ident_keys = _resolve_user_ident_keys(cursor, str(merchant_id or ""))
        if not ident_keys:
            ident_keys = [str(merchant_id or "").strip().lower()]
        store_cc = _load_merchant_store_country_code(cursor, ident_keys)
        cursor.execute(
            "SELECT * FROM store_shipping_profiles WHERE LOWER(user_id) = ANY(%s) ORDER BY is_general DESC, created_at ASC",
            (ident_keys,),
        )
        profiles = [dict(r) for r in (cursor.fetchall() or [])]
        local_pickup_enabled = False
        try:
            cursor.execute(
                "SELECT COALESCE(local_pickup_enabled, FALSE) AS lp FROM store_account_settings WHERE LOWER(user_id) = ANY(%s) ORDER BY updated_at DESC NULLS LAST LIMIT 1",
                (ident_keys,),
            )
            lp_row = cursor.fetchone()
            local_pickup_enabled = bool((lp_row or {}).get("lp", False))
        except Exception:
            local_pickup_enabled = False
    finally:
        conn.close()

    return compute_shipping_quote(
        raw_profiles=profiles,
        product_ids=pids,
        country_code=country_code,
        quantity=quantity,
        item_subtotal=item_subtotal,
        checkout_currency=checkout_currency,
        rates_per_usd=rates,
        local_pickup_enabled=local_pickup_enabled,
        fulfillment_mode=fulfillment_mode,
        merchant_country_code=store_cc,
    )


def _load_merchant_domestic_countries(cursor, ident_keys: list) -> list:
    try:
        cc = _load_merchant_store_country_code(cursor, ident_keys)
        if cc:
            return [{"code": cc, "name": get_country_name(cc)}]
        return []
    except Exception:
        return []


def _load_merchant_local_pickup_flag(cursor, ident_keys: list) -> bool:
    try:
        cursor.execute(
            "SELECT COALESCE(local_pickup_enabled, FALSE) AS lp FROM store_account_settings WHERE LOWER(user_id) = ANY(%s) ORDER BY updated_at DESC NULLS LAST LIMIT 1",
            (ident_keys,),
        )
        row = cursor.fetchone()
        return bool((row or {}).get("lp", False))
    except Exception:
        return False


@app.get("/api/utils/shipping-countries")
async def get_shipping_countries_registry(response: Response):
    response.headers["Cache-Control"] = "public, max-age=3600"
    return get_shipping_registry_payload()


@app.post("/api/store/shipping-quote")
async def preview_store_shipping_quote(payload: dict):
    items_req = _normalize_cart_items_payload(payload)
    all_pids = [pid for pid, _ in items_req]
    qty_map = {pid: qty for pid, qty in items_req}
    country_code = str(payload.get("country_code") or payload.get("country") or "").strip()
    from services.shipping_zones import normalize_shipping_currency
    checkout_currency = normalize_shipping_currency(payload.get("currency") or "USD")
    fulfillment_mode = str(payload.get("fulfillment_mode") or "shipping").strip().lower()
    raw_coupon = str(payload.get("coupon_code") or payload.get("promo_code") or "").strip().upper()

    rates = await asyncio.to_thread(get_currency_rates_per_usd)
    conn = get_db()
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT id, user_id, filename, product_title, price_usd, price_currency, base_price,
                   is_free_lead_magnet, COALESCE(is_physical, FALSE) AS is_physical
            FROM drive_files
            WHERE id::text = ANY(%s) AND COALESCE(is_listed, FALSE) = TRUE
            """,
            (all_pids,),
        )
        rows = [dict(r) for r in (cursor.fetchall() or [])]
        if not rows:
            raise HTTPException(status_code=404, detail="Product not found.")
        ordered_rows = [r for pid in all_pids for r in rows if str(r["id"]) == pid]
        if not ordered_rows:
            raise HTTPException(status_code=404, detail="Product not found.")
        has_physical = any(bool(r.get("is_physical", False)) for r in ordered_rows)
        if not has_physical:
            return {
                "eligible": True,
                "is_physical": False,
                "bypassed": True,
                "shipping_fee": 0.0,
                "currency": checkout_currency,
                "free_shipping_applied": False,
                "profile_name": "",
                "estimated_delivery": "Instant digital delivery",
                "customs_note": "",
            }
        disc_map = {}
        if raw_coupon:
            for r in ordered_rows:
                try:
                    c_hit = validate_promo_for_file(cursor, r["user_id"], raw_coupon, str(r["id"]))
                    disc_map[str(r["id"])] = float(c_hit["discount_percent"])
                except HTTPException:
                    pass
        merchant_id = str(ordered_rows[0]["user_id"])
    finally:
        conn.close()

    pricing = _compute_verified_cart_pricing(ordered_rows, qty_map, rates, disc_map, [])
    if checkout_currency == "INR":
        subtotal = pricing["items_final_inr"]
    elif checkout_currency == "USD":
        subtotal = pricing["items_final_usd"]
    else:
        subtotal = _convert_between_currencies(pricing["items_final_usd"], "USD", checkout_currency, rates)

    phys_pids = [str(r["id"]) for r in ordered_rows if bool(r.get("is_physical", False))]
    phys_qty = sum(int(qty_map.get(pid, 1)) for pid in phys_pids)
    quote = await asyncio.to_thread(
        lambda: resolve_physical_shipping_quote(
            merchant_id=merchant_id,
            product_id=phys_pids[0],
            country_code=country_code,
            quantity=phys_qty,
            item_subtotal=subtotal,
            checkout_currency=checkout_currency,
            fulfillment_mode=fulfillment_mode,
            product_ids=phys_pids,
            rates_override=rates,
        )
    )
    quote["subtotal"] = round(float(subtotal), 2)
    if quote.get("eligible"):
        quote["grand_total"] = round(float(subtotal) + float(quote.get("shipping_fee") or 0.0), 2)
    return quote


def _validate_phone_number(raw_phone: str, required: bool = False) -> str:
    clean = re.sub(r"\s+", " ", str(raw_phone or "").strip())
    if not clean:
        if required:
            raise HTTPException(status_code=400, detail="Please enter a valid mobile/phone number.")
        return ""
    digits = re.sub(r"\D", "", clean)
    if len(digits) < 7 or len(digits) > 15:
        raise HTTPException(status_code=400, detail="Phone number must contain between 7 and 15 digits.")
    if not re.fullmatch(r"[+0-9()\-\s.]{7,30}", clean):
        raise HTTPException(status_code=400, detail="Phone number contains invalid characters.")
    return clean[:32]


def _validate_physical_delivery_payload(payload: dict) -> dict:
    buyer_phone = _validate_phone_number(payload.get("buyer_phone") or "", required=True)
    raw_addr = payload.get("shipping_address") if isinstance(payload.get("shipping_address"), dict) else {}
    recipient_name = str(raw_addr.get("recipient_name") or payload.get("recipient_name") or "").strip()[:120]
    street = str(raw_addr.get("street") or "").strip()[:220]
    landmark = str(raw_addr.get("landmark") or "").strip()[:180]
    city = str(raw_addr.get("city") or "").strip()[:100]
    state = str(raw_addr.get("state") or "").strip()[:100]
    postal_code = str(raw_addr.get("postal_code") or "").strip()[:24]
    country = str(raw_addr.get("country") or "").strip()[:80]

    missing = []
    if not recipient_name:
        missing.append("Recipient Full Name")
    if not street:
        missing.append("Street / House / Flat No.")
    if not city:
        missing.append("City")
    if not state:
        missing.append("State / Province")
    if not postal_code:
        missing.append("Postal / PIN Code")
    if not country:
        missing.append("Country")
    if missing:
        raise HTTPException(
            status_code=400,
            detail=f"Complete delivery address required for physical products. Missing: {', '.join(missing)}.",
        )
    country_cc = resolve_country_code(raw_addr.get("country_code") or payload.get("country_code") or country)
    if not country_cc:
        raise HTTPException(status_code=400, detail="Please select a valid Delivery Country from the dropdown.")
    country = COUNTRY_NAME_BY_CODE.get(country_cc, country)

    raw_lat = payload.get("delivery_lat")
    raw_lng = payload.get("delivery_lng")
    if raw_lat in (None, "") or raw_lng in (None, ""):
        raise HTTPException(
            status_code=400,
            detail="Please pinpoint your exact delivery location on the map before completing checkout.",
        )
    try:
        lat = float(raw_lat)
        lng = float(raw_lng)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid map coordinates. Please drop the pin again on the map.")
    if not (-90.0 <= lat <= 90.0 and -180.0 <= lng <= 180.0):
        raise HTTPException(status_code=400, detail="Map coordinates are out of valid geographic range.")

    lat = round(lat, 6)
    lng = round(lng, 6)
    google_maps_url = f"https://www.google.com/maps?q={lat},{lng}"
    buyer_note = str(payload.get("buyer_delivery_note") or "").strip()[:1000]
    addr_obj = {
        "recipient_name": recipient_name,
        "street": street,
        "landmark": landmark,
        "city": city,
        "state": state,
        "postal_code": postal_code,
        "country": country,
        "country_code": country_cc,
    }
    return {
        "buyer_phone": buyer_phone,
        "country_code": country_cc,
        "shipping_address": addr_obj,
        "shipping_address_json": json.dumps(addr_obj),
        "delivery_lat": lat,
        "delivery_lng": lng,
        "google_maps_url": google_maps_url,
        "buyer_delivery_note": buyer_note,
    }


def _format_shipping_address_text(addr_obj: dict) -> str:
    if not isinstance(addr_obj, dict):
        return ""
    lines = []
    if addr_obj.get("recipient_name"):
        lines.append(str(addr_obj["recipient_name"]).strip())
    if addr_obj.get("street"):
        lines.append(str(addr_obj["street"]).strip())
    if addr_obj.get("landmark"):
        lines.append(str(addr_obj["landmark"]).strip())
    cs = ", ".join([p for p in [str(addr_obj.get("city") or "").strip(), str(addr_obj.get("state") or "").strip()] if p])
    pc = str(addr_obj.get("postal_code") or "").strip()
    if cs and pc:
        lines.append(f"{cs} - {pc}")
    elif cs or pc:
        lines.append(cs or pc)
    if addr_obj.get("country"):
        lines.append(str(addr_obj["country"]).strip())
    return "\n".join(lines)


def _send_brevo_email_raw(
    to_email: str,
    subject: str,
    html_content: str,
    sender_name: str = "Zephyr Storefront",
    reply_to: str = "",
    attachments: Optional[list] = None,
) -> bool:
    brevo_api_key = os.getenv("BREVO_API_KEY", "").strip()
    system_sender = os.getenv("SENDER_EMAIL", "priyamrana069@gmail.com").strip()
    clean_to = str(to_email or "").strip().lower()
    if not brevo_api_key or not clean_to or "@" not in clean_to:
        print(f"[EMAIL SKIP]: Missing BREVO_API_KEY or invalid recipient ({clean_to})", flush=True)
        return False
    payload = {
        "sender": {"name": str(sender_name or "Zephyr Storefront")[:80], "email": system_sender},
        "to": [{"email": clean_to}],
        "replyTo": {"email": (reply_to or system_sender).strip()},
        "subject": subject[:200],
        "htmlContent": html_content,
    }
    if attachments:
        clean_atts = [
            {"name": str(a.get("name") or "attachment")[:120], "content": str(a.get("content") or "")}
            for a in attachments
            if isinstance(a, dict) and a.get("content")
        ]
        if clean_atts:
            payload["attachment"] = clean_atts
    req = urllib.request.Request(
        "https://api.brevo.com/v3/smtp/email",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "api-key": brevo_api_key,
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        print(f"[PHYSICAL EMAIL] Sent '{subject}' to {clean_to} (status {resp.status})", flush=True)
        return True


def _build_physical_order_email_html(order: dict, recipient_role: str) -> str:
    order_id = _esc_html(order.get("id") or order.get("tx_ref") or "ORDER")
    tx_ref = _esc_html(order.get("tx_ref") or "")
    item_title = _esc_html(order.get("item_title") or order.get("product_title") or "Physical Product")
    item_desc = _esc_html(str(order.get("product_description") or "").strip()[:500])
    qty = max(1, int(order.get("quantity") or 1))
    curr = str(order.get("currency") or "USD").upper()
    amt = float(order.get("amount") or 0.0)
    total_label = _esc_html("FREE" if amt <= 0 else _format_money_label(amt, curr))
    buyer_email = _esc_html(order.get("buyer_email") or "")
    buyer_phone = _esc_html(order.get("buyer_phone") or "Not provided")
    store_name = _esc_html(order.get("store_name") or "Zephyr Creator Store")
    store_handle = str(order.get("store_handle") or "").strip().lstrip("@")
    merchant_mobile = _esc_html(str(order.get("registered_mobile") or "").strip())

    addr_obj = {}
    try:
        raw_addr = order.get("shipping_address_json")
        if isinstance(raw_addr, dict):
            addr_obj = raw_addr
        elif raw_addr:
            addr_obj = json.loads(str(raw_addr))
    except Exception:
        addr_obj = {}
    buyer_name = _esc_html(addr_obj.get("recipient_name") or str(order.get("buyer_email") or "").split("@")[0] or "Customer")
    addr_html = _esc_html(_format_shipping_address_text(addr_obj)).replace("\n", "<br>") or "Not provided"

    lat = order.get("delivery_lat")
    lng = order.get("delivery_lng")
    maps_url = str(order.get("google_maps_url") or "").strip()
    if not maps_url and lat not in (None, "") and lng not in (None, ""):
        maps_url = f"https://www.google.com/maps?q={lat},{lng}"
    coords_label = f"{lat}, {lng}" if lat not in (None, "") and lng not in (None, "") else "Not provided"
    maps_html = (
        f"<a href='{_esc_html(maps_url)}' style='color:#4F46E5;font-weight:700;text-decoration:underline;' target='_blank' rel='noopener noreferrer'>Open Pinpoint Location in Google Maps &rarr;</a>"
        f"<div style='font-size:11px;color:#475569;font-family:monospace;margin-top:4px;'>Lat/Lng: {_esc_html(coords_label)}</div>"
        if maps_url else f"<span style='color:#64748b;'>{_esc_html(coords_label)}</span>"
    )

    buyer_note_raw = str(order.get("buyer_delivery_note") or "").strip()
    buyer_note_html = (
        f"<div style='background:#F8FAFC;border:1px solid #E2E8F0;border-radius:12px;padding:12px 14px;margin-top:14px;'>"
        f"<div style='font-size:11px;font-weight:800;color:#0F172A;text-transform:uppercase;letter-spacing:0.05em;margin-bottom:4px;'>Buyer Delivery Note</div>"
        f"<div style='font-size:13px;color:#334155;line-height:1.5;'>{_esc_html(buyer_note_raw).replace(chr(10), '<br>')}</div></div>"
        if buyer_note_raw else ""
    )

    cond_raw = str(order.get("delivery_conditions_snapshot") or "").strip()
    cond_html = (
        f"<div style='background:#EEF2FF;border:1px solid #C7D2FE;border-radius:12px;padding:12px 14px;margin-top:14px;'>"
        f"<div style='font-size:11px;font-weight:800;color:#3730A3;text-transform:uppercase;letter-spacing:0.05em;margin-bottom:4px;'>Merchant Delivery Conditions &amp; Guidelines</div>"
        f"<div style='font-size:13px;color:#1E1B4B;line-height:1.5;'>{_esc_html(cond_raw).replace(chr(10), '<br>')}</div></div>"
        if cond_raw else ""
    )

    if recipient_role == "merchant":
        heading = "New Physical Order Received"
        sub = f"A buyer just completed payment on <strong>{store_name}</strong>{f' (@{_esc_html(store_handle)})' if store_handle else ''}. Please prepare shipment using the exact delivery address and map pinpoint below."
        badge = "MERCHANT FULFILLMENT ALERT"
        buyer_contact_block = f"""
          <tr><td style="padding:6px 0;color:#64748B;font-size:12px;">Buyer Name</td><td style="padding:6px 0;color:#0F172A;font-size:12px;font-weight:700;text-align:right;">{buyer_name}</td></tr>
          <tr><td style="padding:6px 0;color:#64748B;font-size:12px;">Buyer Email</td><td style="padding:6px 0;color:#0F172A;font-size:12px;font-weight:700;text-align:right;">{buyer_email}</td></tr>
          <tr><td style="padding:6px 0;color:#64748B;font-size:12px;">Buyer Phone</td><td style="padding:6px 0;color:#4F46E5;font-size:12px;font-weight:800;text-align:right;font-family:monospace;">{buyer_phone}</td></tr>
        """
        _dash_base = (os.getenv("BASE_URL", "https://zephyr-drive.onrender.com") or "https://zephyr-drive.onrender.com").rstrip("/")
        extra_notice = f"""
          <div style="background:#EEF2FF;border:1px solid #C7D2FE;border-radius:14px;padding:14px 16px;margin-top:18px;text-align:center;">
            <div style="font-size:11px;font-weight:800;color:#312E81;text-transform:uppercase;letter-spacing:0.05em;margin-bottom:6px;">Once Dispatched &amp; Delivered</div>
            <p style="margin:0 0 12px;font-size:12px;color:#334155;line-height:1.5;">
              After delivering this order, open <strong>Storefront Manager &rarr; Orders</strong> and click <strong>Order Delivered</strong> to send the buyer their delivery confirmation email.
            </p>
            <a href="{_dash_base}/storefront-manager?view=orders" style="display:inline-block;background:#4F46E5;color:#FFFFFF;text-decoration:none;font-size:12.5px;font-weight:800;padding:10px 20px;border-radius:10px;">
              Open Orders &amp; Mark Delivered &rarr;
            </a>
          </div>
        """
    else:
        heading = "Order Confirmed!"
        sub = f"Thank you for your purchase from <strong>{store_name}</strong>{f' (@{_esc_html(store_handle)})' if store_handle else ''}. Your physical order has been confirmed and sent to the merchant for fulfillment."
        badge = "BUYER ORDER CONFIRMATION"
        buyer_contact_block = f"""
          <tr><td style="padding:6px 0;color:#64748B;font-size:12px;">Recipient</td><td style="padding:6px 0;color:#0F172A;font-size:12px;font-weight:700;text-align:right;">{buyer_name}</td></tr>
          <tr><td style="padding:6px 0;color:#64748B;font-size:12px;">Phone</td><td style="padding:6px 0;color:#0F172A;font-size:12px;font-weight:700;text-align:right;font-family:monospace;">{buyer_phone}</td></tr>
          {f'<tr><td style="padding:6px 0;color:#64748B;font-size:12px;">Merchant Support Phone</td><td style="padding:6px 0;color:#4F46E5;font-size:12px;font-weight:800;text-align:right;font-family:monospace;"><a href="tel:{merchant_mobile}" style="color:#4F46E5;text-decoration:none;">{merchant_mobile}</a></td></tr>' if merchant_mobile else ''}
        """
        merchant_phone_line = (
            f"For quick order support, you may also call the merchant directly at <a href='tel:{merchant_mobile}' style='color:#92400E;font-weight:900;text-decoration:underline;'>{merchant_mobile}</a>. "
            if merchant_mobile else ""
        )
        _raw_otp_b = _esc_html(str(order.get("_raw_delivery_otp_for_buyer_only") or "").strip())
        _otp_html_block = (
            f"""<div style="background:#EEF2FF;border:1.5px solid #6366F1;border-radius:14px;padding:14px 16px;margin-top:16px;text-align:center;">
              <div style="font-size:10.5px;font-weight:900;color:#312E81;text-transform:uppercase;letter-spacing:0.08em;">6-Digit Delivery Handover Code</div>
              <div style="font-size:28px;font-weight:900;font-family:monospace;letter-spacing:0.25em;color:#1E1B4B;margin:8px 0;">{_raw_otp_b}</div>
              <div style="font-size:11.5px;color:#334155;">Share this 6-digit Delivery Code <strong>ONLY after</strong> receiving your package in person.</div>
            </div>"""
            if _raw_otp_b else ""
        )
        extra_notice = _otp_html_block + f"""
          <div style="background:#FFFBEB;border:1.5px solid #F59E0B;border-radius:14px;padding:14px 16px;margin-top:18px;">
            <div style="font-size:11px;font-weight:900;color:#92400E;text-transform:uppercase;letter-spacing:0.05em;margin-bottom:5px;">Shipment, Delivery &amp; Product Support Notice</div>
            <p style="margin:0;font-size:12.5px;color:#78350F;line-height:1.55;">
              {merchant_phone_line}If you experience any issue with shipment, delivery, or the product received, please email the complete details &mdash; including your order/product note, a description of the issue, clear photos, and any remarks &mdash; to <a href="mailto:priyamrana069@gmail.com" style="color:#92400E;font-weight:900;text-decoration:underline;">priyamrana069@gmail.com</a>.
            </p>
          </div>
        """ + render_buyer_store_owner_support_footer(
            store_name=order.get("store_name") or "Zephyr Creator Store",
            registered_mobile=str(order.get("registered_mobile") or "").strip(),
            store_email=str(order.get("seller_email") or "").strip(),
        )

    desc_line = f"<div style='font-size:11.5px;color:#64748B;margin-top:3px;'>{item_desc}</div>" if item_desc else ""
    return f"""
    <!DOCTYPE html>
    <html>
    <body style="margin:0;padding:24px;background:#F6F5FF;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#0E0B2B;">
      <div style="max-width:600px;margin:0 auto;background:#FFFFFF;border:1px solid #E2E8F0;border-radius:20px;overflow:hidden;box-shadow:0 12px 30px rgba(14,11,43,0.08);">
        <div style="background:linear-gradient(135deg,#0E0B2B 0%,#1E1B4B 100%);padding:22px 26px;color:#FFFFFF;">
          <div style="font-size:10px;font-weight:800;letter-spacing:0.12em;color:#A5B4FC;text-transform:uppercase;">{badge}</div>
          <h1 style="margin:6px 0 0;font-size:21px;font-weight:900;color:#FFFFFF;">{heading}</h1>
          <div style="margin-top:4px;font-size:12px;color:#CBD5E1;font-family:monospace;">Order #{order_id} &bull; Payment Ref: {tx_ref}</div>
        </div>
        <div style="padding:24px 26px;">
          <p style="margin:0 0 18px;font-size:13.5px;color:#334155;line-height:1.6;">{sub}</p>

          <div style="background:#F8FAFC;border:1px solid #E2E8F0;border-radius:14px;padding:14px 16px;">
            <table style="width:100%;border-collapse:collapse;">
              <tr>
                <td style="padding:6px 0;color:#64748B;font-size:12px;">Product</td>
                <td style="padding:6px 0;color:#0F172A;font-size:13px;font-weight:800;text-align:right;">{item_title}{desc_line}</td>
              </tr>
              <tr>
                <td style="padding:6px 0;color:#64748B;font-size:12px;">Quantity</td>
                <td style="padding:6px 0;color:#0F172A;font-size:12.5px;font-weight:800;text-align:right;font-family:monospace;">&times;{qty}</td>
              </tr>
              {buyer_contact_block}
              <tr>
                <td style="padding:6px 0;color:#64748B;font-size:12px;">Shipping Zone</td>
                <td style="padding:6px 0;color:#0F172A;font-size:12px;font-weight:700;text-align:right;">{_esc_html(order.get("shipping_profile_name") or ("Local Pickup" if str(order.get("fulfillment_mode") or "") == "local_pickup" else "Standard"))}{f" ({_esc_html(order.get('delivery_country_code'))})" if order.get("delivery_country_code") else ""}</td>
              </tr>
              <tr>
                <td style="padding:6px 0;color:#64748B;font-size:12px;">Shipping Fee</td>
                <td style="padding:6px 0;color:#047857;font-size:12px;font-weight:800;text-align:right;font-family:monospace;">{_esc_html("FREE" if float(order.get("shipping_fee") or 0) <= 0 else _format_money_label(float(order.get("shipping_fee") or 0), curr))}</td>
              </tr>
              <tr>
                <td style="padding:10px 0 4px;border-top:1px solid #E2E8F0;color:#0F172A;font-size:13px;font-weight:900;">Total Paid</td>
                <td style="padding:10px 0 4px;border-top:1px solid #E2E8F0;color:#4F46E5;font-size:16px;font-weight:900;text-align:right;font-family:monospace;">{total_label}</td>
              </tr>
            </table>
          </div>

          <div style="background:#FFFFFF;border:1px solid #CBD5E1;border-radius:14px;padding:14px 16px;margin-top:14px;">
            <div style="font-size:11px;font-weight:800;color:#0F172A;text-transform:uppercase;letter-spacing:0.05em;margin-bottom:6px;">Complete Delivery Address</div>
            <div style="font-size:13px;color:#1E293B;line-height:1.55;">{addr_html}</div>
            <div style="margin-top:10px;padding-top:10px;border-top:1px dashed #CBD5E1;">{maps_html}</div>
          </div>

          {buyer_note_html}
          {cond_html}
          {extra_notice}

          <p style="margin:20px 0 0;font-size:11px;color:#64748B;text-align:center;line-height:1.5;">
            Sent by Zephyr Storefront &bull; Physical Order Dispatch Notification
          </p>
        </div>
      </div>
    </body>
    </html>
    """


def _send_physical_order_emails_sync(tx_ref: str) -> bool:
    """
    Atomically claims physical_emails_sent = TRUE on a paid/completed physical order
    and dispatches BOTH Merchant Email #1 and Buyer Email #2 via Brevo.
    Safe against duplicate webhook retries and page reloads.
    """
    clean_tx = str(tx_ref or "").strip()
    if not clean_tx:
        return False

    conn = get_db()
    cursor = conn.cursor()
    order = None
    try:
        cursor.execute(
            """
            UPDATE store_leads_orders
            SET physical_emails_sent = TRUE
            WHERE tx_ref = %s
              AND COALESCE(is_physical, FALSE) = TRUE
              AND COALESCE(physical_emails_sent, FALSE) = FALSE
              AND LOWER(COALESCE(status, '')) IN ('paid', 'completed', 'unlocked')
            RETURNING id, tx_ref, creator_user_id, seller_id, seller_email, store_handle, store_name,
                      file_id, item_title, buyer_email, amount, currency, quantity,
                      buyer_phone, shipping_address_json, delivery_lat, delivery_lng,
                      google_maps_url, buyer_delivery_note, delivery_conditions_snapshot,
                      COALESCE(shipping_fee, 0) AS shipping_fee, shipping_profile_name, delivery_country_code, fulfillment_mode
            """,
            (clean_tx,),
        )
        claimed = cursor.fetchone()
        if not claimed:
            conn.rollback()
            return False
        order = dict(claimed)
        # Enrich with live merchant email, store mobile, and product description
        try:
            cursor.execute(
                """
                SELECT u.email AS live_seller_email,
                       cs.registered_mobile,
                       cs.display_name AS live_store_name,
                       cs.handle AS live_store_handle,
                       df.product_title,
                       df.product_description
                FROM store_leads_orders o
                LEFT JOIN drive_files df ON df.id::text = o.file_id::text
                LEFT JOIN users u ON u.user_id::text = COALESCE(o.seller_id, o.creator_user_id)::text
                LEFT JOIN creator_stores cs ON cs.user_id::text = COALESCE(o.seller_id, o.creator_user_id)::text
                WHERE o.tx_ref = %s
                LIMIT 1
                """,
                (clean_tx,),
            )
            extra = cursor.fetchone()
            if extra:
                ed = dict(extra)
                if not order.get("seller_email") and ed.get("live_seller_email"):
                    order["seller_email"] = ed["live_seller_email"]
                elif ed.get("live_seller_email"):
                    order["seller_email"] = ed["live_seller_email"]
                order["registered_mobile"] = ed.get("registered_mobile") or ""
                order["store_name"] = order.get("store_name") or ed.get("live_store_name") or "Zephyr Creator Store"
                order["store_handle"] = order.get("store_handle") or ed.get("live_store_handle") or ""
                order["product_title"] = ed.get("product_title") or order.get("item_title") or "Physical Product"
                order["product_description"] = ed.get("product_description") or ""
        except Exception as enrich_err:
            print(f"[PHYSICAL EMAIL ENRICH NOTICE]: {enrich_err}", flush=True)
        # Generate 6-digit Delivery Handover OTP (store SHA-256 hash ONLY — never expose raw OTP to merchant!)
        raw_delivery_otp, otp_hash_val = generate_delivery_otp()
        try:
            cursor.execute(
                "UPDATE store_leads_orders SET delivery_otp_hash = %s WHERE id = %s AND COALESCE(delivery_otp_hash, '') = ''",
                (otp_hash_val, order["id"]),
            )
            log_dispute_event(
                cursor,
                order["id"],
                "system",
                "physical_order_paid",
                "Physical order paid; 6-digit Delivery Handover OTP generated and hashed.",
            )
        except Exception as otp_err:
            print(f"[DELIVERY OTP SAVE NOTICE]: {otp_err}", flush=True)
        order["_raw_delivery_otp_for_buyer_only"] = raw_delivery_otp
        conn.commit()
    except Exception as ex:
        conn.rollback()
        print(f"[PHYSICAL EMAIL CLAIM ERROR]: {ex}", flush=True)
        return False
    finally:
        conn.close()

    if not order:
        return False

    prod_name = str(order.get("item_title") or order.get("product_title") or "Physical Product").strip()
    order_id = str(order.get("id") or order.get("tx_ref") or "").strip()
    store_name = str(order.get("store_name") or "Zephyr Creator Store").strip()
    merchant_email = str(order.get("seller_email") or "").strip().lower()
    buyer_email = str(order.get("buyer_email") or "").strip().lower()

    sent_merchant = False
    sent_buyer = False
    try:
        if merchant_email and "@" in merchant_email:
            sent_merchant = _send_brevo_email_raw(
                to_email=merchant_email,
                subject=f"New Physical Order Received — {prod_name} (Order #{order_id})",
                html_content=_build_physical_order_email_html(order, "merchant"),
                sender_name=f"{store_name} via Zephyr",
                reply_to=buyer_email,
            )
    except Exception as m_err:
        print(f"[PHYSICAL MERCHANT EMAIL ERROR] tx={clean_tx}: {m_err}", flush=True)

    try:
        if buyer_email and "@" in buyer_email:
            sent_buyer = _send_brevo_email_raw(
                to_email=buyer_email,
                subject=f"Order Confirmed — {prod_name} (Order #{order_id})",
                html_content=_build_physical_order_email_html(order, "buyer"),
                sender_name=store_name,
                reply_to=merchant_email,
            )
    except Exception as b_err:
        print(f"[PHYSICAL BUYER EMAIL ERROR] tx={clean_tx}: {b_err}", flush=True)

    return bool(sent_merchant or sent_buyer)



def send_buyer_invoice_email(invoice: dict) -> bool:
    """Dispatches an itemized Aurora Indigo HTML Digital Purchase Bill / Invoice via Brevo."""
    try:
        brevo_api_key = os.getenv("BREVO_API_KEY", "").strip()
        system_sender = os.getenv("SENDER_EMAIL", "priyamrana069@gmail.com").strip()
        buyer_email = str(invoice.get("buyer_email") or "").strip().lower()
        if not brevo_api_key or not buyer_email or "@" not in buyer_email:
            print("[INVOICE EMAIL SKIP]: Missing BREVO_API_KEY or valid buyer_email", flush=True)
            return False

        tx_ref = _esc_html(invoice.get("tx_ref") or "ZPF-RECEIPT")
        created_at = _esc_html(invoice.get("created_at") or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))
        store_name = _esc_html(invoice.get("store_name") or "Zephyr Creator Store")
        store_handle = str(invoice.get("store_handle") or "").strip().lstrip("@")
        store_handle_label = f" (@{_esc_html(store_handle)})" if store_handle else ""
        item_title = _esc_html(invoice.get("item_title") or "Digital Deliverable")
        item_meta = _esc_html(invoice.get("item_meta") or "")
        provider_raw = str(invoice.get("payment_provider") or invoice.get("gateway") or "free").strip().lower()
        method_label = _esc_html(_format_payment_method_label(provider_raw))
        status_label = _esc_html(str(invoice.get("status") or "PAID").upper())
        currency = str(invoice.get("currency") or "USD").upper()
        amount = float(invoice.get("amount") or 0.0)
        total_label = f"{_format_money_label(0.0, currency)} (FREE)" if provider_raw == "free" or amount <= 0 else _format_money_label(amount, currency)
        download_url = str(invoice.get("download_url") or "").strip()
        coupon_code = _esc_html(invoice.get("coupon_code") or "")
        safe_buyer = _esc_html(buyer_email)

        cta_block = ""
        if download_url:
            cta_block = f"""
              <div style="text-align:center;margin:28px 0 18px;">
                <a href="{_esc_html(download_url)}" style="background:linear-gradient(135deg,#6366F1 0%,#8B5CF6 55%,#22D3EE 100%);color:#FFFFFF;padding:14px 32px;font-weight:800;text-decoration:none;border-radius:12px;display:inline-block;font-size:14px;letter-spacing:0.01em;">
                  Download / Access Digital File
                </a>
              </div>
            """

        coupon_row = ""
        if coupon_code:
            coupon_row = f"""
              <tr>
                <td style="padding:8px 0;color:#5B567A;font-size:12px;">Promo Code Applied</td>
                <td style="padding:8px 0;color:#4338CA;font-size:12px;font-weight:700;text-align:right;font-family:monospace;">{coupon_code}</td>
              </tr>
            """

        meta_line = f"<div style='color:#5B567A;font-size:11px;margin-top:3px;font-family:monospace;'>{item_meta}</div>" if item_meta else ""

        delivery_url_raw = str(invoice.get("delivery_access_url") or "").strip()
        delivery_notes_raw = str(invoice.get("delivery_notes") or "").strip()
        sha256_raw = str(invoice.get("sha256_hash") or "").strip().lower()
        delivery_extras_html = ""
        if delivery_url_raw or delivery_notes_raw or sha256_raw:
            parts_html = []
            if delivery_url_raw:
                parts_html.append(
                    f"<div style='margin-bottom:8px;'><strong style='color:#0E0B2B;font-size:11px;'>Web App / Access Link:</strong> "
                    f"<a href='{_esc_html(delivery_url_raw)}' style='color:#4F46E5;font-size:11px;word-break:break-all;'>{_esc_html(delivery_url_raw)}</a></div>"
                )
            if delivery_notes_raw:
                notes_esc = _esc_html(delivery_notes_raw).replace("\n", "<br>")
                parts_html.append(
                    f"<div style='margin-bottom:8px;'><strong style='color:#0E0B2B;font-size:11px;'>Setup / License Notes:</strong><br>"
                    f"<span style='color:#334155;font-size:11px;line-height:1.5;'>{notes_esc}</span></div>"
                )
            if sha256_raw:
                parts_html.append(
                    f"<div><strong style='color:#0E0B2B;font-size:11px;'>SHA-256 Checksum:</strong> "
                    f"<code style='color:#4338CA;font-size:10px;word-break:break-all;'>{_esc_html(sha256_raw)}</code></div>"
                )
            delivery_extras_html = (
                "<div style='border:1px solid rgba(16,185,129,0.28);background:#ECFDF5;border-radius:14px;padding:14px 16px;margin-bottom:18px;'>"
                "<div style='font-size:10px;font-weight:800;letter-spacing:0.08em;text-transform:uppercase;color:#047857;margin-bottom:8px;'>Post-Purchase Access &amp; Verification</div>"
                + "".join(parts_html)
                + "</div>"
            )

        creator_note_raw = str(invoice.get("custom_receipt_message") or "").strip()
        creator_note_html = ""
        if creator_note_raw:
            note_escaped = _esc_html(creator_note_raw)
            note_linked = re.sub(
                r"(https?://[^\s<>&\"']+)",
                r'<a href="\1" target="_blank" rel="noopener noreferrer" style="color:#4F46E5;text-decoration:underline;word-break:break-all;">\1</a>',
                note_escaped,
            )
            note_body = note_linked.replace("\r\n", "\n").replace("\n", "<br>")
            creator_note_html = (
                "<div style='border:1px solid #C7D2FE;background:#EEF2FF;border-radius:14px;padding:14px 16px;margin-bottom:18px;'>"
                "<div style='font-size:10px;font-weight:800;letter-spacing:0.08em;text-transform:uppercase;color:#312E81;margin-bottom:6px;'>Note from the Creator</div>"
                f"<div style='color:#1E293B;font-size:12px;line-height:1.6;'>{note_body}</div>"
                "</div>"
            )

        html_content = f"""
        <!DOCTYPE html>
        <html>
        <head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"></head>
        <body style="margin:0;padding:24px 12px;background-color:#F6F5FF;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;color:#0E0B2B;">
          <div style="max-width:600px;margin:0 auto;background:#FBFAFF;border:1px solid rgba(139,92,246,0.22);border-radius:20px;overflow:hidden;box-shadow:0 18px 40px -18px rgba(14,11,43,0.22);">
            <div style="background:linear-gradient(135deg,#0E0B2B 0%,#171340 65%,#221A5E 100%);padding:28px 30px;border-bottom:1px solid rgba(255,255,255,0.08);">
              <table width="100%" cellpadding="0" cellspacing="0" border="0">
                <tr>
                  <td>
                    <div style="font-size:11px;letter-spacing:0.12em;text-transform:uppercase;color:#22D3EE;font-weight:800;">Digital Purchase Invoice</div>
                    <h1 style="color:#FFFFFF;margin:6px 0 0;font-size:22px;font-weight:900;">{store_name}{store_handle_label}</h1>
                  </td>
                  <td style="text-align:right;vertical-align:top;">
                    <span style="display:inline-block;padding:5px 12px;border-radius:999px;background:rgba(16,185,129,0.20);border:1px solid rgba(52,211,153,0.50);color:#34D399;font-size:11px;font-weight:800;letter-spacing:0.06em;">{status_label}</span>
                  </td>
                </tr>
              </table>
            </div>
            <div style="padding:28px 30px;">
              <table width="100%" cellpadding="0" cellspacing="0" border="0" style="margin-bottom:20px;background:#FFFFFF;border:1px solid rgba(139,92,246,0.16);border-radius:14px;padding:14px 16px;">
                <tr>
                  <td style="padding:6px 0;color:#5B567A;font-size:11px;font-weight:700;text-transform:uppercase;">Invoice / Bill #</td>
                  <td style="padding:6px 0;color:#0E0B2B;font-size:12px;font-weight:800;text-align:right;font-family:monospace;">{tx_ref}</td>
                </tr>
                <tr>
                  <td style="padding:6px 0;color:#5B567A;font-size:11px;font-weight:700;text-transform:uppercase;">Date &amp; Time</td>
                  <td style="padding:6px 0;color:#0E0B2B;font-size:12px;text-align:right;font-family:monospace;">{created_at}</td>
                </tr>
                <tr>
                  <td style="padding:6px 0;color:#5B567A;font-size:11px;font-weight:700;text-transform:uppercase;">Billed From</td>
                  <td style="padding:6px 0;color:#0E0B2B;font-size:12px;font-weight:700;text-align:right;">{store_name}{store_handle_label}</td>
                </tr>
                <tr>
                  <td style="padding:6px 0;color:#5B567A;font-size:11px;font-weight:700;text-transform:uppercase;">Billed To</td>
                  <td style="padding:6px 0;color:#0E0B2B;font-size:12px;text-align:right;">{safe_buyer}</td>
                </tr>
              </table>

              <div style="border:1px solid rgba(139,92,246,0.18);background:#FFFFFF;border-radius:14px;padding:16px 18px;margin-bottom:20px;">
                <div style="font-size:10px;font-weight:800;letter-spacing:0.1em;text-transform:uppercase;color:#5B567A;margin-bottom:10px;">Itemized Digital Summary</div>
                <table width="100%" cellpadding="0" cellspacing="0" border="0">
                  <tr>
                    <td style="padding:8px 0;border-bottom:1px solid rgba(14,11,43,0.08);">
                      <div style="color:#0E0B2B;font-size:14px;font-weight:800;">{item_title}</div>
                      {meta_line}
                    </td>
                    <td style="padding:8px 0;border-bottom:1px solid rgba(14,11,43,0.08);text-align:right;color:#0E0B2B;font-size:13px;font-weight:800;font-family:monospace;white-space:nowrap;">
                      {total_label}
                    </td>
                  </tr>
                  <tr>
                    <td style="padding:8px 0;color:#5B567A;font-size:12px;">Payment Method</td>
                    <td style="padding:8px 0;color:#0E0B2B;font-size:12px;font-weight:700;text-align:right;">{method_label}</td>
                  </tr>
                  {coupon_row}
                  <tr>
                    <td style="padding:8px 0;color:#5B567A;font-size:12px;">Platform Fee</td>
                    <td style="padding:8px 0;color:#047857;font-size:12px;font-weight:800;text-align:right;">0% (100% Direct Creator Payout)</td>
                  </tr>
                  <tr>
                    <td style="padding:12px 0 4px;border-top:1px solid rgba(14,11,43,0.10);color:#0E0B2B;font-size:14px;font-weight:900;">Total Paid</td>
                    <td style="padding:12px 0 4px;border-top:1px solid rgba(14,11,43,0.10);color:#4F46E5;font-size:16px;font-weight:900;text-align:right;font-family:monospace;">{total_label}</td>
                  </tr>
                </table>
              </div>

              {delivery_extras_html}

              {creator_note_html}

              {cta_block}

              {render_buyer_store_owner_support_footer(
                  store_name=str(invoice.get("store_name") or "Zephyr Creator Store"),
                  registered_mobile=str(invoice.get("registered_mobile") or "").strip(),
                  store_email=str(invoice.get("store_email") or "").strip(),
              )}

              <p style="font-size:11px;color:#5B567A;line-height:1.55;margin:16px 0 0;text-align:center;">
                Instant digital delivery &bull; No physical shipping applies.<br>
                Keep this invoice for your records. You can re-access your download anytime from your Zephyr Dashboard &rarr; <strong>Transactions</strong>.
              </p>
            </div>
          </div>
        </body>
        </html>
        """

        payload = {
            "sender": {"name": str(invoice.get("store_name") or "Zephyr Digital Storefront")[:80], "email": system_sender},
            "to": [{"email": buyer_email}],
            "replyTo": {"email": system_sender},
            "subject": f"Invoice {invoice.get('tx_ref')} — {invoice.get('item_title') or 'Digital Purchase'}",
            "htmlContent": html_content,
        }
        req = urllib.request.Request(
            "https://api.brevo.com/v3/smtp/email",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "api-key": brevo_api_key,
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=12) as resp:
            print(f"[INVOICE EMAIL] Sent bill {invoice.get('tx_ref')} to {buyer_email} (status {resp.status})", flush=True)
            return True
    except Exception as ex:
        print(f"[INVOICE EMAIL NOTICE]: {ex}", flush=True)
        return False


def _send_invoice_for_tx_sync(tx_ref: str, force_resend: bool = False, base_url_override: Optional[str] = None) -> bool:
    """
    Atomically claims receipt_sent = TRUE (unless force_resend=True), builds the itemized
    invoice from store_leads_orders + drive_files + creator_stores + users, and emails it via Brevo.
    Safe against webhook retries and page refreshes (zero duplicate emails).
    """
    clean_tx = (tx_ref or "").strip()
    if not clean_tx:
        return False

    base_url = (base_url_override or os.getenv("BASE_URL", "https://zephyr-drive.onrender.com")).rstrip("/")
    conn = get_db()
    cursor = conn.cursor()
    claimed_atomic = False
    row = None
    try:
        cursor.execute("SELECT COALESCE(is_physical, FALSE) AS is_physical FROM store_leads_orders WHERE tx_ref = %s LIMIT 1", (clean_tx,))
        _phys_chk = cursor.fetchone()
        if _phys_chk and _phys_chk.get("is_physical"):
            conn.rollback()
            conn.close()
            return _send_physical_order_emails_sync(clean_tx)
        if not force_resend:
            cursor.execute("""
                UPDATE store_leads_orders
                SET receipt_sent = TRUE
                WHERE tx_ref = %s
                  AND COALESCE(receipt_sent, FALSE) = FALSE
                  AND status IN ('paid', 'completed', 'unlocked')
                RETURNING id
            """, (clean_tx,))
            claimed_row = cursor.fetchone()
            if not claimed_row:
                conn.rollback()
                return False
            claimed_atomic = True
            conn.commit()

        cursor.execute("""
            SELECT o.id, o.tx_ref, o.file_id, o.buyer_email, o.gateway, o.payment_provider,
                   o.amount, o.currency, o.coupon_code, o.unlock_token, o.status, o.created_at,
                   o.creator_user_id, o.seller_id, o.seller_email, o.store_handle, o.store_name, o.item_title,
                   df.filename, df.product_title, df.size_bytes,
                   df.delivery_access_url, df.delivery_notes, df.sha256_hash,
                   cs.handle AS live_store_handle, cs.display_name AS live_store_name, cs.registered_mobile AS live_registered_mobile,
                   u.brand_title, u.email AS live_seller_email
            FROM store_leads_orders o
            LEFT JOIN drive_files df ON df.id::text = o.file_id::text
            LEFT JOIN users u ON u.user_id::text = COALESCE(o.seller_id, o.creator_user_id)::text
            LEFT JOIN creator_stores cs ON cs.user_id::text = COALESCE(o.seller_id, o.creator_user_id)::text
            WHERE o.tx_ref = %s
            LIMIT 1
        """, (clean_tx,))
        row = cursor.fetchone()
        custom_receipt_msg = ""
        if row:
            try:
                rd = dict(row)
                owner_keys = [
                    str(k).strip().lower()
                    for k in [
                        rd.get("seller_id"),
                        rd.get("creator_user_id"),
                        rd.get("seller_email"),
                        rd.get("live_seller_email"),
                    ]
                    if k and str(k).strip()
                ]
                if owner_keys:
                    cursor.execute(
                        """
                        SELECT custom_receipt_message
                        FROM store_account_settings
                        WHERE LOWER(user_id::text) = ANY(%s)
                        ORDER BY updated_at DESC NULLS LAST
                        LIMIT 1
                        """,
                        (list(dict.fromkeys(owner_keys)),),
                    )
                    s_row = cursor.fetchone()
                    if s_row and s_row.get("custom_receipt_message"):
                        custom_receipt_msg = str(s_row["custom_receipt_message"]).strip()
            except Exception as sas_err:
                print(f"[INVOICE RECEIPT NOTE NOTICE]: {sas_err}", flush=True)
    except Exception as ex:
        conn.rollback()
        print(f"[INVOICE FETCH NOTICE]: {ex}", flush=True)
        return False
    finally:
        conn.close()

    if not row:
        return False

    r = dict(row)
    handle = (r.get("store_handle") or r.get("live_store_handle") or "").strip().lstrip("@")
    store_name = r.get("store_name") or r.get("live_store_name") or r.get("brand_title") or (f"@{handle}" if handle else "Zephyr Creator Store")
    item_title = r.get("item_title") or r.get("product_title") or r.get("filename") or "Digital Download"
    file_id = str(r.get("file_id") or "").strip()
    ext = _extract_file_ext(r.get("filename") or "") if r.get("filename") else ""
    size_label = _format_file_size(r.get("size_bytes") or 0) if r.get("size_bytes") else ""
    item_meta = " • ".join([p for p in [ext, size_label] if p])
    provider = (r.get("payment_provider") or r.get("gateway") or "free").strip().lower()
    if provider == "free" and r.get("unlock_token") and file_id:
        dl_url = f"{base_url}/api/store/download/{urllib.parse.quote(file_id)}?token={urllib.parse.quote(str(r['unlock_token']))}"
    elif handle and file_id:
        dl_url = f"{base_url}/store/@{urllib.parse.quote(handle)}?unlocked=true&tx_ref={urllib.parse.quote(clean_tx)}&file_id={urllib.parse.quote(file_id)}"
    elif file_id:
        dl_url = f"{base_url}/api/store/download/{urllib.parse.quote(file_id)}?tx_ref={urllib.parse.quote(clean_tx)}"
    else:
        dl_url = f"{base_url}/dashboard?tab=transactions"

    created_raw = r.get("created_at")
    created_str = str(created_raw)[:19] + " UTC" if created_raw else datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    sent = send_buyer_invoice_email({
        "tx_ref": clean_tx,
        "created_at": created_str,
        "store_name": store_name,
        "store_handle": handle,
        "buyer_email": r.get("buyer_email") or "",
        "item_title": item_title,
        "item_meta": item_meta,
        "payment_provider": provider,
        "amount": float(r.get("amount") or 0.0),
        "currency": r.get("currency") or "USD",
        "coupon_code": r.get("coupon_code") or "",
        "status": r.get("status") or "paid",
        "download_url": dl_url,
        "delivery_access_url": str(r.get("delivery_access_url") or "").strip(),
        "delivery_notes": str(r.get("delivery_notes") or "").strip(),
        "sha256_hash": str(r.get("sha256_hash") or "").strip().lower(),
        "custom_receipt_message": custom_receipt_msg,
        "registered_mobile": str(r.get("live_registered_mobile") or "").strip(),
        "store_email": str(r.get("live_seller_email") or r.get("seller_email") or "").strip(),
    })

    # If atomic claim succeeded but Brevo failed transiently, release receipt_sent so retries can deliver it
    if claimed_atomic and not sent:
        try:
            conn2 = get_db()
            cur2 = conn2.cursor()
            cur2.execute("UPDATE store_leads_orders SET receipt_sent = FALSE WHERE tx_ref = %s", (clean_tx,))
            conn2.commit()
            conn2.close()
        except Exception:
            pass
    return sent


def _send_store_unlock_email_sync(
    buyer_email: str,
    product_title: str,
    download_url: str,
    store_name: str,
    amount_label: str,
    tx_ref: str,
) -> bool:
    """Backwards-compatible wrapper that routes through the Aurora Indigo HTML invoice sender."""
    return _send_invoice_for_tx_sync(tx_ref, force_resend=False)


def _extract_string_list(raw_val) -> list:
    """Safely parses a JSON array string, Python list, or scalar into trimmed non-empty strings."""
    if raw_val is None:
        return []
    if isinstance(raw_val, (list, tuple, set)):
        return [str(v).strip() for v in raw_val if str(v).strip()]
    if isinstance(raw_val, str):
        s = raw_val.strip()
        if not s:
            return []
        if s.startswith("["):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, list):
                    return [str(v).strip() for v in parsed if str(v).strip()]
            except Exception:
                return []
            return []
        if s.startswith("{"):
            return []
        return [s]
    s = str(raw_val).strip()
    return [s] if s else []


def _dedupe_strings(values, case_insensitive: bool = False) -> list:
    seen = set()
    out = []
    for v in values:
        sv = str(v or "").strip()
        if not sv:
            continue
        key = sv.lower() if case_insensitive else sv
        if key in seen:
            continue
        seen.add(key)
        out.append(sv)
    return out


def parse_promo_targets(row: dict) -> tuple:
    """
    Returns (target_file_ids, target_categories) from a store_coupons row.
    Prefers JSON array columns (target_file_ids, target_categories) and falls
    back cleanly to legacy single columns (target_file_id, target_category).
    """
    if not row:
        return [], []
    fids = _dedupe_strings(_extract_string_list(row.get("target_file_ids")), case_insensitive=False)
    if not fids:
        fids = _dedupe_strings(_extract_string_list(row.get("target_file_id")), case_insensitive=False)
    cats = _dedupe_strings(_extract_string_list(row.get("target_categories")), case_insensitive=True)
    if not cats:
        cats = _dedupe_strings(_extract_string_list(row.get("target_category")), case_insensitive=True)
    return fids, cats


def _batch_resolve_product_titles(cursor, file_ids: list) -> dict:
    """Resolves {str(file_id): title} in a single SQL query (zero N+1)."""
    clean_ids = _dedupe_strings(file_ids, case_insensitive=False)
    if not clean_ids:
        return {}
    cursor.execute(
        """
        SELECT id::text AS id_text, COALESCE(NULLIF(TRIM(product_title), ''), filename) AS title
        FROM drive_files
        WHERE id::text = ANY(%s::text[])
        """,
        (clean_ids,),
    )
    rows = cursor.fetchall() or []
    return {str(r["id_text"]): str(r.get("title") or "Untitled Product") for r in rows}


def _parse_coupon_expiry(raw_exp: str):
    cleaned = str(raw_exp or "").strip()
    if not cleaned:
        return None
    try:
        expires_at = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
        if getattr(expires_at, "tzinfo", None):
            expires_at = expires_at.astimezone(timezone.utc).replace(tzinfo=None)
        return expires_at.replace(hour=23, minute=59, second=59)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid expiry date format (use YYYY-MM-DD).")


def _validate_coupon_discount_and_uses(payload: dict) -> tuple:
    raw_pct = payload.get("discount_percent")
    if raw_pct is None or raw_pct == "":
        raw_pct = payload.get("discount_value")
    try:
        discount_percent = round(float(raw_pct or 0), 2)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid discount percentage.")
    if discount_percent <= 0 or discount_percent > 100:
        raise HTTPException(status_code=400, detail="Discount percent must be between 1 and 100.")
    try:
        max_uses = max(0, int(payload.get("max_uses") or 0))
    except Exception:
        max_uses = 0
    return discount_percent, max_uses


def _prepare_coupon_targets_for_write(cursor, uid: str, payload: dict) -> tuple:
    """
    Validates & normalizes scope_type + multi-target lists against drive_files ownership.
    Returns (scope_type, target_category, target_file_id, target_categories_json, target_file_ids_json, title_map).
    """
    scope_type = str(payload.get("scope_type") or "all").strip().lower()
    if scope_type not in ("all", "category", "product"):
        raise HTTPException(status_code=400, detail="Invalid promo scope. Choose all, category, or product.")

    if scope_type == "all":
        return "all", None, None, None, None, {}

    if scope_type == "category":
        raw_cats = _extract_string_list(payload.get("target_categories"))
        if not raw_cats:
            raw_cats = _extract_string_list(payload.get("target_category"))
        cats = _dedupe_strings([c[:120] for c in raw_cats], case_insensitive=True)
        if not cats:
            raise HTTPException(status_code=400, detail="Please select at least one category for this promo code.")
        legacy_cat = cats[0] if len(cats) == 1 else None
        return "category", legacy_cat, None, json.dumps(cats), None, {}

    # scope_type == "product"
    raw_fids = _extract_string_list(payload.get("target_file_ids"))
    if not raw_fids:
        raw_fids = _extract_string_list(payload.get("target_file_id"))
    fids = _dedupe_strings(raw_fids, case_insensitive=False)
    if not fids:
        raise HTTPException(status_code=400, detail="Please select at least one product for this promo code.")

    cursor.execute(
        """
        SELECT id::text AS id_text, COALESCE(NULLIF(TRIM(product_title), ''), filename) AS title
        FROM drive_files
        WHERE id::text = ANY(%s::text[]) AND user_id::text = %s::text
        """,
        (fids, uid),
    )
    owned_rows = cursor.fetchall() or []
    title_map = {str(r["id_text"]): str(r.get("title") or "Untitled Product") for r in owned_rows}
    missing = [fid for fid in fids if fid not in title_map]
    if missing:
        raise HTTPException(status_code=404, detail="One or more selected products were not found in your Vault.")

    legacy_fid = fids[0] if len(fids) == 1 else None
    return "product", None, legacy_fid, None, json.dumps(fids), title_map


def _serialize_coupon_row(row: dict, title_map: dict) -> dict:
    scope_type = str(row.get("scope_type") or "all").strip().lower()
    if scope_type not in ("all", "category", "product"):
        scope_type = "all"
    fids, cats = parse_promo_targets(row)
    if scope_type != "product":
        fids = []
    if scope_type != "category":
        cats = []
    prod_titles = [title_map.get(fid, "Selected Product") for fid in fids]
    legacy_fid = fids[0] if fids else ""
    legacy_title = prod_titles[0] if prod_titles else ""
    legacy_cat = cats[0] if cats else ""
    return {
        "id": row["id"],
        "code": row["code"],
        "discount_percent": float(row["discount_percent"]),
        "max_uses": int(row.get("max_uses") or 0),
        "used_count": int(row.get("used_count") or 0),
        "expires_at": str(row["expires_at"])[:10] if row.get("expires_at") else "",
        "is_active": bool(row.get("is_active", True)),
        "scope_type": scope_type,
        "target_category": legacy_cat,
        "target_categories": cats,
        "target_file_id": legacy_fid,
        "target_file_ids": fids,
        "target_product_title": legacy_title,
        "target_product_titles": prod_titles,
    }


def _lookup_valid_coupon(cursor, creator_user_id: str, raw_code: str) -> Optional[dict]:
    code = (raw_code or "").strip().upper()
    if not code:
        return None
    cursor.execute("""
        SELECT p.id, p.code, p.discount_percent, p.max_uses, p.used_count, p.expires_at, p.is_active,
               COALESCE(p.scope_type, 'all') AS scope_type,
               p.target_category,
               p.target_categories,
               p.target_file_id,
               p.target_file_ids
        FROM store_coupons p
        WHERE p.user_id::text = %s::text AND UPPER(p.code) = %s
        LIMIT 1
    """, (creator_user_id, code))
    row = cursor.fetchone()
    if not row:
        raise HTTPException(status_code=400, detail="Invalid promo code.")
    coupon = dict(row)
    if not coupon.get("is_active"):
        raise HTTPException(status_code=400, detail="This promo code is currently paused.")
    exp = coupon.get("expires_at")
    if exp:
        exp_naive = exp.astimezone(timezone.utc).replace(tzinfo=None) if getattr(exp, "tzinfo", None) else exp
        if exp_naive < datetime.utcnow():
            raise HTTPException(status_code=400, detail="This promo code has expired.")
    max_uses = int(coupon.get("max_uses") or 0)
    used_count = int(coupon.get("used_count") or 0)
    if max_uses > 0 and used_count >= max_uses:
        raise HTTPException(status_code=400, detail="This promo code has reached its usage limit.")
    fids, cats = parse_promo_targets(coupon)
    coupon["parsed_target_file_ids"] = fids
    coupon["parsed_target_categories"] = cats
    return coupon


def validate_promo_for_file(cursor, seller_id: str, promo_code: str, file_id: str) -> Optional[dict]:
    """
    Shared server-side promo validator enforcing active status, expiry, max uses,
    AND multi-target scope ('all', 'category', or 'product') against authoritative drive_files data.
    Never trusts client-supplied category or price.
    """
    code = (promo_code or "").strip().upper()
    if not code:
        return None
    coupon = _lookup_valid_coupon(cursor, seller_id, code)
    if not coupon:
        return None

    scope_type = str(coupon.get("scope_type") or "all").strip().lower()
    if scope_type not in ("all", "category", "product"):
        scope_type = "all"

    if scope_type == "product":
        target_fids = coupon.get("parsed_target_file_ids") or []
        if not target_fids or str(file_id).strip() not in target_fids:
            title_map = _batch_resolve_product_titles(cursor, target_fids)
            titles = [title_map.get(fid, "Selected Product") for fid in target_fids]
            if len(titles) in (1, 2):
                msg = f"Code {coupon['code']} is only valid for: {', '.join(titles)}."
            elif len(titles) >= 3:
                msg = f"Code {coupon['code']} is only valid for {len(titles)} selected products."
            else:
                msg = f"Code {coupon['code']} is not valid for this product."
            raise HTTPException(status_code=400, detail=msg)
    elif scope_type == "category":
        target_cats = coupon.get("parsed_target_categories") or []
        cursor.execute(
            "SELECT COALESCE(category, 'General') AS category FROM drive_files WHERE id::text = %s::text LIMIT 1",
            (str(file_id).strip(),),
        )
        prod_row = cursor.fetchone()
        prod_cat = str((prod_row or {}).get("category") or "").strip().lower()
        allowed_cats_lower = [c.strip().lower() for c in target_cats if c.strip()]
        if not allowed_cats_lower or prod_cat not in allowed_cats_lower:
            if target_cats:
                msg = f"Code {coupon['code']} is only valid for: {', '.join(target_cats)}."
            else:
                msg = f"Code {coupon['code']} is not valid for this category."
            raise HTTPException(status_code=400, detail=msg)

    return coupon


def _increment_coupon_atomic(cursor, coupon_id: int, creator_user_id: str) -> bool:
    cursor.execute("""
        UPDATE store_coupons
        SET used_count = used_count + 1
        WHERE id::text = %s::text AND user_id::text = %s::text AND (max_uses = 0 OR used_count < max_uses)
        RETURNING id
    """, (coupon_id, creator_user_id))
    return cursor.fetchone() is not None


def _compute_discounted_usd(base_price: float, coupon: Optional[dict]) -> float:
    base = max(0.0, round(float(base_price or 0.0), 2))
    if not coupon or base <= 0:
        return base
    pct = min(100.0, max(0.0, float(coupon.get("discount_percent") or 0.0)))
    return round(max(0.0, base * (1.0 - pct / 100.0)), 2)


# ----------------- Storefront Manager APIs (Authenticated & Scoped) -----------------
@app.get("/api/store/profile")
async def get_store_profile(request: Request, response: Response, user_id: Optional[str] = None, refresh: Optional[str] = None):
    response.headers["Cache-Control"] = "private, no-store"
    user_dict = _resolve_authenticated_store_user(request, user_id)
    uid = user_dict["user_id"]
    ident_keys = _user_ident_keys(user_dict, user_id or "")
    if _is_refresh_flag(refresh):
        invalidate_user_dashboard(ident_keys)
    ent_live = get_user_entitlements_by_id(uid)
    tier = ent_live["tier"]
    payout = _extract_creator_payout_summary(user_dict)

    conn = get_db()
    cursor = conn.cursor()
    try:
        expanded_emails = [k for k in ident_keys if "@" in k]
        if expanded_emails:
            try:
                cursor.execute(
                    "SELECT user_id, email FROM users WHERE LOWER(COALESCE(email, '')) = ANY(%s)",
                    (expanded_emails,),
                )
                for _ur in (cursor.fetchall() or []):
                    for _uk in (_ur.get("user_id"), _ur.get("email")):
                        _ks = str(_uk or "").strip().lower()
                        if _ks and _ks not in ident_keys:
                            ident_keys.append(_ks)
            except Exception:
                pass
        cursor.execute("SELECT * FROM creator_stores WHERE LOWER(user_id::text) = ANY(%s) ORDER BY updated_at DESC NULLS LAST LIMIT 1", (ident_keys,))
        store = cursor.fetchone()

        cursor.execute("""
            SELECT id, filename, file_type, size_bytes, created_at,
                   COALESCE(is_listed, FALSE) AS is_listed,
                   product_title, product_description,
                   COALESCE(category, 'General') AS category,
                   cover_image_url,
                   COALESCE(gallery_images_json, '[]') AS gallery_images_json,
                       COALESCE(product_photos_json, '[]') AS product_photos_json,
                   COALESCE(price_usd, 0.00) AS price_usd,
                   COALESCE(price_currency, 'USD') AS price_currency,
                   base_price,
                   COALESCE(is_free_lead_magnet, TRUE) AS is_free_lead_magnet,
                   COALESCE(sort_order, 0) AS sort_order,
                   COALESCE(product_type, 'file') AS product_type,
                   platform_tags,
                   version_label,
                   delivery_access_url,
                   delivery_notes,
                   sha256_hash,
                   COALESCE(max_downloads_per_buyer, 0) AS max_downloads_per_buyer,
                   COALESCE(download_link_expiry_hours, 168) AS download_link_expiry_hours,
                   COALESCE(require_esign_before_download, FALSE) AS require_esign_before_download,
                   esign_license_title,
                   esign_license_body,
                   COALESCE(is_physical, FALSE) AS is_physical,
                   ingredients, directions, safety_info, specifications,
                   manufacturer_note, manufacturer_banner_url,
                   COALESCE(extra_details_json, '[]') AS extra_details_json
            FROM drive_files
            WHERE LOWER(user_id::text) = ANY(%s)
            ORDER BY sort_order ASC, created_at DESC
        """, (ident_keys,))
        files = cursor.fetchall()

        cursor.execute("""
            SELECT p.id, p.code, p.discount_percent, p.max_uses, p.used_count, p.expires_at, p.is_active, p.created_at,
                   COALESCE(p.scope_type, 'all') AS scope_type,
                   p.target_category,
                   p.target_categories,
                   p.target_file_id,
                   p.target_file_ids
            FROM store_coupons p
            WHERE LOWER(p.user_id::text) = ANY(%s)
            ORDER BY p.created_at DESC
        """, (ident_keys,))
        coupons = cursor.fetchall() or []

        # Batch-resolve all targeted product IDs across all promos in ONE query (no N+1)
        all_promo_fids = []
        for _c in coupons:
            _fids, _ = parse_promo_targets(_c)
            all_promo_fids.extend(_fids)
        promo_title_map = _batch_resolve_product_titles(cursor, all_promo_fids)

        cursor.execute("""
            SELECT COUNT(*) AS total_orders,
                   COUNT(*) FILTER (WHERE LOWER(COALESCE(gateway, 'free')) = 'free' AND LOWER(COALESCE(status, '')) IN ('completed', 'paid', 'unlocked')) AS total_leads,
                   COUNT(*) FILTER (WHERE LOWER(COALESCE(gateway, 'free')) != 'free' AND LOWER(COALESCE(status, '')) IN ('completed', 'paid', 'unlocked')) AS paid_orders,
                   COALESCE(SUM(CASE WHEN UPPER(COALESCE(currency, 'USD')) = 'USD' AND LOWER(COALESCE(status, '')) IN ('completed', 'paid', 'unlocked') THEN amount ELSE 0 END), 0) AS revenue_usd,
                   COALESCE(SUM(CASE WHEN UPPER(COALESCE(currency, 'USD')) = 'INR' AND LOWER(COALESCE(status, '')) IN ('completed', 'paid', 'unlocked') THEN amount ELSE 0 END), 0) AS revenue_inr
            FROM store_leads_orders
            WHERE LOWER(creator_user_id::text) = ANY(%s)
               OR LOWER(COALESCE(seller_id, '')) = ANY(%s)
               OR LOWER(COALESCE(seller_email, '')) = ANY(%s)
        """, (ident_keys, ident_keys, ident_keys))
        stats = cursor.fetchone() or {}
    finally:
        conn.close()

    store_data = None
    if store:
        store_data = {
            "handle": store["handle"],
            "display_name": store.get("display_name") or "",
            "headline": store.get("headline") or "",
            "bio": store.get("bio") or "",
            "banner_url": store.get("banner_url") or "",
            "banner_media_type": str(store.get("banner_media_type") or "image").strip().lower(),
            "banner_video_url": store.get("banner_video_url") or "",
            "external_website_url": store.get("external_website_url") or "",
            "is_published": bool(store.get("is_published", False)),
            "custom_domain": store.get("custom_domain") or "",
            "meta_pixel_id": store.get("meta_pixel_id") or "",
            "ga4_measurement_id": store.get("ga4_measurement_id") or "",
            "tiktok_pixel_id": store.get("tiktok_pixel_id") or "",
            "registered_mobile": store.get("registered_mobile") or "",
            "seller_kyc_status": str(store.get("seller_kyc_status") or "unverified"),
            "verified_deliveries_count": int(store.get("verified_deliveries_count") or 0),
            "store_frozen": bool(store.get("store_frozen", False)),
            "active_since": (str(store.get("created_at") or "")[:7] if store.get("created_at") else ""),
            "delivery_conditions": store.get("delivery_conditions") or "",
            "store_country_code": resolve_country_code(store.get("store_country_code")) or "",
            "store_country_name": get_country_name(store.get("store_country_code")) if resolve_country_code(store.get("store_country_code")) else "",
            "store_default_currency": get_country_default_currency(store.get("store_country_code")) if resolve_country_code(store.get("store_country_code")) else "USD",
            **_resolve_storefront_appearance(dict(store)),
            "updated_at": str(store.get("updated_at") or "")[:19],
        }

    plan_obj = serialize_entitlements_payload(ent_live)
    return {
        "user_id": uid,
        "tier": plan_obj["tier"],
        "plan": plan_obj,
        "entitlements": plan_obj,
        "is_pro_whitelabel": plan_obj["features"].get("white_label", False),
        "features": plan_obj["features"],
        "limits": plan_obj["limits"],
        "branding": {
            "brand_title": user_dict.get("brand_title") or "",
            "brand_logo_url": user_dict.get("brand_logo_url") or "",
            "brand_accent_color": user_dict.get("brand_accent_color") or "#6366f1",
        },
        "payout": payout,
        "store": store_data,
        "inr_rate": _get_live_inr_rate(),
        "currency_rates": get_currency_rates_per_usd(),
        "products": [
            {
                "id": str(f["id"]),
                "filename": f["filename"],
                "file_type": f.get("file_type") or "",
                "ext": _extract_file_ext(f["filename"]),
                "size_bytes": int(f.get("size_bytes") or 0),
                "size_label": _format_file_size(f.get("size_bytes") or 0),
                "is_listed": bool(f.get("is_listed", False)),
                "product_title": f.get("product_title") or f["filename"],
                "product_description": f.get("product_description") or "",
                "category": f.get("category") or "General",
                "cover_image_url": f.get("cover_image_url") or "",
                "gallery_images": _parse_gallery_images(f.get("gallery_images_json")),
                "product_photos": _parse_product_photos(f.get("product_photos_json"), max_items=5),
                "price_currency": _extract_product_pricing(f)[0],
                "base_price": _extract_product_pricing(f)[1],
                "price_usd": _extract_product_pricing(f)[2],
                "native_label": "FREE ($0)" if _extract_product_pricing(f)[3] else _format_money_label(_extract_product_pricing(f)[1], _extract_product_pricing(f)[0]),
                "is_free_lead_magnet": _extract_product_pricing(f)[3],
                "sort_order": int(f.get("sort_order") or 0),
                "product_type": str(f.get("product_type") or "file").strip().lower(),
                "platform_tags": str(f.get("platform_tags") or "").strip(),
                "version_label": str(f.get("version_label") or "").strip(),
                "delivery_access_url": str(f.get("delivery_access_url") or "").strip(),
                "delivery_notes": str(f.get("delivery_notes") or "").strip(),
                "sha256_hash": str(f.get("sha256_hash") or "").strip().lower(),
                "max_downloads_per_buyer": int(f.get("max_downloads_per_buyer") or 0),
                "download_link_expiry_hours": int(f.get("download_link_expiry_hours") or 168),
                "require_esign_before_download": bool(f.get("require_esign_before_download", False)),
                "esign_license_title": str(f.get("esign_license_title") or "").strip(),
                "esign_license_body": str(f.get("esign_license_body") or "").strip(),
                "is_physical": bool(f.get("is_physical", False)),
                "ingredients": str(f.get("ingredients") or ""),
                "directions": str(f.get("directions") or ""),
                "safety_info": str(f.get("safety_info") or ""),
                "specifications": str(f.get("specifications") or ""),
                "manufacturer_note": str(f.get("manufacturer_note") or ""),
                "manufacturer_banner_url": str(f.get("manufacturer_banner_url") or ""),
                "extra_details": _parse_extra_details(f.get("extra_details_json")),
            }
            for f in files
        ],
        "coupons": [_serialize_coupon_row(dict(c), promo_title_map) for c in coupons],
        "stats": {
            "total_orders": int(stats.get("total_orders") or 0),
            "total_leads": int(stats.get("total_leads") or 0),
            "paid_orders": int(stats.get("paid_orders") or 0),
            "revenue_usd": round(float(stats.get("revenue_usd") or 0.0), 2),
            "revenue_inr": round(float(stats.get("revenue_inr") or 0.0), 2),
        },
    }


@app.post("/api/store/profile")
async def save_store_profile(request: Request, payload: dict):
    user_dict = _resolve_authenticated_store_user(request, payload.get("user_id"))
    uid = user_dict["user_id"]
    ident_keys = _user_ident_keys(user_dict, payload.get("user_id") or "")

    handle = _validate_store_handle(payload.get("handle") or "")
    display_name = str(payload.get("display_name") or "").strip()[:120]
    headline = str(payload.get("headline") or "").strip()[:180]
    bio = str(payload.get("bio") or "").strip()[:1500]
    banner_url = _sanitize_external_url(payload.get("banner_url"))
    if banner_url and not _is_zephyr_hosted_url(banner_url):
        try:
            _imp = await asyncio.to_thread(import_external_image_to_r2, uid, banner_url)
            if _imp and _imp.get("url"):
                banner_url = _imp["url"]
        except Exception as _imp_err:
            print(f"[BANNER AUTO-IMPORT NOTICE]: {_imp_err}", flush=True)
    external_website_url = _sanitize_external_url(payload.get("external_website_url"))
    is_published = bool(payload.get("is_published", False))
    has_reg_mobile = "registered_mobile" in payload
    registered_mobile = _validate_phone_number(payload.get("registered_mobile") or "", required=False) if has_reg_mobile else None
    has_deliv_cond = "delivery_conditions" in payload
    delivery_conditions = str(payload.get("delivery_conditions") or "").strip()[:4000] if has_deliv_cond else None
    has_store_country = "store_country_code" in payload
    store_country_code_val = None
    if has_store_country:
        _raw_scc = str(payload.get("store_country_code") or "").strip()
        if _raw_scc:
            _resolved_scc = resolve_country_code(_raw_scc)
            if not _resolved_scc:
                raise HTTPException(status_code=400, detail="Please select a valid ISO-2 Store Home Country.")
            store_country_code_val = _resolved_scc
        else:
            store_country_code_val = None

    has_header_bg = "header_bg_color" in payload
    header_bg_val = _normalize_hex_color(payload.get("header_bg_color"), "Upper Navbar color") if has_header_bg else None

    has_hero_text = "hero_text_color" in payload
    hero_text_val = _normalize_hex_color(payload.get("hero_text_color"), "Hero Text color") if has_hero_text else None

    has_page_bg_mode = "page_bg_mode" in payload
    page_bg_mode_val = None
    if has_page_bg_mode:
        _pm = str(payload.get("page_bg_mode") or "default").strip().lower()
        if _pm not in ALLOWED_PAGE_BG_MODES:
            raise HTTPException(status_code=400, detail="Invalid page background mode.")
        page_bg_mode_val = _pm

    has_page_bg_preset = "page_bg_preset" in payload
    page_bg_preset_val = None
    if has_page_bg_preset:
        _pp = str(payload.get("page_bg_preset") or "default").strip().lower()
        if _pp not in ALLOWED_PAGE_BG_PRESETS:
            raise HTTPException(status_code=400, detail="Invalid page background preset.")
        page_bg_preset_val = _pp

    has_page_bg_color = "page_bg_color" in payload
    page_bg_color_val = _normalize_hex_color(payload.get("page_bg_color"), "Page background color") if has_page_bg_color else None

    has_page_bg_image = "page_bg_image_url" in payload
    page_bg_image_val = None
    if has_page_bg_image:
        page_bg_image_val = _sanitize_external_url(payload.get("page_bg_image_url"))
        if page_bg_image_val and not _is_zephyr_hosted_url(page_bg_image_val):
            try:
                _bg_imp = await asyncio.to_thread(import_external_image_to_r2, uid, page_bg_image_val)
                if _bg_imp and _bg_imp.get("url"):
                    page_bg_image_val = _bg_imp["url"]
            except Exception as _bg_imp_err:
                print(f"[PAGE BG AUTO-IMPORT NOTICE]: {_bg_imp_err}", flush=True)

    has_page_bg_overlay = "page_bg_overlay" in payload
    page_bg_overlay_val = None
    if has_page_bg_overlay:
        try:
            page_bg_overlay_val = max(0, min(80, int(round(float(payload.get("page_bg_overlay") or 0)))))
        except Exception:
            raise HTTPException(status_code=400, detail="Background overlay must be a number between 0 and 80.")

    banner_media_type = str(payload.get("banner_media_type") or "image").strip().lower()
    if banner_media_type not in ("image", "video"):
        banner_media_type = "image"
    banner_video_url = _sanitize_external_url(payload.get("banner_video_url"))
    if banner_media_type == "video" or banner_video_url:
        if banner_media_type == "video":
            require_plan_tier(user_dict, "plus", "Video Storefront Banners")
        elif banner_video_url and not has_plan_tier(user_dict, "plus"):
            banner_video_url = ""
    if banner_video_url and not (
        banner_video_url.startswith("/api/media/public/")
        or banner_video_url.startswith("/api/storefront/banner-video/")
        or banner_video_url.startswith("/api/storefront/banner-video-file/")
        or re.search(r"\.(mp4|webm)(\?.*)?$", banner_video_url, re.I)
        or "r2.dev" in banner_video_url.lower()
        or "cloudflarestorage.com" in banner_video_url.lower()
    ):
        raise HTTPException(status_code=400, detail="Banner video URL must be a direct .mp4, .webm, or Zephyr R2 video link.")

    extracted_video_key = _extract_storefront_video_key(banner_video_url) if banner_video_url else ""

    conn = get_db()
    cursor = conn.cursor()
    old_handle = None
    try:
        cursor.execute(
            "SELECT user_id FROM creator_stores WHERE LOWER(handle) = %s AND NOT (LOWER(user_id::text) = ANY(%s)) LIMIT 1",
            (handle, ident_keys)
        )
        if cursor.fetchone():
            raise HTTPException(status_code=409, detail=f"@{handle} is already claimed by another creator.")

        cursor.execute("SELECT handle, banner_video_key FROM creator_stores WHERE LOWER(user_id::text) = ANY(%s) ORDER BY updated_at DESC NULLS LAST LIMIT 1", (ident_keys,))
        prev_row = cursor.fetchone()
        existing_video_key = ""
        if prev_row:
            if prev_row.get("handle"):
                old_handle = prev_row["handle"]
            existing_video_key = str(prev_row.get("banner_video_key") or "").strip()

        final_video_key = extracted_video_key or (
            existing_video_key if banner_video_url.startswith("/api/storefront/banner-video/") else ""
        )
        if banner_video_url and extracted_video_key:
            banner_video_url = f"/api/storefront/banner-video/{handle}"

        cursor.execute("""
            INSERT INTO creator_stores (
                user_id, handle, display_name, headline, bio,
                banner_url, banner_media_type, banner_video_url, banner_video_key,
                external_website_url, is_published, registered_mobile, delivery_conditions, store_country_code,
                header_bg_color, hero_text_color, page_bg_mode, page_bg_preset, page_bg_color, page_bg_image_url, page_bg_overlay,
                updated_at
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, CURRENT_TIMESTAMP)
            ON CONFLICT (user_id) DO UPDATE SET
                handle = EXCLUDED.handle,
                display_name = EXCLUDED.display_name,
                headline = EXCLUDED.headline,
                bio = EXCLUDED.bio,
                banner_url = EXCLUDED.banner_url,
                banner_media_type = EXCLUDED.banner_media_type,
                banner_video_url = EXCLUDED.banner_video_url,
                banner_video_key = EXCLUDED.banner_video_key,
                external_website_url = EXCLUDED.external_website_url,
                is_published = EXCLUDED.is_published,
                registered_mobile = CASE WHEN %s THEN EXCLUDED.registered_mobile ELSE creator_stores.registered_mobile END,
                delivery_conditions = CASE WHEN %s THEN EXCLUDED.delivery_conditions ELSE creator_stores.delivery_conditions END,
                store_country_code = CASE WHEN %s THEN EXCLUDED.store_country_code ELSE creator_stores.store_country_code END,
                header_bg_color = CASE WHEN %s THEN EXCLUDED.header_bg_color ELSE creator_stores.header_bg_color END,
                hero_text_color = CASE WHEN %s THEN EXCLUDED.hero_text_color ELSE creator_stores.hero_text_color END,
                page_bg_mode = CASE WHEN %s THEN EXCLUDED.page_bg_mode ELSE creator_stores.page_bg_mode END,
                page_bg_preset = CASE WHEN %s THEN EXCLUDED.page_bg_preset ELSE creator_stores.page_bg_preset END,
                page_bg_color = CASE WHEN %s THEN EXCLUDED.page_bg_color ELSE creator_stores.page_bg_color END,
                page_bg_image_url = CASE WHEN %s THEN EXCLUDED.page_bg_image_url ELSE creator_stores.page_bg_image_url END,
                page_bg_overlay = CASE WHEN %s THEN EXCLUDED.page_bg_overlay ELSE creator_stores.page_bg_overlay END,
                updated_at = CURRENT_TIMESTAMP
            RETURNING handle, display_name, headline, bio, banner_url, banner_media_type, banner_video_url, banner_video_key, external_website_url, is_published, custom_domain, meta_pixel_id, ga4_measurement_id, tiktok_pixel_id, registered_mobile, delivery_conditions, store_country_code, header_bg_color, hero_text_color, page_bg_mode, page_bg_preset, page_bg_color, page_bg_image_url, page_bg_overlay
        """, (
            uid, handle, display_name, headline, bio, banner_url, banner_media_type, banner_video_url, final_video_key or None,
            external_website_url, is_published, registered_mobile, delivery_conditions, store_country_code_val,
            header_bg_val or "", hero_text_val or "", page_bg_mode_val or "default", page_bg_preset_val or "default", page_bg_color_val or "", page_bg_image_val or "", 20 if page_bg_overlay_val is None else page_bg_overlay_val,
            has_reg_mobile, has_deliv_cond, has_store_country,
            has_header_bg, has_hero_text, has_page_bg_mode, has_page_bg_preset, has_page_bg_color, has_page_bg_image, has_page_bg_overlay,
        ))
        saved = cursor.fetchone()
        if has_store_country:
            try:
                cursor.execute(
                    """
                    INSERT INTO store_account_settings (user_id, store_country_code, updated_at)
                    VALUES (%s, %s, CURRENT_TIMESTAMP)
                    ON CONFLICT (user_id) DO UPDATE SET
                        store_country_code = EXCLUDED.store_country_code,
                        updated_at = CURRENT_TIMESTAMP
                    """,
                    (uid, store_country_code_val),
                )
            except Exception as _sync_cc_err:
                print(f"[STORE COUNTRY SYNC NOTICE]: {_sync_cc_err}", flush=True)
        conn.commit()
    except HTTPException:
        conn.rollback()
        raise
    except Exception as e:
        conn.rollback()
        raise HTTPException(status_code=500, detail=f"Failed to save store profile: {str(e)}")
    finally:
        conn.close()

    _invalidate_store_cache_by_handle(old_handle)
    _invalidate_store_cache_by_handle(saved["handle"])

    base_url = _get_public_base_url(request)
    return {
        "success": True,
        "store": {
            "handle": saved["handle"],
            "display_name": saved.get("display_name") or "",
            "headline": saved.get("headline") or "",
            "bio": saved.get("bio") or "",
            "banner_url": saved.get("banner_url") or "",
            "banner_media_type": saved.get("banner_media_type") or "image",
            "banner_video_url": saved.get("banner_video_url") or "",
            "external_website_url": saved.get("external_website_url") or "",
            "is_published": bool(saved.get("is_published", False)),
            "custom_domain": saved.get("custom_domain") or "",
            "meta_pixel_id": saved.get("meta_pixel_id") or "",
            "ga4_measurement_id": saved.get("ga4_measurement_id") or "",
            "tiktok_pixel_id": saved.get("tiktok_pixel_id") or "",
            "registered_mobile": saved.get("registered_mobile") or "",
            "delivery_conditions": saved.get("delivery_conditions") or "",
            "store_country_code": resolve_country_code(saved.get("store_country_code")) or "",
            "store_country_name": get_country_name(saved.get("store_country_code")) if resolve_country_code(saved.get("store_country_code")) else "",
            "store_default_currency": get_country_default_currency(saved.get("store_country_code")) if resolve_country_code(saved.get("store_country_code")) else "USD",
            **_resolve_storefront_appearance(dict(saved)),
        },
        "store_url": f"{base_url}/store/@{saved['handle']}",
    }


@app.post("/api/store/product/{file_id}")
async def update_store_product(file_id: str, request: Request, payload: dict):
    user_dict = _resolve_authenticated_store_user(request, payload.get("user_id"))
    uid = user_dict["user_id"]
    ident_keys = _user_ident_keys(user_dict, payload.get("user_id") or "")

    is_listed = bool(payload.get("is_listed", False))
    product_title = str(payload.get("product_title") or "").strip()[:180]
    product_description = str(payload.get("product_description") or "").strip()[:2000]
    category = str(payload.get("category") or "General").strip()[:60] or "General"
    cover_image_url = _sanitize_external_url(payload.get("cover_image_url"))
    if cover_image_url and not _is_zephyr_hosted_url(cover_image_url):
        try:
            _imp = await asyncio.to_thread(import_external_image_to_r2, uid, cover_image_url)
            if _imp and _imp.get("url"):
                cover_image_url = _imp["url"]
        except Exception as _imp_err:
            print(f"[COVER AUTO-IMPORT NOTICE]: {_imp_err}", flush=True)

    _has_gallery_in_payload = "gallery_images" in payload
    _cleaned_gallery_images = None
    if _has_gallery_in_payload:
        _raw_g = _parse_gallery_images(payload.get("gallery_images"), max_items=6)
        _dedup_g = []
        _seen_g = {cover_image_url} if cover_image_url else set()
        for _gurl in _raw_g:
            _resolved = _gurl
            if _resolved and not _is_zephyr_hosted_url(_resolved):
                try:
                    _gimp = await asyncio.to_thread(import_external_image_to_r2, uid, _resolved)
                    if _gimp and _gimp.get("url"):
                        _resolved = _gimp["url"]
                except Exception as _gimp_err:
                    print(f"[GALLERY AUTO-IMPORT NOTICE]: {_gimp_err}", flush=True)
            if _resolved and _resolved not in _seen_g:
                _seen_g.add(_resolved)
                _dedup_g.append(_resolved)
            if len(_dedup_g) >= 6:
                break
        _cleaned_gallery_images = _dedup_g
    is_free = bool(payload.get("is_free_lead_magnet", False))
    raw_currency = str(payload.get("price_currency") or "USD").strip().upper()
    if raw_currency not in ALLOWED_STORE_CURRENCIES:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported currency '{raw_currency}'. Supported: INR (Cashfree) + 21 global PayPal currencies.",
        )

    raw_price_input = payload.get("base_price")
    if raw_price_input is None or raw_price_input == "":
        raw_price_input = payload.get("price_usd")
    try:
        base_price = _round_currency_amount(max(0.0, float(raw_price_input or 0.0)), raw_currency)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid price value.")
    try:
        sort_order = int(payload.get("sort_order") or 0)
    except Exception:
        sort_order = 0

    _allowed_product_types = {"file", "software", "game", "os_image", "video", "web_app", "archive"}
    product_type = str(payload.get("product_type") or "file").strip().lower()
    if product_type not in _allowed_product_types:
        product_type = "file"
    platform_tags = str(payload.get("platform_tags") or "").strip()[:160]
    version_label = str(payload.get("version_label") or "").strip()[:40]
    delivery_access_url = _sanitize_external_url(payload.get("delivery_access_url"))
    delivery_notes = str(payload.get("delivery_notes") or "").strip()[:4000]
    raw_sha256 = re.sub(r"\s+", "", str(payload.get("sha256_hash") or "")).lower()
    if raw_sha256 and not re.fullmatch(r"[0-9a-f]{64}", raw_sha256):
        raise HTTPException(status_code=400, detail="SHA-256 hash must be exactly 64 hexadecimal characters (or leave blank).")
    sha256_hash = raw_sha256

    # Anti-Piracy Download Guard (Micro+) & Commercial E-Sign License (Pro)
    try:
        max_downloads_per_buyer = max(0, min(1000, int(payload.get("max_downloads_per_buyer") or 0)))
    except Exception:
        max_downloads_per_buyer = 0
    try:
        download_link_expiry_hours = max(0, min(8760, int(payload.get("download_link_expiry_hours") if payload.get("download_link_expiry_hours") not in (None, "") else 168)))
    except Exception:
        download_link_expiry_hours = 168
    require_esign_before_download = bool(payload.get("require_esign_before_download", False))
    esign_license_title = str(payload.get("esign_license_title") or "").strip()[:180]
    esign_license_body = str(payload.get("esign_license_body") or "").strip()[:6000]
    is_physical = bool(payload.get("is_physical", False))
    ingredients = str(payload.get("ingredients") or "").strip()[:5000]
    directions = str(payload.get("directions") or "").strip()[:5000]
    safety_info = str(payload.get("safety_info") or "").strip()[:5000]
    specifications = str(payload.get("specifications") or "").strip()[:5000]
    manufacturer_note = str(payload.get("manufacturer_note") or "").strip()[:5000]
    manufacturer_banner_url = _sanitize_external_url(payload.get("manufacturer_banner_url"))
    if manufacturer_banner_url and not _is_zephyr_hosted_url(manufacturer_banner_url):
        try:
            _mimp = await asyncio.to_thread(import_external_image_to_r2, uid, manufacturer_banner_url)
            if _mimp and _mimp.get("url"):
                manufacturer_banner_url = _mimp["url"]
        except Exception as _mimp_err:
            print(f"[MFG BANNER AUTO-IMPORT NOTICE]: {_mimp_err}", flush=True)
    extra_details_list = _parse_extra_details(payload.get("extra_details"), max_items=25)
    extra_details_json = json.dumps(extra_details_list)

    if max_downloads_per_buyer > 0:
        require_feature(uid, "download_guard", "Download Limit Anti-Piracy Guard")
    if require_esign_before_download:
        require_feature(uid, "commercial_esign", "Commercial License E-Sign Gate")
    if is_listed:
        conn_cnt = get_db()
        try:
            cur_cnt = conn_cnt.cursor()
            cur_cnt.execute(
                "SELECT COUNT(*) AS cnt FROM drive_files WHERE LOWER(user_id::text) = ANY(%s) AND COALESCE(is_listed, FALSE) = TRUE AND id::text != %s::text",
                (ident_keys, str(file_id)),
            )
            cur_listed = int((cur_cnt.fetchone() or {}).get("cnt") or 0)
        finally:
            conn_cnt.close()
        require_limit(uid, "max_published_products", cur_listed + 1, "Published Storefront Products")

    rates = await asyncio.to_thread(get_currency_rates_per_usd)
    if is_free or base_price <= 0.0:
        is_free = True
        base_price = 0.0
        price_usd = 0.0
    else:
        if raw_currency == "INR":
            # Split minimum: INR allows ANY paid price >= ₹1.00 (no $1.00 USD restriction)
            if base_price < 1.0:
                raise HTTPException(
                    status_code=400,
                    detail="Paid INR minimum price is ₹1.00 (or select $0 Free Lead Magnet).",
                )
            price_usd = round(_convert_between_currencies(base_price, "INR", "USD", rates), 2)
        elif raw_currency == "USD":
            if base_price < 1.0:
                raise HTTPException(
                    status_code=400,
                    detail="Paid USD minimum price is $1.00 USD (or select $0 Free Lead Magnet).",
                )
            price_usd = round(base_price, 2)
        else:
            price_usd = round(_convert_between_currencies(base_price, raw_currency, "USD", rates), 2)
            if price_usd < 1.0:
                raise HTTPException(
                    status_code=400,
                    detail="Paid PayPal listings require at least $1.00 USD equivalent (or select $0 Free Lead Magnet).",
                )

        payout = _extract_creator_payout_summary(user_dict)
        if is_listed:
            require_feature(uid, "paid_storefront", "Paid Storefront Products")
        if is_listed and not payout["payout_connected"]:
            raise HTTPException(
                status_code=400,
                detail="Connect a verified PayPal or Cashfree payout account in the Escrow panel before publishing paid products."
            )

    conn = get_db()
    cursor = conn.cursor()
    was_listed_before = False
    try:
        cursor.execute(
            "SELECT id, filename, COALESCE(is_listed, FALSE) AS is_listed, COALESCE(gallery_images_json, '[]') AS gallery_images_json, COALESCE(product_photos_json, '[]') AS product_photos_json, COALESCE(cover_image_url, '') AS cover_image_url FROM drive_files WHERE id::text = %s::text AND LOWER(user_id::text) = ANY(%s) LIMIT 1",
            (file_id, ident_keys)
        )
        existing = cursor.fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Vault file not found or not owned by your account.")
        was_listed_before = bool(existing.get("is_listed", False))
        # Trust & Safety: check banned_identities & KYC gate for NEW physical listings
        cursor.execute(
            """
            SELECT registered_mobile, COALESCE(seller_kyc_status, 'unverified') AS seller_kyc_status,
                   COALESCE(seller_phone_verified, FALSE) AS seller_phone_verified,
                   COALESCE(seller_id_hash, '') AS seller_id_hash,
                   COALESCE(store_frozen, FALSE) AS store_frozen
            FROM creator_stores WHERE LOWER(user_id::text) = ANY(%s) LIMIT 1
            """,
            (ident_keys,),
        )
        _ts_store = dict(cursor.fetchone() or {})
        _banned_hit = is_identity_banned(
            cursor,
            email=str(user_dict.get("email") or ""),
            phone=str(_ts_store.get("registered_mobile") or ""),
            upi=str(user_dict.get("cashfree_upi") or user_dict.get("upi_id") or ""),
            paypal=str(user_dict.get("paypal_email") or ""),
            id_hash=str(_ts_store.get("seller_id_hash") or ""),
        )
        if _banned_hit:
            raise HTTPException(status_code=403, detail="This merchant account is restricted from publishing listings.")
        if _ts_store.get("store_frozen") and is_listed:
            raise HTTPException(status_code=403, detail="This store is temporarily paused pending verification.")
        if is_physical and is_listed and not was_listed_before:
            if REQUIRE_APPROVED_KYC_FOR_PHYSICAL and (
                not _ts_store.get("seller_phone_verified") or _ts_store.get("seller_kyc_status") != "verified"
            ):
                raise HTTPException(
                    status_code=403,
                    detail="Complete Seller Verification (verified mobile + approved KYC) in Account Settings before publishing new physical products.",
                )
        final_gallery_images = _cleaned_gallery_images if _cleaned_gallery_images is not None else _parse_gallery_images(existing.get("gallery_images_json"), max_items=6)
        final_product_photos = _parse_product_photos(existing.get("product_photos_json"), max_items=5)
        if is_physical:
            if "product_photos" in payload:
                raw_pp_in = payload.get("product_photos")
                if not isinstance(raw_pp_in, list):
                    raise HTTPException(status_code=400, detail="Physical products require at least 1 product photo.")
                raw_pp_nonempty = [str(x or "").strip() for x in raw_pp_in if str(x or "").strip()]
                if len(raw_pp_nonempty) < 1:
                    raise HTTPException(status_code=400, detail="Physical products require at least 1 product photo.")
                if len(raw_pp_nonempty) > 5:
                    raise HTTPException(status_code=400, detail="You can upload a maximum of 5 product photos.")
                validated_pp = []
                seen_pp = set()
                for _pu in raw_pp_nonempty:
                    _clean_pu = _is_valid_product_photo_url(_pu)
                    if not _clean_pu:
                        raise HTTPException(status_code=400, detail="Only valid .jpg, .jpeg, .png, or .webp product photo URLs are allowed.")
                    if _clean_pu not in seen_pp:
                        seen_pp.add(_clean_pu)
                        validated_pp.append(_clean_pu)
                if len(validated_pp) < 1:
                    raise HTTPException(status_code=400, detail="Physical products require at least 1 product photo.")
                if len(validated_pp) > 5:
                    raise HTTPException(status_code=400, detail="You can upload a maximum of 5 product photos.")
                final_product_photos = validated_pp
            else:
                if not final_product_photos:
                    raise HTTPException(status_code=400, detail="Physical products require at least 1 product photo.")
            # Use photo #1 as primary storefront card & cart cover image and sync gallery
            cover_image_url = final_product_photos[0]
            final_gallery_images = list(final_product_photos)
        final_product_photos_json = json.dumps(final_product_photos)
        final_gallery_json = json.dumps(final_gallery_images)

        final_title = product_title or existing["filename"]
        cursor.execute("""
            UPDATE drive_files
            SET is_listed = %s,
                product_title = %s,
                product_description = %s,
                category = %s,
                cover_image_url = %s,
                gallery_images_json = %s,
                product_photos_json = %s,
                price_usd = %s,
                price_currency = %s,
                base_price = %s,
                is_free_lead_magnet = %s,
                sort_order = %s,
                product_type = %s,
                platform_tags = %s,
                version_label = %s,
                delivery_access_url = %s,
                delivery_notes = %s,
                sha256_hash = %s,
                max_downloads_per_buyer = %s,
                download_link_expiry_hours = %s,
                require_esign_before_download = %s,
                esign_license_title = %s,
                esign_license_body = %s,
                is_physical = %s,
                ingredients = %s,
                directions = %s,
                safety_info = %s,
                specifications = %s,
                manufacturer_note = %s,
                manufacturer_banner_url = %s,
                extra_details_json = %s
            WHERE id::text = %s::text AND LOWER(user_id::text) = ANY(%s)
        """, (
            is_listed, final_title, product_description, category,
            cover_image_url, final_gallery_json, final_product_photos_json, price_usd, raw_currency, base_price, is_free, sort_order,
            product_type, platform_tags, version_label, delivery_access_url, delivery_notes, sha256_hash,
            max_downloads_per_buyer, download_link_expiry_hours, require_esign_before_download, esign_license_title, esign_license_body,
            is_physical,
            ingredients, directions, safety_info, specifications,
            manufacturer_note, manufacturer_banner_url, extra_details_json,
            file_id, ident_keys
        ))
        conn.commit()
    except HTTPException:
        conn.rollback()
        raise
    except Exception as e:
        conn.rollback()
        raise HTTPException(status_code=500, detail=f"Failed to update product: {str(e)}")
    finally:
        conn.close()

    await asyncio.to_thread(_invalidate_store_cache_by_user, uid)
    try:
        _wh_ev = "product.created" if (is_listed and not was_listed_before) else "product.updated"
        emit_webhook_event(get_db, uid, _wh_ev, {
            "product_id": str(file_id),
            "title": final_title,
            "category": category,
            "is_listed": is_listed,
            "is_free": is_free,
            "price": float(base_price),
            "currency": raw_currency,
            "product_type": product_type,
        })
    except Exception:
        pass

    return {
        "success": True,
        "product": {
            "id": file_id,
            "is_listed": is_listed,
            "product_title": final_title,
            "product_description": product_description,
            "category": category,
            "cover_image_url": cover_image_url,
            "gallery_images": final_gallery_images,
            "price_currency": raw_currency,
            "base_price": float(base_price),
            "price_usd": float(price_usd),
            "native_label": "FREE ($0)" if is_free else _format_money_label(base_price, raw_currency),
            "is_free_lead_magnet": is_free,
            "sort_order": sort_order,
            "product_type": product_type,
            "platform_tags": platform_tags,
            "version_label": version_label,
            "delivery_access_url": delivery_access_url,
            "delivery_notes": delivery_notes,
            "sha256_hash": sha256_hash,
            "max_downloads_per_buyer": max_downloads_per_buyer,
            "download_link_expiry_hours": download_link_expiry_hours,
            "require_esign_before_download": require_esign_before_download,
            "esign_license_title": esign_license_title,
            "esign_license_body": esign_license_body,
            "is_physical": is_physical,
            "ingredients": ingredients,
            "directions": directions,
            "safety_info": safety_info,
            "specifications": specifications,
            "manufacturer_note": manufacturer_note,
            "manufacturer_banner_url": manufacturer_banner_url,
            "extra_details": extra_details_list,
        }
    }


@app.post("/api/storefront/unpublish/{file_id}")
async def unpublish_storefront_product(file_id: str, request: Request):
    """
    Instantly removes a Vault file from the creator's public storefront (/store/@handle)
    and embed cards while preserving the file, saved metadata, and all order history.
    """
    explicit_uid = request.query_params.get("user_id")
    if not explicit_uid:
        try:
            body = await request.json()
            if isinstance(body, dict):
                explicit_uid = body.get("user_id")
        except Exception:
            explicit_uid = None

    user_dict = _resolve_authenticated_store_user(request, explicit_uid)
    uid = str(user_dict["user_id"])
    ident_keys = _user_ident_keys(user_dict, explicit_uid or "")

    def _unpublish_sync():
        conn = get_db()
        cursor = conn.cursor()
        try:
            cursor.execute(
                """
                UPDATE drive_files
                SET is_listed = FALSE
                WHERE id::text = %s::text AND LOWER(user_id::text) = ANY(%s)
                RETURNING id
                """,
                (str(file_id), ident_keys),
            )
            row = cursor.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Vault file not found or not owned by your account.")
            conn.commit()
            return str(row["id"])
        except HTTPException:
            conn.rollback()
            raise
        except Exception as e:
            conn.rollback()
            raise HTTPException(status_code=500, detail=f"Failed to unpublish item: {str(e)}")
        finally:
            conn.close()

    updated_id = await asyncio.to_thread(_unpublish_sync)
    await asyncio.to_thread(_invalidate_store_cache_by_user, uid)
    try:
        emit_webhook_event(get_db, uid, "product.updated", {
            "product_id": str(updated_id),
            "is_listed": False,
            "action": "unpublished",
        })
    except Exception:
        pass
    return {"status": "ok", "file_id": updated_id, "is_published": False}


@app.post("/api/store/coupons")
async def create_store_coupon(request: Request, payload: dict):
    user_dict = _resolve_authenticated_store_user(request, payload.get("user_id"))
    uid = user_dict["user_id"]
    require_feature(uid, "coupons", "Discounts & Promo Codes")
    ident_keys = _user_ident_keys(user_dict, payload.get("user_id") or "")

    code = str(payload.get("code") or "").strip().upper()
    if not re.match(r"^[A-Z0-9_-]{3,24}$", code):
        raise HTTPException(status_code=400, detail="Coupon code must be 3-24 uppercase letters, numbers, hyphens, or underscores.")

    discount_percent, max_uses = _validate_coupon_discount_and_uses(payload)
    expires_at = _parse_coupon_expiry(payload.get("expires_at"))

    conn = get_db()
    cursor = conn.cursor()
    try:
        (
            scope_type,
            target_category,
            target_file_id,
            target_categories_json,
            target_file_ids_json,
            title_map,
        ) = _prepare_coupon_targets_for_write(cursor, uid, payload)

        cursor.execute("""
            INSERT INTO store_coupons (
                user_id, code, discount_percent, max_uses, expires_at, is_active,
                scope_type, target_category, target_categories, target_file_id, target_file_ids
            )
            VALUES (%s, %s, %s, %s, %s, TRUE, %s, %s, %s, %s, %s)
            RETURNING id, code, discount_percent, max_uses, used_count, expires_at, is_active,
                      scope_type, target_category, target_categories, target_file_id, target_file_ids
        """, (
            uid, code, discount_percent, max_uses, expires_at,
            scope_type, target_category, target_categories_json, target_file_id, target_file_ids_json,
        ))
        row = dict(cursor.fetchone())
        conn.commit()
    except HTTPException:
        conn.rollback()
        raise
    except Exception as e:
        conn.rollback()
        if "unique" in str(e).lower():
            raise HTTPException(status_code=409, detail=f"Promo code '{code}' already exists.")
        raise HTTPException(status_code=500, detail=f"Could not create coupon: {str(e)}")
    finally:
        conn.close()

    return {"success": True, "coupon": _serialize_coupon_row(row, title_map)}


@app.put("/api/storefront/promos/{promo_id}")
async def update_store_promo(promo_id: int, request: Request, payload: dict):
    user_dict = _resolve_authenticated_store_user(request, payload.get("user_id"))
    uid = user_dict["user_id"]
    require_feature(uid, "coupons", "Discounts & Promo Codes")
    ident_keys = _user_ident_keys(user_dict, payload.get("user_id") or "")
    ident_keys = _user_ident_keys(user_dict, payload.get("user_id") or "")

    discount_percent, max_uses = _validate_coupon_discount_and_uses(payload)
    expires_at = _parse_coupon_expiry(payload.get("expires_at"))

    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute(
            "SELECT id, code FROM store_coupons WHERE id::text = %s::text AND LOWER(user_id::text) = ANY(%s) LIMIT 1",
            (promo_id, ident_keys),
        )
        existing = cursor.fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Promo code not found.")

        (
            scope_type,
            target_category,
            target_file_id,
            target_categories_json,
            target_file_ids_json,
            title_map,
        ) = _prepare_coupon_targets_for_write(cursor, uid, payload)

        # Preserve used_count and code; update discount, limits, expiry, and targets in-place
        cursor.execute("""
            UPDATE store_coupons
            SET discount_percent = %s,
                max_uses = %s,
                expires_at = %s,
                scope_type = %s,
                target_category = %s,
                target_categories = %s,
                target_file_id = %s,
                target_file_ids = %s
            WHERE id::text = %s::text AND LOWER(user_id::text) = ANY(%s)
            RETURNING id, code, discount_percent, max_uses, used_count, expires_at, is_active,
                      scope_type, target_category, target_categories, target_file_id, target_file_ids
        """, (
            discount_percent, max_uses, expires_at,
            scope_type, target_category, target_categories_json, target_file_id, target_file_ids_json,
            promo_id, ident_keys,
        ))
        row = dict(cursor.fetchone())
        conn.commit()
    except HTTPException:
        conn.rollback()
        raise
    except Exception as e:
        conn.rollback()
        raise HTTPException(status_code=500, detail=f"Could not update promo code: {str(e)}")
    finally:
        conn.close()

    return {"success": True, "coupon": _serialize_coupon_row(row, title_map)}


@app.patch("/api/store/coupons/{coupon_id}/toggle")
async def toggle_store_coupon(coupon_id: int, request: Request, payload: dict):
    user_dict = _resolve_authenticated_store_user(request, payload.get("user_id"))
    require_feature(user_dict["user_id"], "coupons", "Discounts & Coupons")
    ident_keys = _user_ident_keys(user_dict, payload.get("user_id") or "")
    is_active = bool(payload.get("is_active", True))

    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute(
            "UPDATE store_coupons SET is_active = %s WHERE id::text = %s::text AND LOWER(user_id::text) = ANY(%s) RETURNING id, is_active",
            (is_active, coupon_id, ident_keys)
        )
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Coupon not found.")
        conn.commit()
    except HTTPException:
        conn.rollback()
        raise
    finally:
        conn.close()
    return {"success": True, "id": coupon_id, "is_active": bool(row["is_active"])}


@app.delete("/api/store/coupons/{coupon_id}")
async def delete_store_coupon(coupon_id: int, request: Request, user_id: Optional[str] = None):
    user_dict = _resolve_authenticated_store_user(request, user_id)
    require_feature(user_dict["user_id"], "coupons", "Discounts & Coupons")
    ident_keys = _user_ident_keys(user_dict, user_id or "")

    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute(
            "DELETE FROM store_coupons WHERE id::text = %s::text AND LOWER(user_id::text) = ANY(%s) RETURNING id",
            (coupon_id, ident_keys)
        )
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Coupon not found.")
        conn.commit()
    except HTTPException:
        conn.rollback()
        raise
    finally:
        conn.close()
    return {"success": True, "deleted_id": coupon_id}


@app.get("/api/store/ledger")
async def get_store_ledger(request: Request, response: Response, user_id: Optional[str] = None, refresh: Optional[str] = None):
    response.headers["Cache-Control"] = "private, no-store"
    user_dict = _resolve_authenticated_store_user(request, user_id)
    ident_keys = _user_ident_keys(user_dict, user_id or "")

    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute("""
            SELECT o.id, o.file_id, o.buyer_email, o.gateway, o.amount, o.currency,
                   o.coupon_code, o.tx_ref, o.status, o.created_at,
                   COALESCE(o.download_count, 0) AS download_count,
                   o.download_expires_at, o.esign_signed_at, o.esign_signer_name, o.ref_code,
                   COALESCE(o.is_physical, FALSE) AS is_physical,
                   COALESCE(NULLIF(o.delivery_status, ''), 'pending') AS delivery_status,
                   o.delivered_marked_at, o.buyer_confirmed_at,
                   o.delivery_issue_type, o.delivery_issue_notes, o.delivery_issue_media_json,
                   COALESCE(NULLIF(o.dispute_state, ''), 'none') AS dispute_state,
                   o.merchant_response_deadline, o.delivery_otp_verified_at,
                   o.courier_name, o.tracking_number, o.tracking_url,
                   o.merchant_contest_token,
                   (COALESCE(o.delivery_otp_hash, '') <> '') AS has_delivery_otp,
                   COALESCE(df.max_downloads_per_buyer, 0) AS max_downloads_per_buyer,
                   COALESCE(df.product_title, df.filename, 'Deleted File') AS product_title
            FROM store_leads_orders o
            LEFT JOIN drive_files df ON df.id::text = o.file_id::text
            WHERE LOWER(o.creator_user_id::text) = ANY(%s)
               OR LOWER(COALESCE(o.seller_id, '')) = ANY(%s)
               OR LOWER(COALESCE(o.seller_email, '')) = ANY(%s)
            ORDER BY o.created_at DESC
            LIMIT 250
        """, (ident_keys, ident_keys, ident_keys))
        rows = cursor.fetchall()
    finally:
        conn.close()

    return {
        "orders": [
            {
                "id": r["id"],
                "file_id": r.get("file_id") or "",
                "product_title": r.get("product_title") or "Digital Product",
                "buyer_email": r["buyer_email"],
                "gateway": r["gateway"],
                "amount": float(r.get("amount") or 0.0),
                "currency": r.get("currency") or "USD",
                "coupon_code": r.get("coupon_code") or "",
                "tx_ref": r.get("tx_ref") or "",
                "status": r.get("status") or "pending",
                "download_count": int(r.get("download_count") or 0),
                "max_downloads_per_buyer": int(r.get("max_downloads_per_buyer") or 0),
                "download_expires_at": str(r.get("download_expires_at") or "")[:19],
                "esign_signed_at": str(r.get("esign_signed_at") or "")[:19],
                "esign_signer_name": str(r.get("esign_signer_name") or ""),
                "ref_code": str(r.get("ref_code") or ""),
                "is_physical": bool(r.get("is_physical")),
                "delivery_status": str(r.get("delivery_status") or "pending"),
                "delivered_marked_at": str(r.get("delivered_marked_at") or "")[:19],
                "buyer_confirmed_at": str(r.get("buyer_confirmed_at") or "")[:19],
                "delivery_issue_type": str(r.get("delivery_issue_type") or ""),
                "delivery_issue_notes": str(r.get("delivery_issue_notes") or ""),
                "delivery_issue_media_json": str(r.get("delivery_issue_media_json") or ""),
                "dispute_state": str(r.get("dispute_state") or "none"),
                "merchant_response_deadline": str(r.get("merchant_response_deadline") or "")[:19],
                "delivery_otp_verified_at": str(r.get("delivery_otp_verified_at") or "")[:19],
                "courier_name": str(r.get("courier_name") or ""),
                "tracking_number": str(r.get("tracking_number") or ""),
                "tracking_url": str(r.get("tracking_url") or ""),
                "merchant_contest_token": str(r.get("merchant_contest_token") or ""),
                "has_delivery_otp": bool(r.get("has_delivery_otp")),
                "created_at": str(r.get("created_at") or "")[:19],
            }
            for r in rows
        ]
    }


# ----------------- Public Storefront, Embed & Checkout Routes -----------------
def _is_safe_gallery_url(raw: str) -> str:
    s = str(raw or "").strip()
    if not s:
        return ""
    low = s.lower()
    if not (
        low.startswith("https://")
        or low.startswith("http://")
        or low.startswith("/api/media/public/")
        or low.startswith("/static/")
    ):
        return ""
    return _sanitize_external_url(s)


_ALLOWED_PRODUCT_PHOTO_EXTS = (".jpg", ".jpeg", ".png", ".webp")


def _is_valid_product_photo_url(raw_url: str) -> str:
    clean = _is_safe_gallery_url(raw_url)
    if not clean:
        return ""
    path_part = urllib.parse.urlparse(clean).path.lower()
    # Accept standard uploaded image extensions (.jpg, .jpeg, .png, .webp)
    if any(path_part.endswith(ext) for ext in _ALLOWED_PRODUCT_PHOTO_EXTS):
        return clean
    return ""


def _parse_product_photos(raw_val: Any, max_items: int = 5) -> list:
    """Parses product_photos_json (or list) into a deduplicated list of valid image URLs (strictly .jpg/.jpeg/.png/.webp)."""
    if raw_val is None or raw_val == "":
        return []
    parsed = raw_val
    if isinstance(raw_val, str):
        try:
            parsed = json.loads(raw_val)
        except Exception:
            return []
    if not isinstance(parsed, list):
        return []
    out = []
    seen = set()
    for item in parsed:
        clean = _is_valid_product_photo_url(str(item or ""))
        if not clean or clean in seen:
            continue
        seen.add(clean)
        out.append(clean)
        if len(out) >= max_items:
            break
    return out


def _parse_gallery_images(raw_val: Any, max_items: int = 6) -> list:
    """Parses gallery_images_json (or list) into a clean, deduplicated list of safe image URLs (capped)."""
    if raw_val is None or raw_val == "":
        return []
    parsed = raw_val
    if isinstance(raw_val, str):
        try:
            parsed = json.loads(raw_val)
        except Exception:
            return []
    if not isinstance(parsed, list):
        return []
    out = []
    seen = set()
    for item in parsed:
        clean = _is_safe_gallery_url(str(item or ""))
        if not clean or clean in seen:
            continue
        seen.add(clean)
        out.append(clean)
        if len(out) >= max_items:
            break
    return out


def _build_ordered_gallery(cover_url: str, extra_images: list, max_total: int = 7) -> list:
    """Builds a deduplicated ordered gallery list: primary cover first, followed by extra preview images."""
    out = []
    seen = set()
    primary = _is_safe_gallery_url(str(cover_url or ""))
    if primary:
        out.append(primary)
        seen.add(primary)
    for item in (extra_images or []):
        clean = _is_safe_gallery_url(str(item or ""))
        if not clean or clean in seen:
            continue
        seen.add(clean)
        out.append(clean)
        if len(out) >= max_total:
            break
    return out


def _serialize_public_product(row: dict, inr_rate: float) -> dict:
    rates = get_currency_rates_per_usd()
    if inr_rate and float(inr_rate) > 10:
        rates = {**rates, "INR": float(inr_rate)}
    price_currency, base_price, stored_usd, is_free = _extract_product_pricing(row)
    cover_url = str(row.get("cover_image_url") or "").strip()
    extra_gallery = _parse_gallery_images(row.get("gallery_images_json"), max_items=6)
    phys_photos = _parse_product_photos(row.get("product_photos_json"), max_items=5)
    if bool(row.get("is_physical", False)) and phys_photos:
        cover_url = phys_photos[0]
        ordered_gallery = list(phys_photos)
    else:
        ordered_gallery = _build_ordered_gallery(cover_url, extra_gallery)
    if is_free:
        return {
            "id": str(row["id"]),
            "filename": row["filename"],
            "ext": _extract_file_ext(row["filename"]),
            "file_type": row.get("file_type") or "",
            "size_bytes": int(row.get("size_bytes") or 0),
            "size_label": _format_file_size(row.get("size_bytes") or 0),
            "title": row.get("product_title") or row["filename"],
            "description": row.get("product_description") or "",
            "category": row.get("category") or "General",
            "cover_image_url": cover_url,
            "gallery_images": ordered_gallery,
            "gallery_images_extra": extra_gallery,
            "product_photos": phys_photos,
            "price_currency": price_currency,
            "base_price": 0.0,
            "currency_symbol": (CURRENCY_META.get(price_currency) or {}).get("symbol", "$"),
            "currency_decimals": (CURRENCY_META.get(price_currency) or {}).get("decimals", 2),
            "native_label": "FREE",
            "price_usd": 0.0,
            "price_inr": 0.0,
            "paypal_currency": "USD",
            "paypal_amount": 0.0,
            "paypal_label": "$0.00 USD",
            "paypal_eligible": False,
            "is_free": True,
            "is_physical": bool(row.get("is_physical", False)),
            "ingredients": str(row.get("ingredients") or "").strip(),
            "directions": str(row.get("directions") or "").strip(),
            "safety_info": str(row.get("safety_info") or "").strip(),
            "specifications": str(row.get("specifications") or "").strip(),
            "manufacturer_note": str(row.get("manufacturer_note") or "").strip(),
            "manufacturer_banner_url": str(row.get("manufacturer_banner_url") or "").strip(),
            "extra_details": _parse_extra_details(row.get("extra_details_json")),
            "product_type": str(row.get("product_type") or "file").strip().lower(),
            "platform_tags": str(row.get("platform_tags") or "").strip(),
            "version_label": str(row.get("version_label") or "").strip(),
            "sha256_hash": str(row.get("sha256_hash") or "").strip().lower(),
        }

    # Zero-drift native currency math
    if price_currency == "INR":
        price_inr = round(base_price, 2)
        price_usd = round(_convert_between_currencies(base_price, "INR", "USD", rates), 2)
        paypal_currency = "USD"
        paypal_amount = price_usd
    elif price_currency == "USD":
        price_usd = round(base_price, 2)
        price_inr = round(max(1.0, _convert_between_currencies(base_price, "USD", "INR", rates)), 2)
        paypal_currency = "USD"
        paypal_amount = price_usd
    else:
        price_usd = round(_convert_between_currencies(base_price, price_currency, "USD", rates), 2)
        price_inr = round(max(1.0, _convert_between_currencies(base_price, price_currency, "INR", rates)), 2)
        paypal_currency = price_currency
        paypal_amount = _round_currency_amount(base_price, price_currency)

    paypal_eligible = price_usd >= 1.00
    meta = CURRENCY_META.get(price_currency) or {"symbol": "$", "decimals": 2}
    return {
        "id": str(row["id"]),
        "filename": row["filename"],
        "ext": _extract_file_ext(row["filename"]),
        "file_type": row.get("file_type") or "",
        "size_bytes": int(row.get("size_bytes") or 0),
        "size_label": _format_file_size(row.get("size_bytes") or 0),
        "title": row.get("product_title") or row["filename"],
        "description": row.get("product_description") or "",
        "category": row.get("category") or "General",
        "cover_image_url": cover_url,
        "gallery_images": ordered_gallery,
        "gallery_images_extra": extra_gallery,
            "product_photos": phys_photos,
        "price_currency": price_currency,
        "base_price": float(base_price),
        "currency_symbol": meta["symbol"],
        "currency_decimals": meta["decimals"],
        "native_label": _format_money_label(base_price, price_currency),
        "price_usd": float(price_usd),
        "price_inr": float(price_inr),
        "paypal_currency": paypal_currency,
        "paypal_amount": float(paypal_amount),
        "paypal_label": _format_money_label(paypal_amount, paypal_currency),
        "paypal_eligible": paypal_eligible,
        "is_free": False,
        "is_physical": bool(row.get("is_physical", False)),
        "ingredients": str(row.get("ingredients") or "").strip(),
        "directions": str(row.get("directions") or "").strip(),
        "safety_info": str(row.get("safety_info") or "").strip(),
        "specifications": str(row.get("specifications") or "").strip(),
        "manufacturer_note": str(row.get("manufacturer_note") or "").strip(),
        "manufacturer_banner_url": str(row.get("manufacturer_banner_url") or "").strip(),
        "extra_details": _parse_extra_details(row.get("extra_details_json")),
        "product_type": str(row.get("product_type") or "file").strip().lower(),
        "platform_tags": str(row.get("platform_tags") or "").strip(),
        "version_label": str(row.get("version_label") or "").strip(),
        "sha256_hash": str(row.get("sha256_hash") or "").strip().lower(),
    }


@app.get("/store/@{handle}", response_class=HTMLResponse)
async def public_creator_storefront(request: Request, handle: str):
    clean_handle = (handle or "").strip().lstrip("@").lower()
    cache_key = f"storefront:{clean_handle}"
    is_india_default = _detect_buyer_is_india(request)

    q_unlocked = request.query_params.get("unlocked")
    q_tx_ref = (request.query_params.get("tx_ref") or "").strip()
    q_file_id = (request.query_params.get("file_id") or "").strip()

    def _load_public_store_bundle(h: str):
        cached = _ttl_cache_get(cache_key)
        if cached is not None:
            return cached
        conn = get_db()
        cursor = conn.cursor()
        try:
            cursor.execute("""
                SELECT cs.*, u.tier, u.plan_price, u.subscription_end_at, u.storage_quota_bytes,
                       u.brand_title, u.brand_logo_url, u.brand_bg_url, u.brand_accent_color,
                       u.payout_method, u.payout_details, u.stripe_payouts_enabled,
                       u.cashfree_active, u.cashfree_vendor_id, u.cashfree_label, u.cashfree_upi, u.cashfree_bank_last4,
                       u.paypal_active, u.paypal_email, u.paypal_payer_id,
                       u.wise_active, u.wise_handle,
                       u.email AS creator_email
                FROM creator_stores cs
                JOIN users u ON u.user_id::text = cs.user_id::text
                WHERE LOWER(cs.handle) = %s
                LIMIT 1
            """, (h,))
            store_row = cursor.fetchone()
            if not store_row or not store_row.get("is_published"):
                bundle = {"not_found": True}
                _ttl_cache_set(cache_key, bundle, ttl_seconds=30.0)
                return bundle

            cursor.execute("""
                SELECT id, filename, file_type, size_bytes, product_title, product_description,
                       COALESCE(category, 'General') AS category, cover_image_url,
                       COALESCE(gallery_images_json, '[]') AS gallery_images_json,
                       COALESCE(product_photos_json, '[]') AS product_photos_json,
                       COALESCE(price_usd, 0.00) AS price_usd,
                       COALESCE(price_currency, 'USD') AS price_currency,
                       base_price,
                       COALESCE(is_free_lead_magnet, TRUE) AS is_free_lead_magnet,
                       COALESCE(sort_order, 0) AS sort_order,
                       COALESCE(product_type, 'file') AS product_type,
                       platform_tags,
                       version_label,
                       sha256_hash,
                       COALESCE(is_physical, FALSE) AS is_physical,
                       ingredients, directions, safety_info, specifications,
                       manufacturer_note, manufacturer_banner_url,
                       COALESCE(extra_details_json, '[]') AS extra_details_json
                FROM drive_files
                WHERE LOWER(user_id::text) = ANY(%s) AND is_listed = TRUE
                ORDER BY sort_order ASC, created_at DESC
            """, (_user_ident_keys(dict(store_row)),))
            product_rows = cursor.fetchall()
            bundle = {
                "not_found": False,
                "store": dict(store_row),
                "product_rows": [dict(r) for r in product_rows],
            }
            _ttl_cache_set(cache_key, bundle, ttl_seconds=45.0)
            return bundle
        finally:
            conn.close()

    inr_rate, bundle = await asyncio.gather(
        asyncio.to_thread(_get_live_inr_rate),
        asyncio.to_thread(_load_public_store_bundle, clean_handle),
    )
    if bundle.get("not_found"):
        return render_template("storefront.html", request, {
            "not_found": True,
            "requested_handle": clean_handle,
            "store": None,
            "products": [],
            "categories": [],
            "payout": {},
            "accent_color": "#6366f1",
            "hide_zephyr_badge": False,
            "is_india_default": is_india_default,
            "inr_rate": inr_rate,
            "unlocked_tx": None,
            "preselect_product": "",
            "google_maps_api_key": os.getenv("GOOGLE_MAPS_API_KEY", "").strip(),
        })

    store = bundle["store"]
    product_rows = bundle["product_rows"]

    unlocked_tx = None
    if q_unlocked == "true" and q_tx_ref:
        def _lookup_unlocked_tx(tx_ref_val: str, creator_uid: str):
            conn = get_db()
            cursor = conn.cursor()
            try:
                cursor.execute("""
                    SELECT o.id, o.tx_ref, o.file_id, o.buyer_email, o.unlock_token, o.amount, o.currency, o.status,
                           o.upsell_items_json,
                           COALESCE(o.quantity, 1) AS quantity,
                           COALESCE(o.cart_items_json, '[]') AS cart_items_json,
                           COALESCE(o.download_count, 0) AS download_count,
                           o.download_expires_at, o.esign_signed_at, o.esign_signer_name,
                           COALESCE(df.product_title, df.filename, 'Your Download') AS product_title,
                           df.delivery_access_url, df.delivery_notes, df.sha256_hash,
                           df.platform_tags, df.version_label, COALESCE(df.product_type, 'file') AS product_type,
                           COALESCE(df.max_downloads_per_buyer, 0) AS max_downloads_per_buyer,
                           COALESCE(df.require_esign_before_download, FALSE) AS require_esign_before_download,
                           df.esign_license_title, df.esign_license_body
                    FROM store_leads_orders o
                    LEFT JOIN drive_files df ON df.id::text = o.file_id::text
                    WHERE o.tx_ref = %s AND LOWER(o.creator_user_id::text) = ANY(%s) AND o.status IN ('paid', 'completed')
                    LIMIT 1
                """, (tx_ref_val, _user_ident_keys(dict(store))))
                return cursor.fetchone()
            finally:
                conn.close()

        u_row = await asyncio.to_thread(_lookup_unlocked_tx, q_tx_ref, store["user_id"])
        if u_row:
            _bump_items_out = []
            try:
                _raw_bumps = json.loads(str(u_row.get("upsell_items_json") or "[]"))
                if isinstance(_raw_bumps, list):
                    for _bi in _raw_bumps:
                        if isinstance(_bi, dict) and _bi.get("product_id"):
                            _bpid = str(_bi["product_id"])
                            _bump_items_out.append({
                                "offer_id": _bi.get("offer_id"),
                                "product_id": _bpid,
                                "title": str(_bi.get("title") or "Bonus Add-On"),
                                "download_url": f"/api/store/download/{urllib.parse.quote(_bpid)}?tx_ref={urllib.parse.quote(u_row['tx_ref'])}",
                            })
            except Exception:
                _bump_items_out = []
            _cart_items_out = _parse_cart_items_for_receipt(u_row.get("cart_items_json"), u_row["tx_ref"])
            _adv_ref_card = auto_enroll_buyer_as_advocate(
                get_db,
                str(store["user_id"]),
                str(u_row.get("buyer_email") or ""),
                str(store["handle"]),
                _get_public_base_url(request),
            )
            unlocked_tx = {
                "order_id": u_row.get("id"),
                "tx_ref": u_row["tx_ref"],
                "file_id": u_row["file_id"] or q_file_id,
                "product_title": u_row["product_title"],
                "quantity": max(1, int(u_row.get("quantity") or 1)),
                "cart_items": _cart_items_out,
                "advocate_referral": _adv_ref_card,
                "amount": round(float(u_row.get("amount") or 0.0), 2),
                "currency": str(u_row.get("currency") or "USD").upper(),
                "download_url": f"/api/store/download/{urllib.parse.quote(str(u_row['file_id'] or q_file_id))}?tx_ref={urllib.parse.quote(u_row['tx_ref'])}",
                "bump_items": _bump_items_out,
                "delivery_access_url": str(u_row.get("delivery_access_url") or "").strip(),
                "delivery_notes": str(u_row.get("delivery_notes") or "").strip(),
                "sha256_hash": str(u_row.get("sha256_hash") or "").strip().lower(),
                "platform_tags": str(u_row.get("platform_tags") or "").strip(),
                "version_label": str(u_row.get("version_label") or "").strip(),
                "product_type": str(u_row.get("product_type") or "file").strip().lower(),
                "download_count": int(u_row.get("download_count") or 0),
                "max_downloads_per_buyer": int(u_row.get("max_downloads_per_buyer") or 0),
                "download_expires_at": str(u_row.get("download_expires_at") or "")[:19],
                "require_esign_before_download": bool(u_row.get("require_esign_before_download", False)),
                "esign_signed_at": str(u_row.get("esign_signed_at") or "")[:19],
                "esign_signer_name": str(u_row.get("esign_signer_name") or "").strip(),
                "esign_license_title": str(u_row.get("esign_license_title") or "Commercial Digital License Agreement").strip(),
                "esign_license_body": str(u_row.get("esign_license_body") or "By signing below, you agree to use this digital asset strictly under the creator's commercial license terms. Redistribution or resale is prohibited.").strip(),
            }

    tier, _, _ = resolve_user_tier(store)
    payout = _extract_creator_payout_summary(store)
    products = [_serialize_public_product(r, inr_rate) for r in product_rows]
    # Enforce exact Escrow tier parity for paid listings shown publicly
    visible_products = [
        p for p in products if p["is_free"] or (payout["is_paid_tier"] and payout["payout_connected"])
    ]
    categories = sorted({p["category"] for p in visible_products if p["category"]})

    _banner_is_video = has_plan_tier(store, "plus") and str(store.get("banner_media_type") or "image").strip().lower() == "video"
    _raw_vid_url = str(store.get("banner_video_url") or "").strip() if _banner_is_video else ""
    _raw_vid_key = str(store.get("banner_video_key") or "").strip() if _banner_is_video else ""
    if _banner_is_video:
        if _raw_vid_key:
            _resolved_vid_url = f"/api/storefront/banner-video/{urllib.parse.quote(str(store['handle']).lower())}"
        else:
            _extracted_k = _extract_storefront_video_key(_raw_vid_url)
            if _extracted_k:
                _resolved_vid_url = f"/api/storefront/banner-video-file/{_extracted_k}"
            else:
                _resolved_vid_url = _raw_vid_url
    else:
        _resolved_vid_url = ""

    def _load_ref_info_sync(ident_k, uid_s):
        _c = get_db()
        try:
            _cur = _c.cursor()
            return (
                get_public_referral_widget_info(_cur, ident_k, uid_s),
                get_public_affiliate_footer_info(_cur, ident_k, uid_s),
                _load_merchant_local_pickup_flag(_cur, ident_k),
                _load_merchant_domestic_countries(_cur, ident_k),
            )
        finally:
            _c.close()

    _sf_ref_info, _sf_aff_info, _sf_local_pickup, _sf_allowed_countries = await asyncio.to_thread(_load_ref_info_sync, _user_ident_keys(dict(store)), str(store["user_id"]))

    return render_template("storefront.html", request, {
        "not_found": False,
        "requested_handle": clean_handle,
        "store": {
            "handle": store["handle"],
            "display_name": store.get("display_name") or store.get("brand_title") or f"@{store['handle']}",
            "headline": store.get("headline") or "",
            "bio": store.get("bio") or "",
            "banner_url": store.get("banner_url") or store.get("brand_bg_url") or "",
            "banner_media_type": "video" if (_banner_is_video and _resolved_vid_url) else "image",
            "banner_video_url": _resolved_vid_url,
            "logo_url": store.get("brand_logo_url") or "",
            "external_website_url": store.get("external_website_url") or "",
            "delivery_conditions": store.get("delivery_conditions") or "",
            "registered_mobile": store.get("registered_mobile") or "",
            "seller_kyc_status": str(store.get("seller_kyc_status") or "unverified"),
            "verified_deliveries_count": int(store.get("verified_deliveries_count") or 0),
            "store_frozen": bool(store.get("store_frozen", False)),
            "active_since": (str(store.get("created_at") or "")[:7] if store.get("created_at") else ""),
            "store_country_code": (_sf_allowed_countries[0]["code"] if _sf_allowed_countries else resolve_country_code(store.get("store_country_code"))),
            "store_country_name": (_sf_allowed_countries[0]["name"] if _sf_allowed_countries else (get_country_name(store.get("store_country_code")) if resolve_country_code(store.get("store_country_code")) else "")),
            **_resolve_storefront_appearance(store),
        },
        "appearance": _resolve_storefront_appearance(store),
        "google_maps_api_key": os.getenv("GOOGLE_MAPS_API_KEY", "").strip(),
        "local_pickup_enabled": bool(_sf_local_pickup),
        "shipping_allowed_countries": _sf_allowed_countries,
        "shipping_registry": get_shipping_registry_payload(),
        "pixels": {
            "meta_pixel_id": str(store.get("meta_pixel_id") or "").strip() if tier in ("plus", "pro") else "",
            "ga4_measurement_id": _sanitize_ga4_id(store.get("ga4_measurement_id") or "") if tier in ("plus", "pro") else "",
            "tiktok_pixel_id": str(store.get("tiktok_pixel_id") or "").strip() if tier in ("plus", "pro") else "",
        },
        "products": visible_products,
        "categories": categories,
        "social_links": parse_active_social_links(store.get("social_links_json")),
        "referral_info": _sf_ref_info,
        "affiliate_info": _sf_aff_info,
        "payout": payout,
        "accent_color": store.get("brand_accent_color") or "#6366f1",
        "hide_zephyr_badge": tier in ("plus", "pro"),
        "is_india_default": is_india_default,
        "inr_rate": inr_rate,
        "unlocked_tx": unlocked_tx,
        "preselect_product": (request.query_params.get("product") or "").strip(),
        "payment_error": (request.query_params.get("payment_error") or "").strip(),
    })


def _load_pdp_context_sync(clean_handle: str, product_id: str, inr_rate: float, q_unlocked: str, q_tx_ref: str):
    """Loads store, target published product, sibling products, real active order bumps, and optional unlocked receipt."""
    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute("""
            SELECT cs.*, u.tier, u.plan_price, u.subscription_end_at, u.storage_quota_bytes,
                   u.brand_title, u.brand_logo_url, u.brand_bg_url, u.brand_accent_color,
                   u.payout_method, u.payout_details, u.stripe_payouts_enabled,
                   u.cashfree_active, u.cashfree_vendor_id, u.cashfree_label, u.cashfree_upi, u.cashfree_bank_last4,
                   u.paypal_active, u.paypal_email, u.paypal_payer_id,
                   u.wise_active, u.wise_handle,
                   u.email AS creator_email
            FROM creator_stores cs
            JOIN users u ON u.user_id::text = cs.user_id::text
            WHERE LOWER(cs.handle) = %s
            LIMIT 1
        """, (clean_handle,))
        store_row = cursor.fetchone()
        if not store_row or not store_row.get("is_published"):
            return {"not_found": True, "reason": "store_not_found", "store": None}

        store = dict(store_row)
        ident_keys = _user_ident_keys(store)
        cursor.execute("""
            SELECT id, filename, file_type, size_bytes, product_title, product_description,
                   COALESCE(category, 'General') AS category, cover_image_url,
                   COALESCE(gallery_images_json, '[]') AS gallery_images_json,
                       COALESCE(product_photos_json, '[]') AS product_photos_json,
                   COALESCE(price_usd, 0.00) AS price_usd,
                   COALESCE(price_currency, 'USD') AS price_currency,
                   base_price,
                   COALESCE(is_free_lead_magnet, TRUE) AS is_free_lead_magnet,
                   COALESCE(sort_order, 0) AS sort_order,
                   COALESCE(product_type, 'file') AS product_type,
                   platform_tags,
                   version_label,
                   sha256_hash,
                   COALESCE(is_physical, FALSE) AS is_physical,
                   ingredients, directions, safety_info, specifications,
                   manufacturer_note, manufacturer_banner_url,
                   COALESCE(extra_details_json, '[]') AS extra_details_json
            FROM drive_files
            WHERE LOWER(user_id::text) = ANY(%s) AND COALESCE(is_listed, FALSE) = TRUE
            ORDER BY sort_order ASC, created_at DESC
        """, (ident_keys,))
        product_rows = [dict(r) for r in (cursor.fetchall() or [])]

        tier, _, _ = resolve_user_tier(store)
        payout = _extract_creator_payout_summary(store)
        all_serialized = [_serialize_public_product(r, inr_rate) for r in product_rows]
        visible_products = [
            p for p in all_serialized if p["is_free"] or (payout["is_paid_tier"] and payout["payout_connected"])
        ]

        target = next((p for p in visible_products if str(p["id"]) == str(product_id)), None)
        if not target:
            return {
                "not_found": True,
                "reason": "product_not_found",
                "store": {
                    "handle": store["handle"],
                    "display_name": store.get("display_name") or store.get("brand_title") or f"@{store['handle']}",
                    "logo_url": store.get("brand_logo_url") or "",
                },
                "accent_color": store.get("brand_accent_color") or "#6366f1",
                "hide_zephyr_badge": tier in ("plus", "pro"),
            }

        siblings = [p for p in visible_products if str(p["id"]) != str(product_id)]

        # Real active Checkout Order Bumps for this product (for "Available Offers" box)
        rates = get_currency_rates_per_usd()
        if inr_rate and float(inr_rate) > 10:
            rates = {**rates, "INR": float(inr_rate)}
        order_bumps = []
        try:
            cursor.execute(
                """
                SELECT o.id, o.headline, o.description, o.badge_text, o.discount_percent,
                       o.offer_product_id,
                       df.filename AS _op_filename, df.product_title AS _op_title,
                       df.price_currency AS _op_curr, df.base_price AS _op_base_price,
                       df.price_usd AS _op_price_usd, df.is_free_lead_magnet AS _op_is_free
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
            for br in (cursor.fetchall() or []):
                bd = dict(br)
                op_curr, op_base, _, op_is_free = _extract_product_pricing({
                    "price_currency": bd.get("_op_curr"),
                    "base_price": bd.get("_op_base_price"),
                    "price_usd": bd.get("_op_price_usd"),
                    "is_free_lead_magnet": bd.get("_op_is_free"),
                })
                if op_is_free:
                    continue
                disc = max(0.0, min(95.0, float(bd.get("discount_percent") or 0.0)))
                orig_usd = round(_convert_between_currencies(op_base, op_curr, "USD", rates), 2)
                orig_inr = round(max(1.0, _convert_between_currencies(op_base, op_curr, "INR", rates)), 2)
                offer_usd = round(orig_usd * (1.0 - disc / 100.0), 2)
                offer_inr = round(max(1.0, orig_inr * (1.0 - disc / 100.0)), 2)
                order_bumps.append({
                    "id": int(bd["id"]),
                    "offer_product_id": str(bd["offer_product_id"]),
                    "offer_product_title": str(bd.get("_op_title") or bd.get("_op_filename") or "Add-On"),
                    "headline": str(bd.get("headline") or ""),
                    "description": str(bd.get("description") or ""),
                    "badge_text": str(bd.get("badge_text") or "CHECKOUT OFFER"),
                    "discount_percent": round(disc, 1),
                    "original_usd": orig_usd,
                    "original_inr": orig_inr,
                    "offer_usd": offer_usd,
                    "offer_inr": offer_inr,
                })
        except Exception as _ob_err:
            print(f"[PDP ORDER BUMPS NOTICE]: {_ob_err}", flush=True)

        unlocked_tx = None
        if q_unlocked == "true" and q_tx_ref:
            cursor.execute("""
                SELECT o.id, o.tx_ref, o.file_id, o.buyer_email, o.unlock_token, o.amount, o.currency, o.status,
                       o.upsell_items_json,
                       COALESCE(o.quantity, 1) AS quantity,
                       COALESCE(o.cart_items_json, '[]') AS cart_items_json,
                       COALESCE(o.download_count, 0) AS download_count,
                       o.download_expires_at, o.esign_signed_at, o.esign_signer_name,
                       COALESCE(df.product_title, df.filename, 'Your Download') AS product_title,
                       df.delivery_access_url, df.delivery_notes, df.sha256_hash,
                       df.platform_tags, df.version_label, COALESCE(df.product_type, 'file') AS product_type,
                       COALESCE(df.max_downloads_per_buyer, 0) AS max_downloads_per_buyer,
                       COALESCE(df.require_esign_before_download, FALSE) AS require_esign_before_download,
                       df.esign_license_title, df.esign_license_body
                FROM store_leads_orders o
                LEFT JOIN drive_files df ON df.id::text = o.file_id::text
                WHERE o.tx_ref = %s AND LOWER(o.creator_user_id::text) = ANY(%s) AND o.status IN ('paid', 'completed')
                LIMIT 1
            """, (q_tx_ref, ident_keys))
            u_row = cursor.fetchone()
            if u_row:
                _bump_items_out = []
                try:
                    _raw_bumps = json.loads(str(u_row.get("upsell_items_json") or "[]"))
                    if isinstance(_raw_bumps, list):
                        for _bi in _raw_bumps:
                            if isinstance(_bi, dict) and _bi.get("product_id"):
                                _bpid = str(_bi["product_id"])
                                _bump_items_out.append({
                                    "offer_id": _bi.get("offer_id"),
                                    "product_id": _bpid,
                                    "title": str(_bi.get("title") or "Bonus Add-On"),
                                    "download_url": f"/api/store/download/{urllib.parse.quote(_bpid)}?tx_ref={urllib.parse.quote(u_row['tx_ref'])}",
                                })
                except Exception:
                    _bump_items_out = []
                _cart_items_out_pdp = _parse_cart_items_for_receipt(u_row.get("cart_items_json"), u_row["tx_ref"])
                _pdp_adv_ref = auto_enroll_buyer_as_advocate(
                    get_db,
                    str(store["user_id"]),
                    str(u_row.get("buyer_email") or ""),
                    str(store["handle"]),
                    os.getenv("PUBLIC_BASE_URL", "").strip() or os.getenv("APP_URL", "").strip() or os.getenv("RENDER_EXTERNAL_URL", "").strip() or "https://zephyr-drive.onrender.com",
                )
                unlocked_tx = {
                    "order_id": u_row.get("id"),
                    "tx_ref": u_row["tx_ref"],
                    "file_id": u_row["file_id"] or product_id,
                    "product_title": u_row["product_title"],
                    "quantity": max(1, int(u_row.get("quantity") or 1)),
                    "cart_items": _cart_items_out_pdp,
                    "advocate_referral": _pdp_adv_ref,
                    "amount": round(float(u_row.get("amount") or 0.0), 2),
                    "currency": str(u_row.get("currency") or "USD").upper(),
                    "download_url": f"/api/store/download/{urllib.parse.quote(str(u_row['file_id'] or product_id))}?tx_ref={urllib.parse.quote(u_row['tx_ref'])}",
                    "bump_items": _bump_items_out,
                    "delivery_access_url": str(u_row.get("delivery_access_url") or "").strip(),
                    "delivery_notes": str(u_row.get("delivery_notes") or "").strip(),
                    "sha256_hash": str(u_row.get("sha256_hash") or "").strip().lower(),
                    "platform_tags": str(u_row.get("platform_tags") or "").strip(),
                    "version_label": str(u_row.get("version_label") or "").strip(),
                    "product_type": str(u_row.get("product_type") or "file").strip().lower(),
                    "download_count": int(u_row.get("download_count") or 0),
                    "max_downloads_per_buyer": int(u_row.get("max_downloads_per_buyer") or 0),
                    "download_expires_at": str(u_row.get("download_expires_at") or "")[:19],
                    "require_esign_before_download": bool(u_row.get("require_esign_before_download", False)),
                    "esign_signed_at": str(u_row.get("esign_signed_at") or "")[:19],
                    "esign_signer_name": str(u_row.get("esign_signer_name") or "").strip(),
                    "esign_license_title": str(u_row.get("esign_license_title") or "Commercial Digital License Agreement").strip(),
                    "esign_license_body": str(u_row.get("esign_license_body") or "By signing below, you agree to use this digital asset strictly under the creator's commercial license terms. Redistribution or resale is prohibited.").strip(),
                }

        return {
            "not_found": False,
            "store": {
                "handle": store["handle"],
                "display_name": store.get("display_name") or store.get("brand_title") or f"@{store['handle']}",
                "headline": store.get("headline") or "",
                "bio": store.get("bio") or "",
                "logo_url": store.get("brand_logo_url") or "",
                "external_website_url": store.get("external_website_url") or "",
                "delivery_conditions": store.get("delivery_conditions") or "",
                "registered_mobile": store.get("registered_mobile") or "",
            "seller_kyc_status": str(store.get("seller_kyc_status") or "unverified"),
            "verified_deliveries_count": int(store.get("verified_deliveries_count") or 0),
            "store_frozen": bool(store.get("store_frozen", False)),
            "active_since": (str(store.get("created_at") or "")[:7] if store.get("created_at") else ""),
                "store_country_code": _load_merchant_store_country_code(cursor, ident_keys),
                "store_country_name": get_country_name(_load_merchant_store_country_code(cursor, ident_keys)) if _load_merchant_store_country_code(cursor, ident_keys) else "",
            },
            "google_maps_api_key": os.getenv("GOOGLE_MAPS_API_KEY", "").strip(),
            "local_pickup_enabled": _load_merchant_local_pickup_flag(cursor, ident_keys),
            "shipping_allowed_countries": _load_merchant_domestic_countries(cursor, ident_keys),
            "shipping_registry": get_shipping_registry_payload(),
            "pixels": {
                "meta_pixel_id": str(store.get("meta_pixel_id") or "").strip() if tier in ("plus", "pro") else "",
                "ga4_measurement_id": _sanitize_ga4_id(store.get("ga4_measurement_id") or "") if tier in ("plus", "pro") else "",
                "tiktok_pixel_id": str(store.get("tiktok_pixel_id") or "").strip() if tier in ("plus", "pro") else "",
            },
            "product": target,
            "products": visible_products,
            "sibling_products": siblings,
            "order_bumps": order_bumps,
            "social_links": parse_active_social_links(store.get("social_links_json")),
            "referral_info": get_public_referral_widget_info(cursor, ident_keys, str(store["user_id"])),
            "affiliate_info": get_public_affiliate_footer_info(cursor, ident_keys, str(store["user_id"])),
            "payout": payout,
            "accent_color": store.get("brand_accent_color") or "#6366f1",
            "hide_zephyr_badge": tier in ("plus", "pro"),
            "unlocked_tx": unlocked_tx,
        }
    finally:
        conn.close()


@app.get("/store/@{handle}/product/{product_id}", response_class=HTMLResponse)
@app.get("/store/{handle}/product/{product_id}", response_class=HTMLResponse)
async def public_product_detail_page(request: Request, handle: str, product_id: str):
    clean_handle = (handle or "").strip().lstrip("@").lower()
    clean_pid = (product_id or "").strip()
    is_india_default = _detect_buyer_is_india(request)
    q_unlocked = (request.query_params.get("unlocked") or "").strip()
    q_tx_ref = (request.query_params.get("tx_ref") or "").strip()

    inr_rate = await asyncio.to_thread(_get_live_inr_rate)
    ctx = await asyncio.to_thread(_load_pdp_context_sync, clean_handle, clean_pid, inr_rate, q_unlocked, q_tx_ref)

    base_url = _get_public_base_url(request)
    if ctx.get("not_found"):
        return render_template(
            "product_detail.html",
            request,
            {
                "not_found": True,
                "requested_handle": clean_handle,
                "store": ctx.get("store"),
                "product": None,
                "products": [],
                "sibling_products": [],
                "order_bumps": [],
                "social_links": [],
                "referral_info": {"enabled": False, "show_post_purchase_card": False, "show_storefront_widget": False, "friend_discount_percent": 15, "min_order_usd": 0.0},
                "affiliate_info": {"enabled": False, "allow_self_signup": False, "show_footer_link": False, "cookie_window_days": 30},
                "payout": {},
                "accent_color": ctx.get("accent_color") or "#6366f1",
                "hide_zephyr_badge": bool(ctx.get("hide_zephyr_badge", False)),
                "is_india_default": is_india_default,
                "inr_rate": inr_rate,
                "unlocked_tx": None,
                "preselect_product": "",
                "payment_error": "",
                "og_title": "Product Not Found | Zephyr",
                "og_description": "This digital product is unavailable or not published.",
                "og_image": "",
                "canonical_url": f"{base_url}/store/@{urllib.parse.quote(clean_handle)}",
            },
            status_code=404,
        )

    prod = ctx["product"]
    st = ctx["store"]
    raw_og_img = (prod.get("gallery_images") or [""])[0] or prod.get("cover_image_url") or st.get("logo_url") or ""
    og_img = (f"{base_url}{raw_og_img}" if raw_og_img.startswith("/") else raw_og_img) if raw_og_img else ""
    og_desc = (str(prod.get("description") or "").strip().replace("\n", " ")[:180]) or f"Instant digital download from {st['display_name']} (@{st['handle']}) — 0% platform fee."

    return render_template(
        "product_detail.html",
        request,
        {
            **ctx,
            "requested_handle": clean_handle,
            "is_india_default": is_india_default,
            "inr_rate": inr_rate,
            "preselect_product": "",
            "payment_error": (request.query_params.get("payment_error") or "").strip(),
            "og_title": f"{prod['title']} — {st['display_name']}",
            "og_description": og_desc,
            "og_image": og_img,
            "canonical_url": f"{base_url}/store/@{urllib.parse.quote(st['handle'])}/product/{urllib.parse.quote(str(prod['id']))}",
        },
    )


@app.get("/embed/product/{file_id}", response_class=HTMLResponse)
async def embed_store_product(request: Request, file_id: str):
    inr_rate = await asyncio.to_thread(_get_live_inr_rate)
    is_india_default = _detect_buyer_is_india(request)

    def _load_embed_product_sync(fid: str):
        conn = get_db()
        cursor = conn.cursor()
        try:
            cursor.execute("""
                SELECT df.*, cs.handle AS store_handle, cs.display_name AS store_name, cs.registered_mobile AS store_registered_mobile, cs.delivery_conditions AS store_delivery_conditions,
                       u.tier, u.plan_price, u.subscription_end_at, u.storage_quota_bytes,
                       u.brand_title, u.brand_logo_url, u.brand_accent_color,
                       u.payout_method, u.payout_details, u.stripe_payouts_enabled,
                       u.cashfree_active, u.cashfree_vendor_id, u.cashfree_label, u.cashfree_upi, u.cashfree_bank_last4,
                       u.paypal_active, u.paypal_email, u.paypal_payer_id,
                       u.wise_active, u.wise_handle
                FROM drive_files df
                JOIN users u ON u.user_id::text = df.user_id::text
                LEFT JOIN creator_stores cs ON cs.user_id::text = df.user_id::text
                WHERE df.id::text = %s::text AND df.is_listed = TRUE
                LIMIT 1
            """, (fid,))
            r = cursor.fetchone()
            return dict(r) if r else None
        finally:
            conn.close()

    row = await asyncio.to_thread(_load_embed_product_sync, file_id)

    if not row:
        return render_template("embed_product.html", request, {
            "not_found": True,
            "product": None,
            "store_handle": "",
            "store_name": "",
            "logo_url": "",
            "accent_color": "#6366f1",
            "payout": {},
            "hide_zephyr_badge": False,
            "is_india_default": is_india_default,
            "inr_rate": inr_rate,
        })

    row_dict = dict(row)
    tier, _, _ = resolve_user_tier(row_dict)
    payout = _extract_creator_payout_summary(row_dict)
    product = _serialize_public_product(row_dict, inr_rate)
    if not product["is_free"] and not (payout["is_paid_tier"] and payout["payout_connected"]):
        return render_template("embed_product.html", request, {
            "not_found": True,
            "product": None,
            "store_handle": row_dict.get("store_handle") or "",
            "store_name": row_dict.get("store_name") or "",
            "logo_url": row_dict.get("brand_logo_url") or "",
            "accent_color": row_dict.get("brand_accent_color") or "#6366f1",
            "payout": payout,
            "hide_zephyr_badge": tier in ("plus", "pro"),
            "is_india_default": is_india_default,
            "inr_rate": inr_rate,
        })

    return render_template("embed_product.html", request, {
        "not_found": False,
        "product": product,
        "store_handle": row_dict.get("store_handle") or "",
        "store_name": row_dict.get("store_name") or row_dict.get("brand_title") or "Zephyr Creator",
        "logo_url": row_dict.get("brand_logo_url") or "",
        "accent_color": row_dict.get("brand_accent_color") or "#6366f1",
        "payout": payout,
        "registered_mobile": str(row_dict.get("store_registered_mobile") or "").strip(),
        "delivery_conditions": str(row_dict.get("store_delivery_conditions") or "").strip(),
        "google_maps_api_key": os.getenv("GOOGLE_MAPS_API_KEY", "").strip(),
        "hide_zephyr_badge": tier in ("plus", "pro"),
        "is_india_default": is_india_default,
        "inr_rate": inr_rate,
    })


@app.post("/api/store/coupon/validate")
async def validate_store_coupon(payload: dict):
    file_id = str(payload.get("file_id") or "").strip()
    raw_code = str(payload.get("code") or "").strip().upper()
    if not file_id or not raw_code:
        raise HTTPException(status_code=400, detail="Enter a promo code to apply.")

    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute(
            "SELECT user_id, price_usd, price_currency, base_price, is_free_lead_magnet FROM drive_files WHERE id::text = %s::text AND is_listed = TRUE LIMIT 1",
            (file_id,)
        )
        file_row = cursor.fetchone()
        if not file_row:
            raise HTTPException(status_code=404, detail="Product not found.")
        coupon = validate_promo_for_file(cursor, file_row["user_id"], raw_code, file_id)
    finally:
        conn.close()

    rates = await asyncio.to_thread(get_currency_rates_per_usd)
    price_currency, base_price, _, is_free = _extract_product_pricing(dict(file_row))
    final_native = 0.0 if is_free else _compute_discounted_amount(base_price, coupon, price_currency)
    is_free_now = final_native <= 0.0

    if is_free_now:
        final_usd = 0.0
        final_inr = 0.0
        paypal_currency = "USD" if price_currency == "INR" else price_currency
        paypal_amount = 0.0
    elif price_currency == "INR":
        final_inr = round(final_native, 2)
        final_usd = round(_convert_between_currencies(final_native, "INR", "USD", rates), 2)
        paypal_currency = "USD"
        paypal_amount = final_usd
    elif price_currency == "USD":
        final_usd = round(final_native, 2)
        final_inr = round(max(1.0, _convert_between_currencies(final_native, "USD", "INR", rates)), 2)
        paypal_currency = "USD"
        paypal_amount = final_usd
    else:
        final_usd = round(_convert_between_currencies(final_native, price_currency, "USD", rates), 2)
        final_inr = round(max(1.0, _convert_between_currencies(final_native, price_currency, "INR", rates)), 2)
        paypal_currency = price_currency
        paypal_amount = _round_currency_amount(final_native, price_currency)

    paypal_eligible = (not is_free_now) and (final_usd >= 1.00)
    return {
        "valid": True,
        "code": coupon["code"],
        "discount_percent": float(coupon["discount_percent"]),
        "scope_type": str(coupon.get("scope_type") or "all").lower(),
        "target_category": (coupon.get("parsed_target_categories") or [""])[0] if coupon.get("parsed_target_categories") else "",
        "target_categories": coupon.get("parsed_target_categories") or [],
        "target_file_id": (coupon.get("parsed_target_file_ids") or [""])[0] if coupon.get("parsed_target_file_ids") else "",
        "target_file_ids": coupon.get("parsed_target_file_ids") or [],
        "price_currency": price_currency,
        "original_native": float(base_price),
        "final_native": float(final_native),
        "original_label": _format_money_label(base_price, price_currency),
        "final_native_label": _format_money_label(final_native, price_currency),
        "original_usd": round(_convert_between_currencies(base_price, price_currency, "USD", rates), 2) if base_price > 0 else 0.0,
        "final_usd": float(final_usd),
        "final_inr": float(final_inr),
        "paypal_currency": paypal_currency,
        "paypal_amount": float(paypal_amount),
        "paypal_label": _format_money_label(paypal_amount, paypal_currency),
        "paypal_eligible": paypal_eligible,
        "is_free_now": is_free_now,
    }


from fastapi import BackgroundTasks

def _clamp_qty(raw_qty: Any, default: int = 1, max_qty: int = 20) -> int:
    try:
        q = int(raw_qty if raw_qty not in (None, "") else default)
    except Exception:
        raise HTTPException(status_code=400, detail="Quantity must be a whole number between 1 and 20.")
    if q < 1 or q > max_qty:
        raise HTTPException(status_code=400, detail=f"Quantity must be between 1 and {max_qty}.")
    return q


def _normalize_cart_items_payload(payload: dict) -> list:
    """
    Normalizes either single-item {file_id, quantity} OR multi-item {cart_items: [{product_id, quantity}]}
    into a deduplicated list of (product_id, qty) tuples (max 20 distinct items, qty 1..20 each).
    """
    raw_cart = payload.get("cart_items")
    if isinstance(raw_cart, list) and len(raw_cart) > 0:
        merged = {}
        order = []
        for entry in raw_cart[:40]:
            if not isinstance(entry, dict):
                continue
            pid = str(entry.get("product_id") or entry.get("file_id") or entry.get("id") or "").strip()
            if not pid:
                continue
            qty = _clamp_qty(entry.get("quantity", 1))
            if pid in merged:
                merged[pid] = min(20, merged[pid] + qty)
            else:
                if len(order) >= 20:
                    raise HTTPException(status_code=400, detail="Maximum 20 different items per checkout.")
                merged[pid] = qty
                order.append(pid)
        if not order:
            raise HTTPException(status_code=400, detail="Your cart is empty.")
        return [(pid, merged[pid]) for pid in order]

    file_id = str(payload.get("file_id") or "").strip()
    if not file_id:
        raise HTTPException(status_code=400, detail="Missing product file_id.")
    return [(file_id, _clamp_qty(payload.get("quantity", 1)))]


def _parse_cart_items_for_receipt(raw_json: Any, tx_ref: str = "", token: str = "") -> list:
    """Parses cart_items_json into receipt download objects."""
    try:
        items = json.loads(str(raw_json or "[]"))
    except Exception:
        return []
    if not isinstance(items, list):
        return []
    out = []
    for it in items:
        if not isinstance(it, dict) or not it.get("product_id"):
            continue
        pid = str(it["product_id"])
        qty = max(1, min(20, int(it.get("quantity") or 1)))
        if token:
            dl = f"/api/store/download/{urllib.parse.quote(pid)}?token={urllib.parse.quote(token)}"
        else:
            dl = f"/api/store/download/{urllib.parse.quote(pid)}?tx_ref={urllib.parse.quote(tx_ref)}"
        out.append({
            "product_id": pid,
            "title": str(it.get("title") or "Digital Download"),
            "quantity": qty,
            "unit_price": float(it.get("unit_price") or 0.0),
            "currency": str(it.get("currency") or "USD").upper(),
            "download_url": dl,
        })
    return out


def _compute_verified_cart_pricing(
    item_rows: list,
    qty_map: dict,
    rates: dict,
    discount_percent_by_pid: dict = None,
    verified_bumps: list = None,
) -> dict:
    """
    Pure server-side cart/qty pricing engine (zero trust of client totals).
    Returns subtotal, discount, final totals in USD, INR, and shared native currency when applicable.
    """
    disc_map = discount_percent_by_pid or {}
    bumps = verified_bumps or []
    currencies = set()
    line_items = []
    subtotal_usd = 0.0
    subtotal_inr = 0.0
    final_usd = 0.0
    final_inr = 0.0
    shared_native_final = 0.0
    total_qty = 0

    for row in item_rows:
        rd = dict(row)
        pid = str(rd["id"])
        qty = max(1, min(20, int(qty_map.get(pid, 1))))
        p_curr, base_unit, _, is_free = _extract_product_pricing(rd)
        unit_native = 0.0 if is_free else float(base_unit)
        disc_pct = max(0.0, min(100.0, float(disc_map.get(pid, 0.0))))
        if is_free or unit_native <= 0.0:
            unit_usd = 0.0
            unit_inr = 0.0
            line_native_after = 0.0
            line_usd_after = 0.0
            line_inr_after = 0.0
        else:
            currencies.add(p_curr)
            unit_usd = round(_convert_between_currencies(unit_native, p_curr, "USD", rates), 2)
            unit_inr = round(max(1.0, _convert_between_currencies(unit_native, p_curr, "INR", rates)), 2)
            line_native_raw = _round_currency_amount(unit_native * qty, p_curr)
            line_native_after = _round_currency_amount(line_native_raw * (1.0 - disc_pct / 100.0), p_curr) if disc_pct > 0 else line_native_raw
            if disc_pct >= 100.0:
                line_native_after = 0.0
            line_usd_after = 0.0 if line_native_after <= 0 else round(_convert_between_currencies(line_native_after, p_curr, "USD", rates), 2)
            line_inr_after = 0.0 if line_native_after <= 0 else round(max(1.0, _convert_between_currencies(line_native_after, p_curr, "INR", rates)), 2)
            subtotal_usd += round(unit_usd * qty, 2)
            subtotal_inr += round(unit_inr * qty, 2)
            shared_native_final += line_native_after
        final_usd += line_usd_after
        final_inr += line_inr_after
        total_qty += qty
        line_items.append({
            "product_id": pid,
            "title": str(rd.get("product_title") or rd.get("filename") or "Digital Download"),
            "quantity": qty,
            "unit_price": round(unit_native, 2),
            "currency": p_curr,
            "line_total_usd": round(line_usd_after, 2),
            "line_total_inr": round(line_inr_after, 2),
            "discount_percent": round(disc_pct, 2),
        })

    bump_usd = round(sum(float(b.get("amount_usd") or 0.0) for b in bumps), 2)
    bump_inr = round(sum(float(b.get("amount_inr") or 0.0) for b in bumps), 2)
    shared_curr = next(iter(currencies)) if len(currencies) == 1 else "USD"
    return {
        "line_items": line_items,
        "total_qty": total_qty,
        "shared_currency": shared_curr,
        "shared_native_final": _round_currency_amount(shared_native_final, shared_curr) if len(currencies) == 1 else round(final_usd, 2),
        "subtotal_usd": round(subtotal_usd, 2),
        "subtotal_inr": round(subtotal_inr, 2),
        "items_final_usd": round(final_usd, 2),
        "items_final_inr": round(final_inr, 2),
        "bump_total_usd": bump_usd,
        "bump_total_inr": bump_inr,
        "grand_total_usd": round(final_usd + bump_usd, 2),
        "grand_total_inr": round(final_inr + bump_inr, 2),
        "is_free_total": (final_usd + bump_usd) <= 0.0 and (final_inr + bump_inr) <= 0.0,
    }


def _bg_safe_send_invoice(tx_ref: str, base_url: str):
    """Non-blocking, exception-safe invoice email dispatcher for BackgroundTasks."""
    try:
        _send_invoice_for_tx_sync(tx_ref, False, base_url)
    except Exception as ex:
        print(f"[INVOICE BG NOTICE]: {ex}", flush=True)

@app.post("/api/store/free-unlock")
async def store_free_unlock(request: Request, payload: dict, background_tasks: BackgroundTasks):
    try:
        items_req = _normalize_cart_items_payload(payload)
        primary_file_id, primary_qty = items_req[0]
        all_pids = [pid for pid, _ in items_req]
        qty_map = {pid: qty for pid, qty in items_req}
        buyer_email = str(payload.get("buyer_email") or "").strip().lower()
        raw_coupon = str(payload.get("coupon_code") or payload.get("promo_code") or "").strip().upper()

        if not buyer_email or "@" not in buyer_email or "." not in buyer_email.split("@")[-1]:
            return JSONResponse(status_code=400, content={"detail": "Please enter a valid email address to unlock your download."})

        def _unlock_sync():
            conn = get_db()
            cursor = conn.cursor()
            try:
                cursor.execute("""
                    SELECT df.id, df.user_id, df.filename, df.product_title, df.price_usd, df.price_currency, df.base_price, df.is_free_lead_magnet,
                           df.delivery_access_url, df.delivery_notes, df.sha256_hash,
                           COALESCE(df.download_link_expiry_hours, 168) AS download_link_expiry_hours,
                           COALESCE(df.require_esign_before_download, FALSE) AS require_esign_before_download,
                           df.esign_license_title, df.esign_license_body,
                           COALESCE(df.is_physical, FALSE) AS is_physical,
                           cs.handle AS store_handle, cs.display_name AS store_name, cs.delivery_conditions AS store_delivery_conditions, u.brand_title, u.email AS seller_email
                    FROM drive_files df
                    JOIN users u ON u.user_id::text = df.user_id::text
                    LEFT JOIN creator_stores cs ON cs.user_id::text = df.user_id::text
                    WHERE df.id::text = ANY(%s) AND df.is_listed = TRUE
                """, (all_pids,))
                found_rows = [dict(r) for r in (cursor.fetchall() or [])]
                by_id = {str(r["id"]): r for r in found_rows}
                if len(by_id) != len(all_pids):
                    raise HTTPException(status_code=404, detail="One or more products are no longer available.")
                ordered_rows = [by_id[pid] for pid in all_pids]
                creator_uids = {str(r["user_id"]) for r in ordered_rows}
                if len(creator_uids) != 1:
                    raise HTTPException(status_code=400, detail="All cart items must belong to the same store.")

                file_row = ordered_rows[0]
                creator_uid = str(file_row["user_id"])
                coupon = None
                coupon_code_used = ""
                disc_map = {}
                needs_coupon = any(
                    not _extract_product_pricing(r)[3] and _extract_product_pricing(r)[1] > 0
                    for r in ordered_rows
                )
                if needs_coupon:
                    if not raw_coupon:
                        raise HTTPException(status_code=400, detail="One or more items require payment or a 100% off promo code.")
                    # Validate coupon applies to every paid item in the unlock
                    for r in ordered_rows:
                        p_curr, base_native, _, is_free_item = _extract_product_pricing(r)
                        if is_free_item or base_native <= 0:
                            continue
                        c_hit = validate_promo_for_file(cursor, creator_uid, raw_coupon, str(r["id"]))
                        discounted = _compute_discounted_amount(base_native, c_hit, p_curr)
                        if discounted > 0:
                            raise HTTPException(status_code=400, detail="This promo code does not reduce the entire order to free.")
                        coupon = c_hit
                        disc_map[str(r["id"])] = float(c_hit["discount_percent"])
                    if coupon and not _increment_coupon_atomic(cursor, coupon["id"], creator_uid):
                        raise HTTPException(status_code=400, detail="This promo code has just reached its usage limit.")
                    coupon_code_used = str(coupon["code"]) if coupon else raw_coupon
                elif raw_coupon:
                    coupon_code_used = raw_coupon

                has_phys_free = any(bool(r.get("is_physical", False)) for r in ordered_rows)
                phys_free_deliv = _validate_physical_delivery_payload(payload) if has_phys_free else None
                cond_free_snap = (str(file_row.get("store_delivery_conditions") or "").strip()[:4000] or None) if has_phys_free else None

                pricing = _compute_verified_cart_pricing(ordered_rows, qty_map, get_currency_rates_per_usd(), disc_map, [])
                tx_ref = f"FREE{uuid.uuid4().hex[:8].upper()}"
                unlock_token = secrets.token_urlsafe(32)
                store_handle_val = str(file_row.get("store_handle") or "").strip().lower()
                store_name_val = str(file_row.get("store_name") or file_row.get("brand_title") or "Zephyr Creator Store")
                seller_email_val = str(file_row.get("seller_email") or "").strip().lower() or None

                if len(ordered_rows) > 1:
                    prod_title_val = ", ".join(
                        f"{it['title']}" + (f" ×{it['quantity']}" if it["quantity"] > 1 else "")
                        for it in pricing["line_items"]
                    )[:220]
                else:
                    base_t = str(file_row.get("product_title") or file_row.get("filename") or "Digital Download")
                    prod_title_val = f"{base_t} ×{primary_qty}" if primary_qty > 1 else base_t

                exp_hours = int(file_row.get("download_link_expiry_hours") or 168)
                dl_expires_at = (datetime.utcnow() + timedelta(hours=exp_hours)) if exp_hours > 0 else None
                cart_json = json.dumps(pricing["line_items"])

                cursor.execute("""
                    INSERT INTO store_leads_orders (
                        creator_user_id, seller_id, seller_email, store_handle, store_name,
                        file_id, item_title, buyer_email, gateway, payment_provider,
                        amount, currency, coupon_code, tx_ref, unlock_token, status, coupon_counted, receipt_sent,
                        download_expires_at, quantity, cart_items_json,
                        is_physical, buyer_phone, shipping_address_json, delivery_lat, delivery_lng, google_maps_url, buyer_delivery_note, delivery_conditions_snapshot, physical_emails_sent
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 'free', 'free', 0.00, 'USD', %s, %s, %s, 'completed', %s, FALSE, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, FALSE)
                """, (
                    creator_uid, creator_uid, seller_email_val,
                    store_handle_val or None, store_name_val,
                    str(primary_file_id), prod_title_val, buyer_email, coupon_code_used or None,
                    tx_ref, unlock_token, bool(coupon), dl_expires_at,
                    int(pricing["total_qty"]), cart_json,
                    bool(has_phys_free),
                    phys_free_deliv["buyer_phone"] if phys_free_deliv else None,
                    phys_free_deliv["shipping_address_json"] if phys_free_deliv else None,
                    phys_free_deliv["delivery_lat"] if phys_free_deliv else None,
                    phys_free_deliv["delivery_lng"] if phys_free_deliv else None,
                    phys_free_deliv["google_maps_url"] if phys_free_deliv else None,
                    phys_free_deliv["buyer_delivery_note"] if phys_free_deliv else None,
                    cond_free_snap
                ))
                conn.commit()
                return {
                    "creator_user_id": creator_uid,
                    "tx_ref": tx_ref,
                    "unlock_token": unlock_token,
                    "prod_title": prod_title_val,
                    "store_handle": store_handle_val,
                    "quantity": int(pricing["total_qty"]),
                    "cart_items": _parse_cart_items_for_receipt(cart_json, tx_ref=tx_ref, token=unlock_token),
                    "delivery_access_url": str(file_row.get("delivery_access_url") or "").strip(),
                    "delivery_notes": str(file_row.get("delivery_notes") or "").strip(),
                    "sha256_hash": str(file_row.get("sha256_hash") or "").strip().lower(),
                    "require_esign_before_download": bool(file_row.get("require_esign_before_download", False)),
                    "esign_license_title": str(file_row.get("esign_license_title") or "Commercial Digital License Agreement").strip(),
                    "esign_license_body": str(file_row.get("esign_license_body") or "By signing below, you agree to use this digital asset strictly under the creator's commercial license terms. Redistribution or resale is prohibited.").strip(),
                }
            except HTTPException:
                conn.rollback()
                raise
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

        unlock_data = await asyncio.to_thread(_unlock_sync)
        file_id = primary_file_id
        creator_uid = str(unlock_data.get("creator_user_id") or "")
        tx_ref = str(unlock_data["tx_ref"])
        unlock_token = str(unlock_data["unlock_token"])
        prod_title = str(unlock_data["prod_title"])
        store_handle = str(unlock_data["store_handle"])

        base_url = _get_public_base_url(request)
        download_path = f"/api/store/download/{urllib.parse.quote(file_id)}?token={urllib.parse.quote(unlock_token)}"
        unlocked_url = (
            f"/store/@{urllib.parse.quote(store_handle)}?unlocked=true&tx_ref={urllib.parse.quote(tx_ref)}&file_id={urllib.parse.quote(file_id)}"
            if store_handle else download_path
        )

        # Non-blocking exception-safe invoice email via BackgroundTasks
        background_tasks.add_task(_bg_safe_send_invoice, tx_ref, base_url)
        try:
            mark_abandoned_cart_recovered(
                get_db,
                str(creator_uid),
                buyer_email,
                str(file_id),
                tx_ref,
                recovery_token=str(payload.get("recovery_token") or "").strip() or None,
            )
        except Exception:
            pass
        try:
            upsert_email_subscriber(
                get_db,
                str(creator_uid),
                buyer_email,
                source="lead_magnet",
            )
        except Exception:
            pass
        try:
            emit_webhook_event(get_db, str(creator_uid), "order.paid", {
                "tx_ref": tx_ref,
                "file_id": str(file_id),
                "product_title": prod_title,
                "buyer_email": buyer_email,
                "amount": 0.0,
                "currency": "USD",
                "gateway": "free",
                "status": "completed",
                "quantity": int(unlock_data.get("quantity") or 1),
            })
        except Exception:
            pass

        _free_adv_ref = None
        try:
            if store_handle:
                _free_adv_ref = auto_enroll_buyer_as_advocate(get_db, str(creator_uid), buyer_email, store_handle, base_url)
        except Exception:
            _free_adv_ref = None

        return {
            "status": "ok",
            "success": True,
            "tx_ref": tx_ref,
            "unlock_token": unlock_token,
            "download_url": download_path,
            "unlocked_url": unlocked_url,
            "product_title": prod_title,
            "quantity": int(unlock_data.get("quantity") or 1),
            "cart_items": unlock_data.get("cart_items") or [],
            "advocate_referral": _free_adv_ref,
            "delivery_access_url": str(unlock_data.get("delivery_access_url") or ""),
            "delivery_notes": str(unlock_data.get("delivery_notes") or ""),
            "sha256_hash": str(unlock_data.get("sha256_hash") or ""),
            "require_esign_before_download": bool(unlock_data.get("require_esign_before_download", False)),
            "esign_license_title": str(unlock_data.get("esign_license_title") or ""),
            "esign_license_body": str(unlock_data.get("esign_license_body") or ""),
        }
    except HTTPException as he:
        return JSONResponse(status_code=he.status_code, content={"detail": str(he.detail)})
    except Exception as e:
        traceback.print_exc()
        return JSONResponse(status_code=500, content={"detail": f"Could not unlock download: {str(e)}"})


@app.post("/api/store/checkout")
async def store_paid_checkout(request: Request, payload: dict, background_tasks: BackgroundTasks):
    items_req = _normalize_cart_items_payload(payload)
    file_id, primary_qty = items_req[0]
    all_pids = [pid for pid, _ in items_req]
    qty_map = {pid: qty for pid, qty in items_req}
    is_multi_item = len(items_req) > 1
    buyer_email = str(payload.get("buyer_email") or "").strip().lower()
    raw_coupon = str(payload.get("coupon_code") or payload.get("promo_code") or "").strip().upper()
    raw_bref = str(payload.get("referral_code") or payload.get("bref") or "").strip().upper()
    preferred_gateway = str(payload.get("gateway") or "").strip().lower()
    raw_bump_ids = payload.get("bump_offer_ids") if isinstance(payload.get("bump_offer_ids"), list) else []
    raw_upsell_offer_id = payload.get("upsell_offer_id")

    if not buyer_email or "@" not in buyer_email or "." not in buyer_email.split("@")[-1]:
        raise HTTPException(status_code=400, detail="Please enter a valid email address for receipt & download delivery.")

    rates = await asyncio.to_thread(get_currency_rates_per_usd)
    verified_bumps = []
    verified_pp_upsell = None
    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute("""
            SELECT df.id, df.user_id, df.filename, df.product_title, df.price_usd, df.price_currency, df.base_price, df.is_free_lead_magnet,
                   df.download_link_expiry_hours,
                   COALESCE(df.is_physical, FALSE) AS is_physical,
                   u.email AS creator_email, u.tier, u.plan_price, u.subscription_end_at, u.storage_quota_bytes,
                   u.payout_method, u.payout_details, u.stripe_payouts_enabled,
                   u.cashfree_active, u.cashfree_vendor_id, u.cashfree_label, u.cashfree_upi, u.cashfree_bank_last4,
                   u.paypal_active, u.paypal_email, u.paypal_payer_id,
                   u.wise_active, u.wise_handle,
                   u.brand_title,
                   cs.handle AS store_handle, cs.display_name AS store_name,
                   cs.delivery_conditions AS store_delivery_conditions,
                   COALESCE(cs.store_frozen, FALSE) AS store_frozen
            FROM drive_files df
            JOIN users u ON u.user_id::text = df.user_id::text
            LEFT JOIN creator_stores cs ON cs.user_id::text = df.user_id::text
            WHERE df.id::text = ANY(%s) AND COALESCE(df.is_listed, FALSE) = TRUE
        """, (all_pids,))
        found_rows = [dict(r) for r in (cursor.fetchall() or [])]
        by_id = {str(r["id"]): r for r in found_rows}
        if len(by_id) != len(all_pids):
            raise HTTPException(status_code=404, detail="One or more products were not found.")
        ordered_rows = [by_id[pid] for pid in all_pids]
        creator_uids = {str(r["user_id"]) for r in ordered_rows}
        if len(creator_uids) != 1:
            raise HTTPException(status_code=400, detail="All cart items must belong to the same store.")

        row_dict = ordered_rows[0]
        if bool(row_dict.get("store_frozen", False)):
            raise HTTPException(status_code=403, detail="This store is temporarily paused pending verification.")
        creator_ident_keys = _user_ident_keys(row_dict)
        price_currency, base_price, _, is_free_item = _extract_product_pricing(row_dict)

        coupon = None
        disc_map = {}
        verified_bref = None
        # Server-verified post-purchase upsell discount (single-item only, never trusts client amounts)
        if not is_multi_item and raw_upsell_offer_id not in (None, ""):
            verified_pp_upsell = resolve_verified_post_purchase_upsell(
                cursor, creator_ident_keys, raw_upsell_offer_id, file_id, rates
            )
            if not verified_pp_upsell:
                raise HTTPException(status_code=400, detail="Selected special offer is no longer active.")
            if not is_free_item and base_price > 0:
                pct = max(0.0, min(100.0, float(verified_pp_upsell.get("discount_percent") or 0.0)))
                disc_map[file_id] = pct
        else:
            if raw_coupon:
                matched_any = False
                for r in ordered_rows:
                    try:
                        c_hit = validate_promo_for_file(cursor, row_dict["user_id"], raw_coupon, str(r["id"]))
                        coupon = c_hit
                        disc_map[str(r["id"])] = float(c_hit["discount_percent"])
                        matched_any = True
                    except HTTPException:
                        pass
                if not matched_any:
                    # Re-run on primary item to raise the exact descriptive validation error
                    validate_promo_for_file(cursor, row_dict["user_id"], raw_coupon, file_id)
            if raw_bref:
                _pre_sub = _compute_verified_cart_pricing(ordered_rows, qty_map, rates, {}, [])
                try:
                    verified_bref = resolve_referral_discount_for_checkout(
                        cursor, creator_ident_keys, raw_bref, buyer_email, _pre_sub["subtotal_usd"]
                    )
                except ValueError as _bref_err:
                    raise HTTPException(status_code=400, detail=str(_bref_err))
                if verified_bref:
                    _bref_pct = float(verified_bref["friend_discount_percent"])
                    # Non-stacking rule: apply the HIGHER valid discount per item (never double-stack)
                    for r in ordered_rows:
                        _pid_s = str(r["id"])
                        if _bref_pct > float(disc_map.get(_pid_s, 0.0)):
                            disc_map[_pid_s] = _bref_pct
            if raw_bump_ids:
                cand_bumps = resolve_verified_checkout_bumps(
                    cursor, creator_ident_keys, file_id, raw_bump_ids, rates
                )
                # Exclude any bump offer whose product is already in the cart
                in_cart_set = set(all_pids)
                verified_bumps = [b for b in cand_bumps if str(b.get("product_id") or "") not in in_cart_set]
    finally:
        conn.close()

    has_physical_item = any(bool(r.get("is_physical", False)) for r in ordered_rows)
    fulfillment_mode = str(payload.get("fulfillment_mode") or "shipping").strip().lower()
    if fulfillment_mode not in ("shipping", "local_pickup"):
        fulfillment_mode = "shipping"
    physical_delivery = None
    delivery_conditions_snap = None
    if has_physical_item:
        if fulfillment_mode == "local_pickup":
            buyer_phone_lp = _validate_phone_number(payload.get("buyer_phone") or "", required=True)
            rec_name_lp = str((payload.get("shipping_address") or {}).get("recipient_name") or payload.get("recipient_name") or buyer_email.split("@")[0]).strip()[:120]
            physical_delivery = {
                "buyer_phone": buyer_phone_lp,
                "country_code": resolve_country_code(payload.get("country_code") or (payload.get("shipping_address") or {}).get("country_code") or ""),
                "shipping_address_json": json.dumps({"recipient_name": rec_name_lp, "street": "Local Pickup"}),
                "delivery_lat": None,
                "delivery_lng": None,
                "google_maps_url": None,
                "buyer_delivery_note": str(payload.get("buyer_delivery_note") or "").strip()[:1000],
            }
        else:
            physical_delivery = _validate_physical_delivery_payload(payload)
        delivery_conditions_snap = str(row_dict.get("store_delivery_conditions") or "").strip()[:4000] or None

    pricing = _compute_verified_cart_pricing(ordered_rows, qty_map, rates, disc_map, verified_bumps)
    _bref_code_val = str(verified_bref["referral_code"]) if verified_bref else None
    _bref_pct_val = float(verified_bref["friend_discount_percent"]) if verified_bref else 0.0
    _bref_disc_usd = round(max(0.0, pricing["subtotal_usd"] - pricing["items_final_usd"]), 2) if (verified_bref and not coupon) else 0.0
    _bref_disc_inr = round(max(0.0, pricing["subtotal_inr"] - pricing["items_final_inr"]), 2) if (verified_bref and not coupon) else 0.0
    # If free or 100% discounted by coupon AND no paid bumps attached, route directly to free unlock
    if pricing["is_free_total"]:
        return await store_free_unlock(request, {
            "file_id": file_id,
            "quantity": primary_qty,
            "cart_items": [{"product_id": p, "quantity": q} for p, q in items_req] if is_multi_item else None,
            "buyer_email": buyer_email,
            "coupon_code": raw_coupon,
            "recovery_token": payload.get("recovery_token") or "",
            "buyer_phone": payload.get("buyer_phone") or "",
            "shipping_address": payload.get("shipping_address"),
            "delivery_lat": payload.get("delivery_lat"),
            "delivery_lng": payload.get("delivery_lng"),
            "buyer_delivery_note": payload.get("buyer_delivery_note") or "",
        }, background_tasks)

    bump_total_usd = pricing["bump_total_usd"]
    bump_total_inr = pricing["bump_total_inr"]

    payout = _extract_creator_payout_summary(row_dict)
    if not payout["is_paid_tier"]:
        raise HTTPException(
            status_code=403,
            detail="Creator must be on an active Zephyr Plus ($3) or Pro ($5) plan to accept paid storefront orders."
        )
    if not payout["payout_connected"]:
        raise HTTPException(
            status_code=400,
            detail="Creator has not connected a verified PayPal or Cashfree payout account yet."
        )

    rails = get_seller_active_payout_rails(row_dict)
    if preferred_gateway == "cashfree":
        if not rails["cashfree_active"]:
            active_desc = " + ".join(rails["active_names"]) or "another rail"
            raise HTTPException(
                status_code=400,
                detail=f"This creator currently accepts payouts via {active_desc}. Please switch to an active rail to continue."
            )
        active_gateway = "cashfree"
    elif preferred_gateway == "paypal":
        if not rails["paypal_active"]:
            active_desc = " + ".join(rails["active_names"]) or "another rail"
            raise HTTPException(
                status_code=400,
                detail=f"This creator currently accepts payouts via {active_desc}. Please switch to an active rail to continue."
            )
        active_gateway = "paypal"
    else:
        active_gateway = payout["payout_method"]

    shared_curr = pricing["shared_currency"]
    # Zero-drift settlement: exact INR on Cashfree, exact native PayPal currency on PayPal when uniform
    shipping_fee_val = 0.0
    shipping_profile_name_val = None
    delivery_country_code_val = physical_delivery.get("country_code") if physical_delivery else None
    if active_gateway == "cashfree":
        if shared_curr == "INR":
            base_charge = round(pricing["shared_native_final"], 2)
        else:
            base_charge = round(pricing["items_final_inr"], 2)
        item_sub_for_ship = base_charge
        charge_amount = round(max(1.0, base_charge + bump_total_inr), 2)
        charge_currency = "INR"
    else:
        all_bump_match_native = verified_bumps and all(
            str(b.get("currency") or "").upper() == shared_curr for b in verified_bumps
        )
        if shared_curr in PAYPAL_GLOBAL_CURRENCIES and (not verified_bumps or all_bump_match_native):
            charge_currency = shared_curr
            base_charge = _round_currency_amount(pricing["shared_native_final"], shared_curr)
            bump_in_charge = sum(float(b["offer_price"]) for b in verified_bumps)
            item_sub_for_ship = base_charge
            charge_amount = _round_currency_amount(base_charge + bump_in_charge, charge_currency)
        else:
            charge_currency = "USD"
            item_sub_for_ship = round(pricing["items_final_usd"], 2)
            charge_amount = round(pricing["items_final_usd"] + bump_total_usd, 2)

    # STRICT SERVER-SIDE SHIPPING ELIGIBILITY & FEE ENFORCEMENT (PHYSICAL ITEMS ONLY)
    if has_physical_item:
        phys_pids_chk = [str(r["id"]) for r in ordered_rows if bool(r.get("is_physical", False))]
        phys_qty_chk = sum(int(qty_map.get(pid, 1)) for pid in phys_pids_chk)
        ship_quote = await asyncio.to_thread(
            lambda: resolve_physical_shipping_quote(
                merchant_id=row_dict["user_id"],
                product_id=phys_pids_chk[0],
                country_code=delivery_country_code_val or "",
                quantity=phys_qty_chk,
                item_subtotal=item_sub_for_ship,
                checkout_currency=charge_currency,
                fulfillment_mode=fulfillment_mode,
                product_ids=phys_pids_chk,
                rates_override=rates,
            )
        )
        if not ship_quote.get("eligible"):
            raise HTTPException(
                status_code=400,
                detail=str(ship_quote.get("reason") or "This merchant does not deliver to the selected country."),
            )
        shipping_fee_val = round(max(0.0, float(ship_quote.get("shipping_fee") or 0.0)), 2)
        shipping_profile_name_val = str(ship_quote.get("profile_name") or "").strip()[:120] or None
        delivery_country_code_val = str(ship_quote.get("country_code") or delivery_country_code_val or "").strip()[:8] or None
        charge_amount = _round_currency_amount(charge_amount + shipping_fee_val, charge_currency)

    if active_gateway == "cashfree":
        if charge_amount < 1.0:
            raise HTTPException(status_code=400, detail="Minimum Cashfree charge is ₹1.00 INR.")
    else:
        paypal_usd_amount = charge_amount if charge_currency == "USD" else _convert_between_currencies(charge_amount, charge_currency, "USD", rates)
        if paypal_usd_amount < 1.00:
            raise HTTPException(
                status_code=400,
                detail="PayPal requires a minimum of $1.00 USD. Please use Cashfree (INR / UPI) for this item.",
            )

    if is_multi_item:
        item_label = ", ".join(
            f"{it['title']}" + (f" ×{it['quantity']}" if it["quantity"] > 1 else "")
            for it in pricing["line_items"]
        )
    else:
        prod_title = row_dict.get("product_title") or row_dict.get("filename") or "Digital Download"
        item_label = f"{prod_title} ×{primary_qty}" if primary_qty > 1 else prod_title
    if verified_bumps:
        item_label = f"{item_label} + {len(verified_bumps)} add-on{'s' if len(verified_bumps) > 1 else ''}"
    item_label = item_label[:180]

    escrow_result = await create_escrow_checkout({
        "creator_user_id": row_dict["user_id"],
        "creator_email": row_dict.get("creator_email") or "",
        "file_id": file_id,
        "file_name": item_label,
        "price_usd": charge_amount,
        "currency": charge_currency,
        "gateway": active_gateway,
        "buyer_email": buyer_email,
        "buyer_name": buyer_email.split("@")[0][:60] or "Zephyr Buyer",
    })

    tx_ref = escrow_result.get("tx_ref") or ""
    unlock_token = secrets.token_urlsafe(32)
    conn = get_db()
    cursor = conn.cursor()
    store_name_val = row_dict.get("store_name") or row_dict.get("brand_title") or "Zephyr Creator Store"
    store_handle_val = (row_dict.get("store_handle") or "").strip().lower() or None
    seller_email_val = (row_dict.get("creator_email") or "").strip().lower() or None
    _raw_ref = str(payload.get("affiliate_code") or payload.get("ref_code") or request.cookies.get("zephyr_ref") or "").strip().upper()
    ref_code_val = re.sub(r"[^A-Z0-9_-]", "", _raw_ref)[:64] or None
    exp_hours = int(row_dict.get("download_link_expiry_hours") or 168)
    dl_expires_at = (datetime.utcnow() + timedelta(hours=exp_hours)) if exp_hours > 0 else None
    bump_ids_json = json.dumps([int(b["offer_id"]) for b in verified_bumps])
    upsell_items_json = json.dumps(verified_bumps)
    cart_items_json = json.dumps(pricing["line_items"])
    pp_offer_id_val = int(verified_pp_upsell["offer_id"]) if verified_pp_upsell else None
    recovery_tok_val = str(payload.get("recovery_token") or "").strip()[:120] or None
    try:
        cursor.execute("""
            INSERT INTO store_leads_orders (
                creator_user_id, seller_id, seller_email, store_handle, store_name,
                file_id, item_title, buyer_email, gateway, payment_provider,
                amount, currency, coupon_code, tx_ref, unlock_token, status, coupon_counted, receipt_sent,
                ref_code, download_expires_at, upsell_items_json, bump_offer_ids_json, upsell_offer_id, recovery_token,
                quantity, cart_items_json,
                buyer_referral_code, buyer_referral_discount_usd, buyer_referral_discount_inr, buyer_referral_friend_discount_pct,
                is_physical, buyer_phone, shipping_address_json, delivery_lat, delivery_lng, google_maps_url, buyer_delivery_note, delivery_conditions_snapshot, physical_emails_sent,
                shipping_fee, shipping_profile_name, delivery_country_code, fulfillment_mode
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'pending', FALSE, FALSE, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, FALSE, %s, %s, %s, %s)
            ON CONFLICT (tx_ref) DO NOTHING
        """, (
            row_dict["user_id"], row_dict["user_id"], seller_email_val, store_handle_val, store_name_val,
            file_id, item_label, buyer_email, active_gateway, active_gateway,
            charge_amount, charge_currency, coupon["code"] if coupon else None,
            tx_ref, unlock_token, ref_code_val, dl_expires_at, upsell_items_json, bump_ids_json, pp_offer_id_val, recovery_tok_val,
            int(pricing["total_qty"]), cart_items_json,
            _bref_code_val, _bref_disc_usd, _bref_disc_inr, _bref_pct_val,
            bool(has_physical_item),
            physical_delivery["buyer_phone"] if physical_delivery else None,
            physical_delivery["shipping_address_json"] if physical_delivery else None,
            physical_delivery["delivery_lat"] if physical_delivery else None,
            physical_delivery["delivery_lng"] if physical_delivery else None,
            physical_delivery["google_maps_url"] if physical_delivery else None,
            physical_delivery["buyer_delivery_note"] if physical_delivery else None,
            delivery_conditions_snap,
            round(float(shipping_fee_val), 2),
            shipping_profile_name_val,
            delivery_country_code_val,
            fulfillment_mode if has_physical_item else "digital"
        ))
        conn.commit()
    except Exception:
        conn.rollback()
    finally:
        conn.close()

    return escrow_result


@app.get("/download/{file_id}")
async def storefront_paid_return_download(
    request: Request,
    file_id: str,
    unlocked: str = "",
    tx_ref: str = "",
    payment_error: str = "",
    canceled: str = "",
):
    """
    Receives return redirects from the UNTOUCHED /api/escrow/paypal/capture and
    /api/escrow/cashfree/verify endpoints, atomically marks the storefront order PAID,
    counts coupon usage once, dispatches a non-blocking unlock email, and sends the
    buyer directly to their storefront unlock state.
    """
    clean_tx = (tx_ref or "").strip()
    store_handle = ""

    conn = get_db()
    cursor = conn.cursor()
    email_job = None
    try:
        cursor.execute("""
            SELECT df.id, df.user_id, df.filename, df.product_title,
                   cs.handle AS store_handle, cs.display_name AS store_name, u.brand_title
            FROM drive_files df
            JOIN users u ON u.user_id::text = df.user_id::text
            LEFT JOIN creator_stores cs ON cs.user_id::text = df.user_id::text
            WHERE df.id::text = %s::text
            LIMIT 1
        """, (file_id,))
        file_row = cursor.fetchone()
        if file_row:
            store_handle = file_row.get("store_handle") or ""

        if payment_error or canceled:
            if store_handle:
                err_q = urllib.parse.quote(payment_error or "Payment canceled")
                return RedirectResponse(url=f"/store/@{urllib.parse.quote(store_handle)}?payment_error={err_q}")
            return HTMLResponse(
                f"<html><body style='background:#05070d;color:#f8fafc;font-family:sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;padding:24px;'><div style='max-width:440px;background:#0f1628;border:1px solid rgba(255,255,255,.1);border-radius:20px;padding:28px;text-align:center;'><h2>Payment Not Completed</h2><p style='color:#94a3b8;font-size:14px;'>{payment_error or 'Checkout was canceled before completion.'}</p><a href='/' style='display:inline-block;margin-top:12px;color:#38bdf8;'>Return Home</a></div></body></html>",
                status_code=200,
            )

        if unlocked == "true" and clean_tx:
            cursor.execute(
                "SELECT payment_status, file_id FROM escrow_payment_sessions WHERE tx_ref = %s LIMIT 1",
                (clean_tx,)
            )
            sess = cursor.fetchone()
            if sess and sess.get("payment_status") == "PAID" and str(sess.get("file_id")) == str(file_id):
                cursor.execute("""
                    UPDATE store_leads_orders
                    SET status = 'paid'
                    WHERE tx_ref = %s AND file_id::text = %s::text AND status = 'pending'
                    RETURNING id, tx_ref, creator_user_id, seller_email, store_handle, store_name, file_id, buyer_email, amount, currency, coupon_code, unlock_token, coupon_counted, ref_code, gateway, item_title, recovery_token, buyer_referral_code, buyer_referral_discount_usd, buyer_referral_discount_inr, buyer_referral_friend_discount_pct
                """, (clean_tx, file_id))
                newly_paid = cursor.fetchone()
                if newly_paid:
                    if newly_paid.get("coupon_code") and not newly_paid.get("coupon_counted"):
                        cursor.execute(
                            "SELECT id FROM store_coupons WHERE user_id::text = %s::text AND UPPER(code) = %s LIMIT 1",
                            (newly_paid["creator_user_id"], str(newly_paid["coupon_code"]).upper())
                        )
                        c_row = cursor.fetchone()
                        if c_row and _increment_coupon_atomic(cursor, c_row["id"], newly_paid["creator_user_id"]):
                            cursor.execute("UPDATE store_leads_orders SET coupon_counted = TRUE WHERE id::text = %s::text", (newly_paid["id"],))
                    _record_affiliate_conversion_sync(cursor, dict(newly_paid), str(newly_paid["creator_user_id"]))
                    try:
                        record_upsell_conversions_sync(cursor, dict(newly_paid), get_currency_rates_per_usd())
                    except Exception as _ue:
                        print(f"[UPSELL CONV NOTICE]: {_ue}", flush=True)
                    conn.commit()
                    try:
                        if newly_paid.get("ref_code") and not newly_paid.get("buyer_referral_code"):
                            process_affiliate_conversion_for_order(
                                get_db,
                                dict(newly_paid),
                                get_currency_rates_per_usd(),
                                _get_public_base_url(request),
                                send_email_async=True,
                            )
                    except Exception as _aff_dl_ex:
                        print(f"[AFFILIATE DOWNLOAD NOTICE]: {_aff_dl_ex}", flush=True)
                    try:
                        mark_abandoned_cart_recovered(
                            get_db,
                            str(newly_paid.get("creator_user_id") or ""),
                            str(newly_paid.get("buyer_email") or ""),
                            str(file_id),
                            clean_tx,
                            recovery_token=newly_paid.get("recovery_token"),
                        )
                    except Exception:
                        pass
                    try:
                        upsert_email_subscriber(
                            get_db,
                            str(newly_paid.get("creator_user_id") or ""),
                            str(newly_paid.get("buyer_email") or ""),
                            source="paid_buyer",
                        )
                    except Exception:
                        pass
                    try:
                        if newly_paid.get("buyer_referral_code"):
                            threading.Thread(
                                target=process_referral_conversion_for_order,
                                args=(get_db, dict(newly_paid), get_currency_rates_per_usd(), _get_public_base_url(request)),
                                daemon=True,
                            ).start()
                    except Exception:
                        pass
                    try:
                        _wh_emit_order_paid(dict(newly_paid), clean_tx, "")
                    except Exception:
                        pass

                    base_url = _get_public_base_url(request)
                    email_job = (clean_tx, False, base_url)

                # Safety-net idempotent invoice & physical order email dispatch (no-op if already sent)
                base_url = _get_public_base_url(request)
                asyncio.create_task(
                    asyncio.to_thread(_send_invoice_for_tx_sync, *(email_job or (clean_tx, False, base_url)))
                )
                asyncio.create_task(
                    asyncio.to_thread(_send_physical_order_emails_sync, clean_tx)
                )

                if store_handle:
                    return RedirectResponse(
                        url=f"/store/@{urllib.parse.quote(store_handle)}?unlocked=true&tx_ref={urllib.parse.quote(clean_tx)}&file_id={urllib.parse.quote(file_id)}"
                    )

                dl_path = f"/api/store/download/{urllib.parse.quote(file_id)}?tx_ref={urllib.parse.quote(clean_tx)}"
                prod_title = (file_row.get("product_title") if file_row else None) or (file_row.get("filename") if file_row else None) or "Digital Download"
                return HTMLResponse(
                    f"""<!DOCTYPE html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>Download Ready | Zephyr</title></head>
                    <body style='margin:0;background:#05070d;color:#f8fafc;font-family:system-ui,-apple-system,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;padding:24px;'>
                    <div style='max-width:460px;width:100%;background:rgba(15,22,40,0.95);border:1px solid rgba(16,185,129,0.35);border-radius:24px;padding:32px;text-align:center;box-shadow:0 25px 60px rgba(0,0,0,0.7);'>
                      <div style='width:56px;height:56px;border-radius:16px;background:rgba(16,185,129,0.15);border:1px solid rgba(16,185,129,0.4);color:#34d399;font-size:26px;display:flex;align-items:center;justify-content:center;margin:0 auto 16px;'>✓</div>
                      <h1 style='margin:0 0 8px;font-size:22px;'>Payment Confirmed</h1>
                      <p style='margin:0 0 22px;color:#94a3b8;font-size:14px;'>Your download for <strong style='color:#fff;'>{prod_title}</strong> is unlocked.</p>
                      <a href='{dl_path}' style='display:block;padding:14px 20px;border-radius:14px;background:linear-gradient(135deg,#10b981,#4f46e5);color:#fff;font-weight:800;text-decoration:none;font-size:14px;'>Download File Now</a>
                      <p style='margin:16px 0 0;font-size:11px;color:#64748b;font-family:monospace;'>Ref: {clean_tx}</p>
                    </div></body></html>""",
                    status_code=200,
                )
    except Exception:
        conn.rollback()
    finally:
        conn.close()

    if store_handle:
        return RedirectResponse(url=f"/store/@{urllib.parse.quote(store_handle)}?product={urllib.parse.quote(file_id)}")
    return RedirectResponse(url=f"/embed/product/{urllib.parse.quote(file_id)}")


@app.get("/api/store/download/{file_id}")
async def store_authorized_download(file_id: str, tx_ref: str = "", token: str = ""):
    if not tx_ref and not token:
        raise HTTPException(status_code=403, detail="Missing unlock token or payment reference.")

    conn = get_db()
    cursor = conn.cursor()
    try:
        order_row = None
        authorized = False
        if token:
            cursor.execute("""
                SELECT id, tx_ref, creator_user_id, buyer_email, file_id, upsell_items_json,
                       COALESCE(cart_items_json, '[]') AS cart_items_json,
                       COALESCE(download_count, 0) AS download_count, download_expires_at, esign_signed_at
                FROM store_leads_orders
                WHERE unlock_token = %s AND status IN ('paid', 'completed')
                  AND (file_id::text = %s::text OR COALESCE(upsell_items_json, '[]') LIKE %s OR COALESCE(cart_items_json, '[]') LIKE %s)
                LIMIT 1
            """, (token.strip(), file_id, f'%{file_id}%', f'%{file_id}%'))
            cand = cursor.fetchone()
            if cand:
                _ok_match = str(cand.get("file_id") or "") == str(file_id)
                if not _ok_match:
                    try:
                        _items = json.loads(str(cand.get("upsell_items_json") or "[]"))
                        _ok_match = any(isinstance(_x, dict) and str(_x.get("product_id") or "") == str(file_id) for _x in _items)
                    except Exception:
                        _ok_match = False
                if not _ok_match:
                    try:
                        _citems = json.loads(str(cand.get("cart_items_json") or "[]"))
                        _ok_match = any(isinstance(_x, dict) and str(_x.get("product_id") or "") == str(file_id) for _x in _citems)
                    except Exception:
                        _ok_match = False
                if _ok_match:
                    order_row = cand
                    authorized = True
        if not authorized and tx_ref:
            cursor.execute("""
                SELECT id, tx_ref, creator_user_id, buyer_email, file_id, upsell_items_json,
                       COALESCE(cart_items_json, '[]') AS cart_items_json,
                       COALESCE(download_count, 0) AS download_count, download_expires_at, esign_signed_at
                FROM store_leads_orders
                WHERE tx_ref = %s AND status IN ('paid', 'completed')
                  AND (file_id::text = %s::text OR COALESCE(upsell_items_json, '[]') LIKE %s OR COALESCE(cart_items_json, '[]') LIKE %s)
                LIMIT 1
            """, (tx_ref.strip(), file_id, f'%{file_id}%', f'%{file_id}%'))
            cand2 = cursor.fetchone()
            if cand2:
                _ok_match2 = str(cand2.get("file_id") or "") == str(file_id)
                if not _ok_match2:
                    try:
                        _items2 = json.loads(str(cand2.get("upsell_items_json") or "[]"))
                        _ok_match2 = any(isinstance(_x, dict) and str(_x.get("product_id") or "") == str(file_id) for _x in _items2)
                    except Exception:
                        _ok_match2 = False
                if not _ok_match2:
                    try:
                        _citems2 = json.loads(str(cand2.get("cart_items_json") or "[]"))
                        _ok_match2 = any(isinstance(_x, dict) and str(_x.get("product_id") or "") == str(file_id) for _x in _citems2)
                    except Exception:
                        _ok_match2 = False
                if _ok_match2:
                    order_row = cand2
                    authorized = True
            if not authorized:
                cursor.execute("""
                    SELECT payment_status FROM escrow_payment_sessions
                    WHERE tx_ref = %s AND file_id::text = %s::text AND payment_status = 'PAID'
                    LIMIT 1
                """, (tx_ref.strip(), file_id))
                authorized = cursor.fetchone() is not None

        if not authorized:
            raise HTTPException(status_code=403, detail="Download not authorized. Please complete checkout first.")

        cursor.execute(
            """
            SELECT filename, file_type, s3_key,
                   COALESCE(max_downloads_per_buyer, 0) AS max_downloads_per_buyer,
                   COALESCE(download_link_expiry_hours, 168) AS download_link_expiry_hours,
                   COALESCE(require_esign_before_download, FALSE) AS require_esign_before_download
            FROM drive_files
            WHERE id::text = %s::text
            LIMIT 1
            """,
            (file_id,),
        )
        file_row = cursor.fetchone()
        if not file_row:
            raise HTTPException(status_code=404, detail="File no longer exists in the creator vault.")

        # Anti-Piracy Download Guard & Commercial E-Sign Enforcement
        if order_row:
            if bool(file_row.get("require_esign_before_download")) and not order_row.get("esign_signed_at"):
                raise HTTPException(
                    status_code=403,
                    detail="Please sign the commercial license agreement on your storefront unlock banner before downloading this file.",
                )
            exp_at = order_row.get("download_expires_at")
            if exp_at:
                exp_naive = exp_at.astimezone(timezone.utc).replace(tzinfo=None) if getattr(exp_at, "tzinfo", None) else exp_at
                if exp_naive < datetime.utcnow():
                    raise HTTPException(
                        status_code=403,
                        detail="Your download link has expired. Please contact the creator to reset your download window.",
                    )
            max_dl = int(file_row.get("max_downloads_per_buyer") or 0)
            if max_dl > 0:
                cursor.execute(
                    """
                    UPDATE store_leads_orders
                    SET download_count = COALESCE(download_count, 0) + 1
                    WHERE id = %s AND COALESCE(download_count, 0) < %s
                    RETURNING download_count
                    """,
                    (order_row["id"], max_dl),
                )
                if not cursor.fetchone():
                    conn.rollback()
                    raise HTTPException(
                        status_code=403,
                        detail=f"Download limit reached ({max_dl}/{max_dl} downloads used). Please contact the creator to reset your downloads.",
                    )
                conn.commit()
            else:
                cursor.execute(
                    "UPDATE store_leads_orders SET download_count = COALESCE(download_count, 0) + 1 WHERE id = %s",
                    (order_row["id"],),
                )
                conn.commit()
            try:
                emit_webhook_event(get_db, str(order_row.get("creator_user_id") or ""), "download.completed", {
                    "order_id": order_row["id"],
                    "tx_ref": str(order_row.get("tx_ref") or ""),
                    "file_id": str(file_id),
                    "filename": str(file_row.get("filename") or ""),
                    "buyer_email": str(order_row.get("buyer_email") or ""),
                    "download_count": int(order_row.get("download_count") or 0) + 1,
                })
            except Exception:
                pass

    finally:
        conn.close()

    try:
        safe_ct = _resolve_safe_content_type(file_row["filename"], str(file_row.get("file_type") or ""))
        presigned_url = s3_client.generate_presigned_url(
            "get_object",
            Params={
                "Bucket": R2_BUCKET_NAME,
                "Key": file_row["s3_key"],
                "ResponseContentDisposition": _safe_download_disposition(file_row["filename"]),
                "ResponseContentType": safe_ct,
            },
            ExpiresIn=3600,
        )
        return RedirectResponse(url=presigned_url)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Could not generate download link: {str(e)}")


# ----------------- Unified Buyer & Seller Transactions APIs -----------------
def _serialize_tx_row(row: dict, role: str) -> dict:
    provider = str(row.get("payment_provider") or row.get("gateway") or "free").strip().lower()
    handle = str(row.get("store_handle") or row.get("live_store_handle") or "").strip().lstrip("@")
    store_name = row.get("store_name") or row.get("live_store_name") or row.get("brand_title") or (f"@{handle}" if handle else "Zephyr Creator Store")
    item_title = row.get("item_title") or row.get("product_title") or row.get("filename") or "Digital Deliverable"
    file_id = str(row.get("file_id") or "").strip()
    tx_ref = str(row.get("tx_ref") or "").strip()
    status = str(row.get("status") or "pending").strip().lower()
    unlock_token = str(row.get("unlock_token") or "").strip()
    download_url = ""
    if role == "purchase" and status in ("paid", "completed", "unlocked") and file_id:
        if provider == "free" and unlock_token:
            download_url = f"/api/store/download/{urllib.parse.quote(file_id)}?token={urllib.parse.quote(unlock_token)}"
        elif tx_ref:
            download_url = f"/api/store/download/{urllib.parse.quote(file_id)}?tx_ref={urllib.parse.quote(tx_ref)}"

    ext = _extract_file_ext(row.get("filename") or "") if row.get("filename") else ""
    size_label = _format_file_size(row.get("size_bytes") or 0) if row.get("size_bytes") else ""
    item_meta = " • ".join([p for p in [ext, size_label] if p])

    return {
        "id": row.get("id"),
        "tx_ref": tx_ref,
        "role": role,
        "buyer_email": str(row.get("buyer_email") or "").strip().lower(),
        "seller_email": str(row.get("seller_email") or row.get("live_seller_email") or "").strip().lower(),
        "store_handle": handle,
        "store_name": store_name,
        "file_id": file_id,
        "item_title": item_title,
        "item_meta": item_meta,
        "amount": float(row.get("amount") or 0.0),
        "currency": str(row.get("currency") or "USD").upper(),
        "payment_provider": provider,
        "coupon_code": row.get("coupon_code") or "",
        "status": status,
        "receipt_sent": bool(row.get("receipt_sent", False)),
        "download_url": download_url,
        "created_at": str(row.get("created_at") or "")[:19],
    }


@app.get("/api/transactions")
async def get_user_transactions(request: Request, response: Response, user_id: Optional[str] = None, refresh: Optional[str] = None):
    response.headers["Cache-Control"] = "private, no-store"
    user_dict = _resolve_authenticated_store_user(request, user_id)
    uid = str(user_dict.get("user_id") or "").strip()
    email = str(user_dict.get("email") or "").strip().lower()
    ident_keys = _user_ident_keys(user_dict, user_id or "")

    def _fetch_transactions_sync(creator_uid: str, user_email: str, keys: List[str]):
        base_select = """
            SELECT o.id, o.tx_ref, o.file_id, o.buyer_email, o.gateway, o.payment_provider,
                   o.amount, o.currency, o.coupon_code, o.unlock_token, o.status,
                   COALESCE(o.receipt_sent, FALSE) AS receipt_sent, o.created_at,
                   o.creator_user_id, o.seller_id, o.seller_email, o.store_handle, o.store_name, o.item_title,
                   df.filename, df.product_title, df.size_bytes,
                   df.delivery_access_url, df.delivery_notes, df.sha256_hash,
                   cs.handle AS live_store_handle, cs.display_name AS live_store_name, cs.registered_mobile AS live_registered_mobile,
                   u.brand_title, u.email AS live_seller_email
            FROM store_leads_orders o
            LEFT JOIN drive_files df ON df.id::text = o.file_id::text
            LEFT JOIN users u ON u.user_id::text = COALESCE(o.seller_id, o.creator_user_id)::text
            LEFT JOIN creator_stores cs ON LOWER(cs.user_id::text) = LOWER(COALESCE(o.seller_id, o.creator_user_id)::text)
        """
        def _q_purchases():
            if not user_email:
                return []
            c = get_db()
            try:
                cur = c.cursor()
                cur.execute(
                    base_select + " WHERE LOWER(o.buyer_email) = LOWER(%s) ORDER BY o.created_at DESC LIMIT 250",
                    (user_email,),
                )
                return [dict(r) for r in cur.fetchall()]
            finally:
                c.close()

        def _q_sales():
            c = get_db()
            try:
                cur = c.cursor()
                cur.execute(
                    base_select + """
                    WHERE LOWER(COALESCE(o.seller_id, o.creator_user_id)::text) = ANY(%s)
                       OR LOWER(COALESCE(o.creator_user_id, '')::text) = ANY(%s)
                       OR LOWER(COALESCE(o.seller_email, '')) = ANY(%s)
                    ORDER BY o.created_at DESC
                    LIMIT 250
                    """,
                    (keys, keys, keys),
                )
                return [dict(r) for r in cur.fetchall()]
            finally:
                c.close()
        return _q_purchases, _q_sales

    _q_purchases, _q_sales = _fetch_transactions_sync(uid, email, ident_keys)
    purchases_raw, sales_raw = await asyncio.gather(
        asyncio.to_thread(_q_purchases),
        asyncio.to_thread(_q_sales),
    )

    purchases = [_serialize_tx_row(r, "purchase") for r in purchases_raw]
    sales = [_serialize_tx_row(r, "sale") for r in sales_raw]
    paid_statuses = {"paid", "completed", "unlocked"}
    rev_inr = round(sum(s["amount"] for s in sales if s["currency"] == "INR" and s["status"] in paid_statuses), 2)
    rev_usd = round(sum(s["amount"] for s in sales if s["currency"] == "USD" and s["status"] in paid_statuses), 2)
    return {
        "purchases": purchases,
        "sales": sales,
        "summary": {
            "total_purchases_count": len(purchases),
            "total_sales_count": len(sales),
            "total_revenue_inr": rev_inr,
            "total_revenue_usd": rev_usd,
        },
    }


@app.post("/api/transactions/{tx_ref}/resend-bill")
async def resend_transaction_bill(tx_ref: str, request: Request):
    explicit_uid = request.query_params.get("user_id")
    if not explicit_uid:
        try:
            body = await request.json()
            if isinstance(body, dict):
                explicit_uid = body.get("user_id")
        except Exception:
            explicit_uid = None
    user_dict = _resolve_authenticated_store_user(request, explicit_uid)
    uid = str(user_dict.get("user_id") or "").strip()
    email = str(user_dict.get("email") or "").strip().lower()
    clean_tx = (tx_ref or "").strip()
    if not clean_tx:
        raise HTTPException(status_code=400, detail="Missing transaction reference.")

    def _verify_owner_sync():
        conn = get_db()
        cursor = conn.cursor()
        try:
            cursor.execute("""
                SELECT tx_ref, buyer_email, creator_user_id, seller_id, seller_email
                FROM store_leads_orders
                WHERE tx_ref = %s
                LIMIT 1
            """, (clean_tx,))
            return cursor.fetchone()
        finally:
            conn.close()

    row = await asyncio.to_thread(_verify_owner_sync)
    if not row:
        raise HTTPException(status_code=404, detail="Transaction not found.")

    r = dict(row)
    is_buyer = bool(email and str(r.get("buyer_email") or "").strip().lower() == email)
    is_seller = (
        str(r.get("seller_id") or r.get("creator_user_id") or "").strip() == uid
        or bool(email and str(r.get("seller_email") or "").strip().lower() == email)
    )
    if not is_buyer and not is_seller:
        raise HTTPException(status_code=403, detail="Not authorized to resend this invoice.")

    base_url = _get_public_base_url(request)
    sent = await asyncio.to_thread(_send_invoice_for_tx_sync, clean_tx, True, base_url)
    if not sent:
        raise HTTPException(status_code=502, detail="Could not send invoice email right now. Please try again.")
    return {"status": "sent", "tx_ref": clean_tx}


# ----------------- Direct Storefront Cover & Banner Upload (Permanent R2 URLs) -----------------
_ALLOWED_STORE_IMG_MAGIC = {
    "png": (b"\x89PNG\r\n\x1a\n", "image/png"),
    "jpg": (b"\xff\xd8\xff", "image/jpeg"),
    "webp": (b"RIFF", "image/webp"),
}

def _detect_valid_image_type(data: bytes, filename: str) -> tuple:
    if len(data) < 12:
        return "", ""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png", "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpg", "image/jpeg"
    if data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        return "webp", "image/webp"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "gif", "image/gif"
    return "", ""

def _is_zephyr_hosted_url(url: str) -> bool:
    u = (url or "").strip()
    if not u:
        return False
    if u.startswith("/api/media/public/") or u.startswith("/static/"):
        return True
    r2_pub = (os.getenv("R2_PUBLIC_URL", "").strip() or R2_PUBLIC_DOMAIN).rstrip("/")
    if r2_pub and u.startswith(r2_pub + "/"):
        return True
    return False

def _validate_public_http_url(url: str) -> str:
    """Strict SSRF guard: allows only http/https URLs resolving strictly to public IPs."""
    import socket
    import ipaddress

    raw = (url or "").strip()
    if not raw:
        raise ValueError("Empty URL.")
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Only http/https URLs are allowed.")
    host = parsed.hostname.strip().lower().rstrip(".")
    if host in ("localhost", "ip6-localhost", "metadata.google.internal") or host.endswith(".localhost") or host.endswith(".local"):
        raise ValueError("Private/local hostnames are not allowed.")
    try:
        ip_literal = ipaddress.ip_address(host)
        if not ip_literal.is_global:
            raise ValueError("Private/reserved IP addresses are not allowed.")
    except ValueError as ve:
        if "not allowed" in str(ve):
            raise
        # Resolve DNS hostname and verify every returned IP is globally routable
        try:
            infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
        except Exception:
            raise ValueError(f"Could not resolve host: {host}")
        if not infos:
            raise ValueError(f"Could not resolve host: {host}")
        for info in infos:
            addr = info[4][0]
            ip_obj = ipaddress.ip_address(addr)
            if not ip_obj.is_global:
                raise ValueError("URL resolves to a private or reserved IP address.")
    return raw

def _extract_embedded_img_param(url: str) -> Optional[str]:
    try:
        parsed = urllib.parse.urlparse(url)
        qs = urllib.parse.parse_qs(parsed.query)
        for key in ("mediaurl", "imgurl", "url"):
            vals = qs.get(key)
            if vals and vals[0]:
                candidate = urllib.parse.unquote(vals[0]).strip()
                if candidate.startswith(("http://", "https://")):
                    return candidate
    except Exception:
        pass
    return None

def _extract_image_candidates_from_html(html_text: str, base_url: str) -> List[str]:
    import html as _html_lib
    candidates: List[str] = []
    seen = set()

    def _add(raw_val: str):
        if not raw_val:
            return
        val = _html_lib.unescape(raw_val).strip()
        val = val.replace("\\/", "/").replace("\\u002f", "/").replace("\\u002F", "/").replace("\\u003a", ":").replace("\\u0026", "&")
        if not val or val.startswith("data:") or val.startswith("javascript:"):
            return
        resolved = urllib.parse.urljoin(base_url, val)
        if not resolved.startswith(("http://", "https://")):
            return
        low = resolved.lower().split("?")[0]
        if low.endswith(".svg") or low.endswith(".ico"):
            return
        if resolved not in seen:
            seen.add(resolved)
            candidates.append(resolved)

    # 1. Bing Images embedded JSON "murl":"https://..."
    for m in re.finditer(r'["\']?murl["\']?\s*:\s*["\'](https?:[^"\']+)["\']', html_text, re.I):
        _add(m.group(1))
    # 2. og:image meta tags (both attribute orders)
    for m in re.finditer(r'<meta[^>]+(?:property|name)=["\']og:image["\'][^>]+content=["\']([^"\']+)["\']', html_text, re.I):
        _add(m.group(1))
    for m in re.finditer(r'<meta[^>]+content=["\']([^"\']+)["\'][^>]+(?:property|name)=["\']og:image["\']', html_text, re.I):
        _add(m.group(1))
    # 3. twitter:image meta tags (both attribute orders)
    for m in re.finditer(r'<meta[^>]+(?:name|property)=["\']twitter:image(?::src)?["\'][^>]+content=["\']([^"\']+)["\']', html_text, re.I):
        _add(m.group(1))
    for m in re.finditer(r'<meta[^>]+content=["\']([^"\']+)["\'][^>]+(?:name|property)=["\']twitter:image(?::src)?["\']', html_text, re.I):
        _add(m.group(1))
    # 4. <link rel="image_src" href="...">
    for m in re.finditer(r'<link[^>]+rel=["\']image_src["\'][^>]+href=["\']([^"\']+)["\']', html_text, re.I):
        _add(m.group(1))
    # 5. First valid non-icon/non-svg/non-tracker <img> src
    skip_words = ("1x1", "pixel", "tracker", "spacer", "favicon", "sprite", "badge", "blank.", "transparent.")
    for m in re.finditer(r'<img\b[^>]+src=["\']([^"\']+)["\']', html_text, re.I):
        src_val = m.group(1)
        if any(w in src_val.lower() for w in skip_words):
            continue
        _add(src_val)
        if len(candidates) >= 12:
            break
    return candidates

def _safe_http_get_with_redirects(requests_mod, url: str, headers: dict, max_redirects: int = 6, timeout: int = 10):
    """Fetches a URL while validating every redirect hop against SSRF rules."""
    cur_url = _validate_public_http_url(url)
    visited = []
    for _ in range(max_redirects + 1):
        resp = requests_mod.get(cur_url, headers=headers, timeout=timeout, allow_redirects=False, stream=True)
        if resp.status_code in (301, 302, 303, 307, 308):
            loc = resp.headers.get("Location") or resp.headers.get("location")
            resp.close()
            if not loc:
                raise ValueError("Redirect missing Location header.")
            next_url = urllib.parse.urljoin(cur_url, loc.strip())
            visited.append(cur_url)
            cur_url = _validate_public_http_url(next_url)
            continue
        return resp, cur_url, visited
    raise ValueError("Too many redirects.")

def _read_capped_bytes(resp, max_bytes: int) -> bytes:
    chunks = []
    total = 0
    try:
        for chunk in resp.iter_content(chunk_size=65536):
            if not chunk:
                continue
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("Remote file exceeds maximum allowed size.")
            chunks.append(chunk)
    finally:
        resp.close()
    return b"".join(chunks)

def _try_fetch_image_bytes(requests_mod, target_url: str, base_headers: dict, referer: Optional[str] = None, max_bytes: int = 8 * 1024 * 1024):
    """Attempts to download a validated image from target_url, retrying once with Origin Referer on 401/403."""
    headers = dict(base_headers)
    if referer:
        headers["Referer"] = referer
    resp, final_url, _ = _safe_http_get_with_redirects(requests_mod, target_url, headers=headers, timeout=10)
    if resp.status_code in (401, 403):
        resp.close()
        parsed_t = urllib.parse.urlparse(target_url)
        retry_ref = f"{parsed_t.scheme}://{parsed_t.netloc}/"
        if retry_ref != referer:
            retry_headers = dict(base_headers)
            retry_headers["Referer"] = retry_ref
            resp, final_url, _ = _safe_http_get_with_redirects(requests_mod, target_url, headers=retry_headers, timeout=10)
    if resp.status_code < 200 or resp.status_code >= 300:
        code = resp.status_code
        resp.close()
        return None, "", "", final_url, code

    ctype = (resp.headers.get("Content-Type") or "").split(";")[0].strip().lower()
    if ctype.startswith("text/html"):
        return None, ctype, "", final_url, resp.status_code  # caller handles HTML

    data = _read_capped_bytes(resp, max_bytes=max_bytes)
    ext, magic_mime = _detect_valid_image_type(data, final_url)
    if ext and magic_mime:
        return data, magic_mime, ext, final_url, 200
    if ctype.startswith("image/") and len(data) > 64:
        ext_map = {"image/png": "png", "image/jpeg": "jpg", "image/jpg": "jpg", "image/webp": "webp", "image/gif": "gif", "image/avif": "avif"}
        mapped_ext = ext_map.get(ctype)
        if mapped_ext:
            return data, ("image/jpeg" if mapped_ext == "jpg" else ctype), mapped_ext, final_url, 200
    return None, ctype, "", final_url, 200

def import_external_image_to_r2(user_id: str, raw_url: str) -> dict:
    """
    Safely resolves any external URL (direct image, hotlink-protected image, short link like
    sl.bing.net, Google/Bing image redirect, or webpage with og:image), downloads the image,
    and uploads a permanent copy to Cloudflare R2 under storefront-media/{user_id}/{uuid}.{ext}.
    """
    import requests as requests_mod

    orig_url = (raw_url or "").strip()
    if not orig_url:
        raise ValueError("Missing image URL.")
    if _is_zephyr_hosted_url(orig_url):
        return {"url": orig_url, "source_url": orig_url}

    normalized = _sanitize_external_url(orig_url)
    if not normalized:
        raise ValueError("Invalid URL.")
    _validate_public_http_url(normalized)

    browser_headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
        "Accept": "image/avif,image/webp,image/apng,image/*,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    }
    html_headers = {
        "User-Agent": browser_headers["User-Agent"],
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/*,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    }
    max_img_bytes = 8 * 1024 * 1024
    max_html_bytes = 512 * 1024

    def _store_in_r2(img_bytes: bytes, mime_type: str, ext: str) -> dict:
        safe_uid = re.sub(r"[^a-zA-Z0-9_-]", "_", str(user_id or "creator"))[:80] or "creator"
        object_key = f"storefront-media/{safe_uid}/{uuid.uuid4().hex}.{ext}"
        s3_client.put_object(
            Bucket=R2_BUCKET_NAME,
            Key=object_key,
            Body=img_bytes,
            ContentType=mime_type,
            CacheControl="public, max-age=31536000",
        )
        r2_pub = (os.getenv("R2_PUBLIC_URL", "").strip() or R2_PUBLIC_DOMAIN).rstrip("/")
        pub_url = f"{r2_pub}/{object_key}" if r2_pub else f"/api/media/public/{object_key}"
        return {"url": pub_url, "source_url": orig_url, "object_key": object_key, "content_type": mime_type}

    # Step 1: If the initial URL already embeds mediaurl/imgurl/url, try that directly first
    embedded_initial = _extract_embedded_img_param(normalized)
    if embedded_initial:
        try:
            img_data, mime, ext, _, _ = _try_fetch_image_bytes(requests_mod, embedded_initial, browser_headers, referer=normalized, max_bytes=max_img_bytes)
            if img_data:
                return _store_in_r2(img_data, mime, ext)
        except Exception:
            pass

    # Step 2: Follow redirects safely (with SSRF check per hop)
    resp, final_url, _ = _safe_http_get_with_redirects(requests_mod, normalized, headers=html_headers, timeout=10)
    if resp.status_code in (401, 403):
        resp.close()
        p_final = urllib.parse.urlparse(final_url)
        img_data, mime, ext, _, _ = _try_fetch_image_bytes(
            requests_mod, final_url, browser_headers, referer=f"{p_final.scheme}://{p_final.netloc}/", max_bytes=max_img_bytes
        )
        if img_data:
            return _store_in_r2(img_data, mime, ext)
        raise ValueError("Host blocked access to this image.")

    # Check if the final redirected URL itself has mediaurl/imgurl/url (e.g. sl.bing.net -> bing.com/images?mediaurl=...)
    embedded_final = _extract_embedded_img_param(final_url)
    if embedded_final:
        try:
            img_data, mime, ext, _, _ = _try_fetch_image_bytes(requests_mod, embedded_final, browser_headers, referer=final_url, max_bytes=max_img_bytes)
            if img_data:
                resp.close()
                return _store_in_r2(img_data, mime, ext)
        except Exception:
            pass

    ctype = (resp.headers.get("Content-Type") or "").split(";")[0].strip().lower()

    # Case A: Direct image response
    if ctype.startswith("image/"):
        raw_bytes = _read_capped_bytes(resp, max_bytes=max_img_bytes)
        ext, magic_mime = _detect_valid_image_type(raw_bytes, final_url)
        if ext and magic_mime:
            return _store_in_r2(raw_bytes, magic_mime, ext)
        ext_map = {"image/png": "png", "image/jpeg": "jpg", "image/jpg": "jpg", "image/webp": "webp", "image/gif": "gif", "image/avif": "avif"}
        if ctype in ext_map and len(raw_bytes) > 64:
            return _store_in_r2(raw_bytes, "image/jpeg" if ext_map[ctype] == "jpg" else ctype, ext_map[ctype])
        raise ValueError("Downloaded content is not a supported image format.")

    # Case B: HTML webpage / short link — inspect capped HTML for embedded image candidates
    raw_html_bytes = _read_capped_bytes(resp, max_bytes=max_html_bytes)
    html_text = raw_html_bytes.decode("utf-8", errors="ignore")
    # Also sniff magic bytes in case server sent wrong Content-Type for a raw image
    ext, magic_mime = _detect_valid_image_type(raw_html_bytes, final_url)
    if ext and magic_mime:
        return _store_in_r2(raw_html_bytes, magic_mime, ext)

    candidates = _extract_image_candidates_from_html(html_text, final_url)
    for cand in candidates[:8]:
        try:
            _validate_public_http_url(cand)
            img_data, mime, ext, _, _ = _try_fetch_image_bytes(
                requests_mod, cand, browser_headers, referer=final_url, max_bytes=max_img_bytes
            )
            if img_data:
                return _store_in_r2(img_data, mime, ext)
        except Exception:
            continue

    raise ValueError("No usable image found at this link.")

@app.post("/api/storefront/import-image-url")
async def import_storefront_image_url_endpoint(request: Request, payload: dict):
    """Extracts an image from any URL/short link/webpage and saves a permanent copy to Cloudflare R2."""
    user_dict = _resolve_authenticated_store_user(request, payload.get("user_id"))
    uid = str(user_dict.get("user_id") or "").strip()
    raw_url = str(payload.get("url") or "").strip()
    if not raw_url:
        raise HTTPException(status_code=400, detail="Please provide a URL.")

    try:
        result = await asyncio.to_thread(import_external_image_to_r2, uid, raw_url)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Could not import image: {str(e)}")

    return {"url": result["url"], "source_url": result.get("source_url", raw_url)}

@app.post("/api/storefront/upload-image")
async def upload_storefront_image(
    request: Request,
    file: UploadFile = File(...),
    user_id: Optional[str] = Form(None),
):
    """
    Uploads a storefront cover image or banner directly to Cloudflare R2 under
    storefront-media/{user_id}/{uuid}.{ext} and returns a PERMANENT non-expiring URL.
    """
    user_dict = _resolve_authenticated_store_user(request, user_id)
    uid = str(user_dict.get("user_id") or "").strip()

    content = await file.read()
    max_bytes = 5 * 1024 * 1024  # 5 MB strict cap
    if not content:
        raise HTTPException(status_code=400, detail="Empty image file.")
    if len(content) > max_bytes:
        raise HTTPException(status_code=413, detail="Image too large. Maximum allowed size is 5 MB.")

    ext, mime_type = _detect_valid_image_type(content, file.filename or "")
    if not ext or mime_type not in ("image/png", "image/jpeg", "image/webp"):
        raise HTTPException(status_code=400, detail="Only valid PNG, JPG, JPEG, or WebP images are allowed.")

    safe_uid = re.sub(r"[^a-zA-Z0-9_-]", "_", uid)[:80] or "creator"
    object_key = f"storefront-media/{safe_uid}/{uuid.uuid4().hex}.{ext}"

    try:
        await asyncio.to_thread(
            s3_client.put_object,
            Bucket=R2_BUCKET_NAME,
            Key=object_key,
            Body=content,
            ContentType=mime_type,
            CacheControl="public, max-age=31536000",
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"R2 image upload failed: {str(e)}")

    r2_pub = (os.getenv("R2_PUBLIC_URL", "").strip() or R2_PUBLIC_DOMAIN).rstrip("/")
    if r2_pub:
        public_url = f"{r2_pub}/{object_key}"
    else:
        public_url = f"/api/media/public/{object_key}"

    return {"url": public_url, "object_key": object_key, "content_type": mime_type}

@app.get("/api/media/public/{object_key:path}")
async def serve_public_storefront_media(object_key: str):
    """
    Permanent non-expiring redirect proxy for storefront cover images & banners stored in R2.
    Only permits keys strictly inside the storefront-media/ prefix.
    """
    clean_key = (object_key or "").lstrip("/")
    if not clean_key.startswith("storefront-media/") or ".." in clean_key:
        raise HTTPException(status_code=403, detail="Access denied.")

    try:
        params = {"Bucket": R2_BUCKET_NAME, "Key": clean_key}
        lower_key = clean_key.lower()
        if lower_key.endswith(".mp4"):
            params["ResponseContentType"] = "video/mp4"
        elif lower_key.endswith(".webm"):
            params["ResponseContentType"] = "video/webm"
        presigned_url = s3_client.generate_presigned_url(
            "get_object",
            Params=params,
            ExpiresIn=3600,
        )
    except Exception as e:
        raise HTTPException(status_code=404, detail=f"Media not available: {str(e)}")

    return RedirectResponse(
        url=presigned_url,
        status_code=302,
        headers={"Cache-Control": "public, max-age=1800"},
    )


# ==============================================================================
# PAID-PLAN STOREFRONT FEATURES: VIDEO BANNER, E-SIGN LICENSE, AFFILIATES,
# CUSTOM DOMAIN & CONVERSION PIXELS (SERVER-ENFORCED PLAN GATES)
# ==============================================================================
def _extract_storefront_video_key(raw_url: str) -> str:
    """Extracts a storefront-media/... R2 object key from internal or R2 URLs; returns '' for external hosts."""
    u = (raw_url or "").strip()
    if not u:
        return ""
    for prefix in ("/api/storefront/banner-video-file/", "/api/media/public/"):
        if u.startswith(prefix):
            cand = urllib.parse.unquote(u[len(prefix):].split("?", 1)[0]).lstrip("/")
            if cand.startswith("storefront-media/") and ".." not in cand:
                return cand
    m = re.search(r"(storefront-media/[A-Za-z0-9._\-/%]+?\.(?:mp4|webm))(?:\?|$)", u, re.I)
    if m:
        cand = urllib.parse.unquote(m.group(1)).lstrip("/")
        if cand.startswith("storefront-media/") and ".." not in cand:
            return cand
    return ""


def _video_mime_for_key(object_key: str) -> str:
    return "video/webm" if (object_key or "").lower().endswith(".webm") else "video/mp4"


def _parse_http_byte_range(range_header: str, total_size: int):
    """Parses 'bytes=start-end' into (start, end) inclusive, or None if invalid."""
    if not range_header or total_size <= 0:
        return None
    m = re.match(r"bytes=(\d*)-(\d*)$", range_header.strip(), re.I)
    if not m:
        return None
    start_s, end_s = m.group(1), m.group(2)
    if not start_s and not end_s:
        return None
    if not start_s:
        suffix = int(end_s)
        if suffix <= 0:
            return None
        start = max(0, total_size - suffix)
        end = total_size - 1
    else:
        start = int(start_s)
        end = int(end_s) if end_s else (total_size - 1)
    if start >= total_size or start < 0:
        return (-1, -1)
    end = min(end, total_size - 1)
    if end < start:
        return (-1, -1)
    return (start, end)


async def _serve_banner_video_response(object_key: str, request: Optional[Request] = None):
    """Redirects directly to Cloudflare R2 public URL or presigned GET URL so edge CDN serves HTTP 206 byte-ranges with zero Render RAM/proxy overhead."""
    return _presigned_video_redirect(object_key)


def _presigned_video_redirect(object_key: str) -> RedirectResponse:
    clean_key = (object_key or "").lstrip("/")
    if not clean_key.startswith("storefront-media/") or ".." in clean_key:
        raise HTTPException(status_code=403, detail="Access denied.")
    r2_pub = (os.getenv("R2_PUBLIC_URL", "").strip() or globals().get("R2_PUBLIC_DOMAIN", "")).strip().rstrip("/")
    if r2_pub and (r2_pub.startswith("https://") or r2_pub.startswith("http://")):
        return RedirectResponse(
            url=f"{r2_pub}/{clean_key}",
            status_code=302,
            headers={"Cache-Control": "public, max-age=3600", "Accept-Ranges": "bytes"},
        )
    mime = _video_mime_for_key(clean_key)
    try:
        presigned_url = s3_client.generate_presigned_url(
            "get_object",
            Params={
                "Bucket": R2_BUCKET_NAME,
                "Key": clean_key,
                "ResponseContentType": mime,
            },
            ExpiresIn=3600,
        )
    except Exception as e:
        raise HTTPException(status_code=404, detail=f"Banner video unavailable: {str(e)}")
    return RedirectResponse(
        url=presigned_url,
        status_code=302,
        headers={"Cache-Control": "public, max-age=3600", "Accept-Ranges": "bytes"},
    )


@app.get("/api/storefront/banner-video-file/{object_key:path}")
async def serve_storefront_banner_video_by_key(object_key: str, request: Request):
    """Permanent public HTTP Range-capable streaming route / R2 redirect for an uploaded storefront banner video key."""
    return await _serve_banner_video_response(object_key, request)


@app.get("/api/storefront/banner-video/{handle}")
async def serve_storefront_banner_video_by_handle(handle: str, request: Request):
    """Permanent public streaming route redirecting to a fresh 1-hour presigned R2 GET URL for a creator's video banner."""
    clean_handle = (handle or "").strip().lstrip("@").lower()
    if not clean_handle:
        raise HTTPException(status_code=404, detail="Storefront handle missing.")

    def _lookup():
        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute(
                "SELECT banner_video_key, banner_video_url FROM creator_stores WHERE LOWER(handle) = %s LIMIT 1",
                (clean_handle,),
            )
            return cur.fetchone()
        finally:
            conn.close()

    row = await asyncio.to_thread(_lookup)
    if not row:
        raise HTTPException(status_code=404, detail="Storefront banner video not found.")

    vid_key = str(row.get("banner_video_key") or "").strip()
    vid_url = str(row.get("banner_video_url") or "").strip()
    if not vid_key and vid_url:
        vid_key = _extract_storefront_video_key(vid_url)
    if vid_key:
        return await _serve_banner_video_response(vid_key, request)
    if vid_url.startswith("https://") or vid_url.startswith("http://"):
        return RedirectResponse(url=vid_url, status_code=302, headers={"Cache-Control": "public, max-age=600"})
    raise HTTPException(status_code=404, detail="No banner video configured for this storefront.")


def _save_creator_banner_video_ref(ident_keys: list, object_key: str) -> str:
    """Persists banner_video_key & permanent playback URL onto creator_stores if row exists."""
    fallback_url = f"/api/storefront/banner-video-file/{object_key}"
    conn = get_db()
    cur = conn.cursor()
    handle = ""
    try:
        cur.execute(
            "SELECT handle FROM creator_stores WHERE LOWER(user_id::text) = ANY(%s) ORDER BY updated_at DESC NULLS LAST LIMIT 1",
            (ident_keys,),
        )
        row = cur.fetchone()
        if row and row.get("handle"):
            handle = str(row["handle"]).strip().lower()
            perm_url = f"/api/storefront/banner-video/{handle}"
            cur.execute(
                """
                UPDATE creator_stores
                SET banner_media_type = 'video',
                    banner_video_key = %s,
                    banner_video_url = %s,
                    updated_at = CURRENT_TIMESTAMP
                WHERE LOWER(user_id::text) = ANY(%s)
                """,
                (object_key, perm_url, ident_keys),
            )
            conn.commit()
            _invalidate_store_cache_by_handle(handle)
            return perm_url
        return fallback_url
    except Exception:
        conn.rollback()
        return fallback_url
    finally:
        conn.close()


MAX_BANNER_VIDEO_MB = 200
MAX_VIDEO_BANNER_BYTES = MAX_BANNER_VIDEO_MB * 1024 * 1024  # 200 MB hard cap
BANNER_VIDEO_CHUNK_BYTES = 2 * 1024 * 1024  # 2 MB streaming chunks



@app.post("/api/storefront/page-bg/init")
async def init_storefront_page_bg_upload(request: Request, payload: dict):
    """Issues a presigned direct-to-R2 PUT URL for .jpg/.jpeg/.png/.webp page background images up to 15 MB."""
    user_dict = _resolve_authenticated_store_user(request, payload.get("user_id"))
    uid = str(user_dict["user_id"])

    raw_name = str(payload.get("filename") or "bg.jpg").strip().lower()
    ext = os.path.splitext(raw_name)[1]
    ctype = str(payload.get("content_type") or "").split(";", 1)[0].strip().lower()
    allowed_exts = {".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png", ".webp": "image/webp"}
    allowed_mimes = {"image/jpeg": ".jpg", "image/jpg": ".jpg", "image/png": ".png", "image/webp": ".webp"}
    if ext not in allowed_exts and ctype not in allowed_mimes:
        raise HTTPException(status_code=400, detail="Only .jpg, .jpeg, .png, and .webp images are allowed.")
    final_ext = ext if ext in allowed_exts else allowed_mimes[ctype]
    final_mime = allowed_exts.get(final_ext, "image/jpeg")

    try:
        size_bytes = int(payload.get("size_bytes") or 0)
    except Exception:
        size_bytes = 0
    if size_bytes <= 0:
        raise HTTPException(status_code=400, detail="Empty image file.")
    if size_bytes > MAX_PAGE_BG_IMAGE_BYTES:
        raise HTTPException(status_code=413, detail=f"Background image too large. Maximum allowed size is {MAX_PAGE_BG_IMAGE_MB} MB.")

    safe_uid = re.sub(r"[^a-zA-Z0-9_-]", "_", uid)[:80] or "creator"
    object_key = f"storefront-media/{safe_uid}/pagebg_{uuid.uuid4().hex}{final_ext}"
    try:
        upload_url = s3_client.generate_presigned_url(
            "put_object",
            Params={
                "Bucket": R2_BUCKET_NAME,
                "Key": object_key,
                "ContentType": final_mime,
            },
            ExpiresIn=3600,
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Could not initialize R2 upload: {str(e)}")

    public_url = f"/api/media/public/{object_key}"
    return {
        "upload_url": upload_url,
        "object_key": object_key,
        "content_type": final_mime,
        "public_url": public_url,
        "fallback_upload_url": "/api/storefront/upload-page-bg",
        "max_bytes": MAX_PAGE_BG_IMAGE_BYTES,
    }


@app.post("/api/storefront/upload-page-bg")
async def upload_storefront_page_bg(
    request: Request,
    file: UploadFile = File(...),
    user_id: Optional[str] = Form(None),
):
    """Streams a .jpg/.jpeg/.png/.webp storefront page background image (<= 15 MB) to R2."""
    user_dict = _resolve_authenticated_store_user(request, user_id)
    uid = str(user_dict["user_id"])

    raw_name = (file.filename or "bg.jpg").strip().lower()
    ext = os.path.splitext(raw_name)[1]
    ctype = (file.content_type or "").split(";", 1)[0].strip().lower()
    allowed_exts = {".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png", ".webp": "image/webp"}
    allowed_mimes = {"image/jpeg": ".jpg", "image/jpg": ".jpg", "image/png": ".png", "image/webp": ".webp"}
    if ext not in allowed_exts and ctype not in allowed_mimes:
        raise HTTPException(status_code=400, detail="Only .jpg, .jpeg, .png, and .webp images are allowed.")
    final_ext = ext if ext in allowed_exts else allowed_mimes[ctype]
    final_mime = allowed_exts.get(final_ext, "image/jpeg")

    safe_uid = re.sub(r"[^a-zA-Z0-9_-]", "_", uid)[:80] or "creator"
    object_key = f"storefront-media/{safe_uid}/pagebg_{uuid.uuid4().hex}{final_ext}"
    tmp_path = None
    total_bytes = 0
    try:
        with tempfile.NamedTemporaryFile(mode="wb", suffix=final_ext, delete=False) as tmp_f:
            tmp_path = tmp_f.name
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > MAX_PAGE_BG_IMAGE_BYTES:
                    raise HTTPException(
                        status_code=413,
                        detail=f"Background image too large. Maximum allowed size is {MAX_PAGE_BG_IMAGE_MB} MB.",
                    )
                tmp_f.write(chunk)
        if total_bytes <= 0:
            raise HTTPException(status_code=400, detail="Empty image file.")

        def _stream_bg():
            with open(tmp_path, "rb") as fh:
                s3_client.upload_fileobj(
                    fh,
                    R2_BUCKET_NAME,
                    object_key,
                    ExtraArgs={"ContentType": final_mime, "CacheControl": "public, max-age=31536000"},
                )

        await asyncio.to_thread(_stream_bg)
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"R2 background upload failed: {str(e)}")
    finally:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except Exception:
                pass
        try:
            await file.close()
        except Exception:
            pass

    return {
        "url": f"/api/media/public/{object_key}",
        "object_key": object_key,
        "content_type": final_mime,
    }


@app.post("/api/storefront/banner-video/init")
async def init_storefront_banner_video_upload(request: Request, payload: dict):
    """Issues a presigned direct-to-R2 PUT URL for .mp4/.webm banner videos up to 200 MB (Plus/Pro only)."""
    user_dict = _resolve_authenticated_store_user(request, payload.get("user_id"))
    require_plan_tier(user_dict, "plus", "Video Storefront Banners")
    uid = str(user_dict["user_id"])

    raw_name = str(payload.get("filename") or "banner.mp4").strip().lower()
    ext = os.path.splitext(raw_name)[1]
    ctype = str(payload.get("content_type") or "").split(";", 1)[0].strip().lower()
    if ext not in (".mp4", ".webm") and ctype not in ("video/mp4", "video/webm"):
        raise HTTPException(status_code=400, detail="Only .mp4 and .webm videos are allowed for storefront banners.")
    final_ext = ".webm" if (ext == ".webm" or ctype == "video/webm") else ".mp4"
    final_mime = "video/webm" if final_ext == ".webm" else "video/mp4"

    try:
        size_bytes = int(payload.get("size_bytes") or 0)
    except Exception:
        size_bytes = 0
    if size_bytes <= 0:
        raise HTTPException(status_code=400, detail="Empty video file.")
    if size_bytes > MAX_VIDEO_BANNER_BYTES:
        raise HTTPException(status_code=413, detail=f"Banner video too large. Maximum allowed size is {MAX_BANNER_VIDEO_MB} MB.")

    safe_uid = re.sub(r"[^a-zA-Z0-9_-]", "_", uid)[:80] or "creator"
    object_key = f"storefront-media/{safe_uid}/banner_{uuid.uuid4().hex}{final_ext}"
    try:
        upload_url = s3_client.generate_presigned_url(
            "put_object",
            Params={
                "Bucket": R2_BUCKET_NAME,
                "Key": object_key,
                "ContentType": final_mime,
            },
            ExpiresIn=3600,
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Could not initialize R2 upload: {str(e)}")

    playback_url = f"/api/storefront/banner-video-file/{object_key}"
    return {
        "upload_url": upload_url,
        "object_key": object_key,
        "content_type": final_mime,
        "public_url": playback_url,
        "playback_url": playback_url,
        "fallback_upload_url": "/api/storefront/upload-banner-video",
        "max_bytes": MAX_VIDEO_BANNER_BYTES,
    }


@app.post("/api/storefront/banner-video/complete")
async def complete_storefront_banner_video_upload(request: Request, payload: dict):
    """Confirms a direct-to-R2 banner video upload and saves its permanent playback URL."""
    user_dict = _resolve_authenticated_store_user(request, payload.get("user_id"))
    require_plan_tier(user_dict, "plus", "Video Storefront Banners")
    uid = str(user_dict["user_id"])
    ident_keys = _user_ident_keys(user_dict, str(payload.get("user_id") or ""))

    object_key = str(payload.get("object_key") or "").lstrip("/")
    safe_uid = re.sub(r"[^a-zA-Z0-9_-]", "_", uid)[:80] or "creator"
    if not object_key.startswith(f"storefront-media/{safe_uid}/") or ".." in object_key:
        raise HTTPException(status_code=403, detail="Invalid banner video object key.")
    if not object_key.lower().endswith((".mp4", ".webm")):
        raise HTTPException(status_code=400, detail="Only .mp4 and .webm videos are allowed.")

    try:
        head = await asyncio.to_thread(s3_client.head_object, Bucket=R2_BUCKET_NAME, Key=object_key)
        content_len = int(head.get("ContentLength") or 0)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Uploaded video not found in storage: {str(e)}")
    if content_len > MAX_VIDEO_BANNER_BYTES:
        try:
            await asyncio.to_thread(s3_client.delete_object, Bucket=R2_BUCKET_NAME, Key=object_key)
        except Exception:
            pass
        raise HTTPException(status_code=413, detail=f"Banner video exceeds {MAX_BANNER_VIDEO_MB} MB limit.")

    perm_url = await asyncio.to_thread(_save_creator_banner_video_ref, ident_keys, object_key)
    return {
        "url": perm_url,
        "object_key": object_key,
        "content_type": _video_mime_for_key(object_key),
    }


@app.post("/api/storefront/upload-banner-video")
async def upload_storefront_banner_video(
    request: Request,
    file: UploadFile = File(...),
    user_id: Optional[str] = Form(None),
):
    """Streams an MP4/WebM storefront banner video (<= 200 MB) in chunks to R2 and returns a permanent playback URL. Strictly Plus/Pro only."""
    user_dict = _resolve_authenticated_store_user(request, user_id)
    require_plan_tier(user_dict, "plus", "Video Storefront Banners")
    uid = str(user_dict["user_id"])
    ident_keys = _user_ident_keys(user_dict, user_id or "")

    raw_name = (file.filename or "banner.mp4").strip().lower()
    ext = os.path.splitext(raw_name)[1]
    ctype = (file.content_type or "").split(";", 1)[0].strip().lower()
    if ext not in (".mp4", ".webm") and ctype not in ("video/mp4", "video/webm"):
        raise HTTPException(status_code=400, detail="Only .mp4 and .webm videos are allowed for storefront banners.")
    final_ext = ".webm" if (ext == ".webm" or ctype == "video/webm") else ".mp4"
    final_mime = "video/webm" if final_ext == ".webm" else "video/mp4"

    safe_uid = re.sub(r"[^a-zA-Z0-9_-]", "_", uid)[:80] or "creator"
    object_key = f"storefront-media/{safe_uid}/banner_{uuid.uuid4().hex}{final_ext}"
    tmp_path = None
    total_bytes = 0
    try:
        # Stream to a temporary file in 2 MB chunks to keep RAM flat on Render
        with tempfile.NamedTemporaryFile(mode="wb", suffix=final_ext, delete=False) as tmp_f:
            tmp_path = tmp_f.name
            while True:
                chunk = await file.read(BANNER_VIDEO_CHUNK_BYTES)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > MAX_VIDEO_BANNER_BYTES:
                    raise HTTPException(
                        status_code=413,
                        detail=f"Banner video too large. Maximum allowed size is {MAX_BANNER_VIDEO_MB} MB.",
                    )
                tmp_f.write(chunk)
        if total_bytes <= 0:
            raise HTTPException(status_code=400, detail="Empty video file.")

        upload_src_path = tmp_path
        faststart_path = None
        poster_path = None
        poster_url_out = ""
        ffmpeg_bin = _shutil_mod.which("ffmpeg")
        if ffmpeg_bin and final_ext == ".mp4":
            try:
                faststart_path = tmp_path + ".fast.mp4"
                res_fs = await asyncio.to_thread(
                    _subprocess_mod.run,
                    [ffmpeg_bin, "-y", "-i", tmp_path, "-c", "copy", "-movflags", "+faststart", faststart_path],
                    stdout=_subprocess_mod.DEVNULL,
                    stderr=_subprocess_mod.DEVNULL,
                    timeout=45,
                )
                if res_fs.returncode == 0 and os.path.exists(faststart_path) and os.path.getsize(faststart_path) > 0:
                    upload_src_path = faststart_path
            except Exception as ff_err:
                print(f"[VIDEO FASTSTART SKIP]: {ff_err}", flush=True)
        if ffmpeg_bin:
            try:
                poster_path = tmp_path + ".poster.jpg"
                res_p = await asyncio.to_thread(
                    _subprocess_mod.run,
                    [ffmpeg_bin, "-y", "-i", upload_src_path, "-ss", "00:00:00.2", "-vframes", "1", "-q:v", "4", poster_path],
                    stdout=_subprocess_mod.DEVNULL,
                    stderr=_subprocess_mod.DEVNULL,
                    timeout=20,
                )
                if res_p.returncode == 0 and os.path.exists(poster_path) and os.path.getsize(poster_path) > 0:
                    poster_key = f"storefront-media/{safe_uid}/poster_{uuid.uuid4().hex}.jpg"
                    def _upload_poster():
                        with open(poster_path, "rb") as pfh:
                            s3_client.upload_fileobj(
                                pfh,
                                R2_BUCKET_NAME,
                                poster_key,
                                ExtraArgs={"ContentType": "image/jpeg", "CacheControl": "public, max-age=31536000"},
                            )
                    await asyncio.to_thread(_upload_poster)
                    poster_url_out = f"/api/media/public/{poster_key}"
            except Exception as po_err:
                print(f"[VIDEO POSTER SKIP]: {po_err}", flush=True)

        def _stream_to_r2():
            with open(upload_src_path, "rb") as fh:
                s3_client.upload_fileobj(
                    fh,
                    R2_BUCKET_NAME,
                    object_key,
                    ExtraArgs={
                        "ContentType": final_mime,
                        "CacheControl": "public, max-age=31536000",
                    },
                )

        await asyncio.to_thread(_stream_to_r2)
        for _extra_tmp in (faststart_path, poster_path):
            if _extra_tmp:
                try:
                    os.unlink(_extra_tmp)
                except Exception:
                    pass
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"R2 video upload failed: {str(e)}")
    finally:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except Exception:
                pass
        try:
            await file.close()
        except Exception:
            pass

    public_url = await asyncio.to_thread(_save_creator_banner_video_ref, ident_keys, object_key)
    return {"url": public_url, "object_key": object_key, "content_type": final_mime, "poster_url": poster_url_out}


# ==============================================================================
# PHYSICAL ORDER DELIVERY VERIFICATION & ISSUE REPORTING WITH MEDIA ATTACHMENTS
# ==============================================================================
_DELIVERY_ISSUE_LABELS = {
    "not_delivered": "Order Not Delivered",
    "wrong_order": "Wrong Order Received",
    "delivery_misbehavior": "Misbehaving by Delivery Man",
    "defective_product": "Defective / Damaged Product",
}
_DELIVERY_ISSUE_ALLOWED_EXTS = {
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".png": "image/png",
    ".webp": "image/webp",
    ".mp4": "video/mp4",
    ".mov": "video/quicktime",
    ".webm": "video/webm",
    ".pdf": "application/pdf",
}
_DELIVERY_ISSUE_MAX_FILE_BYTES = 50 * 1024 * 1024   # 50 MB per uploaded file to R2
_DELIVERY_ISSUE_BREVO_ATT_CAP = 12 * 1024 * 1024    # 12 MB total cumulative Brevo attachment cap


def _build_delivery_check_email_html(
    order: dict,
    verify_base_url: str,
) -> str:
    store_name = _esc_html(order.get("store_name") or "Zephyr Creator Store")
    product_title = _esc_html(order.get("item_title") or order.get("product_title") or "Physical Product")
    order_id = _esc_html(order.get("id") or order.get("tx_ref") or "ORDER")
    mob = str(order.get("registered_mobile") or "").strip()
    seller_em = str(order.get("seller_email") or "").strip()

    ok_url = _esc_html(f"{verify_base_url}?action=delivered_ok")
    not_del_url = _esc_html(f"{verify_base_url}?issue=not_delivered")
    wrong_url = _esc_html(f"{verify_base_url}?issue=wrong_order")
    mis_url = _esc_html(f"{verify_base_url}?issue=delivery_misbehavior")
    def_url = _esc_html(f"{verify_base_url}?issue=defective_product")

    support_footer = render_buyer_store_owner_support_footer(
        store_name=order.get("store_name") or "Zephyr Creator Store",
        registered_mobile=mob,
        store_email=seller_em,
    )

    return f"""<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:24px 12px;background:#F6F5FF;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;color:#0E0B2B;">
  <div style="max-width:600px;margin:0 auto;background:#FFFFFF;border:1px solid #E2E8F0;border-radius:20px;overflow:hidden;box-shadow:0 14px 34px -18px rgba(14,11,43,0.22);">
    <div style="background:linear-gradient(135deg,#0E0B2B 0%,#1E1B4B 100%);padding:24px 26px;color:#FFFFFF;">
      <div style="font-size:10px;font-weight:800;letter-spacing:0.12em;color:#A5B4FC;text-transform:uppercase;">Delivery Check</div>
      <h1 style="margin:6px 0 0;font-size:21px;font-weight:900;color:#FFFFFF;">Your Order Was Marked Delivered</h1>
      <div style="margin-top:4px;font-size:12px;color:#CBD5E1;font-family:monospace;">Order #{order_id} &bull; {product_title}</div>
    </div>
    <div style="padding:24px 26px;">
      <p style="margin:0 0 18px;font-size:14px;color:#334155;line-height:1.6;">
        <strong>{store_name}</strong> marked your order <strong>{product_title}</strong> (Order <strong>#{order_id}</strong>) as delivered.
        Please let us know whether everything arrived safely by clicking one option below:
      </p>

      <div style="margin:0 0 16px;">
        <a href="{ok_url}" style="display:block;text-align:center;background:#059669;color:#FFFFFF;text-decoration:none;font-size:14px;font-weight:800;padding:14px 18px;border-radius:12px;">
          &#10003; Order Delivered Successfully
        </a>
      </div>

      <div style="background:#F8FAFC;border:1px solid #E2E8F0;border-radius:14px;padding:14px 16px;">
        <div style="font-size:11px;font-weight:800;color:#475569;text-transform:uppercase;letter-spacing:0.06em;margin-bottom:10px;">
          Had an issue with this delivery? Report it below:
        </div>
        <div style="margin-bottom:8px;">
          <a href="{not_del_url}" style="display:block;background:#FFFFFF;border:1px solid #FECACA;color:#B91C1C;text-decoration:none;font-size:13px;font-weight:700;padding:10px 14px;border-radius:10px;">
            Order Not Delivered &rarr;
          </a>
        </div>
        <div style="margin-bottom:8px;">
          <a href="{wrong_url}" style="display:block;background:#FFFFFF;border:1px solid #FDE68A;color:#92400E;text-decoration:none;font-size:13px;font-weight:700;padding:10px 14px;border-radius:10px;">
            Wrong Order Received &rarr;
          </a>
        </div>
        <div style="margin-bottom:8px;">
          <a href="{mis_url}" style="display:block;background:#FFFFFF;border:1px solid #FDE68A;color:#92400E;text-decoration:none;font-size:13px;font-weight:700;padding:10px 14px;border-radius:10px;">
            Misbehaving by Delivery Man &rarr;
          </a>
        </div>
        <div>
          <a href="{def_url}" style="display:block;background:#FFFFFF;border:1px solid #FECACA;color:#B91C1C;text-decoration:none;font-size:13px;font-weight:700;padding:10px 14px;border-radius:10px;">
            Defective / Damaged Product &rarr;
          </a>
        </div>
      </div>

      {support_footer}
    </div>
  </div>
</body>
</html>"""


def _build_delivery_confirmed_merchant_email_html(order: dict) -> str:
    order_id = _esc_html(order.get("id") or order.get("tx_ref") or "ORDER")
    product_title = _esc_html(order.get("item_title") or order.get("product_title") or "Physical Product")
    buyer_email = _esc_html(order.get("buyer_email") or "")
    confirmed_at = _esc_html(datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))
    return f"""<!DOCTYPE html>
<html>
<body style="margin:0;padding:24px;background:#F6F5FF;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#0E0B2B;">
  <div style="max-width:560px;margin:0 auto;background:#FFFFFF;border:1px solid #86EFAC;border-radius:20px;overflow:hidden;">
    <div style="background:#065F46;padding:20px 24px;color:#FFFFFF;">
      <div style="font-size:10px;font-weight:800;letter-spacing:0.1em;text-transform:uppercase;color:#A7F3D0;">Buyer Confirmed</div>
      <h1 style="margin:6px 0 0;font-size:20px;font-weight:900;">&#10003; Order Delivered Successfully</h1>
    </div>
    <div style="padding:22px 24px;font-size:13.5px;color:#334155;line-height:1.6;">
      <p style="margin:0 0 14px;">Good news! Your buyer confirmed that their physical order arrived safely.</p>
      <div style="background:#F0FDF4;border:1px solid #BBF7D0;border-radius:12px;padding:14px 16px;font-size:12.5px;">
        <div><strong>Order ID:</strong> #{order_id}</div>
        <div style="margin-top:4px;"><strong>Product:</strong> {product_title}</div>
        <div style="margin-top:4px;"><strong>Buyer Email:</strong> {buyer_email}</div>
        <div style="margin-top:4px;"><strong>Confirmed At:</strong> {confirmed_at}</div>
      </div>
    </div>
  </div>
</body>
</html>"""


def _build_delivery_issue_merchant_email_html(
    order: dict,
    issue_type: str,
    notes: str,
    media_items: list,
    attached_count: int,
) -> str:
    order_id = _esc_html(order.get("id") or order.get("tx_ref") or "ORDER")
    product_title = _esc_html(order.get("item_title") or order.get("product_title") or "Physical Product")
    buyer_email = _esc_html(order.get("buyer_email") or "")
    buyer_phone = _esc_html(order.get("buyer_phone") or "Not provided")
    buyer_name = "Customer"
    try:
        raw_addr = order.get("shipping_address_json")
        addr = raw_addr if isinstance(raw_addr, dict) else (json.loads(str(raw_addr)) if raw_addr else {})
        if addr.get("recipient_name"):
            buyer_name = str(addr["recipient_name"])
    except Exception:
        pass
    safe_buyer_name = _esc_html(buyer_name)
    issue_label = _esc_html(_DELIVERY_ISSUE_LABELS.get(issue_type, issue_type or "Delivery Issue"))
    safe_notes = _esc_html(notes or "No additional remarks.").replace("\n", "<br>")

    media_html = ""
    if media_items:
        rows = []
        for m in media_items:
            m_name = _esc_html(m.get("filename") or "Attachment")
            m_url = _esc_html(m.get("url") or "#")
            m_mb = f"{float(m.get('size_bytes') or 0) / (1024 * 1024):.1f} MB"
            rows.append(
                f'<li style="margin:6px 0;"><a href="{m_url}" target="_blank" rel="noopener noreferrer" style="color:#4F46E5;font-weight:700;text-decoration:underline;">{m_name}</a> <span style="color:#64748B;font-size:11px;">({m_mb})</span></li>'
            )
        att_note = (
            f'<div style="margin-top:8px;font-size:11.5px;color:#475569;">({attached_count} of {len(media_items)} file(s) attached directly to this email; all files are accessible via the links above.)</div>'
            if attached_count < len(media_items)
            else f'<div style="margin-top:8px;font-size:11.5px;color:#475569;">(All {attached_count} file(s) are also attached directly to this email.)</div>'
        )
        media_html = (
            '<div style="background:#F8FAFC;border:1px solid #E2E8F0;border-radius:12px;padding:14px 16px;margin-top:16px;">'
            '<div style="font-size:11px;font-weight:800;color:#0F172A;text-transform:uppercase;letter-spacing:0.05em;margin-bottom:6px;">Uploaded Photos / Videos / Attachments</div>'
            f'<ul style="margin:0;padding-left:18px;font-size:12.5px;">{"".join(rows)}</ul>'
            f'{att_note}'
            '</div>'
        )

    return f"""<!DOCTYPE html>
<html>
<body style="margin:0;padding:24px;background:#F6F5FF;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#0E0B2B;">
  <div style="max-width:600px;margin:0 auto;background:#FFFFFF;border:1px solid #FECACA;border-radius:20px;overflow:hidden;">
    <div style="background:#991B1B;padding:20px 24px;color:#FFFFFF;">
      <div style="font-size:10px;font-weight:800;letter-spacing:0.1em;text-transform:uppercase;color:#FECACA;">Buyer Issue Report</div>
      <h1 style="margin:6px 0 0;font-size:20px;font-weight:900;">&#9888; {issue_label}</h1>
      <div style="margin-top:4px;font-size:12px;color:#FEE2E2;font-family:monospace;">Order #{order_id} &bull; {product_title}</div>
    </div>
    <div style="padding:22px 24px;font-size:13px;color:#334155;line-height:1.6;">
      <div style="background:#FEF2F2;border:1px solid #FECACA;border-radius:12px;padding:14px 16px;">
        <div><strong>Order ID:</strong> #{order_id}</div>
        <div style="margin-top:4px;"><strong>Product:</strong> {product_title}</div>
        <div style="margin-top:4px;"><strong>Issue Type:</strong> {issue_label}</div>
        <div style="margin-top:4px;"><strong>Buyer Name:</strong> {safe_buyer_name}</div>
        <div style="margin-top:4px;"><strong>Buyer Email:</strong> {buyer_email}</div>
        <div style="margin-top:4px;"><strong>Buyer Phone:</strong> {buyer_phone}</div>
      </div>
      <div style="background:#FFFFFF;border:1px solid #E2E8F0;border-radius:12px;padding:14px 16px;margin-top:16px;">
        <div style="font-size:11px;font-weight:800;color:#0F172A;text-transform:uppercase;letter-spacing:0.05em;margin-bottom:6px;">Buyer Remarks</div>
        <div style="font-size:13px;color:#1E293B;">{safe_notes}</div>
      </div>
      {media_html}
    </div>
  </div>
</body>
</html>"""


def _build_delivery_issue_buyer_ack_email_html(order: dict, issue_type: str, notes: str) -> str:
    order_id = _esc_html(order.get("id") or order.get("tx_ref") or "ORDER")
    product_title = _esc_html(order.get("item_title") or order.get("product_title") or "Physical Product")
    issue_label = _esc_html(_DELIVERY_ISSUE_LABELS.get(issue_type, issue_type or "Delivery Issue"))
    safe_notes = _esc_html(notes or "").replace("\n", "<br>")
    support_footer = render_buyer_store_owner_support_footer(
        store_name=order.get("store_name") or "Zephyr Creator Store",
        registered_mobile=str(order.get("registered_mobile") or "").strip(),
        store_email=str(order.get("seller_email") or "").strip(),
    )
    return f"""<!DOCTYPE html>
<html>
<body style="margin:0;padding:24px;background:#F6F5FF;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#0E0B2B;">
  <div style="max-width:560px;margin:0 auto;background:#FFFFFF;border:1px solid #E2E8F0;border-radius:20px;overflow:hidden;">
    <div style="background:#0E0B2B;padding:20px 24px;color:#FFFFFF;">
      <div style="font-size:10px;font-weight:800;letter-spacing:0.1em;text-transform:uppercase;color:#FDE68A;">Issue Report Received</div>
      <h1 style="margin:6px 0 0;font-size:20px;font-weight:900;">We&rsquo;ve Notified the Store Owner</h1>
    </div>
    <div style="padding:22px 24px;font-size:13.5px;color:#334155;line-height:1.6;">
      <p style="margin:0 0 14px;">We received your delivery issue report for <strong>{product_title}</strong> (Order <strong>#{order_id}</strong>) and forwarded your details and attachments to the store owner.</p>
      <div style="background:#F8FAFC;border:1px solid #E2E8F0;border-radius:12px;padding:14px 16px;font-size:12.5px;">
        <div><strong>Reported Issue:</strong> {issue_label}</div>
        {f'<div style="margin-top:6px;"><strong>Your Remarks:</strong><br>{safe_notes}</div>' if safe_notes else ''}
      </div>
      {support_footer}
    </div>
  </div>
</body>
</html>"""


def _load_order_by_delivery_token(token: str) -> Optional[dict]:
    clean_tok = str(token or "").strip()
    if not clean_tok or len(clean_tok) < 12:
        return None
    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute(
            """
            SELECT o.id, o.tx_ref, o.creator_user_id, o.seller_id, o.seller_email,
                   o.store_handle, o.store_name, o.file_id, o.item_title, o.buyer_email,
                   o.buyer_phone, o.shipping_address_json, o.is_physical,
                   COALESCE(NULLIF(o.delivery_status, ''), 'pending') AS delivery_status,
                   o.delivered_marked_at, o.buyer_confirmed_at, o.delivery_confirm_token,
                   o.delivery_issue_type, o.delivery_issue_notes, o.delivery_issue_media_json,
                   o.delivery_otp_verified_at, o.buyer_confirmed_ok_at,
                   df.product_title,
                   cs.display_name AS live_store_name, cs.registered_mobile,
                   u.email AS live_seller_email
            FROM store_leads_orders o
            LEFT JOIN drive_files df ON df.id::text = o.file_id::text
            LEFT JOIN creator_stores cs ON cs.user_id::text = COALESCE(o.seller_id, o.creator_user_id)::text
            LEFT JOIN users u ON u.user_id::text = COALESCE(o.seller_id, o.creator_user_id)::text
            WHERE o.delivery_confirm_token = %s
            LIMIT 1
            """,
            (clean_tok,),
        )
        row = cursor.fetchone()
        if not row:
            return None
        d = dict(row)
        d["store_name"] = d.get("store_name") or d.get("live_store_name") or "Zephyr Creator Store"
        d["seller_email"] = d.get("live_seller_email") or d.get("seller_email") or ""
        d["registered_mobile"] = str(d.get("registered_mobile") or "").strip()
        d["item_title"] = d.get("item_title") or d.get("product_title") or "Physical Product"
        return d
    finally:
        conn.close()


@app.post("/api/store/orders/{order_id}/mark-delivered")
async def mark_physical_order_delivered(order_id: int, request: Request):
    """Merchant-authenticated endpoint marking a paid physical order delivered and emailing the buyer 5 verification links."""
    explicit_uid = request.query_params.get("user_id")
    if not explicit_uid:
        try:
            body = await request.json()
            if isinstance(body, dict):
                explicit_uid = body.get("user_id")
        except Exception:
            explicit_uid = None
    user_dict = _resolve_authenticated_store_user(request, explicit_uid)
    ident_keys = _user_ident_keys(user_dict, explicit_uid or "")

    def _claim_and_load():
        conn = get_db()
        cursor = conn.cursor()
        try:
            cursor.execute(
                """
                SELECT o.id, o.tx_ref, o.buyer_email, o.seller_email, o.store_name, o.item_title,
                       o.status, COALESCE(o.is_physical, FALSE) AS is_physical,
                       COALESCE(NULLIF(o.delivery_status, ''), 'pending') AS delivery_status,
                       o.delivered_marked_at, o.delivery_confirm_token,
                       df.product_title,
                       cs.display_name AS live_store_name, cs.registered_mobile,
                       u.email AS live_seller_email
                FROM store_leads_orders o
                LEFT JOIN drive_files df ON df.id::text = o.file_id::text
                LEFT JOIN creator_stores cs ON cs.user_id::text = COALESCE(o.seller_id, o.creator_user_id)::text
                LEFT JOIN users u ON u.user_id::text = COALESCE(o.seller_id, o.creator_user_id)::text
                WHERE o.id = %s
                  AND (LOWER(o.creator_user_id::text) = ANY(%s)
                       OR LOWER(COALESCE(o.seller_id, '')) = ANY(%s)
                       OR LOWER(COALESCE(o.seller_email, '')) = ANY(%s))
                LIMIT 1
                """,
                (order_id, ident_keys, ident_keys, ident_keys),
            )
            row = cursor.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Order not found or not owned by your account.")
            ord_d = dict(row)
            if not ord_d.get("is_physical"):
                raise HTTPException(status_code=400, detail="Only physical product orders can be marked delivered.")
            st_low = str(ord_d.get("status") or "").lower()
            if st_low not in ("paid", "completed", "unlocked"):
                raise HTTPException(status_code=400, detail="Only paid physical orders can be marked delivered.")
            tok = str(ord_d.get("delivery_confirm_token") or "").strip() or secrets.token_urlsafe(24)
            cur_ds = str(ord_d.get("delivery_status") or "pending")
            new_ds = cur_ds if cur_ds in ("confirmed_delivered", "issue_reported") else "delivered_awaiting_buyer"
            cursor.execute(
                """
                UPDATE store_leads_orders
                SET delivery_status = %s,
                    delivered_marked_at = COALESCE(delivered_marked_at, CURRENT_TIMESTAMP),
                    delivery_confirm_token = %s
                WHERE id = %s
                RETURNING delivered_marked_at
                """,
                (new_ds, tok, order_id),
            )
            upd = cursor.fetchone()
            conn.commit()
            ord_d["delivery_confirm_token"] = tok
            ord_d["delivery_status"] = new_ds
            ord_d["delivered_marked_at"] = str((upd or {}).get("delivered_marked_at") or "")[:19]
            ord_d["store_name"] = ord_d.get("store_name") or ord_d.get("live_store_name") or "Zephyr Creator Store"
            ord_d["seller_email"] = ord_d.get("live_seller_email") or ord_d.get("seller_email") or ""
            ord_d["registered_mobile"] = str(ord_d.get("registered_mobile") or "").strip()
            ord_d["item_title"] = ord_d.get("item_title") or ord_d.get("product_title") or "Physical Product"
            return ord_d
        except HTTPException:
            conn.rollback()
            raise
        except Exception as e:
            conn.rollback()
            raise HTTPException(status_code=500, detail=f"Failed to mark order delivered: {str(e)}")
        finally:
            conn.close()

    ord_d = await asyncio.to_thread(_claim_and_load)
    base_url = _get_public_base_url(request).rstrip("/")
    verify_url = f"{base_url}/order/delivery-verify/{ord_d['delivery_confirm_token']}"
    email_sent = False
    if ord_d["delivery_status"] == "delivered_awaiting_buyer" and ord_d.get("buyer_email"):
        html_body = _build_delivery_check_email_html(ord_d, verify_url)
        try:
            email_sent = await asyncio.to_thread(
                _send_brevo_email_raw,
                str(ord_d["buyer_email"]).strip().lower(),
                f"Did your order arrive? — {ord_d['item_title']} (Order #{ord_d['id']})",
                html_body,
                ord_d["store_name"],
                ord_d["seller_email"],
            )
        except Exception as em_err:
            print(f"[DELIVERY CHECK EMAIL ERROR] order={order_id}: {em_err}", flush=True)

    return {
        "success": True,
        "order_id": ord_d["id"],
        "delivery_status": ord_d["delivery_status"],
        "delivered_marked_at": ord_d["delivered_marked_at"],
        "email_sent": bool(email_sent),
        "verify_url": verify_url,
    }


@app.get("/order/delivery-verify/{token}", response_class=HTMLResponse)
async def delivery_verify_page(token: str, request: Request, action: Optional[str] = None, issue: Optional[str] = None, submitted: Optional[str] = None):
    """Public tokenized buyer delivery confirmation & issue reporting page."""
    ord_d = await asyncio.to_thread(_load_order_by_delivery_token, token)
    if not ord_d:
        return templates.TemplateResponse(
            request=request,
            name="delivery_verify.html",
            context={"request": request, "mode": "not_found", "store_name": "Zephyr Store", "order_id": ""},
            status_code=404,
        )

    if submitted == "1" and ord_d.get("delivery_status") == "issue_reported":
        media_list = []
        try:
            raw_m = ord_d.get("delivery_issue_media_json")
            if raw_m:
                media_list = json.loads(raw_m)
        except Exception:
            media_list = []
        return templates.TemplateResponse(
            request=request,
            name="delivery_verify.html",
            context={
                "request": request,
                "mode": "issue_submitted",
                "token": token,
                "order_id": ord_d["id"],
                "store_name": ord_d["store_name"],
                "product_title": ord_d["item_title"],
                "registered_mobile": ord_d["registered_mobile"],
                "issue_label": _DELIVERY_ISSUE_LABELS.get(str(ord_d.get("delivery_issue_type") or ""), "Delivery Issue"),
                "issue_notes": str(ord_d.get("delivery_issue_notes") or ""),
                "uploaded_media": media_list if isinstance(media_list, list) else [],
            },
        )

    if (action or "").strip().lower() == "delivered_ok":
        def _confirm():
            conn = get_db()
            cursor = conn.cursor()
            try:
                cursor.execute(
                    """
                    UPDATE store_leads_orders
                    SET delivery_status = 'confirmed_delivered',
                        buyer_confirmed_at = COALESCE(buyer_confirmed_at, CURRENT_TIMESTAMP),
                        buyer_confirmed_ok_at = COALESCE(buyer_confirmed_ok_at, CURRENT_TIMESTAMP)
                    WHERE id = %s AND delivery_status <> 'confirmed_delivered'
                    RETURNING buyer_confirmed_at
                    """,
                    (ord_d["id"],),
                )
                upd = cursor.fetchone()
                if upd:
                    try:
                        log_dispute_event(cursor, ord_d["id"], "buyer", "buyer_confirmed_ok", "Buyer confirmed order delivered successfully.", ip_address=str(request.client.host if request.client else ""))
                        _c_uid = str(ord_d.get("seller_id") or ord_d.get("creator_user_id") or "")
                        if _c_uid:
                            cursor.execute(
                                "UPDATE creator_stores SET verified_deliveries_count = COALESCE(verified_deliveries_count, 0) + 1 WHERE LOWER(user_id::text) = LOWER(%s)",
                                (_c_uid,),
                            )
                    except Exception:
                        pass
                conn.commit()
                if upd:
                    return True, str(upd.get("buyer_confirmed_at") or "")[:19]
                return False, str(ord_d.get("buyer_confirmed_at") or "")[:19]
            finally:
                conn.close()

        newly_confirmed, conf_at = await asyncio.to_thread(_confirm)
        if newly_confirmed and ord_d.get("seller_email"):
            try:
                await asyncio.to_thread(
                    _send_brevo_email_raw,
                    str(ord_d["seller_email"]).strip().lower(),
                    f"Order Confirmed Delivered — {ord_d['item_title']} (Order #{ord_d['id']})",
                    _build_delivery_confirmed_merchant_email_html(ord_d),
                    f"{ord_d['store_name']} via Zephyr",
                    str(ord_d.get("buyer_email") or ""),
                )
            except Exception as em_err:
                print(f"[DELIVERY CONFIRMED EMAIL ERROR]: {em_err}", flush=True)

        return templates.TemplateResponse(
            request=request,
            name="delivery_verify.html",
            context={
                "request": request,
                "mode": "confirmed",
                "already_confirmed": not newly_confirmed,
                "order_id": ord_d["id"],
                "store_name": ord_d["store_name"],
                "product_title": ord_d["item_title"],
                "confirmed_at": conf_at,
                "registered_mobile": ord_d["registered_mobile"],
            },
        )

    sel_issue = (issue or "").strip().lower()
    if sel_issue not in _DELIVERY_ISSUE_LABELS:
        sel_issue = "defective_product"
    return templates.TemplateResponse(
        request=request,
        name="delivery_verify.html",
        context={
            "request": request,
            "mode": "report_issue",
            "token": token,
            "order_id": ord_d["id"],
            "store_name": ord_d["store_name"],
            "product_title": ord_d["item_title"],
            "registered_mobile": ord_d["registered_mobile"],
            "selected_issue": sel_issue,
        },
    )


@app.post("/api/order/delivery-verify/{token}/upload-media")
async def upload_delivery_issue_media(token: str, request: Request, file: UploadFile = File(...)):
    """Chunked R2 upload for buyer delivery issue evidence (.jpg, .jpeg, .png, .webp, .mp4, .mov, .webm, .pdf)."""
    ord_d = await asyncio.to_thread(_load_order_by_delivery_token, token)
    if not ord_d:
        raise HTTPException(status_code=404, detail="Invalid delivery verification token.")

    raw_name = os.path.basename(str(file.filename or "evidence.jpg").strip())
    ext = os.path.splitext(raw_name.lower())[1]
    if ext not in _DELIVERY_ISSUE_ALLOWED_EXTS:
        raise HTTPException(
            status_code=400,
            detail="Unsupported file type. Allowed: .jpg, .jpeg, .png, .webp, .mp4, .mov, .webm, .pdf",
        )
    mime_type = _DELIVERY_ISSUE_ALLOWED_EXTS[ext]
    safe_tok = re.sub(r"[^a-zA-Z0-9_-]", "_", str(token))[:64]
    object_key = f"delivery-issues/{safe_tok}/{uuid.uuid4().hex}{ext}"

    tmp_path = None
    total_bytes = 0
    try:
        with tempfile.NamedTemporaryFile(mode="wb", suffix=ext, delete=False) as tmp_f:
            tmp_path = tmp_f.name
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > _DELIVERY_ISSUE_MAX_FILE_BYTES:
                    raise HTTPException(status_code=413, detail="Each attachment must be 50 MB or smaller.")
                tmp_f.write(chunk)
        if total_bytes <= 0:
            raise HTTPException(status_code=400, detail="Empty file uploaded.")

        def _put():
            with open(tmp_path, "rb") as fh:
                s3_client.upload_fileobj(
                    fh,
                    R2_BUCKET_NAME,
                    object_key,
                    ExtraArgs={"ContentType": mime_type, "CacheControl": "private, max-age=86400"},
                )

        await asyncio.to_thread(_put)
    finally:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except Exception:
                pass
        try:
            await file.close()
        except Exception:
            pass

    base_url = _get_public_base_url(request).rstrip("/")
    return {
        "key": object_key,
        "filename": raw_name[:120],
        "content_type": mime_type,
        "size_bytes": total_bytes,
        "url": f"{base_url}/api/order/delivery-verify-media/{object_key}",
    }


@app.get("/api/order/delivery-verify-media/{object_key:path}")
async def serve_delivery_issue_media(object_key: str):
    """Redirects to a fresh presigned R2 URL for buyer-uploaded delivery issue evidence."""
    clean_key = (object_key or "").lstrip("/")
    if not clean_key.startswith("delivery-issues/") or ".." in clean_key:
        raise HTTPException(status_code=403, detail="Access denied.")
    try:
        presigned_url = s3_client.generate_presigned_url(
            "get_object",
            Params={"Bucket": R2_BUCKET_NAME, "Key": clean_key},
            ExpiresIn=3600 * 6,
        )
    except Exception as e:
        raise HTTPException(status_code=404, detail=f"Attachment not found: {str(e)}")
    return RedirectResponse(url=presigned_url, status_code=302, headers={"Cache-Control": "private, max-age=300"})


@app.post("/api/order/delivery-verify/{token}/report-issue")
async def submit_delivery_issue_report(token: str, request: Request, payload: dict):
    """Saves a buyer's delivery issue report + media links, emails merchant (with Brevo attachments up to 12 MB + all links), and acknowledges the buyer."""
    ord_d = await asyncio.to_thread(_load_order_by_delivery_token, token)
    if not ord_d:
        raise HTTPException(status_code=404, detail="Invalid delivery verification token.")

    issue_type = str(payload.get("issue_type") or "").strip().lower()
    if issue_type not in _DELIVERY_ISSUE_LABELS:
        raise HTTPException(status_code=400, detail="Please select a valid delivery issue type.")
    notes = str(payload.get("notes") or "").strip()[:3000]
    if not notes:
        raise HTTPException(status_code=400, detail="Please provide remarks describing the issue.")

    safe_tok = re.sub(r"[^a-zA-Z0-9_-]", "_", str(token))[:64]
    raw_media = payload.get("media") if isinstance(payload.get("media"), list) else []
    base_url = _get_public_base_url(request).rstrip("/")
    clean_media = []
    for item in raw_media[:8]:
        if not isinstance(item, dict):
            continue
        k = str(item.get("key") or "").lstrip("/")
        if not k.startswith(f"delivery-issues/{safe_tok}/") or ".." in k:
            continue
        clean_media.append({
            "key": k,
            "filename": os.path.basename(str(item.get("filename") or "attachment"))[:120],
            "content_type": str(item.get("content_type") or "application/octet-stream")[:80],
            "size_bytes": max(0, int(item.get("size_bytes") or 0)),
            "sha256": str(item.get("sha256") or "")[:64],
            "uploaded_at": datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC"),
            "url": f"{base_url}/api/order/delivery-verify-media/{k}",
        })

    # Require at least 1 photo/video for wrong_order / defective_product claims (prevents empty false allegations)
    if issue_type in ("wrong_order", "defective_product") and len(clean_media) < 1:
        raise HTTPException(
            status_code=400,
            detail="Please upload at least 1 photo or video showing the issue for wrong or defective item claims.",
        )

    _now_disp = datetime.utcnow()
    _deadline_disp = _now_disp + timedelta(hours=48)
    _contest_tok = secrets.token_urlsafe(24)
    _buyer_ip_disp = str(request.headers.get("x-forwarded-for") or "").split(",")[0].strip() or str(request.client.host if request.client else "")

    def _save():
        conn = get_db()
        cursor = conn.cursor()
        try:
            # Update order into open_awaiting_merchant (48h SLA) — NEVER auto-freezes the store!
            cursor.execute(
                """
                UPDATE store_leads_orders
                SET delivery_status = 'issue_reported',
                    delivery_issue_type = %s,
                    delivery_issue_notes = %s,
                    delivery_issue_media_json = %s,
                    dispute_state = 'open_awaiting_merchant',
                    dispute_opened_at = COALESCE(dispute_opened_at, %s),
                    merchant_response_deadline = %s,
                    buyer_ip_at_dispute = %s,
                    merchant_contest_token = COALESCE(NULLIF(merchant_contest_token, ''), %s)
                WHERE id = %s
                """,
                (issue_type, notes, json.dumps(clean_media), _now_disp, _deadline_disp, _buyer_ip_disp[:64], _contest_tok, ord_d["id"]),
            )
            # Flag automatic buyer contradictions (OTP verified / prior Delivered OK)
            _otp_contra = bool(ord_d.get("delivery_otp_verified_at")) and issue_type == "not_delivered"
            _ok_contra = bool(ord_d.get("buyer_confirmed_ok_at")) and issue_type == "not_delivered"
            try:
                upsert_buyer_risk_event(
                    cursor,
                    str(ord_d.get("buyer_email") or ""),
                    phone=str(ord_d.get("buyer_phone") or ""),
                    inc_disputes=1,
                    inc_otp_contradictions=1 if _otp_contra else 0,
                )
            except Exception:
                pass
            log_dispute_event(
                cursor,
                ord_d["id"],
                "buyer",
                "dispute_opened",
                f"Issue '{issue_type}' opened ({len(clean_media)} media). 48h merchant deadline set.",
                {"issue_type": issue_type, "media_count": len(clean_media), "otp_contradiction": _otp_contra, "confirmed_ok_contradiction": _ok_contra},
                ip_address=_buyer_ip_disp[:64],
            )
            conn.commit()
        finally:
            conn.close()

    await asyncio.to_thread(_save)

    # Download eligible files from R2 as Brevo base64 attachments up to 12 MB cumulative cap
    brevo_attachments = []
    used_att_bytes = 0
    for m in clean_media:
        if used_att_bytes + m["size_bytes"] > _DELIVERY_ISSUE_BREVO_ATT_CAP or m["size_bytes"] <= 0:
            continue
        try:
            obj = await asyncio.to_thread(s3_client.get_object, Bucket=R2_BUCKET_NAME, Key=m["key"])
            blob = await asyncio.to_thread(obj["Body"].read)
            if blob and (used_att_bytes + len(blob)) <= _DELIVERY_ISSUE_BREVO_ATT_CAP:
                brevo_attachments.append({
                    "name": m["filename"],
                    "content": _b64_mod.b64encode(blob).decode("ascii"),
                })
                used_att_bytes += len(blob)
        except Exception as dl_err:
            print(f"[ISSUE MEDIA ATT FETCH SKIP] key={m['key']}: {dl_err}", flush=True)

    # Email Merchant
    if ord_d.get("seller_email"):
        try:
            await asyncio.to_thread(
                _send_brevo_email_raw,
                str(ord_d["seller_email"]).strip().lower(),
                f"Delivery Issue Reported: {_DELIVERY_ISSUE_LABELS[issue_type]} — Order #{ord_d['id']}",
                _build_delivery_issue_merchant_email_html(ord_d, issue_type, notes, clean_media, len(brevo_attachments)),
                f"{ord_d['store_name']} via Zephyr",
                str(ord_d.get("buyer_email") or ""),
                brevo_attachments,
            )
        except Exception as m_err:
            print(f"[DELIVERY ISSUE MERCHANT EMAIL ERROR]: {m_err}", flush=True)

    # Acknowledge Buyer
    if ord_d.get("buyer_email"):
        try:
            await asyncio.to_thread(
                _send_brevo_email_raw,
                str(ord_d["buyer_email"]).strip().lower(),
                f"We received your delivery issue report — Order #{ord_d['id']}",
                _build_delivery_issue_buyer_ack_email_html(ord_d, issue_type, notes),
                ord_d["store_name"],
                ord_d["seller_email"],
            )
        except Exception as b_err:
            print(f"[DELIVERY ISSUE BUYER ACK ERROR]: {b_err}", flush=True)

    return {
        "success": True,
        "order_id": ord_d["id"],
        "delivery_status": "issue_reported",
        "issue_type": issue_type,
        "media_count": len(clean_media),
        "attached_count": len(brevo_attachments),
    }


@app.post("/api/storefront/orders/{order_id}/reset-downloads")
async def reset_buyer_order_downloads(order_id: int, request: Request):
    """1-click creator action resetting a buyer's download counter and extending their link expiry window."""
    explicit_uid = request.query_params.get("user_id")
    if not explicit_uid:
        try:
            body = await request.json()
            if isinstance(body, dict):
                explicit_uid = body.get("user_id")
        except Exception:
            explicit_uid = None
    user_dict = _resolve_authenticated_store_user(request, explicit_uid)
    ident_keys = _user_ident_keys(user_dict, explicit_uid or "")

    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute(
            """
            SELECT o.id, o.file_id, COALESCE(df.download_link_expiry_hours, 168) AS exp_hours
            FROM store_leads_orders o
            LEFT JOIN drive_files df ON df.id::text = o.file_id::text
            WHERE o.id = %s
              AND (LOWER(o.creator_user_id::text) = ANY(%s)
                   OR LOWER(COALESCE(o.seller_id, '')) = ANY(%s)
                   OR LOWER(COALESCE(o.seller_email, '')) = ANY(%s))
            LIMIT 1
            """,
            (order_id, ident_keys, ident_keys, ident_keys),
        )
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Order not found or not owned by your account.")
        exp_hours = int(row.get("exp_hours") or 168)
        new_expiry = (datetime.utcnow() + timedelta(hours=exp_hours)) if exp_hours > 0 else None
        cursor.execute(
            "UPDATE store_leads_orders SET download_count = 0, download_expires_at = %s WHERE id = %s",
            (new_expiry, order_id),
        )
        conn.commit()
    except HTTPException:
        conn.rollback()
        raise
    finally:
        conn.close()
    return {"success": True, "order_id": order_id, "download_count": 0, "download_expires_at": str(new_expiry or "")[:19]}


@app.post("/api/store/esign-license")
async def sign_store_commercial_license(request: Request, payload: dict):
    """Records a buyer's commercial license signature and immediately unlocks their download."""
    tx_ref = str(payload.get("tx_ref") or "").strip()
    token = str(payload.get("unlock_token") or payload.get("token") or "").strip()
    file_id = str(payload.get("file_id") or "").strip()
    signer_name = str(payload.get("signer_name") or "").strip()[:160]
    agreed = bool(payload.get("agreed", False))

    if not tx_ref and not token:
        raise HTTPException(status_code=400, detail="Missing order reference or unlock token.")
    if not agreed:
        raise HTTPException(status_code=400, detail="You must check the agreement box to sign the commercial license.")
    if len(signer_name) < 2:
        raise HTTPException(status_code=400, detail="Please type your full legal name as your signature.")

    client_ip = (
        request.headers.get("cf-connecting-ip")
        or (request.headers.get("x-forwarded-for") or "").split(",")[0].strip()
        or (request.client.host if request.client else "")
    )[:64]

    conn = get_db()
    cursor = conn.cursor()
    try:
        if token:
            cursor.execute(
                """
                SELECT id, file_id, tx_ref, unlock_token FROM store_leads_orders
                WHERE unlock_token = %s AND status IN ('paid', 'completed')
                LIMIT 1
                """,
                (token,),
            )
        else:
            cursor.execute(
                """
                SELECT id, file_id, tx_ref, unlock_token FROM store_leads_orders
                WHERE tx_ref = %s AND status IN ('paid', 'completed')
                LIMIT 1
                """,
                (tx_ref,),
            )
        order_row = cursor.fetchone()
        if not order_row:
            raise HTTPException(status_code=404, detail="Verified order not found.")
        signed_at = datetime.utcnow()
        cursor.execute(
            """
            UPDATE store_leads_orders
            SET esign_signed_at = %s, esign_signer_name = %s, esign_signer_ip = %s
            WHERE id = %s
            """,
            (signed_at, signer_name, client_ip, order_row["id"]),
        )
        conn.commit()
        resolved_fid = file_id or str(order_row.get("file_id") or "")
        if token:
            dl_url = f"/api/store/download/{urllib.parse.quote(resolved_fid)}?token={urllib.parse.quote(token)}"
        else:
            dl_url = f"/api/store/download/{urllib.parse.quote(resolved_fid)}?tx_ref={urllib.parse.quote(str(order_row.get('tx_ref') or tx_ref))}"
    except HTTPException:
        conn.rollback()
        raise
    finally:
        conn.close()

    return {
        "success": True,
        "signed_at": signed_at.strftime("%Y-%m-%d %H:%M UTC"),
        "signer_name": signer_name,
        "download_url": dl_url,
    }


# ----------------- Creator Affiliate & Referral Tracking (Pro Only) -----------------
@app.get("/api/storefront/affiliates")
async def list_storefront_affiliates(request: Request, user_id: Optional[str] = None):
    user_dict = _resolve_authenticated_store_user(request, user_id)
    require_plan_tier(user_dict, "plus", "Affiliate & Referral Tracking")
    ident_keys = _user_ident_keys(user_dict, user_id or "")

    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute(
            """
            SELECT id, affiliate_name, affiliate_email, ref_code, commission_percent,
                   clicks, conversions, total_commission_owed, active, created_at
            FROM storefront_affiliates
            WHERE LOWER(creator_id) = ANY(%s)
            ORDER BY created_at DESC
            """,
            (ident_keys,),
        )
        rows = cursor.fetchall() or []
    finally:
        conn.close()

    return {
        "affiliates": [
            {
                "id": r["id"],
                "affiliate_name": r["affiliate_name"],
                "affiliate_email": r.get("affiliate_email") or "",
                "ref_code": r["ref_code"],
                "commission_percent": float(r.get("commission_percent") or 0.0),
                "clicks": int(r.get("clicks") or 0),
                "conversions": int(r.get("conversions") or 0),
                "total_commission_owed": round(float(r.get("total_commission_owed") or 0.0), 2),
                "active": bool(r.get("active", True)),
                "created_at": str(r.get("created_at") or "")[:10],
            }
            for r in rows
        ]
    }


@app.post("/api/storefront/affiliates")
async def create_storefront_affiliate(request: Request, payload: dict):
    user_dict = _resolve_authenticated_store_user(request, payload.get("user_id"))
    require_plan_tier(user_dict, "plus", "Affiliate & Referral Tracking")
    uid = str(user_dict["user_id"])

    aff_name = str(payload.get("affiliate_name") or "").strip()[:120]
    aff_email = str(payload.get("affiliate_email") or "").strip().lower()[:255]
    ref_code = re.sub(r"[^A-Z0-9_-]", "", str(payload.get("ref_code") or "").strip().upper())[:40]
    if not aff_name:
        raise HTTPException(status_code=400, detail="Affiliate name is required.")
    if not re.match(r"^[A-Z0-9_-]{3,40}$", ref_code):
        raise HTTPException(status_code=400, detail="Referral code must be 3–40 letters, numbers, hyphens, or underscores.")
    try:
        comm_pct = round(max(1.0, min(90.0, float(payload.get("commission_percent") or 10.0))), 2)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid commission percent.")

    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute(
            """
            INSERT INTO storefront_affiliates (creator_id, affiliate_name, affiliate_email, ref_code, commission_percent, active)
            VALUES (%s, %s, %s, %s, %s, TRUE)
            RETURNING id, affiliate_name, affiliate_email, ref_code, commission_percent, clicks, conversions, total_commission_owed, active, created_at
            """,
            (uid, aff_name, aff_email or None, ref_code, comm_pct),
        )
        r = dict(cursor.fetchone())
        conn.commit()
    except HTTPException:
        conn.rollback()
        raise
    except Exception as e:
        conn.rollback()
        if "unique" in str(e).lower():
            raise HTTPException(status_code=409, detail=f"Referral code '{ref_code}' already exists on your store.")
        raise HTTPException(status_code=500, detail=f"Could not create affiliate: {str(e)}")
    finally:
        conn.close()

    return {
        "success": True,
        "affiliate": {
            "id": r["id"],
            "affiliate_name": r["affiliate_name"],
            "affiliate_email": r.get("affiliate_email") or "",
            "ref_code": r["ref_code"],
            "commission_percent": float(r["commission_percent"]),
            "clicks": 0,
            "conversions": 0,
            "total_commission_owed": 0.0,
            "active": True,
            "created_at": str(r.get("created_at") or "")[:10],
        },
    }


@app.post("/api/storefront/affiliates/{aff_id}/mark-paid")
async def mark_storefront_affiliate_paid(aff_id: int, request: Request):
    explicit_uid = request.query_params.get("user_id")
    if not explicit_uid:
        try:
            body = await request.json()
            if isinstance(body, dict):
                explicit_uid = body.get("user_id")
        except Exception:
            explicit_uid = None
    user_dict = _resolve_authenticated_store_user(request, explicit_uid)
    require_plan_tier(user_dict, "plus", "Affiliate & Referral Tracking")
    ident_keys = _user_ident_keys(user_dict, explicit_uid or "")

    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute(
            """
            UPDATE storefront_affiliates
            SET total_commission_owed = 0.00
            WHERE id = %s AND LOWER(creator_id) = ANY(%s)
            RETURNING id
            """,
            (aff_id, ident_keys),
        )
        if not cursor.fetchone():
            raise HTTPException(status_code=404, detail="Affiliate not found.")
        cursor.execute(
            "UPDATE affiliate_conversions SET status = 'paid' WHERE affiliate_id = %s AND LOWER(creator_id) = ANY(%s)",
            (aff_id, ident_keys),
        )
        conn.commit()
    except HTTPException:
        conn.rollback()
        raise
    finally:
        conn.close()
    return {"success": True, "id": aff_id, "total_commission_owed": 0.0}


@app.delete("/api/storefront/affiliates/{aff_id}")
async def delete_storefront_affiliate(aff_id: int, request: Request, user_id: Optional[str] = None):
    user_dict = _resolve_authenticated_store_user(request, user_id)
    require_plan_tier(user_dict, "plus", "Affiliate & Referral Tracking")
    ident_keys = _user_ident_keys(user_dict, user_id or "")

    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute(
            "DELETE FROM storefront_affiliates WHERE id = %s AND LOWER(creator_id) = ANY(%s) RETURNING id",
            (aff_id, ident_keys),
        )
        if not cursor.fetchone():
            raise HTTPException(status_code=404, detail="Affiliate not found.")
        conn.commit()
    except HTTPException:
        conn.rollback()
        raise
    finally:
        conn.close()
    return {"success": True, "deleted_id": aff_id}


@app.post("/api/storefront/ref-click")
async def track_storefront_ref_click(payload: dict):
    """Public referral click counter (invoked once per session from /store/@handle?ref=CODE)."""
    handle = str(payload.get("handle") or "").strip().lstrip("@").lower()
    ref_code = str(payload.get("ref_code") or "").strip().upper()[:40]
    if not handle or not ref_code:
        return {"tracked": False}

    def _inc():
        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute(
                """
                SELECT cs.user_id, u.email FROM creator_stores cs
                JOIN users u ON LOWER(u.user_id::text) = LOWER(cs.user_id::text)
                WHERE LOWER(cs.handle) = %s AND cs.is_published = TRUE
                LIMIT 1
                """,
                (handle,),
            )
            st = cur.fetchone()
            if not st:
                return False
            ident_keys = _user_ident_keys(dict(st))
            cur.execute(
                """
                UPDATE storefront_affiliates
                SET clicks = clicks + 1
                WHERE LOWER(creator_id) = ANY(%s) AND UPPER(ref_code) = %s AND active = TRUE
                RETURNING id
                """,
                (ident_keys, ref_code),
            )
            updated = cur.fetchone() is not None
            conn.commit()
            return updated
        except Exception:
            conn.rollback()
            return False
        finally:
            conn.close()

    tracked = await asyncio.to_thread(_inc)
    return {"tracked": tracked}


# ----------------- Custom Storefront Domain & Conversion Pixels (Pro Only) -----------------
@app.post("/api/storefront/domain-pixels")
async def save_storefront_domain_and_pixels(request: Request, payload: dict):
    """Saves custom domain and Meta/GA4/TikTok conversion pixels. Plus & Pro with hijack protection."""
    user_dict = _resolve_authenticated_store_user(request, payload.get("user_id"))
    require_plan_tier(user_dict, "plus", "Custom Storefront Domain & Ad Pixels")
    uid = str(user_dict["user_id"])
    ident_keys = _user_ident_keys(user_dict, payload.get("user_id") or "")

    custom_domain = _normalize_custom_domain(payload.get("custom_domain"))
    meta_id, ga4_id, tiktok_id = _validate_pixel_ids(
        payload.get("meta_pixel_id") or "",
        payload.get("ga4_measurement_id") or "",
        payload.get("tiktok_pixel_id") or "",
    )

    conn = get_db()
    cursor = conn.cursor()
    old_domain = ""
    store_handle = ""
    try:
        cursor.execute(
            "SELECT handle, custom_domain FROM creator_stores WHERE LOWER(user_id::text) = ANY(%s) ORDER BY updated_at DESC NULLS LAST LIMIT 1",
            (ident_keys,),
        )
        existing = cursor.fetchone()
        if not existing:
            raise HTTPException(status_code=400, detail="Save your Storefront @handle first before linking a custom domain or pixels.")
        store_handle = str(existing.get("handle") or "")
        old_domain = str(existing.get("custom_domain") or "").strip().lower()

        if custom_domain:
            cursor.execute(
                "SELECT user_id FROM creator_stores WHERE LOWER(custom_domain) = LOWER(%s) AND NOT (LOWER(user_id::text) = ANY(%s)) LIMIT 1",
                (custom_domain, ident_keys),
            )
            if cursor.fetchone():
                raise HTTPException(status_code=409, detail=f"'{custom_domain}' is already claimed by another Zephyr storefront.")

        cursor.execute(
            """
            UPDATE creator_stores
            SET custom_domain = %s,
                meta_pixel_id = %s,
                ga4_measurement_id = %s,
                tiktok_pixel_id = %s,
                updated_at = CURRENT_TIMESTAMP
            WHERE LOWER(user_id::text) = ANY(%s)
            """,
            (custom_domain or None, meta_id or None, ga4_id or None, tiktok_id or None, ident_keys),
        )
        conn.commit()
    except HTTPException:
        conn.rollback()
        raise
    except Exception as e:
        conn.rollback()
        raise HTTPException(status_code=500, detail=f"Could not save domain & pixels: {str(e)}")
    finally:
        conn.close()

    _invalidate_store_cache_by_handle(store_handle)
    if old_domain:
        _ttl_cache_set(f"cdomain:{old_domain}", "", ttl_seconds=1.0)
    if custom_domain:
        _ttl_cache_set(f"cdomain:{custom_domain}", store_handle.lower(), ttl_seconds=60.0)

    return {
        "success": True,
        "custom_domain": custom_domain,
        "meta_pixel_id": meta_id,
        "ga4_measurement_id": ga4_id,
        "tiktok_pixel_id": tiktok_id,
        "dns_target": "zephyr-drive.onrender.com",
    }


# ==============================================================================
# MODULAR CREATOR STORE SUITE ROUTERS (SPRINT 1: ONBOARDING & ACCOUNT SETTINGS)
# ==============================================================================
from routers.store_onboarding import init_store_onboarding_db, create_store_onboarding_router
import base64 as _b64_mod
import shutil as _shutil_mod
import subprocess as _subprocess_mod
from services.email_helpers import render_buyer_store_owner_support_footer
from routers.trust_safety import (
    FOUNDER_ADMIN_EMAIL,
    REQUIRE_APPROVED_KYC_FOR_PHYSICAL,
    create_trust_safety_router,
    ensure_admin_control_schema,
    ensure_trust_safety_schema,
    generate_delivery_otp,
    is_identity_banned,
    log_dispute_event,
    run_dispute_sla_and_shipping_checks,
    upsert_buyer_risk_event,
)
from services.shipping_zones import (
    COUNTRY_NAME_BY_CODE,
    ISO_COUNTRIES,
    REGION_PRESETS,
    compute_shipping_quote,
    get_country_default_currency,
    get_country_name,
    get_shipping_registry_payload,
    resolve_country_code,
)
from routers.store_settings import init_store_settings_db, create_store_settings_router
from routers.public_api import create_public_api_router
from routers.upsells import (
    init_upsells_db,
    create_upsells_router,
    resolve_verified_checkout_bumps,
    resolve_verified_post_purchase_upsell,
    record_upsell_conversions_sync,
)
from routers.cart_abandonment import (
    init_cart_abandonment_db,
    create_cart_abandonment_router,
    mark_abandoned_cart_recovered,
)
from routers.email_marketing import (
    init_email_marketing_db,
    create_email_marketing_router,
    upsert_email_subscriber,
)
from routers.social_links import (
    init_social_links_db,
    create_social_links_router,
    parse_active_social_links,
)
from routers.webinars import init_webinars_db, create_webinars_router
from routers.affiliates import (
    init_affiliates_db,
    create_affiliates_router,
    get_public_affiliate_footer_info,
    process_affiliate_conversion_for_order,
)
from routers.referrals import (
    init_referrals_db,
    create_referrals_router,
    resolve_referral_discount_for_checkout,
    get_public_referral_widget_info,
    process_referral_conversion_for_order,
    auto_enroll_buyer_as_advocate,
)
from services.cart_recovery_worker import start_cart_recovery_worker, stop_cart_recovery_worker
from services.webhook_dispatcher import emit_webhook_event


def _wh_emit_order_paid(order_row: dict, tx_ref: str, provider_ref: str = "") -> None:
    try:
        creator_uid = str(order_row.get("creator_user_id") or "")
        if not creator_uid:
            return
        emit_webhook_event(get_db, creator_uid, "order.paid", {
            "order_id": order_row.get("id"),
            "tx_ref": str(tx_ref or order_row.get("tx_ref") or ""),
            "provider_ref": str(provider_ref or ""),
            "file_id": str(order_row.get("file_id") or ""),
            "product_title": str(order_row.get("item_title") or ""),
            "buyer_email": str(order_row.get("buyer_email") or ""),
            "amount": float(order_row.get("amount") or 0.0),
            "currency": str(order_row.get("currency") or "USD").upper(),
            "gateway": str(order_row.get("gateway") or ""),
            "coupon_code": str(order_row.get("coupon_code") or ""),
            "status": "paid",
        })
    except Exception:
        pass


init_store_onboarding_db(get_db)
init_store_settings_db(get_db)
init_upsells_db(get_db)
init_cart_abandonment_db(get_db)
init_email_marketing_db(get_db)
init_social_links_db(get_db)
init_referrals_db(get_db)
init_webinars_db(get_db)
init_affiliates_db(get_db)

_STORE_ROUTER_DEPS = {
    "get_db": get_db,
    "resolve_user": _resolve_authenticated_store_user,
    "ident_keys": _user_ident_keys,
    "resolve_tier": resolve_user_tier,
    "get_user_entitlements": get_user_entitlements_by_id,
    "require_feature": require_feature,
    "has_plan_tier": has_plan_tier,
    "require_plan_tier": require_plan_tier,
    "feature_flags": get_storefront_feature_flags,
    "payout_summary": _extract_creator_payout_summary,
    "invalidate_store_cache": _invalidate_store_cache_by_handle,
    "sanitize_url": _sanitize_external_url,
    "get_currency_rates": get_currency_rates_per_usd,
}

app.include_router(create_store_onboarding_router(_STORE_ROUTER_DEPS))
app.include_router(create_store_settings_router(_STORE_ROUTER_DEPS))
app.include_router(create_public_api_router(_STORE_ROUTER_DEPS))
app.include_router(create_upsells_router(_STORE_ROUTER_DEPS))
app.include_router(create_cart_abandonment_router(_STORE_ROUTER_DEPS))
app.include_router(create_email_marketing_router(_STORE_ROUTER_DEPS))
app.include_router(create_social_links_router(_STORE_ROUTER_DEPS))
app.include_router(create_referrals_router(_STORE_ROUTER_DEPS))
app.include_router(create_webinars_router(_STORE_ROUTER_DEPS))
app.include_router(create_affiliates_router(_STORE_ROUTER_DEPS))


_PERF_INDEXES_LOCK = threading.Lock()
_PERF_INDEXES_DONE = False

def _ensure_hot_perf_indexes():
    global _PERF_INDEXES_DONE
    with _PERF_INDEXES_LOCK:
        if _PERF_INDEXES_DONE:
            return
        _PERF_INDEXES_DONE = True
    conn = None
    try:
        conn = get_db()
        cur = conn.cursor()
        for _idx_sql in (
            "CREATE INDEX IF NOT EXISTS idx_creator_stores_handle_lower ON creator_stores (LOWER(handle));",
            "CREATE INDEX IF NOT EXISTS idx_creator_stores_uid_lower ON creator_stores (LOWER(user_id::text));",
            "CREATE INDEX IF NOT EXISTS idx_drive_files_uid_listed_created ON drive_files (LOWER(user_id::text), is_listed, created_at DESC);",
            "CREATE INDEX IF NOT EXISTS idx_store_orders_uid_created ON store_leads_orders (LOWER(creator_user_id::text), created_at DESC);",
            "CREATE INDEX IF NOT EXISTS idx_store_orders_buyer_email_lower ON store_leads_orders (LOWER(buyer_email), created_at DESC);",
            "CREATE INDEX IF NOT EXISTS idx_store_coupons_uid_code ON store_coupons (LOWER(user_id::text), UPPER(code));",
            "CREATE INDEX IF NOT EXISTS idx_store_upsells_uid_trigger ON store_upsell_offers (LOWER(user_id), trigger_product_id);",
            "CREATE INDEX IF NOT EXISTS idx_abandoned_carts_uid_status ON store_abandoned_carts (LOWER(user_id), status);",
            "CREATE INDEX IF NOT EXISTS idx_em_subs_uid_email_lower ON store_email_subscribers (LOWER(user_id), LOWER(email));",
            "CREATE INDEX IF NOT EXISTS idx_em_campaigns_uid_created ON store_email_campaigns (LOWER(user_id), created_at DESC);",
            "CREATE INDEX IF NOT EXISTS idx_ref_adv_uid_email_lower ON store_referral_advocates (LOWER(user_id), LOWER(advocate_email));",
            "CREATE INDEX IF NOT EXISTS idx_ref_adv_code_upper ON store_referral_advocates (UPPER(referral_code));",
            "CREATE INDEX IF NOT EXISTS idx_ref_conv_uid_order ON store_referral_conversions (LOWER(user_id), order_id);",
            "CREATE INDEX IF NOT EXISTS idx_affiliates_creator_code ON storefront_affiliates (LOWER(creator_id), UPPER(ref_code));",
        ):
            try:
                cur.execute(_idx_sql)
                conn.commit()
            except Exception:
                conn.rollback()
        cur.close()
        print("[PERF INDEXES]: Hot indexes verified.", flush=True)
    except Exception as _idx_err:
        print(f"[PERF INDEXES NOTICE]: {_idx_err}", flush=True)
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass

@app.on_event("startup")
async def _start_background_cart_recovery():
    await asyncio.to_thread(ensure_admin_control_schema, get_db, None, force=True)
    await asyncio.to_thread(_ensure_hot_perf_indexes)
    def _base_url_fn():
        return (
            os.getenv("PUBLIC_BASE_URL", "").strip()
            or os.getenv("APP_URL", "").strip()
            or os.getenv("RENDER_EXTERNAL_URL", "").strip()
            or "https://zephyr-drive.onrender.com"
        )
    start_cart_recovery_worker(get_db, _base_url_fn)




def _build_dashboard_boot_payload(uid: str, force_refresh: bool = False) -> tuple:
    """
    Single-connection, 3-query consolidated dashboard boot loader (strictly isolated per user_id).
    Returns (payload, db_ms, total_ms, cache_status).
    """
    t0 = time.perf_counter()
    clean_uid = str(uid or "").strip()
    if not clean_uid:
        ent = compute_user_entitlements(None, [])
        return {
            "quota": {"tier": ent["tier"], "effective_gb": ent["effective_gb"], "used_bytes": 0, "quota_bytes": ent["quota_bytes"], "plan_price": ent["plan_price"], "features": ent["features"], "limits": ent["limits"], "subscription_end_at": None, "grace_period_end_at": None},
            "files": [],
            "storage_alert": {"type": "NORMAL", "message": None},
            "status": {"connected": False, "payouts_enabled": False, "is_paid_plan": False, "supports_inr": False, "supports_usd": False, "coverage_label": "Setup Needed", "labels": [], "active_names": [], "rails": {"cashfree": {"connected": False, "active": False, "label": "", "details": {}}, "paypal": {"connected": False, "active": False, "label": "", "details": {}}}},
            "user_subscriptions": {"subscriptions": [], "effective_gb": ent["effective_gb"], "quota_bytes": ent["quota_bytes"], "tier": ent["tier"], "features": ent["features"], "limits": ent["limits"]},
        }, 0.0, (time.perf_counter() - t0) * 1000.0, "BYPASS"

    ckey = user_cache_key(clean_uid, "boot")
    if not force_refresh:
        cached = dashboard_boot_cache.get(ckey)
        if cached is not None:
            return cached, 0.0, (time.perf_counter() - t0) * 1000.0, "HIT"

    t_db = time.perf_counter()
    conn = get_db()
    try:
        cursor = conn.cursor()
        # Query 1: User profile + payout rails + quota metadata
        cursor.execute(
            "SELECT * FROM users WHERE user_id::text = %s::text OR LOWER(COALESCE(email, '')) = LOWER(%s) LIMIT 1",
            (clean_uid, clean_uid),
        )
        user_row = cursor.fetchone()
        if not user_row:
            ent = compute_user_entitlements(None, [])
            payload = {
                "quota": {"tier": ent["tier"], "effective_gb": ent["effective_gb"], "used_bytes": 0, "quota_bytes": ent["quota_bytes"], "plan_price": ent["plan_price"], "features": ent["features"], "limits": ent["limits"], "subscription_end_at": None, "grace_period_end_at": None},
                "files": [],
                "storage_alert": {"type": "NORMAL", "message": None},
                "status": {"connected": False, "payouts_enabled": False, "is_paid_plan": False, "supports_inr": False, "supports_usd": False, "coverage_label": "Setup Needed", "labels": [], "active_names": [], "rails": {"cashfree": {"connected": False, "active": False, "label": "", "details": {}}, "paypal": {"connected": False, "active": False, "label": "", "details": {}}}},
                "user_subscriptions": {"subscriptions": [], "effective_gb": ent["effective_gb"], "quota_bytes": ent["quota_bytes"], "tier": ent["tier"], "features": ent["features"], "limits": ent["limits"]},
            }
            db_ms = (time.perf_counter() - t_db) * 1000.0
            dashboard_boot_cache.set(ckey, payload, ttl_seconds=15.0)
            return payload, db_ms, (time.perf_counter() - t0) * 1000.0, "MISS"

        user_dict = dict(user_row)
        ident_keys = _resolve_user_ident_keys(cursor, str(user_dict.get("user_id") or clean_uid))
        user_alias_cache.set(f"alias:{clean_uid.lower()}", list(ident_keys), ttl_seconds=300.0)
        if user_dict.get("user_id"):
            user_alias_cache.set(f"alias:{str(user_dict['user_id']).lower()}", list(ident_keys), ttl_seconds=300.0)
        if user_dict.get("email"):
            user_alias_cache.set(f"alias:{str(user_dict['email']).strip().lower()}", list(ident_keys), ttl_seconds=300.0)

        # Query 2: All subscriptions (reused for quota, user_subscriptions, AND storage_alert!)
        _boot_sub_rows = _query_user_subscriptions_safe(
            conn,
            cursor,
            """
            SELECT id, tier, quota_bytes, price, auto_renew, subscription_end_at, dodo_subscription_id,
                   COALESCE(NULLIF(status, ''), 'active') AS status,
                   COALESCE(cancel_at_period_end, FALSE) AS cancel_at_period_end,
                   gateway_status, last_synced_at, created_at
            FROM user_subscriptions
            WHERE LOWER(user_id::text) = ANY(%s)
            ORDER BY created_at DESC
            """,
            (ident_keys,),
        )
        subs = [dict(r) for r in _boot_sub_rows]

        # Query 3: All drive_files (reused for files list AND storage_alert used_bytes!)
        try:
            cursor.execute(
                """
                SELECT id, filename, file_type, size_bytes, created_at,
                       COALESCE(is_listed, FALSE) AS is_listed,
                       product_title, product_description,
                       COALESCE(category, 'General') AS category,
                       cover_image_url,
                       COALESCE(gallery_images_json, '[]') AS gallery_images_json,
                       COALESCE(product_photos_json, '[]') AS product_photos_json,
                       COALESCE(price_usd, 0.00) AS price_usd,
                       COALESCE(price_currency, 'USD') AS price_currency,
                       base_price,
                       COALESCE(is_free_lead_magnet, TRUE) AS is_free_lead_magnet,
                       COALESCE(sort_order, 0) AS sort_order,
                       COALESCE(product_type, 'file') AS product_type,
                       platform_tags, version_label, delivery_access_url, delivery_notes, sha256_hash,
                       COALESCE(is_physical, FALSE) AS is_physical,
                       ingredients, directions, safety_info, specifications,
                       manufacturer_note, manufacturer_banner_url,
                       COALESCE(extra_details_json, '[]') AS extra_details_json
                FROM drive_files
                WHERE LOWER(user_id::text) = ANY(%s)
                ORDER BY created_at DESC
                """,
                (ident_keys,),
            )
            file_rows = [dict(r) for r in (cursor.fetchall() or [])]
        except Exception:
            conn.rollback()
            cursor.execute(
                "SELECT id, filename, file_type, size_bytes, created_at FROM drive_files WHERE LOWER(user_id::text) = ANY(%s) ORDER BY created_at DESC",
                (ident_keys,),
            )
            file_rows = [dict(r) for r in (cursor.fetchall() or [])]

        ent = serialize_entitlements_payload(compute_user_entitlements(user_dict, subs))
        resolved_tier = ent["tier"]
        resolved_quota = ent["quota_bytes"]
        _active_ends = [s.get("subscription_end_at") for s in subs if is_sub_active(s.get("subscription_end_at"))]
        _max_end = None
        if _active_ends:
            try:
                _max_end = max(_active_ends, key=lambda d: d.astimezone(timezone.utc).replace(tzinfo=None) if getattr(d, "tzinfo", None) else d)
            except Exception:
                _max_end = _active_ends[0]
        _stale_end = (_max_end is not None) and (not is_sub_active(user_dict.get("subscription_end_at")))
        if (user_dict.get("tier") or "free").lower() != resolved_tier or int(user_dict.get("storage_quota_bytes") or 0) != resolved_quota or _stale_end:
            try:
                if _max_end is not None:
                    cursor.execute(
                        "UPDATE users SET tier = %s, storage_quota_bytes = %s, subscription_end_at = %s, grace_period_end_at = NULL WHERE user_id::text = %s::text",
                        (resolved_tier, resolved_quota, _max_end, str(user_dict.get("user_id") or clean_uid)),
                    )
                    user_dict["subscription_end_at"] = _max_end
                else:
                    cursor.execute(
                        "UPDATE users SET tier = %s, storage_quota_bytes = %s, grace_period_end_at = NULL WHERE user_id::text = %s::text",
                        (resolved_tier, resolved_quota, str(user_dict.get("user_id") or clean_uid)),
                    )
                conn.commit()
                user_dict["tier"] = resolved_tier
                user_dict["storage_quota_bytes"] = resolved_quota
            except Exception:
                conn.rollback()
    finally:
        conn.close()
    db_ms = (time.perf_counter() - t_db) * 1000.0

    tier_names = {"free": "Free Starter", "micro": "Zephyr Micro", "lite": "Zephyr Lite", "essential": "Zephyr Essential", "plus": "Zephyr Plus", "creator": "Zephyr Creator", "pro": "Zephyr Pro"}
    now = datetime.utcnow()
    formatted_subs = []
    active_quota_sum = 0
    expired_grace = []
    for s in subs:
        end_dt = s.get("subscription_end_at")
        active = is_sub_active(end_dt)
        t = str(s.get("tier") or "free").lower()
        qb = int(s.get("quota_bytes") or 0)
        if active:
            active_quota_sum += qb
        elif end_dt is not None:
            try:
                end_naive = end_dt.replace(tzinfo=None) if getattr(end_dt, "tzinfo", None) else end_dt
                if end_naive <= now and (end_naive + timedelta(days=5)) > now:
                    expired_grace.append(end_naive)
            except Exception:
                pass
        formatted_subs.append(_serialize_subscription_row(s))

    files_out = [
        {
            "id": str(f["id"]), "filename": f["filename"] or "Untitled", "file_type": f["file_type"] or "Unknown",
            "size_bytes": int(f.get("size_bytes") or 0), "size_mb": round(int(f.get("size_bytes") or 0) / (1024 * 1024), 2),
            "created_at": str(f.get("created_at") or "")[:19], "is_listed": bool(f.get("is_listed", False)),
            "product_title": f.get("product_title") or "", "product_description": f.get("product_description") or "",
            "category": f.get("category") or "General", "cover_image_url": f.get("cover_image_url") or "",
            "gallery_images": _parse_gallery_images(f.get("gallery_images_json")),
                "product_photos": _parse_product_photos(f.get("product_photos_json"), max_items=5),
            "price_usd": float(f.get("price_usd") or 0.0), "price_currency": str(f.get("price_currency") or "USD").upper(),
            "base_price": float(f["base_price"]) if f.get("base_price") is not None else float(f.get("price_usd") or 0.0),
            "is_free_lead_magnet": bool(f.get("is_free_lead_magnet", True)), "sort_order": int(f.get("sort_order") or 0),
            "product_type": str(f.get("product_type") or "file").strip().lower(),
            "platform_tags": str(f.get("platform_tags") or "").strip(), "version_label": str(f.get("version_label") or "").strip(),
            "delivery_access_url": str(f.get("delivery_access_url") or "").strip(),
            "delivery_notes": str(f.get("delivery_notes") or "").strip(), "sha256_hash": str(f.get("sha256_hash") or "").strip().lower(),
            "is_physical": bool(f.get("is_physical", False)),
            "ingredients": str(f.get("ingredients") or ""),
            "directions": str(f.get("directions") or ""),
            "safety_info": str(f.get("safety_info") or ""),
            "specifications": str(f.get("specifications") or ""),
            "manufacturer_note": str(f.get("manufacturer_note") or ""),
            "manufacturer_banner_url": str(f.get("manufacturer_banner_url") or ""),
            "extra_details": _parse_extra_details(f.get("extra_details_json")),
        }
        for f in file_rows
    ]

    total_used_bytes = sum(int(f.get("size_bytes") or 0) for f in file_rows)
    alert_quota = active_quota_sum if active_quota_sum > 0 else 5368709120
    excess_bytes = max(0, total_used_bytes - alert_quota)
    if expired_grace and excess_bytes > 0:
        first_expiry = min(expired_grace)
        purge_date = (first_expiry + timedelta(days=5)).strftime("%Y-%m-%d")
        days_left = max(1, (first_expiry + timedelta(days=5) - now).days)
        alert_obj = {"type": "EXPIRATION_WARNING", "message": f"Storage Alert: Your plan has expired with {round(excess_bytes / (1024**3), 1)} GB excess data. Files will be deleted on {purge_date} ({days_left} days left) unless upgraded!"}
    elif total_used_bytes >= alert_quota and alert_quota > 0:
        alert_obj = {"type": "STORAGE_FULL", "message": "Storage Full! You have reached your storage limit. Upgrade your plan to upload more files."}
    else:
        alert_obj = {"type": "NORMAL", "message": None}

    plan_obj = serialize_entitlements_payload(ent)
    payload = {
        "tier": plan_obj["tier"],
        "plan": plan_obj,
        "entitlements": plan_obj,
        "quota": {
            "tier": plan_obj["tier"], "effective_gb": plan_obj["effective_gb"],
            "used_bytes": int(user_dict.get("storage_used_bytes") or total_used_bytes or 0),
            "quota_bytes": plan_obj["quota_bytes"], "plan_price": plan_obj["plan_price"],
            "features": plan_obj["features"], "limits": plan_obj["limits"],
            "plan": plan_obj, "entitlements": plan_obj,
            "subscription_end_at": str(user_dict.get("subscription_end_at"))[:19] if user_dict.get("subscription_end_at") else None,
            "grace_period_end_at": str(user_dict.get("grace_period_end_at"))[:19] if user_dict.get("grace_period_end_at") else None,
        },
        "files": files_out,
        "storage_alert": alert_obj,
        "status": _build_payout_rails_public_payload(user_dict, plan_obj),
        "user_subscriptions": {
            "subscriptions": formatted_subs, "effective_gb": plan_obj["effective_gb"],
            "quota_bytes": plan_obj["quota_bytes"], "tier": plan_obj["tier"],
            "features": plan_obj["features"], "limits": plan_obj["limits"],
            "plan": plan_obj, "entitlements": plan_obj,
        },
    }

    # Strictly namespace cache entries by verified user_id / email only (never shared across users)
    for _ik in ident_keys:
        if _ik:
            dashboard_boot_cache.set(user_cache_key(_ik, "boot"), payload, ttl_seconds=45.0)
    dashboard_boot_cache.set(ckey, payload, ttl_seconds=45.0)
    return payload, db_ms, (time.perf_counter() - t0) * 1000.0, "MISS"


@app.get("/boot")
@app.get("/api/dashboard/boot")
def get_dashboard_boot(request: Request, response: Response, user_id: Optional[str] = None, refresh: Optional[str] = None):
    _u = _resolve_authenticated_store_user(request, user_id or None)
    ident = str(_u.get("user_id") or _u.get("email") or "").strip()
    payload, db_ms, total_ms, cache_st = _build_dashboard_boot_payload(ident, force_refresh=_is_refresh_flag(refresh))
    response.headers["Server-Timing"] = format_server_timing(db_ms, total_ms, cache_st)
    response.headers["X-Process-Time-Ms"] = f"{total_ms:.2f}"
    response.headers["Cache-Control"] = "private, no-store"
    return payload


@app.get("/api/me/entitlements")
def get_my_entitlements(request: Request, response: Response, user_id: Optional[str] = None, refresh: Optional[str] = None):
    response.headers["Cache-Control"] = "private, no-store, no-cache, must-revalidate"
    u = _resolve_authenticated_store_user(request, user_id or None)
    ident = str(u.get("user_id") or u.get("email") or "").strip()
    if _is_refresh_flag(refresh) and ident:
        invalidate_user_dashboard([ident, str(u.get("email") or "")])
    ent = resolve_user_plan_entitlements(ident, sync_user_record=True)
    return {
        "ok": True,
        "tier": ent["tier"],
        "plan": ent,
        "entitlements": ent,
    }


@app.get("/store-setup", response_class=HTMLResponse)
async def store_setup_redirect():
    return RedirectResponse(url="/dashboard?tab=storefront&setup=1", status_code=302)


app.include_router(
    create_trust_safety_router(
        get_db=get_db,
        resolve_user=_resolve_authenticated_store_user,
        ident_keys_fn=_user_ident_keys,
        send_email_fn=_send_brevo_email_raw,
        templates=templates,
        public_base_url_fn=_get_public_base_url,
        verify_founder_fn=_verify_founder_session_strict,
    )
)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
    
    


  
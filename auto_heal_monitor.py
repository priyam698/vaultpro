import asyncio
import hashlib
import json
import logging
import os
import re
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

try:
    import sentry_sdk
except ImportError:
    sentry_sdk = None

logger = logging.getLogger("zephyr.auto_heal")

# Deduplication & rate-limiting configuration
FINGERPRINT_COOLDOWN_SECONDS = 1800  # 30 min cooldown for triggered unfixed bugs
FAILED_RETRY_COOLDOWN_SECONDS = 300  # 5 min backoff when GitHub dispatch failed
IP_WINDOW_SECONDS = 600              # 10-minute rate-limit window
IP_MAX_REPORTS = 30                  # Max telemetry reports per IP per window
HOURLY_ISSUE_WINDOW_SECONDS = 3600   # 1-hour global sliding window for new issues
MAX_NEW_ISSUES_PER_HOUR = 3          # Cap new auto-bug issues/hr to protect AI quota
MAX_ERROR_BODY_BYTES = 4096          # Cap error body inspection; never buffer 200 streams

# Routes & hosts skipped to prevent recursion or harmless analytics noise
IGNORED_PATHS = (
    "/api/telemetry/report",
    "/api/health",
    "/favicon.ico",
    "/static/",
)
IGNORED_ANALYTICS_SUBSTRINGS = (
    "google-analytics.com",
    "analytics.google.com",
    "googletagmanager.com",
    "stats.g.doubleclick.net",
    "connect.facebook.net",
    "analytics.tiktok.com",
    "bat.bing.com",
    "/g/collect",
    "gtag/js",
)

# Regexes to scrub customer PII & secrets before anything reaches GitHub Issues
PII_PATTERNS: List[Tuple[re.Pattern, str]] = [
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    (re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE), "Bearer [REDACTED_TOKEN]"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "[REDACTED_JWT]"),
    (re.compile(r"(github_pat_|ghp_|sk_live_|sk_test_|rk_live_|AIza|AQ\.)[A-Za-z0-9_\-\.]+"), "[REDACTED_SECRET]"),
    (re.compile(r"(password|passwd|secret|token|apikey|api_key)\s*[:=]\s*['\"]?[^\s&,'\"]+", re.IGNORECASE), r"\1=[REDACTED]"),
]

# Normalization regexes so bugs from 100 different customers group into 1 issue
UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
HANDLE_RE = re.compile(r"/store/@[A-Za-z0-9._-]+")
NUMERIC_SEG_RE = re.compile(r"/\d+(?=/|$)")


def scrub_pii(text: Optional[str], max_len: int = 1800) -> str:
    if not text:
        return ""
    cleaned = str(text)
    for pattern, replacement in PII_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len] + "\n...[truncated]"
    return cleaned


def normalize_route(path: str) -> str:
    if not path:
        return "/"
    base = path.split("?", 1)[0].split("#", 1)[0]
    base = UUID_RE.sub(":uuid", base)
    base = HANDLE_RE.sub("/store/@:handle", base)
    base = NUMERIC_SEG_RE.sub("/:id", base)
    return base[:160]


def make_fingerprint(category: str, route: str, status_code: Optional[int], signature: str) -> str:
    norm_route = normalize_route(route)
    norm_sig = scrub_pii(signature, max_len=240).strip().lower()
    norm_sig = UUID_RE.sub(":uuid", norm_sig)
    norm_sig = re.sub(r"\d+", "#", norm_sig)
    raw = f"{category}|{norm_route}|{status_code or 0}|{norm_sig}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


class ClientTelemetryPayload(BaseModel):
    category: str = Field(..., min_length=2, max_length=64)
    page: str = Field(default="/", max_length=256)
    endpoint: Optional[str] = Field(default=None, max_length=256)
    status_code: Optional[int] = Field(default=None)
    message: str = Field(..., min_length=2, max_length=1000)
    details: Optional[str] = Field(default=None, max_length=2500)
    viewport: Optional[str] = Field(default=None, max_length=64)
    theme: Optional[str] = Field(default=None, max_length=32)
    source: Optional[str] = Field(default="browser_watchdog", max_length=64)


def is_ignored_analytics_noise(text: str) -> bool:
    low = str(text or "").lower()
    return any(tok in low for tok in IGNORED_ANALYTICS_SUBSTRINGS)


class AutoHealReporter:
    def __init__(self) -> None:
        # Maps fingerprint -> (monotonic_timestamp, status: "pending"|"triggered"|"failed")
        self._recent_fingerprints: Dict[str, Tuple[float, str]] = {}
        self._ip_hits: Dict[str, List[float]] = {}
        self._created_issue_timestamps: List[float] = []
        self._issue_cap_lock = threading.Lock()
        self._lock = asyncio.Lock()

    def _reserve_hourly_issue_slot(self) -> Optional[float]:
        """Thread-safe sliding 3600s cap allowing at most MAX_NEW_ISSUES_PER_HOUR new GitHub issues."""
        now = time.monotonic()
        with self._issue_cap_lock:
            active = [ts for ts in self._created_issue_timestamps if now - ts < HOURLY_ISSUE_WINDOW_SECONDS]
            if len(active) >= MAX_NEW_ISSUES_PER_HOUR:
                self._created_issue_timestamps = active
                return None
            active.append(now)
            self._created_issue_timestamps = active
            return now

    def _release_hourly_issue_slot(self, slot_ts: float) -> None:
        with self._issue_cap_lock:
            try:
                self._created_issue_timestamps.remove(slot_ts)
            except ValueError:
                pass

    def _github_config(self) -> Tuple[str, str]:
        token = os.getenv("GITHUB_AGENT_TOKEN", "").strip()
        repo = os.getenv("GITHUB_REPO", "").strip()
        return token, repo

    async def allow_ip(self, ip: str) -> bool:
        now = time.monotonic()
        async with self._lock:
            hits = [ts for ts in self._ip_hits.get(ip, []) if now - ts < IP_WINDOW_SECONDS]
            if len(hits) >= IP_MAX_REPORTS:
                self._ip_hits[ip] = hits
                return False
            hits.append(now)
            self._ip_hits[ip] = hits
            return True

    async def should_report(self, fingerprint: str) -> bool:
        now = time.monotonic()
        async with self._lock:
            # Prune expired entries based on their outcome state
            expired = []
            for k, entry in self._recent_fingerprints.items():
                ts, state = entry if isinstance(entry, tuple) else (float(entry), "triggered")
                ttl = FAILED_RETRY_COOLDOWN_SECONDS if state == "failed" else FINGERPRINT_COOLDOWN_SECONDS
                if now - ts > ttl:
                    expired.append(k)
            for k in expired:
                del self._recent_fingerprints[k]

            if fingerprint in self._recent_fingerprints:
                ts, state = self._recent_fingerprints[fingerprint]
                ttl = FAILED_RETRY_COOLDOWN_SECONDS if state == "failed" else FINGERPRINT_COOLDOWN_SECONDS
                retry_in = max(0, int(ttl - (now - ts)))
                print(
                    f"[AUTO-HEAL] skipped: cooldown (fp={fingerprint}, state={state}, retry_in={retry_in}s)",
                    flush=True,
                )
                return False
            self._recent_fingerprints[fingerprint] = (now, "pending")
            return True

    async def _mark_report_outcome(self, fingerprint: str, succeeded: bool) -> None:
        async with self._lock:
            self._recent_fingerprints[fingerprint] = (time.monotonic(), "triggered" if succeeded else "failed")

    def _github_request(self, method: str, url: str, token: str, payload: Optional[Dict[str, Any]] = None) -> Tuple[int, Any]:
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "Zephyr-AutoHeal-Monitor/2.0",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        data = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return resp.status, json.loads(raw) if raw else {}
        except urllib.error.HTTPError as err:
            raw = err.read().decode("utf-8", errors="replace")
            logger.warning("GitHub API %s %s failed (%s): %s", method, url, err.code, raw[:300])
            return err.code, raw
        except Exception as exc:
            logger.warning("GitHub API network error on %s: %s", url, exc)
            return 0, str(exc)

    def build_issue_payload(
        self,
        *,
        category: str,
        route: str,
        message: str,
        status_code: Optional[int] = None,
        details: str = "",
        source: str = "backend_middleware",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        norm_route = normalize_route(route)
        safe_message = scrub_pii(message, max_len=600)
        safe_details = scrub_pii(details, max_len=4000)
        fingerprint = make_fingerprint(category, norm_route, status_code, safe_message)
        title = f"[auto-bug] [{category}] {norm_route}: {safe_message[:65]}"
        meta_lines = ""
        if metadata:
            meta_lines = "\n".join(
                f"- **{k}:** `{scrub_pii(str(v), 200)}`"
                for k, v in metadata.items()
                if v is not None and str(v).strip() != ""
            )
        body = (
            f"### Automated Customer Failure Report\n\n"
            f"- **Source:** `{source}`\n"
            f"- **Category:** `{category}`\n"
            f"- **Normalized Route:** `{norm_route}`\n"
            f"- **HTTP Status:** `{status_code if status_code is not None else 'N/A'}`\n"
            f"- Fingerprint: `{fingerprint}`\n"
            f"{meta_lines}\n\n"
            f"### Error Message\n"
            f"```\n{safe_message}\n```\n\n"
            f"### Diagnostic Details / Stack\n"
            f"```\n{safe_details or 'No additional trace captured.'}\n```\n\n"
            f"### Fix Requirements for `@gemini-cli`\n"
            f"1. Fix the root cause **universally for all customers**—never hardcode any single user ID, email, or store slug.\n"
            f"2. If this is a PostgreSQL `UndefinedColumn` / `column \"...\" does not exist` error, add idempotent `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` migrations with explicit `conn.commit()` and a safe backfill.\n"
            f"3. Follow every rule in `GEMINI.md` (zero logic trimming, never drop DB columns, keep protected payment/payout core intact).\n"
            f"4. Run syntax/template checks before opening the PR.\n"
        )
        comment_text = (
            f"Recurrence detected from `{source}` on `{norm_route}` "
            f"(HTTP `{status_code if status_code is not None else 'N/A'}`):\n"
            f"```\n{safe_message}\n```\n"
            f"Diagnostic details:\n```\n{safe_details[:1200] or 'N/A'}\n```"
        )
        return {
            "fingerprint": fingerprint,
            "norm_route": norm_route,
            "safe_message": safe_message,
            "safe_details": safe_details,
            "title": title[:120],
            "body": body,
            "comment_text": comment_text,
            "labels": ["auto-bug"],
        }

    def _create_or_update_github_issue_sync(
        self,
        fingerprint: str,
        title: str,
        body: str,
        comment_text: str,
    ) -> bool:
        token, repo = self._github_config()
        if not token or not repo:
            print(
                f"[AUTO-HEAL] dispatch failed: missing env GITHUB_AGENT_TOKEN or GITHUB_REPO (fp={fingerprint})",
                flush=True,
            )
            logger.warning("Auto-heal skipped: GITHUB_AGENT_TOKEN or GITHUB_REPO is not set.")
            return False

        # Check open auto-bug issues for existing fingerprint
        list_url = f"https://api.github.com/repos/{repo}/issues?state=open&labels=auto-bug&per_page=100"
        status, issues = self._github_request("GET", list_url, token)
        marker = f"Fingerprint: `{fingerprint}`"

        if status == 200 and isinstance(issues, list):
            for issue in issues:
                if marker in (issue.get("body") or ""):
                    issue_num = issue.get("number")
                    comment_url = f"https://api.github.com/repos/{repo}/issues/{issue_num}/comments"
                    cm_status, _ = self._github_request("POST", comment_url, token, {"body": comment_text})
                    # Explicitly dispatch workflow_dispatch retry so recurring unfixed 500s re-run the fixer!
                    disp_url = f"https://api.github.com/repos/{repo}/actions/workflows/auto-fix-agent.yml/dispatches"
                    d_status, d_body = self._github_request(
                        "POST",
                        disp_url,
                        token,
                        {
                            "ref": os.getenv("AUTO_HEAL_BRANCH", "main").strip() or "main",
                            "inputs": {
                                "issue_number": str(issue_num),
                                "error_summary": title[:180],
                            },
                        },
                    )
                    if d_status in (200, 201, 204):
                        print(
                            f"[AUTO-HEAL] triggered: updated issue #{issue_num} & dispatched auto-fix retry (fp={fingerprint})",
                            flush=True,
                        )
                        return True
                    print(
                        f"[AUTO-HEAL] updated issue #{issue_num} (comment HTTP {cm_status}), workflow_dispatch HTTP {d_status}: {str(d_body)[:180]}",
                        flush=True,
                    )
                    return cm_status in (200, 201)

        slot_ts = self._reserve_hourly_issue_slot()
        if slot_ts is None:
            print(
                f"[AUTO-HEAL] skipped: hourly cap reached ({MAX_NEW_ISSUES_PER_HOUR}/{MAX_NEW_ISSUES_PER_HOUR}, fp={fingerprint})",
                flush=True,
            )
            return False

        create_url = f"https://api.github.com/repos/{repo}/issues"
        c_status, created = self._github_request(
            "POST",
            create_url,
            token,
            {
                "title": title[:120],
                "body": body,
                "labels": ["auto-bug"],
            },
        )
        if c_status in (200, 201) and isinstance(created, dict):
            print(
                f"[AUTO-HEAL] triggered: opened GitHub issue #{created.get('number')} (fp={fingerprint})",
                flush=True,
            )
            logger.info("Auto-heal opened GitHub issue #%s (%s)", created.get("number"), fingerprint)
            return True
        else:
            self._release_hourly_issue_slot(slot_ts)
            print(
                f"[AUTO-HEAL] dispatch failed: HTTP {c_status} {str(created)[:240]} (fp={fingerprint})",
                flush=True,
            )
            logger.warning("Auto-heal failed to open GitHub issue (%s): %s", c_status, str(created)[:300])
            return False

    async def report(
        self,
        *,
        category: str,
        route: str,
        message: str,
        status_code: Optional[int] = None,
        details: str = "",
        source: str = "backend_middleware",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> bool:
        if is_ignored_analytics_noise(message) or is_ignored_analytics_noise(route) or is_ignored_analytics_noise(details):
            return False

        built = self.build_issue_payload(
            category=category,
            route=route,
            message=message,
            status_code=status_code,
            details=details,
            source=source,
            metadata=metadata,
        )
        fingerprint = built["fingerprint"]
        norm_route = built["norm_route"]
        safe_message = built["safe_message"]

        if not await self.should_report(fingerprint):
            return False

        if sentry_sdk is not None:
            try:
                scope_ctx = sentry_sdk.new_scope() if hasattr(sentry_sdk, "new_scope") else sentry_sdk.push_scope()
                with scope_ctx as scope:
                    scope.set_tag("auto_heal_category", category)
                    scope.set_tag("auto_heal_source", source)
                    scope.set_extra("route", norm_route)
                    scope.set_extra("fingerprint", fingerprint)
                    if metadata:
                        scope.set_extra("metadata", {k: scrub_pii(str(v), 200) for k, v in metadata.items()})
                    sentry_sdk.capture_message(f"[{category}] {norm_route}: {safe_message}", level="error")
            except Exception as exc:
                logger.warning("Sentry capture failed inside AutoHealReporter: %s", exc)

        dispatched = await asyncio.to_thread(
            self._create_or_update_github_issue_sync,
            fingerprint,
            built["title"],
            built["body"],
            built["comment_text"],
        )
        await self._mark_report_outcome(fingerprint, bool(dispatched))
        return bool(dispatched)


class UniversalAutoHealMiddleware:
    """
    Pure ASGI middleware that catches:
    1. Every unhandled exception across all routes.
    2. Every caught 500+ response (including try/except HTTPException(500)).
    3. Every 403 auth/ownership regression on authenticated /api/* requests.
    Zero buffering on healthy 200/300 responses so large R2 uploads/downloads stream freely.
    """

    def __init__(self, app: Any, reporter: AutoHealReporter) -> None:
        self.app = app
        self.reporter = reporter

    def _has_auth_credentials(self, headers: List[Tuple[bytes, bytes]]) -> bool:
        for raw_k, raw_v in headers:
            k = raw_k.decode("latin1").lower()
            v = raw_v.decode("latin1")
            if k == "authorization" and v.lower().startswith("bearer ") and len(v) > 20:
                return True
            if k == "cookie" and any(
                token_hint in v.lower()
                for token_hint in ("session", "zephyr", "sb-", "access_token", "auth")
            ):
                return True
        return False

    async def __call__(self, scope: Dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "/")
        if any(path.startswith(prefix) for prefix in IGNORED_PATHS):
            await self.app(scope, receive, send)
            return

        method = scope.get("method", "GET")
        headers = scope.get("headers", [])
        has_auth = self._has_auth_credentials(headers)

        status_code: Optional[int] = None
        should_capture_body = False
        body_chunks: List[bytes] = []
        captured_bytes = 0

        async def send_wrapper(message: Dict[str, Any]) -> None:
            nonlocal status_code, should_capture_body, captured_bytes

            if message["type"] == "http.response.start":
                status_code = int(message.get("status", 200))
                if status_code >= 500:
                    should_capture_body = True
                elif status_code == 403 and path.startswith("/api/") and has_auth:
                    should_capture_body = True

            elif message["type"] == "http.response.body" and should_capture_body:
                chunk = message.get("body", b"")
                if chunk and captured_bytes < MAX_ERROR_BODY_BYTES:
                    remaining = MAX_ERROR_BODY_BYTES - captured_bytes
                    body_chunks.append(chunk[:remaining])
                    captured_bytes += min(len(chunk), remaining)

                if not message.get("more_body", False):
                    raw_body = b"".join(body_chunks).decode("utf-8", errors="replace")
                    category = "server_500" if (status_code or 500) >= 500 else "auth_403_regression"
                    summary = raw_body.strip() or f"{method} {path} returned HTTP {status_code}"
                    try:
                        parsed = json.loads(raw_body)
                        if isinstance(parsed, dict) and parsed.get("detail"):
                            summary = str(parsed["detail"])
                    except Exception:
                        pass

                    asyncio.create_task(
                        self.reporter.report(
                            category=category,
                            route=path,
                            status_code=status_code,
                            message=summary,
                            details=f"Method: {method}\nResponse Body:\n{raw_body}",
                            source="backend_asgi_middleware",
                            metadata={"method": method, "authenticated_request": has_auth},
                        )
                    )

            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        except Exception as exc:
            tb = traceback.format_exc()
            asyncio.create_task(
                self.reporter.report(
                    category="unhandled_exception",
                    route=path,
                    status_code=500,
                    message=f"{type(exc).__name__}: {exc}",
                    details=f"Method: {method}\n\n{tb}",
                    source="backend_asgi_middleware",
                    metadata={"method": method, "authenticated_request": has_auth},
                )
            )
            raise


def install_auto_heal(app: FastAPI) -> AutoHealReporter:
    """Attach the universal ASGI monitor and client telemetry endpoint to FastAPI."""
    if getattr(app.state, "_auto_heal_installed", False):
        return app.state._auto_heal_reporter

    reporter = AutoHealReporter()
    app.state._auto_heal_installed = True
    app.state._auto_heal_reporter = reporter
    app.add_middleware(UniversalAutoHealMiddleware, reporter=reporter)

    allowed_hosts = {
        h.strip().lower()
        for h in os.getenv(
            "AUTO_HEAL_ALLOWED_HOSTS",
            "zephyr-drive-sg.onrender.com,zephyr-drive.onrender.com,localhost,127.0.0.1",
        ).split(",")
        if h.strip()
    }

    @app.post("/api/telemetry/report")
    async def receive_client_telemetry(payload: ClientTelemetryPayload, request: Request) -> JSONResponse:
        origin = request.headers.get("origin") or request.headers.get("referer") or ""
        if origin:
            host = (urllib.parse.urlparse(origin).hostname or "").lower()
            if host and host not in allowed_hosts:
                return JSONResponse(status_code=403, content={"ok": False, "detail": "Origin not allowed"})

        client_ip = (
            request.headers.get("x-forwarded-for", "").split(",")[0].strip()
            or (request.client.host if request.client else "unknown")
        )
        if not await reporter.allow_ip(client_ip):
            return JSONResponse(status_code=429, content={"ok": False, "detail": "Rate limit exceeded"})

        target_route = payload.endpoint or payload.page or "/"
        asyncio.create_task(
            reporter.report(
                category=payload.category,
                route=target_route,
                status_code=payload.status_code,
                message=payload.message,
                details=payload.details or "",
                source=payload.source or "browser_watchdog",
                metadata={
                    "page": normalize_route(payload.page),
                    "viewport": payload.viewport,
                    "theme": payload.theme,
                },
            )
        )
        return JSONResponse(status_code=202, content={"ok": True})

    return reporter
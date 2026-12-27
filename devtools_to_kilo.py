import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from playwright.sync_api import sync_playwright

BASE_URL = os.getenv("ZEPHYR_URL", "https://zephyr-drive-sg.onrender.com").rstrip("/")
DEFAULT_ROUTES = [
    "/dashboard",
]
AUTH_STATE_FILE = Path("playwright_auth.json")
REPORT_FILE = Path("devtools_errors.json")

SKIP_BUTTON_WORDS = (
    "logout", "log out", "sign out", "signout", "delete", "remove", "destroy",
    "reset", "revoke", "cancel", "unsubscribe", "pay", "checkout", "upgrade",
    "disconnect", "unlink", "clear", "purge", "upload", "create", "new ", "save",
    "submit", "copy", "download", "share", "export", "import", "publish",
)

SECRET_PATTERNS = [
    re.compile(r"Bearer\s+[A-Za-z0-9\-_\.]+", re.IGNORECASE),
    re.compile(r"eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+"),
]


def scrub_secrets(text: str) -> str:
    if not text:
        return ""
    cleaned = text
    for pat in SECRET_PATTERNS:
        cleaned = pat.sub("[REDACTED_TOKEN]", cleaned)
    return cleaned[:1500]


def save_login_session() -> None:
    print(f"Opening {BASE_URL}/auth — sign in normally, wait for /dashboard to load, then press Enter here.")
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=False)
        context = browser.new_context()
        page = context.new_page()
        page.goto(f"{BASE_URL}/auth", wait_until="domcontentloaded")
        input("Press Enter in this terminal AFTER /dashboard is fully loaded...")
        context.storage_state(path=str(AUTH_STATE_FILE))
        browser.close()
    print(f"Saved authenticated browser state to {AUTH_STATE_FILE}")


def click_safe_dashboard_tabs(page, max_tabs: int = 20) -> list[str]:
    """Clicks visible navigation/sidebar tabs on /dashboard (including onclick tab switchers)."""
    clicked = []
    seen_labels = set()
    selector = (
        "[data-tab], [data-section], [data-view], [role='tab'], "
        "[onclick*='Tab' i], [onclick*='Section' i], [onclick*='View' i], [onclick*='switch' i], "
        "aside button, aside a[href^='#'], nav button, nav a[href^='#'], "
        ".nav-item, .sidebar-item, .tab-btn, .menu-item"
    )
    locator = page.locator(selector)
    try:
        count = min(locator.count(), 80)
    except Exception:
        return clicked

    for i in range(count):
        if len(clicked) >= max_tabs:
            break
        el = locator.nth(i)
        try:
            if not el.is_visible():
                continue
            label = " ".join((el.inner_text() or "").split()).strip()
            if not label or len(label) > 40:
                continue
            low = label.lower()
            if low in seen_labels:
                continue
            if any(word in low for word in SKIP_BUTTON_WORDS):
                continue
            seen_labels.add(low)
            print(f"  [Tab Crawl] Clicking: {label}")
            el.click(timeout=3000)
            page.wait_for_timeout(1400)
            clicked.append(label)
        except Exception:
            continue
    return clicked


def collect_devtools_errors(routes: list[str], headless: bool = True, click_tabs: bool = True) -> dict:
    console_errors = []
    page_errors = []
    network_errors = []
    broken_assets = []
    seen_broken_assets = set()
    auth_warnings = []
    clicked_tabs = []

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=headless)
        ctx_kwargs = {}
        if AUTH_STATE_FILE.exists():
            ctx_kwargs["storage_state"] = str(AUTH_STATE_FILE)
        else:
            auth_warnings.append("playwright_auth.json missing — run with --login first.")

        context = browser.new_context(**ctx_kwargs)
        page = context.new_page()
        active_step = {"label": "initial_load"}

        def on_console(msg):
            if msg.type == "error":
                console_errors.append({
                    "route": page.url,
                    "step": active_step["label"],
                    "text": scrub_secrets(msg.text),
                    "location": msg.location,
                })

        def on_pageerror(exc):
            page_errors.append({
                "route": page.url,
                "step": active_step["label"],
                "error": scrub_secrets(str(exc)),
            })

        def on_requestfailed(req):
            failure = str(req.failure or "")
            if "ERR_ABORTED" in failure:
                return
            network_errors.append({
                "route": page.url,
                "step": active_step["label"],
                "method": req.method,
                "url": req.url,
                "status": 0,
                "failure": failure,
                "response_body": "",
            })

        def on_response(resp):
            if resp.status >= 400:
                body = ""
                try:
                    body = scrub_secrets(resp.text())
                except Exception:
                    body = "<binary or unreadable response body>"
                req_headers = resp.request.headers
                network_errors.append({
                    "route": page.url,
                    "step": active_step["label"],
                    "method": resp.request.method,
                    "url": resp.url,
                    "status": resp.status,
                    "has_auth_header": "authorization" in {k.lower() for k in req_headers.keys()},
                    "response_body": body,
                })

        page.on("console", on_console)
        page.on("pageerror", on_pageerror)
        page.on("requestfailed", on_requestfailed)
        page.on("response", on_response)

        for route in routes:
            target = f"{BASE_URL}{route}"
            active_step["label"] = f"goto:{route}"
            print(f"[DevTools Check] Loading {target} ...")
            try:
                page.goto(target, wait_until="networkidle", timeout=90000)
                page.wait_for_timeout(3000)
            except Exception as exc:
                page_errors.append({"route": target, "step": active_step["label"], "error": f"Navigation error: {exc}"})
                continue

            if route == "/dashboard" and ("/auth" in page.url or "/login" in page.url):
                auth_warnings.append(
                    f"Session expired: /dashboard redirected to {page.url}. Run `python devtools_to_kilo.py --login`."
                )
                continue

            if click_tabs and route == "/dashboard":
                active_step["label"] = "dashboard_tab_crawl"
                clicked_tabs = click_safe_dashboard_tabs(page)

            try:
                imgs = page.evaluate(
                    "() => Array.from(document.images)"
                    ".filter(img => {"
                    "  const style = window.getComputedStyle(img);"
                    "  const visible = style.display !== 'none' && style.visibility !== 'hidden' && img.offsetParent !== null;"
                    "  return visible && img.complete && img.naturalWidth === 0 && img.getAttribute('src');"
                    "})"
                    ".map(img => ({ src: img.src, id: img.id || '', alt: img.alt || '' }))"
                )
                for img in imgs:
                    key = (page.url, img["src"])
                    if key not in seen_broken_assets:
                        seen_broken_assets.add(key)
                        broken_assets.append({"route": page.url, **img})
            except Exception:
                pass

        browser.close()

    return {
        "checked_at_utc": datetime.now(timezone.utc).isoformat(),
        "base_url": BASE_URL,
        "routes": routes,
        "clicked_tabs": clicked_tabs,
        "auth_warnings": auth_warnings,
        "summary": {
            "network_error_count": len(network_errors),
            "console_error_count": len(console_errors),
            "page_error_count": len(page_errors),
            "broken_asset_count": len(broken_assets),
        },
        "network_errors": network_errors,
        "console_errors": console_errors,
        "page_errors": page_errors,
        "broken_assets": broken_assets,
    }


def run_kilo(agent: str, prompt: str, model: str | None = None) -> int:
    """Runs Kilo CLI non-interactively with a single-line prompt safe for Windows kilo.cmd."""
    kilo_bin = shutil.which("kilo") or shutil.which("kilo.cmd")
    if not kilo_bin:
        print("ERROR: Kilo CLI not found in PATH. Run: npm install -g @kilocode/cli", file=sys.stderr)
        return 1

    # Collapse newlines and backticks so Windows kilo.cmd never truncates or misparses arguments.
    safe_prompt = " ".join(prompt.replace("`", "'").split())

    cmd = [kilo_bin, "run", "--auto", "--agent", agent]
    if model:
        cmd.extend(["--model", model])
    cmd.append(safe_prompt)

    result = subprocess.run(cmd, check=False)
    return result.returncode


def verify_repo() -> tuple[bool, str]:
    """Safety gate: Python compileall + ALL Jinja2 templates + anti-trimming deletion guard."""
    errors = []

    py_check = subprocess.run(
        [sys.executable, "-m", "compileall", "-q", "main.py", "routers"],
        capture_output=True, text=True, check=False,
    )
    if py_check.returncode != 0:
        errors.append(f"PYTHON COMPILE ERROR: {py_check.stdout} {py_check.stderr}")

    jinja_script = (
        "import glob, sys\n"
        "from jinja2 import Environment, FileSystemLoader\n"
        "env = Environment(loader=FileSystemLoader('templates'))\n"
        "bad = []\n"
        "for path in sorted(glob.glob('templates/**/*.html', recursive=True)):\n"
        "    try:\n"
        "        env.parse(open(path, encoding='utf-8').read())\n"
        "    except Exception as e:\n"
        "        bad.append(f'{path}: {e}')\n"
        "if bad:\n"
        "    print(' | '.join(bad))\n"
        "    sys.exit(1)\n"
        "print('All Jinja2 templates OK')\n"
    )
    jinja_check = subprocess.run([sys.executable, "-c", jinja_script], capture_output=True, text=True, check=False)
    if jinja_check.returncode != 0:
        errors.append(f"JINJA2 TEMPLATE ERROR: {jinja_check.stdout} {jinja_check.stderr}")

    numstat = subprocess.run(["git", "diff", "--numstat"], capture_output=True, text=True, check=False)
    for line in numstat.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) == 3 and parts[0].isdigit() and parts[1].isdigit():
            added, deleted, filename = int(parts[0]), int(parts[1]), parts[2]
            if deleted > 150 and deleted > (added + 100):
                errors.append(
                    f"ANTI-TRIM GUARD TRIGGERED on {filename}: +{added} / -{deleted} lines. "
                    "Restore trimmed code and apply a minimal surgical diff."
                )

    subprocess.run(["git", "diff", "--stat"], check=False)
    if errors:
        return False, " ; ".join(errors)
    return True, "OK"


def run_superior_fix_pipeline(model: str | None = None, max_retries: int = 3) -> bool:
    """Phase 1 (Investigator Plan) -> Phase 2 (Mechanic Debug) -> Phase 3 (Verify + Self-Correct Loop)."""
    print("\n[Phase 1/3] Investigator Agent diagnosing root causes...")
    plan_prompt = (
        "Read AGENTS.md and devtools_errors.json in the project root. "
        "Do NOT read .env or playwright_auth.json and do NOT edit production files yet. "
        "Trace EVERY error in devtools_errors.json across both frontend (templates/, static/) "
        "and backend (main.py, routers/), list exact file paths, line numbers, root causes, "
        "and a minimal surgical fix plan without trimming any existing code."
    )
    rc1 = run_kilo("plan", plan_prompt, model=model)
    if rc1 != 0:
        print(f"[Phase 1/3] Kilo Plan exited with code {rc1}. Aborting before edits.")
        return False

    print("\n[Phase 2/3] Mechanic Agent applying surgical cross-stack fixes...")
    fix_prompt = (
        "Read AGENTS.md and devtools_errors.json in the project root. "
        "Fix ALL captured Network (>=400), Console, Page, and Broken Asset errors with minimal surgical edits. "
        "Do NOT read .env or playwright_auth.json and do NOT trim or delete unrelated logic in main.py, routers/, or templates/. "
        "Run python -m compileall -q main.py routers when finished and summarize every file and line fixed."
    )
    rc2 = run_kilo("debug", fix_prompt, model=model)
    if rc2 != 0:
        print(f"[Phase 2/3] Kilo Debug exited with code {rc2}.")
        return False

    for attempt in range(1, max_retries + 1):
        print(f"\n[Phase 3/3] Verification Gate (check {attempt}/{max_retries})...")
        ok, err_log = verify_repo()
        if ok:
            print("[Verify] PASSED: Python compile, all Jinja2 templates, and anti-trim guard are clean.")
            return True

        print(f"[Verify] FAILED: {err_log}\nSending traceback back to Kilo for self-correction...")
        if attempt == max_retries:
            return False

        repair_prompt = (
            f"Your previous edit failed automated verification with these exact errors: {err_log}. "
            "Read AGENTS.md and devtools_errors.json, fix these verification errors cleanly right now "
            "without trimming unrelated code, and re-run python -m compileall -q main.py routers."
        )
        rc_retry = run_kilo("debug", repair_prompt, model=model)
        if rc_retry != 0:
            return False

    return False


def execute_once(args) -> None:
    routes = [r.strip() for r in args.routes.split(",") if r.strip()]
    report = collect_devtools_errors(routes, headless=not args.show_browser, click_tabs=not args.no_tabs)
    REPORT_FILE.write_text(json.dumps(report, indent=2), encoding="utf-8")

    if report["auth_warnings"]:
        for w in report["auth_warnings"]:
            print(f"[AUTH WARNING] {w}")
        return

    s = report["summary"]
    total = s["network_error_count"] + s["console_error_count"] + s["page_error_count"] + s["broken_asset_count"]
    print(
        f"\n[DevTools Summary] Tabs clicked: {len(report['clicked_tabs'])} | "
        f"Network: {s['network_error_count']}, Console: {s['console_error_count']}, "
        f"Page: {s['page_error_count']}, Broken assets: {s['broken_asset_count']}"
    )

    if total == 0:
        print("All routes and dashboard tabs are clean (0 errors). Nothing sent to Kilo.")
        return

    print(f"Saved forensic DevTools report to {REPORT_FILE}")
    verified = run_superior_fix_pipeline(model=args.model, max_retries=3)
    if not verified:
        print("[ABORT] Agent run or self-correction failed. Refusing to commit/push.")
        sys.exit(1)

    if args.push:
        diff_check = subprocess.run(["git", "status", "--porcelain"], capture_output=True, text=True)
        if diff_check.stdout.strip():
            subprocess.run(["git", "add", "main.py", "routers/", "templates/", "static/"], check=False)
            subprocess.run(["git", "commit", "-m", "Auto-fix verified DevTools errors via superior Kilo agent"], check=False)
            subprocess.run(["git", "push", "origin", "main"], check=False)
            print("[Git] Pushed verified fix to origin/main.")
        else:
            print("[Git] No file edits were made.")
    else:
        print("\nVerified fix ready. Inspect `git diff`, then push (or run with `--push` next time).")


def main():
    parser = argparse.ArgumentParser(description="Superior DevTools -> Kilo Code autonomous self-healing agent.")
    parser.add_argument("--login", action="store_true", help="Open browser once to save authenticated session.")
    parser.add_argument("--show-browser", action="store_true", help="Show Chrome window while crawling tabs.")
    parser.add_argument("--no-tabs", action="store_true", help="Skip auto-clicking dashboard tabs.")
    parser.add_argument("--routes", type=str, default=",".join(DEFAULT_ROUTES), help="Comma-separated routes to audit.")
    parser.add_argument("--model", type=str, default=None, help="Optional Kilo model override.")
    parser.add_argument("--push", action="store_true", help="Auto-commit and push only if all safety gates pass.")
    parser.add_argument("--watch", type=int, default=0, help="Continuous monitor interval in seconds (e.g. 900).")
    args = parser.parse_args()

    if args.login:
        save_login_session()
        return

    if args.watch > 0:
        print(f"[Watch Mode] Auditing every {args.watch}s. Press Ctrl+C to stop.")
        while True:
            execute_once(args)
            time.sleep(args.watch)
    else:
        execute_once(args)


if __name__ == "__main__":
    main()


# Zephyr Engineering Rules (Mandatory for All Agents)

## Architecture
- Backend: FastAPI monolith (`main.py`) + modular routers in `routers/`.
- Frontend: Jinja2 templates in `templates/` (`dashboard.html`, `auth.html`, etc.) + `static/`.
- Storage & Auth: Cloudflare R2 + Supabase Auth (Bearer JWT via `window.supabaseClient` + URL-decoded cookie fallback).
- Creator Payout Model: 100% direct payouts to creators via linked Wise or PayPal accounts (no 88%/12% revenue split).

## Non-Negotiable Rules
1. NEVER read, print, or modify `.env` or `playwright_auth.json`.
2. NEVER trim, delete, summarize, or omit existing logic in `main.py`, `routers/`, or `templates/` when applying fixes. Make minimal, surgical diffs only.
3. For any 403/500/UI error, trace BOTH the frontend caller (`templates/`, `static/`) AND the backend FastAPI handler (`main.py`, `routers/`) before editing.
4. Always preserve `window.supabaseClient` initialization and `Authorization: Bearer` headers on authenticated dashboard fetches.
5. Before finishing ANY edit, run:
   - `python -m compileall -q main.py routers`
   - Jinja2 parse check on all modified templates in `templates/`
   - `git diff --stat` to confirm no unintended mass deletions.

## Windows & Speed Rules
- Shell is Windows PowerShell 5.1: NEVER use '&&' to chain commands; use ';' or run one command per call.
- When reading templates/dashboard.html or main.py, read at least 300 lines per call (limit=300+) after using Grep to find exact line numbers.

# Zephyr Workspace Rules

## Architecture & Stack
- Backend: Single-file FastAPI application (`main.py`) with PostgreSQL (`psycopg2` via `DATABASE_URL`) and Cloudflare R2 storage.
- Knowledge / Copilot module: `zephyr_knowledge.py`.
- Frontend: Server-rendered Jinja2/HTML templates in `templates/` styled with Tailwind CSS and the locked Aurora Indigo light theme (`/static/style.css` + `templates/_aurora_bg.html`).
- Payments (Dual-Rail Only): **Cashfree (INR · UPI/Bank)** and **PayPal (Global · USD & 21 currencies)** ONLY. **Wise is permanently removed** — never re-add Wise UI, routes, or payout routing.
- Emails: **Brevo** transactional emails (invoice/receipt bills, unlock notices, alerts).
- Deployment: Render (`zephyr-drive.onrender.com`) auto-deploying from GitHub `main`.

## Strict Non-Negotiable Constraints
1. **Zero Logic Trimming:** Never omit, delete, summarize, simplify, or stub out existing routes, helper functions, or frontend JS handlers when editing `main.py` or templates. Keep all existing features intact and make **minimal, surgical fixes** only.
2. **Protected Payment Core:** Do NOT modify, refactor, or alter existing PayPal OAuth (`paypal_oauth_callback`), PayPal order creation/capture, or Cashfree Easy Split (`_cashfree_config`, `connect_cashfree_vendor`, `verify_cashfree_escrow_order`) logic unless explicitly instructed. Reuse those exact payout/checkout pipelines for storefront purchases.
3. **100% Zero-Code Multi-Tenancy:** Every feature must be self-serve from the creator's UI (`/dashboard`). Never hardcode user emails, handles, bot tokens, vendor IDs, or API keys in code.
4. **Safe Schema Migrations (Never Drop Columns):** Always use `CREATE TABLE IF NOT EXISTS` and idempotent `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` checks at startup. **NEVER drop existing database columns or tables** so production data on Render never breaks on deploy.
5. **Official Brand Logo & Favicons (Single Source of Truth):** Zephyr's official brand logo is the transparent standalone Z icon `/static/icon-192.png`, and the favicon is `/static/icon.ico` (with `/static/icon-192.png` PNG icon). NEVER draw inline SVG `Z` logos, wrap the transparent icon in an extra square background box, or substitute letter boxes for the Zephyr brand mark. (Custom creator `brand_logo_url` overrides are preserved where applicable, falling back to `/static/icon-192.png`.)
6. **Single Locked Signature Theme — Aurora Indigo (`/static/style.css` + `templates/_aurora_bg.html`):** Zephyr uses a single locked signature theme (`body.light-theme` permanently enabled; no Dark Mode toggle). Canonical tokens: `--zephyr-dark-base: #0E0B2B`, `--zephyr-dark-raised: #171340`, `--zephyr-dark-border: rgba(255, 255, 255, 0.08)`, `--zephyr-dark-muted: #A9A4CC`, `--zephyr-nav-link: #C9C6E8`, `--zephyr-accent-gradient: linear-gradient(135deg, #6366F1 0%, #8B5CF6 55%, #22D3EE 100%)`, `--zephyr-headline-gradient: linear-gradient(95deg, #4F46E5 0%, #7C3AED 55%, #0891B2 100%)`, `--zephyr-light-bg: #F6F5FF`, `--zephyr-light-card: rgba(251, 250, 255, 0.92)` (`#FBFAFF`), `--zephyr-light-ink: #0E0B2B`, `--zephyr-light-muted: #5B567A`. Every full-page template includes `templates/_aurora_bg.html` (except `index.html`, which inlines the same layer, and `embed_product.html`, which stays standalone transparent). Every navbar uses the flat Linear-style `.day-dark-nav`; focal auth/transfer/checkout panels use `.day-dark-panel`; dense tables/Vault/Storefront cards use `#FBFAFF` lavender glass; `secure_viewer.html` keeps document preview canvases pure `#FFFFFF`. NEVER write bare `body.light-theme .text-white { color: #0f172a !important; }` rules that darken solid/gradient button text — use `.keep-white` or scoped selectors.
7. **No Broken External Assets:** Verify all image/CDN URLs or use inline SVGs / existing brand assets from `templates/index.html`.
8. **Autonomous PR & Branch Safety (CI / Gemini CLI Agent):**
   - **NEVER push directly to `main`.** Always create a new branch named `auto-fix/issue-<number>` and open a Pull Request referencing `Fixes #<number>` so `.github/workflows/ci-verify.yml` validates the change before merge.
   - Do not modify `.env`, secrets, credentials, or `.github/workflows/` unless explicitly requested in the issue.
   - Always check `git diff` stays strictly minimal and scoped to the reported bug.
9. **Universal Fix Rule:** Every bug fix must work for ALL customers and ALL accounts—never hardcode a specific `user_id`, email, or storefront handle.
10. **Mandatory Verification Before Finishing / Opening a PR:**
   - Run `python -m py_compile main.py zephyr_knowledge.py` to confirm zero syntax errors.
   - Run a Jinja2 AST parse check on every modified template under `templates/` (or all `templates/*.html`).
   - Start the local server briefly or test new routes when applicable to verify HTTP 200/expected responses without crashing startup.
   - Summarize exact files modified, root cause, and verification results before finishing.
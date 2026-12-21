# Zephyr Workspace Rules

## Architecture & Stack
- Backend: Single-file FastAPI application (`main.py`) with PostgreSQL (`psycopg2` via `DATABASE_URL`) and Cloudflare R2 storage.
- Frontend: Server-rendered Jinja2/HTML templates in `templates/` styled with Tailwind CSS dark-glass obsidian UI (`obsidian-panel`, `border-white/10`, emerald/indigo accents).
- Deployment: Render (`zephyr-drive.onrender.com`) auto-deploying from GitHub.

## Strict Non-Negotiable Constraints
1. **Zero Logic Trimming:** Never omit, summarize, or stub out existing routes, helper functions, or frontend JS handlers when editing `main.py` or templates. Keep all existing features intact.
2. **Protected Payment Core:** Do NOT modify, refactor, or alter existing PayPal OAuth (`paypal_oauth_callback`), PayPal order creation/capture, or Cashfree Easy Split (`_cashfree_config`, `connect_cashfree_vendor`, `verify_cashfree_escrow_order`) logic unless explicitly instructed. Reuse those exact payout/checkout pipelines for storefront purchases.
3. **100% Zero-Code Multi-Tenancy:** Every feature must be self-serve from the creator's UI (`/dashboard`). Never hardcode user emails, handles, bot tokens, vendor IDs, or API keys in code.
4. **Safe Schema Migrations:** Always use `CREATE TABLE IF NOT EXISTS` and idempotent `ALTER TABLE` column checks at startup so existing `vault.db` data on Render never breaks on deploy.
5. **Official Brand Logo & Favicons (Single Source of Truth):** Zephyr's official brand logo is the transparent standalone Z icon `/static/icon-192.png`, and the favicon is `/static/icon.ico` (with `/static/icon-192.png` PNG icon). NEVER draw inline SVG `Z` logos, wrap the transparent icon in an extra square background box, or substitute letter boxes for the Zephyr brand mark. (Custom creator `brand_logo_url` overrides are preserved where applicable, falling back to `/static/icon-192.png`.)
6. **Single Locked Signature Theme — Aurora Indigo (`/static/style.css`):** Zephyr uses a single locked signature theme (`body.light-theme` permanently enabled). Palette tokens: `--zephyr-dark-base: #0E0B2B` (ink-violet header/transfer panel), `--zephyr-dark-raised: #171340` (dropzones/inputs/pills/cards), `--zephyr-dark-border: rgba(255, 255, 255, 0.08)` (hairline borders/dividers), `--zephyr-dark-muted: #A9A4CC` (subtitles/placeholders on dark), `--zephyr-accent-gradient: linear-gradient(135deg, #6366F1 0%, #8B5CF6 55%, #22D3EE 100%)`, `--zephyr-light-bg: #F6F5FF` (faint lavender page canvas), and `--zephyr-light-ink: #0E0B2B` (primary text on light surfaces). Dark Mode and theme-toggle buttons are permanently removed; never add a dark/light mode switcher. Every template MUST include `light-theme` on its `<body>` tag and link `/static/style.css`. NEVER write bare `body.light-theme .text-white { color: #0f172a !important; }` rules that turn solid-colored or gradient button text dark — use `.keep-white` or scoped heading selectors.
7. **No Broken External Assets:** Verify all image/CDN URLs or use inline SVGs / existing brand assets from `templates/index.html`.
8. **Mandatory Verification Before Finishing:**
   - Run `python -m py_compile main.py` to confirm zero syntax errors.
   - Start the local server briefly or test new routes to verify HTTP 200/expected responses without crashing startup.
   - Summarize exact files modified and line ranges before finishing.
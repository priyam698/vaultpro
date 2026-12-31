"""Shared transactional email HTML helpers used across main.py, routers/, and services/."""

import html
import re
from typing import Optional


def _safe_tel_href(raw_mobile: str) -> str:
    cleaned = re.sub(r"[^0-9+]", "", str(raw_mobile or "").strip())
    return cleaned


def render_buyer_store_owner_support_footer(
    store_name: str = "Zephyr Creator Store",
    registered_mobile: Optional[str] = "",
    store_email: Optional[str] = "",
) -> str:
    """
    Renders a crisp, XSS-safe support footer for EVERY buyer-facing product email.
    Displays: 'For direct help, contact the store owner:' + store name + clickable tel:
    (falls back cleanly to store email if registered_mobile is unset).
    """
    safe_store = html.escape(str(store_name or "Zephyr Creator Store").strip() or "Zephyr Creator Store")
    mob_raw = str(registered_mobile or "").strip()
    em_raw = str(store_email or "").strip().lower()

    contact_lines = []
    if mob_raw:
        safe_mob = html.escape(mob_raw)
        tel_href = _safe_tel_href(mob_raw)
        if tel_href:
            contact_lines.append(
                f'<div style="margin-top:4px;font-size:13px;font-weight:800;color:#0f172a;font-family:monospace;">'
                f'<a href="tel:{tel_href}" style="color:#4338ca;text-decoration:none;">{safe_mob}</a>'
                f'</div>'
            )
        else:
            contact_lines.append(
                f'<div style="margin-top:4px;font-size:13px;font-weight:800;color:#0f172a;font-family:monospace;">{safe_mob}</div>'
            )
    if em_raw and "@" in em_raw and (not mob_raw):
        safe_em = html.escape(em_raw)
        contact_lines.append(
            f'<div style="margin-top:4px;font-size:12.5px;font-weight:700;color:#4338ca;">'
            f'<a href="mailto:{safe_em}" style="color:#4338ca;text-decoration:underline;">{safe_em}</a>'
            f'</div>'
        )
    elif em_raw and "@" in em_raw and mob_raw:
        safe_em = html.escape(em_raw)
        contact_lines.append(
            f'<div style="margin-top:2px;font-size:11.5px;color:#475569;">'
            f'Email: <a href="mailto:{safe_em}" style="color:#4338ca;text-decoration:underline;">{safe_em}</a>'
            f'</div>'
        )

    if not contact_lines:
        contact_lines.append(
            '<div style="margin-top:4px;font-size:12px;color:#475569;">Reply directly to this email to reach the store owner.</div>'
        )

    return (
        '<div style="margin-top:20px;padding:14px 16px;background:#f8fafc;'
        'border:1px solid #e2e8f0;border-radius:12px;text-align:center;">'
        '<div style="font-size:11px;font-weight:800;letter-spacing:0.04em;'
        'text-transform:uppercase;color:#334155;">'
        'For direct help, contact the store owner:'
        '</div>'
        f'<div style="margin-top:3px;font-size:13px;font-weight:900;color:#0f172a;">{safe_store}</div>'
        + "".join(contact_lines)
        + '</div>'
    )

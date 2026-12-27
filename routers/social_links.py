"""
Social Media Handles Router (Multi-Tenant Creator Storefront Social Links).

Stores per-creator social profile links in `creator_stores.social_links_json` (TEXT DEFAULT '{}'),
supporting 19 platforms with smart @handle -> canonical https:// URL normalization and strict
scheme validation (blocks javascript:, data:, vbscript:, etc.).
"""

from __future__ import annotations

import json
import re
import urllib.parse
from typing import Any, Callable, Dict, List, Optional

from fastapi import APIRouter, HTTPException, Request, Response

# 18 social platforms + Custom Website (19 total)
SOCIAL_PLATFORMS: List[Dict[str, str]] = [
    # Core Socials
    {
        "key": "instagram", "label": "Instagram", "group": "Core Socials", "color": "#E1306C",
        "placeholder": "@yourhandle or instagram.com/...",
        "prefix": "https://instagram.com/",
        "svg": '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="2" width="20" height="20" rx="5"/><circle cx="12" cy="12" r="4"/><circle cx="17.5" cy="6.5" r="1" fill="currentColor" stroke="none"/></svg>',
    },
    {
        "key": "youtube", "label": "YouTube", "group": "Core Socials", "color": "#FF0000",
        "placeholder": "@yourchannel or youtube.com/...",
        "prefix": "https://youtube.com/@",
        "svg": '<svg viewBox="0 0 24 24" width="16" height="16" fill="currentColor"><path d="M23.5 6.2a3 3 0 0 0-2.1-2.1C19.5 3.6 12 3.6 12 3.6s-7.5 0-9.4.5A3 3 0 0 0 .5 6.2 31.4 31.4 0 0 0 0 12a31.4 31.4 0 0 0 .5 5.8 3 3 0 0 0 2.1 2.1c1.9.5 9.4.5 9.4.5s7.5 0 9.4-.5a3 3 0 0 0 2.1-2.1A31.4 31.4 0 0 0 24 12a31.4 31.4 0 0 0-.5-5.8ZM9.6 15.6V8.4l6.2 3.6-6.2 3.6Z"/></svg>',
    },
    {
        "key": "x", "label": "X / Twitter", "group": "Core Socials", "color": "#0F172A",
        "placeholder": "@yourhandle or x.com/...",
        "prefix": "https://x.com/",
        "svg": '<svg viewBox="0 0 24 24" width="15" height="15" fill="currentColor"><path d="M18.244 2.25h3.308l-7.227 8.26 8.502 11.24H16.17l-5.214-6.817L4.99 21.75H1.68l7.73-8.835L1.254 2.25H8.08l4.713 6.231zm-1.161 17.52h1.833L7.084 4.126H5.117z"/></svg>',
    },
    {
        "key": "tiktok", "label": "TikTok", "group": "Core Socials", "color": "#0F172A",
        "placeholder": "@yourhandle or tiktok.com/...",
        "prefix": "https://tiktok.com/@",
        "svg": '<svg viewBox="0 0 24 24" width="16" height="16" fill="currentColor"><path d="M19.59 6.69a4.83 4.83 0 0 1-3.77-4.25V2h-3.45v13.67a2.89 2.89 0 0 1-5.2 1.74 2.89 2.89 0 0 1 2.31-4.64c.29 0 .58.04.86.12V9.4a6.33 6.33 0 0 0-.86-.06A6.34 6.34 0 0 0 3 15.68 6.34 6.34 0 0 0 9.34 22a6.34 6.34 0 0 0 6.34-6.34V8.81a8.26 8.26 0 0 0 4.81 1.54V6.9a4.82 4.82 0 0 1-.9-.21Z"/></svg>',
    },
    {
        "key": "facebook", "label": "Facebook", "group": "Core Socials", "color": "#1877F2",
        "placeholder": "yourpage or facebook.com/...",
        "prefix": "https://facebook.com/",
        "svg": '<svg viewBox="0 0 24 24" width="16" height="16" fill="currentColor"><path d="M22 12a10 10 0 1 0-11.56 9.88v-6.99H7.9V12h2.54V9.8c0-2.5 1.49-3.89 3.78-3.89 1.09 0 2.24.2 2.24.2v2.46h-1.26c-1.24 0-1.63.77-1.63 1.56V12h2.77l-.44 2.89h-2.33v6.99A10 10 0 0 0 22 12Z"/></svg>',
    },
    {
        "key": "linkedin", "label": "LinkedIn", "group": "Core Socials", "color": "#0A66C2",
        "placeholder": "yourname or linkedin.com/in/...",
        "prefix": "https://linkedin.com/in/",
        "svg": '<svg viewBox="0 0 24 24" width="15" height="15" fill="currentColor"><path d="M20.45 20.45h-3.55v-5.57c0-1.33-.03-3.04-1.85-3.04-1.85 0-2.14 1.45-2.14 2.94v5.67H9.35V9h3.41v1.56h.05c.48-.9 1.64-1.85 3.37-1.85 3.6 0 4.27 2.37 4.27 5.46v6.28ZM5.34 7.43a2.06 2.06 0 1 1 0-4.12 2.06 2.06 0 0 1 0 4.12ZM7.12 20.45H3.56V9h3.56v11.45ZM22.22 0H1.77C.79 0 0 .77 0 1.72v20.56C0 23.23.79 24 1.77 24h20.45c.98 0 1.78-.77 1.78-1.72V1.72C24 .77 23.2 0 22.22 0Z"/></svg>',
    },
    {
        "key": "threads", "label": "Threads", "group": "Core Socials", "color": "#0F172A",
        "placeholder": "@yourhandle or threads.net/...",
        "prefix": "https://threads.net/@",
        "svg": '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M15.5 11.5c0 2.5-1.5 4.5-3.5 4.5s-3.5-1.8-3.5-4c0-2.2 1.6-4 3.8-4 2.1 0 3.7 1.5 3.7 3.7v.8c0 1.1.7 1.8 1.6 1.8"/></svg>',
    },
    {
        "key": "pinterest", "label": "Pinterest", "group": "Core Socials", "color": "#E60023",
        "placeholder": "yourhandle or pinterest.com/...",
        "prefix": "https://pinterest.com/",
        "svg": '<svg viewBox="0 0 24 24" width="16" height="16" fill="currentColor"><path d="M12 2a10 10 0 0 0-3.65 19.31c-.05-.79-.1-2 .02-2.86l.74-3.15s-.19-.38-.19-.94c0-.88.51-1.53 1.15-1.53.54 0 .8.41.8.89 0 .54-.35 1.36-.53 2.11-.15.63.31 1.14.94 1.14 1.13 0 2-1.19 2-2.91 0-1.52-1.09-2.59-2.65-2.59-1.81 0-2.87 1.35-2.87 2.75 0 .54.21 1.13.47 1.45a.19.19 0 0 1 .04.18l-.18.72c-.03.11-.09.14-.21.08-.8-.37-1.3-1.54-1.3-2.48 0-2.02 1.47-3.88 4.24-3.88 2.22 0 3.95 1.59 3.95 3.7 0 2.21-1.39 3.99-3.33 3.99-.65 0-1.26-.34-1.47-.74l-.4 1.53c-.14.56-.53 1.26-.79 1.69A10 10 0 1 0 12 2Z"/></svg>',
    },
    {
        "key": "snapchat", "label": "Snapchat", "group": "Core Socials", "color": "#CA8A04",
        "placeholder": "yourhandle or snapchat.com/add/...",
        "prefix": "https://snapchat.com/add/",
        "svg": '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3c-2.8 0-4.8 2-4.8 4.8v2.4l-1.8.8c-.4.2-.4.8 0 1l1.8.7c-.5 1.8-1.8 3-3.2 3.5.7.6 1.8 1 2.9 1 .3.8 1.2 1.2 2.2 1.1.8-.1 1.9.7 2.9.7s2.1-.8 2.9-.7c1 .1 1.9-.3 2.2-1.1 1.1 0 2.2-.4 2.9-1-1.4-.5-2.7-1.7-3.2-3.5l1.8-.7c.4-.2.4-.8 0-1l-1.8-.8V7.8C16.8 5 14.8 3 12 3Z"/></svg>',
    },
    # Community & Messaging
    {
        "key": "telegram", "label": "Telegram", "group": "Community & Messaging", "color": "#26A5E4",
        "placeholder": "@yourchannel or t.me/...",
        "prefix": "https://t.me/",
        "svg": '<svg viewBox="0 0 24 24" width="16" height="16" fill="currentColor"><path d="M21.9 4.6c.3-1.2-.8-2.2-1.9-1.7L2.5 9.8c-1.1.4-1.1 2 .1 2.3l4.6 1.4 1.8 5.4c.3 1 1.5 1.2 2.2.5l2.6-2.5 4.7 3.4c.9.6 2.1.1 2.3-.9L21.9 4.6ZM8.7 13.1l9.5-5.9-7.4 7.1-.3 3.2-1.8-4.4Z"/></svg>',
    },
    {
        "key": "whatsapp", "label": "WhatsApp", "group": "Community & Messaging", "color": "#16A34A",
        "placeholder": "+919876543210 or wa.me/...",
        "prefix": "https://wa.me/",
        "svg": '<svg viewBox="0 0 24 24" width="16" height="16" fill="currentColor"><path d="M12 2a10 10 0 0 0-8.6 15.1L2 22l5-1.3A10 10 0 1 0 12 2Zm5.6 14.1c-.2.6-1.3 1.2-1.8 1.2-.5.1-1 .1-1.6-.1a14 14 0 0 1-1.5-.5c-2.6-1.1-4.3-3.7-4.4-3.9-.1-.2-1-1.4-1-2.6s.7-1.9.9-2.1c.2-.3.5-.3.7-.3h.5c.2 0 .4 0 .6.4l.8 1.9c.1.2.1.4 0 .6l-.3.5-.3.4c-.1.1-.3.3-.1.6.1.3.7 1.2 1.5 1.9 1 .9 1.9 1.2 2.2 1.3.3.1.5.1.6-.1l.8-.9c.2-.2.4-.2.6-.1l1.8.8c.2.1.4.2.4.4.1.2.1.8-.1 1.3Z"/></svg>',
    },
    {
        "key": "discord", "label": "Discord", "group": "Community & Messaging", "color": "#5865F2",
        "placeholder": "invitecode or discord.gg/...",
        "prefix": "https://discord.gg/",
        "svg": '<svg viewBox="0 0 24 24" width="16" height="16" fill="currentColor"><path d="M20.32 4.37A19.8 19.8 0 0 0 15.43 3c-.21.37-.45.88-.62 1.27a18.3 18.3 0 0 0-5.62 0C9.02 3.88 8.78 3.37 8.57 3a19.7 19.7 0 0 0-4.9 1.37C.53 9.04-.32 13.58.1 18.06a19.9 19.9 0 0 0 6 3.03c.48-.66.91-1.36 1.28-2.09-.7-.27-1.38-.6-2.02-.99.17-.12.33-.25.49-.39a14.2 14.2 0 0 0 12.3 0c.16.14.32.27.49.39-.64.39-1.32.72-2.03.99.37.73.8 1.43 1.28 2.09a19.8 19.8 0 0 0 6.01-3.03c.5-5.18-.84-9.68-3.58-13.69ZM8.02 15.33c-1.18 0-2.16-1.08-2.16-2.42 0-1.33.96-2.42 2.16-2.42 1.21 0 2.18 1.1 2.16 2.42 0 1.34-.96 2.42-2.16 2.42Zm7.96 0c-1.18 0-2.15-1.08-2.15-2.42 0-1.33.95-2.42 2.15-2.42 1.21 0 2.18 1.1 2.16 2.42 0 1.34-.95 2.42-2.16 2.42Z"/></svg>',
    },
    {
        "key": "reddit", "label": "Reddit", "group": "Community & Messaging", "color": "#FF4500",
        "placeholder": "yourname or reddit.com/u/...",
        "prefix": "https://reddit.com/u/",
        "svg": '<svg viewBox="0 0 24 24" width="16" height="16" fill="currentColor"><path d="M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20Zm5.8 11.4a1.5 1.5 0 0 1-.6 1.2c0 2.1-2.3 3.8-5.2 3.8s-5.2-1.7-5.2-3.8a1.5 1.5 0 0 1 .2-2.7 1.5 1.5 0 0 1 1.6.4 7 7 0 0 1 3-.8l.6-2.8 2 .4a1.1 1.1 0 1 1-.1.6l-1.5-.3-.5 2.2a7 7 0 0 1 3 .8 1.5 1.5 0 0 1 2.7 1.1ZM9.8 12.6a1 1 0 1 0 0 2 1 1 0 0 0 0-2Zm4.4 0a1 1 0 1 0 0 2 1 1 0 0 0 0-2Zm-4.2 3.4c.6.6 1.5.8 2 .8s1.4-.2 2-.8"/></svg>',
    },
    {
        "key": "twitch", "label": "Twitch", "group": "Community & Messaging", "color": "#9146FF",
        "placeholder": "yourchannel or twitch.tv/...",
        "prefix": "https://twitch.tv/",
        "svg": '<svg viewBox="0 0 24 24" width="16" height="16" fill="currentColor"><path d="M4.3 2 2 5.4V19h4.6v3l3-3h3.4L20 12V2H4.3Zm13.7 9.1-2.8 2.9H11l-2.4 2.4V14H5.6V4h12.4v7.1ZM14.5 6.8h1.8v4.8h-1.8V6.8Zm-4.4 0h1.8v4.8h-1.8V6.8Z"/></svg>',
    },
    # Creator & Portfolio
    {
        "key": "github", "label": "GitHub", "group": "Creator & Portfolio", "color": "#0F172A",
        "placeholder": "yourhandle or github.com/...",
        "prefix": "https://github.com/",
        "svg": '<svg viewBox="0 0 24 24" width="16" height="16" fill="currentColor"><path d="M12 .5a12 12 0 0 0-3.8 23.4c.6.1.8-.3.8-.6v-2.2c-3.3.7-4-1.4-4-1.4-.5-1.4-1.3-1.8-1.3-1.8-1.1-.7.1-.7.1-.7 1.2.1 1.8 1.2 1.8 1.2 1.1 1.8 2.8 1.3 3.5 1 .1-.8.4-1.3.8-1.6-2.7-.3-5.5-1.3-5.5-5.9 0-1.3.5-2.4 1.2-3.2-.1-.3-.5-1.5.1-3.2 0 0 1-.3 3.3 1.2a11.5 11.5 0 0 1 6 0c2.3-1.5 3.3-1.2 3.3-1.2.6 1.7.2 2.9.1 3.2.8.8 1.2 1.9 1.2 3.2 0 4.6-2.8 5.6-5.5 5.9.4.4.8 1.1.8 2.2v3.3c0 .3.2.7.8.6A12 12 0 0 0 12 .5Z"/></svg>',
    },
    {
        "key": "spotify", "label": "Spotify", "group": "Creator & Portfolio", "color": "#1DB954",
        "placeholder": "open.spotify.com/artist/... or name",
        "prefix": "https://open.spotify.com/search/",
        "svg": '<svg viewBox="0 0 24 24" width="16" height="16" fill="currentColor"><path d="M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20Zm4.58 14.42a.75.75 0 0 1-1.03.25c-2.82-1.72-6.37-2.11-10.55-1.16a.75.75 0 1 1-.33-1.46c4.57-1.04 8.5-.6 11.66 1.34.35.22.47.68.25 1.03Zm1.22-2.72a.94.94 0 0 1-1.29.31c-3.23-1.99-8.15-2.56-11.97-1.4a.94.94 0 1 1-.54-1.8c4.36-1.32 9.79-.68 13.5 1.6.44.27.58.85.3 1.29Zm.11-2.83C14.04 8.57 7.64 8.36 3.94 9.48a1.12 1.12 0 1 1-.65-2.15c4.24-1.29 11.3-1.04 15.77 1.61a1.12 1.12 0 0 1-1.15 1.93Z"/></svg>',
    },
    {
        "key": "behance", "label": "Behance", "group": "Creator & Portfolio", "color": "#1769FF",
        "placeholder": "yourhandle or behance.net/...",
        "prefix": "https://behance.net/",
        "svg": '<svg viewBox="0 0 24 24" width="16" height="16" fill="currentColor"><path d="M9.6 11.3c1.1-.5 1.7-1.5 1.7-2.7 0-2.1-1.5-3.1-3.9-3.1H1.5v13h6.2c2.6 0 4.3-1.3 4.3-3.7 0-1.7-.9-3-2.4-3.5ZM4.3 7.8h2.6c1 0 1.6.4 1.6 1.3s-.6 1.3-1.6 1.3H4.3V7.8Zm3 8.4H4.3v-3.5h3c1.2 0 1.9.5 1.9 1.7 0 1.2-.7 1.8-1.9 1.8Zm11-9.3h-4.4V5.6h4.4v1.3ZM22.5 14c0-3-1.8-5.3-4.7-5.3-2.9 0-4.9 2.2-4.9 5.1 0 3.2 2 5 5 5 2 0 3.6-.9 4.3-2.6h-2.5c-.3.5-1 .8-1.7.8-1.3 0-2.2-.7-2.3-2.1h6.8V14Zm-6.8-1.3c.2-1.2 1-1.9 2.1-1.9 1.1 0 1.9.7 2 1.9h-4.1Z"/></svg>',
    },
    {
        "key": "dribbble", "label": "Dribbble", "group": "Creator & Portfolio", "color": "#EA4C89",
        "placeholder": "yourhandle or dribbble.com/...",
        "prefix": "https://dribbble.com/",
        "svg": '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9.5"/><path d="M8.5 3.2c3.2 3.8 5.4 8 6.8 16.5M3.3 9.7c4.8.2 9.4-.4 13.7-3.4M21.2 12.9c-4.7-1.1-9.4-.2-14.2 5.4"/></svg>',
    },
    {
        "key": "website", "label": "Website / Portfolio", "group": "Creator & Portfolio", "color": "#4F46E5",
        "placeholder": "https://yourwebsite.com",
        "prefix": "https://",
        "svg": '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9.5"/><line x1="2.5" y1="12" x2="21.5" y2="12"/><path d="M12 2.5a14 14 0 0 1 0 19M12 2.5a14 14 0 0 0 0 19"/></svg>',
    },
]

PLATFORM_BY_KEY: Dict[str, Dict[str, str]] = {p["key"]: p for p in SOCIAL_PLATFORMS}
_BAD_SCHEMES = ("javascript:", "data:", "vbscript:", "file:", "blob:", "ftp:")
_HANDLE_RE = re.compile(r"^[A-Za-z0-9._\-+/]+$")


_DB_INIT_LOCK = __import__('threading').Lock()
_DB_INIT_DONE = False

def init_social_links_db(get_db_fn: Callable) -> None:
    global _DB_INIT_DONE
    with _DB_INIT_LOCK:
        if _DB_INIT_DONE:
            return
        _DB_INIT_DONE = True
    """Idempotently adds social_links_json column on creator_stores."""
    conn = None
    try:
        conn = get_db_fn()
        cur = conn.cursor()
        try:
            cur.execute("ALTER TABLE creator_stores ADD COLUMN IF NOT EXISTS social_links_json TEXT DEFAULT '{}';")
            conn.commit()
        except Exception as ex:
            conn.rollback()
            print(f"[SOCIAL LINKS MIGRATION NOTICE]: {ex}", flush=True)
        cur.close()
        print("[SOCIAL LINKS DB]: Schema verified.", flush=True)
    except Exception as e:
        print(f"[SOCIAL LINKS DB INIT NOTICE]: {e}", flush=True)
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass


def normalize_social_url(platform_key: str, raw_value: Optional[str]) -> str:
    """
    Normalizes @handle, bare handle, WhatsApp phone number, or full https:// URL
    into a strictly validated http(s):// profile URL. Raises ValueError on unsafe input.
    """
    key = str(platform_key or "").strip().lower()
    meta = PLATFORM_BY_KEY.get(key)
    if not meta:
        raise ValueError(f"Unsupported social platform: {platform_key}")

    val = str(raw_value or "").strip()
    if not val:
        return ""
    if len(val) > 400:
        raise ValueError(f"{meta['label']} URL or handle is too long.")

    low = val.lower()
    for bad in _BAD_SCHEMES:
        if low.startswith(bad):
            raise ValueError(f"Invalid URL scheme for {meta['label']}.")
    if low.startswith("//"):
        raise ValueError(f"Include https:// for {meta['label']}.")

    # Explicit full URL
    if low.startswith("https://") or low.startswith("http://"):
        parsed = urllib.parse.urlparse(val)
        if parsed.scheme not in ("http", "https") or not parsed.netloc or "." not in parsed.netloc:
            raise ValueError(f"Invalid URL for {meta['label']}.")
        if any(c in val for c in ('"', "'", "<", ">", "\n", "\r", "\t")):
            raise ValueError(f"Invalid characters in {meta['label']} URL.")
        return val

    # WhatsApp phone number handling
    if key == "whatsapp":
        digits = re.sub(r"[^\d]", "", val)
        if len(digits) >= 7 and len(digits) <= 16:
            return f"https://wa.me/{digits}"
        if low.startswith("wa.me/"):
            return f"https://{val}"
        raise ValueError("Enter a valid WhatsApp phone number (with country code) or https://wa.me/... link.")

    # Custom website / domain without scheme
    if key == "website":
        cand = f"https://{val.lstrip('/')}"
        parsed = urllib.parse.urlparse(cand)
        if not parsed.netloc or "." not in parsed.netloc or any(c.isspace() for c in cand):
            raise ValueError("Enter a valid website domain or https:// URL.")
        return cand

    # Domain pasted without scheme (e.g. instagram.com/lunarstudios)
    if "." in val and "/" in val and not val.startswith("@"):
        cand = f"https://{val.lstrip('/')}"
        parsed = urllib.parse.urlparse(cand)
        if parsed.netloc and "." in parsed.netloc and not any(c.isspace() for c in cand):
            return cand

    # @handle or bare handle
    handle = val.lstrip("@").strip()
    if not handle or not _HANDLE_RE.match(handle):
        if key == "spotify":
            return meta["prefix"] + urllib.parse.quote(handle or val)
        raise ValueError(f"Enter a valid {meta['label']} @handle or full https:// URL.")
    return meta["prefix"] + handle


def parse_social_links_dict(raw_json: Any) -> Dict[str, str]:
    """Safely parses stored social_links_json into {platform_key: safe_url}."""
    if not raw_json:
        return {}
    parsed = raw_json
    if isinstance(raw_json, str):
        try:
            parsed = json.loads(raw_json)
        except Exception:
            return {}
    if not isinstance(parsed, dict):
        return {}
    out: Dict[str, str] = {}
    for k, v in parsed.items():
        key = str(k or "").strip().lower()
        if key not in PLATFORM_BY_KEY:
            continue
        try:
            url = normalize_social_url(key, v)
        except ValueError:
            url = ""
        if url:
            out[key] = url
    return out


def parse_active_social_links(raw_json: Any) -> List[Dict[str, str]]:
    """Returns ordered list of configured social link objects for public storefront rendering."""
    saved = parse_social_links_dict(raw_json)
    out: List[Dict[str, str]] = []
    for p in SOCIAL_PLATFORMS:
        url = saved.get(p["key"])
        if url:
            out.append({
                "key": p["key"],
                "label": p["label"],
                "color": p["color"],
                "url": url,
                "svg": p["svg"],
            })
    return out


def create_social_links_router(deps: Dict[str, Any]) -> APIRouter:
    router = APIRouter(tags=["social-links"])
    get_db = deps["get_db"]
    resolve_user = deps["resolve_user"]
    ident_keys_fn = deps["ident_keys"]
    invalidate_store_cache = deps["invalidate_store_cache"]

    @router.get("/api/store/social-links")
    def get_store_social_links(request: Request, response: Response, user_id: Optional[str] = None, refresh: int = 0):
        response.headers["Cache-Control"] = "private, no-store"
        user_dict = resolve_user(request, user_id)
        ident_keys = ident_keys_fn(user_dict, user_id or "")
        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute(
                "SELECT handle, social_links_json FROM creator_stores WHERE LOWER(user_id::text) = ANY(%s) ORDER BY updated_at DESC NULLS LAST LIMIT 1",
                (ident_keys,),
            )
            row = cur.fetchone()
            raw_json = row.get("social_links_json") if isinstance(row, dict) else (row[1] if row else "{}")
            handle = (row.get("handle") if isinstance(row, dict) else (row[0] if row else "")) or ""
        finally:
            conn.close()
        links = parse_social_links_dict(raw_json)
        return {
            "handle": str(handle),
            "social_links": links,
            "active_links": parse_active_social_links(links),
            "platforms": SOCIAL_PLATFORMS,
        }

    @router.put("/api/store/social-links")
    def save_store_social_links(request: Request, payload: dict):
        user_dict = resolve_user(request, payload.get("user_id"))
        uid = str(user_dict["user_id"])
        ident_keys = ident_keys_fn(user_dict, str(payload.get("user_id") or ""))
        raw_links = payload.get("social_links")
        if not isinstance(raw_links, dict):
            raise HTTPException(status_code=400, detail="social_links must be an object.")

        normalized: Dict[str, str] = {}
        errors: List[str] = []
        for k, v in raw_links.items():
            key = str(k or "").strip().lower()
            if key not in PLATFORM_BY_KEY:
                continue
            try:
                norm_url = normalize_social_url(key, v)
                if norm_url:
                    normalized[key] = norm_url
            except ValueError as ve:
                errors.append(str(ve))
        if errors:
            raise HTTPException(status_code=400, detail=" ".join(errors[:3]))

        conn = get_db()
        cur = conn.cursor()
        handle = ""
        try:
            cur.execute(
                """
                UPDATE creator_stores
                SET social_links_json = %s, updated_at = CURRENT_TIMESTAMP
                WHERE LOWER(user_id::text) = ANY(%s)
                RETURNING handle
                """,
                (json.dumps(normalized), ident_keys),
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Set up your Store Builder handle first before saving social links.")
            handle = str(row.get("handle") if isinstance(row, dict) else row[0] or "")
            conn.commit()
        except HTTPException:
            conn.rollback()
            raise
        except Exception as e:
            conn.rollback()
            raise HTTPException(status_code=500, detail=f"Could not save social links: {str(e)}")
        finally:
            conn.close()

        try:
            invalidate_store_cache(handle)
        except Exception:
            pass

        return {
            "success": True,
            "handle": handle,
            "social_links": normalized,
            "active_links": parse_active_social_links(normalized),
        }

    return router

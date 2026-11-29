#!/usr/bin/env python3
"""
Multi-Proxy Continuous Mail Snatcher & Harvester (Environment-Driven, Ephemeral OTP Handling).
"""

import asyncio
import json
import os
import re
import time
import urllib.parse
from datetime import datetime
from typing import List, Optional

try:
    import aiohttp
except ImportError:
    aiohttp = None

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass


def format_proxy(p_str: str) -> str:
    parts = p_str.strip().split(":")
    if len(parts) == 4:
        host, port, user, pwd = parts
        return f"http://{urllib.parse.quote(user, safe='')}:{urllib.parse.quote(pwd, safe='')}@{host}:{port}"
    if len(parts) == 2:
        return f"http://{parts[0]}:{parts[1]}"
    return p_str.strip()


def load_proxies_from_env() -> List[str]:
    raw = os.getenv("SNATCHER_PROXIES", "")
    if not raw.strip():
        return []
    out = []
    for line in re.split(r"[\n,]+", raw):
        s = line.strip()
        if s and not s.startswith("#"):
            out.append(format_proxy(s))
    return out


def get_target_email() -> str:
    return (os.getenv("TARGET_MAIL_ADDRESS") or "").strip()


def get_target_password() -> str:
    return (os.getenv("TARGET_MAIL_PASSWORD") or "").strip()


def get_mailtm_api() -> str:
    return (os.getenv("MAILTM_API_BASE") or "https://api.mail.tm").strip()


def get_bot_token() -> str:
    return (os.getenv("BOT_TOKEN") or "").strip()


def get_admin_id() -> Optional[int]:
    raw = (os.getenv("ALERT_ADMIN_ID") or "").strip()
    return int(raw) if raw.isdigit() else None


def extract_ephemeral_code(text: str) -> Optional[str]:
    if not text:
        return None
    m = re.search(r"\b(\d{5,6})\b", text)
    return m.group(1) if m else None


async def send_status_notification(message_text: str):
    token = get_bot_token()
    admin_id = get_admin_id()
    if not token or not admin_id or aiohttp is None:
        return
    try:
        url = f"https://api.telegram.org/bot{token}/sendMessage"
        async with aiohttp.ClientSession() as s:
            await s.post(url, json={"chat_id": admin_id, "text": message_text}, timeout=aiohttp.ClientTimeout(total=6))
    except Exception:
        pass


async def monitor_inbox(token: str, proxy_url: Optional[str] = None, max_polls: Optional[int] = None):
    target_email = get_target_email()
    api_base = get_mailtm_api()
    if not target_email or not token or aiohttp is None:
        return
    headers = {"Authorization": f"Bearer {token}", "User-Agent": "Mozilla/5.0"}
    seen_ids = set()
    polls = 0
    while max_polls is None or polls < max_polls:
        polls += 1
        try:
            timeout = aiohttp.ClientTimeout(total=8)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                async with session.get(f"{api_base}/messages", headers=headers, proxy=proxy_url) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        for msg in data.get("hydra:member", []):
                            mid = msg.get("id")
                            if not mid or mid in seen_ids:
                                continue
                            seen_ids.add(mid)
                            async with session.get(f"{api_base}/messages/{mid}", headers=headers, proxy=proxy_url) as f_resp:
                                if f_resp.status == 200:
                                    full = await f_resp.json()
                                    combined = f"{full.get('subject', '')} {full.get('intro', '')} {full.get('text', '')}"
                                    ephemeral_code = extract_ephemeral_code(combined)
                                    # Never write OTPs to disk, never log OTPs, never alert OTPs
                                    _ = ephemeral_code
                                    await send_status_notification("Inbox activity checked.")
        except Exception:
            pass
        await asyncio.sleep(2.0)


async def main():
    target_email = get_target_email()
    target_pwd = get_target_password()
    proxies = load_proxies_from_env()
    if not target_email or not target_pwd:
        raise RuntimeError("TARGET_MAIL_ADDRESS and TARGET_MAIL_PASSWORD must be provided via environment variables.")
    print(f"Snatcher initialized for {target_email} with {len(proxies)} proxies.")


if __name__ == "__main__":
    asyncio.run(main())

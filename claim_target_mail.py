#!/usr/bin/env python3
"""
Multi-Proxy Mail Target Snatcher & Reconnector (Environment-Driven, No Plaintext OTP Storage).
"""

import asyncio
import json
import os
import re
import time
import urllib.parse
from datetime import datetime
from typing import Optional

try:
    import aiohttp
except ImportError:
    aiohttp = None

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass


def _parse_proxy_list() -> list:
    raw = os.getenv("SNATCHER_PROXIES", "")
    if not raw.strip():
        return []
    entries = []
    for item in re.split(r"[\n,]+", raw):
        p = item.strip()
        if not p or p.startswith("#"):
            continue
        parts = p.split(":")
        if len(parts) == 4:
            host, port, user, pwd = parts
            entries.append(
                f"http://{urllib.parse.quote(user, safe='')}:{urllib.parse.quote(pwd, safe='')}@{host}:{port}"
            )
        elif len(parts) == 2:
            entries.append(f"http://{parts[0]}:{parts[1]}")
        else:
            entries.append(p)
    return entries


def get_target_email() -> str:
    return (os.getenv("TARGET_MAIL_ADDRESS") or "").strip()


def get_target_password() -> str:
    return (os.getenv("TARGET_MAIL_PASSWORD") or "").strip()


def get_mail_api_base() -> str:
    return (os.getenv("MAILTM_API_BASE") or "https://api.mail.tm").strip()


def get_admin_chat_id() -> Optional[int]:
    raw = (os.getenv("ALERT_ADMIN_ID") or "").strip()
    return int(raw) if raw.isdigit() else None


def get_bot_token() -> str:
    return (os.getenv("BOT_TOKEN") or "").strip()


def extract_ephemeral_otp(text: str) -> Optional[str]:
    if not text:
        return None
    m = re.search(r"\b(\d{5,6})\b", text)
    return m.group(1) if m else None


async def send_status_alert(text: str):
    token = get_bot_token()
    admin_id = get_admin_chat_id()
    if not token or not admin_id or aiohttp is None:
        return
    try:
        url = f"https://api.telegram.org/bot{token}/sendMessage"
        payload = {"chat_id": admin_id, "text": text}
        async with aiohttp.ClientSession() as session:
            await session.post(url, json=payload, timeout=aiohttp.ClientTimeout(total=6))
    except Exception:
        pass


async def monitor_inbox(token: str, proxy_url: Optional[str] = None, max_polls: Optional[int] = None):
    target_email = get_target_email()
    api_base = get_mail_api_base()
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
                                    otp = extract_ephemeral_otp(combined)
                                    # Keep OTP ephemeral in memory only; never log or alert or write to disk
                                    _ = otp
                                    await send_status_alert("New message processed in mailbox.")
        except Exception:
            pass
        await asyncio.sleep(2.5)


async def main():
    target_email = get_target_email()
    target_pwd = get_target_password()
    proxies = _parse_proxy_list()
    if not target_email or not target_pwd:
        raise RuntimeError("TARGET_MAIL_ADDRESS and TARGET_MAIL_PASSWORD must be set in environment.")
    print(f"Target configured: {target_email} | Proxies loaded: {len(proxies)}")


if __name__ == "__main__":
    asyncio.run(main())

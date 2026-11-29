# ==============================================================================
# Private Session Manager — Extended Features Module
# ==============================================================================
# Implements:
#   - Reset 2FA (Account selection + official Telegram 2FA recovery/reset)
#   - 2FA Reset Timer Manager (MongoDB-backed, multi-account/pack, cancel & refresh)
#   - Admin Force Join (MongoDB-backed, message + callback query protection)
#   - Owner-Only Channel & Group Audit (multi-session/account selection, pagination)
#   - Per-User Multi-Language Selection (en, hi, ru, bn, ur)
# ==============================================================================

import asyncio
import logging
import os
import re
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from pyrogram import filters, StopPropagation
from pyrogram.errors import FloodWait
from pyrogram.raw import functions as pyro_raw_fn
from pyrogram.types import CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup

from telethon.errors import FloodWaitError
from telethon.tl.functions.account import GetPasswordRequest, ResetPasswordRequest
from telethon.tl.functions.auth import RequestPasswordRecoveryRequest

import config
from config import (
    CONNECT_TIMEOUT,
    INVALID_EXCEPTIONS,
    app,
    is_admin,
    is_rate_limited,
    safe_edit,
    safe_pyrogram_disconnect,
    safe_telethon_disconnect,
)
from mongo_db import (
    async_cancel_timer,
    async_get_force_join_config,
    async_get_user_language,
    async_list_timers,
    async_load_meta,
    async_record_audit_log,
    async_record_ownership_audit,
    async_save_force_join_config,
    async_set_user_language,
    async_upsert_timer,
    mask_email,
    mask_phone,
)
from session_core import (
    admin_keyboard,
    detect_session_type,
    get_session_files,
    make_pyro_client,
    make_tele_client,
    safe_sqlite_session,
    start_keyboard,
    start_menu_text,
    twofa_keyboard,
)
from i18n import SUPPORTED_LANGUAGES, VALID_TIMER_STATES, t

logger = logging.getLogger("FeaturesExtended")

RESET_2FA_STATE: Dict[int, Dict[str, Any]] = {}
FORCE_JOIN_PROMPT_STATE: Dict[int, Dict[str, Any]] = {}
OWNERSHIP_AUDIT_CACHE: Dict[str, Dict[str, Any]] = {}
OWNERSHIP_SELECTED_SESSION: Dict[int, str] = {}
_TIMER_REFRESH_LOCKS: Dict[int, asyncio.Lock] = {}


def _get_user_refresh_lock(user_id: int) -> asyncio.Lock:
    lock = _TIMER_REFRESH_LOCKS.get(int(user_id))
    if lock is None:
        lock = asyncio.Lock()
        _TIMER_REFRESH_LOCKS[int(user_id)] = lock
    return lock


def _format_remaining(target_ts: Optional[float]) -> str:
    if not target_ts or float(target_ts) <= 0:
        return "Unknown"
    rem = int(float(target_ts) - time.time())
    if rem <= 0:
        return "Eligible now"
    days, r = divmod(rem, 86400)
    hours, r = divmod(r, 3600)
    minutes, _ = divmod(r, 60)
    parts = []
    if days:
        parts.append(f"{days}d")
    if hours:
        parts.append(f"{hours}h")
    if minutes or not parts:
        parts.append(f"{minutes}m")
    return " ".join(parts)


def _format_utc_ts(ts: Optional[Any]) -> str:
    if ts is None:
        return "Unknown"
    if isinstance(ts, str):
        return ts if ts.strip() else "Unknown"
    try:
        val = float(ts)
        if val <= 0:
            return "Unknown"
        dt = datetime.fromtimestamp(val, tz=timezone.utc)
        return dt.strftime("%Y-%m-%d %H:%M UTC")
    except Exception:
        return "Unknown"


def _extract_raw_phone(session_path: str) -> str:
    stem = os.path.splitext(os.path.basename(session_path))[0]
    digits = "".join(ch for ch in stem if ch.isdigit())
    return digits or stem


def list_pack_accounts_masked(zip_id: int) -> List[Dict[str, str]]:
    """Return metadata for all session accounts in a pack with masked phone numbers."""
    files = get_session_files(zip_id)
    out: List[Dict[str, str]] = []
    for idx, spath in enumerate(files):
        raw_p = _extract_raw_phone(spath)
        out.append({
            "index": str(idx),
            "path": spath,
            "filename": os.path.basename(spath),
            "phone_masked": mask_phone(raw_p),
        })
    return out


# ------------------------------------------------------------------------------
# 1. RESET 2FA WORKFLOW (Account Selection + Official Telegram Recovery)
# ------------------------------------------------------------------------------
async def inspect_account_2fa_state(session_path: str) -> Dict[str, Any]:
    session_type = detect_session_type(session_path)
    session_name = os.path.basename(session_path).replace(".session", "")
    workdir = os.path.dirname(session_path)
    raw_phone = _extract_raw_phone(session_path)

    info: Dict[str, Any] = {
        "phone_masked": mask_phone(raw_phone),
        "has_password": False,
        "has_recovery_email": False,
        "masked_email": "None",
        "pending_reset_date": None,
        "state": "unknown",
        "state_label": "Unknown",
    }

    if not session_path or not os.path.isfile(session_path):
        info["state"] = "unable_to_check"
        info["state_label"] = "Session Disconnected"
        return info

    if session_type == "pyrogram":
        try:
            async with make_pyro_client(session_name, workdir=workdir) as client:
                me = await client.get_me()
                ph = getattr(me, "phone_number", None) or raw_phone
                info["phone_masked"] = mask_phone(str(ph))
                pwd = await client.invoke(pyro_raw_fn.account.GetPassword())
                info["has_password"] = bool(getattr(pwd, "has_password", False))
                pattern = getattr(pwd, "login_email_pattern", None) or getattr(pwd, "email_pattern", None)
                info["has_recovery_email"] = bool(pattern)
                info["masked_email"] = (
                    mask_email(pattern)
                    if pattern
                    else ("Available (Masked)" if getattr(pwd, "has_recovery", False) else "None")
                )
                pending = getattr(pwd, "pending_reset_date", None)
                if pending:
                    info["pending_reset_date"] = float(pending)
                info["state"] = "active"
                info["state_label"] = "Active (2FA ON)" if info["has_password"] else "Active (2FA OFF)"
                return info
        except INVALID_EXCEPTIONS as exc:
            info["state"] = "failed"
            info["state_label"] = f"Session Revoked/Dead ({type(exc).__name__})"
            return info
        except FloodWait as fw:
            info["state"] = "unable_to_check"
            info["state_label"] = f"FloodWait ({fw.value}s)"
            return info
        except Exception as exc:
            info["state"] = "unable_to_check"
            info["state_label"] = f"Unable to Check ({type(exc).__name__})"
            return info

    if session_type == "telethon":
        client = None
        try:
            session_obj = safe_sqlite_session(session_path)
            client = make_tele_client(session_obj)
            await asyncio.wait_for(client.connect(), timeout=CONNECT_TIMEOUT)
            if not await client.is_user_authorized():
                info["state"] = "failed"
                info["state_label"] = "Session Revoked"
                return info
            me = await client.get_me()
            ph = getattr(me, "phone", None) or raw_phone
            info["phone_masked"] = mask_phone(str(ph))
            pwd = await client(GetPasswordRequest())
            info["has_password"] = bool(getattr(pwd, "has_password", False))
            pattern = getattr(pwd, "login_email_pattern", None) or getattr(pwd, "email_pattern", None)
            has_rec = bool(pattern) or bool(getattr(pwd, "has_recovery", False))
            info["has_recovery_email"] = has_rec
            info["masked_email"] = mask_email(pattern) if pattern else ("Available" if has_rec else "None")
            pending = getattr(pwd, "pending_reset_date", None)
            if pending:
                info["pending_reset_date"] = float(pending)
            info["state"] = "active"
            info["state_label"] = "Active (2FA ON)" if info["has_password"] else "Active (2FA OFF)"
            return info
        except INVALID_EXCEPTIONS as exc:
            info["state"] = "failed"
            info["state_label"] = f"Session Revoked/Dead ({type(exc).__name__})"
            return info
        except FloodWaitError as fw:
            info["state"] = "unable_to_check"
            info["state_label"] = f"FloodWait ({fw.seconds}s)"
            return info
        except Exception as exc:
            info["state"] = "unable_to_check"
            info["state_label"] = f"Unable to Check ({type(exc).__name__})"
            return info
        finally:
            await safe_telethon_disconnect(client)

    info["state"] = "unable_to_check"
    info["state_label"] = "Unable to Check"
    return info


async def initiate_official_2fa_reset(
    session_path: str,
    user_id: int,
    zip_id: int,
    account_index: int = 0,
) -> Dict[str, Any]:
    """
    Execute official Telegram 2FA recovery/reset initiation on a selected session.
    Never fabricates codes, eligibility timestamps, or exception numbers.
    """
    session_type = detect_session_type(session_path)
    session_name = os.path.basename(session_path).replace(".session", "")
    workdir = os.path.dirname(session_path)
    raw_phone = _extract_raw_phone(session_path)
    phone_masked = mask_phone(raw_phone)
    now_ts = time.time()

    outcome: Dict[str, Any] = {
        "confirmed": False,
        "status": "failed",
        "phone_masked": phone_masked,
        "has_recovery_email": False,
        "masked_email": "None",
        "requested_at": now_ts,
        "eligible_at": None,
        "verified_eligibility": False,
        "message": "Unable to Check",
    }

    if not session_path or not os.path.isfile(session_path):
        outcome["status"] = "unable_to_check"
        outcome["message"] = "Session file not found or disconnected."
        return outcome

    if session_type == "pyrogram":
        try:
            async with make_pyro_client(session_name, workdir=workdir) as client:
                me = await client.get_me()
                ph = getattr(me, "phone_number", None) or raw_phone
                outcome["phone_masked"] = mask_phone(str(ph))
                pwd = await client.invoke(pyro_raw_fn.account.GetPassword())
                pattern = getattr(pwd, "login_email_pattern", None) or getattr(pwd, "email_pattern", None)
                outcome["has_recovery_email"] = bool(pattern) or bool(getattr(pwd, "has_recovery", False))
                outcome["masked_email"] = (
                    mask_email(pattern)
                    if pattern
                    else ("Available" if outcome["has_recovery_email"] else "None")
                )

                if outcome["has_recovery_email"]:
                    try:
                        rec = await client.invoke(pyro_raw_fn.auth.RequestPasswordRecovery())
                        rec_pattern = getattr(rec, "email_pattern", None) or pattern
                        outcome["masked_email"] = mask_email(rec_pattern) if rec_pattern else outcome["masked_email"]
                        outcome["confirmed"] = True
                        outcome["status"] = "pending"
                        outcome["message"] = f"Official recovery code requested via email `{outcome['masked_email']}`."
                    except Exception as rec_exc:
                        outcome["status"] = "failed"
                        outcome["message"] = f"Recovery request not confirmed ({type(rec_exc).__name__})."
                else:
                    try:
                        res = await client.invoke(pyro_raw_fn.account.ResetPassword(force=False))
                        until_date = getattr(res, "until_date", None)
                        outcome["confirmed"] = True
                        outcome["status"] = "pending"
                        if until_date:
                            outcome["eligible_at"] = float(until_date)
                            outcome["verified_eligibility"] = True
                            outcome["message"] = (
                                f"Telegram confirmed password reset request; eligible at `{_format_utc_ts(outcome['eligible_at'])}`."
                            )
                        else:
                            outcome["message"] = (
                                "Telegram confirmed password reset request; waiting period not disclosed by Telegram."
                            )
                    except Exception as rst_exc:
                        outcome["status"] = "failed"
                        outcome["message"] = f"Telegram did not confirm reset ({type(rst_exc).__name__})."
        except INVALID_EXCEPTIONS as exc:
            outcome["status"] = "failed"
            outcome["message"] = f"Session Revoked/Dead ({type(exc).__name__})"
        except FloodWait as fw:
            outcome["status"] = "unable_to_check"
            outcome["message"] = f"FloodWait ({fw.value}s)"
        except Exception as exc:
            outcome["status"] = "unable_to_check"
            outcome["message"] = f"Network Error ({type(exc).__name__})"

    elif session_type == "telethon":
        client = None
        try:
            session_obj = safe_sqlite_session(session_path)
            client = make_tele_client(session_obj)
            await asyncio.wait_for(client.connect(), timeout=CONNECT_TIMEOUT)
            if not await client.is_user_authorized():
                outcome["status"] = "failed"
                outcome["message"] = "Session Revoked"
                return outcome
            me = await client.get_me()
            ph = getattr(me, "phone", None) or raw_phone
            outcome["phone_masked"] = mask_phone(str(ph))
            pwd = await client(GetPasswordRequest())
            pattern = getattr(pwd, "login_email_pattern", None) or getattr(pwd, "email_pattern", None)
            outcome["has_recovery_email"] = bool(pattern) or bool(getattr(pwd, "has_recovery", False))
            outcome["masked_email"] = (
                mask_email(pattern)
                if pattern
                else ("Available" if outcome["has_recovery_email"] else "None")
            )

            if outcome["has_recovery_email"]:
                try:
                    rec = await client(RequestPasswordRecoveryRequest())
                    rec_pattern = getattr(rec, "email_pattern", None) or pattern
                    outcome["masked_email"] = mask_email(rec_pattern) if rec_pattern else outcome["masked_email"]
                    outcome["confirmed"] = True
                    outcome["status"] = "pending"
                    outcome["message"] = f"Official recovery code requested via email `{outcome['masked_email']}`."
                except Exception as rec_exc:
                    outcome["status"] = "failed"
                    outcome["message"] = f"Recovery request not confirmed ({type(rec_exc).__name__})."
            else:
                try:
                    res = await client(ResetPasswordRequest())
                    until_dt = getattr(res, "until_date", None)
                    elig_ts = (
                        until_dt.timestamp()
                        if hasattr(until_dt, "timestamp")
                        else (float(until_dt) if until_dt else None)
                    )
                    outcome["confirmed"] = True
                    outcome["status"] = "pending"
                    if elig_ts:
                        outcome["eligible_at"] = elig_ts
                        outcome["verified_eligibility"] = True
                        outcome["message"] = (
                            f"Telegram confirmed password reset request; eligible at `{_format_utc_ts(elig_ts)}`."
                        )
                    else:
                        outcome["message"] = (
                            "Telegram confirmed password reset request; waiting period not disclosed by Telegram."
                        )
                except Exception as rst_exc:
                    outcome["status"] = "failed"
                    outcome["message"] = f"Telegram did not confirm reset ({type(rst_exc).__name__})."
        except INVALID_EXCEPTIONS as exc:
            outcome["status"] = "failed"
            outcome["message"] = f"Session Revoked/Dead ({type(exc).__name__})"
        except FloodWaitError as fw:
            outcome["status"] = "unable_to_check"
            outcome["message"] = f"FloodWait ({fw.seconds}s)"
        except Exception as exc:
            outcome["status"] = "unable_to_check"
            outcome["message"] = f"Network Error ({type(exc).__name__})"
        finally:
            await safe_telethon_disconnect(client)
    else:
        outcome["status"] = "unable_to_check"
        outcome["message"] = "Unable to Check (unsupported session type)"

    if outcome["confirmed"]:
        timer_id = f"tfa_{int(user_id)}_{int(zip_id)}_{int(account_index)}_{outcome['phone_masked']}"
        await async_upsert_timer({
            "timer_id": timer_id,
            "user_id": int(user_id),
            "zip_id": int(zip_id),
            "account_index": int(account_index),
            "session_file": os.path.basename(session_path),
            "phone_masked": outcome["phone_masked"],
            "has_recovery_email": outcome["has_recovery_email"],
            "masked_email": outcome["masked_email"],
            "requested_at": outcome["requested_at"],
            "eligible_at": outcome["eligible_at"],
            "verified_eligibility": outcome["verified_eligibility"],
            "status": "pending",
            "last_check_status": "Confirmed by Telegram",
        })
        await async_record_audit_log(
            user_id,
            "reset_2fa_confirmed",
            {
                "zip_id": int(zip_id),
                "account_index": int(account_index),
                "phone_masked": outcome["phone_masked"],
                "has_recovery_email": outcome["has_recovery_email"],
                "eligible_at": outcome["eligible_at"],
            },
        )

    return outcome


async def show_reset_2fa_account_selector(call: CallbackQuery, zip_id: int):
    """Display all accounts in a pack with masked phone numbers so the user selects which account to reset."""
    accounts = list_pack_accounts_masked(zip_id)
    if not accounts:
        return await call.answer("❌ No sessions found.", show_alert=True)

    user_id = call.from_user.id
    rows: List[List[InlineKeyboardButton]] = []
    for acc in accounts[:25]:
        idx_s = acc["index"]
        label = f"📱 #{int(idx_s) + 1}: {acc['phone_masked']}"
        rows.append([InlineKeyboardButton(label, callback_data=f"r2fa|select|{zip_id}|{idx_s}")])
    rows.append([
        InlineKeyboardButton(t("btn_2fa_timers", user_id=user_id), callback_data="tfa_mgr|open"),
        InlineKeyboardButton(t("btn_back", user_id=user_id), callback_data=f"zip|twofa|{zip_id}"),
    ])
    text = (
        f"{t('reset_2fa_title', user_id=user_id)}\n"
        "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n"
        f"📦 Pack: `#{zip_id}` (`{len(accounts)}` account(s))\n"
        "Select the exact account to inspect and initiate official 2FA recovery:"
    )
    await safe_edit(call.message, text, reply_markup=InlineKeyboardMarkup(rows))


async def show_reset_2fa_preview(call: CallbackQuery, zip_id: int, account_index: int = 0):
    files = get_session_files(zip_id)
    if not files:
        return await call.answer("❌ No sessions found.", show_alert=True)
    if account_index < 0 or account_index >= len(files):
        return await call.answer("❌ Selected account not found.", show_alert=True)

    chosen_path = files[account_index]
    user_id = call.from_user.id
    sample_info = await inspect_account_2fa_state(chosen_path)
    RESET_2FA_STATE[user_id] = {
        "zip_id": int(zip_id),
        "account_index": int(account_index),
        "session_path": chosen_path,
        "info": sample_info,
    }

    rec_line = (
        f"📧 Recovery Email: `{sample_info['masked_email']}`"
        if sample_info["has_recovery_email"]
        else "📧 Recovery Email: `None (No recovery email detected)`"
    )
    elig_line = (
        f"⏳ Confirmed Eligibility: `{_format_utc_ts(sample_info['pending_reset_date'])}`"
        if sample_info.get("pending_reset_date")
        else "⏳ Waiting Period: `Only recorded when confirmed by Telegram`"
    )

    text = (
        f"{t('reset_2fa_title', user_id=user_id)}\n"
        "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n"
        f"📦 Pack: `#{zip_id}` · Account `#{account_index + 1}/{len(files)}`\n"
        f"📱 Account: `{sample_info['phone_masked']}`\n"
        f"🔐 Status: `{sample_info['state_label']}`\n"
        f"{rec_line}\n"
        f"{elig_line}\n\n"
        "This workflow uses Telegram's official recovery/reset path without bypassing security "
        "or fabricating waiting times. Tap **Continue** to proceed or **Cancel** to abort."
    )
    kb = InlineKeyboardMarkup([
        [
            InlineKeyboardButton("✅ Continue", callback_data=f"r2fa|continue|{zip_id}"),
            InlineKeyboardButton("❌ Cancel", callback_data=f"r2fa|cancel|{zip_id}"),
        ],
        [
            InlineKeyboardButton("📋 Choose Another Account", callback_data=f"r2fa|start|{zip_id}"),
        ],
    ])
    await safe_edit(call.message, text, reply_markup=kb)


# ------------------------------------------------------------------------------
# 2. 2FA TIMER MANAGER
# ------------------------------------------------------------------------------
def timer_manager_keyboard(user_id: int, timers: Optional[List[Dict[str, Any]]] = None) -> InlineKeyboardMarkup:
    rows: List[List[InlineKeyboardButton]] = []
    for tm in (timers or [])[:8]:
        tid = str(tm.get("timer_id") or "")
        st = str(tm.get("status") or "unknown").lower()
        if tid and st not in ("cancelled", "completed"):
            p_m = tm.get("phone_masked") or "Account"
            rows.append([
                InlineKeyboardButton(
                    f"{t('btn_cancel_timer', user_id=user_id)} ({p_m})",
                    callback_data=f"tfa_mgr|cancel:{tid[:40]}",
                )
            ])
    rows.extend([
        [
            InlineKeyboardButton(t("btn_create_telethon", user_id=user_id), callback_data="create|telethon"),
            InlineKeyboardButton(t("btn_mail_settings", user_id=user_id), callback_data="mail_settings_open"),
        ],
        [
            InlineKeyboardButton(t("btn_my_packs", user_id=user_id), callback_data="user_packs:0"),
            InlineKeyboardButton(t("btn_refresh_timers", user_id=user_id), callback_data="tfa_mgr|refresh"),
        ],
        [
            InlineKeyboardButton(t("btn_back", user_id=user_id), callback_data="tfa_mgr|back"),
        ],
    ])
    return InlineKeyboardMarkup(rows)


async def render_timer_manager_text(user_id: int, report_note: str = "") -> str:
    timers = await async_list_timers(user_id)
    lines = [
        t("timers_title", user_id=user_id),
        "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━",
    ]
    if report_note:
        lines.append(f"📋 **Refresh Report:** {report_note}\n")

    if not timers:
        lines.append("No 2FA reset timers recorded yet.")
    else:
        for idx, tm in enumerate(timers[:20], 1):
            p_masked = tm.get("phone_masked") or "Unknown"
            zid = tm.get("zip_id", "?")
            raw_st = str(tm.get("status") or "unknown").lower()
            status = raw_st if raw_st in VALID_TIMER_STATES else "unknown"
            created_str = _format_utc_ts(tm.get("created_at") or tm.get("requested_at"))
            elig_ts = tm.get("eligible_at")
            elig_str = _format_utc_ts(elig_ts) if elig_ts else "Unknown"
            rem_str = _format_remaining(elig_ts) if elig_ts else "Unknown"
            check_st = tm.get("last_check_status") or "Unknown"
            lines.append(
                f"**{idx}.** `{p_masked}` | Pack `#{zid}` | User `{tm.get('user_id')}`\n"
                f" ├ State: `{status}` | Check: `{check_st}`\n"
                f" ├ Created: `{created_str}`\n"
                f" ├ Eligible: `{elig_str}`\n"
                f" └ Remaining: `{rem_str}`"
            )
    return "\n".join(lines)


async def open_timer_manager(call_or_msg, user_id: int):
    timers = await async_list_timers(user_id)
    text = await render_timer_manager_text(user_id)
    kb = timer_manager_keyboard(user_id, timers=timers)
    if hasattr(call_or_msg, "message") and call_or_msg.message:
        await safe_edit(call_or_msg.message, text, reply_markup=kb)
    else:
        await call_or_msg.reply_text(text, reply_markup=kb)


async def refresh_all_timers_for_user(user_id: int) -> Tuple[str, Dict[str, int]]:
    """
    Refresh each timer independently without silently deleting revoked/inaccessible records.
    Only marks a timer eligible if verified_eligibility is confirmed; never marks eligible
    solely because wall-clock time passed without verified confirmation.
    """
    lock = _get_user_refresh_lock(user_id)
    async with lock:
        timers = await async_list_timers(user_id)
        summary = {
            "checked": 0,
            "pending": 0,
            "eligible": 0,
            "cancelled": 0,
            "completed": 0,
            "failed": 0,
            "unable_to_check": 0,
        }
        now_ts = time.time()

        for tm in timers:
            summary["checked"] += 1
            current_status = str(tm.get("status") or "unknown").lower()
            if current_status == "cancelled":
                summary["cancelled"] += 1
                continue
            if current_status == "completed":
                summary["completed"] += 1
                continue

            zip_id = tm.get("zip_id")
            sess_file = tm.get("session_file")
            sess_path = (
                os.path.join(config.PACKS_DIR, f"zip_{zip_id}", "sessions", sess_file)
                if (zip_id is not None and sess_file)
                else ""
            )

            try:
                if sess_path and os.path.isfile(sess_path):
                    state_info = await inspect_account_2fa_state(sess_path)
                    st_code = state_info.get("state", "unable_to_check")
                    st_label = state_info.get("state_label", "Unable to Check")
                    if st_code == "failed":
                        tm["last_check_status"] = st_label
                        tm["status"] = "failed"
                        summary["failed"] += 1
                    elif st_code == "unable_to_check":
                        tm["last_check_status"] = st_label
                        tm["status"] = "unable_to_check"
                        summary["unable_to_check"] += 1
                    else:
                        tm["last_check_status"] = "Connected"
                        elig_ts = tm.get("eligible_at")
                        verified_elig = bool(tm.get("verified_eligibility", False))
                        if verified_elig and elig_ts and now_ts >= float(elig_ts):
                            tm["status"] = "eligible"
                            summary["eligible"] += 1
                        else:
                            tm["status"] = "pending"
                            summary["pending"] += 1
                else:
                    tm["last_check_status"] = "Session Disconnected"
                    tm["status"] = "unable_to_check"
                    summary["unable_to_check"] += 1
            except Exception as exc:
                tm["last_check_status"] = f"Refresh Error ({type(exc).__name__})"
                tm["status"] = "unable_to_check"
                summary["unable_to_check"] += 1

            await async_upsert_timer(tm)

        note = (
            f"Inspected `{summary['checked']}` timer(s): "
            f"`{summary['pending']}` pending, `{summary['eligible']}` eligible, "
            f"`{summary['failed']}` failed, `{summary['unable_to_check']}` unable to check."
        )
        return note, summary


# ------------------------------------------------------------------------------
# 3. ADMIN FORCE JOIN
# ------------------------------------------------------------------------------
def force_join_admin_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup([
        [
            InlineKeyboardButton("✅ Enable Force Join", callback_data="fj|enable"),
            InlineKeyboardButton("⛔ Disable Force Join", callback_data="fj|disable"),
        ],
        [
            InlineKeyboardButton("➕ Add Channel", callback_data="fj|add_channel"),
            InlineKeyboardButton("➖ Remove Channel", callback_data="fj|rem_channel"),
        ],
        [
            InlineKeyboardButton("➕ Add Group", callback_data="fj|add_group"),
            InlineKeyboardButton("➖ Remove Group", callback_data="fj|rem_group"),
        ],
        [
            InlineKeyboardButton("⚙️ View Configuration", callback_data="fj|view"),
        ],
        [
            InlineKeyboardButton("🔙 Back", callback_data="fj|back"),
        ],
    ])


async def render_force_join_admin_text() -> str:
    cfg = await async_get_force_join_config()
    enabled_str = "🟢 ENABLED" if cfg.get("enabled") else "🔴 DISABLED"
    ch_list = cfg.get("channels", [])
    grp_list = cfg.get("groups", [])
    ch_disp = ", ".join(f"`{c}`" for c in ch_list) if ch_list else "_None_"
    grp_disp = ", ".join(f"`{g}`" for g in grp_list) if grp_list else "_None_"
    return (
        "🚀 **Admin Force Join Configuration**\n"
        "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
        f" • Status: {enabled_str}\n"
        f" • Channels (`{len(ch_list)}`): {ch_disp}\n"
        f" • Groups (`{len(grp_list)}`): {grp_disp}\n"
    )


def _normalize_chat_target(raw: str) -> str:
    val = (raw or "").strip()
    if val.startswith("https://t.me/"):
        val = val.replace("https://t.me/", "").strip("/")
        if not val.startswith("+") and not val.lstrip("-").isdigit():
            val = "@" + val
    elif val.startswith("http://t.me/"):
        val = val.replace("http://t.me/", "").strip("/")
        if not val.startswith("+") and not val.lstrip("-").isdigit():
            val = "@" + val
    elif val and not val.startswith("@") and not val.lstrip("-").isdigit() and not val.startswith("+"):
        val = "@" + val
    return val


async def verify_user_joined_targets(client, user_id: int, cfg: Dict[str, Any]) -> Tuple[bool, List[str]]:
    """
    Verify active membership of user_id across all configured channels and groups.
    Excludes left, banned, kicked, restricted_left, or private invite links lacking chat verification.
    """
    missing: List[str] = []
    targets = list(cfg.get("channels", [])) + list(cfg.get("groups", []))
    for raw_target in targets:
        peer = _normalize_chat_target(raw_target)
        if not peer:
            continue
        if peer.startswith("+"):
            missing.append(raw_target)
            continue
        chat_id_or_user = int(peer) if peer.lstrip("-").isdigit() else peer
        try:
            member = await client.get_chat_member(chat_id_or_user, int(user_id))
            status_val = str(getattr(member, "status", "")).lower()
            is_restricted = bool(getattr(member, "is_restricted", False))
            if is_restricted or any(bad in status_val for bad in ("left", "banned", "kicked", "restricted_left")):
                missing.append(raw_target)
        except Exception:
            missing.append(raw_target)
    return (len(missing) == 0), missing


def build_force_join_prompt_keyboard(cfg: Dict[str, Any], user_id: int = None) -> InlineKeyboardMarkup:
    rows: List[List[InlineKeyboardButton]] = []
    for ch in cfg.get("channels", []):
        clean = str(ch).strip().lstrip("@")
        url = f"https://t.me/{clean}" if not clean.startswith("http") else clean
        rows.append([InlineKeyboardButton(f"{t('btn_join_channel', user_id=user_id)} ({ch})", url=url)])
    for grp in cfg.get("groups", []):
        clean = str(grp).strip().lstrip("@")
        url = f"https://t.me/{clean}" if not clean.startswith("http") else clean
        rows.append([InlineKeyboardButton(f"{t('btn_join_group', user_id=user_id)} ({grp})", url=url)])
    rows.append([InlineKeyboardButton(t("btn_i_have_joined", user_id=user_id), callback_data="fj_verify|check")])
    return InlineKeyboardMarkup(rows)


# ------------------------------------------------------------------------------
# 4. OWNER-ONLY CHANNEL & GROUP AUDIT
# ------------------------------------------------------------------------------
def ownership_audit_keyboard(user_id: int = None) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup([
        [
            InlineKeyboardButton("📢 Check Channels", callback_data="own_audit|channels:0"),
            InlineKeyboardButton("👥 Check Groups", callback_data="own_audit|groups:0"),
        ],
        [
            InlineKeyboardButton("🌍 Check Both", callback_data="own_audit|both:0"),
            InlineKeyboardButton("📱 Select Account", callback_data="own_audit|accounts:0"),
        ],
        [
            InlineKeyboardButton(t("btn_back", user_id=user_id), callback_data="own_audit|back"),
        ],
    ])


async def run_owner_only_audit(session_path: str, scope: str = "both") -> List[Dict[str, Any]]:
    """
    Scan an authorized session account and return ONLY destinations where the account
    is verified as creator/owner. Excludes ordinary admins, members, unknown ownership,
    and inaccessible chats. Never fabricates creation dates.
    """
    session_type = detect_session_type(session_path)
    session_name = os.path.basename(session_path).replace(".session", "")
    workdir = os.path.dirname(session_path)
    owned_items: List[Dict[str, Any]] = []

    if not session_path or not os.path.isfile(session_path):
        return []

    if session_type == "pyrogram":
        try:
            async with make_pyro_client(session_name, workdir=workdir) as client:
                me = await client.get_me()
                me_id = getattr(me, "id", None)
                async for dialog in client.get_dialogs():
                    chat = getattr(dialog, "chat", None)
                    if not chat:
                        continue
                    ctype = str(getattr(chat, "type", "")).lower()
                    is_channel = "channel" in ctype
                    is_group = ("group" in ctype) or ("supergroup" in ctype)
                    if scope == "channels" and not is_channel:
                        continue
                    if scope == "groups" and not is_group:
                        continue
                    if scope == "both" and not (is_channel or is_group):
                        continue

                    try:
                        member = await client.get_chat_member(chat.id, me_id)
                        m_status = str(getattr(member, "status", "")).lower()
                        is_creator = ("creator" in m_status) or ("owner" in m_status) or bool(getattr(member, "is_creator", False))
                        if not is_creator:
                            continue
                        username = getattr(chat, "username", None)
                        is_public = bool(username)
                        members_cnt = getattr(chat, "members_count", None)
                        members_str = str(members_cnt) if members_cnt is not None else "Unknown"
                        raw_date = getattr(chat, "date", None)
                        if isinstance(raw_date, datetime):
                            created_str = raw_date.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
                        elif isinstance(raw_date, (int, float)) and raw_date > 0:
                            created_str = _format_utc_ts(raw_date)
                        else:
                            created_str = "Unknown"

                        owned_items.append({
                            "name": getattr(chat, "title", None) or "Unknown",
                            "id": getattr(chat, "id", "Unknown"),
                            "username": f"@{username}" if username else "None",
                            "visibility": "Public" if is_public else "Private",
                            "members": members_str,
                            "verified_ownership": "Creator/Owner (Verified)",
                            "created_date": created_str,
                            "kind": "Channel" if is_channel else "Group",
                            "account_masked": mask_phone(_extract_raw_phone(session_path)),
                        })
                    except Exception:
                        continue
        except Exception as exc:
            logger.warning(f"[OwnershipAudit] Pyrogram scan warning: {type(exc).__name__}")

    elif session_type == "telethon":
        client = None
        try:
            session_obj = safe_sqlite_session(session_path)
            client = make_tele_client(session_obj)
            await asyncio.wait_for(client.connect(), timeout=CONNECT_TIMEOUT)
            if not await client.is_user_authorized():
                return []
            dialogs = await client.get_dialogs(limit=200)
            for d in dialogs:
                ent = getattr(d, "entity", None)
                if not ent:
                    continue
                is_channel = bool(getattr(d, "is_channel", False)) and not bool(getattr(d, "is_group", False))
                is_group = bool(getattr(d, "is_group", False)) or (
                    bool(getattr(d, "is_channel", False)) and bool(getattr(ent, "megagroup", False))
                )
                if scope == "channels" and not is_channel:
                    continue
                if scope == "groups" and not is_group:
                    continue
                if scope == "both" and not (is_channel or is_group):
                    continue

                if not bool(getattr(ent, "creator", False)):
                    continue

                username = getattr(ent, "username", None)
                is_public = bool(username)
                participants_count = getattr(ent, "participants_count", None)
                members_str = str(participants_count) if participants_count is not None else "Unknown"
                raw_date = getattr(ent, "date", None)
                if isinstance(raw_date, datetime):
                    created_str = raw_date.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
                elif isinstance(raw_date, (int, float)) and raw_date > 0:
                    created_str = _format_utc_ts(raw_date)
                else:
                    created_str = "Unknown"

                owned_items.append({
                    "name": getattr(ent, "title", None) or "Unknown",
                    "id": getattr(ent, "id", "Unknown"),
                    "username": f"@{username}" if username else "None",
                    "visibility": "Public" if is_public else "Private",
                    "members": members_str,
                    "verified_ownership": "Creator/Owner (Verified)",
                    "created_date": created_str,
                    "kind": "Channel" if is_channel else "Group",
                    "account_masked": mask_phone(_extract_raw_phone(session_path)),
                })
        except Exception as exc:
            logger.warning(f"[OwnershipAudit] Telethon scan warning: {type(exc).__name__}")
        finally:
            await safe_telethon_disconnect(client)

    return owned_items


async def run_owner_only_audit_across_sessions(
    session_paths: List[str],
    scope: str = "both",
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Scan all provided sessions independently; continue if one account fails."""
    aggregated: List[Dict[str, Any]] = []
    scanned = 0
    failed_accounts = 0
    for spath in session_paths:
        scanned += 1
        try:
            items = await run_owner_only_audit(spath, scope=scope)
            aggregated.extend(items)
        except Exception as exc:
            failed_accounts += 1
            logger.warning(f"[OwnershipAudit] Account scan failed ({type(exc).__name__})")
    status_meta = {
        "status": "completed",
        "sessions_scanned": scanned,
        "failed_accounts": failed_accounts,
        "verified_count": len(aggregated),
    }
    return aggregated, status_meta


def format_ownership_page(
    items: List[Dict[str, Any]],
    scope: str,
    page: int,
    per_page: int = 5,
) -> Tuple[str, InlineKeyboardMarkup]:
    total = len(items)
    total_pages = max(1, (total + per_page - 1) // per_page)
    page = max(0, min(page, total_pages - 1))
    chunk = items[page * per_page : (page + 1) * per_page]

    lines = [
        f"🔎 **Owner-Only Audit ({scope.upper()})** — Page `{page + 1}/{total_pages}` (`{total}` verified)",
        "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━",
    ]
    if not chunk:
        lines.append("No creator/owner-verified destinations found.")
    else:
        for i, it in enumerate(chunk, start=page * per_page + 1):
            acc_line = f"\n ├ Account: `{it['account_masked']}`" if it.get("account_masked") else ""
            lines.append(
                f"**{i}.** `{it['name']}` ({it['kind']}){acc_line}\n"
                f" ├ ID: `{it['id']}`\n"
                f" ├ Username: `{it['username']}`\n"
                f" ├ Status: `{it['visibility']}`\n"
                f" ├ Members: `{it['members']}`\n"
                f" ├ Ownership: `{it['verified_ownership']}`\n"
                f" └ Created: `{it['created_date']}`"
            )

    nav_row: List[InlineKeyboardButton] = []
    if page > 0:
        nav_row.append(InlineKeyboardButton("◀️ Prev", callback_data=f"own_audit|{scope}:{page - 1}"))
    if page < total_pages - 1:
        nav_row.append(InlineKeyboardButton("Next ▶️", callback_data=f"own_audit|{scope}:{page + 1}"))

    rows: List[List[InlineKeyboardButton]] = []
    if nav_row:
        rows.append(nav_row)
    rows.append([InlineKeyboardButton("🔙 Back", callback_data="own_audit|menu")])
    return "\n".join(lines), InlineKeyboardMarkup(rows)


# ------------------------------------------------------------------------------
# 5. LANGUAGE SELECTION MENU
# ------------------------------------------------------------------------------
def language_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup([
        [
            InlineKeyboardButton("🇬🇧 English", callback_data="set_lang|en"),
            InlineKeyboardButton("🇮🇳 हिन्दी", callback_data="set_lang|hi"),
        ],
        [
            InlineKeyboardButton("🇷🇺 Русский", callback_data="set_lang|ru"),
            InlineKeyboardButton("🇧🇩 বাংলা", callback_data="set_lang|bn"),
        ],
        [
            InlineKeyboardButton("🇵🇰 اردو", callback_data="set_lang|ur"),
        ],
        [
            InlineKeyboardButton("🔙 Return", callback_data="start_menu"),
        ],
    ])


# ------------------------------------------------------------------------------
# FORCE JOIN CALLBACK GUARD (Prevents bypassing Force Join via callbacks)
# ------------------------------------------------------------------------------
_FORCE_JOIN_EXEMPT_CALLBACKS = (
    "fj_verify|check",
    "lang_menu",
    "set_lang|",
)


@app.on_callback_query(group=-8)
async def force_join_callback_middleware(_, call: CallbackQuery):
    uid = call.from_user.id if call.from_user else None
    if not uid or is_admin(uid):
        return
    data = getattr(call, "data", "") or ""
    if any(data.startswith(pfx) or data == pfx for pfx in _FORCE_JOIN_EXEMPT_CALLBACKS):
        return
    cfg = await async_get_force_join_config()
    if not cfg.get("enabled"):
        return
    ok, _ = await verify_user_joined_targets(app, uid, cfg)
    if not ok:
        await call.answer("⚠️ Join required before using this action.", show_alert=True)
        try:
            await safe_edit(
                call.message,
                t("force_join_title", user_id=uid),
                reply_markup=build_force_join_prompt_keyboard(cfg, user_id=uid),
            )
        except Exception:
            pass
        raise StopPropagation


# ------------------------------------------------------------------------------
# CALLBACK & MESSAGE HANDLERS FOR EXTENDED FEATURES
# ------------------------------------------------------------------------------
@app.on_callback_query(filters.regex(r"^lang_menu$"))
async def lang_menu_callback(_, call: CallbackQuery):
    if is_rate_limited(call.from_user.id):
        return await call.answer("Please wait...", show_alert=False)
    await call.answer()
    uid = call.from_user.id
    cur_lang = await async_get_user_language(uid)
    title = t("lang_menu_title", user_id=uid, lang_code=cur_lang)
    body = f"{title}\n\nCurrent: `{SUPPORTED_LANGUAGES.get(cur_lang, SUPPORTED_LANGUAGES['en'])['button']}`"
    await safe_edit(call.message, body, reply_markup=language_keyboard())


@app.on_callback_query(filters.regex(r"^set_lang\|(en|hi|ru|bn|ur)$"))
async def set_lang_callback(_, call: CallbackQuery):
    if is_rate_limited(call.from_user.id):
        return await call.answer("Please wait...", show_alert=False)
    lang_code = call.data.split("|", 1)[1]
    uid = call.from_user.id
    saved_code = await async_set_user_language(uid, lang_code)
    lang_info = SUPPORTED_LANGUAGES.get(saved_code, SUPPORTED_LANGUAGES["en"])
    await call.answer(f"✅ {lang_info['name']}", show_alert=False)
    msg_text = t("lang_updated", user_id=uid, lang_code=saved_code, lang_name=lang_info["name"])
    await safe_edit(call.message, msg_text, reply_markup=start_keyboard(uid))


@app.on_callback_query(filters.regex(r"^tfa_mgr\|(open|refresh|back|cancel:.+)$"))
async def timer_manager_callback(_, call: CallbackQuery):
    if is_rate_limited(call.from_user.id):
        return await call.answer("Please wait...", show_alert=False)
    action = call.data.split("|", 1)[1]
    uid = call.from_user.id
    await call.answer()

    if action == "back":
        return await safe_edit(call.message, start_menu_text(), reply_markup=start_keyboard(uid))
    if action.startswith("cancel:"):
        tid_prefix = action.split(":", 1)[1]
        timers = await async_list_timers(uid)
        matched = next((tm for tm in timers if str(tm.get("timer_id", "")).startswith(tid_prefix)), None)
        if matched:
            await async_cancel_timer(matched["timer_id"], uid)
        timers_after = await async_list_timers(uid)
        text = await render_timer_manager_text(uid, report_note="Timer cancelled.")
        return await safe_edit(call.message, text, reply_markup=timer_manager_keyboard(uid, timers=timers_after))
    if action == "refresh":
        note, _ = await refresh_all_timers_for_user(uid)
        timers_after = await async_list_timers(uid)
        text = await render_timer_manager_text(uid, report_note=note)
        return await safe_edit(call.message, text, reply_markup=timer_manager_keyboard(uid, timers=timers_after))
    return await open_timer_manager(call, uid)


@app.on_callback_query(filters.regex(r"^r2fa\|(start|select|continue|cancel)\|(\d+)(?:\|(\d+))?$"))
async def reset_2fa_callback(_, call: CallbackQuery):
    if is_rate_limited(call.from_user.id):
        return await call.answer("Please wait...", show_alert=False)
    parts = call.data.split("|")
    step = parts[1]
    zip_id = int(parts[2])
    acc_idx = int(parts[3]) if len(parts) > 3 and parts[3].isdigit() else 0
    uid = call.from_user.id
    await call.answer()

    if step == "start":
        files = get_session_files(zip_id)
        if len(files) > 1:
            return await show_reset_2fa_account_selector(call, zip_id)
        return await show_reset_2fa_preview(call, zip_id, account_index=0)

    if step == "select":
        return await show_reset_2fa_preview(call, zip_id, account_index=acc_idx)

    if step == "cancel":
        RESET_2FA_STATE.pop(uid, None)
        return await safe_edit(
            call.message,
            f"❌ Reset 2FA cancelled for Pack `#{zip_id}`.",
            reply_markup=twofa_keyboard(zip_id),
        )

    if step == "continue":
        state = RESET_2FA_STATE.pop(uid, {})
        sess_path = state.get("session_path")
        chosen_idx = int(state.get("account_index", 0))
        if not sess_path:
            files = get_session_files(zip_id)
            if not files:
                return await safe_edit(call.message, "❌ No sessions found.", reply_markup=twofa_keyboard(zip_id))
            sess_path = files[min(chosen_idx, len(files) - 1)]

        await safe_edit(call.message, f"⏳ Contacting Telegram official 2FA recovery for Pack `#{zip_id}`...")
        outcome = await initiate_official_2fa_reset(sess_path, uid, zip_id, account_index=chosen_idx)
        elig_disp = _format_utc_ts(outcome.get("eligible_at")) if outcome.get("eligible_at") else "Unknown"
        result_lines = [
            f"{t('reset_2fa_title', user_id=uid)}",
            "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━",
            f" • Account: `{outcome['phone_masked']}`",
            f" • Recovery Email: `{outcome['masked_email']}`",
            f" • Telegram Confirmed: `{'Yes' if outcome['confirmed'] else 'No'}`",
            f" • Status: `{outcome['status']}`",
            f" • Confirmed Eligibility: `{elig_disp}`",
            f" • Details: {outcome['message']}",
        ]
        kb = InlineKeyboardMarkup([
            [InlineKeyboardButton(t("btn_2fa_timers", user_id=uid), callback_data="tfa_mgr|open")],
            [InlineKeyboardButton(t("btn_back", user_id=uid), callback_data=f"zip|twofa|{zip_id}")],
        ])
        return await safe_edit(call.message, "\n".join(result_lines), reply_markup=kb)


@app.on_callback_query(filters.regex(r"^admin_force_join$"))
async def admin_force_join_open(_, call: CallbackQuery):
    if not is_admin(call.from_user.id):
        return await call.answer("Access Denied", show_alert=True)
    await call.answer()
    text = await render_force_join_admin_text()
    await safe_edit(call.message, text, reply_markup=force_join_admin_keyboard())


@app.on_callback_query(filters.regex(r"^fj\|(enable|disable|add_channel|rem_channel|add_group|rem_group|view|back)$"))
async def admin_force_join_action(_, call: CallbackQuery):
    if not is_admin(call.from_user.id):
        return await call.answer("Access Denied", show_alert=True)
    action = call.data.split("|", 1)[1]
    uid = call.from_user.id
    await call.answer()

    cfg = await async_get_force_join_config()
    if action == "back":
        return await safe_edit(call.message, "👑 **Admin Control Panel**", reply_markup=admin_keyboard())
    if action == "enable":
        cfg["enabled"] = True
        await async_save_force_join_config(cfg)
        await async_record_audit_log(uid, "force_join_enabled", {})
    elif action == "disable":
        cfg["enabled"] = False
        await async_save_force_join_config(cfg)
        await async_record_audit_log(uid, "force_join_disabled", {})
    elif action in ("add_channel", "rem_channel", "add_group", "rem_group"):
        FORCE_JOIN_PROMPT_STATE[uid] = {
            "action": action,
            "chat_id": call.message.chat.id,
            "message_id": call.message.id,
        }
        return await safe_edit(
            call.message,
            f"✍️ Send the target `@username`, `https://t.me/...`, or numeric ID for **{action.replace('_', ' ')}**:",
            reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton("🔙 Back", callback_data="admin_force_join")]]),
        )

    text = await render_force_join_admin_text()
    await safe_edit(call.message, text, reply_markup=force_join_admin_keyboard())


@app.on_message(filters.private & filters.text & ~filters.command(["start", "admin", "cancel", "done"]), group=-5)
async def force_join_prompt_handler(_, message):
    if not message.from_user or not is_admin(message.from_user.id):
        return
    uid = message.from_user.id
    st = FORCE_JOIN_PROMPT_STATE.pop(uid, None)
    if not st:
        return

    target = _normalize_chat_target((message.text or "").strip())
    if not target:
        await message.reply_text("❌ Invalid target.")
        return

    cfg = await async_get_force_join_config()
    act = st["action"]
    if act == "add_channel":
        if target not in cfg["channels"]:
            cfg["channels"].append(target)
    elif act == "rem_channel":
        cfg["channels"] = [c for c in cfg["channels"] if _normalize_chat_target(c) != target]
    elif act == "add_group":
        if target not in cfg["groups"]:
            cfg["groups"].append(target)
    elif act == "rem_group":
        cfg["groups"] = [g for g in cfg["groups"] if _normalize_chat_target(g) != target]

    await async_save_force_join_config(cfg)
    await async_record_audit_log(uid, f"force_join_{act}", {"target": target})
    await message.reply_text(await render_force_join_admin_text(), reply_markup=force_join_admin_keyboard())


@app.on_callback_query(filters.regex(r"^fj_verify\|check$"))
async def force_join_verify_callback(_, call: CallbackQuery):
    uid = call.from_user.id
    cfg = await async_get_force_join_config()
    if not cfg.get("enabled"):
        await call.answer("✅ Force Join is currently disabled.", show_alert=False)
        return await safe_edit(call.message, start_menu_text(), reply_markup=start_keyboard(uid))

    ok, missing = await verify_user_joined_targets(app, uid, cfg)
    if ok:
        await call.answer("✅ Membership verified!", show_alert=False)
        return await safe_edit(call.message, start_menu_text(), reply_markup=start_keyboard(uid))

    await call.answer("⚠️ Still missing required destination(s).", show_alert=True)
    missing_txt = ", ".join(f"`{m}`" for m in missing)
    await safe_edit(
        call.message,
        f"{t('force_join_title', user_id=uid)}\n\nMissing: {missing_txt}",
        reply_markup=build_force_join_prompt_keyboard(cfg, user_id=uid),
    )


@app.on_callback_query(filters.regex(r"^admin_ownership_audit$"))
async def admin_ownership_audit_open(_, call: CallbackQuery):
    if not is_admin(call.from_user.id):
        return await call.answer("Access Denied", show_alert=True)
    await call.answer()
    uid = call.from_user.id
    await safe_edit(call.message, t("audit_title", user_id=uid), reply_markup=ownership_audit_keyboard(uid))


@app.on_callback_query(filters.regex(r"^own_audit\|(channels|groups|both|accounts):(\d+)$"))
async def own_audit_page_callback(_, call: CallbackQuery):
    if not is_admin(call.from_user.id):
        return await call.answer("Access Denied", show_alert=True)
    _, rest = call.data.split("|", 1)
    scope, page_s = rest.split(":", 1)
    page = int(page_s)
    uid = call.from_user.id
    await call.answer()

    meta = await async_load_meta()
    all_sessions: List[str] = []
    for zid in meta.get("zips", {}):
        all_sessions.extend(get_session_files(zid))

    if scope == "accounts":
        rows: List[List[InlineKeyboardButton]] = []
        for idx, sp in enumerate(all_sessions[:20]):
            rows.append([InlineKeyboardButton(f"📱 {mask_phone(_extract_raw_phone(sp))}", callback_data=f"own_audit|pick:{idx}")])
        rows.append([InlineKeyboardButton("🌍 Scan All Accounts", callback_data="own_audit|both:0")])
        rows.append([InlineKeyboardButton("🔙 Back", callback_data="own_audit|menu")])
        return await safe_edit(call.message, "Select an account to audit:", reply_markup=InlineKeyboardMarkup(rows))

    cache_key = f"{uid}:{scope}:{OWNERSHIP_SELECTED_SESSION.get(uid, 'all')}"
    if cache_key not in OWNERSHIP_AUDIT_CACHE:
        target_sessions = (
            [OWNERSHIP_SELECTED_SESSION[uid]]
            if OWNERSHIP_SELECTED_SESSION.get(uid)
            else all_sessions
        )
        items, audit_meta = await run_owner_only_audit_across_sessions(target_sessions, scope=scope)
        OWNERSHIP_AUDIT_CACHE[cache_key] = {"items": items, "ts": time.time()}
        await async_record_ownership_audit({
            "actor_id": uid,
            "scope": scope,
            "status": audit_meta.get("status", "completed"),
            "sessions_scanned": audit_meta.get("sessions_scanned", 0),
            "verified_count": len(items),
        })

    items = OWNERSHIP_AUDIT_CACHE[cache_key]["items"]
    text, kb = format_ownership_page(items, scope=scope, page=page)
    await safe_edit(call.message, text, reply_markup=kb)


@app.on_callback_query(filters.regex(r"^own_audit\|pick:(\d+)$"))
async def own_audit_pick_account(_, call: CallbackQuery):
    if not is_admin(call.from_user.id):
        return await call.answer("Access Denied", show_alert=True)
    idx = int(call.data.split(":", 1)[1])
    uid = call.from_user.id
    await call.answer()
    meta = await async_load_meta()
    all_sessions: List[str] = []
    for zid in meta.get("zips", {}):
        all_sessions.extend(get_session_files(zid))
    if 0 <= idx < len(all_sessions):
        OWNERSHIP_SELECTED_SESSION[uid] = all_sessions[idx]
    await safe_edit(call.message, t("audit_title", user_id=uid), reply_markup=ownership_audit_keyboard(uid))


@app.on_callback_query(filters.regex(r"^own_audit\|(back|menu)$"))
async def own_audit_nav_callback(_, call: CallbackQuery):
    if not is_admin(call.from_user.id):
        return await call.answer("Access Denied", show_alert=True)
    await call.answer()
    if call.data.endswith("|menu"):
        return await safe_edit(call.message, t("audit_title", user_id=call.from_user.id), reply_markup=ownership_audit_keyboard(call.from_user.id))
    await safe_edit(call.message, "👑 **Admin Control Panel**", reply_markup=admin_keyboard())

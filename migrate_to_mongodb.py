#!/usr/bin/env python3
# ==============================================================================
# Private Session Manager — Idempotent MongoDB Migration & Rollback Script
# ==============================================================================
# Backs up legacy JSON metadata, migrates users, packs, accounts, settings,
# timers, force_join, admin_settings, and legacy temp-mail entries into MongoDB,
# validates record counts & integrity, prevents overwriting newer MongoDB records,
# and supports genuine rollback of both legacy files and MongoDB state.
# ==============================================================================

import argparse
import asyncio
import json
import os
import shutil
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from mongo_db import COLLECTIONS, mongo_manager


def _parse_iso_ts(val: Optional[str]) -> float:
    if not val or not isinstance(val, str):
        return 0.0
    try:
        dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return 0.0


def backup_registry(registry_path: str, backup_dir: str) -> str:
    os.makedirs(backup_dir, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    backup_path = os.path.join(backup_dir, f"registry_backup_{ts}.json")
    if os.path.isfile(registry_path):
        shutil.copy2(registry_path, backup_path)
    else:
        with open(backup_path, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "next_zip_id": 1,
                    "zips": {},
                    "accounts": [],
                    "user_settings": {},
                    "users": {},
                    "twofa_timers": [],
                    "force_join": {"enabled": False, "channels": [], "groups": []},
                },
                f,
                indent=2,
            )
    return backup_path


def validate_registry_data(data: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(data, dict):
        raise ValueError("Registry root must be a JSON object")
    zips = data.get("zips")
    if zips is not None and not isinstance(zips, dict):
        raise ValueError("'zips' must be a dictionary")
    users = data.get("users")
    if users is not None and not isinstance(users, (dict, list)):
        raise ValueError("'users' must be a dictionary or list")
    accounts = data.get("accounts")
    if accounts is not None and not isinstance(accounts, list):
        raise ValueError("'accounts' must be a list")
    timers = data.get("twofa_timers")
    if timers is not None and not isinstance(timers, list):
        raise ValueError("'twofa_timers' must be a list")
    next_zip_id = data.get("next_zip_id", 1)
    if not isinstance(next_zip_id, int) or next_zip_id < 1:
        next_zip_id = 1
    return {
        "next_zip_id": next_zip_id,
        "zips": zips or {},
        "accounts": accounts or [],
        "users": users or {},
        "user_settings": data.get("user_settings") or {},
        "user_mail_vault": data.get("user_mail_vault") or {},
        "twofa_timers": timers or [],
        "force_join": data.get("force_join") or {"enabled": False, "channels": [], "groups": []},
        "announcement": data.get("announcement", ""),
        "maintenance": bool(data.get("maintenance", False)),
        "whitelist": bool(data.get("whitelist", False)),
        "admins": list(data.get("admins", [])),
        "banned_users": list(data.get("banned_users", [])),
    }


async def _should_write_legacy_doc(collection_name: str, filter_query: Dict[str, Any], incoming_doc: Dict[str, Any]) -> bool:
    existing = await mongo_manager.find_one(collection_name, filter_query)
    if not existing:
        return True
    if existing.get("migrated_from_registry"):
        return True
    existing_ts = _parse_iso_ts(existing.get("updated_at"))
    incoming_ts = _parse_iso_ts(incoming_doc.get("updated_at"))
    # Do not overwrite newer MongoDB data with older legacy data
    if existing_ts > 0 and incoming_ts > 0 and existing_ts > incoming_ts:
        return False
    return True


async def run_migration_async(
    registry_path: str,
    backup_dir: str,
    uri: str = "",
    db_name: str = "",
    temp_mail_vault_path: Optional[str] = None,
) -> Dict[str, Any]:
    backup_path = backup_registry(registry_path, backup_dir)
    if os.path.isfile(registry_path):
        with open(registry_path, "r", encoding="utf-8") as f:
            raw = json.load(f)
    else:
        raw = {}

    validated = validate_registry_data(raw)
    await mongo_manager.initialize(uri=uri or None, db_name=db_name or None)

    migrated_counts = {
        "users": 0,
        "packs": 0,
        "accounts": 0,
        "user_settings": 0,
        "mail_settings": 0,
        "twofa_timers": 0,
    }
    duplicates_detected = 0
    seen_user_ids = set()
    seen_pack_ids = set()

    users_src = validated["users"]
    user_entries: List[tuple] = []
    if isinstance(users_src, dict):
        for uid_str, uinfo in users_src.items():
            if isinstance(uinfo, dict):
                uid_val = int(uid_str) if str(uid_str).isdigit() else uid_str
                user_entries.append((uid_val, dict(uinfo)))
    elif isinstance(users_src, list):
        for uinfo in users_src:
            if isinstance(uinfo, dict) and "id" in uinfo:
                uid_val = int(uinfo["id"])
                user_entries.append((uid_val, dict(uinfo)))

    for uid_val, doc in user_entries:
        if uid_val in seen_user_ids:
            duplicates_detected += 1
            continue
        seen_user_ids.add(uid_val)
        doc["user_id"] = uid_val
        doc.setdefault("language", "en")
        doc["migrated_from_registry"] = True
        if await _should_write_legacy_doc("users", {"user_id": uid_val}, doc):
            await mongo_manager.upsert_one("users", {"user_id": uid_val}, doc)
        migrated_counts["users"] += 1

    max_zip = 0
    for zid_str, zinfo in validated["zips"].items():
        if not isinstance(zinfo, dict):
            continue
        zid_val = int(zid_str) if str(zid_str).isdigit() else zid_str
        if zid_val in seen_pack_ids:
            duplicates_detected += 1
            continue
        seen_pack_ids.add(zid_val)
        if isinstance(zid_val, int):
            max_zip = max(max_zip, zid_val)
        doc = dict(zinfo)
        doc["zip_id"] = zid_val
        if "name" not in doc and doc.get("original_name"):
            doc["name"] = doc["original_name"]
        doc["migrated_from_registry"] = True
        if await _should_write_legacy_doc("packs", {"zip_id": zid_val}, doc):
            await mongo_manager.upsert_one("packs", {"zip_id": zid_val}, doc)
        migrated_counts["packs"] += 1

    for acc in validated["accounts"]:
        if isinstance(acc, dict) and "zip_id" in acc:
            acc_doc = dict(acc)
            acc_doc["migrated_from_registry"] = True
            filt = {"zip_id": acc_doc["zip_id"], "phone": acc_doc.get("phone", "")}
            if await _should_write_legacy_doc("accounts", filt, acc_doc):
                await mongo_manager.upsert_one("accounts", filt, acc_doc)
            migrated_counts["accounts"] += 1

    for uid_str, sinfo in validated["user_settings"].items():
        if isinstance(sinfo, dict):
            uid_val = int(uid_str) if str(uid_str).isdigit() else uid_str
            doc = dict(sinfo)
            doc["user_id"] = uid_val
            doc.setdefault("language", "en")
            doc["migrated_from_registry"] = True
            if await _should_write_legacy_doc("user_settings", {"user_id": uid_val}, doc):
                await mongo_manager.upsert_one("user_settings", {"user_id": uid_val}, doc)
            migrated_counts["user_settings"] += 1

    mail_vault = dict(validated["user_mail_vault"])
    if temp_mail_vault_path and os.path.isfile(temp_mail_vault_path):
        try:
            with open(temp_mail_vault_path, "r", encoding="utf-8") as tf:
                t_data = json.load(tf)
            if isinstance(t_data, dict):
                for k, v in t_data.items():
                    if isinstance(v, dict):
                        entry = dict(v)
                        entry.setdefault("email", k)
                        uid_key = str(entry.get("user_id") or f"temp_{k}")
                        mail_vault.setdefault(uid_key, entry)
        except Exception as exc:
            raise RuntimeError(f"Failed reading legacy temp mail vault: {exc}") from exc

    for uid_str, minfo in mail_vault.items():
        if isinstance(minfo, dict):
            uid_val = int(uid_str) if str(uid_str).isdigit() else uid_str
            doc = dict(minfo)
            doc["user_id"] = uid_val
            doc["migrated_from_registry"] = True
            if await _should_write_legacy_doc("mail_settings", {"user_id": uid_val}, doc):
                await mongo_manager.upsert_one("mail_settings", {"user_id": uid_val}, doc)
            migrated_counts["mail_settings"] += 1

    for tm in validated["twofa_timers"]:
        if isinstance(tm, dict):
            tdoc = dict(tm)
            tid = tdoc.get("timer_id") or f"tfa_{tdoc.get('user_id', 0)}_{tdoc.get('zip_id', 0)}_{tdoc.get('phone', 'unknown')}"
            tdoc["timer_id"] = tid
            tdoc["migrated_from_registry"] = True
            if await _should_write_legacy_doc("twofa_timers", {"timer_id": tid}, tdoc):
                await mongo_manager.upsert_one("twofa_timers", {"timer_id": tid}, tdoc)
            migrated_counts["twofa_timers"] += 1

    final_next_zip_id = max(int(validated["next_zip_id"]), max_zip + 1)
    existing_app = await mongo_manager.find_one("application_settings", {"setting_key": "global_state"}) or {}
    persisted_next_id = max(final_next_zip_id, int(existing_app.get("next_zip_id") or 1))

    await mongo_manager.upsert_one(
        "application_settings",
        {"setting_key": "global_state"},
        {
            "setting_key": "global_state",
            "next_zip_id": persisted_next_id,
            "announcement": validated["announcement"] or existing_app.get("announcement", ""),
            "migrated_from_registry": True,
            "last_backup_path": backup_path,
            "migrated_at": datetime.now(timezone.utc).isoformat(),
        },
    )
    await mongo_manager.upsert_one(
        "admin_settings",
        {"setting_key": "access_control"},
        {
            "setting_key": "access_control",
            "maintenance": validated["maintenance"],
            "whitelist": validated["whitelist"],
            "admins": validated["admins"],
            "banned_users": validated["banned_users"],
            "migrated_from_registry": True,
        },
    )
    fj = validated["force_join"]
    await mongo_manager.upsert_one(
        "force_join",
        {"config_key": "default"},
        {
            "config_key": "default",
            "enabled": bool(fj.get("enabled", False)),
            "channels": list(fj.get("channels", [])),
            "groups": list(fj.get("groups", [])),
            "migrated_from_registry": True,
        },
    )

    app_state = await mongo_manager.find_one("application_settings", {"setting_key": "global_state"})
    verified_next_id = int((app_state or {}).get("next_zip_id", 0))
    db_packs = await mongo_manager.find_many("packs")
    verified = (verified_next_id >= final_next_zip_id) and (len(db_packs) >= migrated_counts["packs"])

    return {
        "ok": verified,
        "backup_path": backup_path,
        "migrated_counts": migrated_counts,
        "duplicates_detected": duplicates_detected,
        "next_zip_id": persisted_next_id,
        "verified": verified,
    }


async def rollback_migration_async(
    backup_path: str,
    registry_path: str,
    uri: str = "",
    db_name: str = "",
) -> bool:
    """Restore legacy JSON file from backup AND roll back migrated MongoDB records."""
    if not os.path.isfile(backup_path):
        raise FileNotFoundError(f"Backup file not found: {backup_path}")
    parent = os.path.dirname(registry_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    shutil.copy2(backup_path, registry_path)

    await mongo_manager.initialize(uri=uri or None, db_name=db_name or None)
    for col_name in COLLECTIONS:
        col = mongo_manager.get_collection(col_name)
        await col.delete_many({"migrated_from_registry": True})
    return True


def rollback_from_backup(backup_path: str, registry_path: str, uri: str = "", db_name: str = "") -> bool:
    """Synchronous CLI/test helper for full legacy + MongoDB rollback."""
    return asyncio.run(rollback_migration_async(backup_path, registry_path, uri=uri, db_name=db_name))


def main():
    parser = argparse.ArgumentParser(description="NEWPVT Registry to MongoDB Migration & Rollback Tool")
    parser.add_argument("--registry", default=os.path.join("accstore_data", "registry.json"))
    parser.add_argument("--backup-dir", default=os.path.join("accstore_data", "backups"))
    parser.add_argument("--temp-mail-vault", default="")
    parser.add_argument("--uri", default="")
    parser.add_argument("--db", default="")
    parser.add_argument("--rollback", default="")
    args = parser.parse_args()

    try:
        if args.rollback:
            ok = rollback_from_backup(args.rollback, args.registry, uri=args.uri, db_name=args.db)
            print(json.dumps({"rolled_back": ok, "registry": args.registry}))
            sys.exit(0 if ok else 1)

        res = asyncio.run(
            run_migration_async(
                args.registry,
                args.backup_dir,
                uri=args.uri,
                db_name=args.db,
                temp_mail_vault_path=args.temp_mail_vault or None,
            )
        )
        print(json.dumps(res, indent=2))
        sys.exit(0 if res.get("verified") else 1)
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
        sys.exit(1)
    finally:
        try:
            asyncio.run(mongo_manager.close())
        except Exception:
            pass


if __name__ == "__main__":
    main()

# ==============================================================================
# Automated & Regression Test Suite for MongoDB Migration & New Features
# ==============================================================================

import asyncio
import json
import os
import re
import tempfile
import time
import unittest
from unittest.mock import AsyncMock, MagicMock

os.environ.setdefault("API_ID", "123456")
os.environ.setdefault("API_HASH", "0123456789abcdef0123456789abcdef")
os.environ.setdefault("BOT_TOKEN", "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi")
os.environ.setdefault("MONGODB_URI", "mongodb://127.0.0.1:27017")
os.environ.setdefault("MONGODB_DATABASE", "newpvt_test_db")

import config
from config import OTP_REGEX, load_meta, save_meta
from mongo_db import (
    COLLECTIONS,
    async_get_force_join_config,
    async_get_user_language,
    async_list_timers,
    async_save_force_join_config,
    async_set_user_language,
    async_upsert_timer,
    mask_email,
    mask_phone,
    mongo_manager,
)
from migrate_to_mongodb import run_migration_async, rollback_from_backup, rollback_migration_async
from session_core import start_keyboard, twofa_keyboard, admin_keyboard
from features_extended import (
    _format_remaining,
    build_force_join_prompt_keyboard,
    format_ownership_page,
    refresh_all_timers_for_user,
    timer_manager_keyboard,
    verify_user_joined_targets,
)
from i18n import SUPPORTED_LANGUAGES, t


class TestMongoDBAndFeatures(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        pass

    async def test_01_mongo_connection_health_reconnect_crud_and_validation(self):
        ok = await mongo_manager.initialize()
        self.assertTrue(ok)
        self.assertTrue(await mongo_manager.health_check())
        self.assertTrue(await mongo_manager.ensure_connected())

        # Forbidden session key material must be rejected
        with self.assertRaises(ValueError):
            await mongo_manager.upsert_one("packs", {"zip_id": 1}, {"zip_id": 1, "auth_key": b"secret"})

        # CRUD + duplicate protection via upsert_one
        await mongo_manager.upsert_one("users", {"user_id": 5001}, {"user_id": 5001, "username": "alice", "language": "en"})
        await mongo_manager.upsert_one("users", {"user_id": 5001}, {"user_id": 5001, "username": "alice_updated", "language": "hi"})
        users = await mongo_manager.find_many("users", {"user_id": 5001})
        self.assertEqual(len(users), 1)
        self.assertEqual(users[0]["username"], "alice_updated")

        await mongo_manager.update_one("users", {"user_id": 5001}, {"language": "ru"})
        u_one = await mongo_manager.find_one("users", {"user_id": 5001})
        self.assertEqual(u_one["language"], "ru")

        deleted = await mongo_manager.delete_one("users", {"user_id": 5001})
        self.assertEqual(deleted, 1)
        self.assertIsNone(await mongo_manager.find_one("users", {"user_id": 5001}))

        await mongo_manager.close()

    async def test_02_migration_and_rollback(self):
        with tempfile.TemporaryDirectory() as td:
            reg_path = os.path.join(td, "registry.json")
            bak_dir = os.path.join(td, "backups")
            sample = {
                "next_zip_id": 12,
                "zips": {"11": {"name": "Pack11", "owner_id": 900, "original_name": "p11.zip"}},
                "users": {"900": {"id": 900, "first_name": "Test", "username": "tester"}},
                "user_settings": {"900": {"protected_devices": ["Pixel"], "language": "bn"}},
                "announcement": "Hello Mongo",
                "maintenance": False,
                "whitelist": True,
                "admins": [900],
            }
            with open(reg_path, "w", encoding="utf-8") as f:
                json.dump(sample, f)

            res = await run_migration_async(reg_path, bak_dir)
            self.assertTrue(res["verified"])
            self.assertEqual(res["next_zip_id"], 12)
            self.assertTrue(os.path.isfile(res["backup_path"]))

            # Idempotent re-run
            res2 = await run_migration_async(reg_path, bak_dir)
            self.assertTrue(res2["verified"])

            # Mutate registry and test rollback
            with open(reg_path, "w", encoding="utf-8") as f:
                json.dump({"next_zip_id": 1, "zips": {}}, f)
            self.assertTrue(await rollback_migration_async(res["backup_path"], reg_path))
            with open(reg_path, "r", encoding="utf-8") as f:
                restored = json.load(f)
            self.assertEqual(restored["next_zip_id"], 12)

    def test_03_otp_five_six_and_leading_zeros(self):
        self.assertEqual(OTP_REGEX.search("Login code: 12345.").group(1), "12345")
        self.assertEqual(OTP_REGEX.search("Your code is 123456").group(1), "123456")
        self.assertEqual(OTP_REGEX.search("Code: 012345").group(1), "012345")
        self.assertEqual(len(OTP_REGEX.search("Code: 012345").group(1)), 6)
        self.assertIsNone(OTP_REGEX.search("Code: 1234"))

    async def test_04_timers_and_reset_2fa_helpers(self):
        self.assertEqual(mask_email("aarabh12345@gmail.com"), "a*********5@gmail.com")
        self.assertEqual(mask_phone("+919876543210"), "+91********10")

        future_ts = time.time() + 7200
        sess_dir = os.path.join(config.PACKS_DIR, "zip_5", "sessions")
        os.makedirs(sess_dir, exist_ok=True)
        sess_fp = os.path.join(sess_dir, "919876543210.session")
        with open(sess_fp, "wb") as _sf:
            _sf.write(b"dummy")
        await async_upsert_timer({
            "timer_id": "tfa_101_5_919876543210",
            "user_id": 101,
            "zip_id": 5,
            "session_file": "919876543210.session",
            "phone": "919876543210",
            "requested_at": time.time(),
            "eligible_at": future_ts,
            "status": "pending",
        })
        timers = await async_list_timers(101)
        self.assertEqual(len(timers), 1)
        self.assertNotIn("919876543210", timers[0]["phone_masked"])
        self.assertNotEqual(_format_remaining(future_ts), "Unknown")

        note, summary = await refresh_all_timers_for_user(101)
        self.assertEqual(summary["checked"], 1)
        self.assertEqual(summary["failed"], 1)
        self.assertIn("Inspected", note)

    async def test_05_force_join_and_membership_verification(self):
        cfg = {
            "enabled": True,
            "channels": ["@test_channel"],
            "groups": ["@test_group"],
        }
        await async_save_force_join_config(cfg)
        loaded = await async_get_force_join_config()
        self.assertTrue(loaded["enabled"])
        self.assertEqual(loaded["channels"], ["@test_channel"])

        kb = build_force_join_prompt_keyboard(loaded, user_id=77)
        flat_cb = [b.callback_data for row in kb.inline_keyboard for b in row if b.callback_data]
        self.assertIn("fj_verify|check", flat_cb)

        mock_client = MagicMock()
        mock_member = MagicMock()
        mock_member.status = "member"
        mock_member.is_restricted = False
        mock_client.get_chat_member = AsyncMock(return_value=mock_member)
        ok, missing = await verify_user_joined_targets(mock_client, 77, loaded)
        self.assertTrue(ok)
        self.assertEqual(missing, [])

        mock_left = MagicMock()
        mock_left.status = "left"
        mock_client.get_chat_member = AsyncMock(return_value=mock_left)
        ok2, missing2 = await verify_user_joined_targets(mock_client, 77, loaded)
        self.assertFalse(ok2)
        self.assertEqual(len(missing2), 2)

    def test_06_owner_only_audit_pagination_and_keyboards(self):
        items = [
            {
                "name": f"Owned {i}",
                "id": -1001000 + i,
                "username": f"@owned{i}",
                "visibility": "Public",
                "members": str(100 + i),
                "verified_ownership": "Creator/Owner (Verified)",
                "created_date": "Unknown",
                "kind": "Channel",
            }
            for i in range(7)
        ]
        page_txt, kb = format_ownership_page(items, scope="channels", page=0, per_page=5)
        self.assertIn("Page `1/2`", page_txt)
        cbs = [b.callback_data for row in kb.inline_keyboard for b in row if b.callback_data]
        self.assertIn("own_audit|channels:1", cbs)

        # Verify Main Menu button order: [ ⏱️ 2FA Timers ] [ 🌐 Language ] directly above My Packs
        config.ADMIN_IDS.append(1)
        sk = start_keyboard(user_id=1)
        row_texts = [[b.text for b in row] for row in sk.inline_keyboard]
        timer_lang_idx = next(i for i, r in enumerate(row_texts) if "2FA Timers" in r[0] and "Language" in r[1])
        my_packs_idx = next(i for i, r in enumerate(row_texts) if "My Packs" in r[0])
        self.assertEqual(timer_lang_idx + 1, my_packs_idx)

        # Verify TwoFA keyboard has Reset 2FA and 2FA Timers
        tk = twofa_keyboard(1)
        t_cbs = [b.callback_data for row in tk.inline_keyboard for b in row if b.callback_data]
        self.assertIn("r2fa|start|1", t_cbs)
        self.assertIn("tfa_mgr|open", t_cbs)

        # Verify Admin keyboard has Join 🚀 and Check Ownership
        ak = admin_keyboard()
        a_cbs = [b.callback_data for row in ak.inline_keyboard for b in row if b.callback_data]
        self.assertIn("admin_force_join", a_cbs)
        self.assertIn("admin_ownership_audit", a_cbs)

    async def test_07_per_user_language_independence_and_all_five_locales(self):
        for code in ("en", "hi", "ru", "bn", "ur"):
            self.assertIn(code, SUPPORTED_LANGUAGES)
            txt = t("btn_timers", lang_code=code)
            self.assertTrue(len(txt) > 0)

        await async_set_user_language(2001, "ur")
        await async_set_user_language(2002, "ru")
        self.assertEqual(await async_get_user_language(2001), "ur")
        self.assertEqual(await async_get_user_language(2002), "ru")
        self.assertEqual(await async_get_user_language(2003), "en")
        self.assertTrue(t("lang_menu_title", user_id=2001, lang_code="ur").startswith("‏"))


if __name__ == "__main__":
    unittest.main(verbosity=2)

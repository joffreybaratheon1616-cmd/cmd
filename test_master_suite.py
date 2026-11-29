import asyncio
import json
import os
import tempfile
import time
import unittest
from unittest.mock import AsyncMock, MagicMock

os.environ.setdefault("API_ID", "123456")
os.environ.setdefault("API_HASH", "0123456789abcdef0123456789abcdef")
os.environ.setdefault("BOT_TOKEN", "000000000:TEST_PLACEHOLDER_TOKEN_VALUE")
os.environ.setdefault("MONGODB_URI", "mongodb://127.0.0.1:27017")
os.environ.setdefault("MONGODB_DATABASE", "newpvt_test_db")

import config
from mongo_db import (
    COLLECTIONS,
    async_cancel_timer,
    async_get_force_join_config,
    async_get_user_language,
    async_list_timers,
    async_load_meta,
    async_save_force_join_config,
    async_save_meta,
    async_set_user_language,
    async_upsert_timer,
    mongo_manager,
)
from migrate_to_mongodb import rollback_migration_async, run_migration_async
from session_core import validate_strict_otp
from features_extended import (
    _format_remaining,
    build_force_join_prompt_keyboard,
    format_ownership_page,
    initiate_official_2fa_reset,
    list_pack_accounts_masked,
    refresh_all_timers_for_user,
    run_owner_only_audit_across_sessions,
    verify_user_joined_targets,
)
from i18n import SUPPORTED_LANGUAGES, t


class TestMasterRequirements(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        # Reset test collection rows if using test harness client
        db = getattr(mongo_manager, "_db", None)
        if isinstance(db, dict):
            for col in db.values():
                if hasattr(col, "_rows"):
                    col._rows.clear()
        await mongo_manager.initialize()

    async def asyncTearDown(self):
        await mongo_manager.close()

    async def test_01_db_collections_indexes_crud_atomic_id_and_no_snapshot_wipe(self):
        self.assertEqual(len(COLLECTIONS), 11)
        self.assertTrue(await mongo_manager.health_check())
        self.assertTrue(await mongo_manager.ensure_connected())

        with self.assertRaises(ValueError):
            await mongo_manager.upsert_one("packs", {"zip_id": 1}, {"zip_id": 1, "auth_key": b"secret"})

        await mongo_manager.upsert_one("users", {"user_id": 701}, {"user_id": 701, "username": "u701", "language": "en"})
        await mongo_manager.upsert_one("users", {"user_id": 701}, {"user_id": 701, "username": "u701_v2", "language": "hi"})
        found = await mongo_manager.find_many("users", {"user_id": 701})
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["username"], "u701_v2")

        await mongo_manager.update_one("users", {"user_id": 701}, {"language": "bn"})
        one = await mongo_manager.find_one("users", {"user_id": 701})
        self.assertEqual(one["language"], "bn")

        # Concurrent atomic pack ID allocation
        ids = await asyncio.gather(*(mongo_manager.allocate_next_zip_id() for _ in range(5)))
        self.assertEqual(len(set(ids)), 5)

        # Snapshot save must NOT delete packs missing from snapshot
        await mongo_manager.upsert_one("packs", {"zip_id": 88}, {"zip_id": 88, "name": "KeepPack", "owner_id": 701})
        await async_save_meta({"zips": {}, "users": {}, "user_settings": {}, "announcement": ""})
        still_there = await mongo_manager.find_one("packs", {"zip_id": 88})
        self.assertIsNotNone(still_there)

        await mongo_manager.delete_one("users", {"user_id": 701})
        await mongo_manager.delete_one("packs", {"zip_id": 88})

    async def test_02_migration_idempotence_and_full_rollback(self):
        with tempfile.TemporaryDirectory() as td:
            reg_p = os.path.join(td, "registry.json")
            bak_d = os.path.join(td, "backups")
            legacy = {
                "next_zip_id": 5,
                "zips": {"4": {"name": "LegacyPack", "owner_id": 300, "original_name": "p4.zip"}},
                "accounts": [{"zip_id": 4, "phone": "+919999999999", "status": "active"}],
                "users": {"300": {"id": 300, "username": "leg_user", "language": "ru"}},
                "user_settings": {"300": {"language": "ru"}},
                "twofa_timers": [{"timer_id": "tfa_300_4_0", "user_id": 300, "zip_id": 4, "phone_masked": "+91******99", "status": "pending"}],
                "force_join": {"enabled": True, "channels": ["@ch1"], "groups": []},
                "admins": [300],
            }
            with open(reg_p, "w", encoding="utf-8") as f:
                json.dump(legacy, f)

            r1 = await run_migration_async(reg_p, bak_d)
            self.assertTrue(r1["verified"])
            self.assertEqual(r1["migrated_counts"]["packs"], 1)

            # Re-run idempotently
            r2 = await run_migration_async(reg_p, bak_d)
            self.assertTrue(r2["verified"])

            # Mutate JSON & roll back both JSON and migrated MongoDB state
            with open(reg_p, "w", encoding="utf-8") as f:
                json.dump({"next_zip_id": 1, "zips": {}}, f)
            self.assertTrue(await rollback_migration_async(r1["backup_path"], reg_p))
            with open(reg_p, "r", encoding="utf-8") as f:
                restored = json.load(f)
            self.assertEqual(restored["next_zip_id"], 5)
            self.assertIsNone(await mongo_manager.find_one("packs", {"zip_id": 4}))

    async def test_03_reset_2fa_and_timer_lifecycle(self):
        with tempfile.TemporaryDirectory() as td:
            p_dir = os.path.join(config.PACKS_DIR, "zip_901", "sessions")
            os.makedirs(p_dir, exist_ok=True)
            s1 = os.path.join(p_dir, "15550001111.session")
            s2 = os.path.join(p_dir, "15550002222.session")
            with open(s1, "wb") as _f1:
                _f1.write(b"dummy")
            with open(s2, "wb") as _f2:
                _f2.write(b"dummy")

            masked_list = list_pack_accounts_masked(901)
            self.assertEqual(len(masked_list), 2)
            self.assertNotIn("15550001111", masked_list[0]["phone_masked"])

            # Invalid/unauthenticated session does not fabricate reset confirmation
            res = await initiate_official_2fa_reset(s1, user_id=555, zip_id=901, account_index=0)
            self.assertFalse(res["confirmed"])

            # Timer creation, non-premature eligibility check, independent refresh, and cancellation
            past_unverified_ts = time.time() - 500
            await async_upsert_timer({
                "timer_id": "tfa_555_901_0_+15******11",
                "user_id": 555,
                "zip_id": 901,
                "account_index": 0,
                "session_file": "15550001111.session",
                "phone_masked": "+15******11",
                "requested_at": time.time() - 1000,
                "eligible_at": past_unverified_ts,
                "verified_eligibility": False,
                "status": "pending",
            })
            _, summary = await refresh_all_timers_for_user(555)
            self.assertEqual(summary["checked"], 1)
            self.assertEqual(summary["eligible"], 0)
            self.assertGreater(_format_remaining(time.time() + 600).__len__(), 0)

            cancelled = await async_cancel_timer("tfa_555_901_0_+15******11", 555)
            self.assertEqual(cancelled["status"], "cancelled")
            timers = await async_list_timers(555)
            self.assertEqual(timers[0]["status"], "cancelled")

    async def test_04_force_join_membership_and_private_invite(self):
        cfg = {"enabled": True, "channels": ["@req_ch", "https://t.me/+PrivateHash123"], "groups": ["@req_grp"]}
        await async_save_force_join_config(cfg)
        loaded = await async_get_force_join_config()
        self.assertTrue(loaded["enabled"])

        kb = build_force_join_prompt_keyboard(loaded, user_id=88)
        self.assertTrue(any(b.callback_data == "fj_verify|check" for row in kb.inline_keyboard for b in row))

        # Restricted member must be treated as not joined
        restricted_member = MagicMock()
        restricted_member.status = "restricted"
        restricted_member.is_restricted = True
        client = MagicMock()
        client.get_chat_member = AsyncMock(return_value=restricted_member)
        ok, missing = await verify_user_joined_targets(client, 88, loaded)
        self.assertFalse(ok)
        self.assertEqual(len(missing), 3)

    async def test_05_owner_only_audit_multi_session_resilience(self):
        items, meta = await run_owner_only_audit_across_sessions(["/nonexistent/a.session", "/nonexistent/b.session"], scope="both")
        self.assertEqual(items, [])
        self.assertEqual(meta["sessions_scanned"], 2)
        page_txt, _ = format_ownership_page([], scope="both", page=0)
        self.assertIn("Owner-Only Audit", page_txt)

    def test_06_otp_validation_rules(self):
        self.assertEqual(validate_strict_otp("012345"), (True, "012345", "ok"))
        self.assertEqual(validate_strict_otp("12345"), (True, "12345", "ok"))
        self.assertEqual(validate_strict_otp("1234", set()), (False, "", "invalid"))
        self.assertEqual(validate_strict_otp("1234567", set()), (False, "", "invalid"))
        self.assertEqual(validate_strict_otp("123-456", set()), (False, "", "invalid"))
        self.assertEqual(validate_strict_otp("12345", {"12345"}), (False, "", "reused"))
        self.assertEqual(validate_strict_otp("12345", set(), expires_at=time.time() - 10), (False, "", "expired"))

    async def test_07_languages_all_five_and_isolation(self):
        for code in ("en", "hi", "ru", "bn", "ur"):
            self.assertIn(code, SUPPORTED_LANGUAGES)
            self.assertTrue(len(t("btn_timers", lang_code=code)) > 0)
        await async_set_user_language(401, "hi")
        await async_set_user_language(402, "bn")
        self.assertEqual(await async_get_user_language(401), "hi")
        self.assertEqual(await async_get_user_language(402), "bn")
        self.assertEqual(await async_get_user_language(403), "en")


if __name__ == "__main__":
    unittest.main(verbosity=2)

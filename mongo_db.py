# ==============================================================================
# Private Session Manager — Centralized Asynchronous MongoDB Database Layer
# ==============================================================================
# Authoritative persistent database backend using MONGODB_URI and MONGODB_DATABASE.
# Raw Telegram session files remain on disk under accstore_data/packs/.
# Never stores raw session files or authentication keys in MongoDB.
# ==============================================================================

import asyncio
import logging
import os
from datetime import datetime, timezone
from typing import Any, Callable, Coroutine, Dict, List, Optional

from motor.motor_asyncio import AsyncIOMotorClient
from pymongo import ASCENDING, DESCENDING, IndexModel
from pymongo.errors import DuplicateKeyError, PyMongoError

logger = logging.getLogger("MongoDBLayer")

COLLECTIONS = (
    "users",
    "packs",
    "accounts",
    "twofa_timers",
    "mail_settings",
    "force_join",
    "admin_settings",
    "audit_logs",
    "ownership_audits",
    "user_settings",
    "application_settings",
)

FORBIDDEN_SESSION_KEYS = frozenset({
    "auth_key",
    "raw_session_bytes",
    "session_blob",
    "session_string",
    "pyrogram_string",
    "telethon_string",
})


class MongoDatabaseManager:
    """Centralized asynchronous MongoDB manager on the main application event loop."""

    def __init__(self):
        self._client: Optional[AsyncIOMotorClient] = None
        self._db: Optional[Any] = None
        self._connected: bool = False
        self._uri: str = ""
        self._db_name: str = ""
        self._lock = asyncio.Lock()
        self._id_alloc_lock = asyncio.Lock()

    @property
    def is_connected(self) -> bool:
        return bool(self._connected and self._client is not None and self._db is not None)

    @property
    def database_name(self) -> str:
        return self._db_name or os.getenv("MONGODB_DATABASE", "newpvt_session_manager")

    def get_collection(self, name: str):
        if name not in COLLECTIONS:
            raise ValueError(f"Unknown MongoDB collection: {name}")
        if self._db is None:
            raise RuntimeError("MongoDB database is not initialized")
        return self._db[name]

    async def initialize(
        self,
        uri: Optional[str] = None,
        db_name: Optional[str] = None,
        force_reconnect: bool = False,
    ) -> bool:
        async with self._lock:
            resolved_uri = (uri if uri is not None else os.getenv("MONGODB_URI", "")).strip()
            resolved_db = (
                db_name if db_name is not None else os.getenv("MONGODB_DATABASE", "newpvt_session_manager")
            ).strip()
            if not resolved_uri:
                raise RuntimeError("MONGODB_URI is required for MongoDB persistence")
            if not resolved_db:
                resolved_db = "newpvt_session_manager"

            self._uri = resolved_uri
            self._db_name = resolved_db

            if self._client is not None and self._db is not None and not force_reconnect:
                if await self.health_check():
                    self._connected = True
                    return True

            await self._close_client_unlocked()
            try:
                client = AsyncIOMotorClient(
                    resolved_uri,
                    serverSelectionTimeoutMS=5000,
                    connectTimeoutMS=5000,
                    socketTimeoutMS=15000,
                    retryWrites=True,
                    retryReads=True,
                )
                db = client[resolved_db]
                await client.admin.command("ping")
                self._client = client
                self._db = db
                self._connected = True
                await self.ensure_indexes()
                return True
            except Exception as exc:
                self._connected = False
                await self._close_client_unlocked()
                logger.error(f"[MongoDB] Initialization failed: {type(exc).__name__}: {exc}")
                raise RuntimeError(f"Failed to initialize MongoDB: {type(exc).__name__}: {exc}") from exc

    async def health_check(self) -> bool:
        if self._client is None or self._db is None:
            self._connected = False
            return False
        try:
            await self._client.admin.command("ping")
            self._connected = True
            return True
        except Exception:
            self._connected = False
            return False

    async def ensure_connected(self) -> bool:
        if self._client is not None and self._db is not None and await self.health_check():
            return True
        return await self.initialize(self._uri or None, self._db_name or None, force_reconnect=True)

    async def _close_client_unlocked(self):
        if self._client is not None:
            try:
                self._client.close()
            except Exception:
                pass
            self._client = None
            self._db = None
        self._connected = False

    async def close(self):
        async with self._lock:
            await self._close_client_unlocked()

    async def ensure_indexes(self):
        if self._db is None:
            raise RuntimeError("Cannot create indexes before MongoDB database is initialized")
        index_specs = {
            "users": [
                IndexModel([("user_id", ASCENDING)], unique=True, sparse=True),
                IndexModel([("username_lower", ASCENDING)]),
            ],
            "packs": [
                IndexModel([("zip_id", ASCENDING)], unique=True),
                IndexModel([("owner_id", ASCENDING)]),
                IndexModel([("file_hash", ASCENDING)]),
            ],
            "accounts": [
                IndexModel([("zip_id", ASCENDING), ("phone", ASCENDING)], unique=True, sparse=True),
                IndexModel([("zip_id", ASCENDING)]),
            ],
            "twofa_timers": [
                IndexModel([("timer_id", ASCENDING)], unique=True),
                IndexModel([("user_id", ASCENDING), ("phone_masked", ASCENDING), ("status", ASCENDING)]),
            ],
            "mail_settings": [
                IndexModel([("user_id", ASCENDING)], unique=True),
            ],
            "force_join": [
                IndexModel([("config_key", ASCENDING)], unique=True),
            ],
            "admin_settings": [
                IndexModel([("setting_key", ASCENDING)], unique=True),
            ],
            "audit_logs": [
                IndexModel([("created_at", DESCENDING)]),
            ],
            "ownership_audits": [
                IndexModel([("created_at", DESCENDING)]),
            ],
            "user_settings": [
                IndexModel([("user_id", ASCENDING)], unique=True),
            ],
            "application_settings": [
                IndexModel([("setting_key", ASCENDING)], unique=True),
            ],
        }
        for col_name, models in index_specs.items():
            await self._db[col_name].create_indexes(models)

    @staticmethod
    def _validate_document(doc: Dict[str, Any]) -> Dict[str, Any]:
        if not isinstance(doc, dict):
            raise ValueError("Document must be a dictionary")
        for key in FORBIDDEN_SESSION_KEYS:
            if key in doc:
                raise ValueError(f"Refusing to store forbidden session/auth field '{key}' in MongoDB")
        clean = {k: v for k, v in doc.items() if k != "_id"}
        clean.setdefault("updated_at", datetime.now(timezone.utc).isoformat())
        return clean

    async def upsert_one(
        self,
        collection_name: str,
        filter_query: Dict[str, Any],
        doc: Dict[str, Any],
        session: Any = None,
    ) -> Dict[str, Any]:
        col = self.get_collection(collection_name)
        validated = self._validate_document(doc)
        if session is None:
            await self.ensure_connected()
            col = self.get_collection(collection_name)
        now_iso = datetime.now(timezone.utc).isoformat()
        try:
            res = await col.find_one_and_update(
                filter_query,
                {"$set": validated, "$setOnInsert": {"created_at": now_iso}},
                upsert=True,
                return_document=True,
                session=session,
            )
            return {k: v for k, v in (res or validated).items() if k != "_id"}
        except DuplicateKeyError:
            res = await col.find_one(filter_query, session=session)
            return {k: v for k, v in (res or validated).items() if k != "_id"}
        except PyMongoError as exc:
            logger.error(f"[MongoDB] upsert_one failed on {collection_name}: {type(exc).__name__}")
            raise

    async def find_one(
        self,
        collection_name: str,
        filter_query: Dict[str, Any],
        session: Any = None,
    ) -> Optional[Dict[str, Any]]:
        col = self.get_collection(collection_name)
        if session is None:
            await self.ensure_connected()
            col = self.get_collection(collection_name)
        doc = await col.find_one(filter_query, session=session)
        if doc:
            return {k: v for k, v in doc.items() if k != "_id"}
        return None

    async def find_many(
        self,
        collection_name: str,
        filter_query: Optional[Dict[str, Any]] = None,
        limit: int = 0,
        session: Any = None,
    ) -> List[Dict[str, Any]]:
        query = filter_query or {}
        col = self.get_collection(collection_name)
        if session is None:
            await self.ensure_connected()
            col = self.get_collection(collection_name)
        cursor = col.find(query, session=session)
        if limit > 0:
            cursor = cursor.limit(limit)
        docs = await cursor.to_list(length=limit if limit > 0 else 10000)
        return [{k: v for k, v in d.items() if k != "_id"} for d in docs]

    async def update_one(
        self,
        collection_name: str,
        filter_query: Dict[str, Any],
        update_fields: Dict[str, Any],
        session: Any = None,
    ) -> int:
        col = self.get_collection(collection_name)
        clean_update = self._validate_document(update_fields)
        if session is None:
            await self.ensure_connected()
            col = self.get_collection(collection_name)
        res = await col.update_one(filter_query, {"$set": clean_update}, session=session)
        return int(res.modified_count + res.matched_count)

    async def delete_one(
        self,
        collection_name: str,
        filter_query: Dict[str, Any],
        session: Any = None,
    ) -> int:
        col = self.get_collection(collection_name)
        if session is None:
            await self.ensure_connected()
            col = self.get_collection(collection_name)
        res = await col.delete_one(filter_query, session=session)
        return int(res.deleted_count)

    async def allocate_next_zip_id(self) -> int:
        """Atomically allocate and return the next integer pack ID in MongoDB."""
        await self.ensure_connected()
        async with self._id_alloc_lock:
            col = self.get_collection("application_settings")
            packs_col = self.get_collection("packs")
            max_existing = 0
            existing_packs = await packs_col.find({}, {"zip_id": 1}).to_list(length=10000)
            for p in existing_packs:
                zid = p.get("zip_id")
                if isinstance(zid, int) and zid > max_existing:
                    max_existing = zid
                elif isinstance(zid, str) and zid.isdigit() and int(zid) > max_existing:
                    max_existing = int(zid)

            current = await col.find_one({"setting_key": "global_state"})
            seed_val = max(max_existing + 1, int((current or {}).get("next_zip_id") or 1))
            await col.update_one(
                {"setting_key": "global_state"},
                {"$setOnInsert": {"setting_key": "global_state", "next_zip_id": seed_val, "announcement": ""}},
                upsert=True,
            )
            updated = await col.find_one_and_update(
                {"setting_key": "global_state"},
                {"$inc": {"next_zip_id": 1}},
                return_document=True,
            )
            allocated = int((updated or {}).get("next_zip_id") or (seed_val + 1)) - 1
            return max(1, allocated)

    async def run_in_transaction(self, coro_fn: Callable[[Any], Coroutine[Any, Any, Any]]):
        """Execute coro_fn once inside a transaction when available; never re-run callback after transaction error."""
        await self.ensure_connected()
        if self._client is None:
            return await coro_fn(None)
        try:
            async with await self._client.start_session() as session:
                async with session.start_transaction():
                    return await coro_fn(session)
        except Exception as tx_exc:
            # If transactions are unsupported (e.g. standalone mongod without replica set), run once without transaction
            err_msg = str(tx_exc).lower()
            if "transaction numbers are only allowed on a replica set member or mongos" in err_msg:
                return await coro_fn(None)
            raise


mongo_manager = MongoDatabaseManager()


def run_blocking_mongo(coro: Coroutine[Any, Any, Any]):
    """Run a MongoDB coroutine outside an active event loop (e.g., CLI or synchronous test setup)."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    raise RuntimeError("Synchronous MongoDB wrapper cannot run inside an active asyncio event loop; await the async helper instead.")


async def async_load_meta() -> Dict[str, Any]:
    await mongo_manager.ensure_connected()
    users_docs = await mongo_manager.find_many("users")
    packs_docs = await mongo_manager.find_many("packs")
    settings_docs = await mongo_manager.find_many("user_settings")
    mail_docs = await mongo_manager.find_many("mail_settings")
    app_set = await mongo_manager.find_one("application_settings", {"setting_key": "global_state"}) or {}
    admin_set = await mongo_manager.find_one("admin_settings", {"setting_key": "access_control"}) or {}

    users_map: Dict[str, Any] = {}
    for u in users_docs:
        uid = str(u.get("user_id", u.get("id", "")))
        if uid:
            users_map[uid] = dict(u)

    zips_map: Dict[str, Any] = {}
    max_id = 0
    for p in packs_docs:
        zid = str(p.get("zip_id", ""))
        if zid:
            rec = dict(p)
            if "name" not in rec and rec.get("original_name"):
                rec["name"] = rec["original_name"]
            zips_map[zid] = rec
            if zid.isdigit():
                max_id = max(max_id, int(zid))

    user_settings_map: Dict[str, Any] = {}
    for s in settings_docs:
        uid = str(s.get("user_id", ""))
        if uid:
            user_settings_map[uid] = dict(s)

    mail_vault_map: Dict[str, Any] = {}
    for m in mail_docs:
        uid = str(m.get("user_id", ""))
        if uid:
            mail_vault_map[uid] = dict(m)

    next_zip_id = int(app_set.get("next_zip_id") or (max_id + 1))
    if next_zip_id <= max_id:
        next_zip_id = max_id + 1

    return {
        "next_zip_id": next_zip_id,
        "zips": zips_map,
        "user_settings": user_settings_map,
        "users": users_map,
        "user_mail_vault": mail_vault_map,
        "announcement": app_set.get("announcement", ""),
        "maintenance": bool(admin_set.get("maintenance", False)),
        "whitelist": bool(admin_set.get("whitelist", False)),
        "admins": list(admin_set.get("admins", [])),
        "banned_users": list(admin_set.get("banned_users", [])),
    }


async def async_save_meta(meta: Dict[str, Any]):
    """Targeted MongoDB upsert for registry fields; never deletes packs absent from a snapshot."""
    await mongo_manager.ensure_connected()
    zips_map = meta.get("zips") or {}
    max_id = 0
    for zid_str, rec in zips_map.items():
        if str(zid_str).isdigit():
            max_id = max(max_id, int(zid_str))
        doc = dict(rec)
        doc["zip_id"] = int(zid_str) if str(zid_str).isdigit() else zid_str
        await mongo_manager.upsert_one("packs", {"zip_id": doc["zip_id"]}, doc)

    users_map = meta.get("users") or {}
    if isinstance(users_map, dict):
        for uid_str, udoc in users_map.items():
            if isinstance(udoc, dict):
                clean_u = dict(udoc)
                clean_u["user_id"] = int(uid_str) if str(uid_str).isdigit() else uid_str
                await mongo_manager.upsert_one("users", {"user_id": clean_u["user_id"]}, clean_u)

    settings_map = meta.get("user_settings") or {}
    if isinstance(settings_map, dict):
        for uid_str, sdoc in settings_map.items():
            if isinstance(sdoc, dict):
                clean_s = dict(sdoc)
                clean_s["user_id"] = int(uid_str) if str(uid_str).isdigit() else uid_str
                await mongo_manager.upsert_one("user_settings", {"user_id": clean_s["user_id"]}, clean_s)

    mail_vault = meta.get("user_mail_vault") or {}
    if isinstance(mail_vault, dict):
        for uid_str, mdoc in mail_vault.items():
            if isinstance(mdoc, dict):
                clean_m = dict(mdoc)
                clean_m["user_id"] = int(uid_str) if str(uid_str).isdigit() else uid_str
                await mongo_manager.upsert_one("mail_settings", {"user_id": clean_m["user_id"]}, clean_m)

    existing_app = await mongo_manager.find_one("application_settings", {"setting_key": "global_state"}) or {}
    current_next = int(existing_app.get("next_zip_id") or 1)
    requested_next = int(meta.get("next_zip_id") or (max_id + 1))
    final_next_zip_id = max(current_next, requested_next, max_id + 1)

    await mongo_manager.upsert_one(
        "application_settings",
        {"setting_key": "global_state"},
        {
            "setting_key": "global_state",
            "next_zip_id": final_next_zip_id,
            "announcement": meta.get("announcement", existing_app.get("announcement", "")),
        },
    )
    await mongo_manager.upsert_one(
        "admin_settings",
        {"setting_key": "access_control"},
        {
            "setting_key": "access_control",
            "maintenance": bool(meta.get("maintenance", False)),
            "whitelist": bool(meta.get("whitelist", False)),
            "admins": list(meta.get("admins", [])),
            "banned_users": list(meta.get("banned_users", [])),
        },
    )


async def async_delete_pack(zip_id: int) -> int:
    """Explicitly delete a single pack record by zip_id."""
    zid_val = int(zip_id) if str(zip_id).isdigit() else zip_id
    return await mongo_manager.delete_one("packs", {"zip_id": zid_val})


def load_meta() -> Dict[str, Any]:
    return run_blocking_mongo(async_load_meta())


def save_meta(meta: Dict[str, Any]):
    return run_blocking_mongo(async_save_meta(meta))


def mask_email(email_str: Optional[str]) -> str:
    if not email_str or "@" not in email_str:
        return "None"
    local, domain = email_str.split("@", 1)
    if len(local) <= 2:
        masked_local = local[0] + "*" * max(1, len(local) - 1)
    else:
        masked_local = local[0] + "*" * (len(local) - 2) + local[-1]
    return f"{masked_local}@{domain}"


def mask_phone(phone_str: Optional[str]) -> str:
    digits = "".join(ch for ch in str(phone_str or "") if ch.isdigit())
    if not digits:
        return "Unknown"
    if len(digits) <= 4:
        return "+" + "*" * len(digits)
    return f"+{digits[:2]}{'*' * max(2, len(digits) - 4)}{digits[-2:]}"


async def async_set_user_language(user_id: int, lang_code: str) -> str:
    supported = {"en", "hi", "ru", "bn", "ur"}
    code = (lang_code or "en").lower().strip()
    if code not in supported:
        code = "en"
    await mongo_manager.upsert_one(
        "user_settings",
        {"user_id": int(user_id)},
        {"user_id": int(user_id), "language": code},
    )
    await mongo_manager.upsert_one(
        "users",
        {"user_id": int(user_id)},
        {"user_id": int(user_id), "language": code},
    )
    return code


async def async_get_user_language(user_id: int) -> str:
    doc = await mongo_manager.find_one("user_settings", {"user_id": int(user_id)})
    if doc and doc.get("language"):
        return str(doc["language"]).lower()
    udoc = await mongo_manager.find_one("users", {"user_id": int(user_id)})
    if udoc and udoc.get("language"):
        return str(udoc["language"]).lower()
    return "en"


def get_user_language_sync(user_id: int) -> str:
    try:
        return run_blocking_mongo(async_get_user_language(int(user_id)))
    except RuntimeError:
        return "en"


def set_user_language_sync(user_id: int, lang_code: str) -> str:
    return run_blocking_mongo(async_set_user_language(int(user_id), lang_code))


async def async_upsert_timer(timer_doc: Dict[str, Any]) -> Dict[str, Any]:
    timer_id = timer_doc.get("timer_id")
    if not timer_id:
        uid = timer_doc.get("user_id", 0)
        zid = timer_doc.get("zip_id", 0)
        phone = "".join(ch for ch in str(timer_doc.get("phone", "unknown")) if ch.isdigit()) or "unknown"
        timer_id = f"tfa_{uid}_{zid}_{phone}"
        timer_doc["timer_id"] = timer_id
    timer_doc["phone_masked"] = mask_phone(timer_doc.get("phone_masked") or timer_doc.get("phone", ""))
    timer_doc.setdefault("created_at", datetime.now(timezone.utc).isoformat())
    return await mongo_manager.upsert_one("twofa_timers", {"timer_id": timer_id}, timer_doc)


async def async_get_timer(timer_id: str) -> Optional[Dict[str, Any]]:
    return await mongo_manager.find_one("twofa_timers", {"timer_id": str(timer_id)})


async def async_list_timers(user_id: Optional[int] = None) -> List[Dict[str, Any]]:
    query = {"user_id": int(user_id)} if user_id is not None else {}
    return await mongo_manager.find_many("twofa_timers", query)


async def async_cancel_timer(timer_id: str, user_id: int) -> Optional[Dict[str, Any]]:
    existing = await async_get_timer(timer_id)
    if not existing or int(existing.get("user_id", -1)) != int(user_id):
        return None
    existing["status"] = "cancelled"
    existing["cancelled_at"] = datetime.now(timezone.utc).isoformat()
    existing["last_check_status"] = "Cancelled by User"
    return await mongo_manager.upsert_one("twofa_timers", {"timer_id": existing["timer_id"]}, existing)


async def async_get_force_join_config() -> Dict[str, Any]:
    doc = await mongo_manager.find_one("force_join", {"config_key": "default"})
    if not doc:
        return {
            "config_key": "default",
            "enabled": False,
            "channels": [],
            "groups": [],
        }
    return {
        "config_key": "default",
        "enabled": bool(doc.get("enabled", False)),
        "channels": list(doc.get("channels", [])),
        "groups": list(doc.get("groups", [])),
    }


async def async_save_force_join_config(cfg: Dict[str, Any]) -> Dict[str, Any]:
    clean = {
        "config_key": "default",
        "enabled": bool(cfg.get("enabled", False)),
        "channels": list(cfg.get("channels", [])),
        "groups": list(cfg.get("groups", [])),
    }
    return await mongo_manager.upsert_one("force_join", {"config_key": "default"}, clean)


async def async_record_audit_log(actor_id: int, action: str, details: Dict[str, Any]):
    entry = {
        "actor_id": int(actor_id),
        "action": str(action),
        "details": details,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    await mongo_manager.ensure_connected()
    col = mongo_manager.get_collection("audit_logs")
    await col.insert_one(entry)


async def async_record_ownership_audit(audit_doc: Dict[str, Any]):
    payload = dict(audit_doc)
    payload.setdefault("created_at", datetime.now(timezone.utc).isoformat())
    await mongo_manager.ensure_connected()
    col = mongo_manager.get_collection("ownership_audits")
    await col.insert_one(payload)

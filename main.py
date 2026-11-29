#!/usr/bin/env python3
"""
Private Session Manager — Main Application Entrypoint
"""

import asyncio
import logging
import os

try:
    import resource
    _soft, _hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (min(65536, _hard), _hard))
except Exception:
    pass

import config
import session_core
import operations
import handlers
import features_extended

from config import *
from session_core import *
from operations import *
from handlers import *
from features_extended import *
from mongo_db import mongo_manager, async_load_meta

for _m in (config, session_core, operations, handlers, features_extended):
    for _k, _v in vars(_m).items():
        if not _k.startswith("__"):
            globals()[_k] = _v

logger = logging.getLogger("MainRunner")


async def handle_health_check(_reader, writer):
    try:
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
        await writer.drain()
    except (ConnectionResetError, BrokenPipeError, OSError):
        pass
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


async def start_web_server():
    raw_port = os.environ.get("PORT", os.environ.get("SERVER_PORT", "8080"))
    try:
        port = int(raw_port)
    except (TypeError, ValueError) as exc:
        raise RuntimeError(f"Invalid PORT value: {raw_port!r}") from exc
    if not 1 <= port <= 65535:
        raise RuntimeError(f"PORT must be between 1 and 65535, got {port}")
    server = await asyncio.start_server(
        handle_health_check, "0.0.0.0", port, reuse_address=True
    )
    logger.info(f"Web health server listening on 0.0.0.0:{port}")
    return server


async def _start_telegram_client(max_attempts=10):
    delay = 3
    last_error = None
    for attempt in range(1, max_attempts + 1):
        try:
            logger.info(f"Starting Telegram client (attempt {attempt}/{max_attempts})...")
            await asyncio.wait_for(app.start(), timeout=90)
            logger.info("Telegram client started successfully.")
            return
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            last_error = exc
            logger.warning(f"Telegram startup attempt {attempt}/{max_attempts} failed: {type(exc).__name__}")
            try:
                if getattr(app, "is_connected", False) or getattr(app, "is_initialized", False):
                    await asyncio.wait_for(app.stop(), timeout=20)
            except Exception:
                pass
            if attempt < max_attempts:
                await asyncio.sleep(min(delay, 30))
                delay = min(delay * 2, 30)
    raise RuntimeError(
        f"Could not connect to Telegram after {max_attempts} attempts: {type(last_error).__name__}"
    ) from last_error


async def main_runner():
    global GLOBAL_ANNOUNCEMENT, MAINTENANCE_MODE, WHITELIST_MODE
    ensure_storage()
    # Initialize MongoDB first before starting handlers/client
    await mongo_manager.initialize()
    meta_startup = await async_load_meta()
    GLOBAL_ANNOUNCEMENT = meta_startup.get("announcement", "")
    MAINTENANCE_MODE = bool(meta_startup.get("maintenance", False))
    WHITELIST_MODE = bool(meta_startup.get("whitelist", False))
    for _adm in meta_startup.get("admins", []):
        if _adm not in ADMIN_IDS:
            ADMIN_IDS.append(_adm)

    app.loop = asyncio.get_running_loop()
    health_server = None
    watchdog_task = None
    try:
        health_server = await start_web_server()
        await _start_telegram_client()

        if ADMIN_IDS:
            for admin_id in ADMIN_IDS:
                try:
                    await app.send_message(
                        admin_id,
                        f"🟢 **Bot Online**\n\n{PLATFORM_NAME} is now active.",
                    )
                except Exception:
                    pass

        async def connection_watchdog():
            while True:
                await asyncio.sleep(30)
                try:
                    if not getattr(app, "is_connected", False):
                        await asyncio.wait_for(app.restart(), timeout=90)
                    else:
                        await asyncio.wait_for(app.get_me(), timeout=20)
                except asyncio.CancelledError:
                    raise
                except Exception:
                    pass

        watchdog_task = asyncio.create_task(connection_watchdog(), name="telegram-watchdog")
        import pyrogram
        await pyrogram.idle()
    finally:
        if watchdog_task:
            watchdog_task.cancel()
            await asyncio.gather(watchdog_task, return_exceptions=True)
        try:
            if getattr(app, "is_connected", False):
                await app.stop()
        except Exception:
            pass
        if health_server:
            health_server.close()
            await health_server.wait_closed()
        await mongo_manager.close()


if __name__ == "__main__":
    try:
        asyncio.run(main_runner())
    except KeyboardInterrupt:
        pass
    except Exception as exc:
        logger.error(f"Fatal startup/runtime error: {type(exc).__name__}: {exc}")
        raise SystemExit(1)

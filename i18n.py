# ==============================================================================
# Private Session Manager — Multi-Language Translation Engine
# ==============================================================================
# Supports English (en), Hindi (hi), Russian (ru), Bangla (bn), and Urdu (ur).
# Per-user language persisted in MongoDB; never uses a global language variable.
# ==============================================================================

import json
import os
from typing import Any, Dict

from mongo_db import (
    async_get_user_language,
    async_set_user_language,
    get_user_language_sync,
    set_user_language_sync,
)

SUPPORTED_LANGUAGES = {
    "en": {"code": "en", "name": "English", "button": "🇬🇧 English", "dir": "ltr"},
    "hi": {"code": "hi", "name": "हिन्दी", "button": "🇮🇳 हिन्दी", "dir": "ltr"},
    "ru": {"code": "ru", "name": "Русский", "button": "🇷🇺 Русский", "dir": "ltr"},
    "bn": {"code": "bn", "name": "বাংলা", "button": "🇧🇩 বাংলা", "dir": "ltr"},
    "ur": {"code": "ur", "name": "اردو", "button": "🇵🇰 اردو", "dir": "rtl"},
}

VALID_TIMER_STATES = (
    "pending",
    "eligible",
    "cancelled",
    "completed",
    "failed",
    "unknown",
    "unable_to_check",
)

_TRANSLATIONS_CACHE: Dict[str, Dict[str, Any]] = {}


def _load_locale_file(lang_code: str) -> Dict[str, Any]:
    code = (lang_code or "en").lower().strip()
    if code in _TRANSLATIONS_CACHE:
        return _TRANSLATIONS_CACHE[code]
    here = os.path.dirname(os.path.abspath(__file__))
    path = os.path.join(here, "translations", f"{code}.json")
    if not os.path.isfile(path) and code != "en":
        path = os.path.join(here, "translations", "en.json")
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception:
        data = {}
    _TRANSLATIONS_CACHE[code] = data
    return data


def get_lang_direction(lang_code: str) -> str:
    locale = _load_locale_file(lang_code)
    meta = locale.get("_meta", {})
    return meta.get("dir", SUPPORTED_LANGUAGES.get(lang_code, {}).get("dir", "ltr"))


def format_directional_text(text: str, lang_code: str) -> str:
    if get_lang_direction(lang_code) == "rtl" and text:
        return "‏" + text
    return text


def t(key: str, user_id: int = None, lang_code: str = None, **kwargs) -> str:
    code = lang_code
    if not code and user_id is not None:
        code = get_user_language_sync(int(user_id))
    code = (code or "en").lower().strip()
    if code not in SUPPORTED_LANGUAGES:
        code = "en"

    locale = _load_locale_file(code)
    en_locale = _load_locale_file("en")
    template = locale.get(key)
    if template is None:
        template = en_locale.get(key, key)
    if kwargs:
        try:
            template = template.format(**kwargs)
        except Exception:
            pass
    return format_directional_text(template, code)


async def async_t(key: str, user_id: int = None, lang_code: str = None, **kwargs) -> str:
    code = lang_code
    if not code and user_id is not None:
        code = await async_get_user_language(int(user_id))
    return t(key, user_id=None, lang_code=code, **kwargs)

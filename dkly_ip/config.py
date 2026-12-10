import json
import os
import shutil
import sys
import tempfile
import time
from contextlib import suppress

from .secret import SecretError, protect, unprotect


_WINDOWS = sys.platform == "win32"
KEY_DECRYPT_FAILED = "_api_key_decrypt_failed"
APP_DIR_NAME = "PureIP"
LEGACY_DIR_NAME = "dkly-ip-terminal"


def _base_config_root():
    return os.environ.get("APPDATA") or os.path.expanduser("~/.config")


def _migrate_legacy_dir(target):
    legacy = os.path.join(_base_config_root(), LEGACY_DIR_NAME)
    if os.path.exists(target) or not os.path.isdir(legacy):
        return
    with suppress(OSError):
        os.makedirs(target, exist_ok=True)
        for name in ("config.json", "history.json"):
            src = os.path.join(legacy, name)
            dst = os.path.join(target, name)
            if os.path.isfile(src) and not os.path.exists(dst):
                shutil.copy2(src, dst)


def config_dir():
    target = os.path.join(_base_config_root(), APP_DIR_NAME)
    _migrate_legacy_dir(target)
    return target


def config_path():
    return os.path.join(config_dir(), "config.json")


def history_path():
    return os.path.join(config_dir(), "history.json")


def _read_json(path, default):
    try:
        with open(path, "r", encoding="utf-8-sig") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return default
    return data if isinstance(data, type(default)) else default


def _write_json(path, data):
    directory = os.path.dirname(path)
    os.makedirs(directory, exist_ok=True)
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=directory,
                                         prefix=os.path.basename(path) + ".",
                                         suffix=".tmp", delete=False) as fh:
            temp_path = fh.name
            json.dump(data, fh, ensure_ascii=False, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(temp_path, path)
    finally:
        if temp_path is not None:
            with suppress(OSError):
                os.unlink(temp_path)


def load_config():
    cfg = _read_json(config_path(), {})
    cfg.pop(KEY_DECRYPT_FAILED, None)
    if not _WINDOWS:
        return cfg
    if "api_key_dpapi" in cfg:
        try:
            cfg["api_key"] = unprotect(cfg.pop("api_key_dpapi"))
        except SecretError:
            cfg["api_key"] = ""
            cfg[KEY_DECRYPT_FAILED] = True
    elif "api_key" in cfg:
        with suppress(OSError):
            save_config(cfg)
    return cfg


def save_config(cfg):
    data = dict(cfg)
    data.pop(KEY_DECRYPT_FAILED, None)
    if _WINDOWS:
        key = data.pop("api_key", None)
        data.pop("api_key_dpapi", None)
        if key:
            data["api_key_dpapi"] = protect(key)
    _write_json(config_path(), data)


MONITOR_INTERVALS = (0, 60, 300, 900)
THEME_NAMES = ("midnight", "snow", "violet", "carbon")


def global_hotkey_enabled(cfg) -> bool:
    return bool(cfg.get("global_hotkey", True))


def theme_name(cfg) -> str:
    value = cfg.get("theme", "midnight")
    return value if value in THEME_NAMES else "midnight"


def auto_check_self_enabled(cfg) -> bool:
    return bool(cfg.get("auto_check_self", True))


def monitor_interval_seconds(cfg) -> int:
    value = cfg.get("monitor_interval", 0)
    return value if type(value) is int and value in MONITOR_INTERVALS else 0


def alert_on_risk_enabled(cfg) -> bool:
    return bool(cfg.get("alert_on_risk", True))


def close_to_tray_enabled(cfg) -> bool:
    return bool(cfg.get("close_to_tray", False))


def web_guard_enabled(cfg) -> bool:
    return bool(cfg.get("web_guard_enabled", True))


def auto_shrink_orb_enabled(cfg) -> bool:
    return bool(cfg.get("auto_shrink_orb", True))


def onboarding_done(cfg) -> bool:
    return bool(cfg.get("onboarding_done", False))


def auto_check_update_enabled(cfg) -> bool:
    return bool(cfg.get("auto_check_update", True))


def autostart_minimized_enabled(cfg) -> bool:
    return bool(cfg.get("autostart_minimized", True))


def ignored_update_version(cfg) -> str:
    value = cfg.get("ignored_update_version")
    return str(value).strip() if isinstance(value, str) else ""


def load_history():
    return [item for item in _read_json(history_path(), [])
            if isinstance(item, dict) and isinstance(item.get("query"), str) and item["query"]]


def save_history(items):
    _write_json(history_path(), items)


def filter_history(items, keyword) -> list:
    """按查询内容或摘要过滤历史，保留原有顺序。"""
    term = keyword.strip().casefold()
    return [item for item in items if term in item["query"].casefold()
            or term in str(item.get("summary") or "").casefold()]


def add_history(items, query, kind, summary):
    """加入一条历史（去重、最新在前、最多 50 条）。"""
    query = (query or "").strip()
    if not query:
        return items
    items = [x for x in items if not (x.get("query") == query and x.get("kind") == kind)]
    items.insert(0, {"query": query, "kind": kind, "summary": summary,
                     "at": time.strftime("%Y-%m-%d %H:%M:%S")})
    return items[:50]

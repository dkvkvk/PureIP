import json
import os
import time


def config_dir():
    base = os.environ.get("APPDATA") or os.path.expanduser("~/.config")
    return os.path.join(base, "dkly-ip-terminal")


def config_path():
    return os.path.join(config_dir(), "config.json")


def load_config():
    try:
        with open(config_path(), "r", encoding="utf-8-sig") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_config(cfg):
    try:
        os.makedirs(config_dir(), exist_ok=True)
        with open(config_path(), "w", encoding="utf-8") as fh:
            json.dump(cfg, fh, ensure_ascii=False, indent=2)
    except Exception:
        pass


def history_path():
    return os.path.join(config_dir(), "history.json")


def load_history():
    try:
        with open(history_path(), "r", encoding="utf-8-sig") as fh:
            data = json.load(fh)
        return data if isinstance(data, list) else []
    except Exception:
        return []


def save_history(items):
    try:
        os.makedirs(config_dir(), exist_ok=True)
        with open(history_path(), "w", encoding="utf-8") as fh:
            json.dump(items, fh, ensure_ascii=False, indent=2)
    except Exception:
        pass


def add_history(items, query, kind, summary):
    """加入一条历史（去重、最新在前、最多 50 条）。"""
    query = (query or "").strip()
    if not query:
        return items
    items = [x for x in items if not (x.get("query") == query and x.get("kind") == kind)]
    items.insert(0, {"query": query, "kind": kind, "summary": summary,
                     "at": time.strftime("%Y-%m-%d %H:%M:%S")})
    return items[:50]

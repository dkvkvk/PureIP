import tkinter.font as tkfont


THEME_ORDER = ("midnight", "snow", "violet")

THEMES = {
    "midnight": {
        "name": "极光暗夜",
        "bg": "#0f172a",
        "card": "#1e293b",
        "card2": "#273549",
        "hover": "#334155",
        "tab_bg": "#162033",
        "accent_soft": "#172b46",
        "line": "#334155",
        "divider": "#2c3a4f",
        "fg": "#f1f5f9",
        "muted": "#94a3b8",
        "dim": "#64748b",
        "accent": "#38bdf8",
        "accent_fg": "#082f49",
        "green": "#10b981",
        "green_fg": "#34d399",
        "warn": "#f59e0b",
        "warn_fg": "#fbbf24",
        "red": "#f43f5e",
        "blue": "#38bdf8",
    },
    "snow": {
        "name": "云白极简",
        "bg": "#f1f5f9",
        "card": "#ffffff",
        "card2": "#f8fafc",
        "hover": "#e2e8f0",
        "tab_bg": "#e2e8f0",
        "accent_soft": "#eff6ff",
        "line": "#cbd5e1",
        "divider": "#e2e8f0",
        "fg": "#0f172a",
        "muted": "#475569",
        "dim": "#94a3b8",
        "accent": "#3b82f6",
        "accent_fg": "#ffffff",
        "green": "#10b981",
        "green_fg": "#059669",
        "warn": "#f59e0b",
        "warn_fg": "#d97706",
        "red": "#ef4444",
        "blue": "#2563eb",
    },
    "violet": {
        "name": "暮紫微光",
        "bg": "#13111c",
        "card": "#1e1b2e",
        "card2": "#2a2540",
        "hover": "#363052",
        "tab_bg": "#191627",
        "accent_soft": "#282042",
        "line": "#3b3459",
        "divider": "#2f2947",
        "fg": "#f3f0ff",
        "muted": "#a79ec9",
        "dim": "#706694",
        "accent": "#a78bfa",
        "accent_fg": "#1e1033",
        "green": "#10b981",
        "green_fg": "#34d399",
        "warn": "#f59e0b",
        "warn_fg": "#fbbf24",
        "red": "#fb7185",
        "blue": "#60a5fa",
    },
}


def get_theme(name) -> dict:
    return THEMES.get(name) or THEMES["midnight"]


def next_theme(name) -> str:
    try:
        idx = THEME_ORDER.index(name)
    except ValueError:
        return THEME_ORDER[0]
    return THEME_ORDER[(idx + 1) % len(THEME_ORDER)]


# 兼容旧模块直接导入常量（默认映射到极光暗夜）
_DEFAULT = THEMES["midnight"]
BG = _DEFAULT["bg"]
CARD = _DEFAULT["card"]
CARD2 = _DEFAULT["card2"]
LINE = _DEFAULT["line"]
DIVIDER = _DEFAULT["divider"]
FG = _DEFAULT["fg"]
MUTED = _DEFAULT["muted"]
DIM = _DEFAULT["dim"]
ACCENT = _DEFAULT["accent"]
GREEN = _DEFAULT["green"]
GREEN_FG = _DEFAULT["green_fg"]
RED = _DEFAULT["red"]
BLUE = _DEFAULT["blue"]


def font_factory(root):
    try:
        families = set(tkfont.families(root))
    except Exception:
        families = set()

    def make_font(family, size, weight="normal"):
        if family not in families:
            family = "Segoe UI" if family != "Consolas" else "Courier New"
        return tkfont.Font(root=root, family=family, size=size, weight=weight)

    return make_font

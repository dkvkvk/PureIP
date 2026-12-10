"""PureIP Gradient Tech Minimalism 统一设计系统（色板、语义状态与字体工厂）。"""

import tkinter.font as tkfont


THEME_ORDER = ("midnight", "snow", "violet", "carbon")

# Open Orbit 品牌与语义渐变端点
BRAND_GRADIENT = ("#46DCF6", "#05BCA8")
STATUS_GRADIENTS = {
    "clean": ("#52E58C", "#09A965"),
    "warn": ("#FCD34D", "#F59E0B"),
    "risk": ("#FB7185", "#E11D48"),
    "busy": ("#60A5FA", "#2563EB"),
    "idle": ("#94A3B8", "#64748B"),
}

THEMES = {
    "midnight": {
        "name": "极光暗夜",
        "bg": "#0B0F17",
        "card": "#131924",
        "card2": "#1A2232",
        "hover": "#232D42",
        "tab_bg": "#0B0F17",
        "accent_soft": "#0F2933",
        "line": "#222B3D",
        "divider": "#1E2636",
        "fg": "#F8FAFC",
        "muted": "#94A3B8",
        "dim": "#64748B",
        "accent": "#06B6D4",
        "accent_hover": "#22D3EE",
        "accent_fg": "#042F2E",
        "brand_start": "#46DCF6",
        "brand_end": "#05BCA8",
        "green": "#10B981",
        "green_fg": "#34D399",
        "warn": "#F59E0B",
        "warn_fg": "#FBBF24",
        "red": "#F43F5E",
        "blue": "#38BDF8",
    },
    "snow": {
        "name": "云白极简",
        "bg": "#F8FAFC",
        "card": "#FFFFFF",
        "card2": "#F1F5F9",
        "hover": "#E2E8F0",
        "tab_bg": "#F8FAFC",
        "accent_soft": "#ECFEFF",
        "line": "#E2E8F0",
        "divider": "#E2E8F0",
        "fg": "#0F172A",
        "muted": "#475569",
        "dim": "#94A3B8",
        "accent": "#0891B2",
        "accent_hover": "#0E7490",
        "accent_fg": "#FFFFFF",
        "brand_start": "#22D3EE",
        "brand_end": "#05BCA8",
        "green": "#10B981",
        "green_fg": "#059669",
        "warn": "#F59E0B",
        "warn_fg": "#D97706",
        "red": "#E11D48",
        "blue": "#2563EB",
    },
    "violet": {
        "name": "暮紫微光",
        "bg": "#0F0D18",
        "card": "#171426",
        "card2": "#201C34",
        "hover": "#2B2645",
        "tab_bg": "#0F0D18",
        "accent_soft": "#231B3D",
        "line": "#2A2442",
        "divider": "#241F3A",
        "fg": "#F5F3FF",
        "muted": "#A79EC9",
        "dim": "#6F6594",
        "accent": "#8B5CF6",
        "accent_hover": "#A78BFA",
        "accent_fg": "#FFFFFF",
        "brand_start": "#46DCF6",
        "brand_end": "#8B5CF6",
        "green": "#10B981",
        "green_fg": "#34D399",
        "warn": "#F59E0B",
        "warn_fg": "#FBBF24",
        "red": "#FB7185",
        "blue": "#60A5FA",
    },
    "carbon": {
        "name": "碳黑信号",
        "icon_pack": "carbon",
        "bg": "#09090B",
        "card": "#141416",
        "card2": "#1C1C20",
        "hover": "#242429",
        "tab_bg": "#09090B",
        "accent_soft": "#0D2620",
        "line": "#29292D",
        "divider": "#222226",
        "fg": "#F5F5F7",
        "muted": "#929299",
        "dim": "#62626B",
        "accent": "#00E5B0",
        "accent_hover": "#33ECC0",
        "accent_fg": "#05261E",
        "brand_start": "#F5F5F7",
        "brand_end": "#00E5B0",
        "green": "#00E5B0",
        "green_fg": "#00E5B0",
        "warn": "#FFD600",
        "warn_fg": "#FFD600",
        "red": "#FF334D",
        "blue": "#A855F7",
        "status_gradients": {
            "clean": ("#F5F5F7", "#00E5B0"),
            "warn": ("#F5F5F7", "#FFD600"),
            "risk": ("#F5F5F7", "#FF334D"),
            "busy": ("#F5F5F7", "#A855F7"),
            "idle": ("#F5F5F7", "#8B919B"),
        },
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


def lerp_hex(c1: str, c2: str, t: float) -> str:
    """在两个 #RRGGBB 颜色之间做线性插值（零依赖渐变渲染）。"""
    t = max(0.0, min(1.0, float(t)))
    r1, g1, b1 = int(c1[1:3], 16), int(c1[3:5], 16), int(c1[5:7], 16)
    r2, g2, b2 = int(c2[1:3], 16), int(c2[3:5], 16), int(c2[5:7], 16)
    return "#%02x%02x%02x" % (
        int(r1 + (r2 - r1) * t),
        int(g1 + (g2 - g1) * t),
        int(b1 + (b2 - b1) * t),
    )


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

import tkinter.font as tkfont


BG = "#0f1115"
CARD = "#171a21"
CARD2 = "#1d2129"
LINE = "#2a2f3a"
FG = "#e6edf3"
MUTED = "#8b949e"
DIM = "#5b6472"
ACCENT = "#f9a825"
GREEN = "#3fb950"
RED = "#f85149"
BLUE = "#58a6ff"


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

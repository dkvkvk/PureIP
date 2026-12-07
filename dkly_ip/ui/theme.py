import tkinter.font as tkfont


BG = "#0d1016"
CARD = "#151922"
CARD2 = "#1c212c"
LINE = "#262c38"
DIVIDER = "#202632"
FG = "#edf2f7"
MUTED = "#94a0b2"
DIM = "#636e7f"
ACCENT = "#f5a623"
GREEN = "#2ea043"
GREEN_FG = "#3fb950"
RED = "#e5484d"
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

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""生成应用图标、托盘状态图标以及 4x 超采样抗锯齿悬浮球/圆形徽章 PNG。"""

import os
from PIL import Image, ImageDraw

SIZES = [16, 24, 32, 48, 64, 128, 256]
BG = (15, 23, 42, 255)
CYAN = (56, 189, 248, 255)
GREEN_TOP = (52, 211, 153, 255)
GREEN_BOT = (16, 185, 129, 255)
AMBER_TOP = (251, 191, 36, 255)
AMBER_BOT = (245, 158, 11, 255)
RED_TOP = (251, 113, 133, 255)
RED_BOT = (244, 63, 94, 255)
SLATE_TOP = (100, 116, 139, 255)
SLATE_BOT = (51, 65, 85, 255)
WHITE = (255, 255, 255, 255)
DARK = (26, 18, 0, 255)
S = 512


def rounded_mask(size, radius):
    mask = Image.new("L", (size, size), 0)
    d = ImageDraw.Draw(mask)
    d.rectangle([radius, 0, size - 1 - radius, size - 1], fill=255)
    d.rectangle([0, radius, size - 1, size - 1 - radius], fill=255)
    for cx, cy in ((radius, radius), (size - 1 - radius, radius),
                   (radius, size - 1 - radius), (size - 1 - radius, size - 1 - radius)):
        d.ellipse([cx - radius, cy - radius, cx + radius, cy + radius], fill=255)
    return mask


def _gradient_circle(size, top_rgba, bot_rgba, ring_alpha=70):
    """生成带纵向柔和渐变与微光内环的正圆。"""
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    grad = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    gd = ImageDraw.Draw(grad)
    for y in range(size):
        t = y / float(max(1, size - 1))
        c = tuple(int(top_rgba[i] * (1.0 - t) + bot_rgba[i] * t) for i in range(4))
        gd.line([(0, y), (size, y)], fill=c)

    mask = Image.new("L", (size, size), 0)
    pad = int(size * 0.05)
    ImageDraw.Draw(mask).ellipse([pad, pad, size - pad, size - pad], fill=255)
    img.paste(grad, (0, 0), mask)

    # 顶部高光弧（玻璃球质感）
    overlay = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    od = ImageDraw.Draw(overlay)
    ring_w = max(4, int(size * 0.035))
    od.ellipse([pad + ring_w, pad + ring_w, size - pad - ring_w, size - pad - ring_w],
               outline=(255, 255, 255, ring_alpha), width=ring_w)
    img = Image.alpha_composite(img, overlay)
    return img


def make_master():
    img = _gradient_circle(S, (30, 41, 59, 255), BG, ring_alpha=45)
    d = ImageDraw.Draw(img)
    c = S / 2
    ro = int(S * 0.30)
    w = max(6, int(S * 0.048))
    d.ellipse([c - ro, c - ro, c + ro, c + ro], outline=CYAN, width=w)
    d.line([c - ro - w, c, c + ro + w, c], fill=CYAN, width=w)
    d.line([c, c - ro - w, c, c + ro + w], fill=CYAN, width=w)
    rd = int(S * 0.08)
    d.ellipse([c - rd, c - rd, c + rd, c + rd], fill=CYAN)
    return img


def make_clean_orb():
    img = _gradient_circle(S, GREEN_TOP, GREEN_BOT, ring_alpha=85)
    d = ImageDraw.Draw(img)
    pts = [
        (int(S * 0.27), int(S * 0.52)),
        (int(S * 0.43), int(S * 0.68)),
        (int(S * 0.74), int(S * 0.34)),
    ]
    w = int(S * 0.105)
    d.line(pts, fill=WHITE, width=w, joint="curve")
    r = w // 2
    for px, py in pts:
        d.ellipse([px - r, py - r, px + r, py + r], fill=WHITE)
    return img


def make_warn_orb():
    img = _gradient_circle(S, AMBER_TOP, AMBER_BOT, ring_alpha=90)
    d = ImageDraw.Draw(img)
    cx = S // 2
    w = int(S * 0.115)
    r = w // 2
    top, bot = int(S * 0.24), int(S * 0.55)
    d.rectangle([cx - r, top, cx + r, bot], fill=DARK)
    d.ellipse([cx - r, top - r, cx + r, top + r], fill=DARK)
    d.ellipse([cx - r, bot - r, cx + r, bot + r], fill=DARK)
    dot_y = int(S * 0.73)
    dot_r = int(S * 0.072)
    d.ellipse([cx - dot_r, dot_y - dot_r, cx + dot_r, dot_y + dot_r], fill=DARK)
    return img


def make_risk_orb():
    img = _gradient_circle(S, RED_TOP, RED_BOT, ring_alpha=85)
    d = ImageDraw.Draw(img)
    cx = S // 2
    w = int(S * 0.12)
    r = w // 2
    top, bot = int(S * 0.23), int(S * 0.55)
    d.rectangle([cx - r, top, cx + r, bot], fill=WHITE)
    d.ellipse([cx - r, top - r, cx + r, top + r], fill=WHITE)
    d.ellipse([cx - r, bot - r, cx + r, bot + r], fill=WHITE)
    dot_y = int(S * 0.74)
    dot_r = int(S * 0.076)
    d.ellipse([cx - dot_r, dot_y - dot_r, cx + dot_r, dot_y + dot_r], fill=WHITE)
    return img


def make_idle_orb():
    img = _gradient_circle(S, SLATE_TOP, SLATE_BOT, ring_alpha=65)
    d = ImageDraw.Draw(img)
    c = S // 2
    ro = int(S * 0.24)
    w = max(6, int(S * 0.055))
    d.ellipse([c - ro, c - ro, c + ro, c + ro], outline=WHITE, width=w)
    rd = int(S * 0.075)
    d.ellipse([c - rd, c - rd, c + rd, c + rd], fill=WHITE)
    return img


def _save_ico(img, path):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    img.save(path, format="ICO", sizes=[(s, s) for s in SIZES])
    print("wrote", path, os.path.getsize(path), "bytes")


def _save_png(img, path, size):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    resized = img.resize((size, size), Image.LANCZOS)
    resized.save(path, format="PNG")
    print("wrote", path, os.path.getsize(path), "bytes")


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    assets = os.path.join(here, "assets")

    master = make_master()
    clean = make_clean_orb()
    warn = make_warn_orb()
    risk = make_risk_orb()
    idle = make_idle_orb()

    _save_ico(master, os.path.join(here, "icon.ico"))
    _save_ico(clean, os.path.join(assets, "icon_clean.ico"))
    _save_ico(warn, os.path.join(assets, "icon_warn.ico"))
    _save_ico(risk, os.path.join(assets, "icon_risk.ico"))

    for name, img in (("clean", clean), ("warn", warn), ("risk", risk), ("idle", idle)):
        _save_png(img, os.path.join(assets, "orb_%s.png" % name), 58)
        _save_png(img, os.path.join(assets, "badge_%s.png" % name), 36)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""生成应用图标与多态状态图标（默认、纯净绿标、注意黄标、风险红感叹号）。"""

import os
from PIL import Image, ImageDraw

SIZES = [16, 24, 32, 48, 64, 128, 256]
BG = (15, 17, 21, 255)
AMBER = (249, 168, 37, 255)
GREEN = (46, 160, 67, 255)
RED = (229, 57, 53, 255)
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


def _base_canvas():
    img = Image.new("RGBA", (S, S), BG)
    img.putalpha(rounded_mask(S, int(S * 0.22)))
    return img


def make_master():
    img = _base_canvas()
    d = ImageDraw.Draw(img)
    c = S / 2
    ro = int(S * 0.34)
    w = max(6, int(S * 0.045))
    d.ellipse([c - ro, c - ro, c + ro, c + ro], outline=AMBER, width=w)
    d.line([c - ro - w, c, c + ro + w, c], fill=AMBER, width=w)
    d.line([c, c - ro - w, c, c + ro + w], fill=AMBER, width=w)
    rd = int(S * 0.085)
    d.ellipse([c - rd, c - rd, c + rd, c + rd], fill=AMBER)
    return img


def _draw_circle_badge(color):
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    pad = int(S * 0.06)
    d.ellipse([pad, pad, S - pad, S - pad], fill=color)
    return img, d


def make_clean_icon():
    """绿色圆底 + 白色粗体对勾，16x16 托盘也能清晰辨认。"""
    img, d = _draw_circle_badge(GREEN)
    pts = [
        (int(S * 0.26), int(S * 0.52)),
        (int(S * 0.43), int(S * 0.69)),
        (int(S * 0.75), int(S * 0.33)),
    ]
    w = int(S * 0.11)
    d.line(pts, fill=WHITE, width=w, joint="curve")
    r = w // 2
    for px, py in pts:
        d.ellipse([px - r, py - r, px + r, py + r], fill=WHITE)
    return img


def make_warn_icon():
    """琥珀黄圆底 + 深色感叹号（机房托管/中继注意态）。"""
    img, d = _draw_circle_badge(AMBER)
    cx = S // 2
    w = int(S * 0.12)
    r = w // 2
    top, bot = int(S * 0.24), int(S * 0.56)
    d.rectangle([cx - r, top, cx + r, bot], fill=DARK)
    d.ellipse([cx - r, top - r, cx + r, top + r], fill=DARK)
    d.ellipse([cx - r, bot - r, cx + r, bot + r], fill=DARK)
    dot_y = int(S * 0.73)
    dot_r = int(S * 0.075)
    d.ellipse([cx - dot_r, dot_y - dot_r, cx + dot_r, dot_y + dot_r], fill=DARK)
    return img


def make_risk_icon():
    """鲜红圆底 + 白色粗体感叹号（存在风险/异常）。"""
    img, d = _draw_circle_badge(RED)
    cx = S // 2
    w = int(S * 0.13)
    r = w // 2
    top, bot = int(S * 0.22), int(S * 0.56)
    d.rectangle([cx - r, top, cx + r, bot], fill=WHITE)
    d.ellipse([cx - r, top - r, cx + r, top + r], fill=WHITE)
    d.ellipse([cx - r, bot - r, cx + r, bot + r], fill=WHITE)
    dot_y = int(S * 0.74)
    dot_r = int(S * 0.08)
    d.ellipse([cx - dot_r, dot_y - dot_r, cx + dot_r, dot_y + dot_r], fill=WHITE)
    return img


def _save_ico(img, path):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    img.save(path, format="ICO", sizes=[(s, s) for s in SIZES])
    print("wrote", path, os.path.getsize(path), "bytes")


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    _save_ico(make_master(), os.path.join(here, "icon.ico"))
    assets = os.path.join(here, "assets")
    _save_ico(make_clean_icon(), os.path.join(assets, "icon_clean.ico"))
    _save_ico(make_warn_icon(), os.path.join(assets, "icon_warn.ico"))
    _save_ico(make_risk_icon(), os.path.join(assets, "icon_risk.ico"))


if __name__ == "__main__":
    main()

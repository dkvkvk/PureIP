#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""生成 icon.ico：深色圆角底 + 琥珀色准星。用 Pillow 画一次再存多尺寸。"""

import os
from PIL import Image, ImageDraw

SIZES = [16, 24, 32, 48, 64, 128, 256]
BG = (15, 17, 21, 255)
AMBER = (249, 168, 37, 255)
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


def make_master():
    img = Image.new("RGBA", (S, S), BG)
    img.putalpha(rounded_mask(S, int(S * 0.22)))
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


def main():
    master = make_master()
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "icon.ico")
    master.save(path, format="ICO", sizes=[(s, s) for s in SIZES])
    print("wrote", path, os.path.getsize(path), "bytes")


if __name__ == "__main__":
    main()

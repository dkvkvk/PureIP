#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""生成 icon.ico：深色圆角底 + 琥珀色准星。纯标准库（距离场 + 超采样）。"""

import os
import struct

SIZES = [16, 24, 32, 48, 64, 128, 256]
BG = (15, 17, 21)
AMBER = (249, 168, 37)
SS = 4


def lerp(a, b, t):
    return tuple(int(round(a[i] + (b[i] - a[i]) * t)) for i in range(3))


def shade(size):
    """返回 size*size 的 RGBA 像素列表（行优先）。"""
    px = []
    r_out = 0.40 * size
    r_in = 0.27 * size
    ring_w = max(1.2, 0.055 * size)
    dot_r = max(1.0, 0.085 * size)
    corner = 0.22 * size
    c = size / 2.0
    for y in range(size):
        for x in range(size):
            acc = [0.0, 0.0, 0.0, 0.0]
            for sy in range(SS):
                for sx in range(SS):
                    fx = x + (sx + 0.5) / SS
                    fy = y + (sy + 0.5) / SS
                    dx, dy = fx - c, fy - c
                    dist = (dx * dx + dy * dy) ** 0.5
                    # 圆角方形底
                    qx = max(abs(dx) - (c - corner), 0.0)
                    qy = max(abs(dy) - (c - corner), 0.0)
                    if (qx * qx + qy * qy) ** 0.5 > corner:
                        continue
                    color = BG
                    if abs(dist - (r_out + r_in) / 2.0) <= ring_w / 2.0:
                        color = AMBER
                    elif dist <= dot_r:
                        color = AMBER
                    elif abs(dx) <= ring_w / 3.0 and abs(dy) <= r_out * 1.25:
                        color = lerp(BG, AMBER, 0.55)
                    elif abs(dy) <= ring_w / 3.0 and abs(dx) <= r_out * 1.25:
                        color = lerp(BG, AMBER, 0.55)
                    acc[0] += color[0]
                    acc[1] += color[1]
                    acc[2] += color[2]
                    acc[3] += 255.0
            n = SS * SS
            a = acc[3] / n
            if a <= 0.5:
                px.append((0, 0, 0, 0))
            else:
                cov = acc[3] / 255.0 / n
                px.append((int(acc[0] / (n * cov)), int(acc[1] / (n * cov)),
                           int(acc[2] / (n * cov)), int(a)))
    return px


def dib(size, pixels):
    header = struct.pack("<IiiHHIIiiII", 40, size, size * 2, 1, 32, 0, 0, 0, 0, 0, 0)
    body = bytearray()
    for y in range(size - 1, -1, -1):
        row = pixels[y * size:(y + 1) * size]
        for r, g, b, a in row:
            body += bytes((b, g, r, a))
    mask_row = ((size + 31) // 32) * 4
    body += bytes(mask_row * size)
    return header + bytes(body)


def main():
    images = []
    for size in SIZES:
        images.append((size, dib(size, shade(size))))
    offset = 6 + 16 * len(images)
    entries = bytearray()
    blob = bytearray()
    for size, data in images:
        entries += struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32,
                               len(data), offset + len(blob))
        blob += data
    out = struct.pack("<HHH", 0, 1, len(images)) + bytes(entries) + bytes(blob)
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "icon.ico")
    with open(path, "wb") as fh:
        fh.write(out)
    print("wrote", path, len(out), "bytes")


if __name__ == "__main__":
    main()

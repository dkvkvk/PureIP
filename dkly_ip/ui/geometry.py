import os
import re

from ..winapi import bind


def screen_bounds(root):
    if os.name == "nt":
        from ctypes import c_int, windll
        metric = bind(windll.user32, "GetSystemMetrics", (c_int,), c_int)
        left, top, width, height = (metric(index) for index in (76, 77, 78, 79))
        if width and height:
            return left, top, left + width, top + height
    return 0, 0, root.winfo_screenwidth(), root.winfo_screenheight()


def restored_geometry(saved, screen_size, bounds):
    """恢复尺寸与坐标，并保留旧版使用的绝对负坐标。"""
    screen_width, screen_height = screen_size
    left, top, right, bottom = bounds
    default_position = (max(0, screen_width - 520), min(120, max(0, screen_height - 400)))
    match = re.fullmatch(r"(\d{1,6})x(\d{1,6})(?:([+-]-?\d{1,9})([+-]-?\d{1,9}))?",
                         saved if isinstance(saved, str) else "")
    width, height = 470, 400
    x, y = default_position
    if match:
        width = max(360, min(int(match[1]), right - left))
        saved_height = int(match[2])
        height = min(saved_height, bottom - top) if saved_height >= 200 else 400
        if match[3] and match[4]:
            # Tk uses a bare minus sign for offsets from the right or bottom.
            x = int(match[3][1:]) if match[3].startswith("+") else screen_width - width + int(match[3])
            y = int(match[4][1:]) if match[4].startswith("+") else screen_height - height + int(match[4])
        if y < top or y + 32 > bottom or x + width <= left or x >= right:
            x = max(0, screen_width - width - 50)
            y = min(120, max(0, screen_height - height))
    return "%dx%d+%d+%d" % (width, height, x, y), height

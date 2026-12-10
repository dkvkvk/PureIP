"""Shared construction and lifecycle for embedded pages."""

import tkinter as tk


class Page:
    def __init__(self, app, parent):
        self.app = app
        self.frame = tk.Frame(parent, bg=app.palette["bg"])
        self.frame.bind("<Destroy>", self._destroy, add="+")

    def on_show(self):
        pass

    def on_hide(self):
        pass

    def on_destroy(self):
        pass

    def _destroy(self, event):
        if event.widget is self.frame:
            self.on_destroy()


def adaptive_wrap(label):
    """Wrap to the width that Tk actually assigned to the label."""
    padding = 2 * sum(label.winfo_pixels(label.cget(option))
                      for option in ("padx", "borderwidth", "highlightthickness"))

    def resize(event):
        width = max(1, event.width - padding)
        if width != label.winfo_pixels(label.cget("wraplength")):
            label.configure(wraplength=width)

    label.bind("<Configure>", resize, add="+")
    return label


def section_card(parent, p, title=None, right_builder=None):
    box = tk.Frame(parent, bg=p["card"], highlightthickness=1, highlightbackground=p["line"])
    box.pack(fill="x", pady=(0, 8))
    inner = tk.Frame(box, bg=p["card"])
    inner.pack(fill="x", padx=12, pady=9)
    if title:
        head = tk.Frame(inner, bg=p["card"])
        head.pack(fill="x", pady=(0, 5))
        tk.Label(head, text=title, bg=p["card"], fg=p["fg"],
                 font=("Microsoft YaHei UI", 9, "bold"), anchor="w").pack(side="left")
        if right_builder is not None:
            right_builder(head)
    return inner

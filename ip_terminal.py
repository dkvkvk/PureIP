#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""dkly IP Terminal — 本地终端窗口，查 IP 地理位置 / DNS。

数据源：dklyIPdatabase (https://ipinfo.dkly.net)
纯标准库实现（tkinter + urllib），无第三方依赖。
"""

import ipaddress
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import tkinter as tk
import tkinter.font as tkfont

VERSION = "1.0.0"
HOST = "https://ipinfo.dkly.net"
API = HOST + "/api"
UA = "dkly-ip-terminal/" + VERSION
TIMEOUT = 12

CONN_LABEL = {
    "isp": "家庭/ISP",
    "business": "企业",
    "hosting": "机房托管",
    "education": "教育网",
    "government": "政府",
}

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


# ---------------------------------------------------------------- 配置

def config_dir():
    base = os.environ.get("APPDATA") or os.path.expanduser("~/.config")
    return os.path.join(base, "dkly-ip-terminal")


def config_path():
    return os.path.join(config_dir(), "config.json")


def load_config():
    try:
        with open(config_path(), "r", encoding="utf-8-sig") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_config(cfg):
    try:
        os.makedirs(config_dir(), exist_ok=True)
        with open(config_path(), "w", encoding="utf-8") as fh:
            json.dump(cfg, fh, ensure_ascii=False, indent=2)
    except Exception:
        pass


def history_path():
    return os.path.join(config_dir(), "history.json")


def load_history():
    try:
        with open(history_path(), "r", encoding="utf-8-sig") as fh:
            data = json.load(fh)
        return data if isinstance(data, list) else []
    except Exception:
        return []


def save_history(items):
    try:
        os.makedirs(config_dir(), exist_ok=True)
        with open(history_path(), "w", encoding="utf-8") as fh:
            json.dump(items, fh, ensure_ascii=False, indent=2)
    except Exception:
        pass


def add_history(items, query, kind, summary):
    """加入一条历史（去重、最新在前、最多 50 条）。"""
    query = (query or "").strip()
    if not query:
        return items
    items = [x for x in items if not (x.get("query") == query and x.get("kind") == kind)]
    items.insert(0, {"query": query, "kind": kind, "summary": summary,
                     "at": time.strftime("%Y-%m-%d %H:%M:%S")})
    return items[:50]


# ---------------------------------------------------------------- HTTP

class ApiError(Exception):
    def __init__(self, message, code=""):
        Exception.__init__(self, message)
        self.code = code


def http_json(url, api_key=None):
    headers = {"User-Agent": UA, "Accept": "application/json"}
    if api_key:
        headers["X-API-Key"] = api_key
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            raw = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        try:
            body = json.loads(raw)
        except Exception:
            raise ApiError("HTTP %s" % exc.code, "HTTP_%s" % exc.code)
        err = body.get("error") if isinstance(body.get("error"), dict) else body
        raise ApiError(err.get("message") or ("HTTP %s" % exc.code), err.get("code", ""))
    except urllib.error.URLError as exc:
        raise ApiError("网络不通：%s" % (exc.reason,), "NETWORK")
    except Exception as exc:
        raise ApiError("请求失败：%s" % (exc,), "NETWORK")
    try:
        return json.loads(raw)
    except Exception:
        raise ApiError("返回不是 JSON（可能被拦截）", "BAD_RESPONSE")


def is_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except Exception:
        return False


def looks_like_host(text):
    if not text or len(text) > 253:
        return False
    if " " in text or "/" in text:
        return False
    return "." in text or text == "localhost"


# ---------------------------------------------------------------- 归一化

def _blank(value):
    return value is not None and value != "" and value != []


def norm_keyless(data):
    sec = data.get("security") or {}
    return {
        "source": "keyless",
        "ip": data.get("ip"),
        "type": data.get("type") or ("IPv6" if ":" in (data.get("ip") or "") else "IPv4"),
        "hostname": data.get("hostname"),
        "country": data.get("country"),
        "cc": data.get("country_code"),
        "continent": data.get("continent"),
        "region": data.get("region"),
        "city": data.get("city"),
        "postal": data.get("postal"),
        "lat": data.get("latitude"),
        "lon": data.get("longitude"),
        "tz": data.get("timezone"),
        "tz_abbr": None,
        "tz_offset": None,
        "asn": data.get("asn"),
        "org": data.get("org"),
        "route": data.get("route"),
        "conn_type": data.get("connection_type"),
        "company_type": None,
        "currency": None,
        "in_eu": None,
        "bogon": bool(data.get("bogon")),
        "note": data.get("note"),
        "sec": {
            "vpn": sec.get("vpn"),
            "proxy": sec.get("proxy"),
            "tor": sec.get("tor"),
            "hosting": sec.get("hosting"),
            "relay": None,
            "abuser": None,
            "attacker": None,
            "threat": None,
        },
    }


def norm_keyed(data):
    loc = data.get("location") or {}
    country = loc.get("country") or {}
    region = loc.get("region") or {}
    conn = data.get("connection") or {}
    sec = data.get("security") or {}
    tz = data.get("time_zone") or {}
    comp = data.get("company") or {}
    cur = data.get("currency") or {}
    return {
        "source": "keyed",
        "ip": data.get("ip"),
        "type": data.get("type") or ("IPv6" if ":" in (data.get("ip") or "") else "IPv4"),
        "hostname": data.get("hostname"),
        "country": country.get("name"),
        "cc": country.get("code"),
        "continent": (loc.get("continent") or {}).get("name"),
        "region": region.get("name"),
        "city": loc.get("city"),
        "postal": loc.get("postal"),
        "lat": loc.get("latitude"),
        "lon": loc.get("longitude"),
        "tz": tz.get("id"),
        "tz_abbr": tz.get("abbreviation"),
        "tz_offset": tz.get("offset"),
        "asn": conn.get("asn"),
        "org": conn.get("organization") or comp.get("name"),
        "route": conn.get("route"),
        "conn_type": conn.get("type"),
        "company_type": comp.get("type"),
        "currency": cur.get("code"),
        "in_eu": loc.get("in_eu"),
        "bogon": bool(sec.get("is_bogon")),
        "note": None,
        "sec": {
            "vpn": sec.get("is_vpn"),
            "proxy": sec.get("is_proxy"),
            "tor": sec.get("is_tor") or sec.get("is_tor_exit"),
            "hosting": sec.get("is_cloud_provider"),
            "relay": sec.get("is_relay"),
            "abuser": sec.get("is_abuser"),
            "attacker": sec.get("is_attacker"),
            "threat": sec.get("is_threat"),
        },
    }


# ---------------------------------------------------------------- 查询

def lookup_ip(query, api_key=None):
    query = (query or "").strip()
    if api_key:
        url = API + "/" + ("?ip=" + urllib.parse.quote(query) if query else "")
        return norm_keyed(http_json(url, api_key))
    if not query:
        return norm_keyless(http_json(HOST + "/json"))
    if not is_ip(query):
        raise ApiError("不是合法 IP：%s" % query, "INVALID_IP")
    return norm_keyless(http_json(HOST + "/" + urllib.parse.quote(query) + "/json"))


def lookup_dns(query, api_key=None):
    query = (query or "").strip()
    if not query:
        raise ApiError("DNS 查询需要一个域名或 IP", "INVALID_QUERY")
    if api_key:
        return http_json(API + "/dns?q=" + urllib.parse.quote(query), api_key)
    return http_json(HOST + "/dns/" + urllib.parse.quote(query) + ".json")


def lookup_bulk(queries, api_key=None):
    """批量查询。带 key 走 /api/bulk（一次最多 10 个）；免 key 逐个查。
    返回 [(ip, info_or_None, error_or_None), ...]。"""
    ips = []
    seen = set()
    for q in queries:
        q = (q or "").strip()
        if q and q not in seen:
            seen.add(q)
            ips.append(q)
    if not ips:
        raise ApiError("没有可查询的 IP", "NO_IPS")
    if len(ips) > 10:
        raise ApiError("一次最多 10 个 IP（当前 %d 个）" % len(ips), "TOO_MANY")

    results = []
    if api_key:
        body = json.dumps({"ips": ips}).encode("utf-8")
        req = urllib.request.Request(API + "/bulk", data=body, method="POST",
                                     headers={"User-Agent": UA, "Accept": "application/json",
                                              "Content-Type": "application/json",
                                              "X-API-Key": api_key})
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                raw = resp.read().decode("utf-8", "replace")
            data = json.loads(raw)
            by_ip = data.get("results") or {}
            for ip in ips:
                item = by_ip.get(ip) or {}
                if item.get("error"):
                    results.append((ip, None, item["error"].get("message") or item["error"].get("code")))
                else:
                    results.append((ip, norm_keyed(item), None))
            return results
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", "replace")
            try:
                err = json.loads(raw).get("error") or json.loads(raw)
                raise ApiError(err.get("message") or str(exc.code), err.get("code", ""))
            except ApiError:
                raise
            except Exception:
                raise ApiError("HTTP %s" % exc.code, "HTTP_%s" % exc.code)
        except urllib.error.URLError as exc:
            raise ApiError("网络不通：%s" % (exc.reason,), "NETWORK")

    # 免 key：逐个查，逐个归一化
    for ip in ips:
        try:
            results.append((ip, lookup_ip(ip, None), None))
        except ApiError as exc:
            results.append((ip, None, str(exc)))
    return results


def _clip(text, width=44):
    text = str(text or "")
    return text if len(text) <= width else text[:width - 1] + "…"


def dns_lines(data, limit=6):
    records = data.get("records") or {}
    out = []
    for rtype in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "PTR"):
        rows = records.get(rtype) or []
        if not rows:
            continue
        shown = []
        for row in rows[:limit]:
            if rtype in ("A", "AAAA"):
                item = row.get("ip") or ""
                info = row.get("info") or {}
                tag = " ".join(x for x in (info.get("cc"), info.get("org")) if x)
                if tag:
                    item = "%s  (%s)" % (item, tag)
                shown.append(item)
            elif rtype == "MX":
                shown.append("%s %s" % (row.get("priority"), _clip(row.get("target") or "∅")))
            elif rtype == "PTR":
                shown.append(_clip(row.get("name") or ""))
            else:
                shown.append(_clip(row.get("target") or row.get("value") or ""))
        if len(rows) > limit:
            shown.append("… +%d" % (len(rows) - limit))
        out.append((rtype, shown))
    return out


def summarize(result):
    if result.get("kind") == "dns":
        data = result["data"]
        parts = []
        for rtype, rows in dns_lines(data, 2):
            parts.append("%s:%s" % (rtype, rows[0] if rows else ""))
        return " ".join(parts)[:90]
    info = result["data"]
    bits = [x for x in (info.get("country"), info.get("city")) if x]
    return " · ".join(bits)[:90] or "无位置数据"


# ---------------------------------------------------------------- 自检

def selftest(queries):
    print("dkly IP Terminal %s — selftest" % VERSION)
    key = load_config().get("api_key") or None
    print("api key:", "已配置" if key else "未配置（免 key 模式）")
    for q in queries:
        print("\n== %s" % (q or "(本机 IP)"))
        try:
            if is_ip(q) or not q:
                print(json.dumps(lookup_ip(q, key), ensure_ascii=False, indent=2)[:900])
            else:
                print(json.dumps(dns_lines(lookup_dns(q, key)), ensure_ascii=False)[:600])
        except ApiError as exc:
            print("  ERROR [%s] %s" % (exc.code, exc))
    return 0


# ---------------------------------------------------------------- 界面

class App(object):
    def __init__(self, root):
        self.root = root
        self.cfg = load_config()
        self.history = load_history()
        self.busy = False
        self.collapsed = False
        self.topmost = bool(self.cfg.get("topmost", True))
        self._drag = (0, 0)

        root.title("dkly IP Terminal")
        root.overrideredirect(True)
        root.configure(bg=LINE)
        root.attributes("-topmost", self.topmost)
        geo = self.cfg.get("geometry") or "470x400+%d+%d" % (
            max(0, root.winfo_screenwidth() - 520), 120)
        size = re.match(r"^(\d+)x(\d+)", geo)
        self._expanded_height = int(size[2]) if size and int(size[2]) >= 200 else 400
        if size and int(size[2]) < 200:
            geo = "%sx400%s" % (size[1], geo[size.end():])
        root.geometry(geo)
        root.minsize(360, 34)

        self.f_num = self._font("Consolas", 15, "bold")
        self.f_big = self._font("Consolas", 13, "bold")
        self.f_ui = self._font("Microsoft YaHei UI", 9)
        self.f_ui_b = self._font("Microsoft YaHei UI", 9, "bold")
        self.f_mono = self._font("Consolas", 9)
        self.f_tiny = self._font("Consolas", 8)

        self._build()
        root.bind("<Escape>", lambda e: self.collapse(True))
        root.protocol("WM_DELETE_WINDOW", self.quit)
        self.entry.focus_set()

    def _font(self, family, size, weight="normal"):
        try:
            families = set(tkfont.families(self.root))
        except Exception:
            families = set()
        if family not in families:
            family = "Segoe UI" if family != "Consolas" else "Courier New"
        return tkfont.Font(family=family, size=size, weight=weight)

    # -------------------------------------------------- 结构

    def _build(self):
        wrap = tk.Frame(self.root, bg=BG)
        wrap.pack(fill="both", expand=True, padx=1, pady=1)
        self.wrap = wrap

        bar = tk.Frame(wrap, bg=CARD, height=32)
        bar.pack(fill="x")
        bar.pack_propagate(False)
        self.bar = bar
        for widget in (bar,):
            widget.bind("<Button-1>", self._drag_start)
            widget.bind("<B1-Motion>", self._drag_move)

        self.dot = tk.Label(bar, text="●", bg=CARD, fg=DIM, font=self.f_tiny)
        self.dot.pack(side="left", padx=(10, 4))
        title = tk.Label(bar, text="DKLY IP TERMINAL", bg=CARD, fg=MUTED, font=self.f_tiny)
        title.pack(side="left")
        for widget in (self.dot, title):
            widget.bind("<Button-1>", self._drag_start)
            widget.bind("<B1-Motion>", self._drag_move)
            widget.bind("<Double-Button-1>", lambda e: self.toggle_topmost())

        self.btn_close = self._bar_button(bar, "✕", self.quit, RED)
        self.btn_min = self._bar_button(bar, "—", lambda: self.collapse(True), MUTED)
        self.btn_pin = self._bar_button(bar, "📌" if self.topmost else "📍", self.toggle_topmost,
                                        ACCENT if self.topmost else DIM)

        body = tk.Frame(wrap, bg=BG)
        body.pack(fill="both", expand=True, padx=12, pady=(10, 10))
        self.body = body

        row = tk.Frame(body, bg=BG)
        row.pack(fill="x")
        holder = tk.Frame(row, bg=CARD2, highlightthickness=1, highlightbackground=LINE)
        holder.pack(side="left", fill="x", expand=True)
        self.entry = tk.Entry(holder, bg=CARD2, fg=FG, insertbackground=ACCENT, relief="flat",
                              font=self.f_mono, bd=0, highlightthickness=0)
        self.entry.pack(fill="x", padx=9, pady=6)
        self.entry.bind("<Return>", lambda e: self.run_query())
        self.entry.bind("<FocusIn>", lambda e: holder.configure(highlightbackground=ACCENT))
        self.entry.bind("<FocusOut>", lambda e: holder.configure(highlightbackground=LINE))
        self.entry.insert(0, "")

        self.go = tk.Label(row, text="查询", bg=ACCENT, fg="#1a1200", font=self.f_ui_b,
                           padx=14, pady=6, cursor="hand2")
        self.go.pack(side="left", padx=(8, 0))
        self.go.bind("<Button-1>", lambda e: self.run_query())

        self.card = tk.Frame(body, bg=CARD, highlightthickness=1, highlightbackground=LINE)
        self.card.pack(fill="both", expand=True, pady=(10, 8))

        self.ip_label = tk.Label(self.card, text="—", bg=CARD, fg=FG, font=self.f_num, anchor="w")
        self.ip_label.pack(fill="x", padx=12, pady=(10, 0))
        self.sub_label = tk.Label(self.card, text="输入 IP 或域名，回车查询", bg=CARD, fg=DIM,
                                  font=self.f_mono, anchor="w", justify="left")
        self.sub_label.pack(fill="x", padx=12, pady=(1, 0))

        self.geo_label = tk.Label(self.card, text="", bg=CARD, fg=ACCENT, font=self.f_ui_b,
                                  anchor="w", justify="left", wraplength=430)
        self.geo_label.pack(fill="x", padx=12, pady=(7, 0))
        self.net_label = tk.Label(self.card, text="", bg=CARD, fg=MUTED, font=self.f_mono,
                                  anchor="w", justify="left", wraplength=430)
        self.net_label.pack(fill="x", padx=12, pady=(2, 0))
        self.tz_label = tk.Label(self.card, text="", bg=CARD, fg=MUTED, font=self.f_mono,
                                 anchor="w", justify="left", wraplength=430)
        self.tz_label.pack(fill="x", padx=12, pady=(2, 0))

        self.pills = tk.Frame(self.card, bg=CARD)
        self.pills.pack(fill="x", padx=10, pady=(8, 0))

        self.dns_box = tk.Text(self.card, bg=CARD, fg=BLUE, font=self.f_mono, relief="flat",
                               bd=0, highlightthickness=0, wrap="none", height=1,
                               insertwidth=0, cursor="arrow")
        self.dns_box.pack(fill="both", expand=True, padx=(12, 6), pady=(6, 8))
        self.dns_box.configure(state="disabled")

        foot = tk.Frame(body, bg=BG)
        foot.pack(fill="x")
        self.status = tk.Label(foot, text="就绪 · 免 key 模式", bg=BG, fg=DIM, font=self.f_tiny,
                               anchor="w")
        self.status.pack(side="left")
        self.copy = tk.Label(foot, text="复制", bg=BG, fg=DIM, font=self.f_tiny, cursor="hand2")
        self.copy.pack(side="right")
        self.copy.bind("<Button-1>", lambda e: self.copy_result())
        gear = tk.Label(foot, text="设置", bg=BG, fg=DIM, font=self.f_tiny, cursor="hand2")
        gear.pack(side="right", padx=(0, 12))
        gear.bind("<Button-1>", lambda e: self.open_settings())
        helpbtn = tk.Label(foot, text="帮助", bg=BG, fg=DIM, font=self.f_tiny, cursor="hand2")
        helpbtn.pack(side="right", padx=(0, 10))
        helpbtn.bind("<Button-1>", lambda e: self.open_help())
        histbtn = tk.Label(foot, text="历史", bg=BG, fg=DIM, font=self.f_tiny, cursor="hand2")
        histbtn.pack(side="right", padx=(0, 10))
        histbtn.bind("<Button-1>", lambda e: self.open_history())
        bulkbtn = tk.Label(foot, text="批量", bg=BG, fg=DIM, font=self.f_tiny, cursor="hand2")
        bulkbtn.pack(side="right", padx=(0, 10))
        bulkbtn.bind("<Button-1>", lambda e: self.open_bulk())

        self.last_result = None
        self._update_mode_hint()
        self.card.bind("<Configure>", lambda e: self._sync_wrap())
        self.root.bind("<Configure>", lambda e: self._sync_wrap())
        for w in (self.card, self.ip_label, self.sub_label, self.geo_label,
                  self.net_label, self.tz_label, self.dns_box):
            w.bind("<Button-3>", self._context_menu)

    def _bar_button(self, parent, text, command, color):
        label = tk.Label(parent, text=text, bg=CARD, fg=color, font=self.f_tiny, padx=7,
                         cursor="hand2")
        label.pack(side="right", padx=(0, 2))
        label.bind("<Button-1>", lambda e: command())
        label.bind("<Enter>", lambda e: label.configure(bg=CARD2))
        label.bind("<Leave>", lambda e: label.configure(bg=CARD))
        return label

    # -------------------------------------------------- 窗口行为

    def _drag_start(self, event):
        self._drag = (event.x_root - self.root.winfo_x(), event.y_root - self.root.winfo_y())

    def _drag_move(self, event):
        x = event.x_root - self._drag[0]
        y = event.y_root - self._drag[1]
        self.root.geometry("+%d+%d" % (x, y))

    def _sync_wrap(self):
        width = max(180, self.root.winfo_width() - 40)
        for label in (self.geo_label, self.net_label, self.tz_label):
            label.configure(wraplength=width)

    def toggle_topmost(self):
        self.topmost = not self.topmost
        self.root.attributes("-topmost", self.topmost)
        self.btn_pin.configure(text="📌" if self.topmost else "📍",
                               fg=ACCENT if self.topmost else DIM)
        self.cfg["topmost"] = self.topmost
        self._save_geometry()

    def collapse(self, state=None):
        state = not self.collapsed if state is None else state
        if state == self.collapsed:
            return
        self.root.update_idletasks()
        self.collapsed = state
        if self.collapsed:
            self._expanded_height = max(200, self.root.winfo_height())
            self.body.pack_forget()
            self.root.geometry("%dx34" % max(200, self.root.winfo_width()))
            self.btn_min.configure(text="▢")
        else:
            self.body.pack(fill="both", expand=True, padx=12, pady=(10, 10))
            self.root.geometry("%dx%d" % (max(360, self.root.winfo_width()), self._expanded_height))
            self.btn_min.configure(text="—")
            self.entry.focus_set()

    def quit(self):
        self._save_geometry()
        self.root.destroy()

    def _save_geometry(self):
        try:
            self.root.update_idletasks()
            height = self._expanded_height if self.collapsed else self.root.winfo_height()
            self.cfg["geometry"] = "%dx%d+%d+%d" % (
                self.root.winfo_width(), height,
                self.root.winfo_x(), self.root.winfo_y())
        except Exception:
            pass
        save_config(self.cfg)

    # -------------------------------------------------- 查询

    def run_query(self):
        if self.busy:
            return
        query = self.entry.get().strip()
        self.busy = True
        self.set_status("查询中…", ACCENT)
        self.dot.configure(fg=ACCENT)
        threading.Thread(target=self._worker, args=(query,), daemon=True).start()

    def _worker(self, query):
        key = self.cfg.get("api_key") or None
        try:
            if query and not is_ip(query) and looks_like_host(query):
                data = lookup_dns(query, key)
                result = {"kind": "dns", "query": query, "data": data}
            else:
                result = {"kind": "ip", "query": query, "data": lookup_ip(query, key)}
        except ApiError as exc:
            result = {"kind": "error", "query": query, "error": str(exc), "code": exc.code}
        except Exception as exc:
            result = {"kind": "error", "query": query, "error": "未知错误：%s" % exc, "code": "UNKNOWN"}
        self.root.after(0, lambda: self._render(result))

    def _render(self, result):
        self.busy = False
        self.dot.configure(fg=GREEN if result["kind"] != "error" else RED)
        self.last_result = result
        for child in self.pills.winfo_children():
            child.destroy()
        self._set_dns_text("")

        if result["kind"] == "error":
            self.ip_label.configure(text="查询失败", fg=RED)
            self.sub_label.configure(text="%s  %s" % (result["query"] or "(本机)", result["error"]))
            self.geo_label.configure(text="")
            self.net_label.configure(text="")
            self.tz_label.configure(text="")
            self.set_status("失败 · %s" % (result["code"] or "ERROR"), RED)
            return

        if result["kind"] == "dns":
            self._render_dns(result)
        else:
            self._render_ip(result)
        # 记入历史（本机公网/私有查询也记查询串）
        q = (result.get("query") or "").strip()
        if q:
            self.history = add_history(self.history, q, result["kind"],
                                       summarize(result))
            save_history(self.history)

    def _render_ip(self, result):
        info = result["data"]
        self._hide_ip_rows(False)
        self.ip_label.configure(text=info.get("ip") or "—", fg=FG)
        head = []
        if info.get("type"):
            head.append(info["type"])
        if info.get("hostname"):
            head.append("PTR " + info["hostname"])
        if info.get("source") == "keyless":
            head.append("免 key")
        self.sub_label.configure(text="  ·  ".join(head) or "")

        if info.get("bogon"):
            self.geo_label.configure(text="私有 / 保留地址", fg=MUTED)
            self.net_label.configure(text=info.get("note") or "无地理位置数据")
            self.tz_label.configure(text="")
            self.set_status("bogon · 不消耗额度", MUTED)
            return

        geo = []
        if info.get("cc"):
            geo.append(info["cc"])
        if info.get("country"):
            geo.append(info["country"])
        if info.get("region"):
            geo.append(info["region"])
        if info.get("city"):
            geo.append(info["city"])
        if info.get("postal"):
            geo.append(info["postal"])
        self.geo_label.configure(text=" · ".join(geo) or "位置未知")

        net = []
        if info.get("org"):
            net.append(info["org"])
        if info.get("asn"):
            net.append("AS%d" % info["asn"])
        if info.get("route"):
            net.append(info["route"])
        ctype = CONN_LABEL.get(info.get("conn_type") or "")
        if ctype:
            net.append(ctype)
        self.net_label.configure(text=" · ".join(net) or "网络未知")

        tz = []
        if info.get("tz"):
            tz.append(info["tz"])
        if info.get("tz_abbr"):
            tz.append(info["tz_abbr"])
        if info.get("tz_offset") is not None:
            hours = info["tz_offset"] / 3600.0
            tz.append("UTC%+.1f" % hours)
        if info.get("lat") is not None and info.get("lon") is not None:
            tz.append("%.4f, %.4f" % (info["lat"], info["lon"]))
        self.tz_label.configure(text=" · ".join(tz))

        sec = info.get("sec") or {}
        pairs = [("VPN", sec.get("vpn")), ("代理", sec.get("proxy")), ("Tor", sec.get("tor")),
                 ("托管", sec.get("hosting"))]
        if sec.get("relay"):
            pairs.append(("中继", True))
        if sec.get("threat"):
            pairs.append(("威胁", True))
        if sec.get("abuser"):
            pairs.append(("滥用", True))
        for name, value in pairs:
            self._pill(name, value)
        risky = sum(1 for _, v in pairs if v)
        self.set_status("匿名/风险标记 %d 项 · %s" % (
            risky, "带 key 完整数据" if info.get("source") == "keyed" else "免 key 精简数据"),
            ACCENT if risky else GREEN)

    def _hide_ip_rows(self, hide):
        specs = [
            (self.geo_label, 12, (7, 0)),
            (self.net_label, 12, (2, 0)),
            (self.tz_label, 12, (2, 0)),
            (self.pills, 10, (8, 0)),
        ]
        for widget, padx, pady in specs:
            if hide:
                widget.pack_forget()
            else:
                widget.pack(fill="x", before=self.dns_box, padx=padx, pady=pady)

    def _render_dns(self, result):
        data = result["data"]
        self._hide_ip_rows(True)
        self.ip_label.configure(text=data.get("query") or result["query"], fg=BLUE)
        bits = ["DNS"]
        if data.get("type"):
            bits.append(data["type"])
        if data.get("ptr"):
            bits.append("PTR " + data["ptr"])
        if data.get("forward_confirmed") is not None:
            bits.append("正向确认 " + ("✓" if data["forward_confirmed"] else "✗"))
        self.sub_label.configure(text="  ·  ".join(bits))
        self.geo_label.configure(text="")
        self.net_label.configure(text="")
        self.tz_label.configure(text="")
        lines = []
        for rtype, rows in dns_lines(data, 6):
            lines.append("%-5s %s" % (rtype, rows[0] if rows else ""))
            for extra in rows[1:]:
                lines.append("      %s" % extra)
        self._set_dns_text("\n".join(lines) or "没有记录")
        total = sum(len(v) for v in (data.get("records") or {}).values())
        self.set_status("DNS 记录 %d 条 · %s" % (
            total, "带 key" if self.cfg.get("api_key") else "免 key"), GREEN)

    def _set_dns_text(self, text):
        box = self.dns_box
        box.configure(state="normal")
        box.delete("1.0", "end")
        if text:
            box.insert("1.0", text)
        box.configure(state="disabled")

    def _pill(self, name, value):
        if value is None:
            return
        bg = RED if value else CARD2
        fg = "#ffffff" if value else DIM
        label = tk.Label(self.pills, text="%s %s" % (name, "✓" if value else "×"),
                         bg=bg, fg=fg, font=self.f_tiny, padx=6, pady=1)
        label.pack(side="left", padx=(0, 5))

    def set_status(self, text, color=MUTED):
        self.status.configure(text=text, fg=color)

    def copy_result(self):
        if not self.last_result:
            return
        result = self.last_result
        if result["kind"] == "error":
            text = "ERROR %s" % result["error"]
        elif result["kind"] == "dns":
            text = "\n".join("%s %s" % (t, r) for t, rows in dns_lines(result["data"], 10)
                             for r in rows)
        else:
            info = result["data"]
            text = "\n".join([
                "%s (%s)" % (info.get("ip"), info.get("type")),
                " ".join(x for x in (info.get("country"), info.get("region"), info.get("city")) if x),
                " ".join(x for x in (info.get("org"), "AS%s" % info.get("asn") if info.get("asn") else None,
                                     info.get("route")) if x),
                info.get("tz") or "",
            ])
        self.root.clipboard_clear()
        self.root.clipboard_append(text.strip())
        self.set_status("已复制到剪贴板", GREEN)

    # -------------------------------------------------- 批量 / 历史 / 右键

    def open_bulk(self):
        win = tk.Toplevel(self.root)
        win.title("批量查询")
        win.configure(bg=BG)
        win.attributes("-topmost", True)
        win.geometry("600x500+%d+%d" % (self.root.winfo_x() - 60, self.root.winfo_y() + 20))
        win.resizable(False, False)

        tk.Label(win, text="批量 IP 查询（最多 10 个）", bg=BG, fg=ACCENT,
                 font=self.f_big, anchor="w").pack(fill="x", padx=16, pady=(14, 4))
        tk.Label(win, text="每行一个 IP，或用空格 / 逗号分隔", bg=BG, fg=DIM,
                 font=self.f_tiny, anchor="w").pack(fill="x", padx=16)

        entry = tk.Text(win, bg=CARD2, fg=FG, insertbackground=ACCENT, relief="flat",
                        font=self.f_mono, height=4, highlightthickness=1,
                        highlightbackground=LINE)
        entry.pack(fill="x", padx=16, pady=10)
        entry.focus_set()

        cols = tk.Frame(win, bg=BG)
        cols.pack(fill="both", expand=True, padx=16)
        cols.columnconfigure(0, weight=1)

        result = tk.Text(cols, bg=CARD, fg=FG, font=self.f_mono, relief="flat", bd=0,
                         highlightthickness=0, wrap="none")
        scroll = tk.Scrollbar(cols, command=result.yview, bg=CARD2, troughcolor=CARD, width=10)
        result.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        result.configure(yscrollcommand=scroll.set, state="disabled")
        result.tag_configure("head", foreground=ACCENT)
        result.tag_configure("err", foreground=RED)

        def show(text, tag=None):
            result.configure(state="normal")
            result.delete("1.0", "end")
            if text:
                result.insert("1.0", text, tag or "")
            result.configure(state="disabled")

        def do_query():
            raw = entry.get("1.0", "end").strip()
            parts = [p for p in __import__("re").split(r"[\s,;]+", raw) if p]
            if not parts:
                show("请先输入 IP", "err")
                return
            if len(parts) > 10:
                show("一次最多 10 个 IP（当前 %d 个）" % len(parts), "err")
                return
            show("查询中…")
            win.update_idletasks()

            def work():
                try:
                    rows = lookup_bulk(parts, self.cfg.get("api_key") or None)
                    self.root.after(0, lambda: show_bulk(rows))
                except ApiError as exc:
                    self.root.after(0, lambda msg=str(exc): show(msg, "err"))
                except Exception as exc:
                    self.root.after(0, lambda msg=str(exc): show("查询失败：%s" % msg, "err"))

            threading.Thread(target=work, daemon=True).start()

        def show_bulk(rows):
            lines = []
            for ip, info, err in rows:
                if err:
                    lines.append("%-16s  ERROR: %s" % (ip, _clip(err, 40)))
                else:
                    place = " / ".join(x for x in (info.get("cc"), info.get("city")) if x) or "?"
                    org = _clip(info.get("org") or "?", 24)
                    asn = "AS%s" % info["asn"] if info.get("asn") else "-"
                    sec = info.get("sec") or {}
                    flags = []
                    for label, key in (("VPN", "vpn"), ("代理", "proxy"), ("Tor", "tor")):
                        if sec.get(key):
                            flags.append(label)
                    tag = (" [" + ",".join(flags) + "]") if flags else ""
                    lines.append("%-16s  %-14s  %-24s  %-9s%s" % (ip, place, org, asn, tag))
                    # 逐个加入历史
                    self.history = add_history(self.history, ip, "ip", place)
            show("\n".join(lines) or "无结果")
            save_history(self.history)
            self.set_status("批量查询完成 · %d 个 IP" % len(rows), GREEN)

        btnbar = tk.Frame(win, bg=BG)
        btnbar.pack(fill="x", padx=16, pady=(6, 14))
        go = tk.Label(btnbar, text="查询", bg=ACCENT, fg="#1a1200", font=self.f_ui_b,
                      padx=18, pady=5, cursor="hand2")
        go.pack(side="left")
        go.bind("<Button-1>", lambda e: do_query())
        cp = tk.Label(btnbar, text="复制结果", bg=CARD2, fg=MUTED, font=self.f_ui,
                      padx=12, pady=5, cursor="hand2")
        cp.pack(side="left", padx=(8, 0))
        cp.bind("<Button-1>", lambda e: self._clipboard(result.get("1.0", "end").strip(), win))
        win.bind("<Escape>", lambda e: win.destroy())

    def open_history(self):
        win = tk.Toplevel(self.root)
        win.title("查询历史")
        win.configure(bg=BG)
        win.attributes("-topmost", True)
        win.geometry("520x400+%d+%d" % (self.root.winfo_x() + 20, self.root.winfo_y() + 20))
        win.resizable(False, False)

        tk.Label(win, text="最近查询（点一条重新查询）", bg=BG, fg=ACCENT,
                 font=self.f_big, anchor="w").pack(fill="x", padx=16, pady=(14, 8))

        frame = tk.Frame(win, bg=CARD, highlightthickness=1, highlightbackground=LINE)
        frame.pack(fill="both", expand=True, padx=16)
        canvas = tk.Canvas(frame, bg=CARD, highlightthickness=0)
        scroll = tk.Scrollbar(frame, command=canvas.yview, bg=CARD2, troughcolor=CARD, width=10)
        canvas.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        canvas.configure(yscrollcommand=scroll.set)
        inner = tk.Frame(canvas, bg=CARD)
        canvas.create_window((0, 0), window=inner, anchor="nw")
        inner.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))

        def rerender():
            for c in inner.winfo_children():
                c.destroy()
            if not self.history:
                tk.Label(inner, text="（暂无历史，查一个 IP 试试）", bg=CARD, fg=DIM,
                         font=self.f_ui, anchor="w").pack(fill="x", padx=12, pady=12)
                return
            for item in self.history:
                q = item.get("query")
                summary = _clip(item.get("summary") or "", 26)
                at = item.get("at") or ""
                rowf = tk.Frame(inner, bg=CARD)
                rowf.pack(fill="x", padx=8, pady=2)

                def make_cmd(qq):
                    def cmd(e=None):
                        self.entry.delete(0, "end")
                        self.entry.insert(0, qq)
                        self.run_query()
                        win.destroy()
                    return cmd

                lbl = tk.Label(rowf, text="%s  ·  %s" % (q, summary), bg=CARD, fg=FG,
                               font=self.f_ui, anchor="w", cursor="hand2")
                lbl.pack(side="left", fill="x", expand=True)
                lbl.bind("<Button-1>", make_cmd(q))
                tk.Label(rowf, text=at[5:], bg=CARD, fg=DIM, font=self.f_tiny).pack(side="right")

        rerender()
        btnbar = tk.Frame(win, bg=BG)
        btnbar.pack(fill="x", padx=16, pady=12)

        def clear():
            self.history = []
            save_history(self.history)
            rerender()

        clr = tk.Label(btnbar, text="清空历史", bg=CARD2, fg=RED, font=self.f_ui,
                       padx=12, pady=5, cursor="hand2")
        clr.pack(side="right")
        clr.bind("<Button-1>", lambda e: clear())
        win.bind("<Escape>", lambda e: win.destroy())

    def _clipboard(self, text, win=None):
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.set_status("已复制到剪贴板", GREEN)
        if win:
            self.set_status("已复制到剪贴板", GREEN)

    def _context_menu(self, event):
        """结果区右键菜单。"""
        result = self.last_result
        menu = tk.Menu(self.root, tearoff=0, bg=CARD2, fg=FG,
                       activebackground=ACCENT, activeforeground="#1a1200")
        ip = None
        if result and result.get("kind") == "ip":
            ip = (result.get("data") or {}).get("ip")
        if ip:
            menu.add_command(label="复制 IP", command=lambda: self._clipboard(ip))
            info = result["data"]
            loc = " ".join(x for x in (info.get("cc"), info.get("country"),
                                       info.get("city")) if x)
            if loc:
                menu.add_command(label="复制位置", command=lambda: self._clipboard(loc))
            menu.add_command(label="复制完整结果", command=self.copy_result)
            menu.add_separator()
            menu.add_command(label="在浏览器打开 (ipinfo.dkly.net)",
                             command=lambda: self._open_url(HOST + "/" + urllib.parse.quote(ip)))
        else:
            menu.add_command(label="复制结果", command=self.copy_result)
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()

    def _open_url(self, url):
        try:
            import webbrowser
            webbrowser.open(url)
            self.set_status("已在浏览器打开", GREEN)
        except Exception as exc:
            self.set_status("打开失败：%s" % exc, RED)

    # -------------------------------------------------- 设置

    def _update_mode_hint(self):
        if self.cfg.get("api_key"):
            self.set_status("就绪 · 已配置 API key（完整数据 + DNS 额度）", GREEN)
        else:
            self.set_status("就绪 · 免 key 模式（点「设置」填 key 解锁批量/完整字段）", DIM)

    def open_help(self):
        win = tk.Toplevel(self.root)
        win.title("帮助")
        win.configure(bg=BG)
        win.attributes("-topmost", True)
        win.geometry("520x560+%d+%d" % (self.root.winfo_x() + 20, self.root.winfo_y() + 30))
        win.resizable(False, False)

        tk.Label(win, text="dkly IP Terminal · 帮助", bg=BG, fg=ACCENT,
                 font=self.f_big, anchor="w").pack(fill="x", padx=16, pady=(14, 8))

        frame = tk.Frame(win, bg=CARD, highlightthickness=1, highlightbackground=LINE)
        frame.pack(fill="both", expand=True, padx=16)
        text = tk.Text(frame, bg=CARD, fg=FG, font=self.f_ui, relief="flat", bd=0,
                       highlightthickness=0, wrap="word", padx=12, pady=10)
        text.pack(fill="both", expand=True)
        scroll = tk.Scrollbar(frame, command=text.yview, bg=CARD2, troughcolor=CARD,
                              width=10)
        scroll.pack(side="right", fill="y")
        text.configure(yscrollcommand=scroll.set)

        help_text = (
            "【怎么查】\n"
            "· 输入 IP（如 8.8.8.8）→ 地理位置卡片：国家/城市/ASN/ISP/时区 + VPN·代理·Tor·托管标记\n"
            "· 输入域名（如 github.com）→ DNS 记录：A/AAAA/MX/NS/TXT 等\n"
            "· 留空直接查询 → 查本机公网 IP\n"
            "· 回车或点「查询」执行\n"
            "· 结果区右键：复制 IP / 复制位置 / 浏览器打开\n\n"
            "【批量 / 历史】\n"
            "· 点底部「批量」：一次查最多 10 个 IP（每行一个或空格/逗号分隔），出表格\n"
            "· 点底部「历史」：最近 50 条查询，点一条即可重查，可清空\n"
            "· 历史存在本机 APPDATA/dkly-ip-terminal/history.json\n\n"
            "【API Key】\n"
            "· 点「设置」填入 dklyIPdatabase 的 key，解锁完整字段 + DNS 额度\n"
            "· 免费注册：ipinfo.dkly.net/dashboard/register.php\n"
            "· 不填 key 也能用（免 key 端点），key 只存在本机，不会上传\n\n"
            "【窗口操作】\n"
            "· 拖标题栏移动；双击标题或点 📌 切换置顶\n"
            "· 点「—」或按 Esc 收起为标题条；点「✕」退出\n"
            "· 「复制」把当前结果拷到剪贴板\n"
            "· 查询历史会记住上次位置\n\n"
            "【两种模式】\n"
            "· 免 key：IP 基础字段 + DNS，够日常用\n"
            "· 带 key：完整字段（货币 / EU / 公司类型 / 中继·威胁信号）\n\n"
            "【数据来源】\n"
            "dklyIPdatabase — 免费非商业 IP 地理位置 API\n"
            "ipinfo.dkly.net  ·  版本 " + VERSION + "\n"
        )
        text.insert("1.0", help_text)
        text.configure(state="disabled")

        close = tk.Label(win, text="知道了", bg=ACCENT, fg="#1a1200", font=self.f_ui_b,
                         padx=20, pady=5, cursor="hand2")
        close.pack(pady=12)
        close.bind("<Button-1>", lambda e: win.destroy())
        win.bind("<Escape>", lambda e: win.destroy())

    def open_settings(self):
        win = tk.Toplevel(self.root)
        win.title("设置")
        win.configure(bg=BG)
        win.attributes("-topmost", True)
        win.geometry("+%d+%d" % (self.root.winfo_x() + 40, self.root.winfo_y() + 60))
        win.resizable(False, False)

        tk.Label(win, text="dklyIPdatabase API Key", bg=BG, fg=FG, font=self.f_ui_b,
                 anchor="w").pack(fill="x", padx=16, pady=(14, 2))
        tk.Label(win, text="留空则使用免 key 端点（仅 IP 基础字段）。\n免费注册：ipinfo.dkly.net/dashboard/register.php",
                 bg=BG, fg=DIM, font=self.f_tiny, justify="left", anchor="w").pack(fill="x", padx=16)

        entry = tk.Entry(win, bg=CARD2, fg=FG, insertbackground=ACCENT, relief="flat",
                         font=self.f_mono, width=44, highlightthickness=1,
                         highlightbackground=LINE)
        entry.pack(fill="x", padx=16, pady=10, ipady=5)
        entry.insert(0, self.cfg.get("api_key") or "")
        entry.focus_set()

        def save():
            self.cfg["api_key"] = entry.get().strip()
            save_config(self.cfg)
            self._update_mode_hint()
            win.destroy()

        buttons = tk.Frame(win, bg=BG)
        buttons.pack(fill="x", padx=16, pady=(0, 14))
        tk.Label(buttons, text="保存", bg=ACCENT, fg="#1a1200", font=self.f_ui_b, padx=16,
                 pady=5, cursor="hand2").pack(side="right")
        buttons.winfo_children()[0].bind("<Button-1>", lambda e: save())
        cancel = tk.Label(buttons, text="取消", bg=CARD2, fg=MUTED, font=self.f_ui, padx=14,
                          pady=5, cursor="hand2")
        cancel.pack(side="right", padx=(0, 8))
        cancel.bind("<Button-1>", lambda e: win.destroy())
        entry.bind("<Return>", lambda e: save())
        win.bind("<Escape>", lambda e: win.destroy())


def enable_dpi_awareness():
    if os.name != "nt":
        return
    try:
        from ctypes import windll
        try:
            windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            windll.user32.SetProcessDPIAware()
    except Exception:
        pass


def main(argv):
    if "--selftest" in argv:
        idx = argv.index("--selftest")
        return selftest(argv[idx + 1:] or ["", "8.8.8.8", "1.1.1.1", "github.com"])
    if "--version" in argv:
        print(VERSION)
        return 0
    enable_dpi_awareness()
    root = tk.Tk()
    app = App(root)
    if "--help-window" in argv:
        root.after(200, app.open_help)
    if "--bulk" in argv:
        root.after(200, app.open_bulk)
    if "--history" in argv:
        root.after(200, app.open_history)
    if len(argv) > 1 and argv[1] and not argv[1].startswith("-"):
        app.entry.insert(0, argv[1])
        root.after(200, app.run_query)
    root.mainloop()
    return 0


def _fatal_hook(exc_type, exc, tb):
    import traceback
    try:
        path = os.path.join(config_dir(), "error.log")
        os.makedirs(config_dir(), exist_ok=True)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write("\n--- %s ---\n" % time.strftime("%Y-%m-%d %H:%M:%S"))
            traceback.print_exception(exc_type, exc, tb, file=fh)
    except Exception:
        pass
    raise SystemExit(1)


if __name__ == "__main__":
    sys.excepthook = _fatal_hook
    sys.exit(main(sys.argv))

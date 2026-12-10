"""Coordinate the tray, hotkey, monitoring and update jobs."""

import time
from queue import Empty

from ..config import (
    KEY_DECRYPT_FAILED,
    alert_on_risk_enabled,
    global_hotkey_enabled,
    ignored_update_version,
    monitor_interval_seconds,
    web_guard_enabled,
)
from ..updater import check_for_update
from ..reputation import lookup_assessment_ip
from ..status import STATUS_CLEAN, STATUS_RISK, detect_egress_change, format_tray_tooltip
from ..web_guard import is_whitelisted, whitelist_domains
from ..win_browser_monitor import SUPPORTED as BROWSER_SUPPORTED
from ..win_hotkey import SUPPORTED as HOTKEY_SUPPORTED
from ..win_tray import SUPPORTED as TRAY_SUPPORTED
from .widgets import run_background, set_icon


class DesktopServices:
    def _start_tray(self):
        if not TRAY_SUPPORTED:
            return
        if self._tray.start_background():
            self._tray_deadline = time.monotonic() + 2.0
            self._tray_poll = self.root.after(50, self._poll_tray_actions)

    def _poll_tray_actions(self):
        self._tray_poll = None
        if not self._tray.active:
            if not self._tray.ready and time.monotonic() < self._tray_deadline:
                self._tray_poll = self.root.after(50, self._poll_tray_actions)
            return
        if self.btn_tray is None:
            self.btn_tray = self._bar_button(self.bar, "↓", self.hide_to_tray, "muted")
            self.btn_tray.pack_configure(before=self.btn_pin)
        self._tray_poll = self.root.after(50, self._poll_tray_actions)
        while True:
            try:
                action = self._tray.actions.get_nowait()
            except Empty:
                break
            if action == "show":
                self.activate()
            elif action == "check_self":
                self.check_self_ip()
            elif action == "copy_self":
                if self._egress and self._egress.get("ip"):
                    self._clipboard(self._egress["ip"])
                else:
                    self.set_status("尚未获取本机 IP", self.palette["muted"])
            elif action == "guide":
                self.activate()
                self.open_guide()
            elif action == "web_guard":
                self.activate()
                self.open_web_guard()
            elif action == "web_toggle":
                self.toggle_web_guard()
            elif action == "web_trust":
                self.trust_web_guard_host()
            elif action == "check_update":
                self.activate()
                self.open_update_dialog(self._latest_update)
            elif action == "quit":
                self.quit()
                return

    def stop_tray(self):
        if self._tray_poll is not None:
            self.root.after_cancel(self._tray_poll)
            self._tray_poll = None
        self._tray.stop()

    def _check_update_silently(self):
        self._update_job = None

        def done(info, error):
            if error is not None or not info or not info.get("has_update"):
                return
            if info["latest"] == ignored_update_version(self.cfg):
                return
            self._latest_update = info
            self._show_update_badge(info)
            self._tray.notify(
                "PureIP 发现新版本 v%s" % info["latest"],
                "当前版本 v%s，点击标题栏更新提示或托盘「检查更新」获取新版。" % info["current"],
                level=STATUS_CLEAN,
            )

        run_background(self.root, self.root, check_for_update, done)

    def _show_update_badge(self, info):
        if info and info.get("has_update") and info["latest"] != ignored_update_version(self.cfg):
            self.btn_update.configure(text="↑ v%s" % info["latest"])
            if not self.btn_update.winfo_ismapped():
                self.btn_update.pack(side="right", fill="y", padx=(0, 2))
        else:
            self.btn_update.configure(text="")
            self.btn_update.pack_forget()

    def _update_global_hotkey(self):
        if not HOTKEY_SUPPORTED:
            return
        if not global_hotkey_enabled(self.cfg):
            self.stop_global_hotkey()
        elif self._hotkey_poll is None and self._hotkey.start_background():
            self._hotkey_deadline = time.monotonic() + 1.0
            self._hotkey_poll = self.root.after(50, self._poll_global_hotkey)

    def _poll_global_hotkey(self):
        self._hotkey_poll = None
        if not self._hotkey.ready and time.monotonic() < self._hotkey_deadline:
            self._hotkey_poll = self.root.after(50, self._poll_global_hotkey)
            return
        if not self._hotkey.active:
            message = "全局快捷键 Ctrl+Alt+I 已被占用"
            if self.cfg.get(KEY_DECRYPT_FAILED):
                message = self.status.cget("text") + "\n" + message
            self.set_status(message, self.palette["warn_fg"])
            return
        self._hotkey_poll = self.root.after(50, self._poll_global_hotkey)
        if self._hotkey_pressed.is_set():
            self._hotkey_pressed.clear()
            self.activate()

    def stop_global_hotkey(self):
        if self._hotkey_poll is not None:
            self.root.after_cancel(self._hotkey_poll)
            self._hotkey_poll = None
        self._hotkey.stop()
        self._hotkey_pressed.clear()

    def stop_monitor(self):
        if self._monitor_job is not None:
            self.root.after_cancel(self._monitor_job)
            self._monitor_job = None

    def _schedule_monitor(self):
        self.stop_monitor()
        interval = monitor_interval_seconds(self.cfg)
        if interval > 0:
            self._monitor_job = self.root.after(interval * 1000, self._run_monitor_check)

    def _run_monitor_check(self):
        self._monitor_job = None
        self._schedule_monitor()
        if self.busy:
            return
        key = self.cfg.get("api_key") or None

        def done(info, error):
            if error is not None:
                self.bar_badge.set_level(STATUS_RISK)
                self.orb_icon.set_level(STATUS_RISK)
                self._tray.update(STATUS_RISK, "PureIP\n本机出口检测失败")
                return
            info = self._reuse_egress_info(info)
            if self.last_result is None or self._showing_self:
                self._render({"kind": "ip", "query": "", "data": info, "self_check": True})
            else:
                self._apply_egress(info, self._ip_assessment(info, True))
            self._enrich_ip(info)

        run_background(self.root, self.root, lambda: lookup_assessment_ip("", key), done)

    def _apply_egress(self, info, assessment):
        change = detect_egress_change(self._egress, info, assessment)
        level = assessment["level"]
        self._egress = {
            "ip": info.get("ip") or "",
            "cc": info.get("cc") or "",
            "level": level,
            "info": info,
            "assessment": assessment,
        }
        self.bar_badge.set_level(level)
        self.orb_icon.set_level(level)
        set_icon(self.root, level)
        self._tray.update(level, format_tray_tooltip(info, assessment))
        self._refresh_bar_title()
        if change is not None:
            self.set_status(change["message"], self._level_color(level))
            if change["became_risk"] and alert_on_risk_enabled(self.cfg):
                self._tray.notify("出口 IP 存在风险",
                                  "%s\n%s" % (change["message"], assessment["headline"]),
                                  level=STATUS_RISK)
        return change

    def _update_web_guard(self):
        enabled = BROWSER_SUPPORTED and web_guard_enabled(self.cfg)
        self._web_monitor.configure(enabled, self.cfg.get("web_guard_whitelist", ()))
        self._tray.set_web_guard_state(enabled, bool(self._web_last_alert))
        if enabled and self._web_poll is None:
            self._web_poll = self.root.after(200, self._poll_web_guard)
        if not enabled and self._web_poll is not None:
            self.root.after_cancel(self._web_poll)
            self._web_poll = None
        if not enabled:
            while True:
                try:
                    self._web_events.get_nowait()
                except Empty:
                    break

    def _poll_web_guard(self):
        self._web_poll = self.root.after(200, self._poll_web_guard)
        while True:
            try:
                row = self._web_events.get_nowait()
            except Empty:
                break
            if is_whitelisted(row["host"], self.cfg.get("web_guard_whitelist", ())):
                continue
            self._web_recent.appendleft(row)
            if row["alert"]:
                self._web_last_alert = row["host"]
                self._tray.set_web_guard_state(True, True)
                message = "%s · %s · %d分" % (row["label"], row["host"], row["score"])
                self._tray.notify("PureIP 网页护盾", message, level=row["level"])
                self.set_status("网页护盾 · " + message, self._level_color(row["level"]))

    def toggle_web_guard(self):
        if not BROWSER_SUPPORTED:
            return
        enabled = not web_guard_enabled(self.cfg)
        if self._save_config(dict(self.cfg, web_guard_enabled=enabled)):
            self._update_web_guard()
            self.set_status("网页护盾 · " + ("已开启" if enabled else "已暂停"))

    def trust_web_guard_host(self, host=None):
        host = host or self._web_last_alert
        trusted = whitelist_domains([host])
        if not trusted:
            return False
        domains = whitelist_domains(self.cfg.get("web_guard_whitelist", ())) | trusted
        if not self._save_config(dict(self.cfg, web_guard_whitelist=sorted(domains))):
            return False
        if is_whitelisted(self._web_last_alert, domains):
            self._web_last_alert = None
        self._update_web_guard()
        self.set_status("网页护盾 · 已信任 " + host)
        return True

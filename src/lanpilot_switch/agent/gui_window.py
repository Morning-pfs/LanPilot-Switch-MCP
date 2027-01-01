"""B is the only listener. The close button and WM_DELETE_WINDOW share one deadline."""

import base64
import ctypes
import hashlib
import json
import logging
import os
import queue
import sys
import threading
import time
import tkinter as tk
from ctypes import wintypes as W
from dataclasses import asdict
from tkinter import ttk

from lanpilot_switch import discovery, overlay
from lanpilot_switch import pairing as protocol
from lanpilot_switch.i18n import Language
from lanpilot_switch.ui import (
    ACCENT,
    BG,
    BORDER,
    BUTTON,
    CARD,
    GREEN,
    HOVER,
    INK,
    RED,
    SUB,
    YELLOW,
    Window,
    field,
    label,
    row,
    set_app_id,
    style_window,
)

from . import firewall, pair_window
from .capabilities.dpi_win32 import api
from .capabilities.hotkey import Hotkey
from .capabilities.sys_ops import admin


class Panel(Window):
    def __init__(self, root, service, hotkey):
        self.service = service
        self.state = service.state
        self.hotkey = hotkey
        self.exiting = self.stopped = self.shown = self.changing = False
        self.fire_stop = threading.Event()
        self.notice_key = "warning"
        self.admin = admin()
        super().__init__(root, Language(self.state.cfg.get("language"), self.state.language), "agent")
        root.protocol("WM_DELETE_WINDOW", self.close)
        self.heading(self.top, "admin" if self.admin else "standard", 9, YELLOW if self.admin else SUB).pack(
            side="right", padx=6
        )
        status = row(self.outer, pady=(0, 10))
        self.status = label(status, size=12, bold=True, wraplength=475)
        self.status.pack(side="left")
        self.shortcut = label(status, size=9, fg=SUB, wraplength=345)
        self.shortcut.pack(side="right", padx=(15, 0))
        self.capture_warning = self.heading(
            self.outer, "capture_warning", 10, YELLOW, bold=True, wraplength=680
        )
        self.banner = row(self.outer, card=True, pady=(0, 10))
        self.banner.configure(pady=8)
        self.mode_button = self.button(self.banner, "read_only_off", self.toggle_read_only)
        self.mode_button.pack(side="right", padx=(12, 0))
        self.activity_label = label(self.banner, size=10, bold=True, wraplength=490)
        self.activity_label.pack(side="left", fill="x", expand=True)
        bottom = row(self.outer)
        bottom.pack_configure(side="bottom")
        body = self.scrolling_page(self.outer)
        card = row(body, card=True)
        ips = [ip for ip in service.bound_addresses if ip != "127.0.0.1"] or ["127.0.0.1"]
        self.certificate = getattr(service, "certificate", None)
        scheme = "https" if self.certificate else "http"
        self.url = f"{scheme}://{ips[0] if ips else '127.0.0.1'}:{service.port}"
        self.heading(card, "address", 9, SUB).pack(fill="x")
        label(card, self.url, 15, ACCENT, True).pack(fill="x")
        if self.certificate:
            fingerprint = hashlib.sha256(base64.b64decode(self.certificate, validate=True)).hexdigest()
            label(card, "SHA-256  " + fingerprint, 9, SUB, wraplength=660).pack(fill="x")
        self.extra = label(card, fg=SUB, size=9, wraplength=640)
        self.addresses = ips
        if len(ips) != 1 or ips == ["127.0.0.1"]:
            self.extra.pack(fill="x")
        pairing = row(card, pady=(8, 0))
        self.pair_button = self.button(pairing, "open_pair", self.pair, GREEN, BG)
        self.pair_button.pack(side="left")
        self.digits = label(pairing, size=21, fg=GREEN, bold=True)
        self.digits.pack(side="left", padx=14)
        self.countdown = label(pairing, fg=YELLOW)
        self.countdown.pack(side="left")
        self.discoverable = False
        secret = row(card, pady=8)
        self.heading(secret, "token", 10, SUB).pack(side="left")
        self.secret = tk.StringVar(root, value=self.state.cfg["token"])
        self.token = field(secret, self.secret, True)
        self.token.config(state="readonly")
        self.token.pack(side="left", fill="x", expand=True, padx=10, ipady=4)
        self.show = self.button(secret, "show", self.reveal)
        self.show.pack(side="left", padx=(0, 8))
        self.button(secret, "copy_pair", self.copy, ACCENT, BG).pack(side="right")
        tools = row(card)
        self.firebuttons = []
        for key, op in (("allow", "add"), ("remove_rule", "remove")):
            btn = self.button(tools, key, lambda action=op: self.rule(action))
            btn.pack(side="left", padx=(0, 8))
            self.firebuttons.append(btn)
        self.button(tools, "rotate", self.rotate).pack(side="right")
        group = row(card, pady=(8, 0))
        self.link_status = label(group, fg=ACCENT, wraplength=330, size=9)
        self.link_status.pack(side="left")
        self.link_off = self.button(group, "link_off", lambda: self.change_overlay(None))
        self.link_off.pack(side="right")
        self.link_on = self.button(group, "link_on", self.configure_overlay)
        self.link_on.pack(side="right", padx=6)
        self.heading(body, "audit", 11, bold=True).pack(fill="x", pady=(12, 4))
        logs = row(body, expand=True)
        self.history = tk.Text(
            logs,
            width=77,
            height=6,
            state="disabled",
            wrap="word",
            font=("Consolas", 10),
            bg=CARD,
            fg=SUB,
            bd=0,
            highlightthickness=1,
            highlightcolor=ACCENT,
            highlightbackground=BORDER,
            selectbackground=HOVER,
            selectforeground=INK,
            insertbackground=INK,
            padx=12,
            pady=10,
        )
        bar = ttk.Scrollbar(logs, orient="vertical", command=self.history.yview)
        bar.pack(side="right", fill="y")
        self.history.configure(yscrollcommand=bar.set)
        self.history.pack(side="left", fill="both", expand=True)
        self.history.tag_configure("bad", foreground=YELLOW)
        self.hint = label(body, size=9, fg=SUB, wraplength=700)
        self.hint.pack(side="bottom", before=logs, fill="x", pady=10)
        self.showing_resume = False
        self.pause = self.button(bottom, "pause", self.change_pause, YELLOW, BG)
        self.pause.pack(side="left")
        self.exit_button = self.button(bottom, "exit", self.close, RED)
        self.exit_button.pack(side="right")
        self.refresh()
        self.tick()

    def protect_panel(self):
        try:
            hwnd = api("GetAncestor", W.HWND, W.HWND, W.UINT)(self.root.winfo_id(), 2)
            exclude = api("SetWindowDisplayAffinity", W.BOOL, W.HWND, W.DWORD)
            if hwnd and exclude(hwnd, 0x11):  # WDA_EXCLUDEFROMCAPTURE
                return
            logging.warning("SetWindowDisplayAffinity failed (Win32 %s)", ctypes.get_last_error())
        except (AttributeError, OSError):
            logging.warning("SetWindowDisplayAffinity unavailable")
        self.capture_warning.pack(before=self.banner, fill="x", pady=(0, 10))
        self.refresh()

    def change_pause(self):
        # A hotkey may have paused the service since the last render of the Pause button.
        if self.showing_resume:
            self.state.resume_local()
        else:
            self.state.pause()
        self.render()

    def pair(self):
        if self.state.pairing:
            self.state.cancel_pairing()
        elif self.certificate and not self.exiting:
            if not protocol.usable(self.state.cfg["token"]):
                return self.error("refresh_before_pair")
            try:
                window = self.state.open_pairing(self.certificate)
            except Exception:
                return self.error("pair_error")
            self.discoverable = False
            try:
                self.discoverable = discovery.listen(self.service, window)
            except Exception:
                pass  # A direct IP remains available on the existing HTTPS port.
        self.render()

    def render_pairing(self):
        with self.state.lock:
            try:
                window = pair_window.current(self.state)
                digits = window.code[:3] + " " + window.code[3:]
                countdown = self.tr("countdown", seconds=window.seconds(), tries=3 - window.failures)
                self.state.pin_visible = True
            except ValueError:
                digits = countdown = ""
        if not digits and self.state.pin_visible:
            self.digits.config(text="")
            self.root.update_idletasks()
            with self.state.lock:
                self.state.pin_visible = False
        self.digits.config(text=digits)
        self.countdown.config(text=countdown)
        self.pair_button.config(
            text=self.tr("cancel_pair" if digits else "open_pair"),
            bg=YELLOW if digits else GREEN,
            state="disabled" if self.exiting or self.state.paused or not self.certificate else "normal",
        )
        if digits:
            return "pair_active" if self.discoverable else "pair_direct"
        return self.state.pair_notice

    def toggle_read_only(self):
        if self.exiting:
            return
        try:
            self.state.set_read_only(not self.state.read_only)
        except (OSError, ValueError):
            self.render()
            return self.error("read_only_save_error" if self.state.read_only else "save_error")
        self.render()

    def render_activity(self, status, source):
        restricted = status["read_only"]
        self.mode_button.config(
            text=self.tr("read_only_on" if restricted else "read_only_off"),
            bg=ACCENT if restricted else BUTTON,
            fg=BG if restricted else INK,
        )
        background, border, color = CARD, BORDER, SUB
        if status["paused"]:
            text = self.tr("paused_activity")
            background, border, color = "#412231", "#ee8392", INK
        elif status["busy"] and source:
            text = self.tr("controlled", client=source[0], ip=source[1])
            if restricted:
                text += " · " + self.tr("read_only")
            background, border, color = "#402831", "#ff947d", YELLOW
        elif source:
            age = status["last_activity_age_sec"]
            elapsed = (
                self.tr("seconds_ago", count=age) if age < 60 else self.tr("minutes_ago", count=age // 60)
            )
            text = self.tr("recent", client=source[0], ip=source[1], elapsed=elapsed)
        else:
            text = self.tr("no_activity")
        self.banner.config(bg=background, highlightbackground=border, highlightcolor=border)
        self.activity_label.config(text=text, bg=background, fg=color)

    def render(self):
        status, source = self.state.activity()
        paused = status["paused"]
        title = self.tr(
            "stopping"
            if self.exiting
            else "paused"
            if paused
            else "pair_status"
            if self.state.pairing
            else "running"
        )
        self.status.config(text="●  " + title, fg=YELLOW if paused else GREEN)
        self.render_activity(status, source)
        link = self.state.overlay
        pending = self.state.cfg.get("pending_rule")
        self.link_status.config(
            text=self.tr("link_active", local=link.local, peer=link.peer)
            if link
            else self.tr("link_pending" if pending else "link_disabled")
        )
        self.link_on.config(
            state="disabled" if link or pending or self.changing or self.exiting else "normal"
        )
        self.link_off.config(
            state="disabled" if self.changing or self.exiting or not (link or pending) else "normal"
        )
        self.showing_resume = paused
        self.pause.config(text=self.tr("resume" if paused else "pause"), bg=GREEN if paused else YELLOW)
        key = self.hotkey.binding
        self.shortcut.config(
            text=self.tr("hotkey", keys=key.upper()) if key else self.tr("no_hotkey"),
            fg=SUB if key else YELLOW,
        )
        self.show.config(text=self.tr("hide" if self.shown else "show"))
        self.extra.config(
            text=self.tr("others", ips=" / ".join(self.addresses[1:]))
            if len(self.addresses) > 1
            else self.tr("local")
        )
        pairing_notice = self.render_pairing()
        self.hint.config(
            text=self.tr(
                "audit_error"
                if self.state.audit_error
                else "auth_alert"
                if time.monotonic() < self.state.auth_alert
                else pairing_notice
                or (
                    "read_only_hint"
                    if status["read_only"] and self.notice_key == "warning"
                    else self.notice_key
                ),
                port=self.service.port,
            ),
            fg=YELLOW if self.state.audit_error or time.monotonic() < self.state.auth_alert else SUB,
        )

    def reveal(self):
        self.shown = not self.shown
        self.token.config(show="" if self.shown else "*")
        self.render()

    def copy(self):
        if not self.ask("copy_pair", "copy_confirm"):
            return
        record = {"default_host": "b", "hosts": {"b": {"url": self.url, "token": self.state.cfg["token"]}}}
        if self.certificate:
            record["hosts"]["b"].update(certificate=self.certificate, require_pin=True)
        self.state.pair_notice = None
        self.copy_text(json.dumps(record, ensure_ascii=False, indent=2))
        self.notice_key = "copied_pair"
        self.render()

    def rotate(self):
        if self.ask("rotate", "rotate_confirm"):
            try:
                self.state.rotate()
            except Exception:
                self.error("save_error")
                return
            self.state.pair_notice = None
            self.secret.set(self.state.cfg["token"])
            if self.shown:
                self.reveal()
            self.notice_key = "rotated"
            self.render()

    def rule(self, action):
        if self.changing or self.exiting:
            return
        if not getattr(sys, "frozen", False):
            return self.error("frozen_only")
        if action == "add" and not self.ask("allow", "rule_confirm", port=self.service.port):
            return
        self.changing = True
        for button in self.firebuttons:
            button.config(state="disabled")
        self.state.pair_notice = None
        self.notice_key = "busy"
        self.render()

        def done(result):
            self.changing = False
            for button in self.firebuttons:
                button.config(state="normal")
            self.notice_key = (
                "rule_error" if isinstance(result, Exception) else "rule_ok" if result else "rule_off"
            )
            self.render()

        self.fire_task = self.background(
            lambda: firewall.manage_rules(action, self.service.port, self.fire_stop), done
        )

    def configure_overlay(self):
        if self.admin:
            return self.error("link_admin")
        if not getattr(sys, "frozen", False):
            return self.error("frozen_only")
        if not protocol.usable(self.state.cfg["token"]):
            return self.error("refresh_before_pair")
        choices = overlay.tunnels()
        if not choices:
            return self.error("no_tunnel")
        child = tk.Toplevel(self.root, bg=BG)
        child.title(self.tr("link_on"))
        child.transient(self.root)
        style_window(child)
        box = row(child, card=True)
        label(box, self.tr("link_help"), wraplength=530).pack(fill="x")
        which = ttk.Combobox(box, state="readonly", width=65, values=list(map(str, choices)))
        which.pack(fill="x", pady=8)
        which.current(0)
        peer = tk.StringVar(child)
        field(box, peer).pack(fill="x", ipady=6)

        def dismiss():
            child.grab_release()
            child.destroy()

        def grab(event):
            if event.widget is child and child.winfo_viewable():
                child.grab_set()

        def accept():
            selected = choices[which.current()]
            try:
                link = overlay.Link(selected.alias, selected.local, peer.get().strip())
                link.check()
            except Exception:
                return self.error("bad_tunnel", parent=child)
            dismiss()
            if self.ask(
                "link_on",
                "link_confirm",
                alias=link.alias,
                local=link.local,
                peer=link.peer,
                port=self.service.port,
            ):
                self.change_overlay(link)

        self.button(box, "link_on", accept, ACCENT, BG).pack(pady=(12, 0))
        child.protocol("WM_DELETE_WINDOW", dismiss)
        child.bind("<Map>", grab, add="+")

    def cleanup_rule(self):
        record = self.state.cfg.get("pending_rule")
        if record:
            link = overlay.Link(**record["link"])
            firewall.manage_rules("remove", record["port"], link=link)
            self.state.remember_rule(None)

    def change_overlay(self, link):
        if self.changing or self.exiting:
            return
        self.changing = True
        for button in self.firebuttons:
            button.config(state="disabled")
        self.state.pair_notice = None
        self.notice_key = "busy"
        self.render()

        def work():
            if not link:
                if self.state.overlay:
                    self.service.switch_overlay(None)
                self.cleanup_rule()
                return False
            if admin() or self.state.cfg.get("pending_rule"):
                raise PermissionError
            link.check()
            self.state.remember_rule(dict(port=self.service.port, link=asdict(link)))
            firewall.manage_rules("add", self.service.port, self.fire_stop, link=link)
            try:
                if self.fire_stop.is_set():
                    raise InterruptedError
                self.service.switch_overlay(link)
            except Exception:
                self.cleanup_rule()
                raise
            return True

        def done(result):
            self.changing = False
            for button in self.firebuttons:
                button.config(state="normal")
            self.notice_key = "rule_error" if isinstance(result, Exception) else "warning"
            self.render()
            if isinstance(result, Exception) and not self.exiting:
                self.error("rule_error")

        self.fire_task = self.background(work, done)

    def tick(self):
        if self.exiting:
            return
        if not self.service.thread.is_alive():
            self.close()
            return
        self.state.check_idle()
        self.render()
        self.layout_page()
        for _ in range(60):
            try:
                r = self.state.events.get_nowait()
            except queue.Empty:
                break
            self.history.config(state="normal")
            text = f"{r['time'][11:19]}  {r['client']}  {r['method']} {r['path']}   {r['status']}   {r['elapsed_ms']} ms\n"
            self.history.insert("end", text, "bad" if r["status"] >= 400 else "")
            if int(self.history.index("end-1c").split(".")[0]) > 400:
                self.history.delete("1.0", "2.0")
            self.history.see("end")
            self.history.config(state="disabled")
        self.root.after(220, self.tick)

    def close(self):
        if self.exiting:
            return
        self.exiting = True
        remove_link = bool(self.state.overlay)
        self.cleanup_failed = False
        self.state.cancel_pairing()
        self.service.arm_shutdown()
        self.root.attributes("-disabled", True)
        self.render()

        def shutdown():
            self.fire_stop.set()
            self.state.stop()
            if hasattr(self, "fire_task"):
                self.fire_task.join(2)
            self.hotkey.stop()
            self.stopped = self.service.stop()
            if (
                self.stopped
                and remove_link
                and not (hasattr(self, "fire_task") and self.fire_task.is_alive())
            ):
                self.service.watchdog.cancel()
                try:
                    self.cleanup_rule()
                except Exception:
                    self.cleanup_failed = True

        task = threading.Thread(target=shutdown, daemon=True)
        task.start()

        def poll():
            if task.is_alive():
                self.root.after(40, poll)
            else:
                if self.cleanup_failed:
                    self.root.attributes("-disabled", False)
                    self.error("link_pending")
                self.root.destroy()

        poll()


def run(service):
    set_app_id("agent")
    root = tk.Tk()
    root.withdraw()
    hotkey = Hotkey(service.state)
    hotkey.start()
    try:
        service.start()
        panel = Panel(root, service, hotkey)
        root.deiconify()
        root.update_idletasks()
        panel.protect_panel()
        root.mainloop()
    finally:
        hotkey.stop()
        if service.thread.is_alive() and not service.stop():
            os._exit(1)
    return 0 if panel.stopped else 1

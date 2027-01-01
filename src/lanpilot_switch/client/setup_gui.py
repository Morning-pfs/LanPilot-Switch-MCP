"""Portable pairing wizard. Reads status on startup, writes only on explicit actions."""

import argparse
import json
import sys
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from tkinter import font as tkfont

import httpx

from lanpilot_switch import discovery, overlay
from lanpilot_switch import pairing as protocol
from lanpilot_switch.i18n import LANGUAGES, Language, check_locales, choose, load
from lanpilot_switch.storage import config_path
from lanpilot_switch.ui import (
    ACCENT,
    BG,
    CARD,
    FONT,
    GREEN,
    SUB,
    YELLOW,
    Window,
    field,
    label,
    row,
    set_app_id,
)

from . import installer_core as core
from . import pair
from .client import RemoteError
from .monitor import Monitor


class Setup(Window):
    def __init__(self, root, path, targets=None):
        self.path = Path(path).absolute()
        self.targets = core.targets() if targets is None else targets
        self.custom = None
        self.session = None
        self.pending = False
        self.info = {}
        self.message = "ready"
        self.notice = "mcp_hint"
        self.fields = [tk.StringVar(root) for _ in range(3)]
        self.path_label = tk.StringVar(root)
        self.selected = {}
        self.outcomes = {}
        self.candidates = []
        self.code = tk.StringVar(root)
        self.address = tk.StringVar(root)
        self.port = tk.StringVar(root, value="18765")
        self.expanded = False
        self.scanning = False
        self.scan_state = "scan_hint"
        self.expected = None
        self.certificate = None
        self.mon = Monitor()
        self.probes = {}
        self.latest = {}
        self.poll_timer = None
        self.next_poll = 0
        self.closed = False
        self.load()
        super().__init__(root, Language(self.saved, self.save_language), "setup")
        root.protocol("WM_DELETE_WINDOW", self.close)
        root.bind("<Destroy>", self.destroyed, add="+")
        devices = row(self.outer, card=True, pady=(0, 10))
        heading = row(devices)
        self.heading(heading, "devices", 11, ACCENT, True).pack(side="left")
        self.button(heading, "forget", self.forget).pack(side="right")
        self.button(heading, "new_host", self.new_host).pack(side="right", padx=6)
        device_table = row(devices, pady=6)
        self.devices = ttk.Treeview(
            device_table,
            columns=("host", "current", "ip", "link"),
            show="headings",
            height=3,
            selectmode="browse",
        )
        font = tkfont.Font(root=root, font=(FONT, 10))
        status_width = max(
            font.measure(text) + 16
            for messages in map(load, LANGUAGES)
            for text in (
                messages["device_error"],
                *(
                    messages[key] + " · " + messages["read_only"]
                    for key in ("device_online", "device_busy", "device_paused")
                ),
            )
        )
        for column, width in zip(self.devices["columns"], (125, max(225, status_width), 140, 120)):
            self.devices.column(column, width=width, anchor="w")
        self.devices.column("current", minwidth=status_width)
        bar = ttk.Scrollbar(device_table, orient="vertical", command=self.devices.yview)
        self.devices.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        self.devices.pack(side="left", fill="x", expand=True)
        self.devices.bind("<<TreeviewSelect>>", self.select_host)
        local = row(devices)
        self.heading(local, "local_tunnel", 9, SUB).pack(side="left")
        self.tunnels = overlay.tunnels()
        self.tunnel_list = ttk.Combobox(
            local, state="readonly", values=list(map(str, self.tunnels)), width=35
        )
        self.tunnel_list.pack(side="left", fill="x", expand=True, padx=6)
        if self.tunnels:
            self.tunnel_list.current(0)
        self.button(local, "copy_ip", self.copy_ip).pack(side="right")
        remote = row(devices, pady=(6, 0))
        self.heading(remote, "b_tunnel", 9, SUB).pack(side="left")
        self.b_ip = tk.StringVar(root)
        field(remote, self.b_ip).pack(side="left", ipady=4, padx=6)
        self.button(remote, "bind_ip", self.bind_overlay).pack(side="left")
        self.button(remote, "unbind_ip", lambda: self.bind_overlay(True)).pack(side="right")
        top = row(self.outer, card=True)
        title = row(top)
        self.heading(title, "pair", 12, ACCENT, True).pack(side="left")
        self.scan_button = self.button(title, "scan", self.scan)
        self.scan_button.pack(side="right")
        self.listing = ttk.Combobox(top, state="readonly", width=60, font=("Segoe UI", 10))
        self.listing.pack(fill="x", pady=5)
        self.listing.bind("<<ComboboxSelected>>", self.select_candidate)
        line = row(top)
        for key, var, width in [("ip", self.address, 16), ("port", self.port, 6), ("pin", self.code, 9)]:
            self.heading(line, key, 10, SUB).pack(side="left", padx=(0, 5))
            control = field(line, var)
            control.config(width=width)
            control.pack(side="left", ipady=4, padx=(0, 12))
            var.trace_add("write", self.destination_changed if key != "pin" else self.changed)
            if key == "pin":
                self.pin_entry = control
                control.config(font=("Consolas", 16, "bold"), fg=GREEN)
                control.bind("<Return>", lambda _: self.connect(install=True))
        alias_row = row(top, pady=(6, 0))
        self.heading(alias_row, "host", 10, SUB).pack(side="left")
        field(alias_row, self.fields[0]).pack(side="left", ipady=4, padx=8)
        self.fields[0].trace_add("write", self.changed)
        self.toggle = self.button(top, "advanced", self.toggle_advanced)
        self.toggle.pack(anchor="w", pady=(6, 0))
        self.manual = tk.Frame(top, bg=CARD)
        self.button(self.manual, "paste", self.paste).pack(anchor="e")
        for i, key in enumerate(("url", "token", "config"), 1):
            line = row(self.manual, pady=2)
            self.heading(line, key, 10, SUB, width=15).pack(side="left")
            if key == "config":
                self.button(line, "browse", self.choose_config).pack(side="right", padx=(8, 0))
                entry = field(line, self.path_label)
                entry.config(state="readonly")
            else:
                entry = field(line, self.fields[i], i == 2)
                self.fields[i].trace_add("write", self.changed)
            entry.pack(side="left", fill="x", expand=True, ipady=4)
        conn = row(top, pady=(6, 0))
        self.test = self.button(conn, "test", self.connect)
        self.test.pack(side="left")
        self.result = label(conn, size=9, fg=SUB, wraplength=490)
        self.result.pack(side="left", padx=12)
        bottom = row(self.outer, card=True, pady=(12, 0))
        self.heading(bottom, "integrate", 12, ACCENT, True).pack(fill="x", pady=(0, 5))
        self.statuses = {}
        detected = core.detected(self.targets, check_apps=targets is None)
        for key in [*self.targets, "custom"]:
            line = row(bottom, pady=1)
            self.selected[key] = tk.BooleanVar(root, value=key in detected)
            check = ttk.Checkbutton(line, variable=self.selected[key], text=key, width=18)
            check.pack(side="left")
            if key == "custom":
                self.bound.append((check, key))
                self.button(line, "browse", self.choose_custom).pack(side="right")
            state = label(line, fg=SUB, width=18, size=9)
            state.pack(side="left")
            filename = label(line, fg=SUB, size=9, width=43)
            filename.configure(anchor="e")
            filename.pack(side="right", padx=6)
            self.statuses[key] = (state, filename)
        self.approval = None
        if "Codex" in self.targets:
            policy = row(bottom, pady=(8, 0))
            self.heading(policy, "codex_approval", 10, ACCENT, True).pack(side="left", padx=(0, 12))
            self.approval = ttk.Combobox(policy, state="readonly", width=43)
            self.approval.pack(side="left", fill="x", expand=True)
            self.approval.bind("<MouseWheel>", lambda _: "break")
            self.load_approval()
        actions = row(bottom, pady=(10, 0))
        self.primary = self.button(actions, "one_click", lambda: self.connect(install=True), GREEN, BG)
        self.primary.pack(side="left")
        self.button(actions, "remove", lambda: self.change("remove")).pack(side="left", padx=8)
        self.button(actions, "copy_mcp", lambda: self.change("copy")).pack(side="right")
        self.hint = label(self.outer, fg=SUB, size=9, wraplength=700)
        self.hint.pack(fill="x", pady=(10, 0))
        self.refresh()
        self.populate()
        self.poll()

    def load_approval(self):
        if self.approval is not None:
            _, saved = core.status(self.targets["Codex"], self.path, with_mode=True)
            self.render_approval(core.APPROVAL_MODES.index(saved or "writes"))

    def render_approval(self, index):
        self.approval.configure(values=[self.tr("approval_" + name) for name in core.APPROVAL_MODES])
        self.approval.current(max(0, index))

    def save_language(self, code):
        core.save_language(self.path, code)
        self.original, _ = core.settings(self.path)

    def copy_ip(self):
        i = self.tunnel_list.current()
        if i < 0:
            return self.error("no_tunnel")
        self.copy_text(self.tunnels[i].local)

    def populate(self):
        self.devices.delete(*self.devices.get_children())
        self.latest = {}
        for job in self.probes.values():
            job.cancel()
        self.probes = {}
        self.next_poll = 0
        self.render_devices()
        selected = self.fields[0].get()
        if selected in self.profiles:
            self.devices.selection_set(self.profiles[selected]["host_id"])
            self.show_link(selected)
        else:
            self.b_ip.set("")

    def render_devices(self):
        for column in self.devices["columns"]:
            self.devices.heading(column, text=self.tr(column))
        if not self.tunnels:
            self.tunnel_list.set(self.tr("no_tunnel"))
        for name, p in self.profiles.items():
            ident = p["host_id"]
            try:
                addr = httpx.URL(p["url"]).host
            except Exception:
                addr = "—"
            key, read_only = self.latest.get(ident, ("checking", False))
            current = self.tr(key)
            if read_only:
                current += " · " + self.tr("read_only")
            values = (
                name,
                current,
                addr,
                self.tr("configured") if p.get("overlay_url") else "—",
            )
            if self.devices.exists(ident):
                self.devices.item(ident, values=values)
            else:
                self.devices.insert("", "end", iid=ident, values=values)

    def poll(self):
        if self.closed:
            return
        if not self.probes and time.monotonic() >= self.next_poll:
            self.probes = self.mon.submit({"hosts": self.profiles})
            self.next_poll = time.monotonic() + 4
        changed = False
        for name, job in list(self.probes.items()):
            if job.done():
                del self.probes[name]
                item = job.result()
                self.latest[item["host_id"]] = ("device_" + item["status"], item.get("read_only"))
                changed = True
        if changed:
            self.render_devices()
        self.poll_timer = self.root.after(250, self.poll)

    def shutdown(self):
        if not self.closed:
            self.closed = True
            if self.poll_timer:
                self.root.after_cancel(self.poll_timer)
            self.mon.close()

    def destroyed(self, event):
        if event.widget is self.root:
            self.shutdown()

    def close(self):
        self.shutdown()
        self.root.destroy()

    def show_link(self, name):
        url = self.profiles[name].get("overlay_url")
        self.b_ip.set(httpx.URL(url).host if url else "")

    def selected_name(self):
        current = self.devices.selection()
        return next((name for name, p in self.profiles.items() if current == (p["host_id"],)), None)

    def select_host(self, *_):
        name = self.selected_name()
        if self.pending:
            if self.loaded_id and self.devices.selection() != (self.loaded_id,):
                self.devices.selection_set(self.loaded_id)
            elif not self.loaded_id and self.devices.selection():
                self.devices.selection_remove(*self.devices.selection())
            return
        if name and self.profiles[name]["host_id"] != self.loaded_id:
            self.load(name)
            self.show_link(name)
            self.render()

    def new_host(self):
        if self.pending:
            return
        self.devices.selection_remove(*self.devices.selection())
        self.loaded_id = None
        self.certificate = None
        self.address.set("")
        self.code.set("")
        self.port.set("18765")
        self.b_ip.set("")
        for var in self.fields:
            var.set("")

    def forget(self):
        name = self.selected_name()
        if self.pending or not name or not self.ask("forget", "forget_confirm", name=name):
            return
        try:
            core.forget(self.path, name, self.original)
        except Exception:
            return self.error("save_error")
        self.load()
        self.populate()
        self.refresh()

    def bind_overlay(self, remove=False):
        name = self.selected_name()
        if self.pending or not name or self.values()[0] != name:
            return self.error("select_host")
        address = "" if remove else self.b_ip.get().strip()
        if not remove and not address:
            return self.error("bad_tunnel")
        path, original = self.path, self.original
        self.busy(True)

        def done(result):
            self.busy(False)
            if isinstance(result, Exception):
                return self.error("bad_tunnel")
            self.load(name)
            self.populate()
            self.refresh()

        self.background(lambda: core.bind_overlay(path, name, address, original), done)

    def toggle_advanced(self):
        self.expanded = not self.expanded
        if self.expanded:
            self.manual.pack(fill="x", after=self.toggle)
        else:
            self.manual.pack_forget()
        self.refresh()

    def destination_changed(self, *_):
        self.expected = None
        self.listing.set(self.tr("direct"))
        self.changed()

    def display_candidates(self):
        entries = [
            f"{item.host}   ·   {item.address}:{item.port}   ·   {self.tr('available')}"
            for item in self.candidates
        ]
        self.listing.config(values=entries)
        index = next(
            (
                i
                for i, item in enumerate(self.candidates)
                if item.session == self.expected and item.address == self.address.get()
            ),
            None,
        )
        if index is None:
            self.listing.set(self.tr("direct" if self.address.get() else self.scan_state))
        else:
            self.listing.current(index)

    def select_candidate(self, *_):
        index = self.listing.current()
        if index < 0:
            return
        item = self.candidates[index]
        self.address.set(item.address)
        self.port.set(str(item.port))
        self.expected = item.session
        self.listing.current(index)
        self.pin_entry.focus_set()

    def scan(self):
        if self.scanning or self.pending:
            return
        if not self.ask("scan", "scan_confirm"):
            return
        self.scanning = True
        self.scan_button.config(state="disabled")
        self.scan_state = "scanning"
        previous = (self.address.get(), self.port.get(), self.expected)
        self.display_candidates()

        def done(result):
            self.scanning = False
            if not self.pending:
                self.scan_button.config(state="normal")
            self.candidates = [] if isinstance(result, Exception) else result
            self.scan_state = "select_device" if self.candidates else "scan_hint"
            if (
                not self.pending
                and previous == (self.address.get(), self.port.get(), self.expected)
                and (not previous[0] or previous[2])
            ):
                self.address.set("")
                if len(self.candidates) == 1:
                    self.display_candidates()
                    self.listing.current(0)
                    self.select_candidate()
            self.display_candidates()

        self.background(discovery.scan, done)

    def load(self, name=None):
        self.session = None
        self.original = None
        self.loaded_id = None
        self.profiles = {}
        message = "ready"
        profile = ("b", "", "", None)
        try:
            self.original, data = core.settings(self.path)
            self.saved = data.get("language")
            self.profiles = data.get("hosts", {})
            if self.profiles:
                selected = name or data.get("default_host") or next(iter(self.profiles))
                p = self.profiles[selected]
                profile = core.parse_pairing(json.dumps(dict(host=selected, **p)), full=True)
                self.loaded_id = p["host_id"]
        except Exception:
            self.saved = None
            message = "save_error"
        self.certificate = profile[3]
        self.port.set(str(httpx.URL(profile[1]).port or (443 if profile[3] else 18765)))
        self.code.set("")
        self.address.set("")
        self.outcomes = {}
        self.path_label.set(str(self.path))
        for value, item in zip(self.fields, profile):
            value.set(item)
        self.message = message

    def values(self):
        return tuple(item.get().strip() for item in self.fields)

    def changed(self, *_):
        self.session = None
        self.message = "ready"
        self.connection_status()

    def connection_status(self):
        key = "busy" if self.pending else self.message
        values = dict(self.info)
        if key == "connected":
            values["admin"] = self.tr("admin" if self.info["admin"] else "standard")
        color = GREEN if key == "connected" else SUB if key in ("ready", "busy") else YELLOW
        self.result.config(text="●  " + self.tr(key, **values), fg=color)

    def render(self):
        if self.approval is not None:
            self.render_approval(self.approval.current())
        self.render_devices()
        self.connection_status()
        self.toggle.config(text=("▾ " if self.expanded else "▸ ") + self.tr("advanced"))
        self.display_candidates()
        for key, (tag, filename) in self.statuses.items():
            path = self.targets.get(key, self.custom)
            state = self.outcomes.get(key) or (core.status(path, self.path) if path else "missing")
            tag.config(
                text=self.tr(state),
                fg=GREEN
                if state in ("installed", "written", "removed")
                else YELLOW
                if state in ("invalid", "failed")
                else SUB,
            )
            name = str(path) if path else ""
            filename.config(text=name if len(name) < 45 else "…" + name[-43:])
        self.hint.config(text=self.tr(self.notice))

    def paste(self):
        try:
            values = core.parse_pairing(self.root.clipboard_get(), full=True)
        except Exception:
            return self.error("bad_pair")
        self.devices.selection_remove(*self.devices.selection())
        self.loaded_id = None
        self.b_ip.set("")
        self.certificate = values[3]
        self.port.set(str(httpx.URL(values[1]).port or (443 if values[3] else 18765)))
        self.code.set("")
        self.address.set("")
        for variable, value in zip(self.fields, values):
            variable.set(value)

    def browse(self, key, filename):
        return filedialog.asksaveasfilename(
            parent=self.root,
            title=self.tr(key),
            initialfile=filename,
            filetypes=[("JSON", "*.json")],
            defaultextension=".json",
            confirmoverwrite=False,
        )

    def choose_config(self):
        if name := self.browse("config", "config.json"):
            if Path(name) in self.targets.values() or Path(name) == self.custom:
                return self.error("save_error")
            self.path = Path(name)
            self.load()
            self.load_approval()
            self.populate()
            self.tr.switch(choose(self.saved), save=False)

    def choose_custom(self):
        if name := self.browse("custom", "mcp_config.json"):
            self.custom = Path(name)
            self.selected["custom"].set(True)
            self.outcomes.pop("custom", None)
            self.render()

    def choices(self):
        return {
            key: self.targets.get(key, self.custom)
            for key, variable in self.selected.items()
            if variable.get()
        }

    def busy(self, flag):
        self.pending = flag
        if flag:
            self.disabled = []

            def disable(parent):
                for child in parent.winfo_children():
                    if isinstance(child, (tk.Entry, ttk.Combobox, ttk.Checkbutton, tk.Button)):
                        self.disabled.append((child, str(child["state"])))
                        child.config(state="disabled")
                    disable(child)

            disable(self.outer)
        else:
            for child, state in self.disabled:
                child.config(state=state)
            if not self.scanning:
                self.scan_button.config(state="normal")
        self.connection_status()

    def connect(self, *, install=False):
        if self.pending:
            return
        choices = self.choices() if install else {}
        if install and not choices:
            return self.error("no_selection")
        if choices.get("custom", True) is None:
            return self.error("choose_custom")
        values = self.values()
        code = self.code.get().strip()
        try:
            name = core.alias(values[0])
            if code:
                address, port = self.address.get().strip(), int(self.port.get())
                pair.origin(address, port)
                code = protocol.normalize(code)
            else:
                if self.address.get().strip() and self.certificate:
                    values = (name, pair.origin(self.address.get().strip(), int(self.port.get())), values[2])
                core.pairing(*values)
                if not self.certificate:
                    raise ValueError("Pinned certificate required")
        except ValueError:
            return self.error("bad_pin" if code or not values[1] else "bad_pair")
        path, language = self.path, self.tr.code
        expected = self.expected
        cert = self.certificate
        self.session = None
        self.outcomes = {}
        self.notice = "mcp_hint"
        self.busy(True)

        try:
            original, data = core.settings(path)
            old = data.get("hosts", {}).get(name, {})
        except Exception:
            self.busy(False)
            return self.error("save_error")

        def finish(profile, changed, info):
            self.busy(False)
            if isinstance(info, Exception):
                self.message = {401: "unauthorized", 403: "forbidden", 423: "locked"}.get(
                    info.status if isinstance(info, RemoteError) else None, "offline"
                )
                return self.refresh()
            try:
                core.save_pairing(
                    path, *profile[:3], language, profile[3], expected=original, confirmed=changed
                )
                self.original, stored = core.settings(path)
                self.profiles = stored["hosts"]
                self.loaded_id = self.profiles[name]["host_id"]
            except Exception:
                self.message = "pair_save_error" if code else "save_error"
                return self.refresh()
            self.certificate = profile[3]
            for variable, value in zip(self.fields, profile):
                variable.set(value)
            self.message = "connected"
            self.populate()
            self.session = profile
            self.info = info
            if choices:
                self.change("install")
            self.refresh()

        def verify(profile):
            if code:
                self.code.set("")
                if isinstance(profile, Exception):
                    self.busy(False)
                    self.message = "pair_error"
                    return self.refresh()
                self.candidates = []
                self.address.set("")
                self.scan_state = "scan_hint"
            # Confirm a changed pin on the UI thread before any bearer probe.
            previous = old.get("certificate")
            changed = bool(old) and previous != profile[3]
            if changed and (
                not profile[3]
                or not self.ask(
                    "replace",
                    "replace_confirm",
                    name=name,
                    previous=core.fingerprint(previous) if previous else "—",
                    current=core.fingerprint(profile[3]),
                )
            ):
                self.busy(False)
                self.load()
                self.populate()
                return self.refresh()
            self.background(lambda: core.probe(*profile), lambda result: finish(profile, changed, result))

        if code:
            self.background(lambda: (name, *pair.pair(address, port, code, expected)), verify)
        else:
            verify((*values, cert))

    def change(self, action):
        if self.pending:
            return
        choices = self.choices()
        if action != "remove" and self.session is None:
            return self.error("first_test")
        if action == "copy":
            try:
                item = core.entry(self.path, self.session[0], next(iter(choices), "lanpilot"))
                item.pop(core.APPROVAL_KEY, None)  # Clipboard format is always JSON.
                self.copy_text(json.dumps({"mcpServers": {"lanpilot": item}}, indent=2, ensure_ascii=False))
                self.notice = "mcp_copied"
            except Exception:
                self.error("mcp_error")
        else:
            if not choices:
                return self.error("no_selection")
            index = self.approval.current() if self.approval is not None else 0
            self.outcomes = core.batch(
                choices,
                self.path,
                self.values()[0],
                remove=action == "remove",
                approval_mode=core.APPROVAL_MODES[max(0, index)],
            )
            if self.outcomes.get("Codex") == "removed":
                self.load_approval()
            self.notice = "mcp_error" if "failed" in self.outcomes.values() else "mcp_done"
        self.render()


def main():
    import multiprocessing

    multiprocessing.freeze_support()
    if sys.argv[1:] == ["--check-pairing"]:
        from lanpilot_switch.pairing import self_check

        return self_check()
    if sys.argv[1:] == ["--check-locales"]:
        return check_locales()
    from lanpilot_switch.agent.capabilities.dpi_win32 import enable_dpi

    enable_dpi()
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, default=config_path("client"))
    args = parser.parse_args()
    set_app_id("setup")
    root = tk.Tk()
    root.withdraw()
    try:
        Setup(root, args.config)
        root.deiconify()
        root.mainloop()
    except Exception:
        messagebox.showerror("LanPilot Switch", Language()("startup"), parent=root)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

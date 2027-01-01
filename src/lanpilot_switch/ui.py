"""Shared Tk controls. Update labels in place to preserve edits and selection."""

import ctypes
import queue
import sys
import threading
import tkinter as tk
from ctypes import wintypes
from pathlib import Path
from tkinter import font as tkfont
from tkinter import messagebox, ttk

import pywintypes
import win32api

from . import __version__
from .i18n import LANGUAGES

BG = "#0c1321"
CARD = "#162338"
BORDER = "#26354d"
HOVER = "#365579"
INK = "#f0f6ff"
SUB = "#b0c3df"
ACCENT = "#7cc4ff"
GREEN = "#66e1b4"
YELLOW = "#ffd179"
BUTTON = "#294061"
RED = "#913b50"
FONT = "Microsoft YaHei UI"
ASSETS = Path(__file__).resolve().parent / "assets"


def set_app_id(role):
    """Pin a stable Windows taskbar identity before creating the Tk root."""
    if sys.platform != "win32":
        return
    try:
        setter = ctypes.WinDLL("shell32").SetCurrentProcessExplicitAppUserModelID
        setter.argtypes = (wintypes.LPCWSTR,)
        setter.restype = ctypes.c_long
        setter(f"LanPilotSwitch.{role.capitalize()}")
    except (OSError, AttributeError, ctypes.ArgumentError):
        pass


def apply_icon(window):
    """Apply the bundled Windows ICO and PNG icon to a Tk root or child window."""
    ico = ASSETS / "lanpilot.ico"
    png = ASSETS / "lanpilot.png"
    is_root = isinstance(window, tk.Tk)
    if sys.platform == "win32" and ico.is_file():
        try:
            if is_root:
                window.iconbitmap(default=str(ico))
            else:
                window.iconbitmap(str(ico))
        except tk.TclError:
            pass
    if is_root and png.is_file():
        try:
            image = tk.PhotoImage(master=window, file=str(png))
            window.iconphoto(True, image)
            window._lanpilot_icon = image
        except tk.TclError:
            pass


def window_limits(window):
    """Cap the client area to the current display's work area minus the window frame."""
    scale = window.winfo_fpixels("1i") / 96
    try:
        monitor = win32api.MonitorFromWindow(window.winfo_id(), 2)  # MONITOR_DEFAULTTONEAREST
        left, top, right, bottom = win32api.GetMonitorInfo(monitor)["Work"]
        width, height = right - left, bottom - top
    except (AttributeError, OSError, pywintypes.error):
        width, height = window.winfo_screenwidth(), window.winfo_screenheight() - round(48 * scale)
    return max(320, width - round(24 * scale)), max(300, height - round(48 * scale))


def dark_titlebar(window):
    """Tk embeds its client HWND in a native top-level frame on Windows."""
    if sys.platform != "win32":
        return
    try:
        ancestor = ctypes.WinDLL("user32").GetAncestor
        ancestor.argtypes = (wintypes.HWND, wintypes.UINT)
        ancestor.restype = wintypes.HWND
        hwnd = ancestor(window.winfo_id(), 2)  # GA_ROOT, not the dialog owner
        if not hwnd:
            return
        set_attribute = ctypes.WinDLL("dwmapi").DwmSetWindowAttribute
        set_attribute.argtypes = (wintypes.HWND, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD)
        set_attribute.restype = ctypes.c_long
        enabled = wintypes.BOOL(1)
        for attribute in (20, 19):
            if set_attribute(hwnd, attribute, ctypes.byref(enabled), ctypes.sizeof(enabled)) == 0:
                break
    except (OSError, AttributeError, ctypes.ArgumentError, tk.TclError):
        pass  # DWM is optional, including on older Windows builds.


def style_window(window):
    window.configure(bg=BG)
    apply_icon(window)
    # A withdrawn window may get its final frame only when it becomes visible.
    window.bind("<Map>", lambda e: dark_titlebar(window) if e.widget is window else None, add="+")
    dark_titlebar(window)


def dark_theme(root):
    style = ttk.Style(root)
    for theme in ("clam", "alt", "default"):
        if theme in style.theme_names():
            style.theme_use(theme)
            break
    style.configure(
        ".",
        background=CARD,
        foreground=INK,
        troughcolor=BG,
        bordercolor=BORDER,
        lightcolor=BORDER,
        darkcolor=BORDER,
        focuscolor=ACCENT,
        font=(FONT, 10),
    )
    style.configure(
        "TCombobox",
        fieldbackground=BG,
        background=BUTTON,
        foreground=INK,
        arrowcolor=ACCENT,
        selectbackground=BUTTON,
        selectforeground=INK,
        insertcolor=INK,
        padding=(7, 5),
        arrowsize=14,
        borderwidth=1,
    )
    style.map(
        "TCombobox",
        fieldbackground=[("disabled", CARD), ("readonly", BG), ("!disabled", BG)],
        background=[("disabled", BORDER), ("active", HOVER), ("!disabled", BUTTON)],
        foreground=[("disabled", SUB), ("!disabled", INK)],
        bordercolor=[("focus", ACCENT), ("!focus", HOVER)],
        arrowcolor=[("disabled", SUB), ("!disabled", ACCENT)],
        selectbackground=[("focus", BUTTON), ("!focus", BG)],
        selectforeground=[("disabled", SUB), ("!disabled", INK)],
    )
    style.configure("ComboboxPopdownFrame", background=BORDER, bordercolor=BORDER)
    for option, color in (
        ("background", BG),
        ("foreground", INK),
        ("selectBackground", HOVER),
        ("selectForeground", INK),
        ("highlightBackground", BORDER),
        ("highlightColor", ACCENT),
    ):
        root.option_add("*TCombobox*Listbox*" + option, color)
    for axis in ("Vertical", "Horizontal"):
        name = axis + ".TScrollbar"
        style.configure(
            name,
            troughcolor=BG,
            background=BUTTON,
            arrowcolor=SUB,
            bordercolor=BG,
            lightcolor=BUTTON,
            darkcolor=BUTTON,
            arrowsize=14,
            gripcount=0,
        )
        style.map(name, background=[("pressed", ACCENT), ("active", HOVER), ("!active", BUTTON)])
    height = tkfont.Font(root=root, font=(FONT, 10)).metrics("linespace")
    style.configure(
        "Treeview",
        background=BG,
        fieldbackground=BG,
        foreground=INK,
        rowheight=height + 9,
        bordercolor=BORDER,
        lightcolor=BORDER,
        darkcolor=BORDER,
    )
    style.map("Treeview", background=[("selected", HOVER)], foreground=[("selected", INK)])
    style.configure(
        "Treeview.Heading",
        background=BORDER,
        foreground=SUB,
        padding=(6, 5),
        font=(FONT, 9, "bold"),
        relief="flat",
    )
    style.map("Treeview.Heading", background=[("active", BUTTON), ("!active", BORDER)])
    style.configure(
        "TCheckbutton",
        background=CARD,
        foreground=INK,
        indicatorbackground=BG,
        indicatorforeground=BG,
        padding=3,
    )
    style.map(
        "TCheckbutton",
        background=[("active", BORDER), ("!active", CARD)],
        indicatorbackground=[("selected", ACCENT), ("!selected", BG)],
        foreground=[("disabled", SUB), ("!disabled", INK)],
    )


def row(parent, card=False, pady=0, expand=False):
    frame = tk.Frame(
        parent,
        bg=CARD if card else parent["bg"],
        padx=16 if card else 0,
        pady=12 if card else 0,
        highlightthickness=1 if card else 0,
        highlightbackground=BORDER,
        highlightcolor=BORDER,
    )
    frame.pack(fill="both" if expand else "x", pady=pady, expand=expand)
    return frame


def label(parent, text="", size=10, fg=INK, bold=False, **opts):
    return tk.Label(
        parent,
        text=text,
        bg=parent["bg"],
        fg=fg,
        anchor="w",
        justify="left",
        font=(FONT, size, "bold" if bold else "normal"),
        **opts,
    )


def field(parent, value, hidden=False):
    return tk.Entry(
        parent,
        textvariable=value,
        font=("Consolas", 11),
        show="*" if hidden else "",
        width=20,
        bg=BG,
        fg=INK,
        insertbackground=INK,
        relief="flat",
        readonlybackground=BG,
        disabledbackground=BG,
        disabledforeground=SUB,
        selectbackground=HOVER,
        selectforeground=INK,
        exportselection=False,
        highlightthickness=1,
        highlightbackground=BUTTON,
        highlightcolor=ACCENT,
    )


class Window:
    def __init__(self, root, language, role):
        self.root = root
        self.tr = language
        self.role = role
        self.bound = []
        self.tr.listeners.append(self.refresh)
        dark_theme(root)
        style_window(root)
        self.limits = None
        if role == "setup":
            self.outer = self.scrolling_page(root, padded=True)
        else:
            self.outer = tk.Frame(root, bg=BG, padx=20, pady=16)
            self.outer.pack(fill="both", expand=True)
        top = self.top = row(self.outer, pady=(0, 10))
        label(top, "LanPilot Switch", 16, INK, True).pack(side="left")
        self.selector = ttk.Combobox(
            top, state="readonly", values=list(LANGUAGES.values()), width=11, font=(FONT, 10)
        )
        self.selector.pack(side="right")
        self.selector.bind("<<ComboboxSelected>>", self.select)
        label(top, "🌐", 12, ACCENT).pack(side="right", padx=(10, 3))
        self.heading(top, role, 10, SUB).pack(side="left", padx=12)
        self.refresh_static()

    def scrolling_page(self, parent, *, padded=False):
        # Setup scrolls as one page. On B only the content between the status
        # banner and emergency controls scrolls, keeping both visible at high DPI.
        box = self.scroll_box = tk.Frame(parent, bg=BG)
        box.pack(fill="both", expand=True)
        box.grid_propagate(False)
        box.columnconfigure(0, weight=1)
        box.rowconfigure(0, weight=1)
        view = self.viewport = tk.Canvas(box, bg=BG, highlightthickness=0)
        self.scroll = ttk.Scrollbar(box, orient="vertical", command=view.yview)
        self.across = ttk.Scrollbar(box, orient="horizontal", command=view.xview)
        view.configure(yscrollcommand=self.scroll.set, xscrollcommand=self.across.set)
        view.grid(row=0, column=0, sticky="nsew")
        self.content = tk.Frame(view, bg=BG, padx=20 if padded else 0, pady=16 if padded else 0)
        self.page = view.create_window(0, 0, window=self.content, anchor="nw")
        self.page_size = None
        box.bind("<Configure>", self.layout_page)
        self.content.bind("<Configure>", self.layout_page)
        self.root.bind("<MouseWheel>", self.scroll_page, add="+")
        self.root.bind("<Configure>", self.display_changed, add="+")
        return self.content

    def layout_page(self, event=None):
        width, height = self.scroll_box.winfo_width(), self.scroll_box.winfo_height()
        want_w, want_h = self.content.winfo_reqwidth(), self.content.winfo_reqheight()
        size = (width, height, want_w, want_h)
        if min(width, height) < 2 or size == self.page_size:
            return
        self.page_size = size
        # Either scrollbar can make the other one necessary.
        bar_w, bar_h = self.scroll.winfo_reqwidth(), self.across.winfo_reqheight()
        across = want_w > width - (bar_w if want_h > height else 0)
        if across:
            self.across.grid(row=1, column=0, sticky="ew")
            height -= bar_h
        else:
            self.across.grid_remove()
        if want_h > height:
            self.scroll.grid(row=0, column=1, sticky="ns")
            width -= bar_w
        else:
            self.scroll.grid_remove()
        self.viewport.itemconfigure(self.page, width=max(width, want_w), height=max(height, want_h))
        self.viewport.configure(scrollregion=(0, 0, max(width, want_w), max(height, want_h)))

    def scroll_page(self, event):
        if isinstance(event.widget, ttk.Combobox):
            return
        if isinstance(event.widget, (tk.Text, ttk.Treeview)) and event.widget.yview() != (0.0, 1.0):
            return
        if self.scroll.winfo_ismapped():
            self.viewport.yview_scroll(-int(event.delta / 120), "units")

    def display_changed(self, event):
        if event.widget is self.root and self.limits and self.limits != window_limits(self.root):
            self.limits = None
            self.root.after_idle(self.fit_window)

    def select(self, event=None):
        try:
            self.tr.switch(list(LANGUAGES)[self.selector.current()])
        except Exception:
            self.selector.set(LANGUAGES[self.tr.code])
            self.error("save_error")

    def refresh_static(self):
        self.root.title(f"LanPilot Switch v{__version__}   ·   " + self.tr(self.role))
        self.selector.set(LANGUAGES[self.tr.code])
        for control, key in self.bound:
            control.config(text=self.tr(key))

    def refresh(self):
        self.refresh_static()
        self.render()
        self.root.update_idletasks()
        self.fit_window()

    def fit_window(self):
        max_w, max_h = self.limits = window_limits(self.root)
        extra_h = self.root.winfo_reqheight() - self.scroll_box.winfo_reqheight()
        extra_w = 2 * int(self.outer["padx"]) if self.role == "agent" else 0
        height = min(self.content.winfo_reqheight(), max_h - extra_h)
        width = self.content.winfo_reqwidth()
        if height < self.content.winfo_reqheight():
            width += self.scroll.winfo_reqwidth()
        self.scroll_box.configure(width=min(width, max_w - extra_w), height=max(1, height))
        self.root.update_idletasks()
        self.layout_page()
        width = min(max_w, self.root.winfo_reqwidth())
        height = min(max_h, self.root.winfo_reqheight())
        # A stable initial height lets a two-line activity label take space from
        # the scrollable region without pushing the stop buttons off the screen.
        self.root.minsize(width, height)
        if self.role == "agent" and not self.root.winfo_ismapped():
            self.root.geometry(f"{width}x{height}")
        elif self.root.state() == "normal" and (
            self.root.winfo_width() > max_w or self.root.winfo_height() > max_h
        ):
            self.root.geometry(f"{width}x{height}")

    def heading(self, parent, key, size=10, fg=INK, bold=False, **opts):
        widget = label(parent, self.tr(key), size, fg, bold, **opts)
        self.bound.append((widget, key))
        return widget

    def button(self, parent, key, command, color=BUTTON, fg=INK):
        widget = tk.Button(
            parent,
            text=self.tr(key),
            command=command,
            relief="flat",
            bd=0,
            cursor="hand2",
            font=(FONT, 10, "bold"),
            padx=12,
            pady=6,
            bg=color,
            fg=fg,
            activebackground=HOVER,
            activeforeground=INK,
            disabledforeground=BUTTON if fg == BG else SUB,
            highlightthickness=0,
        )
        if parent.winfo_toplevel() is self.root:
            self.bound.append((widget, key))
        return widget

    def copy_text(self, text):
        self.root.clipboard_clear()
        self.root.clipboard_append(text)

    def error(self, key, *, parent=None):
        messagebox.showerror(self.tr("error"), self.tr(key), parent=parent or self.root)

    def ask(self, key, body, **values):
        return messagebox.askyesno(self.tr(key), self.tr(body, **values), parent=self.root)

    def background(self, task, finish):
        # Workers never touch Tcl, including after the user closes a window.
        results = queue.SimpleQueue()

        def run():
            try:
                result = task()
            except Exception as exc:
                result = exc
            results.put(result)

        def poll():
            try:
                result = results.get_nowait()
            except queue.Empty:
                self.root.after(70, poll)
            else:
                finish(result)

        worker = threading.Thread(target=run, daemon=True)
        worker.start()
        self.root.after(70, poll)
        return worker

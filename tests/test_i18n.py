import json
import logging
import sys
import tkinter as tk
from pathlib import Path
from tkinter import font as tkfont
from tkinter import ttk
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from lanpilot_switch import i18n, ui
from lanpilot_switch.agent import config, gui_window
from lanpilot_switch.agent.app import RuntimeLogHandler
from lanpilot_switch.agent.config import Permit
from lanpilot_switch.agent.gui_window import Panel
from lanpilot_switch.client import installer_core as core
from lanpilot_switch.client.setup_gui import Setup
from lanpilot_switch.storage import parse, read


@pytest.fixture
def panel_log(tmp_path, monkeypatch):
    # The MCP tests may have configured the root logger for a temporary stderr.
    path = tmp_path / "logs" / "runtime.log"
    handler = RuntimeLogHandler(path)
    logger = logging.Logger("test-panel", logging.WARNING)
    logger.addHandler(handler)
    monkeypatch.setattr(gui_window, "logging", logger)
    try:
        yield path
    finally:
        handler.close()


@pytest.mark.parametrize("result", [True, False, None])
def test_capture_protection_status(result, monkeypatch, panel_log):
    panel = Mock()
    panel.root.winfo_id.return_value = 42
    ancestor = Mock(return_value=2**33)
    affinity = Mock(return_value=result)
    if result is None:
        affinity.side_effect = OSError
    calls = {"GetAncestor": ancestor, "SetWindowDisplayAffinity": affinity}
    api = Mock(side_effect=lambda name, *_: calls[name])
    monkeypatch.setattr(gui_window, "api", api)
    Panel.protect_panel(panel)
    w = gui_window.W
    api.assert_any_call("SetWindowDisplayAffinity", w.BOOL, w.HWND, w.DWORD)
    affinity.assert_called_once_with(2**33, 0x11)
    assert panel.capture_warning.pack.called == panel.refresh.called == (not result)
    assert ("SetWindowDisplayAffinity" in panel_log.read_text("utf8")) == (not result)


def test_contract():
    root = Path(i18n.__file__).parent / "locales"
    assert (
        {p.stem for p in root.glob("*.json")} == set(i18n.LANGUAGES) == {"en_US", "zh_TW", "zh_CN", "ja_JP"}
    )
    english = i18n.load("en_US")
    for code in i18n.LANGUAGES:
        data = parse((root / f"{code}.json").read_bytes())
        assert data == i18n.load(code)
        i18n.validate(data, english)
        assert all(v.strip() for v in data.values())
    assert i18n.check_locales() == 0
    print(f"{len(english)} keys x 4 locales, all placeholders match")


@pytest.mark.parametrize(
    "bad", ["", " ", None, False, "{", "{0}", "{}", "{x:.2f}", "{x!s}", "{x.__class__}", "{x}{x}", "{z}"]
)
def test_reject_bad_translation(bad):
    with pytest.raises(ValueError):
        i18n.validate({"title": bad}, {"title": "{x}"})
    with pytest.raises(ValueError):
        parse('{"x":0,"x":1}')


@pytest.mark.parametrize(
    ("region", "expected"),
    [
        ("zh-CN", "zh_CN"),
        ("zh_SG", "zh_CN"),
        ("zh-HK", "zh_TW"),
        ("zh-Hant-TW", "zh_TW"),
        ("ja-JP", "ja_JP"),
        ("ja", "ja_JP"),
        ("fr-FR", "en_US"),
        (None, "en_US"),
    ],
)
def test_priority(monkeypatch, region, expected):
    monkeypatch.setattr(i18n, "system_locale", lambda: region)
    assert i18n.choose() == expected
    monkeypatch.setenv("LANPILOT_LANG", "ja-JP")
    assert i18n.choose("unsupported") == "ja_JP"
    assert i18n.choose("zh_TW") == "zh_TW"


def test_failed_change_preserves_display():
    def fail(code):
        raise OSError

    lang = i18n.Language("en_US", fail)
    with pytest.raises(OSError):
        lang.switch("ja_JP")
    assert lang.code == "en_US"


@pytest.mark.parametrize("role", ["agent", "setup"])
def test_real_tk_switch(role, state, tmp_path, monkeypatch, panel_log):
    root = tk.Tk()
    root.withdraw()
    try:
        if role == "setup":
            path = tmp_path / "a.json"
            ui = Setup(root, path, {"Local": tmp_path / "other.json"})
            ui.fields[0].set("my-host")
        else:
            path = state.path
            service = SimpleNamespace(
                state=state,
                host="127.0.0.1",
                bound_addresses=["127.0.0.1"],
                port=8080,
                thread=SimpleNamespace(is_alive=lambda: True),
            )
            ui = Panel(root, service, SimpleNamespace(binding="test"))
            assert ui.url == "http://127.0.0.1:8080"
            monkeypatch.setattr(gui_window, "api", lambda name, *_: lambda *_: int(name == "GetAncestor"))
            ui.protect_panel()
            assert "SetWindowDisplayAffinity" in panel_log.read_text("utf8")
            assert ui.capture_warning.winfo_manager() == "pack"
            state.pause()
        seen = []
        ui.tr.listeners.append(lambda: seen.append(ui.tr.code))
        for code, name in i18n.LANGUAGES.items():
            ui.selector.set(name)
            ui.select()
            assert ui.tr(role) in root.title()
            assert read(path)["language"] == code
            if role == "setup":
                assert ui.test["text"] == ui.tr("test") and ui.fields[0].get() == "my-host"
                assert ui.statuses["Local"][0]["text"] == ui.tr("missing")
            else:
                assert ui.tr("paused") in ui.status["text"] and ui.pause["text"] == ui.tr("resume")
                assert ui.capture_warning["text"] == ui.tr("capture_warning")
        assert seen == list(i18n.LANGUAGES)
    finally:
        for after in root.tk.call("after", "info"):
            root.after_cancel(after)
        root.destroy()


def test_titlebar_tries_current_then_legacy(monkeypatch):
    frame = SimpleNamespace(winfo_id=lambda: 42)
    for result, expected in (([0], [20]), ([-1, 0], [20, 19]), ([-1, -1], [20, 19])):
        dll = Mock()
        dll.GetAncestor.return_value = 0x100000001
        dll.DwmSetWindowAttribute.side_effect = result
        monkeypatch.setattr(ui.ctypes, "WinDLL", lambda _: dll)
        ui.dark_titlebar(frame)
        calls = dll.DwmSetWindowAttribute.call_args_list
        assert [call.args[1] for call in calls] == expected
        assert all(call.args[0] == 0x100000001 and call.args[3] == 4 for call in calls)
    monkeypatch.setattr(ui.ctypes, "WinDLL", Mock(side_effect=OSError))
    ui.dark_titlebar(frame)


def test_tk_dark_setup_and_approval(tmp_path, monkeypatch):
    root = tk.Tk()
    root.withdraw()
    config = tmp_path / "test.json"
    path = tmp_path / "config.toml"
    core.merge(path, core.entry(config, "b", "Codex", approval_mode="auto"), config=config)
    before = path.read_bytes()
    panel = Setup(root, config, {"Codex": path})
    try:
        style = ttk.Style(root)
        assert style.theme_use() == "clam"
        assert style.lookup("TCombobox", "fieldbackground", ("readonly", "focus")) == ui.BG
        assert style.lookup("TCombobox", "foreground", ("readonly",)) == ui.INK
        assert style.lookup("Treeview", "fieldbackground") == ui.BG
        assert style.lookup("Treeview", "background", ("selected",)) == ui.HOVER
        assert style.lookup("Vertical.TScrollbar", "troughcolor") == ui.BG
        assert isinstance(panel.scroll, ttk.Scrollbar)
        assert any(isinstance(c, ttk.Scrollbar) for c in panel.devices.master.winfo_children())
        for widget in (panel.selector, panel.listing, panel.tunnel_list, panel.approval):
            popdown = root.tk.call("ttk::combobox::PopdownWindow", str(widget))
            colors = [
                root.tk.call(popdown + ".f.l", "cget", "-" + key)
                for key in ("background", "foreground", "selectbackground", "selectforeground")
            ]
            assert colors == [ui.BG, ui.INK, ui.HOVER, ui.INK]
        assert panel.approval.current() == 2
        panel.approval.current(1)
        panel.profiles = {"test": {"url": "https://127.0.0.1", "host_id": "test"}}
        panel.latest["test"] = ("device_paused", True)
        for code in i18n.LANGUAGES:
            panel.tr.switch(code, save=False)
            assert panel.approval.current() == 1 and panel.approval.get() == panel.tr("approval_approve")
            current = panel.devices.set("test", "current")
            assert panel.tr("read_only") in current and panel.tr("device_paused") in current
        assert path.read_bytes() == before
        panel.session = ("b",)
        copied = []
        monkeypatch.setattr(panel, "copy_text", copied.append)
        panel.change("copy")
        assert core.APPROVAL_KEY not in json.loads(copied[0])["mcpServers"]["lanpilot"]
        panel.change("install")
        assert core.status(path, config, with_mode=True) == ("installed", "approve")
        panel.change("remove")
        assert panel.approval.current() == 0 and not path.read_text().strip()
    finally:
        panel.close()


def test_tk_controller_banner_and_local_switch(state, monkeypatch):
    root = tk.Tk()
    root.withdraw()
    service = SimpleNamespace(
        state=state, bound_addresses=["127.0.0.1"], port=8080, thread=SimpleNamespace(is_alive=lambda: True)
    )
    panel = Panel(root, service, SimpleNamespace(binding="test"))
    try:
        panel.tr.switch("zh_CN", save=False)
        assert panel.activity_label["text"] == "当前暂无控制端活动"
        assert any(isinstance(c, ttk.Scrollbar) for c in panel.history.master.winfo_children())
        panel.mode_button.invoke()
        assert state.read_only and read(state.path)["read_only"]
        permit = Permit(state, read=True)
        state.begin(permit, "lab<>", "127.0.0.1", "lan")
        panel.render()
        assert "lab (127.0.0.1)" in panel.activity_label["text"]
        assert "只读模式" in panel.activity_label["text"]
        assert panel.banner["bg"] != ui.CARD
        state.finish(permit, 200)
        panel.render()
        assert "正在被操控" in panel.activity_label["text"]
        state.last_activity -= 16
        panel.render()
        assert panel.activity_label["text"].startswith("最近操控端：lab (127.0.0.1)")
        assert panel.activity_label["text"].endswith("秒前") and panel.banner["bg"] == ui.CARD
        state.last_activity -= 60
        panel.render()
        assert panel.activity_label["text"].endswith("1 分钟前")
        state.pause()
        panel.pause.invoke()  # The button still said Pause when the hotkey fired.
        assert state.paused and panel.pause["text"] == panel.tr("resume")
        assert panel.activity_label["text"] == "已紧急暂停 · 已拦截所有远程指令"
        panel.pause.invoke()
        assert not state.paused
        panel.mode_button.invoke()
        assert "最近操控端" in panel.activity_label["text"] and not state.read_only
        monkeypatch.setattr(panel, "ask", lambda *_: True)
        panel.rotate()
        assert state.activity()[1] is None and state.last_activity is None
        assert panel.activity_label["text"] == "当前暂无控制端活动"
    finally:
        for timer in root.tk.call("after", "info"):
            root.after_cancel(timer)
        root.destroy()


@pytest.mark.parametrize("role", ["agent", "setup"])
def test_tk_high_dpi_scroll_and_status(role, state, tmp_path, monkeypatch):
    monkeypatch.setattr(ui, "window_limits", lambda _: (1150, 760))
    monkeypatch.setattr(gui_window.overlay, "tunnels", lambda: [])
    root = tk.Tk()
    root.withdraw()
    root.attributes("-alpha", 0.0)
    previous = root.tk.call("tk", "scaling")
    root.tk.call("tk", "scaling", 192 / 72)
    try:
        if role == "agent":
            service = SimpleNamespace(
                state=state,
                bound_addresses=["127.0.0.1"],
                port=8080,
                thread=SimpleNamespace(is_alive=lambda: True),
            )
            panel = Panel(root, service, SimpleNamespace(binding="ctrl+alt+f12"))
            state.set_read_only(True)
            state.begin(Permit(state, read=True), "DesktopController-0123456789abc", "127.0.0.1", "lan")
        else:
            panel = Setup(root, tmp_path / "test.json", {"Codex": tmp_path / "config.toml"})
            panel.shutdown()
            panel.profiles = {"test": {"url": "https://127.0.0.1", "host_id": "test"}}
            panel.latest["test"] = ("device_online", True)
            font = tkfont.Font(root=root, font=(ui.FONT, 10))

        root.deiconify()
        root.update()
        for code in i18n.LANGUAGES:
            panel.tr.switch(code, save=False)
            root.update()
            assert root.winfo_height() <= 760 and root.winfo_width() <= 1150
            assert panel.scroll.winfo_ismapped()
            panel.viewport.yview_moveto(0)
            root.update()
            panel.viewport.yview_moveto(1)
            root.update()
            assert panel.viewport.yview()[1] == 1
            if role == "agent":
                assert panel.banner.winfo_ismapped() and panel.pause.winfo_ismapped()
                assert panel.history.winfo_ismapped()
                assert panel.history.winfo_rooty() < panel.pause.winfo_rooty()
                assert (
                    panel.history.winfo_rooty() + panel.history.winfo_height() > panel.viewport.winfo_rooty()
                )
                assert (
                    panel.pause.winfo_rooty() + panel.pause.winfo_height()
                    <= root.winfo_rooty() + root.winfo_height()
                )
            else:
                assert font.measure(panel.devices.set("test", "current")) < panel.devices.column(
                    "current", "width"
                )
                assert panel.approval.winfo_ismapped()
    finally:
        root.tk.call("tk", "scaling", previous)
        for timer in root.tk.call("after", "info"):
            root.after_cancel(timer)
        root.destroy()


def test_tk_read_only_save_error_and_modal_dialog(state, monkeypatch):
    root = tk.Tk()
    root.withdraw()
    root.attributes("-alpha", 0.0)
    service = SimpleNamespace(
        state=state, bound_addresses=["127.0.0.1"], port=8080, thread=SimpleNamespace(is_alive=lambda: True)
    )
    panel = Panel(root, service, SimpleNamespace(binding="test"))
    try:
        root.deiconify()
        root.update()
        error = Mock()
        monkeypatch.setattr(ui.messagebox, "showerror", error)
        monkeypatch.setattr(config, "commit", Mock(side_effect=OSError))
        panel.mode_button.invoke()
        assert state.read_only and not read(state.path)["read_only"]
        error.assert_called_once_with(panel.tr("error"), panel.tr("read_only_save_error"), parent=root)
        error.reset_mock()
        monkeypatch.setattr(sys, "frozen", True, raising=False)
        monkeypatch.setattr(panel, "admin", False)
        monkeypatch.setattr(
            gui_window.overlay, "tunnels", lambda: [SimpleNamespace(alias="test", local="192.0.2.1")]
        )
        monkeypatch.setattr(gui_window.overlay, "Link", Mock(side_effect=ValueError))
        monkeypatch.setattr(panel, "change_overlay", Mock(side_effect=AssertionError))
        panel.configure_overlay()
        child = next(c for c in root.winfo_children() if isinstance(c, tk.Toplevel))
        child.attributes("-alpha", 0.0)
        root.update()
        assert child["bg"] == ui.BG
        assert child.winfo_viewable() and root.grab_current() is child
        (box,) = child.winfo_children()
        next(c for c in box.winfo_children() if isinstance(c, tk.Button)).invoke()
        error.assert_called_once_with(panel.tr("error"), panel.tr("bad_tunnel"), parent=child)
        assert root.grab_current() is child
        child.tk.call(child.protocol("WM_DELETE_WINDOW"))
        root.update()
        assert root.grab_current() is None
        panel.change_overlay.assert_not_called()
        panel.tr.switch("ja_JP", save=False)
    finally:
        for timer in root.tk.call("after", "info"):
            root.after_cancel(timer)
        root.destroy()

"""Standard SDK stdio transport. No prompts, banners, or stdout logging."""

import json
import logging
import os
import sys

from mcp.server.fastmcp import FastMCP
from mcp.types import ImageContent, TextContent, ToolAnnotations

from lanpilot_switch import __version__
from lanpilot_switch.client.client import Remote, image_request, images
from lanpilot_switch.client.local_files import transfer_path
from lanpilot_switch.client.monitor import list_hosts

logging.basicConfig(stream=sys.stderr, level=logging.WARNING, force=True)
server = FastMCP(
    "LanPilot Switch",
    log_level="WARNING",
    instructions="Use remote_list_hosts first. Specify host_id as host when multiple devices are configured.",
)
# FastMCP exposes the implementation version on its low-level SDK server.
server._mcp_server.version = __version__


READ_ONLY = ToolAnnotations(
    readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False
)
INTERACTIVE = ToolAnnotations(
    readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False
)
DESTRUCTIVE = ToolAnnotations(
    readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False
)


def call(route, args):
    params = {k: v for k, v in args.items() if v is not None}
    out = params.pop("out", None)
    remote = Remote(host=params.pop("host", None), client=os.getenv("LANPILOT_CLIENT", "lanpilot-mcp"))
    try:
        if route in ("fs/upload", "fs/download"):
            params["local"] = transfer_path(
                params["local"], host_id=remote.host_id, upload=route == "fs/upload"
            )
            if route == "fs/download":
                params["overwrite"] = False
        if out is not None:
            out = transfer_path(out, host_id=remote.host_id, picture=True)
            params = image_request(route, params, out)
        result = remote.call(route, params)
    finally:
        remote.close()
    pics = images(result, out, overwrite=False)
    return [
        TextContent(type="text", text=json.dumps(result, ensure_ascii=False, separators=(",", ":"))),
        *(ImageContent(type="image", data=data, mimeType=mime) for data, mime in pics),
    ]


@server.tool(annotations=READ_ONLY)
def remote_list_hosts():
    """List saved host IDs, aliases, GUI default flags, coarse status and tunnel presence."""
    return [TextContent(type="text", text=json.dumps(list_hosts(), ensure_ascii=False))]


@server.tool(annotations=READ_ONLY)
def remote_health(host: str | None = None):
    """Check connectivity and pause status. Does not verify the token."""
    return call("health", locals())


@server.tool(annotations=READ_ONLY)
def remote_info(host: str | None = None):
    """Get OS, privileges, monitors, virtual desktop and DPI mode."""
    return call("info", locals())


@server.tool(annotations=DESTRUCTIVE)
def remote_exec(
    command: str,
    shell: str = "powershell",
    args: list[str] | None = None,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
    timeout_sec: float = 30,
    detached: bool = False,
    host: str | None = None,
):
    """Run a trusted command on B. Shell is powershell, cmd or program (command is the exe path)."""
    return call("exec", locals())


@server.tool(annotations=READ_ONLY)
def remote_fs_list(path: str, depth: int = 1, glob: str = "*", limit: int = 500, host: str | None = None):
    """List directory entries with size and modification time."""
    return call("fs/list", locals())


@server.tool(annotations=READ_ONLY)
def remote_fs_stat(path: str, host: str | None = None):
    """Inspect file or directory existence and metadata."""
    return call("fs/stat", locals())


@server.tool(annotations=READ_ONLY)
def remote_fs_read(
    path: str,
    start_line: int = 1,
    end_line: int | None = None,
    max_bytes: int = 4194304,
    host: str | None = None,
):
    """Read bounded UTF-8 or GB18030 text using inclusive 1-based lines."""
    return call("fs/read", locals())


@server.tool(annotations=DESTRUCTIVE)
def remote_fs_write(path: str, text: str, append: bool = False, host: str | None = None):
    """Write UTF-8 text, overwriting by default."""
    return call("fs/write", locals())


@server.tool(annotations=DESTRUCTIVE)
def remote_fs_edit(path: str, old: str, new: str, replace_all: bool = False, host: str | None = None):
    """Replace exact text. Ambiguous matches require replace_all."""
    return call("fs/edit", locals())


@server.tool(annotations=READ_ONLY)
def remote_fs_search(
    path: str,
    glob: str = "*",
    text: str | None = None,
    regex: bool = False,
    case_sensitive: bool = False,
    depth: int = 10,
    limit: int = 100,
    host: str | None = None,
):
    """Find files by glob and optionally matching lines by literal text or regex."""
    return call("fs/search", locals())


@server.tool(annotations=INTERACTIVE)
def remote_fs_mkdir(path: str, host: str | None = None):
    """Create a directory and missing parent directories on B."""
    return call("fs/mkdir", locals())


@server.tool(annotations=DESTRUCTIVE)
def remote_fs_move(path: str, dest: str, host: str | None = None):
    """Move or rename without overwriting an existing path."""
    return call("fs/move", locals())


@server.tool(annotations=DESTRUCTIVE)
def remote_fs_delete(path: str, recursive: bool = False, host: str | None = None):
    """Permanently delete a file or directory. Recursive removal is opt-in."""
    return call("fs/delete", locals())


@server.tool(annotations=DESTRUCTIVE)
def remote_fs_upload(local: str, remote: str, host: str | None = None):
    """Send a data file staged in A's LanPilot-Transfers to B. Replaces target after SHA-256 verification."""
    return call("fs/upload", locals())


@server.tool(annotations=INTERACTIVE)
def remote_fs_download(remote: str, local: str, host: str | None = None):
    """Download to an unused data filename in A's LanPilot-Transfers. Returns path, length and SHA-256."""
    return call("fs/download", locals())


@server.tool(annotations=READ_ONLY)
def remote_sys_overview(host: str | None = None):
    """Report CPU, memory, disks, GPU, network and foreground window."""
    return call("sys/overview", locals())


@server.tool(annotations=READ_ONLY)
def remote_sys_processes(
    name: str | None = None, sort: str = "memory", limit: int = 100, host: str | None = None
):
    """List processes sorted by memory, cpu or pid."""
    return call("sys/processes", locals())


@server.tool(annotations=DESTRUCTIVE)
def remote_sys_kill_process(pid: int, tree: bool = False, host: str | None = None):
    """Terminate a process, optionally including its descendants."""
    return call("sys/kill_process", locals())


@server.tool(annotations=READ_ONLY)
def remote_sys_eventlog(
    minutes: int = 30,
    logs: list[str] | None = None,
    levels: list[int] | None = None,
    event_ids: list[int] | None = None,
    provider: str | None = None,
    limit: int = 50,
    host: str | None = None,
):
    """Query Application and System event logs. Level 1 is critical and 2 is error."""
    return call("sys/eventlog", locals())


@server.tool(annotations=INTERACTIVE)
def remote_diag_crash(
    minutes: int = 30,
    screenshot: bool = False,
    limit: int = 80,
    out: str | None = None,
    host: str | None = None,
):
    """Read crash events, dumps, dialogs, GPU and memory. With screenshot=True, optional out saves
    a new PNG or JPEG in A's LanPilot-Transfers. The filename selects the image format."""
    return call("sys/diag_crash", locals())


@server.tool(annotations=READ_ONLY)
def remote_gui_windows(host: str | None = None):
    """List visible windows with handles, state and physical coordinates."""
    return call("gui/windows", locals())


@server.tool(annotations=INTERACTIVE)
def remote_gui_screenshot(
    hwnd: int | None = None,
    title: str | None = None,
    monitor: int | None = None,
    max_dim: int = 1600,
    format: str | None = None,
    quality: int = 85,
    out: str | None = None,
    host: str | None = None,
):
    """Read a window, 1-based monitor or desktop. Returns an image and capture metadata.
    Optional out saves a new image in A's LanPilot-Transfers. Format defaults to the filename's
    PNG or JPEG extension, or JPEG without out. An explicit format must match the extension."""
    return call("gui/screenshot", locals())


@server.tool(annotations=READ_ONLY)
def remote_gui_ui_tree(
    hwnd: int | None = None,
    title: str | None = None,
    max_depth: int = 4,
    max_nodes: int = 120,
    host: str | None = None,
):
    """Inspect the target or foreground window with Windows UI Automation."""
    return call("gui/ui_tree", locals())


@server.tool(annotations=INTERACTIVE)
def remote_gui_window_action(
    action: str,
    hwnd: int | None = None,
    title: str | None = None,
    x: int | None = None,
    y: int | None = None,
    width: int | None = None,
    height: int | None = None,
    host: str | None = None,
):
    """Activate, minimize, maximize, restore, move, resize or close a specific window."""
    return call("gui/window_action", locals())


@server.tool(annotations=INTERACTIVE)
def remote_gui_mouse(
    action: str,
    x: int | None = None,
    y: int | None = None,
    button: str = "left",
    to_x: int | None = None,
    to_y: int | None = None,
    delta: int = 120,
    duration_ms: int = 300,
    capture_meta: dict | None = None,
    hwnd: int | None = None,
    title: str | None = None,
    host: str | None = None,
):
    """move/click/double_click/right_click/middle_click/drag/wheel. Use physical, capture_meta or window coordinates."""
    return call("gui/mouse", locals())


@server.tool(annotations=INTERACTIVE)
def remote_gui_keyboard(keys: str, action: str = "press", host: str | None = None):
    """Send press, down, up or hotkey events. Example keys: ctrl+shift+esc."""
    return call("gui/keyboard", locals())


@server.tool(annotations=INTERACTIVE)
def remote_gui_type_text(text: str, method: str = "clipboard", host: str | None = None):
    """Type Unicode via temporary clipboard paste or direct Unicode input."""
    return call("gui/keyboard", dict(locals(), action="type_text"))


@server.tool(annotations=INTERACTIVE)
def remote_gui_clipboard(text: str | None = None, host: str | None = None):
    """Read clipboard text, or replace it if text is provided."""
    return call("gui/clipboard", locals())


@server.tool(annotations=INTERACTIVE)
def remote_gui_click_element(
    name: str | None = None,
    automation_id: str | None = None,
    control_type: str | None = None,
    hwnd: int | None = None,
    title: str | None = None,
    text: str | None = None,
    method: str = "clipboard",
    max_depth: int = 4,
    max_nodes: int = 120,
    host: str | None = None,
):
    """Click a uniquely matching visible UIA element in the active window and optionally type text."""
    return call("gui/click_element", locals())


@server.tool(annotations=INTERACTIVE)
def remote_gui_sequence(
    steps: list[dict],
    final_screenshot: bool = False,
    screen: dict | None = None,
    out: str | None = None,
    host: str | None = None,
):
    """Run ordered steps with op and its flat arguments. Supports window_action, mouse, keyboard, type_text,
    click_element, sleep_ms (ms), screenshot, ui_tree. Optional screen sets the final capture options.
    With out, all captures must match the PNG or JPEG filename in A's LanPilot-Transfers."""
    return call("gui/sequence", locals())


def main():
    if any(getattr(stream, "buffer", None) is None for stream in (sys.stdin, sys.stdout, sys.stderr)):
        return 2
    server.run(transport="stdio")
    return 0


if __name__ == "__main__":
    sys.exit(main())

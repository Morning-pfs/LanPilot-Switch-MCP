"""Compact UTF-8 JSON CLI. --data accepts a JSON object or @file."""

import argparse
import json
import sys
from pathlib import Path

from lanpilot_switch.client.client import RemoteError, image_request, images, perform


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError(message)


def parse_json(src):
    return json.loads(Path(src[1:]).read_text(encoding="utf-8-sig") if src.startswith("@") else src)


def make_parser():
    parser = Parser(prog="lanpilot")
    parser.add_argument("--pretty", action="store_true")
    parser.add_argument("--host")
    parser.add_argument("--config")
    parser.add_argument("--client")
    root = parser.add_subparsers(required=True)

    def group(name):
        return root.add_parser(name).add_subparsers(required=True)

    def cmd(sub, name, route, args="", opts=""):
        p = sub.add_parser(name, argument_default=argparse.SUPPRESS)
        p.set_defaults(route=route)
        for key in args.split():
            key, _, kind = key.partition(":")
            p.add_argument(
                key, **({"nargs": "?"} if kind == "opt" else {"type": int} if kind == "int" else {})
            )
        for opt in opts.split():
            key, _, kind = opt.partition(":")
            flag = "--" + key.replace("_", "-")
            if kind == "flag":
                p.add_argument(flag, action="store_true")
            else:
                p.add_argument(flag, type={"int": int, "num": float, "json": parse_json}.get(kind, str))
        p.add_argument("--data", type=parse_json, help="额外 JSON 对象或 @文件")
        return p

    cmd(root, "health", "health")
    cmd(root, "status", "status")
    cmd(root, "info", "info")
    cmd(
        root,
        "exec",
        "exec",
        "command:opt",
        "shell program args:json env:json cwd timeout_sec:num detached:flag",
    )
    fs = group("fs")
    cmd(fs, "list", "fs/list", "path", "depth:int glob limit:int")
    cmd(fs, "stat", "fs/stat", "path")
    cmd(fs, "read", "fs/read", "path", "start_line:int end_line:int max_bytes:int")
    cmd(fs, "write", "fs/write", "path text", "append:flag")
    cmd(fs, "edit", "fs/edit", "path old new", "replace_all:flag")
    cmd(fs, "search", "fs/search", "path", "glob text regex:flag depth:int limit:int case_sensitive:flag")
    cmd(fs, "mkdir", "fs/mkdir", "path")
    cmd(fs, "move", "fs/move", "path dest")
    cmd(fs, "delete", "fs/delete", "path", "recursive:flag")
    cmd(fs, "push", "fs/upload", "local remote")
    cmd(fs, "pull", "fs/download", "remote local")
    system = group("sys")
    cmd(system, "overview", "sys/overview")
    cmd(system, "ps", "sys/processes", "", "name sort limit:int")
    cmd(system, "kill", "sys/kill_process", "pid:int", "tree:flag")
    cmd(
        system,
        "eventlog",
        "sys/eventlog",
        "",
        "logs:json minutes:int levels:json event_ids:json provider limit:int",
    )
    cmd(system, "diag-crash", "sys/diag_crash", "", "minutes:int limit:int screenshot:flag out")
    gui = group("gui")
    window = "hwnd:int title"
    cmd(gui, "windows", "gui/windows")
    cmd(gui, "screen", "gui/screenshot", "", window + " monitor:int max_dim:int format quality:int out")
    cmd(gui, "ui-tree", "gui/ui_tree", "", window + " max_nodes:int max_depth:int")
    cmd(gui, "window", "gui/window_action", "action", window + " x:int y:int width:int height:int")
    cmd(
        gui,
        "mouse",
        "gui/mouse",
        "action",
        window + " x:int y:int to_x:int to_y:int duration_ms:int delta:int button capture_meta:json",
    )
    cmd(gui, "key", "gui/keyboard", "keys", "action")
    cmd(gui, "type", "gui/keyboard", "text", "method").set_defaults(action="type_text")
    cmd(gui, "clipboard", "gui/clipboard", "", "text")
    cmd(
        gui,
        "click-element",
        "gui/click_element",
        "",
        window + " name automation_id control_type text method max_nodes:int max_depth:int",
    )
    cmd(gui, "sequence", "gui/sequence", "", "steps:json final_screenshot:flag screen:json out")
    return parser


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    pretty = False
    try:
        d = vars(make_parser().parse_args(argv))
        pretty = d.pop("pretty")
        route = d.pop("route")
        options = {k: d.pop(k) for k in ("host", "config", "client")}
        out = d.pop("out", None)
        d.update(d.pop("data", {}))
        if out:
            d = image_request(route, d, out)
        result = perform(route, d, **options)
        if out:
            images(result, out)
        code = 1 if result.get("exit_code", 0) != 0 or result.get("timed_out") else 0
    except RemoteError as exc:
        result = {"ok": False, "status": exc.status, "error": exc.detail}
        code = 1
    except Exception as exc:
        result = {"ok": False, "error": str(exc)}
        code = 2
    print(
        json.dumps(
            result,
            ensure_ascii=False,
            indent=2 if pretty else None,
            separators=None if pretty else (",", ":"),
        )
    )
    return code


if __name__ == "__main__":
    sys.exit(main())

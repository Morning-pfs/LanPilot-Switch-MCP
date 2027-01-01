import base64
import json
import os
from contextlib import nullcontext
from functools import partial
from pathlib import Path
from types import SimpleNamespace

import pytest
from PIL import Image

from lanpilot_switch.agent.capabilities import gui_ops, sys_ops
from lanpilot_switch.client.client import destination, image_request, images
from lanpilot_switch.client.local_files import transfer_path as resolve_transfer
from lanpilot_switch.storage import config_path

transfer_path = partial(resolve_transfer, host_id="a" * 32)


def test_reject_unsafe_names(tmp_path):
    root = config_path("client").parent / "LanPilot-Transfers"
    for bad in (
        str(config_path("client")),
        str(tmp_path / "public.txt"),
        "../secret.bin",
        "sub/test.zip",
        "run.exe",
        "run.cmd",
        "file.txt:stream.txt",
        "config.json",
        "file.bak.txt",
        "mcp_config.json",
        ".env.txt",
        "NUL.txt",
        r"C:foo.txt",
        r"\\host\demo\x.bin",
        r"Startup\launch.txt",
        "trailing.txt ",
        ".hidden.txt",
        "",
    ):
        for upload in (False, True):
            with pytest.raises(ValueError):
                transfer_path(bad, upload=upload)
    assert not root.exists()
    with pytest.raises(ValueError):
        transfer_path("pic.bin", picture=True)
    with pytest.raises(ValueError):
        transfer_path("missing.txt", upload=True)


def test_no_links_and_no_overwrite(tmp_path):
    p = transfer_path("local.txt")
    p.parent.mkdir(parents=True)
    link = tmp_path / "other.txt"
    link.write_text("keep")
    os.link(link, p)
    with pytest.raises(ValueError):
        transfer_path(p.name, upload=True)
    p.unlink()
    with pytest.raises(FileExistsError), destination(p, overwrite=False) as f:
        f.write(b"new")
        p.write_bytes(b"keep")
    assert p.read_bytes() == b"keep"
    with pytest.raises(ValueError):
        transfer_path(str(p))
    assert transfer_path(p.name, upload=True) == p
    second = p.with_name("capture-2.png")
    second.write_bytes(b"keep")
    sample = tmp_path / "sample.png"
    Image.new("RGB", (1, 1)).save(sample)
    data = dict(image_base64=base64.b64encode(sample.read_bytes()).decode(), mime_type="image/png")
    with pytest.raises(FileExistsError):
        images([data.copy(), data.copy()], transfer_path("capture.png", picture=True), overwrite=False)
    assert second.read_bytes() == b"keep" and not list(p.parent.glob(".lanpilot-*"))


def test_mcp_image_output(client_env, monkeypatch):
    from lanpilot_switch.client import mcp_server

    for key in ("LANPILOT_URL", "LANPILOT_TOKEN"):
        monkeypatch.setenv(key, client_env[key])
    region = dict(left=0, top=0, width=1, height=1)
    capture = SimpleNamespace(grab=lambda _: SimpleNamespace(size=(1, 1), bgra=bytes(4)))
    monkeypatch.setattr(gui_ops, "displays", lambda: dict(monitors=[region], virtual_screen=region))
    monkeypatch.setattr(gui_ops.mss, "MSS", lambda: nullcontext(capture))
    monkeypatch.setattr(gui_ops, "windows", lambda: [])
    monkeypatch.setattr(sys_ops, "eventlog", lambda *_: {"events": []})
    monkeypatch.setattr(sys_ops, "gpu", lambda _: [])
    for name, fmt, tool, options in [
        ("default.PNG", "png", mcp_server.remote_gui_screenshot, {}),
        ("specified.jpg", "jpeg", mcp_server.remote_gui_screenshot, {"format": "JPEG"}),
        ("report.png", "png", mcp_server.remote_diag_crash, {"screenshot": True}),
        ("report.jpeg", "jpeg", mcp_server.remote_diag_crash, {"screenshot": True}),
    ]:
        text, image = tool(out=name, **options)
        meta = json.loads(text.text)
        path = Path(meta.get("screenshot", meta)["saved_path"])
        assert path.name == name and path.read_bytes() == base64.b64decode(image.data)
        assert image.mimeType == "image/" + fmt
        with Image.open(path) as saved:
            assert saved.format == fmt.upper()
            saved.verify()
        with pytest.raises(ValueError):
            tool(out=name, **options)

    monkeypatch.setattr(mcp_server.Remote, "call", lambda *_: pytest.fail("invalid output sent to B"))
    with pytest.raises(ValueError, match="screenshot=True"):
        mcp_server.remote_diag_crash(out="unused.png")
    for name, fmt in (("bad.png", "jpeg"), ("bad.jpg", "png")):
        with pytest.raises(ValueError, match="format"):
            mcp_server.remote_gui_screenshot(out=name, format=fmt)


def test_sequence_format_before_actions():
    req = {"steps": [{"op": "screenshot"}], "final_screenshot": True}
    prepared = image_request("gui/sequence", req, "steps.png")
    assert prepared["steps"][0]["format"] == prepared["screen"]["format"] == "png"
    assert "format" not in req["steps"][0] and "screen" not in req
    with pytest.raises(ValueError, match="format"):
        image_request("gui/sequence", dict(req, screen={"format": "jpeg"}), "steps.png")


@pytest.mark.parametrize(
    ("mime", "data"), [("image/jpeg", b"\x89PNG\r\n\x1a\n"), ("image/png", b"\xff\xd8\xff")]
)
def test_mismatched_image_response_never_published(tmp_path, mime, data):
    path = tmp_path / "existing.png"
    path.write_bytes(b"keep")
    with pytest.raises(ValueError, match="response"):
        images(dict(image_base64=base64.b64encode(data).decode(), mime_type=mime), path)
    assert path.read_bytes() == b"keep" and not list(tmp_path.glob(".lanpilot-*"))

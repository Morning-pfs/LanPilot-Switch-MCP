"""Local files explicitly staged by A's user for MCP. CLI paths are independent."""

import re
import stat
from pathlib import Path

from lanpilot_switch.storage import config_path, system_tree

PICTURES = {".png": "png", ".jpeg": "jpeg", ".jpg": "jpeg"}
DATA = set(PICTURES) | {
    ".bin",
    ".txt",
    ".csv",
    ".md",
    ".log",
    ".pdf",
    ".gif",
    ".webp",
    ".zip",
    ".7z",
    ".docx",
    ".xlsx",
    ".pptx",
}


def transfer_path(raw, *, host_id, upload=False, picture=False):
    """Only direct data files, no links, no overwrite (also enforced at rename)."""
    config = config_path("client")
    if not isinstance(host_id, str) or not re.fullmatch("[a-f0-9]{32}", host_id):
        raise ValueError("Invalid staging directory")
    root = config.parent / "LanPilot-Transfers" / host_id
    source = Path(raw)
    name = source.name
    path = root / name
    if (
        not root.is_absolute()
        or root.drive.startswith("\\\\")
        or system_tree(root)
        or any(part.casefold() == "startup" or part.endswith((" ", ".")) for part in root.parts)
        or (raw != name and source != path)
        or not name
        or name.startswith(".")
        or path.is_reserved()
        or any(ord(c) < 32 or c in '<>:"/\\|?*' for c in name)
        or path.suffix.lower() not in (PICTURES if picture else DATA)
        or ".bak." in name.casefold()
        or path == config
    ):
        raise ValueError("Use a data filename in LanPilot-Transfers")
    for part in (*reversed(path.parents), path):
        try:
            info = part.lstat()
        except FileNotFoundError:
            if upload:
                raise ValueError("Stage a file in LanPilot-Transfers first") from None
            break
        if info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError("Links are not allowed in transfer paths")
        if part == path and (not upload or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1):
            raise ValueError("Require an unlinked source or an unused destination")
    return path

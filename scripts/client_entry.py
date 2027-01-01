"""One onedir client, three separately linked bootloaders."""

import multiprocessing
import sys
from pathlib import Path


def dispatch():
    multiprocessing.freeze_support()
    launcher = Path(sys.executable).name.casefold()
    if launcher == "lanpilot-setup.exe":
        from lanpilot_switch.client.setup_gui import main
    elif launcher == "lanpilot-mcp.exe":
        from lanpilot_switch.client.mcp_server import main
    elif launcher == "lanpilot.exe":
        from lanpilot_switch.client.cli import main
    else:
        return 2
    return main()


if __name__ == "__main__":
    sys.exit(dispatch())

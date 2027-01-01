"""Drive only our own Tk protocol callback. No WM_CLOSE, real hotkey or injected input."""

import sys
import threading
from pathlib import Path

from lanpilot_switch.agent.capabilities.dpi_win32 import enable_dpi


def main():
    enable_dpi()
    from lanpilot_switch.agent import gui_window
    from lanpilot_switch.agent.config import State
    from lanpilot_switch.agent.server import Service

    state = State(Path(sys.argv[1]))
    service = Service(state, "127.0.0.1", int(sys.argv[2]))
    done = threading.Event()
    if sys.argv[3] == "deadline":
        # Simulate a server stuck in COM teardown with its worker still alive.
        uia = service.app.state.desktop.uia
        uia._start()
        state.path.with_suffix(".pid").write_text(str(uia.child.pid), encoding="ascii")
        uia.close = lambda: threading.Event().wait(30)
        service.shutdown_timeout = 2.0

    class LocalStub:
        binding = "test"

        def __init__(self, state):
            self.registered = False

        def start(self):
            self.registered = True

        def stop(self):
            self.registered = False

    class ProbePanel(gui_window.Panel):
        def __init__(self, root, svc, key):
            super().__init__(root, svc, key)
            self.root.after(20, self.check_parent)
            self.root.after(30000, self.close)

        def check_parent(self):
            if not done.is_set():
                self.root.after(25, self.check_parent)
                return
            if sys.argv[3] in ("X", "deadline"):
                self.root.tk.call(self.root.protocol("WM_DELETE_WINDOW"))
            else:
                self.exit_button.invoke()

    def read_pipe():
        sys.stdin.buffer.read(1)
        done.set()

    gui_window.Hotkey = LocalStub
    gui_window.Panel = ProbePanel
    threading.Thread(target=read_pipe, daemon=True).start()
    return gui_window.run(service)


if __name__ == "__main__":
    sys.exit(main())

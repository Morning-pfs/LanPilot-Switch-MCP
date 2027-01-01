"""A single self-owned, read-only test target. Closing the parent pipe ends its own main loop."""

import sys
import threading

from lanpilot_switch.agent.capabilities.dpi_win32 import enable_dpi

enable_dpi()
import tkinter as tk

import win32gui

root = tk.Tk()
root.title("LanPilot Switch QA · 只读测试")
root.geometry("368x202+40+80")
root.configure(bg="#162d4e")
tk.Label(root, text="LanPilot Switch QA", font=("Segoe UI", 18), bg="#71dda1").pack(padx=14, pady=35)
root.update()
print(win32gui.GetParent(root.winfo_id()), flush=True)


def wait():
    sys.stdin.buffer.read(1)
    root.after(0, root.quit)


threading.Thread(target=wait, daemon=True).start()
root.mainloop()
root.destroy()

"""Windows executable and module entry point."""

import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path


class RuntimeLogHandler(RotatingFileHandler):
    COPIES = 3

    def __init__(self, path):
        super().__init__(path, maxBytes=2 * 1024 * 1024, backupCount=self.COPIES, encoding="utf-8")

    def _open(self):
        from lanpilot_switch.storage import prepare_log

        prepare_log(Path(self.baseFilename), self.COPIES)
        return super()._open()


def main():
    import multiprocessing

    multiprocessing.freeze_support()
    from lanpilot_switch.agent.capabilities.dpi_win32 import enable_dpi
    from lanpilot_switch.i18n import Language, check_locales

    enable_dpi()
    if sys.argv[1:] == ["--check-pairing"]:
        from lanpilot_switch.pairing import self_check

        return self_check()
    if sys.argv[1:] == ["--check-locales"]:
        # Import the actual GUI dependencies in packaged smoke tests, without opening a panel.
        from lanpilot_switch.agent import gui_window  # noqa: F401

        return check_locales()
    import argparse
    import ctypes
    import logging
    import os
    import signal
    import threading

    import win32event

    language = Language()
    try:
        from lanpilot_switch.agent.config import CredentialError, State, default_path
        from lanpilot_switch.agent.server import Service
    except ImportError:
        if "--headless" not in sys.argv:
            ctypes.windll.user32.MessageBoxW(None, language("dependency"), "LanPilot Switch", 0x10)
        return 1

    parser = argparse.ArgumentParser(prog="LanPilot-Agent")
    parser.add_argument("--host")
    parser.add_argument("--port", type=int)
    parser.add_argument("--config", type=Path, default=default_path())
    parser.add_argument("--headless", action="store_true", help="仅供本机回环测试")
    parser.add_argument("--stop-event", help=argparse.SUPPRESS)
    parser.add_argument("--tls", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.headless and (args.host or "127.0.0.1") != "127.0.0.1":
        parser.error("无窗口测试仅限 127.0.0.1")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w")
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w")
    try:
        state = State(args.config)
        language = Language(state.cfg.get("language"))
        logging.basicConfig(
            handlers=[RuntimeLogHandler(state.log.with_name("runtime.log"))],
            level=logging.WARNING,
            force=True,
        )
        host = args.host or ("127.0.0.1" if args.headless else state.cfg["host"])
        service = Service(
            state,
            host,
            args.port if args.port is not None else state.cfg["port"],
            tls=not args.headless or args.tls,
        )
        if not args.headless:
            from lanpilot_switch.agent.gui_window import run

            return run(service)
        stop = threading.Event()
        signal.signal(signal.SIGINT, lambda *_: stop.set())
        signal.signal(signal.SIGTERM, lambda *_: stop.set())
        if args.stop_event:
            handle = win32event.OpenEvent(0x00100000, False, args.stop_event)
        service.start()
        try:
            while service.thread.is_alive() and not stop.is_set():
                if args.stop_event:
                    if win32event.WaitForSingleObject(handle, 250) == 0:
                        break
                else:
                    stop.wait(0.25)
        finally:
            service.arm_shutdown()
            stopped = service.stop()
            if args.stop_event:
                handle.Close()
        return 0 if stopped and service.error is None else 1
    except Exception as exc:
        error = language("credential_error" if isinstance(exc, CredentialError) else "startup")
        if args.headless:
            # Avoid a modal bootloader error dialog for a supervised headless process.
            logging.error("Headless startup failed (%s): %s", type(exc).__name__, error)
            return 1
        ctypes.windll.user32.MessageBoxW(None, error, "LanPilot Switch", 0x10)
        return 1


if __name__ == "__main__":
    sys.exit(main())

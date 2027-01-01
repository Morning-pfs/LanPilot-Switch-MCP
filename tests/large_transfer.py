"""Opt-in 1 GiB acceptance run with two processes. Requires at least 4 GiB free."""

import hashlib
import json
import os
import shutil
import threading
import time

import psutil

from lanpilot_switch.agent.config import unprotect_token
from lanpilot_switch.client.client import Remote

from .frozen import running_bundle

SIZE = 1024**3


def sha(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def test_gib_roundtrip(tmp_path, monkeypatch):
    assert shutil.disk_usage(tmp_path).free > 4 * SIZE
    source = tmp_path / "source.bin"
    dest = tmp_path / "B" / "target.bin"
    pulled = tmp_path / "A" / "received.bin"
    digest = hashlib.sha256()
    with source.open("wb") as f:
        for _ in range(1024):
            block = os.urandom(1024**2)
            f.write(block)
            digest.update(block)
    expected = digest.hexdigest()
    assert source.stat().st_size == SIZE
    with running_bundle(tmp_path, tls=True) as (_, process, cfg, _, port):
        profile = json.loads(cfg.read_text(encoding="utf8"))
        from lanpilot_switch.client.installer_core import save_pairing

        config = tmp_path / "client.json"
        save_pairing(
            config,
            "b",
            f"https://127.0.0.1:{port}",
            unprotect_token(profile),
            "en_US",
            profile["tls"]["certificate"],
        )
        remote = Remote(config=config)
        procs = (psutil.Process(), psutil.Process(process.pid))
        baseline = [proc.memory_info().rss for proc in procs]
        peak = baseline.copy()
        partial = 0
        stop = threading.Event()

        def sample():
            nonlocal partial
            while not stop.wait(0.02):
                for i, proc in enumerate(procs):
                    peak[i] = max(peak[i], proc.memory_info().rss)
                for tmp in dest.parent.glob(".lanpilot-*"):
                    try:
                        n = tmp.stat().st_size
                        if n < SIZE:
                            partial = max(partial, n)
                    except FileNotFoundError:
                        pass

        watcher = threading.Thread(target=sample, daemon=True)
        watcher.start()
        try:
            start = time.monotonic()
            up = remote.push(source, dest)
            sent = time.monotonic()
            down = remote.pull(dest, pulled)
            done = time.monotonic()
        finally:
            stop.set()
            watcher.join(3)
            remote.close()
        assert not watcher.is_alive()
        assert up["bytes"] == down["bytes"] == dest.stat().st_size == pulled.stat().st_size == SIZE
        assert up["sha256"] == down["sha256"] == sha(dest) == sha(pulled) == expected
        assert 0 < partial < SIZE and not list(tmp_path.rglob(".lanpilot-*"))
        print(
            f"1 GiB push {sent - start:.2f}s pull {done - sent:.2f}s bytes={SIZE} sha256={expected} partial={partial}"
        )
        for i, proc in enumerate(procs):
            delta = peak[i] - baseline[i]
            print(
                f"{'A' if i == 0 else 'B'} baseline={baseline[i]} peak_sampled_rss={peak[i]} delta={delta} peak_working_set={proc.memory_info().peak_wset}"
            )
            assert delta < 256 * 1024**2

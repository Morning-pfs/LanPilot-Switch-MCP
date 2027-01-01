"""Local settings, revocable per-request permits, append-only audit records."""

import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import queue
import secrets
import threading
import time
from collections import OrderedDict
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

import win32crypt
from fastapi import HTTPException

from lanpilot_switch import discovery
from lanpilot_switch.storage import commit, config_path, parse, prepare_log, snapshot

AUDIT_LIMIT = 4 * 1024 * 1024
AUDIT_COPIES = 3
IDLE_LIMIT = 15 * 60
HOLD = 15
TOKEN_ENTROPY = b"LanPilot Switch/agent/bearer/v1"
READ_ONLY_DETAIL = "只读模式已开启"
STOPPED_DETAIL = "操作已中止，请在 B 机检查暂停状态或密钥"


def clean(s):
    if len(s) >= 32:
        return "[redacted]"
    return "".join(c for c in s if c.isprintable() and (c.isalnum() or c in " ._-")).strip() or "?"


DEFAULTS = {
    "host": "0.0.0.0",
    "port": 18765,
    "allow_cidrs": ["127.0.0.1/32", "192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"],
    "guard_commands": True,
    "read_only": False,
    "max_timeout_sec": 600,
    "max_upload_bytes": 1024**3,
    "upload_timeout_sec": 86400,
    "min_free_bytes": 64 * 1024**2,
    "hotkey": "ctrl+alt+f12",
}


def default_path():
    return config_path("agent")


class CredentialError(ValueError):
    """Agent credentials cannot be used under this Windows account."""


def _validate_token(token):
    if not isinstance(token, str) or len(token) < 32:
        raise ValueError("config.json 需要至少 32 字符的随机密钥")
    if not token.isascii() or not token.isprintable() or " " in token:
        raise ValueError("Invalid token")
    return token


def unprotect_token(record):
    try:
        if "token" in record:
            raise ValueError
        encoded = record["token_dpapi"]
        blob = base64.b64decode(encoded, validate=True)
        if not blob or base64.b64encode(blob).decode("ascii") != encoded:
            raise ValueError
        # Detect accidental corruption of any stored byte, even if DPAPI still
        # returns a valid token. This public checksum does not authenticate the file.
        if not hmac.compare_digest(hashlib.sha256(blob).hexdigest(), record["token_dpapi_sha256"]):
            raise ValueError
        raw = win32crypt.CryptUnprotectData(blob, TOKEN_ENTROPY, None, None, 1)[1]
        return _validate_token(raw.decode("ascii"))
    except Exception:
        raise CredentialError(
            "Cannot decrypt token_dpapi. Check the agent configuration and original Windows account."
        ) from None


def protect_token(token):
    raw = _validate_token(token).encode("ascii")
    # Only CRYPTPROTECT_UI_FORBIDDEN. Scope remains CurrentUser.
    blob = win32crypt.CryptProtectData(raw, None, TOKEN_ENTROPY, None, None, 1)
    record = {
        "token_dpapi": base64.b64encode(blob).decode("ascii"),
        "token_dpapi_sha256": hashlib.sha256(blob).hexdigest(),
    }
    if not hmac.compare_digest(unprotect_token(record), token):
        raise CredentialError("Cannot verify protected agent credential")
    return record


class Permit:
    def __init__(self, state, *, read=False):
        self.state = state
        self.cancelled = state.read_epoch if read else state.epoch

    def check(self):
        if self.cancelled.is_set() or self.state.paused or self.state.closing:
            raise HTTPException(423, STOPPED_DETAIL)

    @contextmanager
    def step(self):
        # Only short commits/SendInput share this lock, never waits or COM calls.
        with self.state.lock:
            self.check()
            if self.state.read_only:
                raise HTTPException(403, READ_ONLY_DETAIL)
            yield

    def sleep(self, seconds):
        self.cancelled.wait(seconds)
        self.check()


class State:
    def __init__(self, path):
        self.path = Path(path).absolute()
        self.raw = snapshot(self.path)
        settings = dict(DEFAULTS, token=secrets.token_urlsafe(32)) if self.raw is None else parse(self.raw)
        if "hosts" in settings or "mcpServers" in settings:
            raise ValueError("Invalid agent file")
        needs_protection = "token_dpapi" not in settings and "token_dpapi_sha256" not in settings
        if needs_protection:
            _validate_token(settings.get("token"))
        else:
            settings["token"] = unprotect_token(settings)
            del settings["token_dpapi"], settings["token_dpapi_sha256"]
        self.cfg = {**DEFAULTS, **settings}
        if type(self.cfg["read_only"]) is not bool:
            raise ValueError("Invalid read_only setting")
        for key in ("max_upload_bytes", "upload_timeout_sec", "min_free_bytes"):
            value = self.cfg[key]
            if type(value) is not int or not (0 if key == "min_free_bytes" else 1) <= value < 2**63:
                raise ValueError(f"Invalid transfer setting: {key}")
        self.settings_lock = threading.Lock()
        self.nets = [ipaddress.ip_network(s, strict=False) for s in self.cfg["allow_cidrs"]]
        if needs_protection:
            self.save_settings(settings)
        self.log = self.path.parent / "logs" / "audit.jsonl"
        prepare_log(self.log, AUDIT_COPIES)
        self.audit_lock = threading.Lock()
        self.events = queue.Queue(500)
        self.lock = threading.RLock()
        self.transitions = threading.Lock()
        self.epoch = threading.Event()
        self.read_epoch = threading.Event()
        self.paused = self.closing = False
        self.started = time.monotonic()
        self.cleanup = []
        self.transfers = threading.BoundedSemaphore(4)
        self.writing = set()
        self.audit_error = False
        self.pairing = None
        self.pair_notice = None
        self.pin_visible = False
        self.token_epoch = 0
        self.rotating = False
        self.lan = {}
        self.overlay = None
        self.idle_since = None
        self.active = {}
        self.last_activity = None
        self.last_source = None
        self.failures = OrderedDict()
        self.auth_alert = 0
        self.last_logged = OrderedDict()

    def source(self, local, peer, *, pair=False):
        with self.lock:
            link = self.overlay
            if link and local == link.local:
                return "overlay" if not pair and peer == link.peer else None
            if not self.allowed(peer) or (link and peer == link.peer):
                return None
            if local == "127.0.0.1":
                return "lan" if peer == "127.0.0.1" and not pair else None
            adapter = self.lan.get(local)
            if adapter and discovery.local(peer, [adapter]):
                return "lan"
        return None

    def authenticate(self, headers, peer=None):
        with self.lock:
            now = time.monotonic()
            count, expires = self.failures.get(peer, (0, 0))
            if now >= expires:
                count, expires = 0, now + 10
            if count >= 6:
                raise HTTPException(429, "Authentication rate limit")
            expected = b"Bearer " + self.cfg["token"].encode("ascii")
            if len(headers) != 1 or not hmac.compare_digest(headers[0], expected):
                if peer:
                    self.failures[peer] = (count + 1, expires)
                    self.failures.move_to_end(peer)
                    if len(self.failures) > 256:
                        self.failures.popitem(last=False)
                    self.auth_alert = now + 15
                raise HTTPException(401, "需要有效 Bearer 密钥")

    def begin(self, permit, name, ip, source):
        with self.lock:
            permit.check()
            self.active[permit] = (clean(name), ip, source)

    def finish(self, permit, status):
        with self.lock:
            item = self.active.pop(permit, None)
            if item and not permit.cancelled.is_set() and 200 <= status < 300:
                self.last_source = item
                self.last_activity = time.monotonic()
                if item[2] == "overlay" and self.overlay:
                    self.idle_since = self.last_activity

    def activity(self):
        with self.lock:
            age = None if self.last_activity is None else max(0, time.monotonic() - self.last_activity)
            current = next(reversed(self.active.values()), None)
            busy = not self.paused and (bool(current) or (age is not None and age < HOLD))
            return dict(
                paused=self.paused,
                busy=busy,
                read_only=self.read_only,
                last_activity_age_sec=int(age) if age is not None else None,
            ), current or self.last_source

    def idle_due(self):
        return (
            self.overlay is not None
            and not self.paused
            and self.idle_since is not None
            and time.monotonic() - self.idle_since >= IDLE_LIMIT
            and not any(value[2] == "overlay" for value in self.active.values())
        )

    def check_idle(self):
        with self.lock:
            if not self.idle_due():
                return
        self._transition("idle")

    def save_settings(self, updated):
        """Only persist protected credentials. Hold settings_lock after startup."""
        disk = dict(updated)
        disk.update(protect_token(disk.pop("token")))
        commit(self.path, disk, self.raw, backup=False)
        self.raw = snapshot(self.path)

    def remember_rule(self, record):
        with self.settings_lock:
            updated = dict(self.cfg)
            if record is None:
                updated.pop("pending_rule", None)
            else:
                updated["pending_rule"] = record
            self.save_settings(updated)
            self.cfg = updated

    def allowed(self, ip):
        try:
            ip = ipaddress.ip_address(ip)
        except ValueError:
            return False
        ip = getattr(ip, "ipv4_mapped", None) or ip
        return any(ip in net for net in self.nets)

    def cancel_pairing(self, notice=None):
        with self.lock:
            if self.pairing:
                self.pairing.discard()
                self.pairing = None
                self.pair_notice = notice

    def open_pairing(self, certificate, clock=time.monotonic, *, expected=None):
        from .pair_window import Window

        with self.lock:
            if self.paused or self.closing or self.rotating or self.pairing or self.epoch.is_set():
                raise ValueError
            generation = self.epoch
            if expected is not None and expected is not generation:
                raise ValueError
        window = Window(certificate, clock)
        self._transition("pair", (window, generation))
        with self.lock:
            if self.pairing is not window:
                raise ValueError
            return window

    @property
    def read_only(self):
        return self.cfg["read_only"]

    def set_read_only(self, enabled):
        """Local only. Restrict before disk I/O and relax only after a successful save."""
        if type(enabled) is not bool:
            raise ValueError("Invalid read_only setting")
        with self.settings_lock:
            updated = dict(self.cfg, read_only=enabled)
            if enabled and not self.read_only:
                self._transition("restrict", updated)
            self.save_settings(updated)
            if not enabled and self.read_only:
                with self.lock:
                    self.cfg = updated

    def authorize(self, headers, *, info=False, peer=None, read=False):
        with self.lock:
            if self.paused or self.closing:
                raise HTTPException(423, STOPPED_DETAIL)
            if self.pairing and self.pairing.expired():
                self.cancel_pairing("pair_timeout")
            if self.pairing or (self.pin_visible and not info):
                raise HTTPException(403, "Local pairing in progress")
            self.authenticate(headers, peer)
            if self.read_only and not read:
                raise HTTPException(403, READ_ONLY_DETAIL)
            permit = Permit(self, read=read)
            permit.check()
            return permit

    def _transition(self, action, updated=None):
        # Serialize local transitions, but never hold the admission lock during cleanup.
        # A set epoch keeps even a fast resume closed until keys and jobs are released.
        with self.transitions:
            with self.lock:
                if self.closing or (action == "pause" and self.paused):
                    return
                if action == "resume" and not self.paused:
                    return
                if action == "idle" and not self.idle_due():
                    return
                if action == "pair":
                    window, generation = updated
                    if generation is not self.epoch or self.paused or self.rotating or self.pairing:
                        return
                    self.pairing = window
                    self.pair_notice = None
                else:
                    self.cancel_pairing()
                if action == "stop":
                    self.closing = self.paused = True
                elif action == "resume":
                    self.paused = False
                    if self.overlay:
                        self.idle_since = time.monotonic()
                elif action == "overlay":
                    self.overlay = updated
                    self.idle_since = time.monotonic() if updated else None
                elif action in ("pause", "idle"):
                    self.paused = True
                elif action == "rotate":
                    self.token_epoch += 1
                    self.cfg = updated
                    self.last_activity = self.last_source = None
                if action == "restrict":
                    self.cfg = updated
                    # Keep in-flight reads. Cancelled writers cannot revive on unlock.
                    self.active = {
                        p: item for p, item in self.active.items() if p.cancelled is self.read_epoch
                    }
                else:
                    self.active.clear()
                    self.read_epoch.set()
                self.epoch.set()
                callbacks = tuple(self.cleanup)
            failed = False
            for release in callbacks:
                try:
                    release()
                except Exception:
                    failed = True
                    logging.exception("Local cleanup failed")
            with self.lock:
                if failed:
                    self.cancel_pairing()
                    self.paused = True
                    self.active.clear()
                    self.read_epoch.set()
                self.epoch = threading.Event()
                if self.read_epoch.is_set():
                    self.read_epoch = threading.Event()

    def pause(self):
        self._transition("pause")

    def resume_local(self):
        self._transition("resume")

    def stop(self):
        self._transition("stop")

    def rotate(self):
        with self.settings_lock:
            with self.lock:
                self.rotating = True
                self.cancel_pairing()
            try:
                updated = dict(self.cfg, token=secrets.token_urlsafe(32))
                self.save_settings(updated)
                self._transition("rotate", updated)
            finally:
                with self.lock:
                    self.rotating = False

    def language(self, code):
        with self.settings_lock:
            updated = dict(self.cfg, language=code)
            self.save_settings(updated)
            self.cfg = updated

    def audit(self, client, peer, method, path, status, ms):
        if path in ("/v1/status", "/v1/health") and status == 200:
            return
        record = dict(
            time=datetime.now().astimezone().isoformat(timespec="milliseconds"),
            client=clean(client),
            ip=peer,
            method=clean(method),
            path=path if len(path) < 64 and path.isprintable() else "<unknown>",
            summary="ok" if 200 <= status < 300 else "failed",
            status=status,
            elapsed_ms=round(ms, 2),
        )
        with self.audit_lock:
            try:
                if status in (401, 429):
                    now = time.monotonic()
                    if now < self.last_logged.get(peer, 0):
                        return
                    self.last_logged[peer] = now + 5
                    self.last_logged.move_to_end(peer)
                    if len(self.last_logged) > 256:
                        self.last_logged.popitem(last=False)
                entry = (json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf8")
                if self.log.exists() and self.log.stat().st_size + len(entry) > AUDIT_LIMIT:
                    for index in reversed(range(AUDIT_COPIES)):
                        path = self.log.with_suffix(f".jsonl.{index}") if index else self.log
                        if path.exists():
                            path.replace(self.log.with_suffix(f".jsonl.{index + 1}"))
                if self.audit_error or not self.log.exists():
                    prepare_log(self.log, AUDIT_COPIES)
                with self.log.open("ab") as f:
                    f.write(entry)
            except OSError:
                self.audit_error = True
            if self.events.full():
                try:
                    self.events.get_nowait()
                except queue.Empty:
                    pass
            self.events.put_nowait(record)


def integer(value, lo, hi):
    n = int(value)
    if not lo <= n <= hi:
        raise ValueError(f"参数必须在 {lo}..{hi} 之间")
    return n

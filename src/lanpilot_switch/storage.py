"""Strict local JSON. Serialize cooperating writers and detect external changes."""

import ctypes
import hashlib
import json
import math
import os
import re
import secrets
import stat
import sys
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path

import win32api
import win32event
import win32security as security


def config_path(role):
    if override := os.environ.get("LANPILOT_CONFIG"):
        return Path(override).expanduser().absolute()
    if getattr(sys, "frozen", False):
        return Path(sys.executable).with_name("config.json")
    return Path(os.getenv("LOCALAPPDATA") or Path.home()) / "LanPilot Switch" / role / "config.json"


def _object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON key")
    return result


def _number(value):
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("Non-finite number")
    if Decimal(str(number)) != Decimal(value):
        raise ValueError("Number loses precision on JSON roundtrip")
    return number


def parse(raw):
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8-sig")
    data = json.loads(raw, object_pairs_hook=_object, parse_constant=_number, parse_float=_number)
    if not isinstance(data, dict):
        raise ValueError("Expected a JSON object")
    # JSON escapes may decode to lone surrogates even when the input bytes were UTF-8.
    try:
        json.dumps(data, ensure_ascii=False).encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("Invalid Unicode in JSON") from exc
    return data


def snapshot(path, *, toml=False):
    path = Path(path).absolute()
    if (
        path.suffix.lower() != (".toml" if toml else ".json")
        or path.drive.startswith("\\\\")
        or path.is_reserved()
    ):
        raise ValueError("Expected a local JSON file")
    for part in (path, *path.parents):
        if part.is_junction() or part.is_symlink() or ":" in part.name or part.name.endswith((" ", ".")):
            raise ValueError("Unsafe settings path")
    try:
        if path.stat().st_nlink != 1 or not path.is_file():
            raise ValueError("Expected a regular file with one link")
        return path.read_bytes()
    except FileNotFoundError:
        return None


def read(path):
    raw = snapshot(path)
    return {} if raw is None else parse(raw)


@contextmanager
def _lock(path):
    name = hashlib.sha256(os.fsencode(str(path.absolute()).casefold())).hexdigest()
    handle = win32event.CreateMutex(None, False, "Local\\LanPilot-" + name)
    try:
        result = win32event.WaitForSingleObject(handle, 5000)
        if result not in (win32event.WAIT_OBJECT_0, win32event.WAIT_ABANDONED):
            raise TimeoutError("Settings in use")
        try:
            yield
        finally:
            win32event.ReleaseMutex(handle)
    finally:
        handle.Close()


def restrict_to_user(file):
    restrict_path_to_user(file.name)


def _user_acl():
    token = security.OpenProcessToken(win32api.GetCurrentProcess(), security.TOKEN_QUERY)
    try:
        user = security.GetTokenInformation(token, security.TokenUser)[0]
    finally:
        token.Close()
    acl = security.ACL()
    acl.AddAccessAllowedAce(security.ACL_REVISION, 0x1F01FF, user)
    return acl


def restrict_path_to_user(path):
    # Restrict access to this user before writing any credentials.
    security.SetNamedSecurityInfo(
        str(path),
        security.SE_FILE_OBJECT,
        security.DACL_SECURITY_INFORMATION | security.PROTECTED_DACL_SECURITY_INFORMATION,
        None,
        None,
        _user_acl(),
        None,
    )


def prepare_log(path, copies):
    """Protect the directory, current log and existing archives before appending."""
    folder = path.parent
    folder.mkdir(exist_ok=True)
    try:
        if folder.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise OSError("Unsafe log directory")
        # SetNamedSecurityInfo on a directory propagates to existing children,
        # including unrelated files or hard links. Apply only to the directory.
        descriptor = security.SECURITY_DESCRIPTOR()
        descriptor.SetSecurityDescriptorDacl(True, _user_acl(), False)
        descriptor.SetSecurityDescriptorControl(security.SE_DACL_PROTECTED, security.SE_DACL_PROTECTED)
        security.SetFileSecurity(str(folder), security.DACL_SECURITY_INFORMATION, descriptor)
        for index in range(copies + 1):
            target = path.with_name(f"{path.name}.{index}") if index else path
            try:
                meta = target.lstat()
            except FileNotFoundError:
                if index:
                    continue
                with target.open("xb") as file:
                    restrict_to_user(file)
                continue
            if (
                meta.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
                or meta.st_nlink != 1
                or not stat.S_ISREG(meta.st_mode)
            ):
                raise OSError("Unsafe log file")
            restrict_path_to_user(target)
    except win32api.error as exc:
        raise OSError("Cannot secure log permissions") from exc


def _write_private(file, data):
    restrict_to_user(file)
    file.write(data)
    file.flush()
    os.fsync(file.fileno())


BACKUP_LIMIT = 5


def prune_backups(path):
    # Never glob a user-supplied filename or delete a generic .bak file.
    pattern = re.compile(re.escape(path.name) + r"\.bak\.lanpilot-[0-9]{8}T[0-9]{6}\.[0-9]{6}Z-[0-9a-f]{8}")
    owned = []
    for entry in path.parent.iterdir():
        if not pattern.fullmatch(entry.name):
            continue
        meta = entry.lstat()
        if (
            meta.st_nlink == 1
            and stat.S_ISREG(meta.st_mode)
            and not meta.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
        ):
            owned.append(entry)
    for entry in sorted(owned, reverse=True)[BACKUP_LIMIT:]:
        entry.unlink(missing_ok=True)


def commit(path, data, original, *, backup=False, toml=False):
    """Close other editors first. External editors do not participate in the mutex."""
    path = Path(path).absolute()
    payload = (
        data if toml else (json.dumps(data, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode()
    )
    if original and original.startswith(b"\xef\xbb\xbf"):
        payload = b"\xef\xbb\xbf" + payload
    with _lock(path):
        if snapshot(path, toml=toml) != original:
            raise FileExistsError("Settings changed")
        path.parent.mkdir(parents=True, exist_ok=True)
        saved = None
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".lanpilot-", delete=False) as f:
            temp = Path(f.name)
            try:
                _write_private(f, payload)
                f.close()
                if backup and original is not None:
                    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
                    saved = path.with_name(f"{path.name}.bak.lanpilot-{stamp}-{secrets.token_hex(4)}")
                    with saved.open("xb") as copy:
                        _write_private(copy, original)
                    prune_backups(path)
                if snapshot(path, toml=toml) != original:
                    raise FileExistsError("Settings changed during update")
                if original is None:
                    temp.rename(path)  # On Windows this cannot overwrite a new file.
                else:
                    os.replace(temp, path)
                return saved
            finally:
                f.close()
                temp.unlink(missing_ok=True)


def system_tree(path):
    """Compare path components, including each Program Files tree on 64-bit Windows."""
    windows = Path(win32api.GetWindowsDirectory())
    roots = {windows, windows.parent / "Program Files", windows.parent / "Program Files (x86)"}
    roots.update(
        Path(os.environ[key])
        for key in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432")
        if os.environ.get(key)
    )
    return any(path.is_relative_to(root) for root in roots)


def publish_file(temp, destination, *, replace):
    """Same-directory commit. Never ignore an ACL merge error on an existing file."""
    if not replace:
        Path(temp).rename(destination)  # Windows fails if another file appeared.
        return
    swap = ctypes.WinDLL("kernel32", use_last_error=True).ReplaceFileW
    swap.argtypes = [ctypes.c_wchar_p] * 3 + [ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p]
    swap.restype = ctypes.c_int
    if not swap(str(destination), str(temp), None, 0, None, None):
        raise ctypes.WinError(ctypes.get_last_error())
